import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import sys  # ข้อมูลระบบ/ตัวรันโปรแกรม (เช่น argv, exit)
import json  # อ่าน/เขียนข้อมูล JSON
import sqlite3  # ฐานข้อมูล SQLite
from datetime import datetime  # วันที่และเวลา

from backend.internal_policy import determine_internal_severity, is_core_asset
from backend.vendor_sla import parse_duration_text   # แปลงเวลาแจ้งของ vendor ที่ Analyst แก้ ("3 นาที") เป็นนาที

def _base_dir() -> str:
    """โฟลเดอร์ที่เก็บ DB: ข้าง .exe (ถ้าเป็นโปรแกรมที่ build แล้ว) หรือโฟลเดอร์โปรเจกต์ที่มี main.py"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ตำแหน่งไฟล์ DB ตายตัว ไม่ขึ้นกับว่ารันคำสั่งจากโฟลเดอร์ไหน
# (ถ้าอยากย้ายที่เก็บ ให้ตั้ง environment variable SOC_DB_PATH)
#   (อ่าน .env ก่อน เพื่อให้ตั้ง SOC_DB_PATH ในไฟล์ .env ได้ ค่าที่ตั้งใน environment จริงมีความสำคัญกว่า)
from dotenv import load_dotenv  # โหลดค่าจากไฟล์ .env
load_dotenv()

DB_NAME = os.getenv("SOC_DB_PATH") or os.path.join(_base_dir(), "vendor_incidents.db")
try:
    os.makedirs(os.path.dirname(os.path.abspath(DB_NAME)), exist_ok=True)
except OSError:
    pass

# เปิดการเชื่อมต่อ SQLite (WAL, รอล็อกได้ 30 วินาที, อ่านแถวเป็น dict ได้)
def get_connection():
    # timeout 30 วินาที: ถ้า DB ถูกใช้อยู่ (เช่น นำเข้า PDF ขณะเปิดหน้าเว็บ) ให้รอแทนที่จะ error "database is locked" ทันที
    conn = sqlite3.connect(DB_NAME, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

BACKUP_KEEP_DAYS = 14

def backup_database(keep: int = BACKUP_KEEP_DAYS, tag: str = ""):
    """สำรอง DB วันละไฟล์ (vendor_incidents_YYYYMMDD.db ในโฟลเดอร์ backups ข้างไฟล์ DB หรือ env SOC_BACKUP_DIR) เก็บล่าสุด `keep` ไฟล์
    คืนพาธไฟล์ที่สร้างใหม่ หรือ None ถ้าวันนี้สำรองไปแล้ว/สำรองไม่สำเร็จ (ไม่ raise เพื่อไม่ให้ทำให้แอปเปิดไม่ได้)
    ใช้ sqlite3 backup API จึงสำรองได้ปลอดภัยแม้ DB กำลังถูกใช้งาน (ต่างจากการ copy ไฟล์ตรงๆ)"""
    try:
        if not os.path.exists(DB_NAME):
            return None
        folder = os.getenv("SOC_BACKUP_DIR") or os.path.join(os.path.dirname(os.path.abspath(DB_NAME)), "backups")
        os.makedirs(folder, exist_ok=True)
        stem = os.path.splitext(os.path.basename(DB_NAME))[0]
        # มี tag (เช่น before_import) = สำรองเพิ่มทันทีทุกครั้งพร้อมเวลา ไม่ข้ามแม้วันนี้สำรองแล้ว
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_") + tag if tag else datetime.now().strftime("%Y%m%d")
        dest = os.path.join(folder, f"{stem}_{stamp}.db")
        if os.path.exists(dest):
            return None
        src = sqlite3.connect(DB_NAME, timeout=30)
        tmp = dest + ".part"
        try:
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        os.replace(tmp, dest)
        old = sorted(f for f in os.listdir(folder) if f.startswith(stem + "_") and f.endswith(".db"))
        for name in old[:-keep] if keep > 0 else []:
            try:
                os.remove(os.path.join(folder, name))
            except OSError:
                pass
        print(f"💾 [Backup] {dest}")
        return dest
    except Exception as e:
        print(f"⚠️ [Backup] สำรอง DB ไม่สำเร็จ: {type(e).__name__}: {e}")
        return None

# สร้างตารางและเพิ่มคอลัมน์ใหม่ให้ DB เก่าอัตโนมัติ (เรียกตอนเปิดแอป)
def init_db():
    conn = get_connection()
    try:
        _create_tables(conn)
    finally:
        conn.close()   # ปิดเสมอแม้สร้างตารางไม่สำเร็จ
    print(f"✅ [Database] Ready -> {os.path.abspath(DB_NAME)}")

# สร้างตาราง/เพิ่มคอลัมน์ที่ยังไม่มี (เรียกจาก init_db เท่านั้น)
def _create_tables(conn):
    cursor = conn.cursor()
    try:
        # WAL: อ่านและเขียนพร้อมกันได้ และทนต่อไฟล์เสียหายตอนปิดเครื่องกะทันหันมากกว่าโหมดเดิม (ตั้งครั้งเดียวติดไปกับไฟล์ DB)
        cursor.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.Error as e:
        print(f"⚠️ [Database] เปิดโหมด WAL ไม่ได้ ({e}) ใช้โหมดเดิมต่อ")
    if "onedrive" in os.path.abspath(DB_NAME).lower():
        print("⚠️ [Database] ไฟล์ DB อยู่ในโฟลเดอร์ OneDrive เสี่ยงไฟล์พัง/ข้อมูลลับขึ้นคลาวด์ ควรย้ายไปนอก OneDrive แล้วตั้ง SOC_DB_PATH ใน .env")

    create_table_sql = """
    CREATE TABLE IF NOT EXISTS vendor_incidents (
        incident_id TEXT PRIMARY KEY,
        event_id TEXT,
        policy_name TEXT,
        vendor_severity TEXT,
        internal_severity TEXT,
        
        event_timestamp TEXT,
        vendor_notified_at TEXT,
        internal_checked_at TEXT,
        sla_vendor_minutes INTEGER,
        sla_status TEXT,
        
        log_source TEXT,
        hostname TEXT,
        account_name TEXT,
        file_path TEXT,
        command_line TEXT,
        
        source_address TEXT,
        destination_address TEXT,
        target_url TEXT,
        url_domain TEXT,
        file_hash_md5 TEXT,
        file_hash_sha1 TEXT,
        file_hash_sha256 TEXT,
        
        src_abuse_score INTEGER,
        src_country TEXT,
        dest_abuse_score INTEGER,
        dest_country TEXT,
        vt_malicious_count INTEGER,
        vt_suspicious_count INTEGER,
        vt_total_engines INTEGER,
        vt_risk_score TEXT,
        
        verdict TEXT,
        verdict_reason TEXT,
        risk_analysis TEXT,
        first_action TEXT,
        recommended_actions TEXT,
        created_at TEXT,

        override_verdict TEXT,
        remark_category TEXT,
        remark_detail TEXT,
        updated_at TEXT,

        -- 🎯 MITRE ATT&CK Fields
        mitre_tactic TEXT,
        mitre_technique TEXT,

        -- 🎯 P1: ธง/สถานะสำหรับ Audit และ Review
        needs_review INTEGER DEFAULT 0,
        review_reasons TEXT,
        time_source TEXT,
        intel_status TEXT,
        ai_status TEXT,
        ai_cost_usd REAL,        -- ต้นทุน AI สะสมของ Ticket นี้ (USD) NULL = ไม่มีบันทึก (Ticket เก่า / นำเข้าจาก Excel)
        ai_tokens INTEGER,
        ai_model TEXT,
        is_core_system INTEGER,
        is_business_disrupted INTEGER,
        severity_before_override TEXT,
        service_impact TEXT,

        -- 🎯 สถานะเคส (เขียนได้เฉพาะ update_case_status เท่านั้น)
        status TEXT DEFAULT 'pending',   -- pending | in_progress | closed
        assigned_team TEXT,
        acknowledged_at TEXT,
        resolved_at TEXT,

        -- 🎯 การแก้ไขโดย Analyst (เขียนได้เฉพาะ update_incident_details) กันการวิเคราะห์ซ้ำ/นำเข้าซ้ำทับค่าที่แก้แล้ว
        edited_fields TEXT,      -- ชื่อฟิลด์ที่ถูกแก้ ขั้นด้วย comma
        edited_at TEXT,
        original_values TEXT     -- JSON ค่าเดิมก่อนแก้ครั้งแรกของแต่ละฟิลด์
    );
    """
    cursor.execute(create_table_sql)
    conn.commit()
    
    # เพิ่มคอลัมน์ใหม่ให้ DB เก่า (แยก try ทีละคอลัมน์ เพื่อไม่ให้ตัวแรกล้มแล้วข้ามทั้งหมด)
    for col_def in [
        "override_verdict TEXT", "remark_category TEXT", "remark_detail TEXT", "updated_at TEXT",
        "mitre_tactic TEXT", "mitre_technique TEXT",
        "needs_review INTEGER DEFAULT 0",
        "review_reasons TEXT",
        "time_source TEXT",
        "intel_status TEXT",
        "ai_status TEXT",
        "ai_cost_usd REAL",
        "ai_tokens INTEGER",
        "ai_model TEXT",
        "is_core_system INTEGER",
        "is_business_disrupted INTEGER",
        "severity_before_override TEXT",
        "service_impact TEXT",
        "status TEXT DEFAULT 'pending'",
        "assigned_team TEXT",
        "acknowledged_at TEXT",
        "resolved_at TEXT",
        "edited_fields TEXT",
        "edited_at TEXT",
        "original_values TEXT",
        "reviewed_by TEXT",
        "reviewed_at TEXT",
        "ip_intel_details TEXT",   # JSON ผล Threat Intel แยกทีละ IP (NULL = Ticket ก่อนมีฟีเจอร์นี้ เก็บแค่ค่าสูงสุด)
        "url_intel_details TEXT",  # JSON ผล VirusTotal แยกทีละ URL/โดเมนที่พบใน log (NULL = ไม่พบ URL หรือ Ticket ก่อน 18 พ.ย. 2026)
        "hash_intel_details TEXT", # JSON ผล VirusTotal แยกทีละ hash ไฟล์ที่พบใน log (NULL = ไม่พบ hash หรือ Ticket ก่อน 2 ธ.ค. 2026)
        "raw_evidence TEXT",              # JSON Raw Log ที่ vendor ส่งมาภายหลัง (ไฟล์/ผู้แนบ/เวลา/สรุป/Threat Intel) เขียนได้เฉพาะ save_raw_evidence
        "vendor_email_sent_at TEXT",      # เวลาที่ vendor ส่งเมลแจ้งครั้งแรก (จากเนื้อเมลที่วางใน Tab 1) NULL = ไม่มีข้อมูล
        "vendor_notify_minutes INTEGER",  # นาทีจาก vendor ตรวจพบ (TTI) ถึงส่งเมล (TTN) เทียบ Response ใน vendor_sla.py (คนละอย่างกับ sla_vendor_minutes)
        "analysis_before_evidence TEXT",  # บทวิเคราะห์ AI เดิมก่อนแนบ Raw Log ครั้งแรก (เก็บไว้ดูย้อนหลัง)
    ]:
        try:
            cursor.execute(f"ALTER TABLE vendor_incidents ADD COLUMN {col_def};")
        except Exception:
            pass  # มีคอลัมน์นี้อยู่แล้ว
    conn.commit()

    # ข้อความสรุปรายเดือนสำหรับ Tab 4 (Executive Report) ที่ Analyst พิมพ์เอง เช่น ผลเดือน / Keynote
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS exec_monthly_notes (
        month TEXT PRIMARY KEY,   -- รูปแบบ YYYY-MM
        highlights TEXT,          -- หัวข้อ 1 บรรทัด = 1 ข้อ
        keynote TEXT,
        updated_at TEXT
    );
    """)
    conn.commit()

    # คำอธิบายภาษาไทยของเหตุการณ์ (policy_name) ที่ Analyst แก้เอง ทับค่าเริ่มต้นในไฟล์ policy_descriptions_th.json
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS policy_descriptions (
        policy_key TEXT PRIMARY KEY,   -- ชื่อเหตุการณ์ที่ normalize แล้ว (ดู backend/policy_info.normalize)
        policy_name TEXT,              -- ชื่อเดิมตอนบันทึก (ไว้แสดงผล)
        description TEXT,
        updated_at TEXT
    );
    """)
    # ภาษาอังกฤษสำหรับปุ่ม TH/EN (14 ธ.ค. 2026) แปลครั้งเดียวตอนบันทึกแล้วเก็บไว้ NULL = ยังไม่มี (หน้าเว็บแสดงภาษาไทยแทน)
    for table, col_def in (("policy_descriptions", "description_en TEXT"),
                           ("exec_monthly_notes", "highlights_en TEXT"), ("exec_monthly_notes", "keynote_en TEXT")):
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {col_def};")
        except Exception:
            pass  # มีคอลัมน์นี้อยู่แล้ว
    conn.commit()

    # ข้อความที่ Analyst แก้เองบน Dashboard (Tab 2) แยกตามช่วงวันที่ที่เลือก: Summary + การ์ดข้อเสนอแนะ
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS dashboard_notes (
        period_key TEXT PRIMARY KEY,   -- "YYYY-MM-DD|YYYY-MM-DD" (ฝั่งที่ว่าง = ไม่จำกัด เช่น "|" = ทั้งหมด)
        summary_text TEXT,             -- NULL = ใช้ข้อความอัตโนมัติ
        cards_json TEXT,               -- NULL = ใช้การ์ดอัตโนมัติ ("[]" = ผู้ใช้ลบการ์ดทั้งหมด)
        updated_at TEXT
    );
    """)
    conn.commit()

def _effective_internal_severity(row: dict, verdict: str) -> str:
    """
    คำนวณ Internal Severity ใหม่จากข้อมูลที่เก็บไว้ในแถว + verdict ที่ต้องการ
    (เคสเก่าที่ยังไม่มีค่า is_core_system ให้เดาจากชื่อเครื่องด้วยรายการใน internal_policy.py)
    """
    is_core = row.get("is_core_system")
    if is_core is None:
        is_core = is_core_asset(row.get("hostname"))
    return determine_internal_severity(
        row.get("vendor_severity"),
        verdict,
        is_core_system=bool(is_core),
        service_impact=row.get("service_impact"),
    )

def _keep_if_edited(col: str, flag: str = None) -> str:
    """ใช้ใน ON CONFLICT: ถ้า Analyst แก้ฟิลด์ flag (ค่าเริ่มต้นคือฟิลด์เดียวกับ col) ไว้แล้ว ให้คงค่าเดิม ไม่ใช้ค่าจากการวิเคราะห์ใหม่"""
    flag = flag or col
    return (f"{col} = CASE WHEN instr(',' || COALESCE(edited_fields, '') || ',', ',{flag},') > 0 "
            f"THEN {col} ELSE excluded.{col} END")

# บันทึก/อัปเดต Ticket (UPSERT) โดยไม่ทับฟิลด์ที่ Analyst แก้หรือยืนยันไว้
def save_incident(data: dict):
    conn = get_connection()
    cursor = conn.cursor()

    sql = f"""
    INSERT INTO vendor_incidents (
        incident_id, event_id, policy_name, vendor_severity, internal_severity,
        event_timestamp, vendor_notified_at, internal_checked_at, sla_vendor_minutes, sla_status,
        log_source, hostname, account_name, file_path, command_line,
        source_address, destination_address, target_url, url_domain,
        file_hash_md5, file_hash_sha1, file_hash_sha256,
        src_abuse_score, src_country, dest_abuse_score, dest_country,
        vt_malicious_count, vt_suspicious_count, vt_total_engines, vt_risk_score,
        verdict, verdict_reason, risk_analysis, first_action, recommended_actions, created_at,
        mitre_tactic, mitre_technique,
        needs_review, review_reasons, time_source, intel_status, ai_status, ai_cost_usd, ai_tokens, ai_model, is_core_system, is_business_disrupted,
        ip_intel_details, url_intel_details, hash_intel_details, vendor_email_sent_at, vendor_notify_minutes
    ) VALUES (
        :incident_id, :event_id, :policy_name, :vendor_severity, :internal_severity,
        :event_timestamp, :vendor_notified_at, :internal_checked_at, :sla_vendor_minutes, :sla_status,
        :log_source, :hostname, :account_name, :file_path, :command_line,
        :source_address, :destination_address, :target_url, :url_domain,
        :file_hash_md5, :file_hash_sha1, :file_hash_sha256,
        :src_abuse_score, :src_country, :dest_abuse_score, :dest_country,
        :vt_malicious_count, :vt_suspicious_count, :vt_total_engines, :vt_risk_score,
        :verdict, :verdict_reason, :risk_analysis, :first_action, :recommended_actions, :created_at,
        :mitre_tactic, :mitre_technique,
        :needs_review, :review_reasons, :time_source, :intel_status, :ai_status, :ai_cost_usd, :ai_tokens, :ai_model, :is_core_system, :is_business_disrupted,
        :ip_intel_details, :url_intel_details, :hash_intel_details, :vendor_email_sent_at, :vendor_notify_minutes
    )
    ON CONFLICT(incident_id) DO UPDATE SET
        -- ฟิลด์ที่ Analyst แก้ได้ (ดู INCIDENT_EDITABLE_FIELDS) ถ้าแก้ไว้แล้วจะคงค่าที่แก้ ไม่ถูกวิเคราะห์ซ้ำทับ
        {_keep_if_edited("event_timestamp")},      -- 👈 อัปเดตวันที่ตรวจพบจริง
        vendor_notified_at = excluded.vendor_notified_at, -- 👈 อัปเดตเวลา Vendor แจ้งเตือน
        {_keep_if_edited("policy_name")},
        {_keep_if_edited("hostname")},
        {_keep_if_edited("account_name")},
        {_keep_if_edited("vendor_severity")},
        {_keep_if_edited("log_source")},
        {_keep_if_edited("source_address")},
        {_keep_if_edited("destination_address")},
        internal_severity = excluded.internal_severity,
        verdict = excluded.verdict,
        -- Ticket ที่แนบ Raw Log แล้ว (raw_evidence) คงบทวิเคราะห์/คำแนะนำ/MITRE ที่วิเคราะห์ร่วมกับ Raw Log ไว้
        risk_analysis = CASE WHEN raw_evidence IS NOT NULL THEN risk_analysis ELSE excluded.risk_analysis END,
        mitre_tactic = CASE WHEN raw_evidence IS NOT NULL THEN mitre_tactic ELSE excluded.mitre_tactic END,
        mitre_technique = CASE WHEN raw_evidence IS NOT NULL THEN mitre_technique ELSE excluded.mitre_technique END,
        first_action = excluded.first_action,
        recommended_actions = CASE WHEN raw_evidence IS NOT NULL THEN recommended_actions ELSE excluded.recommended_actions END,
        src_abuse_score = excluded.src_abuse_score,
        src_country = excluded.src_country,
        vt_malicious_count = excluded.vt_malicious_count,
        vt_total_engines = excluded.vt_total_engines,
        ip_intel_details = excluded.ip_intel_details,
        url_intel_details = excluded.url_intel_details,
        hash_intel_details = excluded.hash_intel_details,
        -- ข้อมูลจากเมล vendor: วิเคราะห์ซ้ำจาก PDF (ไม่มีบรรทัดเมล) ไม่ลบค่าเดิม; เวลาแจ้งที่ Analyst แก้ในหน้ารายละเอียด Ticket ไม่ถูกทับ
        vendor_email_sent_at = COALESCE(excluded.vendor_email_sent_at, vendor_email_sent_at),
        vendor_notify_minutes = CASE WHEN instr(',' || COALESCE(edited_fields, '') || ',', ',vendor_notify_minutes,') > 0
                                     THEN vendor_notify_minutes ELSE COALESCE(excluded.vendor_notify_minutes, vendor_notify_minutes) END,
        -- เคสที่เคยแก้/ตรวจแล้ว: ธงปลดได้อย่างเดียว (ข้อมูลใหม่ครบแล้วธงหาย) แต่ไม่ถูกติดกลับถ้า Analyst ปลดไปแล้ว
        needs_review = CASE WHEN edited_at IS NOT NULL THEN (needs_review AND excluded.needs_review) ELSE excluded.needs_review END,
        review_reasons = CASE WHEN edited_at IS NOT NULL THEN
                                  CASE WHEN needs_review AND excluded.needs_review THEN excluded.review_reasons
                                       WHEN needs_review THEN '' ELSE review_reasons END
                              ELSE excluded.review_reasons END,
        {_keep_if_edited("time_source", "event_timestamp")},
        intel_status = excluded.intel_status,
        ai_status = excluded.ai_status,
        -- ต้นทุน AI เป็นยอดสะสมของทุกครั้งที่วิเคราะห์ (วิเคราะห์ซ้ำ = จ่ายเงินซ้ำจริง) ไม่ใช่ค่าทับ
        ai_cost_usd = COALESCE(ai_cost_usd, 0) + COALESCE(excluded.ai_cost_usd, 0),
        ai_tokens = COALESCE(ai_tokens, 0) + COALESCE(excluded.ai_tokens, 0),
        ai_model = CASE WHEN COALESCE(excluded.ai_model, '') <> '' THEN excluded.ai_model ELSE ai_model END,
        {_keep_if_edited("is_core_system", "hostname")},
        is_business_disrupted = excluded.is_business_disrupted,
        updated_at = datetime('now', 'localtime');
    """
    
    detected_time = data.get("detected_time") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    full_payload = {
        "incident_id": data.get("incident_id"),
        "event_id": data.get("event_id", "N/A"),
        "policy_name": data.get("policy_name", "Unknown Policy"),
        "vendor_severity": data.get("vendor_severity", "Medium"),
        "internal_severity": data.get("internal_severity", "Medium"),
        "event_timestamp": data.get("event_timestamp") or detected_time,
        "vendor_notified_at": data.get("vendor_notified_at") or detected_time,
        "internal_checked_at": now_str, # เวลาที่รัน Import ลงระบบจริง
        "sla_vendor_minutes": data.get("sla_vendor_minutes", 0),
        "sla_status": data.get("sla_status", "Not Calculated"),
        "log_source": data.get("log_source", "Unknown"),
        "hostname": data.get("hostname", "N/A"),
        "account_name": data.get("username", "N/A"),
        "file_path": data.get("file_path", "N/A"),
        "command_line": data.get("command_line", "N/A"),
        "source_address": data.get("source_address", ""),
        "destination_address": data.get("destination_address", ""),
        "target_url": data.get("target_url", ""),
        "url_domain": data.get("url_domain", ""),
        "file_hash_md5": data.get("file_hash_md5", ""),
        "file_hash_sha1": data.get("file_hash_sha1", ""),
        "file_hash_sha256": data.get("file_hash_sha256", ""),
        "src_abuse_score": data.get("src_abuse_score", 0),
        "src_country": data.get("src_country", "N/A"),
        "dest_abuse_score": data.get("dest_abuse_score", 0),
        "dest_country": data.get("dest_country", "N/A"),
        "vt_malicious_count": data.get("vt_malicious_count", 0),
        "vt_suspicious_count": data.get("vt_suspicious_count", 0),
        "vt_total_engines": data.get("vt_total_engines", 0),
        "vt_risk_score": data.get("vt_risk_score", "N/A"),
        "verdict": data.get("verdict", "False Positive"),
        "verdict_reason": data.get("verdict_reason", ""),
        "risk_analysis": data.get("analysis", ""),
        "first_action": data.get("action", ""),
        "recommended_actions": str(data.get("recommendations", "")),
        "created_at": now_str,
        "mitre_tactic": data.get("mitre_tactic", "Initial Access"),
        "mitre_technique": data.get("mitre_technique", "N/A"),
        "needs_review": int(bool(data.get("needs_review", 0))),
        "review_reasons": data.get("review_reasons", ""),
        "time_source": data.get("time_source", "unknown"),
        "intel_status": data.get("intel_status", "unknown"),
        "ai_status": data.get("ai_status", "unknown"),
        "ai_cost_usd": float(data.get("ai_cost_usd") or 0),
        "ai_tokens": int(data.get("ai_tokens") or 0),
        "ai_model": data.get("ai_model", "") or "",
        "is_core_system": int(bool(data.get("is_core_system", 0))),
        "is_business_disrupted": int(bool(data.get("is_business_disrupted", 0))),
        "ip_intel_details": json.dumps(data["ip_intel_details"], ensure_ascii=False) if data.get("ip_intel_details") else None,
        "url_intel_details": json.dumps(data["url_intel_details"], ensure_ascii=False) if data.get("url_intel_details") else None,
        "hash_intel_details": json.dumps(data["hash_intel_details"], ensure_ascii=False) if data.get("hash_intel_details") else None,
        "vendor_email_sent_at": data.get("vendor_email_sent_at") or None,
        "vendor_notify_minutes": data.get("vendor_notify_minutes")
    }

    try:
        cursor.execute(sql, full_payload)
        conn.commit()

        # เคสที่ Analyst เคย Override แล้ว: การวิเคราะห์ซ้ำต้องไม่ทับ severity กลับเป็นค่าของระบบ
        cursor.execute("SELECT * FROM vendor_incidents WHERE incident_id = ?;", (full_payload["incident_id"],))
        saved = cursor.fetchone()
        # (เคสที่ Analyst แก้ฟิลด์ไว้ก็ต้องคำนวณใหม่จากค่าที่แก้ เช่นกัน)
        if saved and (saved["override_verdict"] or saved["edited_fields"]):
            saved = dict(saved)
            effective = _effective_internal_severity(saved, saved["override_verdict"] or saved["verdict"])
            if effective != saved["internal_severity"]:
                cursor.execute("UPDATE vendor_incidents SET internal_severity = ? WHERE incident_id = ?;",
                               (effective, saved["incident_id"]))
                conn.commit()
    except Exception as e:
        print(f"❌ [Database Error] {e}")
        raise   # ส่ง error ต่อให้ผู้เรียกรู้ว่าบันทึกไม่สำเร็จ (เดิมกลืนไว้ ทำให้หน้าเว็บแสดงว่าสำเร็จทั้งที่ไม่ได้บันทึก)
    finally:
        conn.close()

def save_raw_evidence(incident_id: str, record: dict, ai_result: dict = None, add_reasons=None):
    """บันทึก Raw Log ที่ vendor ส่งมาภายหลัง (ไฟล์ล่าสุดทับไฟล์ก่อนหน้า) ไม่แตะ Verdict / Severity / ชื่อ Policy / สถานะ
    ai_result ที่ ai_status เป็น ok = แทนที่บทวิเคราะห์ + คำแนะนำ + MITRE (บทวิเคราะห์ก่อนแนบครั้งแรกเก็บใน analysis_before_evidence)
    AI ล้ม = คงบทวิเคราะห์เดิม แต่ยังบันทึกสรุป Raw Log; ต้นทุน AI บวกสะสมเสมอ
    add_reasons = เหตุผลติดธงรอตรวจสอบเพิ่ม (ถ้าธงถูกปลดไปแล้ว ใช้เหตุผลใหม่แทนของเก่า)
    คืนแถวที่บันทึกแล้ว (dict) หรือ None ถ้าไม่พบ Ticket"""
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM vendor_incidents WHERE incident_id = ?;", (incident_id,))
        row = cursor.fetchone()
        if not row:
            return None
        row = dict(row)
        sets = ["raw_evidence = ?", "updated_at = datetime('now', 'localtime')"]
        params = [json.dumps(record, ensure_ascii=False)]
        if ai_result:
            sets += ["ai_cost_usd = COALESCE(ai_cost_usd, 0) + ?", "ai_tokens = COALESCE(ai_tokens, 0) + ?"]
            params += [float(ai_result.get("ai_cost_usd") or 0), int(ai_result.get("ai_tokens") or 0)]
            if ai_result.get("ai_status") == "ok":
                sets += ["analysis_before_evidence = COALESCE(analysis_before_evidence, risk_analysis)",
                         "risk_analysis = ?", "recommended_actions = ?", "mitre_tactic = ?", "mitre_technique = ?", "ai_model = ?"]
                params += [ai_result.get("analysis", ""), str(ai_result.get("recommendations", "")),
                           ai_result.get("mitre_tactic") or row.get("mitre_tactic"),
                           ai_result.get("mitre_technique") or row.get("mitre_technique"), ai_result.get("ai_model") or row.get("ai_model")]
        reasons = [r for r in (add_reasons or []) if r]
        if reasons:
            old = [r.strip() for r in str(row.get("review_reasons") or "").split(" | ") if r.strip()] if row.get("needs_review") else []
            merged = old + [r for r in reasons if r not in old]
            sets += ["needs_review = 1", "review_reasons = ?"]
            params.append(" | ".join(merged))
        cursor.execute(f"UPDATE vendor_incidents SET {', '.join(sets)} WHERE incident_id = ?;", params + [incident_id])
        conn.commit()
        cursor.execute("SELECT * FROM vendor_incidents WHERE incident_id = ?;", (incident_id,))
        saved = cursor.fetchone()
        return dict(saved) if saved else None
    finally:
        conn.close()


def update_verdict_override(incident_id: str, new_verdict: str, remark_category: str, remark_detail: str,
                            service_impact: str = None):
    """
    บันทึกคำตัดสินของ Analyst + ผลกระทบต่อบริการ แล้วคำนวณ Internal Severity ใหม่ตามระเบียบบริษัท
    คืนค่า dict ที่มี internal_severity / previous_internal_severity / service_impact หรือ None ถ้าไม่พบเคส
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM vendor_incidents WHERE incident_id = ?;", (incident_id,))
        row = cursor.fetchone()
        if not row:
            return None
        row = dict(row)

        # ผลกระทบต่อบริการมีความหมายเฉพาะเคสที่เป็น True Positive
        impact = service_impact if new_verdict == "True Positive" else None
        row["service_impact"] = impact

        new_severity = _effective_internal_severity(row, new_verdict)
        # เก็บ severity ที่ระบบคำนวณไว้ก่อน Override ครั้งแรก เพื่อใช้ตรวจสอบย้อนหลัง
        before = row.get("severity_before_override") or row.get("internal_severity")

        cursor.execute(
            """UPDATE vendor_incidents
               SET override_verdict = ?, remark_category = ?, remark_detail = ?,
                   internal_severity = ?, severity_before_override = ?, service_impact = ?, updated_at = ?
               WHERE incident_id = ?;""",
            (new_verdict, remark_category, remark_detail, new_severity, before, impact,
             datetime.now().strftime("%Y-%m-%d %H:%M:%S"), incident_id)
        )
        conn.commit()
        return {"internal_severity": new_severity,
                "previous_internal_severity": row.get("internal_severity"),
                "service_impact": impact}
    finally:
        conn.close()

CASE_STATUSES = ("pending", "in_progress", "closed")
CASE_TEAMS = ("Security", "Infra", "Security / Infra", "Security / Support")
STATUS_KEEP = "keep"  # ใช้กับตั้งหลาย Ticket เท่านั้น = คงสถานะเดิมของแต่ละ Ticket

def _norm_dt(value):
    """รับ 'YYYY-MM-DD HH:MM[:SS]' (หรือมี T คั่น) คืน 'YYYY-MM-DD HH:MM:SS' / None ถ้าว่าง / ValueError ถ้าผิดรูปแบบ"""
    if value is None or not str(value).strip():
        return None
    s = str(value).strip().replace("T", " ")
    if len(s) == 16:
        s += ":00"
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S")

def update_case_status(incident_id: str, status: str, assigned_team: str = None,
                       acknowledged_at: str = None, resolved_at: str = None):
    """
    ตั้งสถานะเคส + ทีมที่รับเรื่อง + เวลารับทราบ/ปิดงาน
    - pending: ล้างเวลารับทราบและเวลาปิด
    - in_progress: เวลารับทราบ = ค่าที่ส่งมา, หรือค่าเดิม, หรือเวลาปัจจุบัน (SLA นับตั้งแต่รับทราบ)
    - closed: เหมือน in_progress และตั้งเวลาปิดด้วย
    คืน dict หรือ None ถ้าไม่พบเคส / ValueError ถ้าข้อมูลไม่ถูกต้อง
    """
    if status not in CASE_STATUSES:
        raise ValueError("invalid status")
    if assigned_team and assigned_team not in CASE_TEAMS:
        raise ValueError("invalid assigned_team")
    ack_in, res_in = _norm_dt(acknowledged_at), _norm_dt(resolved_at)

    conn = get_connection()
    try:
        result = _apply_case_status(conn, incident_id, status, assigned_team, False, ack_in, res_in)
        conn.commit()
        return result
    finally:
        conn.close()

def _apply_case_status(conn, incident_id, status, assigned_team, keep_team, ack_in, res_in):
    """ตรรกะตั้งสถานะของ 1 เคส (ใช้ร่วมกันทั้งตั้งทีละเคสและทีละหลายเคส) ยังไม่ commit คืน None ถ้าไม่พบเคส"""
    row = conn.execute(
        "SELECT status, assigned_team, acknowledged_at, resolved_at FROM vendor_incidents WHERE incident_id = ?;",
        (incident_id,)).fetchone()
    if not row:
        return None
    if status == STATUS_KEEP:
        # ไม่เปลี่ยนสถานะ/เวลา เปลี่ยนเฉพาะทีม (ถ้าเลือก)
        team = row["assigned_team"] if keep_team else (assigned_team or None)
        conn.execute("UPDATE vendor_incidents SET assigned_team = ? WHERE incident_id = ?;", (team, incident_id))
        return {"incident_id": incident_id, "status": row["status"], "assigned_team": team,
                "acknowledged_at": row["acknowledged_at"], "resolved_at": row["resolved_at"]}
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    team = row["assigned_team"] if keep_team else (assigned_team or None)
    if status == "pending":
        ack, res = None, None
    else:
        ack = ack_in or row["acknowledged_at"] or now
        res = (res_in or row["resolved_at"] or now) if status == "closed" else None
        if res and res < ack:
            raise ValueError("resolved_at must not be earlier than acknowledged_at")
    conn.execute(
        "UPDATE vendor_incidents SET status = ?, assigned_team = ?, acknowledged_at = ?, resolved_at = ? WHERE incident_id = ?;",
        (status, team, ack, res, incident_id))
    return {"incident_id": incident_id, "status": status, "assigned_team": team,
            "acknowledged_at": ack, "resolved_at": res}

def update_case_status_bulk(incident_ids, status: str, assigned_team: str = None, keep_team: bool = False,
                            acknowledged_at: str = None, resolved_at: str = None):
    """
    ตั้งสถานะหลายเคสพร้อมกัน แบบ "ทั้งหมดหรือไม่เลย" (ถ้าเคสใดผิดกติกา จะไม่แก้เคสไหนเลย)
    keep_team=True = ไม่เปลี่ยนทีมของแต่ละเคส  เวลาที่เว้นว่าง = คงค่าเดิมของแต่ละเคส หรือใช้เวลาปัจจุบันถ้ายังไม่มี
    คืน {"updated": [dict ของแต่ละเคส], "missing": [incident_id ที่ไม่พบ]}
    """
    if status not in CASE_STATUSES and status != STATUS_KEEP:
        raise ValueError("invalid status")
    if status == STATUS_KEEP and keep_team:
        raise ValueError("nothing to change (status and team are both kept)")
    if not keep_team and assigned_team and assigned_team not in CASE_TEAMS:
        raise ValueError("invalid assigned_team")
    ack_in, res_in = _norm_dt(acknowledged_at), _norm_dt(resolved_at)
    ids = list(dict.fromkeys(incident_ids))  # ตัดรหัสซ้ำ คงลำดับเดิม

    conn = get_connection()
    try:
        updated, missing = [], []
        for inc in ids:
            try:
                result = _apply_case_status(conn, inc, status, assigned_team, keep_team, ack_in, res_in)
            except ValueError as e:
                raise ValueError(f"{inc}: {e}")
            if result is None:
                missing.append(inc)
            else:
                updated.append(result)
        conn.commit()
        return {"updated": updated, "missing": missing}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def mark_reviewed_bulk(incident_ids, reviewer: str):
    """
    ปลดธงรอตรวจสอบหลายเคสพร้อมกัน แบบ "ทั้งหมดหรือไม่เลย" จดผู้ตรวจ/เวลา (reviewed_by / reviewed_at)
    เก็บ review_reasons เดิมไว้เป็นหลักฐาน และตั้ง edited_at เหมือนการปลดธงทีละเคส ทำให้นำเข้า/วิเคราะห์ซ้ำไม่ติดธงกลับ
    คืน {"updated": [...], "already": [รหัสที่ไม่ติดธงอยู่แล้ว], "missing": [...]}
    """
    ids = list(dict.fromkeys(incident_ids))
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        updated, already, missing = [], [], []
        for inc in ids:
            row = conn.execute("SELECT needs_review FROM vendor_incidents WHERE incident_id = ?;", (inc,)).fetchone()
            if row is None:
                missing.append(inc)
            elif not row["needs_review"]:
                already.append(inc)
            else:
                conn.execute("UPDATE vendor_incidents SET needs_review = 0, reviewed_by = ?, reviewed_at = ?, edited_at = ? "
                             "WHERE incident_id = ?;", (reviewer, now, now, inc))
                updated.append({"incident_id": inc, "needs_review": 0, "reviewed_by": reviewer,
                                "reviewed_at": now, "edited_at": now})
        conn.commit()
        return {"updated": updated, "already": already, "missing": missing}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

INCIDENT_EDITABLE_FIELDS = ("policy_name", "vendor_severity", "event_timestamp", "hostname", "account_name",
                            "log_source", "source_address", "destination_address", "vendor_notify_minutes")
VENDOR_SEVERITIES = ("Critical", "High", "Medium", "Low")

def update_incident_details(incident_id: str, changes: dict, mark_reviewed: bool = False):
    """
    Analyst แก้รายละเอียดเคส (เช่นเติมข้อมูลที่ขาดจากอีเมลของ vendor) บันทึกทับค่าเดิม
    - จดฟิลด์ที่แก้ไว้ใน edited_fields และเก็บค่าเดิมครั้งแรกใน original_values (การวิเคราะห์/นำเข้าซ้ำจะไม่ทับฟิลด์เหล่านี้)
    - แก้ vendor_severity หรือ hostname -> คำนวณ internal_severity ใหม่ตามระเบียบ (ใช้คำตัดสินที่ Analyst Override ถ้ามี)
    - mark_reviewed=True -> ปลดธงรอตรวจสอบ
    คืน dict ของทั้งแถวหลังแก้ / None ถ้าไม่พบเคส / ValueError ถ้าข้อมูลไม่ถูกต้อง
    """
    clean = {}
    for key, val in (changes or {}).items():
        if key not in INCIDENT_EDITABLE_FIELDS or val is None:
            continue
        if key == "vendor_notify_minutes":   # ข้อความเวลา -> นาที (int) ว่าง = ล้างค่า (None); รูปแบบผิด = ValueError ข้อความไทย
            clean[key] = parse_duration_text(val)
            continue
        val = str(val).strip()
        if len(val) > 500:
            raise ValueError(f"{key} is too long (max 500 characters)")
        if key == "vendor_severity":
            val = val.capitalize()
            if val not in VENDOR_SEVERITIES:
                raise ValueError("invalid vendor_severity")
        elif key == "event_timestamp":
            val = _norm_dt(val)
            if not val:
                raise ValueError("event_timestamp must not be empty")
        elif key == "policy_name":
            if not val:
                raise ValueError("policy_name must not be empty")
        elif key == "hostname":
            val = val or "UNKNOWN"
        elif key == "account_name":
            val = val or "N/A"
        clean[key] = val

    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM vendor_incidents WHERE incident_id = ?;", (incident_id,)).fetchone()
        if not row:
            return None
        row = dict(row)

        edited = [f for f in (row.get("edited_fields") or "").split(",") if f]
        try:
            original = json.loads(row.get("original_values") or "{}")
        except ValueError:
            original = {}

        changed = []
        for key, val in clean.items():
            if (row.get(key) == val) if key == "vendor_notify_minutes" else ((row.get(key) or "") == val):
                continue
            if key not in edited:
                edited.append(key)
                original[key] = row.get(key)
            row[key] = val
            changed.append(key)

        if not changed and not mark_reviewed:
            return row  # ไม่มีอะไรเปลี่ยน

        if "hostname" in changed:
            row["is_core_system"] = int(bool(is_core_asset(row["hostname"])))
        if "event_timestamp" in changed:
            row["time_source"] = "manual"
        if "vendor_severity" in changed or "hostname" in changed:
            row["internal_severity"] = _effective_internal_severity(
                row, row.get("override_verdict") or row.get("verdict") or "False Positive")
        if mark_reviewed:
            row["needs_review"] = 0
        row["edited_fields"] = ",".join(edited)
        row["original_values"] = json.dumps(original, ensure_ascii=False)
        row["edited_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cols = list(INCIDENT_EDITABLE_FIELDS) + ["internal_severity", "is_core_system", "time_source",
                                                 "needs_review", "edited_fields", "original_values", "edited_at"]
        conn.execute(
            f"UPDATE vendor_incidents SET {', '.join(c + ' = ?' for c in cols)} WHERE incident_id = ?;",
            [row.get(c) for c in cols] + [incident_id])
        conn.commit()
        return row
    finally:
        conn.close()

def get_vendor_notify_minutes(incident_ids) -> dict:
    """{incident_id: vendor_notify_minutes} เฉพาะ Ticket ที่มีใน DB (ไม่มีค่า = None) ใช้ตอนนำเข้าเวลาแจ้งของ vendor"""
    ids = list(dict.fromkeys(incident_ids or []))
    out = {}
    conn = get_connection()
    try:
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            for r in conn.execute(
                    f"SELECT incident_id, vendor_notify_minutes FROM vendor_incidents WHERE incident_id IN ({','.join('?' * len(chunk))});",
                    chunk):
                out[r["incident_id"]] = r["vendor_notify_minutes"]
        return out
    finally:
        conn.close()

def set_vendor_notify_bulk(updates: dict) -> int:
    """บันทึกเวลาแจ้งของ vendor หลาย Ticket ในครั้งเดียว (ทั้งหมดหรือไม่เลย) คืนจำนวนแถวที่แก้
    ไม่จดเป็น edited_fields (ค่ามาจากไฟล์ของ vendor ไม่ใช่ Analyst แก้เอง) ใครนำเข้าดูได้จาก audit_log"""
    conn = get_connection()
    try:
        n = 0
        for iid, minutes in (updates or {}).items():
            n += conn.execute("UPDATE vendor_incidents SET vendor_notify_minutes = ? WHERE incident_id = ?;",
                              (int(minutes), iid)).rowcount
        conn.commit()
        return n
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def get_policy_descriptions() -> dict:
    """คำอธิบายเหตุการณ์ที่ Analyst แก้เอง: policy_key -> {policy_name, description, description_en, updated_at}"""
    conn = get_connection()
    try:
        return {r["policy_key"]: dict(r) for r in conn.execute(
            "SELECT policy_key, policy_name, description, description_en, updated_at FROM policy_descriptions;")}
    finally:
        conn.close()

# บันทึกคำอธิบายเหตุการณ์ที่ Analyst แก้ (ทับค่าเริ่มต้นจากไฟล์ JSON) description_en = None คือยังไม่มีภาษาอังกฤษ
def save_policy_description(policy_key: str, policy_name: str, description: str, description_en=None):
    conn = get_connection()
    try:
        conn.execute(
            """INSERT INTO policy_descriptions (policy_key, policy_name, description, description_en, updated_at) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(policy_key) DO UPDATE SET policy_name = excluded.policy_name,
                   description = excluded.description, description_en = excluded.description_en, updated_at = excluded.updated_at;""",
            (policy_key, policy_name, description, description_en, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    finally:
        conn.close()

# ลบคำอธิบายที่แก้ไว้ เพื่อกลับไปใช้ค่าเริ่มต้น
def delete_policy_description(policy_key: str):
    conn = get_connection()
    try:
        conn.execute("DELETE FROM policy_descriptions WHERE policy_key = ?;", (policy_key,))
        conn.commit()
    finally:
        conn.close()

DASH_CARD_COLORS = ("amber", "red", "sky", "emerald", "white")

def _dash_key(start, end) -> str:
    """รหัสช่วงเวลาของ Dashboard: ValueError ถ้าวันที่ไม่ใช่ YYYY-MM-DD"""
    parts = []
    for v in (start, end):
        v = (v or "").strip()
        if v:
            datetime.strptime(v, "%Y-%m-%d")
        parts.append(v)
    return "|".join(parts)

# ดึงข้อความ Dashboard ที่แก้ไว้ของช่วงวันที่นั้น
def get_dashboard_notes(start=None, end=None) -> dict:
    key = _dash_key(start, end)
    conn = get_connection()
    try:
        row = conn.execute("SELECT summary_text, cards_json, updated_at FROM dashboard_notes WHERE period_key = ?;",
                           (key,)).fetchone()
    finally:
        conn.close()
    cards = None
    if row and row["cards_json"] is not None:
        try:
            cards = json.loads(row["cards_json"])
        except ValueError:
            cards = None
    return {"period_key": key,
            "summary_text": row["summary_text"] if row else None,
            "cards": cards,
            "updated_at": row["updated_at"] if row else None}

def save_dashboard_notes(start, end, summary_text, cards) -> dict:
    """
    บันทึกข้อความ Dashboard ของช่วงเวลานั้น  summary_text ว่าง/None = กลับไปใช้ข้อความอัตโนมัติ  cards None = ใช้การ์ดอัตโนมัติ
    ถ้าทั้งสองเป็น None จะลบแถวของช่วงเวลานั้นทิ้ง  ValueError ถ้าข้อมูลไม่ถูกต้อง
    """
    key = _dash_key(start, end)
    summary = (summary_text or "").strip() or None
    if summary and len(summary) > 3000:
        raise ValueError("summary_text is too long (max 3000 characters)")

    clean_cards = None
    if cards is not None:
        if len(cards) > 10:
            raise ValueError("too many cards (max 10)")
        clean_cards = []
        for c in cards:
            title = str(c.get("title") or "").strip()
            text = str(c.get("text") or "").strip()
            color = c.get("color") or "sky"
            if not title:
                raise ValueError("card title must not be empty")
            if len(title) > 100 or len(text) > 1000:
                raise ValueError("card title/text is too long (max 100 / 1000 characters)")
            if color not in DASH_CARD_COLORS:
                raise ValueError("invalid card color")
            clean_cards.append({"title": title, "text": text, "color": color})

    conn = get_connection()
    try:
        if summary is None and clean_cards is None:
            conn.execute("DELETE FROM dashboard_notes WHERE period_key = ?;", (key,))
        else:
            conn.execute(
                """INSERT INTO dashboard_notes (period_key, summary_text, cards_json, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(period_key) DO UPDATE SET summary_text = excluded.summary_text,
                       cards_json = excluded.cards_json, updated_at = excluded.updated_at;""",
                (key, summary, json.dumps(clean_cards, ensure_ascii=False) if clean_cards is not None else None,
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    finally:
        conn.close()
    return get_dashboard_notes(start, end)

# ดึง Ticket เดียวตามรหัส (ไม่พบคืน None)
def get_incident_by_id(incident_id: str):
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM vendor_incidents WHERE incident_id = ?;", (incident_id,)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None

def get_incidents_by_ids(incident_ids):
    """ดึงหลายเคสตามรายการรหัส คืนตามลำดับที่ส่งมา (ข้ามรหัสที่ไม่พบ ตัดรหัสซ้ำ)"""
    ids = list(dict.fromkeys(str(i) for i in incident_ids))
    found = {}
    conn = get_connection()
    try:
        for start in range(0, len(ids), 500):   # SQLite จำกัดจำนวนตัวแปรต่อคำสั่ง
            chunk = ids[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for row in conn.execute(f"SELECT * FROM vendor_incidents WHERE incident_id IN ({marks});", chunk):
                found[row["incident_id"]] = dict(row)
    finally:
        conn.close()
    return [found[i] for i in ids if i in found]

# นับจำนวน Ticket ทั้งหมดใน DB
def count_incidents() -> int:
    conn = get_connection()
    try:
        return conn.execute("SELECT COUNT(*) FROM vendor_incidents;").fetchone()[0]
    finally:
        conn.close()

# ข้อความยาวที่ตารางประวัติ / Dashboard / Executive ไม่ได้ใช้ ตัดออกในโหมด compact ให้ข้อมูลเล็กลง (ไปดึงเต็มทีละเคสตอนเปิดรายละเอียด)
HEAVY_COLUMNS = ("risk_analysis", "recommended_actions", "original_values", "first_action", "verdict_reason",
                 "raw_evidence", "analysis_before_evidence")

def get_all_incidents(compact: bool = False, limit: int = None, offset: int = 0):
    """รายการเคสเรียงตามเลข Incident ID จากมากไปน้อย (เลขมีศูนย์นำหน้าความยาวเท่ากัน เรียงตามตัวอักษรได้ ไม่สนลำดับที่เพิ่มเข้า DB)
    compact=True ตัดคอลัมน์ข้อความยาว (HEAVY_COLUMNS); limit/offset = ดึงเป็นช่วง (None = ทั้งหมด)"""
    conn = get_connection()
    cursor = conn.cursor()
    try:
        if compact:
            all_cols = [r[1] for r in conn.execute("PRAGMA table_info(vendor_incidents);")]
            select = ", ".join(c for c in all_cols if c not in HEAVY_COLUMNS)
        else:
            select = "*"
        sql = f"SELECT {select} FROM vendor_incidents ORDER BY incident_id DESC"
        params = []
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params = [int(limit), max(0, int(offset or 0))]
        cursor.execute(sql + ";", params)
        results = [dict(row) for row in cursor.fetchall()]
        return results
    except Exception as e:
        print(f"❌ [Database Error in get_all_incidents]: {e}")
        return []
    finally:
        conn.close()

def get_exec_notes(month: str) -> dict:
    """ข้อความสรุปของเดือน (YYYY-MM) ถ้ายังไม่เคยบันทึกคืนค่าว่าง"""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT month, highlights, keynote, highlights_en, keynote_en, updated_at FROM exec_monthly_notes WHERE month = ?;", (month,)
        ).fetchone()
    finally:
        conn.close()
    keys = ("month", "highlights", "keynote", "highlights_en", "keynote_en", "updated_at")
    if row:
        return {k: (row[k] or "") for k in keys}
    return {k: (month if k == "month" else "") for k in keys}

# บันทึกข้อความ "ผลเดือน" ของ Executive Report (ภาษาอังกฤษว่าง = ยังไม่มี หน้าเว็บแสดงภาษาไทยแทน)
def save_exec_notes(month: str, highlights: str, keynote: str, highlights_en: str = "", keynote_en: str = "") -> dict:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO exec_monthly_notes (month, highlights, keynote, highlights_en, keynote_en, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(month) DO UPDATE SET
                highlights = excluded.highlights,
                keynote = excluded.keynote,
                highlights_en = excluded.highlights_en,
                keynote_en = excluded.keynote_en,
                updated_at = excluded.updated_at;
            """,
            (month, highlights, keynote, highlights_en, keynote_en, now),
        )
        conn.commit()
    finally:
        conn.close()
    return {"month": month, "highlights": highlights, "keynote": keynote,
            "highlights_en": highlights_en, "keynote_en": keynote_en, "updated_at": now}