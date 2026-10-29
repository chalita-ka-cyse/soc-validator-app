"""สร้างข้อมูลจำลองลง DB ที่ตัวโปรแกรมใช้ (ล้างข้อมูลเดิมก่อน)

รันจากโฟลเดอร์โปรเจกต์: python -m backend.seed_data
"""
import random  # สุ่มค่า
from datetime import datetime, timedelta  # วันที่และเวลา

from backend.db_manager import DB_NAME, init_db, get_connection
from backend.internal_policy import determine_internal_severity, is_core_asset

HOSTNAMES = ["ruchira_ch.dtgsiam.local", "SVR-Robot.dtgsiam.local", "UAT-SOC.dtgsiam.local", "svr-dbsp.dtgsiam.local", "workstation-01.dtgsiam.local"]
USERS = ["GUNYARNUT_DU", "VACHIRAPHUN_RU", "SVR-ROBOT", "RPA_SHAREDSERVICE", "SP_FARM", "CLOUDBASE-INIT"]

# mapping policy กับ MITRE ATT&CK ชัดเจน (ครบ 10 Tactics)
POLICY_MITRE_MAP = {
    "ESET Inspect Alert with Severity Score": ("Defense Evasion", "T1218 - System Binary Proxy Execution"),
    "Use of credential dumpers": ("Credential Access", "T1003 - OS Credential Dumping"),
    "User Account Disabled": ("Persistence", "T1098 - Account Manipulation"),
    "Suspicious PowerShell Execution": ("Execution", "T1059.001 - PowerShell"),
    "Brute Force Login Attempt": ("Credential Access", "T1110 - Brute Force"),
    "Unauthorized Administrative Access": ("Privilege Escalation", "T1068 - Exploitation for Privilege Escalation"),
    "Phishing Attachment Detected": ("Initial Access", "T1566.001 - Spearphishing Attachment"),
    "Internal Reconnaissance Scanning": ("Discovery", "T1046 - Network Service Discovery"),
    "Suspicious Remote File Copy": ("Lateral Movement", "T1570 - Lateral Tool Transfer"),
    "DNS Tunneling / Data Exfiltration": ("Exfiltration", "T1048 - Exfiltration Over Alternative Protocol"),
    "Command and Control Channel Active": ("Command and Control", "T1071 - Application Layer Protocol")
}

POLICIES = list(POLICY_MITRE_MAP.keys())
SEVERITIES = ["Low", "Medium", "High", "Critical"]
VERDICTS = ["False Positive", "True Positive"]
LOG_SOURCES = ["DTGO_ESETANTIVIRUS", "DTGO_WINDOWS", "DTGO_FIREWALL"]
SERVICE_IMPACTS = ["individual", "degraded", "partial_outage", "total_outage"]

INSERT_SQL = """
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
    needs_review, review_reasons, time_source, intel_status, ai_status,
    is_core_system, is_business_disrupted, service_impact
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
    :needs_review, :review_reasons, :time_source, :intel_status, :ai_status,
    :is_core_system, :is_business_disrupted, :service_impact
);
"""

# สร้าง Ticket ตัวอย่างสุ่มลง DB (ใช้ทดลอง ห้ามรันกับ DB จริง)
def generate_mock_incidents(count=150):
    init_db()  # กันกรณีไฟล์ DB ยังไม่มีตาราง / ยังไม่มีคอลัมน์ใหม่
    conn = get_connection()
    cursor = conn.cursor()

    # ล้างข้อมูลเก่า
    cursor.execute("DELETE FROM vendor_incidents;")
    print(f"🧹 Cleared old DB data. Generating {count} mock incidents with MITRE ATT&CK...")

    start_date = datetime(2026, 9, 1)

    for i in range(1, count + 1):
        inc_id = f"DTGO-INC-{i:06d}"

        random_days = random.randint(0, 27)
        random_hours = random.randint(0, 23)
        random_minutes = random.randint(0, 59)
        event_dt = start_date + timedelta(days=random_days, hours=random_hours, minutes=random_minutes)

        event_timestamp = event_dt.strftime("%Y-%m-%d %H:%M:%S")
        vendor_notified_at = (event_dt + timedelta(minutes=random.randint(1, 10))).strftime("%Y-%m-%d %H:%M:%S")
        internal_checked_at = (event_dt + timedelta(minutes=random.randint(11, 30))).strftime("%Y-%m-%d %H:%M:%S")

        vendor_sev = random.choices(SEVERITIES, weights=[50, 35, 12, 3])[0]
        verdict = random.choices(VERDICTS, weights=[85, 15])[0]
        hostname = random.choice(HOSTNAMES)
        is_core = is_core_asset(hostname)

        # เฉพาะ True Positive ส่วนหนึ่งที่ Analyst "ยืนยันผลกระทบแล้ว" ที่เหลือเป็น NULL (ยังไม่ยืนยัน)
        service_impact = None
        if verdict == "True Positive" and random.random() < 0.5:
            service_impact = random.choice(SERVICE_IMPACTS)

        internal_sev = determine_internal_severity(vendor_sev, verdict, is_core, service_impact)

        policy = random.choice(POLICIES)
        tactic, technique = POLICY_MITRE_MAP[policy]

        payload = {
            "incident_id": inc_id, "event_id": f"EVT-{random.randint(1000, 9999)}",
            "policy_name": policy, "vendor_severity": vendor_sev, "internal_severity": internal_sev,
            "event_timestamp": event_timestamp, "vendor_notified_at": vendor_notified_at,
            "internal_checked_at": internal_checked_at, "sla_vendor_minutes": 5, "sla_status": "Met SLA",
            "log_source": random.choice(LOG_SOURCES), "hostname": hostname,
            "account_name": random.choice(USERS), "file_path": "N/A", "command_line": "N/A",
            "source_address": f"10.10.{random.randint(1,250)}.{random.randint(1,250)}",
            "destination_address": "-", "target_url": "N/A", "url_domain": "N/A",
            "file_hash_md5": "", "file_hash_sha1": "", "file_hash_sha256": "",
            "src_abuse_score": 0, "src_country": "Thailand", "dest_abuse_score": 0, "dest_country": "Unknown",
            "vt_malicious_count": 0, "vt_suspicious_count": 0, "vt_total_engines": 0, "vt_risk_score": "Clean",
            "verdict": verdict, "verdict_reason": "Automated Rules Match",
            "risk_analysis": "Mock risk analysis summary text...",
            "first_action": "Logged & Closed", "recommended_actions": "1. Baseline behavior check",
            "created_at": internal_checked_at,
            "mitre_tactic": tactic, "mitre_technique": technique,
            "needs_review": 0, "review_reasons": "", "time_source": "log",
            "intel_status": "ok", "ai_status": "mock",
            "is_core_system": int(is_core),
            "is_business_disrupted": 0,  # คอลัมน์เดิม ไม่ใช้แล้ว
            "service_impact": service_impact,
        }

        cursor.execute(INSERT_SQL, payload)

    conn.commit()
    conn.close()
    print(f"✅ Successfully inserted {count} records into '{DB_NAME}'!")

if __name__ == "__main__":
    generate_mock_incidents(150)
