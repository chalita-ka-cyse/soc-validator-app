"""
ส่งออก Ticket เป็นไฟล์ Excel (.xlsx) สำหรับหน้า Incident History
- ใช้ openpyxl (import ตอนเรียกใช้ ถ้ายังไม่ได้ติดตั้งแอปส่วนอื่นยังทำงานได้)
- ข้อความจาก log/vendor เขียนเป็นสตริงล้วน กัน Excel ตีความข้อความที่ขึ้นต้นด้วย = เป็นสูตร
"""
import io  # จัดการข้อมูลในหน่วยความจำแบบไฟล์
from datetime import datetime  # วันที่และเวลา

STATUS_TH = {"pending": "รอดำเนินการ", "in_progress": "กำลังดำเนินการ", "closed": "ปิดแล้ว"}
MAX_CELL_CHARS = 32000   # Excel รับข้อความได้ไม่เกิน 32,767 ตัวอักษรต่อเซลล์


def _dt(value):
    """'YYYY-MM-DD HH:MM:SS' -> datetime จริง (เรียง/กรอง/Pivot ใน Excel ได้) ถ้าอ่านไม่ได้คงข้อความเดิม"""
    if not value:
        return None
    try:
        return datetime.strptime(str(value).strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return str(value)


def _intel(row, key):
    """ค่า Threat Intel ใส่เฉพาะ Ticket ที่ตรวจสำเร็จ (ไม่ใส่ 0 ที่อาจทำให้เข้าใจผิดว่าสะอาด)"""
    return row.get(key) if row.get("intel_status") in ("ok", "partial") else None


# (หัวคอลัมน์, ฟังก์ชันดึงค่า, ความกว้าง, ขึ้นบรรทัดใหม่ในเซลล์)
COLUMNS = [
    ("Incident ID", lambda r: r.get("incident_id"), 18, False),
    ("Detected Time", lambda r: _dt(r.get("event_timestamp") or r.get("created_at")), 20, False),
    ("Incident Name", lambda r: r.get("policy_name"), 46, True),
    ("Vendor Severity", lambda r: r.get("vendor_severity"), 14, False),
    ("Internal Severity", lambda r: r.get("internal_severity"), 16, False),
    ("Hostname", lambda r: r.get("hostname"), 28, True),
    ("Username", lambda r: r.get("account_name"), 22, False),
    ("Log Source", lambda r: r.get("log_source"), 16, False),
    ("Source IP", lambda r: r.get("source_address"), 20, True),
    ("Destination IP", lambda r: r.get("destination_address"), 20, True),
    ("Verdict (Final)", lambda r: r.get("override_verdict") or r.get("verdict"), 16, False),
    ("Verdict (System)", lambda r: r.get("verdict"), 16, False),
    ("Analyst Override", lambda r: r.get("override_verdict"), 16, False),
    ("Override Category", lambda r: r.get("remark_category"), 24, True),
    ("Override Remark", lambda r: r.get("remark_detail"), 30, True),
    ("Service Impact", lambda r: r.get("service_impact"), 16, False),
    ("Status", lambda r: STATUS_TH.get(r.get("status") or "pending", r.get("status")), 16, False),
    ("Team", lambda r: r.get("assigned_team"), 16, False),
    ("Acknowledged At", lambda r: _dt(r.get("acknowledged_at")), 20, False),
    ("Resolved At", lambda r: _dt(r.get("resolved_at")), 20, False),
    ("Vendor SLA (min)", lambda r: r.get("sla_vendor_minutes") or None, 14, False),
    ("Needs Review", lambda r: "ใช่" if r.get("needs_review") else "ไม่", 13, False),
    ("Review Reasons", lambda r: r.get("review_reasons"), 40, True),
    ("MITRE Tactic", lambda r: r.get("mitre_tactic"), 20, False),
    ("MITRE Technique", lambda r: r.get("mitre_technique"), 34, True),
    ("AbuseIPDB Score (%)", lambda r: _intel(r, "src_abuse_score"), 14, False),
    ("Country", lambda r: _intel(r, "src_country"), 16, False),
    ("VirusTotal Malicious", lambda r: _intel(r, "vt_malicious_count"), 14, False),
    ("VirusTotal Engines", lambda r: _intel(r, "vt_total_engines"), 14, False),
    ("Edited Fields", lambda r: r.get("edited_fields"), 24, True),
    ("AI Analysis", lambda r: r.get("risk_analysis"), 70, True),
]


def _put(ws, row, col, value):
    """เขียนค่าลงเซลล์: สตริงถูกบังคับเป็นข้อความล้วน (ไม่ถูกตีความเป็นสูตร)"""
    cell = ws.cell(row=row, column=col)
    if isinstance(value, str):
        cell.value = value[:MAX_CELL_CHARS]
        cell.data_type = "s"
    else:
        cell.value = value
    return cell


def build_incidents_workbook(rows, filters_text=""):
    """สร้างไฟล์ Excel จากรายการ Ticket (dict) คืนค่าเป็น bytes"""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Incidents"

    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1E3A5F")
    for c, (title, _, width, _) in enumerate(COLUMNS, start=1):
        cell = _put(ws, 1, c, title)
        cell.font, cell.fill = head_font, head_fill
        cell.alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(c)].width = width

    for r, row in enumerate(rows, start=2):
        for c, (_, getter, _, wrap) in enumerate(COLUMNS, start=1):
            cell = _put(ws, r, c, getter(row))
            cell.alignment = Alignment(vertical="top", wrap_text=wrap)
            if isinstance(cell.value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm:ss"

    ws.freeze_panes = "B2"   # ตรึงแถวหัวตารางและคอลัมน์ Incident ID
    ws.auto_filter.ref = f"A1:{get_column_letter(len(COLUMNS))}{max(len(rows) + 1, 2)}"

    info = wb.create_sheet("Export Info")
    info.column_dimensions["A"].width = 22
    info.column_dimensions["B"].width = 100
    for i, (k, v) in enumerate([
        ("Exported at", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("จำนวน Ticket", len(rows)),
        ("ตัวกรองที่ใช้ตอนส่งออก", filters_text or "ไม่มี (ทั้งหมด)"),
        ("หมายเหตุ", "ข้อมูลความลับของ SOC (Confidential) ห้ามเผยแพร่ภายนอกองค์กร"),
    ], start=1):
        _put(info, i, 1, k).font = Font(bold=True)
        _put(info, i, 2, v)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# =====================================================================
# Incident Triage Summary: Ticket ที่ยังไม่ปิด (รอดำเนินการ / กำลังดำเนินการ) แยกกลุ่มสำหรับ Recheck
# โครงสร้างตามไฟล์ตัวอย่างที่เจ้าของใช้ (Summary / TP_Ready_to_Close / Block IP / FP_Ready_to_Close / Needs_Review)
# Close Action และคำแนะนำมาจากกฎด้านล่าง ไม่ใช้ AI ผู้ตรวจต้องยืนยันก่อนปิด Ticket จริง
# =====================================================================
OPEN_STATUSES = ("pending", "in_progress")   # status ว่าง = pending
BACKLOG_DAYS = 7          # อายุ Ticket (นับจากเวลาเกิดเหตุ) เกินกี่วันนับเป็น "Ticket ค้างเก่า"
BLOCK_IP_MIN_SCORE = 75   # ต้องตรงกับ log_parser.INTEL_TP_ABUSE_SCORE (smoke test เช็กให้)
# ต้องตรงกับ REVIEW_RISK_PATTERNS / REVIEW_AI_PATTERNS ใน frontend/js/history.js (smoke test เช็กให้)
REVIEW_RISK_PATTERNS = ("Threat Intel พบ IP", "Threat Intel พบ URL", "Threat Intel พบ hash", "Domain Controller", "Vendor ประเมิน", "ขัดกับผลตัดสิน", "คำสั่งถึง AI")
REVIEW_AI_PATTERNS = ("AI วิเคราะห์ไม่สำเร็จ", "ข้ามการเรียก AI")
REVIEW_KIND_TH = {"risk": "ความเสี่ยง", "data": "ข้อมูลไม่ครบ", "excel": "นำเข้าจาก Excel", "ai": "AI ล้มเหลว"}
CLOSE_TP = "ปิด Ticket - True Positive"
CLOSE_FP = "ปิด Ticket - False Positive"
CLOSE_REVIEW = "ตรวจสอบก่อนปิด"

TRIAGE_HEAD = {"tp": "243B53", "fp": "2D5A4B", "review": "7C3F2C", "ip": "243B53", "info": "E6EEF5", "zebra": "F5F7FA"}


def is_open_ticket(row):
    """Ticket ที่ยังไม่ปิด (รอดำเนินการ / กำลังดำเนินการ)"""
    return (row.get("status") or "pending") in OPEN_STATUSES


def review_kind(row):
    """ประเภทธงรอตรวจสอบ: risk / excel / ai / data (ตรรกะเดียวกับ reviewKindOf ใน history.js) ไม่ติดธง = ''"""
    if not row.get("needs_review"):
        return ""
    text = str(row.get("review_reasons") or "")
    if any(p in text for p in REVIEW_RISK_PATTERNS):
        return "risk"
    if "นำเข้าจาก Excel ของ vendor" in text:
        return "excel"
    if any(p in text for p in REVIEW_AI_PATTERNS):
        return "ai"
    return "data"


def _final_verdict(row):
    return row.get("override_verdict") or row.get("verdict") or ""


def triage_group(row):
    """tp / fp = พร้อมปิด, review_tp / review_fp = ติดธงรอตรวจสอบ"""
    base = "tp" if _final_verdict(row).lower().startswith("true") else "fp"
    return f"review_{base}" if row.get("needs_review") else base


def _age_days(row, now):
    """อายุ Ticket เป็นวันเต็ม นับจากเวลาเกิดเหตุ (ไม่มีใช้เวลาที่บันทึก) อ่านไม่ได้ = None"""
    t = _dt(row.get("event_timestamp")) or _dt(row.get("created_at"))
    if not isinstance(t, datetime):
        return None
    return max(0, (now - t).days)


def _risky_ips(row):
    """IP ที่ AbuseIPDB >= BLOCK_IP_MIN_SCORE ของ Ticket นี้ [(ip, score, country)]
    ใช้ผลแยกทีละ IP (ip_intel_details) ถ้า Ticket เก่าไม่มี ใช้ค่าสูงสุดเดิมเมื่อ Source IP เป็น IP สาธารณะตัวเดียว"""
    import ipaddress
    import json
    found = []
    try:
        details = json.loads(row.get("ip_intel_details") or "[]")
    except (TypeError, ValueError):
        details = []
    if isinstance(details, list) and details:
        for d in details:
            if not isinstance(d, dict) or d.get("type") != "public":
                continue
            try:
                score = int(d.get("abuse_score") or 0)
            except (TypeError, ValueError):
                continue
            if score >= BLOCK_IP_MIN_SCORE and d.get("ip"):
                found.append((str(d["ip"]), score, d.get("country")))
        return found
    score = _intel(row, "src_abuse_score")
    src = str(row.get("source_address") or "").strip()
    try:
        if score is not None and int(score) >= BLOCK_IP_MIN_SCORE and ipaddress.ip_address(src).is_global:
            found.append((src, int(score), _intel(row, "src_country")))
    except (TypeError, ValueError):
        pass
    return found


# (หัวคอลัมน์, ฟังก์ชันดึงค่า, ความกว้าง, ขึ้นบรรทัดใหม่, เฉพาะชีต Needs_Review)
TRIAGE_COLUMNS = [
    ("Incident ID", lambda r: r.get("incident_id"), 18, False, False),
    ("Close Action", lambda r: r["_close_action"], 30, True, False),
    ("Detected Time", lambda r: _dt(r.get("event_timestamp") or r.get("created_at")), 19, False, False),
    ("Age (days)", lambda r: r["_age"], 11, False, False),
    ("Incident Name", lambda r: r.get("policy_name"), 48, True, False),
    ("Verdict (Final)", _final_verdict, 16, False, False),
    ("Needs Review", lambda r: "ใช่" if r.get("needs_review") else "ไม่", 13, False, False),
    ("Review Type", lambda r: REVIEW_KIND_TH.get(r["_kind"], ""), 16, False, True),
    ("Review Reasons", lambda r: r.get("review_reasons"), 50, True, True),
    ("Internal Severity", lambda r: r.get("internal_severity"), 16, False, False),
    ("Vendor Severity", lambda r: r.get("vendor_severity"), 15, False, False),
    ("Hostname", lambda r: r.get("hostname"), 28, True, False),
    ("Username", lambda r: r.get("account_name"), 18, False, False),
    ("Source IP", lambda r: r.get("source_address"), 18, True, False),
    ("Country", lambda r: _intel(r, "src_country"), 15, False, False),
    ("AbuseIPDB Score (%)", lambda r: _intel(r, "src_abuse_score"), 18, False, False),
    ("VirusTotal Malicious", lambda r: _intel(r, "vt_malicious_count"), 18, False, False),
    ("VirusTotal Engines", lambda r: _intel(r, "vt_total_engines"), 16, False, False),
    ("MITRE Tactic", lambda r: r.get("mitre_tactic"), 20, False, False),
    ("MITRE Technique", lambda r: r.get("mitre_technique"), 34, True, False),
    ("Log Source", lambda r: r.get("log_source"), 18, False, False),
    ("Status", lambda r: STATUS_TH.get(r.get("status") or "pending", r.get("status")), 16, False, False),
    ("Team", lambda r: r.get("assigned_team"), 16, False, False),
    ("AI Analysis", lambda r: r.get("risk_analysis"), 65, True, False),
]

TRIAGE_GROUPS = [   # (กลุ่ม, ชื่อที่แสดงใน Summary, ชื่อชีต)
    ("tp", "True Positive (พร้อมปิด)", "TP_Ready_to_Close"),
    ("fp", "False Positive (พร้อมปิด)", "FP_Ready_to_Close"),
    ("review_fp", "Needs Review — False Positive", "Needs_Review"),
    ("review_tp", "Needs Review — True Positive", "Needs_Review"),
]


def _kind_breakdown(items):
    counts = {}
    for e in items:
        counts[e["_kind"]] = counts.get(e["_kind"], 0) + 1
    return " / ".join(f"{REVIEW_KIND_TH[k]} {counts[k]:,}" for k in ("risk", "data", "excel", "ai") if counts.get(k))


def _group_advice(group, items):
    """คำแนะนำต่อกลุ่ม (กฎคงที่ + ตัวเลขจริง)"""
    n = len(items)
    if not n:
        return "ไม่มี Ticket ในกลุ่มนี้"
    if group == "tp":
        with_ip = sum(1 for e in items if e["_ips"])
        return (f"การโจมตีจริงตามกฎของระบบ: ตรวจสอบ/บล็อก IP ในชีต Block IP ก่อน "
                f"({with_ip:,}/{n:,} Ticket มี IP ที่ AbuseIPDB >= {BLOCK_IP_MIN_SCORE}% ดูก่อนว่าเป็นต้นทางจริง) แล้วจึงปิด Ticket")
    if group == "fp":
        return "ระบบไม่พบข้อขัดแย้ง ปิด Ticket เป็น False Positive ได้ (แนะนำสุ่มทวนสอบบัญชีบริการ/เครื่องที่พบซ้ำ)"
    lead = "⚠️ ยืนยันก่อนปิด" if group == "review_tp" else "⚠️ ตรวจก่อนปิด"
    return f"{lead}: {_kind_breakdown(items)} ดูคอลัมน์ Review Reasons ในชีต Needs_Review (เริ่มจากกลุ่มความเสี่ยง)"


def build_triage_workbook(rows, now=None):
    """สร้างไฟล์ Incident Triage Summary จาก Ticket ที่ยังไม่ปิด (ผู้เรียกกรองสถานะมาแล้ว) คืนค่าเป็น bytes"""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    now = now or datetime.now()
    white_bold = Font(bold=True, color="FFFFFF")

    def fill(hex_):
        return PatternFill("solid", fgColor=hex_)

    def pct(part, whole):
        return (part / whole) if whole else 0

    zebra = fill(TRIAGE_HEAD["zebra"])
    top = Alignment(vertical="top", wrap_text=True)

    items = []
    for r in rows:
        e = dict(r)
        e["_group"] = triage_group(r)
        e["_kind"] = review_kind(r)
        e["_age"] = _age_days(r, now)
        e["_ips"] = _risky_ips(r)
        if e["_group"].startswith("review"):
            e["_close_action"] = f"{CLOSE_REVIEW} ({REVIEW_KIND_TH.get(e['_kind'], 'อื่น ๆ')})"
        else:
            e["_close_action"] = CLOSE_TP if e["_group"] == "tp" else CLOSE_FP
        items.append(e)
    by_group = {g: [e for e in items if e["_group"] == g] for g, _, _ in TRIAGE_GROUPS}
    total = len(items)

    def is_old(e):
        return e["_age"] is not None and e["_age"] > BACKLOG_DAYS

    wb = Workbook()
    # ---------- Summary ----------
    ws = wb.active
    ws.title = "Summary"
    for col, width in zip("ABCDEFG", (56, 20, 14, 13, 14, 13, 70)):
        ws.column_dimensions[col].width = width
    ws.merge_cells("A1:G1")
    c = _put(ws, 1, 1, f"SOC Incident Triage Summary — {now:%Y-%m-%d}")
    c.font, c.fill = Font(bold=True, size=14, color="FFFFFF"), fill(TRIAGE_HEAD["tp"])
    ws.merge_cells("A2:G2")
    n_pending = sum(1 for e in items if (e.get("status") or "pending") == "pending")
    c = _put(ws, 2, 1, f"แหล่งข้อมูล: SOC Validator ณ {now:%Y-%m-%d %H:%M} | สถานะ = รอดำเนินการ {n_pending:,} / "
                       f"กำลังดำเนินการ {total - n_pending:,} | รวม {total:,} Ticket | "
                       f"Ticket ค้างเก่า = อายุเกิน {BACKLOG_DAYS} วันนับจากเวลาเกิดเหตุ")
    c.fill, c.alignment = fill(TRIAGE_HEAD["info"]), Alignment(wrap_text=True, vertical="center")
    ws.row_dimensions[2].height = 32

    def head_row(r, titles):
        for i, t in enumerate(titles, start=1):
            h = _put(ws, r, i, t)
            h.font, h.fill, h.alignment = white_bold, fill(TRIAGE_HEAD["tp"]), Alignment(wrap_text=True, vertical="center")

    _put(ws, 4, 1, "1. สรุปจำนวน Ticket แยกตามกลุ่มการดำเนินการ (Triage Groups)").font = Font(bold=True, size=12)
    head_row(5, ["กลุ่ม Ticket (Triage Group)", "ชื่อชีต (Sheet)", "รวมทั้งหมด", "Ticket ใหม่", "Ticket ค้างเก่า", "สัดส่วน (%)", "คำแนะนำการดำเนินการ"])
    r = 6
    for g, label, sheet in TRIAGE_GROUPS:
        grp = by_group[g]
        old = sum(1 for e in grp if is_old(e))
        for i, v in enumerate([label, sheet, len(grp), len(grp) - old, old, pct(len(grp), total), _group_advice(g, grp)], start=1):
            _put(ws, r, i, v).alignment = top
        ws.cell(r, 6).number_format = "0.0%"
        r += 1
    old_all = sum(1 for e in items if is_old(e))
    for i, v in enumerate(["รวมทั้งหมด (Total)", "3 ชีตข้อมูล", total, total - old_all, old_all, pct(total, total),
                           f"ครบทุก Ticket ที่สถานะรอดำเนินการ / กำลังดำเนินการ ({total:,} Ticket)"], start=1):
        cell = _put(ws, r, i, v)
        cell.font, cell.alignment = Font(bold=True), top
    ws.cell(r, 6).number_format = "0.0%"

    r += 3
    _put(ws, r, 1, "2. สรุปรายละเอียดแยกตามประเภท Incident Name").font = Font(bold=True, size=12)
    r += 1
    head_row(r, ["Incident Name", "TP พร้อมปิด", "FP พร้อมปิด", "Review (TP)", "Review (FP)", "รวมทั้งหมด", "สัดส่วน (%)"])
    per_policy = {}
    for e in items:
        name = e.get("policy_name") or "(ไม่มีชื่อเหตุการณ์)"
        per_policy.setdefault(name, {"tp": 0, "fp": 0, "review_tp": 0, "review_fp": 0})[e["_group"]] += 1
    for name, cnt in sorted(per_policy.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        r += 1
        s = sum(cnt.values())
        for i, v in enumerate([name, cnt["tp"], cnt["fp"], cnt["review_tp"], cnt["review_fp"], s, pct(s, total)], start=1):
            _put(ws, r, i, v).alignment = top
        ws.cell(r, 7).number_format = "0.0%"
    r += 1
    sums = [sum(c[k] for c in per_policy.values()) for k in ("tp", "fp", "review_tp", "review_fp")]
    for i, v in enumerate(["รวมทั้งหมด (Total)", *sums, total, pct(total, total)], start=1):
        _put(ws, r, i, v).font = Font(bold=True)
    ws.cell(r, 7).number_format = "0.0%"

    r += 3
    _put(ws, r, 1, "หมายเหตุ").font = Font(bold=True)
    for note in [
        "Close Action และคำแนะนำสร้างจากกฎของระบบ (ไม่ใช้ AI) ผู้ตรวจต้องยืนยันก่อนปิด Ticket จริง",
        f"Block IP = IP สาธารณะที่ AbuseIPDB >= {BLOCK_IP_MIN_SCORE}% ระบบยังแยกไม่ได้ว่า IP เป็นต้นทางหรือปลายทาง ตรวจก่อนบล็อกทุกครั้ง",
        "ข้อมูลความลับของ SOC (Confidential) ห้ามเผยแพร่ภายนอกองค์กร",
    ]:
        r += 1
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=7)
        _put(ws, r, 1, f"- {note}").alignment = Alignment(wrap_text=True)

    # ---------- ชีตรายการ Ticket (เรียง Ticket ที่ค้างนานสุดขึ้นก่อน) ----------
    def data_sheet(title, rows_, color, with_review):
        sh = wb.create_sheet(title)
        cols = [col for col in TRIAGE_COLUMNS if with_review or not col[4]]
        for ci, (t, _, width, _, _) in enumerate(cols, start=1):
            h = _put(sh, 1, ci, t)
            h.font, h.fill, h.alignment = white_bold, fill(color), Alignment(vertical="center", wrap_text=True)
            sh.column_dimensions[get_column_letter(ci)].width = width
        rows_ = sorted(rows_, key=lambda e: (-(e["_age"] if e["_age"] is not None else -1), e.get("incident_id") or ""))
        for ri, e in enumerate(rows_, start=2):
            for ci, (_, getter, _, wrap, _) in enumerate(cols, start=1):
                cell = _put(sh, ri, ci, getter(e))
                cell.alignment = Alignment(vertical="top", wrap_text=wrap)
                if isinstance(cell.value, datetime):
                    cell.number_format = "yyyy-mm-dd hh:mm:ss"
                if ri % 2 == 1:
                    cell.fill = zebra
        sh.freeze_panes = "C2"
        sh.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(len(rows_) + 1, 2)}"

    data_sheet("TP_Ready_to_Close", by_group["tp"], TRIAGE_HEAD["tp"], False)

    # ---------- Block IP (รวม IP ซ้ำ เรียงคะแนนสูงสุดก่อน) ----------
    ip_map = {}
    for e in items:
        for ip, score, country in e["_ips"]:
            rec = ip_map.setdefault(ip, {"score": 0, "country": None, "ids": []})
            rec["score"] = max(rec["score"], score)
            rec["country"] = rec["country"] or country
            if e.get("incident_id") and e["incident_id"] not in rec["ids"]:
                rec["ids"].append(e["incident_id"])
    sh = wb.create_sheet("Block IP")
    ip_cols = [("IP Address", 20), ("AbuseIPDB Score (%)", 20), ("Country", 16), ("จำนวน Ticket", 14), ("Incident IDs", 70)]
    for ci, (t, width) in enumerate(ip_cols, start=1):
        h = _put(sh, 1, ci, t)
        h.font, h.fill = white_bold, fill(TRIAGE_HEAD["ip"])
        sh.column_dimensions[get_column_letter(ci)].width = width
    ordered = sorted(ip_map.items(), key=lambda kv: (-kv[1]["score"], -len(kv[1]["ids"]), kv[0]))
    for ri, (ip, rec) in enumerate(ordered, start=2):
        ids = rec["ids"]
        id_text = ", ".join(ids[:30]) + (f" (+{len(ids) - 30:,})" if len(ids) > 30 else "")
        for ci, v in enumerate([ip, rec["score"], rec["country"], len(ids), id_text], start=1):
            cell = _put(sh, ri, ci, v)
            cell.alignment = Alignment(vertical="top", wrap_text=(ci == 5))
            if ri % 2 == 1:
                cell.fill = zebra
    sh.freeze_panes = "A2"
    sh.auto_filter.ref = f"A1:E{max(len(ordered) + 1, 2)}"

    data_sheet("FP_Ready_to_Close", by_group["fp"], TRIAGE_HEAD["fp"], False)
    data_sheet("Needs_Review", by_group["review_tp"] + by_group["review_fp"], TRIAGE_HEAD["review"], True)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
