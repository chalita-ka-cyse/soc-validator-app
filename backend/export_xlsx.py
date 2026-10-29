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
