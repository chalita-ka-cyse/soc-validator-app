# SLA ตามสัญญาของ vendor (คนละชุดกับ SLA ตามระเบียบบริษัทใน internal_policy.py ห้ามปนกัน)
# ที่มา: ตาราง "SLA and Contacts" ของ vendor (เจ้าของยืนยัน 1 ธ.ค. 2026) เทียบตาม Vendor Severity
#   Response   = เวลาตั้งแต่ vendor ตรวจพบ (TTI) ถึงส่งเมลแจ้งเรา (TTN)
#   Resolution = ยังไม่ใช้คำนวณ (ยังไม่ชัดว่าวัดฝั่งใคร)
import re
from datetime import datetime

VENDOR_SLA = {
    "Critical": {"priority": "P1", "response_minutes": 15,      "resolution_minutes": 2 * 60,  "channel": "call, email, team chat"},
    "High":     {"priority": "P2", "response_minutes": 30,      "resolution_minutes": 8 * 60,  "channel": "email, team chat"},
    "Medium":   {"priority": "P3", "response_minutes": 8 * 60,  "resolution_minutes": 24 * 60, "channel": "email"},
    "Low":      {"priority": "P4", "response_minutes": 24 * 60, "resolution_minutes": 48 * 60, "channel": "email"},
}

# บรรทัดในเนื้อเมลแจ้งเตือนของ vendor (เริ่มประมาณ 1 ธ.ค. 2026) เช่น
#   ส่งเมลครั้งแรกเมื่อ: 2026-12-01 15:22:28
#   ระยะเวลา ตั้งแต่พบเคส - ส่งเมล: 3 นาที
_MAIL = r"(?:อี)?เมล[์]?"
SENT_AT_RE = re.compile(rf"ส่ง\s*{_MAIL}\s*ครั้ง\s*แรก\s*(?:เมื่อ)?\s*[:：]\s*(\d{{4}}-\d{{1,2}}-\d{{1,2}}[ T]\d{{1,2}}:\d{{2}}(?::\d{{2}})?)")
DURATION_RE = re.compile(
    rf"ระยะเวลา[^\n:：]{{0,40}}?ส่ง\s*{_MAIL}\s*[:：]\s*"
    r"(?:(\d+)\s*วัน)?\s*(?:(\d+)\s*(?:ชั่วโมง|ชม\.?))?\s*(?:(\d+)\s*นาที)?"
)
# ใช้ลบบรรทัดเหล่านี้ออกก่อนหาเวลาเกิดเหตุ (กันเวลาส่งเมลถูกเข้าใจผิดเป็นเวลาเกิดเหตุ)
NOTIFY_LINE_RE = re.compile(rf"[^\n]*(?:ส่ง\s*{_MAIL}\s*ครั้ง\s*แรก|ระยะเวลา[^\n]{{0,40}}?ส่ง\s*{_MAIL})[^\n]*")


def parse_vendor_notify(text: str) -> dict:
    """ดึงเวลาส่งเมลครั้งแรกและจำนวนนาที TTI -> TTN จากเนื้อเมล vendor ไม่พบคืน None"""
    text = text or ""
    sent_at = None
    m = SENT_AT_RE.search(text)
    if m:
        raw = m.group(1).replace("T", " ")
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
            try:
                sent_at = datetime.strptime(raw, fmt).strftime("%Y-%m-%d %H:%M:%S")
                break
            except ValueError:
                continue
    minutes = None
    m = DURATION_RE.search(text)
    if m and any(m.groups()):
        d, h, mi = (int(x) if x else 0 for x in m.groups())
        minutes = d * 1440 + h * 60 + mi
    return {"vendor_email_sent_at": sent_at, "vendor_notify_minutes": minutes}


_UNIT_MINUTES = {"วัน": 1440, "ชั่วโมง": 60, "ชม": 60, "นาที": 1}
_DURATION_PART_RE = re.compile(r"(\d+)\s*(วัน|ชั่วโมง|ชม\.?|นาที)")


def parse_duration_text(text):
    """ข้อความเวลาที่ Analyst กรอก -> นาที (int)
    รับตัวเลขเปล่า (= นาที) หรือแบบในเมล/หน้าเว็บ เช่น "3 นาที", "1 ชั่วโมง 20 นาที", "1 ชม. 20 นาที", "4 วัน 21 ชั่วโมง"
    ว่าง = None, รูปแบบอื่น = ValueError (ข้อความไทยสำหรับแสดงผู้ใช้)"""
    t = str(text or "").strip()
    if not t:
        return None
    if re.fullmatch(r"\d+", t):
        minutes = int(t)
    else:
        parts = list(_DURATION_PART_RE.finditer(t))
        rest = _DURATION_PART_RE.sub("", t).strip(" ,")
        if not parts or rest:
            raise ValueError('รูปแบบเวลาแจ้งของ vendor ไม่ถูกต้อง ใส่เป็นตัวเลขนาที หรือแบบ "3 นาที" / "1 ชั่วโมง 20 นาที" / "4 วัน 21 ชั่วโมง"')
        minutes = sum(int(m.group(1)) * _UNIT_MINUTES[m.group(2).rstrip(".")] for m in parts)
    if minutes > 60 * 24 * 365:
        raise ValueError("เวลาแจ้งของ vendor มากผิดปกติ (เกิน 1 ปี) ตรวจตัวเลขอีกครั้ง")
    return minutes


def strip_notify_lines(text: str) -> str:
    return NOTIFY_LINE_RE.sub("", text or "")


def notify_sla_status(vendor_severity, minutes):
    """เทียบเวลา TTI -> TTN กับ Response ตามสัญญา: 'met' / 'breached' / None (ไม่มีข้อมูลหรือไม่รู้ระดับ)"""
    if minutes is None:
        return None
    sla = VENDOR_SLA.get(str(vendor_severity or "").strip().capitalize())
    if not sla:
        return None
    return "met" if int(minutes) <= sla["response_minutes"] else "breached"

