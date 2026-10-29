"""ตารางชนิดของ Device / Log Source ที่ vendor ส่ง log เข้ามา (ให้ AI ใช้เป็นบริบทตอนวิเคราะห์)
ชื่อใน log จริงมักมีคำนำหน้า DTGO_ (เช่น DTGO_Microsoft_AD) จึงเทียบโดยไม่สนตัวพิมพ์/ขีดล่าง/คำนำหน้า DTGO
ชื่อ huawei_fiwall_traffic สะกดตามที่ vendor ใช้จริง ไม่ใช่พิมพ์ผิด"""
import re  # ค้นหา/แทนที่ข้อความด้วย regex

LOG_SOURCE_TYPES = {
    "Microsoft_AD": "Microsoft Windows",
    "WINDOWS": "Microsoft Windows",
    "Huawei_Firewall": "Firewall",
    "huawei_fiwall_traffic": "Firewall",
    "Linux": "Unix / Linux / AIX",
    "O365_SharePoint": "Cloud Application Audit",
    "O365_Exchange": "Cloud Application Audit",
    "O365_Teams": "Cloud Application Audit",
    "O365_MessageTrace_API": "Cloud Email / Email Security",
    "Huawei_FW": "Firewall",
    "ESETANTIVIRUS": "Antivirus / Malware / EDR",
}


# ทำชื่อให้เทียบกันได้ (ตัวพิมพ์เล็ก ตัดสัญลักษณ์ และคำนำหน้า DTGO)
def _norm(name: str) -> str:
    s = re.sub(r"[^a-z0-9]", "", str(name or "").lower())
    return s[4:] if s.startswith("dtgo") and len(s) > 4 else s


_NORMALIZED = {_norm(k): (k, v) for k, v in LOG_SOURCE_TYPES.items()}


def log_source_type(log_source: str):
    """คืน (ชื่อมาตรฐาน, ชนิด) ของ Log Source หรือ None ถ้าไม่อยู่ในตาราง"""
    n = _norm(log_source)
    if not n:
        return None
    if n in _NORMALIZED:
        return _NORMALIZED[n]
    # ชื่อที่มีส่วนต่อท้ายเพิ่ม (เช่น DTGO_Linux_Prod) ใช้ชื่อในตารางที่ยาวที่สุดที่ขึ้นต้นตรงกัน
    for key in sorted(_NORMALIZED, key=len, reverse=True):
        if n.startswith(key):
            return _NORMALIZED[key]
    return None
