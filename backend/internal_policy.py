import re  # ค้นหา/แทนที่ข้อความด้วย regex

SEVERITY_POLICY = {
    "Critical": {
        "level_th": "สูงมาก",
        "description": "ส่งผลเสียในระยะยาวต่อธุรกิจ หรือกระทบระบบสำคัญ ความต่อเนื่องทางธุรกิจต้องแก้ไขใน 4 ชม.",
        "sla_hours": 4,
        "reporting": [
            "รายงาน Technology C-Cell ภายใน 1 ชั่วโมง",
            "แจ้งแฟ้มทุกคน ภายใน 1 ชั่วโมง"
        ]
    },
    "High": {
        "level_th": "สูง",
        "description": "ส่งผลกระทบต่อระบบที่สำคัญบางระบบ ต้องแก้ไขให้ลุล่วงภายใน 8 ชม.",
        "sla_hours": 8,
        "reporting": [
            "รายงาน Technology C-Cell ภายใน 1 ชั่วโมง",
            "แจ้งแฟ้มที่ได้รับผลกระทบ ภายใน 1 ชั่วโมง"
        ]
    },
    "Medium": {
        "level_th": "ปานกลาง",
        "description": "ส่งผลกระทบต่อระบบที่สำคัญทำให้ลดประสิทธิภาพการบริการ แต่ไม่หยุดชะงัก แก้ไขภายใน 24 ชม.",
        "sla_hours": 24,
        "reporting": [
            "ไม่ต้องรายงาน C-Cell",
            "แจ้งแฟ้มที่ได้รับผลกระทบ ภายใน 4 ชั่วโมง"
        ]
    },
    "Low": {
        "level_th": "ต่ำ",
        "description": "ไม่ส่งผลกระทบต่อประสิทธิภาพของระบบสำคัญ แต่ส่งผลกระทบระดับบุคคล แก้ไขภายใน 48 ชม.",
        "sla_hours": 48,
        "reporting": [
            "แจ้งแฟ้มเป็นรายบุคคล"
        ]
    }
}

# =========================================================
# 🏢 ASSET CRITICALITY  (แก้รายการนี้ให้ตรงกับเครือข่ายจริงของบริษัท)
# =========================================================
DC_HOST_PATTERNS = [
    r"^ad\d*([.\-_]|$)",            # Active Directory เช่น AD1.dtgsiam.local
    r"(^|[.\-_])dc\d*([.\-_]|$)",   # Domain Controller เช่น DC01, svr-dc-01
]
CORE_HOST_PATTERNS = DC_HOST_PATTERNS + [
    r"^svr-",                       # ชื่อเครื่องเซิร์ฟเวอร์ตามที่ทีมตั้ง (เดิมใช้อยู่)
]
CORE_HOST_EXACT = set()             # เพิ่มชื่อเครื่องสำคัญแบบเต็ม เช่น {"erp-db01", "exchange01"}

# vendor บอก High/Critical แต่ระบบตัดสินเป็น False Positive -> ไม่ปล่อยเป็น Low
# (verdict มาจาก keyword จึงยังไม่แน่ใจพอ) เปลี่ยนเป็น "Low" ถ้าต้องการแบบเดิม
FP_FLOOR_FOR_HIGH_VENDOR = "Medium"


def is_core_asset(hostname: str) -> bool:
    """เช็คว่าเครื่องเป็น Core System หรือไม่ จากรายการ CORE_HOST_* ด้านบน"""
    h = (hostname or "").strip().lower()
    if not h or h in ("unknown", "n/a"):
        return False
    if h in {x.lower() for x in CORE_HOST_EXACT}:
        return True
    return any(re.search(p, h) for p in CORE_HOST_PATTERNS)


def is_domain_controller(hostname: str) -> bool:
    """ชื่อเครื่องเป็น Domain Controller / AD หรือไม่ (ใช้ติดธงตรวจซ้ำเมื่อ FP เกิดบนเครื่องพวกนี้)"""
    h = (hostname or "").strip().lower()
    return bool(h) and any(re.search(p, h) for p in DC_HOST_PATTERNS)


# ผลกระทบต่อบริการที่ Analyst ยืนยัน -> ระดับความรุนแรงตามตารางที่ 1 ของระเบียบบริษัท
IMPACT_TO_SEVERITY = {
    "individual":     "Low",       # ระดับบุคคล / ไม่กระทบประสิทธิภาพของระบบสำคัญ
    "degraded":       "Medium",    # ระบบสำคัญช้า/ลดประสิทธิภาพ แต่ไม่หยุดชะงัก
    "partial_outage": "High",      # ระบบสำคัญบางระบบหยุด / ผู้ใช้บางส่วนใช้งานไม่ได้
    "total_outage":   "Critical",  # ระบบสำคัญทุกระบบหยุด / ผู้ใช้ทุกคนใช้งานไม่ได้
}


def determine_internal_severity(
    vendor_severity: str,
    verdict: str,
    is_core_system: bool = False,
    service_impact: str = None,   # ผลกระทบต่อบริการที่ Analyst ยืนยัน (ดู IMPACT_TO_SEVERITY)
) -> str:
    """
    ประเมิน Internal Severity ตามระเบียบบริษัท ซึ่งตัดสินจาก "ผลกระทบต่อบริการ" เป็นหลัก
    - High/Critical ได้เฉพาะเมื่อ Analyst ยืนยันผลกระทบแล้ว (service_impact)
    - เคสที่ยังไม่ยืนยัน ระบบเสนอได้สูงสุด Medium (เครื่อง core ถูกโจมตีแต่ยังไม่มีผลต่อบริการ = Medium)
    """
    v_sev = (vendor_severity or "Low").strip().capitalize()
    if v_sev == "Emergency":
        v_sev = "Critical"

    # False Positive: ปกติ Low แต่ถ้า vendor บอก High/Critical ให้มีพื้นขั้นต่ำ (verdict มาจาก keyword จึงยังไม่แน่ใจพอ)
    if verdict == "False Positive":
        return FP_FLOOR_FOR_HIGH_VENDOR if v_sev in ("Critical", "High") else "Low"

    # True Positive ที่ Analyst ยืนยันผลกระทบแล้ว
    if service_impact in IMPACT_TO_SEVERITY:
        return IMPACT_TO_SEVERITY[service_impact]

    # True Positive ที่ยังไม่ยืนยันผลกระทบ (ระบบเสนอให้ก่อน)
    if is_core_system or v_sev in ("Critical", "High", "Medium"):
        return "Medium"
    return "Low"
