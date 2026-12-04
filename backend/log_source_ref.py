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


# ชื่อ log ของ MITRE ATT&CK (ช่อง detections ใน mitre_attack.json) ที่นับว่า "ตรง" กับชนิด Log Source ของเรา
# เทียบแบบขึ้นต้นด้วยคำนี้ ไม่สนตัวพิมพ์ (เจ้าของอนุมัติ 4 ธ.ค. 2026) เพิ่มชนิดใหม่ใน LOG_SOURCE_TYPES แล้วควรเติมที่นี่ด้วย
MITRE_LOG_MATCH = {
    "Microsoft Windows": ["wineventlog:", "etw"],
    "Firewall": ["nsm:firewall", "networkdevice:firewall", "firewall audit logs", "nsm:flow", "nsm:connections",
                 "netflow", "network traffic", "iptables", "netfilter", "pf:logs"],
    "Unix / Linux / AIX": ["auditd:", "linux:", "linuxsyslog", "journald:", "ebpf:", "systemd:"],
    "Cloud Application Audit": ["m365:", "azure:", "saas:", "microsoft entra", "microsoft graph"],
    "Cloud Email / Email Security": ["m365:messagetrace", "m365:exchange", "m365:defender", "application:mail",
                                     "applicationlog:mailserver", "saas:email"],
    "Antivirus / Malware / EDR": ["edr:", "m365:defender", "wineventlog:microsoft-windows-windows defender",
                                  "wineventlog:windows defender", "etw:microsoft-antimalware-scan-interface"],
}


def mitre_log_matches(source_type: str, mitre_log_name: str) -> bool:
    """ชื่อ log ของ MITRE (เช่น 'WinEventLog:Security') ตรงกับชนิด Log Source ของเรา (เช่น 'Microsoft Windows') ไหม"""
    name = str(mitre_log_name or "").strip().lower()
    return bool(name) and any(name.startswith(p) for p in MITRE_LOG_MATCH.get(source_type, []))
