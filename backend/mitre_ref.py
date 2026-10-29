"""ตารางอ้างอิง MITRE ATT&CK แบบออฟไลน์ (ไฟล์ mitre_attack.json) ไม่เรียกเน็ตตอนรัน
ใช้ 3 อย่าง: แปลงชื่อ technique ที่ vendor เขียนใน PDF เป็นรหัส, ตรวจว่ารหัสที่ AI ตอบมีอยู่จริง, อ่านช่อง MITRE ของ vendor ตรง ๆ
อัปเดตตารางเมื่อ MITRE ออกเวอร์ชันใหม่: รัน `python update_mitre_table.py` ที่โฟลเดอร์โปรเจกต์
ถ้า build เป็น .exe ต้องรวม backend/mitre_attack.json ด้วย"""
import json  # อ่าน/เขียนข้อมูล JSON
import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา/แทนที่ข้อความด้วย regex

_TABLE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mitre_attack.json")

# ATT&CK รุ่นใหม่เปลี่ยนชื่อ tactic บางตัว: คงชื่อเดิมที่ Dashboard/Excel ใช้อยู่
_TACTIC_ALIASES = {"Stealth": "Defense Evasion", "Defense Impairment": "Defense Evasion"}

_techniques = None   # {"T1558": {"name": ..., "tactics": [...]}, ...}
_by_name = None      # {"steal or forge kerberos tickets": "T1558", ...}


# โหลดตาราง MITRE จากไฟล์ JSON ครั้งแรกที่ใช้ (ไม่มีไฟล์ก็ปิดฟีเจอร์เงียบ ๆ)
def _load():
    global _techniques, _by_name
    if _techniques is not None:
        return
    try:
        with open(_TABLE_PATH, encoding="utf-8") as f:
            _techniques = json.load(f).get("techniques", {})
    except Exception:
        _techniques = {}   # ไม่มีไฟล์ = ฟีเจอร์นี้ปิดเงียบ ๆ ระบบเดิมยังทำงานได้
    _by_name = {}
    # technique หลักมาก่อน sub-technique เพื่อให้ชื่อซ้ำจับคู่กับรหัสหลัก
    for tid in sorted(_techniques, key=lambda t: ("." in t, t)):
        _by_name.setdefault(_techniques[tid]["name"].strip().lower(), tid)


# รายชื่อ tactic ของ technique (แปลงชื่อเรียกอื่นให้เป็นชื่อมาตรฐาน)
def _tactics_of(tid: str) -> list:
    return [_TACTIC_ALIASES.get(t, t) for t in _techniques[tid]["tactics"]]


def format_technique(tid: str):
    """'T1558' -> 'T1558 - Steal or Forge Kerberos Tickets' (None ถ้าไม่มีในตาราง)"""
    _load()
    tid = (tid or "").strip().upper()
    return f"{tid} - {_techniques[tid]['name']}" if tid in _techniques else None


# เช็กว่ารหัส technique นี้มีอยู่จริงในตาราง MITRE
def technique_exists(tid: str) -> bool:
    _load()
    return (tid or "").strip().upper() in _techniques


def vendor_mitre(log_text: str):
    """อ่านช่อง "MITRE Technique" / "MITRE Tactic" ที่ vendor ใส่ในรายงาน
    คืน (tactic, technique) เมื่อแปลงชื่อ technique เป็นรหัสในตารางได้ ไม่งั้นคืน None (ให้ใช้กฎเดิมแทน)"""
    _load()
    m = re.search(r"MITRE\s*Technique\s*[:=\|]?[ \t]*([^\r\n]+)", log_text or "", re.IGNORECASE)
    if not m:
        return None
    raw = re.split(r"\s{2,}", m.group(1).strip())[0].strip()
    tid = None
    code = re.match(r"(T\d{4}(?:\.\d{3})?)\b", raw, re.IGNORECASE)
    if code and technique_exists(code.group(1)):
        tid = code.group(1).upper()
    else:
        # รองรับรูปแบบ "Brute Force: Password Spraying" (ลองทั้งก้อน แล้วลองส่วนหลังเครื่องหมาย :)
        for cand in (raw, raw.split(":")[-1]):
            tid = _by_name.get(cand.strip().lower())
            if tid:
                break
    if not tid:
        return None

    tactics = _tactics_of(tid)
    tm = re.search(r"MITRE\s*Tactic\s*[:=\|]?[ \t]*([^\r\n]+)", log_text, re.IGNORECASE)
    tactic = None
    if tm:
        v = re.split(r"\s{2,}", tm.group(1).strip())[0].replace("-", " ").replace("_", " ").title().replace(" And ", " and ")
        tactic = _TACTIC_ALIASES.get(v, v)
    # tactic ของ vendor ใช้ได้เมื่อ technique นั้นสังกัด tactic นี้จริง ไม่งั้นใช้ tactic แรกของ technique
    if tactic not in tactics:
        tactic = tactics[0] if tactics else "Initial Access"
    return tactic, format_technique(tid)
