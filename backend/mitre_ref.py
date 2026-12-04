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
_mitigation_names = None   # {"M1032": "Multi-factor Authentication", ...} (ตารางรุ่นก่อน 4 ธ.ค. 2026 ไม่มี = ว่าง)
MITIGATIONS_MAX = 10   # วิธีป้องกันสูงสุดต่อ technique ที่ส่งให้ AI/แสดงในหน้า Ticket


# โหลดตาราง MITRE จากไฟล์ JSON ครั้งแรกที่ใช้ (ไม่มีไฟล์ก็ปิดฟีเจอร์เงียบ ๆ)
def _load():
    global _techniques, _by_name, _mitigation_names
    if _techniques is not None:
        return
    try:
        with open(_TABLE_PATH, encoding="utf-8") as f:
            table = json.load(f)
        _techniques = table.get("techniques", {})
        _mitigation_names = table.get("mitigations", {}) or {}
    except Exception:
        _techniques = {}   # ไม่มีไฟล์ = ฟีเจอร์นี้ปิดเงียบ ๆ ระบบเดิมยังทำงานได้
        _mitigation_names = {}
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


def mitigations_for(technique_text: str) -> dict:
    """วิธีป้องกันตาม MITRE ATT&CK ของรหัส technique ที่ขึ้นต้นข้อความ เช่น 'T1110.003 - Password Spraying'
    คืน {"technique": รหัสที่ใช้จริง, "from_parent": True ถ้าใช้ของ technique หลักเพราะ sub-technique ไม่มีของตัวเอง,
         "items": [{"id": "M1032", "name": "Multi-factor Authentication"}, ...]} (ไม่เกิน MITIGATIONS_MAX; ไม่มีข้อมูล = items ว่าง)"""
    _load()
    empty = {"technique": "", "from_parent": False, "items": []}
    m = re.match(r"\s*(T\d{4}(?:\.\d{3})?)\b", technique_text or "", re.IGNORECASE)
    if not m:
        return empty
    tid = m.group(1).upper()
    candidates = [tid] + ([tid.split(".")[0]] if "." in tid else [])
    for i, cand in enumerate(candidates):
        ids = (_techniques.get(cand) or {}).get("mitigations") or []
        items = [{"id": mid, "name": _mitigation_names[mid]} for mid in ids if mid in _mitigation_names][:MITIGATIONS_MAX]
        if items:
            return {"technique": cand, "from_parent": i > 0, "items": items}
    return empty


DETECTIONS_MAX = 40   # log ที่ MITRE แนะนำสูงสุดต่อ technique ที่ส่งให้หน้า Ticket (ตอนนี้มากสุดราว 21)


def detections_for(technique_text: str, log_source: str = "") -> dict:
    """log ที่ MITRE ATT&CK แนะนำให้ดูเพื่อตรวจจับ technique นี้ เทียบกับ Log Source ของ Ticket (ไม่ใช้ AI)
    คืน {"technique", "from_parent", "source_type": ชนิด Log Source ของเรา ("" = ไม่รู้),
         "status": "match" / "no_match" / "unknown_source" / "no_data",
         "items": [{"platform", "log", "channel", "match": bool}, ...] รายการที่ตรงขึ้นก่อน}"""
    from backend.log_source_ref import log_source_type, mitre_log_matches   # import ในฟังก์ชัน กัน import วนกัน
    _load()
    st = log_source_type(log_source or "")
    source_type = st[1] if st else ""
    result = {"technique": "", "from_parent": False, "source_type": source_type, "status": "no_data", "items": []}
    m = re.match(r"\s*(T\d{4}(?:\.\d{3})?)\b", technique_text or "", re.IGNORECASE)
    if not m:
        return result
    tid = m.group(1).upper()
    candidates = [tid] + ([tid.split(".")[0]] if "." in tid else [])
    for i, cand in enumerate(candidates):
        dets = [d for d in ((_techniques.get(cand) or {}).get("detections") or []) if isinstance(d, list) and len(d) == 3 and d[1]]
        if not dets:
            continue
        items = [{"platform": d[0], "log": d[1], "channel": d[2], "match": bool(source_type) and mitre_log_matches(source_type, d[1])}
                 for d in dets]
        items.sort(key=lambda x: not x["match"])   # ตรงก่อน (sort แบบคงลำดับเดิมในกลุ่มเดียวกัน)
        status = "unknown_source" if not source_type else ("match" if any(x["match"] for x in items) else "no_match")
        result.update(technique=cand, from_parent=i > 0, status=status, items=items[:DETECTIONS_MAX])
        return result
    return result


# ชื่อ policy -> รหัส MITRE ตายตัว (เจ้าของอนุมัติ 4 ธ.ค. 2026) ใช้เมื่อ vendor ไม่ใส่ช่อง MITRE: policy เดียวกันได้รหัสเดียวกันเสมอ
# แทนกฎคำค้นเดิม 3 ข้อที่หยาบ ("eset"/"disable" -> T1218, "password reset" -> T1110) และแทนการให้ AI เลือกเอง (ตอบไม่คงที่)
# เทียบแบบ "มีคำนี้อยู่ในชื่อ policy" ไม่สนตัวพิมพ์ ใช้แถวแรกที่ตรง (ลำดับสำคัญ) tactic ต้องเป็น tactic ของ technique นั้นจริง (smoke test เช็ก)
# ไม่ใส่โดยตั้งใจ (กว้างเกินจะชี้รหัสเดียว ให้ vendor/AI เลือก): ESET Inspect Alert, ESET Threat Detected and Not Remediated, Cobalt Strike, Activity towards a rare hostname
POLICY_MITRE_RULES = [
    (("password spraying",), "T1110.003", "Credential Access"),
    (("expired user account",), "T1078", "Initial Access"),
    (("failed ssh", "failed sshd", "multiple logon failures", "lockout", "locked out"), "T1110", "Credential Access"),
    (("successful ssh login", "distinct destination hosts accessed over ssh"), "T1021.004", "Lateral Movement"),
    (("linux login using privileged account",), "T1078.003", "Initial Access"),
    (("rdp successful logon", "remote interactive logon to domain controller"), "T1021.001", "Lateral Movement"),
    (("security group", "global group", "local group", "removed from administrators group"), "T1098.007", "Persistence"),
    (("password reset", "password change"), "T1098", "Persistence"),
    (("user account enabled",), "T1098", "Persistence"),
    (("user account created",), "T1136", "Persistence"),
    (("account deleted", "account was deleted", "account disabled"), "T1531", "Impact"),
    (("asymmetric pre-authentication",), "T1558", "Credential Access"),
    (("unpac-the-hash", "hash passing", "mimikatz"), "T1550.002", "Lateral Movement"),
    (("petitpotam",), "T1187", "Credential Access"),
    (("nofilter",), "T1134", "Privilege Escalation"),
    (("privilege enumeration",), "T1069.001", "Discovery"),
    (("log clearing",), "T1685.005", "Defense Evasion"),
    (("scheduled task with password",), "T1053.005", "Execution"),
    (("unified messaging",), "T1190", "Initial Access"),
    (("lolbin", "browser spawned suspicious child"), "T1218", "Defense Evasion"),
    (("cryptocurrency mining",), "T1496.001", "Impact"),
    (("repeated access to same blocked url",), "T1071.001", "Command and Control"),
]


def policy_mitre(policy_name: str):
    """(tactic, 'T1098 - Account Manipulation') จากตาราง POLICY_MITRE_RULES หรือ None ถ้าชื่อ policy ไม่ตรงแถวไหน
    (รหัสที่ไม่มีในตาราง ATT&CK ในเครื่อง = None กันรหัสผิดหลุดไป)"""
    name = str(policy_name or "").lower()
    if not name.strip():
        return None
    for keywords, tid, tactic in POLICY_MITRE_RULES:
        if any(k in name for k in keywords):
            canon = format_technique(tid)
            return (tactic, canon) if canon else None
    return None
