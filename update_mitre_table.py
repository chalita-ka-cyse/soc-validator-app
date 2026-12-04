"""สร้าง/อัปเดต backend/mitre_attack.json จากข้อมูล MITRE ATT&CK ล่าสุด (ต้องมีอินเทอร์เน็ตเฉพาะตอนรันสคริปต์นี้)
รัน: python update_mitre_table.py   (ไม่แตะ DB ไม่ใช้ API key; ควรทำปีละไม่กี่ครั้งเมื่อ MITRE ออกเวอร์ชันใหม่)
เก็บต่อ technique: ชื่อ, tactic, วิธีป้องกัน (Mitigation รหัส M) และ log ที่ควรดูเพื่อตรวจจับ (Detection: [ระบบ, ชื่อ log, ช่อง/Event ID])"""
import json  # อ่าน/เขียนข้อมูล JSON
import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import urllib.request  # ดาวน์โหลดไฟล์ผ่าน HTTP

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend", "mitre_attack.json")

# ด่านกันพลาด: ได้น้อยกว่านี้ = MITRE เปลี่ยนรูปแบบข้อมูล ไม่เขียนทับไฟล์เดิม
MIN_TECHNIQUES = 400
MIN_MITIGATIONS = 30
MIN_DETECTION_TECHNIQUES = 300


# ยังใช้งานอยู่ (ไม่ถูก MITRE ยกเลิก/เลิกใช้)
def _live(o) -> bool:
    return bool(o) and not o.get("revoked") and not o.get("x_mitre_deprecated")


# รหัส ATT&CK ของ object เช่น T1110 / M1032 (ไม่มี = None)
def _attack_id(o):
    return next((x["external_id"] for x in o.get("external_references", []) if x.get("source_name") == "mitre-attack"), None)


# แปลงข้อมูล STIX ทั้งก้อนเป็นตารางของเรา (แยกจาก main เพื่อทดสอบได้โดยไม่ต้องดาวน์โหลด)
def build_table(data: dict) -> dict:
    objs = data["objects"]
    by_id = {o["id"]: o for o in objs}
    techs, mitigations, version = {}, {}, ""
    for o in objs:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version", "")
        if o.get("type") == "course-of-action" and _live(o) and _attack_id(o):
            mitigations[_attack_id(o)] = o["name"]
        if o.get("type") != "attack-pattern" or not _live(o):
            continue
        tid = _attack_id(o)
        if not tid:
            continue
        tactics = [p["phase_name"].replace("-", " ").title().replace(" And ", " and ") for p in o.get("kill_chain_phases", [])]
        techs[tid] = {"name": o["name"], "tactics": tactics}

    mit_of, det_of = {}, {}
    for r in objs:
        if r.get("type") != "relationship" or not _live(r):
            continue
        src, dst = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not _live(src) or not _live(dst) or dst.get("type") != "attack-pattern":
            continue
        tid = _attack_id(dst)
        if tid not in techs:
            continue
        # วิธีป้องกัน: course-of-action --mitigates--> technique
        if r.get("relationship_type") == "mitigates" and src.get("type") == "course-of-action":
            mid = _attack_id(src)
            if mid in mitigations:
                mit_of.setdefault(tid, set()).add(mid)
        # การตรวจจับ (รูปแบบ ATT&CK v18 ขึ้นไป): detection strategy --detects--> technique, strategy -> analytic -> log source
        if r.get("relationship_type") == "detects" and src.get("type") == "x-mitre-detection-strategy":
            for aref in src.get("x_mitre_analytic_refs", []):
                analytic = by_id.get(aref)
                if not _live(analytic):
                    continue
                for ls in analytic.get("x_mitre_log_source_references", []):
                    name, channel = str(ls.get("name") or "").strip(), str(ls.get("channel") or "").strip()
                    if not name:
                        continue
                    for plat in analytic.get("x_mitre_platforms", []) or [""]:
                        det_of.setdefault(tid, set()).add((plat, name, channel))

    for tid, t in techs.items():
        t["mitigations"] = sorted(mit_of.get(tid, ()))
        t["detections"] = [list(x) for x in sorted(det_of.get(tid, ()))]

    det_count = sum(1 for t in techs.values() if t["detections"])
    if len(techs) < MIN_TECHNIQUES:
        raise SystemExit(f"ได้ technique แค่ {len(techs)} รายการ ผิดปกติ ไม่เขียนทับไฟล์เดิม")
    if len(mitigations) < MIN_MITIGATIONS:
        raise SystemExit(f"ได้ Mitigation แค่ {len(mitigations)} แบบ ผิดปกติ ไม่เขียนทับไฟล์เดิม")
    if det_count < MIN_DETECTION_TECHNIQUES:
        raise SystemExit(f"มี technique ที่มี Detection แค่ {det_count} ตัว ผิดปกติ (MITRE อาจเปลี่ยนรูปแบบ) ไม่เขียนทับไฟล์เดิม")
    return {"attack_version": version, "source": "mitre-attack/attack-stix-data enterprise-attack",
            "techniques": dict(sorted(techs.items())), "mitigations": dict(sorted(mitigations.items()))}


# ดาวน์โหลดตาราง MITRE ATT&CK ล่าสุดแล้วแปลงเป็น backend/mitre_attack.json
def main():
    with urllib.request.urlopen(URL, timeout=120) as r:
        data = json.load(r)
    table = build_table(data)
    with open(OUT, "w", encoding="utf-8", newline="\r\n") as f:
        json.dump(table, f, ensure_ascii=False, separators=(",", ":"))
    techs = table["techniques"]
    print(f"บันทึก {len(techs)} technique (ATT&CK v{table['attack_version']}) ที่ {OUT}")
    print(f"  Mitigation {len(table['mitigations'])} แบบ ผูกกับ {sum(1 for t in techs.values() if t['mitigations'])} technique")
    print(f"  Detection {sum(len(t['detections']) for t in techs.values())} รายการ ใน {sum(1 for t in techs.values() if t['detections'])} technique")


if __name__ == "__main__":
    main()
