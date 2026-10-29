"""สร้าง/อัปเดต backend/mitre_attack.json จากข้อมูล MITRE ATT&CK ล่าสุด (ต้องมีอินเทอร์เน็ตเฉพาะตอนรันสคริปต์นี้)
รัน: python update_mitre_table.py   (ไม่แตะ DB ไม่ใช้ API key; ควรทำปีละไม่กี่ครั้งเมื่อ MITRE ออกเวอร์ชันใหม่)"""
import json  # อ่าน/เขียนข้อมูล JSON
import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import urllib.request  # ดาวน์โหลดไฟล์ผ่าน HTTP

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend", "mitre_attack.json")


# ดาวน์โหลดตาราง MITRE ATT&CK ล่าสุดแล้วแปลงเป็น backend/mitre_attack.json
def main():
    with urllib.request.urlopen(URL, timeout=120) as r:
        data = json.load(r)
    techs, version = {}, ""
    for o in data["objects"]:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version", "")
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((x["external_id"] for x in o.get("external_references", []) if x.get("source_name") == "mitre-attack"), None)
        if not tid:
            continue
        tactics = [p["phase_name"].replace("-", " ").title().replace(" And ", " and ") for p in o.get("kill_chain_phases", [])]
        techs[tid] = {"name": o["name"], "tactics": tactics}
    if len(techs) < 400:
        raise SystemExit(f"ได้ technique แค่ {len(techs)} รายการ ผิดปกติ ไม่เขียนทับไฟล์เดิม")
    with open(OUT, "w", encoding="utf-8", newline="\r\n") as f:
        json.dump({"attack_version": version, "source": "mitre-attack/attack-stix-data enterprise-attack",
                   "techniques": dict(sorted(techs.items()))}, f, ensure_ascii=False, separators=(",", ":"))
    print(f"บันทึก {len(techs)} technique (ATT&CK v{version}) ที่ {OUT}")


if __name__ == "__main__":
    main()
