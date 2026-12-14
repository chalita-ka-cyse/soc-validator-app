"""
คำอธิบายภาษาไทยแบบสั้นของแต่ละเหตุการณ์ (policy_name) สำหรับหน้า Executive Report
- ค่าเริ่มต้นอยู่ในไฟล์ policy_descriptions_th.json (เรียบเรียงจาก Rule Set ของ vendor / บางรายการคาดการณ์จากชื่อกฎ)
- Analyst แก้เองได้ ค่าที่แก้เก็บในตาราง policy_descriptions ใน DB (ไม่ทับไฟล์ JSON) ลบค่าที่แก้ = กลับเป็นค่าเริ่มต้น
- จับคู่ชื่อด้วย normalize(): ตัวพิมพ์เล็ก ตัด [DTGO] และ (Sandbox) และเครื่องหมายต่าง ๆ
  (ฝั่งหน้าเว็บ frontend/js/executive.js มีฟังก์ชัน execPolicyKey ที่ต้องทำเหมือนกันทุกประการ)
"""
import json  # อ่าน/เขียนข้อมูล JSON
import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา/แทนที่ข้อความด้วย regex

from backend import db_manager

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "policy_descriptions_th.json")
MAX_DESC_CHARS = 600

_defaults_cache = None


# ทำชื่อ policy ให้เป็นคีย์เทียบกัน ต้องตรงกับ execPolicyKey ใน executive.js
def normalize(name) -> str:
    s = str(name or "").lower().replace("[dtgo]", " ")
    s = re.sub(r"\(\s*sandbox\s*\)", " ", s)
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def load_defaults() -> dict:
    """key (ชื่อที่ normalize แล้ว) -> {name, description, source}"""
    global _defaults_cache
    if _defaults_cache is None:
        with open(DATA_FILE, encoding="utf-8") as f:
            doc = json.load(f)
        out = {}
        for e in doc.get("entries", []):
            for n in e.get("names", []):
                key = normalize(n)
                if key:
                    out[key] = {"name": e["names"][0], "description": e["th"], "description_en": e.get("en") or None,
                                "source": e.get("source", "vendor")}
        _defaults_cache = out
    return _defaults_cache


def get_all() -> dict:
    """ค่าเริ่มต้นรวมกับค่าที่ Analyst แก้ (ค่าที่แก้ชนะ) คีย์ = ชื่อที่ normalize แล้ว"""
    defaults = load_defaults()
    merged = {k: {**v, "default_description": v["description"], "updated_at": None} for k, v in defaults.items()}
    for key, row in db_manager.get_policy_descriptions().items():
        base = defaults.get(key)
        merged[key] = {"name": row["policy_name"] or (base["name"] if base else key),
                       "description": row["description"], "description_en": row.get("description_en") or None,
                       "source": "custom",
                       "default_description": base["description"] if base else None,
                       "updated_at": row["updated_at"]}
    return merged


def missing_english() -> list:
    """คำอธิบายที่ Analyst แก้แต่ยังไม่มีภาษาอังกฤษ (ให้ปุ่ม "แปลรายการที่ยังไม่มีภาษาอังกฤษ" ส่งให้ AI แปล) [(ชื่อ, คำอธิบายไทย)]"""
    return [(row["policy_name"] or key, row["description"]) for key, row in db_manager.get_policy_descriptions().items()
            if row.get("description") and not (row.get("description_en") or "").strip()]


def save(policy_name: str, description: str, description_en: str = "") -> dict:
    """บันทึกคำอธิบายที่ Analyst แก้ (ว่าง = ลบค่าที่แก้ กลับเป็นค่าเริ่มต้น) ValueError ถ้าข้อมูลไม่ถูกต้อง คืนรายการหลังบันทึก (หรือ None ถ้าไม่มีคำอธิบายเลย)"""
    name = str(policy_name or "").strip()
    key = normalize(name)
    if not key or len(name) > 300:
        raise ValueError("policy_name is empty or too long")
    desc = str(description or "").strip()
    if len(desc) > MAX_DESC_CHARS:
        raise ValueError(f"description is too long (max {MAX_DESC_CHARS} characters)")
    desc_en = str(description_en or "").strip()
    if len(desc_en) > MAX_DESC_CHARS * 2:   # ภาษาอังกฤษยาวกว่าไทยได้
        raise ValueError(f"English description is too long (max {MAX_DESC_CHARS * 2} characters)")
    if desc:
        db_manager.save_policy_description(key, name, desc, desc_en or None)
    else:
        db_manager.delete_policy_description(key)
    return {"key": key, "item": get_all().get(key)}
