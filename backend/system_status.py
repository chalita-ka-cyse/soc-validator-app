"""ตรวจสถานะระบบแบบเบา ๆ สำหรับไอคอนมุมขวาบนของหน้าเว็บ (GET /api/v1/system-status)
ไม่ยิง API ภายนอก (ไม่เสียโควตา) ไม่โหลดโมเดล OCR และไม่ส่งค่า API key ออกไป (บอกแค่ว่ามี/ไม่มี)
สถานะ: ok = พร้อม, warn = ใช้ได้บางส่วน, error = ใช้ไม่ได้"""
import importlib.util  # ตรวจว่ามีไลบรารีติดตั้งอยู่ไหม
import os
import stat
from datetime import date

from backend import db_manager
from backend import domain_blocklist
from backend import log_parser
from backend import ocr_service
from backend import sso
from backend import threat_intel as ti

# ไฟล์ .env ของแอป (โฟลเดอร์โปรเจกต์ ที่เดียวกับที่ load_dotenv อ่าน)
ENV_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
# วันหมดอายุของ client secret ของ Microsoft (SSO) ดูได้ใน Azure > App registrations > SOC-Validator > Certificates & secrets
# ตั้งใน .env เป็น SOC_SSO_SECRET_EXPIRES=YYYY-MM-DD (หมดแล้วล็อกอินผ่าน Microsoft ไม่ได้ทั้งระบบ จึงเตือนล่วงหน้า)
SSO_SECRET_EXPIRES = os.getenv("SOC_SSO_SECRET_EXPIRES", "").strip()
SECRET_WARN_DAYS = 30   # เหลือไม่เกินกี่วันเริ่มเตือน (สีเหลือง)


# ตรวจสิทธิ์ไฟล์ .env (Linux/macOS): ผู้ใช้อื่นในเครื่องต้องอ่านไม่ได้ (ควรเป็น 600) บน Windows ข้าม
def _env_perm_problem():
    if os.name != "posix" or not os.path.isfile(ENV_PATH):
        return None
    mode = os.stat(ENV_PATH).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        return f"ไฟล์ .env ผู้ใช้อื่นในเครื่องอ่านได้ (สิทธิ์ {stat.S_IMODE(mode):o}) แก้ด้วย chmod 600 .env"
    return None


# ตรวจวันหมดอายุของ client secret ของ SSO คืน (สถานะ, ข้อความ) หรือ None ถ้าไม่ได้เปิด SSO
def _sso_secret_status(today=None):
    if not sso.enabled():
        return None
    if not SSO_SECRET_EXPIRES:
        return "warn", "ยังไม่ได้ตั้ง SOC_SSO_SECRET_EXPIRES (วันหมดอายุของ client secret ของ Microsoft) ใน .env ระบบจึงเตือนล่วงหน้าไม่ได้"
    try:
        expires = date.fromisoformat(SSO_SECRET_EXPIRES)
    except ValueError:
        return "warn", "SOC_SSO_SECRET_EXPIRES ใน .env ต้องเป็นรูปแบบ YYYY-MM-DD"
    days = (expires - (today or date.today())).days
    if days < 0:
        return "error", f"client secret ของ Microsoft หมดอายุแล้ว ({expires.isoformat()}) ล็อกอินผ่าน Microsoft ไม่ได้ ต้องสร้าง secret ใหม่ใน Azure"
    if days <= SECRET_WARN_DAYS:
        return "warn", f"client secret ของ Microsoft จะหมดอายุในอีก {days} วัน ({expires.isoformat()}) สร้าง secret ใหม่ใน Azure แล้วแก้ .env"
    return "ok", f"client secret ของ Microsoft ใช้ได้อีก {days} วัน ({expires.isoformat()})"


# รวมผลตรวจความปลอดภัยของการตั้งค่า (สิทธิ์ .env + secret ที่มีวันหมดอายุ) ไม่ส่งค่าลับออกไป
def _check_secrets(today=None):
    order = {"ok": 0, "warn": 1, "error": 2}
    found = []
    perm = _env_perm_problem()
    if perm:
        found.append(("warn", perm))
    sso_status = _sso_secret_status(today)
    if sso_status:
        found.append(sso_status)
    if not found:
        return "ok", "การตั้งค่าความปลอดภัยปกติ"
    worst = max((s for s, _ in found), key=lambda s: order[s])
    return worst, " / ".join(m for _, m in found)


# ข้อความเตือนตอนเปิดแอป (พิมพ์ลงเทอร์มินัล/app.log) เฉพาะที่ไม่ปกติ
def startup_warnings():
    status, message = _check_secrets()
    return [] if status == "ok" else [f"⚠️ [ความปลอดภัย] {message}"]


# ตรวจว่าเปิดฐานข้อมูลได้
def _check_db():
    try:
        conn = db_manager.get_connection()
        try:
            conn.execute("SELECT 1").fetchone()
        finally:
            conn.close()
        return "ok", "ฐานข้อมูลพร้อมใช้งาน"
    except Exception as e:
        return "error", f"เปิดฐานข้อมูลไม่ได้ ({type(e).__name__})"


# ตรวจ key + รายชื่อ DNS blocklist รวมเป็นไอคอนเดียว (ตัวที่แย่กว่าชนะ; blocklist ทำให้แย่สุดแค่ warn)
def _check_intel():
    status, message = _check_intel_keys()
    bl = domain_blocklist.status()   # None = ปิดอัปเดตและไม่เคยมีรายชื่อ (ไม่ได้ใช้)
    if bl:
        if status == "ok" and bl[0] != "ok":
            status = bl[0]
        message = f"{message} / {bl[1]}"
    return status, message


# ตรวจว่ามี key AbuseIPDB/VirusTotal ใน .env (ดูแค่ว่ามี ไม่ยิง API)
def _check_intel_keys():
    has_abuse, has_vt = bool(ti.ABUSEIPDB_KEYS), bool(ti.VIRUSTOTAL_KEYS)
    if has_abuse and has_vt:
        return "ok", "Threat Intel พร้อม (มี key AbuseIPDB และ VirusTotal)"
    if has_abuse:
        return "warn", "ไม่มี key VirusTotal ใน .env (AbuseIPDB และ IP Quick Check ใช้ได้)"
    if has_vt:
        return "warn", "ไม่มี key AbuseIPDB ใน .env (IP Quick Check ใช้ไม่ได้)"
    return "error", "ไม่มี key AbuseIPDB / VirusTotal ใน .env (วิเคราะห์ได้แต่ไม่มีข้อมูล Threat Intel)"


# ตรวจว่ามี OPENROUTER_API_KEY ใน .env
def _check_ai():
    if (log_parser.OPENROUTER_API_KEY or "").strip():
        return "ok", "AI พร้อม (มี key OpenRouter)"
    return "error", "ไม่มี OPENROUTER_API_KEY ใน .env (AI เขียนคำวิเคราะห์ไม่ได้)"


# ตรวจว่าติดตั้ง EasyOCR แล้วและโมเดลโหลดหรือยัง
def _check_ocr():
    if importlib.util.find_spec("easyocr") is None:
        return "error", "ไม่ได้ติดตั้ง EasyOCR (อ่านรูปไม่ได้)"
    if getattr(ocr_service, "_readers", None):
        return "ok", "OCR พร้อม (โหลดโมเดลแล้ว)"
    return "ok", "OCR พร้อม (โมเดลจะโหลดตอนใช้งานครั้งแรก)"


# รวมผลตรวจทุกส่วน คืนเป็น {ชื่อ: {status, message}} (ตัวตรวจพังก็ไม่ทำให้ทั้งหมดล้ม)
def get_system_status():
    items = {}
    for key, fn in (("db", _check_db), ("intel", _check_intel), ("ai", _check_ai), ("ocr", _check_ocr), ("secrets", _check_secrets)):
        try:
            status, message = fn()
        except Exception as e:   # ตัวตรวจพังเอง = ไม่รู้สถานะ ไม่ให้ทั้ง endpoint ล้ม
            status, message = "error", f"ตรวจสถานะไม่ได้ ({type(e).__name__})"
        items[key] = {"status": status, "message": message}
    return items
