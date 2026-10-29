"""ตรวจสถานะระบบแบบเบา ๆ สำหรับไอคอนมุมขวาบนของหน้าเว็บ (GET /api/v1/system-status)
ไม่ยิง API ภายนอก (ไม่เสียโควตา) ไม่โหลดโมเดล OCR และไม่ส่งค่า API key ออกไป (บอกแค่ว่ามี/ไม่มี)
สถานะ: ok = พร้อม, warn = ใช้ได้บางส่วน, error = ใช้ไม่ได้"""
import importlib.util  # ตรวจว่ามีไลบรารีติดตั้งอยู่ไหม

from backend import db_manager
from backend import log_parser
from backend import ocr_service
from backend import threat_intel as ti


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


# ตรวจว่ามี key AbuseIPDB/VirusTotal ใน .env (ดูแค่ว่ามี ไม่ยิง API)
def _check_intel():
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
    for key, fn in (("db", _check_db), ("intel", _check_intel), ("ai", _check_ai), ("ocr", _check_ocr)):
        try:
            status, message = fn()
        except Exception as e:   # ตัวตรวจพังเอง = ไม่รู้สถานะ ไม่ให้ทั้ง endpoint ล้ม
            status, message = "error", f"ตรวจสถานะไม่ได้ ({type(e).__name__})"
        items[key] = {"status": status, "message": message}
    return items
