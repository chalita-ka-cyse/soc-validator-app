import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา/แทนที่ข้อความด้วย regex
import sys  # ข้อมูลระบบ/ตัวรันโปรแกรม (เช่น argv, exit)
import time  # เวลาและหน่วงเวลา
import webbrowser  # สั่งเปิดเบราว์เซอร์
import threading  # รันงานเบื้องหลังด้วย thread
import asyncio  # งานเบื้องหลังใน event loop (สำรอง DB รายวัน)
import logging  # ตัดค่าลับออกจาก log การเข้าเว็บของ uvicorn
from contextlib import asynccontextmanager  # lifespan ของแอป (เริ่ม/หยุดงานเบื้องหลัง)
from typing import List, Optional  # ชนิดข้อมูลสำหรับ type hint

from urllib.parse import urlparse  # แยกส่วนประกอบของ URL

from fastapi import FastAPI, HTTPException, File, UploadFile, Form, Response, Query, Request, Depends  # เฟรมเวิร์กสร้าง API
from fastapi.staticfiles import StaticFiles  # เสิร์ฟไฟล์หน้าเว็บ (static)
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse  # ชนิดคำตอบแบบต่าง ๆ ของ FastAPI
from pydantic import BaseModel  # ตรวจรูปแบบข้อมูลที่ส่งเข้า API

from backend import auth
from backend import auth_api
from backend import db_manager
from backend import ip_check as ip_check_service
from backend import export_xlsx
from backend import policy_info
from backend import system_status
from backend.ocr_service import extract_text_from_file, FileRejectedError, PdfPasswordError
from backend.log_parser import process_log_analysis, analyze_raw_evidence
from backend import log_parser   # log_parser.translate_to_english (เรียกผ่านโมดูล ให้ smoke test แทนที่ได้)
from backend import excel_evidence
from backend import vendor_sla_import
from backend import mitre_ref
from backend import vendor_sla
from backend import bulk_import
from backend import domain_blocklist   # รายชื่อ DNS blocklist อัปเดตวันละครั้งด้วยงานเบื้องหลัง
from starlette.concurrency import run_in_threadpool  # อ่านไฟล์ Excel ใน thread แยก ไม่ให้คำขออื่นค้าง
from starlette.exceptions import HTTPException as StarletteHTTPException  # ดัก error ทุกตัวเพื่อแปลข้อความตามภาษา
from fastapi.exception_handlers import http_exception_handler  # ตัวตอบ error มาตรฐานของ FastAPI
from backend import messages_en  # ตารางแปลข้อความ error เป็นภาษาอังกฤษ (TH/EN)

# -----------------------------------------------
# 🎯 Helper หา Path สำหรับ PyInstaller (.exe)
# -----------------------------------------------
def get_frontend_path():
    if hasattr(sys, '_MEIPASS'):
        return os.path.join(sys._MEIPASS, 'frontend')
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'frontend')

frontend_path = get_frontend_path()

# Init Database
db_manager.init_db()
db_manager.backup_database()   # สำรอง DB วันละครั้งตอนเปิดโปรแกรม (ไม่ล้มถ้าสำรองไม่ได้)
auth.init_auth_tables()        # ตารางล็อกอิน (users / sessions / audit_log)

# สำรองรายวันระหว่างแอปรันต่อเนื่อง (9 ธ.ค. 2026): บน server แอปเปิดค้างหลายวัน การสำรองตอนเปิดโปรแกรมอย่างเดียวจึงไม่เกิดทุกวัน
# ตรวจทุก BACKUP_CHECK_SECONDS วินาที backup_database() ข้ามเองถ้าวันนี้สำรองแล้ว และไม่ raise (สำรองไม่ได้ = พิมพ์เตือนลงเทอร์มินัล)
BACKUP_CHECK_SECONDS = 3600


async def _daily_backup_loop():
    while True:
        await asyncio.sleep(BACKUP_CHECK_SECONDS)
        await run_in_threadpool(db_manager.backup_database)   # ทำใน thread แยก ไม่ให้คำขออื่นค้างระหว่างสำรอง


# อัปเดตรายชื่อ DNS blocklist (HaGeZi/OISD) วันละครั้ง (23 ธ.ค. 2026): ตอนเปิดแอปอัปเดตทันทีถ้ายังไม่มี/เก่าเกิน 24 ชม.
# แล้วตรวจทุก BACKUP_CHECK_SECONDS ดาวน์โหลดใน thread แยก ล้มก็ใช้รายชื่อเดิมต่อ ปิดได้ด้วย SOC_BLOCKLIST_UPDATE=0
async def _blocklist_update_loop():
    while True:
        try:
            await run_in_threadpool(domain_blocklist.update_if_needed)
        except Exception as e:   # ไม่ให้งานเบื้องหลังหยุดถาวร
            print(f"⚠️ [Blocklist] อัปเดตไม่สำเร็จ ({type(e).__name__}: {e})")
        await asyncio.sleep(BACKUP_CHECK_SECONDS)


class _RedactQueryFilter(logging.Filter):
    """log การเข้าเว็บของ uvicorn (app.log) จดที่อยู่พร้อม query string ทั้งหมด ตัดค่าที่เป็นความลับออกก่อนจด
    เช่น /api/v1/auth/sso/callback?code=...&state=... ที่ Microsoft ส่งกลับมา (ใช้ได้ครั้งเดียว + PKCE แต่ไม่ควรค้างใน log)
    คงชื่อพารามิเตอร์ไว้ (code=[redacted]) ให้ยังไล่ปัญหาได้"""
    _SECRET_PARAM_RE = re.compile(r"(?i)([?&](?:code|state|session_state|id_token|access_token|token|password|client_secret)=)[^&#\s]*")

    def filter(self, record):
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str) and "?" in args[2]:
            record.args = args[:2] + (self._SECRET_PARAM_RE.sub(r"\1[redacted]", args[2]),) + args[3:]
        return True


def _install_log_redaction():
    """ติดตัวกรองที่ logger access ของ uvicorn (เรียกตอนเริ่มแอป หลัง uvicorn ตั้งค่า logging ของตัวเองแล้ว) ไม่ติดซ้ำ"""
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _RedactQueryFilter) for f in access.filters):
        access.addFilter(_RedactQueryFilter())


@asynccontextmanager
async def _lifespan(_app):
    _install_log_redaction()
    for warning in system_status.startup_warnings():   # สิทธิ์ .env / secret ใกล้หมดอายุ (ลง app.log)
        print(warning)
    tasks = [asyncio.create_task(_daily_backup_loop())]
    if domain_blocklist.AUTO_UPDATE:
        tasks.append(asyncio.create_task(_blocklist_update_loop()))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()


# ปิดหน้า /docs /redoc /openapi.json (คนที่ไม่ล็อกอินจะเห็นรายการ API ทั้งหมด)
app = FastAPI(title="Log Validation API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan)


# TH/EN เฟส 3c: ผู้ใช้เลือก EN (cookie soc_lang=en) -> แปลข้อความ error ไทยเป็นอังกฤษตามตารางใน backend/messages_en.py (header เดิมคงไว้)
@app.exception_handler(StarletteHTTPException)
async def _localized_http_exception(request: Request, exc: StarletteHTTPException):
    if isinstance(exc.detail, str) and messages_en.wants_english(request):
        exc = StarletteHTTPException(status_code=exc.status_code, detail=messages_en.to_english(exc.detail), headers=exc.headers)
    return await http_exception_handler(request, exc)

# ไม่เปิด CORS: หน้าเว็บกับ API อยู่เซิร์ฟเวอร์เดียวกัน (เว็บอื่นจึงอ่านข้อมูลผ่านเบราว์เซอร์ไม่ได้)

# โฮสต์เพิ่มเติมที่ยอมรับเป็น Origin ของคำขอเขียนข้อมูล (คั่นด้วยจุลภาค) ปกติไม่ต้องตั้ง ใช้เมื่ออยู่หลัง proxy ที่เปลี่ยนชื่อโฮสต์
ALLOWED_ORIGIN_HOSTS = {h.strip() for h in os.getenv("SOC_ALLOWED_ORIGINS", "").split(",") if h.strip()}

# Content-Security-Policy (9 ธ.ค. 2026): หน้าเว็บโหลดสคริปต์/ฟอนต์/สไตล์ได้เฉพาะจากเซิร์ฟเวอร์นี้ + CDN ที่อนุญาต และส่งข้อมูลออกได้เฉพาะเซิร์ฟเวอร์นี้
# (ถ้ามีสคริปต์แปลกปลอมหลุดเข้ามา จะโหลดสคริปต์จากเว็บอื่นหรือส่งข้อมูล Ticket ออกไปเว็บอื่นไม่ได้)
# script-src ต้องมี 'unsafe-inline' เพราะปุ่มในหน้าเว็บใช้ onclick ในตัว HTML; style-src ต้องมีเพราะมี style="..." และ <style> ในหน้าพิมพ์รายงาน
# เพิ่มโดเมนภายนอกใหม่ต้องแก้ทั้งที่นี่ + index.html + รายการใน smoke_test.py; ปิดชั่วคราวได้ด้วย SOC_CSP=0 ใน .env (ทางฉุกเฉินถ้าหน้าเว็บพัง)
CSP_ENABLED = os.getenv("SOC_CSP", "1") != "0"
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "frame-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "object-src 'none'",
])
# header ความปลอดภัยเพิ่มเติม (9 ธ.ค. 2026) ใส่ในแอปเพราะอุปกรณ์ HTTPS เป็นของ IT แก้เองไม่ได้
# Referrer-Policy: กดลิงก์ออกไปเว็บอื่น (เช่น attack.mitre.org) ไม่ส่งที่อยู่หน้าเว็บ/พารามิเตอร์ของแอปไปด้วย
REFERRER_POLICY = "same-origin"
# Permissions-Policy: ปิดกล้อง/ไมค์/ตำแหน่ง ฯลฯ ที่แอปไม่ได้ใช้ เปิดเฉพาะที่ใช้จริง: เต็มจอ (โหมดพรีเซนต์) + คัดลอกข้อความ (ปุ่ม copy)
PERMISSIONS_POLICY = ", ".join([
    "camera=()", "microphone=()", "geolocation=()", "payment=()", "usb=()", "serial=()", "bluetooth=()",
    "magnetometer=()", "gyroscope=()", "accelerometer=()", "display-capture=()",
    "fullscreen=(self)", "clipboard-write=(self)",
])
# HSTS: บอกเบราว์เซอร์ให้เข้าผ่าน HTTPS เสมอ 1 ปี ส่งเฉพาะเมื่อ SOC_COOKIE_SECURE=1 (เปิดผ่าน HTTPS)
# ไม่ใส่ includeSubDomains/preload เพราะโดเมนหลักของบริษัทไม่ใช่ของแอปนี้
HSTS_VALUE = "max-age=31536000"

# คนที่ยังไม่ล็อกอินส่งข้อมูลได้ไม่เกินขนาดนี้ (FastAPI อ่านไฟล์ทั้งก้อนก่อนตรวจสิทธิ์ จึงต้องกันที่ด่านนี้)
ANON_MAX_BODY_BYTES = 1024 * 1024
# เพดานรวมของทุกคน รวมคนที่ล็อกอินแล้ว (เจ้าของกำหนด 4 พ.ย. 2026 กันไฟล์ใหญ่มากทำให้หน่วยความจำเต็ม; PDF รายงาน vendor ปกติเล็กกว่านี้มาก)
MAX_UPLOAD_MB = 30
MAX_BODY_BYTES = MAX_UPLOAD_MB * 1024 * 1024

# ด่านตรวจทุกคำขอ: กันข้อมูลใหญ่จากคนไม่ล็อกอิน, กัน CSRF ตรวจ Origin ของคำขอที่แก้ข้อมูล และใส่ security header ในคำตอบ
@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # ตั้ง SOC_TRUSTED_PROXIES แล้ว: เครื่องอื่นที่ต่อเข้าพอร์ตแอปตรง ๆ (ไม่ผ่านอุปกรณ์ HTTPS) ถูกปฏิเสธก่อนทำอย่างอื่น
    if auth.direct_access_blocked(request):
        return JSONResponse({"detail": messages_en.localize(request, "กรุณาเข้าใช้งานผ่านที่อยู่เว็บ HTTPS ของระบบ")}, status_code=403)
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        # ไม่บอกขนาดล่วงหน้า (chunked) หรือใหญ่เกิน -> ต้องมี session ที่ใช้ได้ ไม่งั้นตอบ 401 ทันทีโดยไม่อ่านข้อมูล
        length = request.headers.get("content-length")
        try:
            too_big = int(length) > ANON_MAX_BODY_BYTES if length is not None else "chunked" in request.headers.get("transfer-encoding", "").lower()
        except ValueError:
            too_big = True
        if too_big and not auth.user_from_token(request.cookies.get(auth.SESSION_COOKIE), touch=False):
            return JSONResponse({"detail": messages_en.localize(request, "กรุณาเข้าสู่ระบบก่อนส่งข้อมูลหรือไฟล์ขนาดใหญ่")}, status_code=401)
        # ล็อกอินแล้ว: ยังต้องบอกขนาดล่วงหน้า (หน้าเว็บบอกเสมอ) และไม่เกินเพดานรวม ตรวจก่อนอ่านข้อมูลเข้าหน่วยความจำ
        if too_big:
            if length is None or not length.isdigit():
                return JSONResponse({"detail": messages_en.localize(request, "คำขอต้องระบุขนาดข้อมูล (Content-Length)")}, status_code=411)
            if int(length) > MAX_BODY_BYTES:
                return JSONResponse({"detail": messages_en.localize(request, f"ไฟล์ใหญ่เกิน {MAX_UPLOAD_MB} MB กรุณาลดขนาดหรือแบ่งไฟล์แล้วอัปโหลดใหม่")}, status_code=413)
    # กัน CSRF ซ้ำอีกชั้นนอกจาก cookie SameSite=Strict: คำขอที่แก้ข้อมูลต้องมาจากหน้าเว็บของเซิร์ฟเวอร์นี้เอง
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        origin = request.headers.get("origin")
        if origin:
            allowed = {request.headers.get("host", "")} | ALLOWED_ORIGIN_HOSTS
            if auth.from_trusted_proxy(request):
                allowed.add(request.headers.get("x-forwarded-host", ""))
            if urlparse(origin).netloc not in allowed:
                return JSONResponse({"detail": messages_en.localize(request, "Origin ไม่ได้รับอนุญาต")}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = REFERRER_POLICY
    response.headers["Permissions-Policy"] = PERMISSIONS_POLICY
    if auth.COOKIE_SECURE:   # เปิดผ่าน HTTPS เท่านั้น (ส่งบน http ไม่มีผล และทำให้ทดสอบในเครื่องยุ่ง)
        response.headers["Strict-Transport-Security"] = HSTS_VALUE
    if CSP_ENABLED:
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"   # ข้อมูลเคส/บัญชีห้ามถูกแคชไว้ในเบราว์เซอร์
    elif "cache-control" not in response.headers:
        # หน้าเว็บ/JS/CSS: ให้เบราว์เซอร์ถามเซิร์ฟเวอร์ทุกครั้ง (ไฟล์ไม่เปลี่ยน = 304 ใช้ของเดิม) กันใช้ JS เก่าหลังอัปเดตโค้ด
        response.headers["Cache-Control"] = "no-cache"
    return response

app.include_router(auth_api.router)

# -----------------------------------------------
# 🎨 Mount Frontend Routes & Static Files
# -----------------------------------------------
if os.path.exists(os.path.join(frontend_path, "js")):
    app.mount("/js", StaticFiles(directory=os.path.join(frontend_path, "js")), name="js")

if os.path.exists(os.path.join(frontend_path, "css")):
    app.mount("/css", StaticFiles(directory=os.path.join(frontend_path, "css")), name="css")

# ต่อ ?v=เวลาแก้ไฟล์ ท้าย js/*.js และ css/*.css ใน index.html ตอนส่ง (ไฟล์ index.html บนดิสก์ไม่เปลี่ยน)
# กันเบราว์เซอร์หรืออุปกรณ์ HTTPS/proxy ของ IT ใช้ไฟล์ JS เก่าหลังอัปเดตโค้ด (เคยทำให้ปุ่มใหม่กดไม่ได้ 4 ธ.ค. 2026)
_ASSET_REF_RE = re.compile(r'((?:src|href)=")((?:js|css)/[\w.\-]+\.(?:js|css))(")')

def _versioned_index(html: str) -> str:
    def repl(m):
        path = os.path.join(frontend_path, *m.group(2).split("/"))
        try:
            ver = int(os.path.getmtime(path))
        except OSError:
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}?v={ver}{m.group(3)}"
    return _ASSET_REF_RE.sub(repl, html)

# ส่งหน้า index.html ให้เบราว์เซอร์
@app.get("/")
async def read_root():
    index_file = os.path.join(frontend_path, "index.html")
    if os.path.exists(index_file):
        with open(index_file, encoding="utf-8") as f:
            return HTMLResponse(_versioned_index(f.read()))
    raise HTTPException(status_code=404, detail="index.html not found in frontend directory")

# -----------------------------------------------
# 🚀 API Endpoints
# -----------------------------------------------
def _server_error(message: str) -> HTTPException:
    """error 500: พิมพ์รายละเอียดลงเทอร์มินัลที่รัน main.py แต่ตอบหน้าเว็บด้วยข้อความกลาง ๆ (ไม่เผยชื่อตาราง/path/ข้อความ error ภายใน)"""
    import traceback
    traceback.print_exc()
    return HTTPException(status_code=500, detail=f"{message} (ดูรายละเอียดในหน้าต่างเทอร์มินัลที่รันโปรแกรม)")

class LogPayload(BaseModel):
    raw_log: str
    manual_incident_id: Optional[str] = None
    from_image: bool = False   # True เมื่อข้อความมาจากการ OCR รูป (ใช้ติดธงให้ตรวจซ้ำ)
    vendor_notify: Optional[str] = None   # เวลาแจ้งของ vendor ที่ Analyst กรอกเอง (TTI -> TTN เช่น "3 นาที") ใช้แทนค่าที่อ่านจากเนื้อเมล

# รูปแบบข้อมูลที่รับเมื่อ Analyst Override Verdict
class OverridePayload(BaseModel):
    incident_id: str
    new_verdict: str
    remark_category: str
    remark_detail: Optional[str] = ""
    service_impact: Optional[str] = None   # individual | degraded | partial_outage | total_outage

# รับ log เป็นข้อความ วิเคราะห์ (Verdict/Severity/AI/Threat Intel) แล้วบันทึกลง DB
@app.post("/api/v1/parse-and-validate")
async def parse_and_validate(payload: LogPayload, user: dict = Depends(auth.require("analyze"))):
    if not payload.raw_log.strip():
        raise HTTPException(status_code=400, detail="Log content is empty")
    # ตรวจช่องเวลาแจ้งก่อนเรียก AI (กรอกผิดรูปแบบ = 400 ไม่เสียค่า AI)
    try:
        manual_notify = vendor_sla.parse_duration_text(payload.vendor_notify)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        result = await process_log_analysis(payload.raw_log, payload.manual_incident_id, from_image=payload.from_image)
    except Exception as e:
        # ปล่อยให้หลุดจะได้ 500 ข้อความธรรมดาที่หน้าเว็บอ่านไม่ได้ จึงพิมพ์ traceback ลงเทอร์มินัลและตอบเป็น JSON
        raise _server_error("วิเคราะห์ Log ไม่สำเร็จ")
    if manual_notify is not None:
        result["vendor_notify_minutes"] = manual_notify   # ค่าที่ Analyst กรอกชนะค่าที่อ่านจากเนื้อเมล

    existing_incident = db_manager.get_incident_by_id(result["incident_id"])
    
    is_duplicate = False
    prev_time = None
    
    if existing_incident:
        is_duplicate = True
        prev_time = existing_incident.get("created_at")

    try:
        db_manager.save_incident(result)
    except Exception:
        raise _server_error("บันทึกลง Database ไม่สำเร็จ")
    auth.audit(user, "analyze", result["incident_id"], "วิเคราะห์ซ้ำ" if is_duplicate else "Ticket ใหม่")

    # เคสที่เคยถูก Analyst Override: แสดง severity ตามที่บันทึกจริงใน DB ไม่ใช่ค่าจากการวิเคราะห์รอบใหม่
    saved = db_manager.get_incident_by_id(result["incident_id"])
    if saved and saved.get("override_verdict"):
        result["override_verdict"] = saved["override_verdict"]
        result["internal_severity"] = saved["internal_severity"]
    
    result["is_duplicate"] = is_duplicate
    result["previous_analyzed_at"] = prev_time
    
    return result

ALLOWED_UPLOAD_EXTS = {"pdf", "png", "jpg", "jpeg", "json", "txt"}  # ชนิดไฟล์ที่อัปโหลดได้

# รับไฟล์ PDF/รูป/json/txt ดึงข้อความ (รูปใช้ OCR) แล้ววิเคราะห์ต่อเหมือน parse-and-validate
@app.post("/api/v1/upload-file")
async def upload_file(file: UploadFile = File(...), manual_incident_id: Optional[str] = Form(None),
                      vendor_notify: Optional[str] = Form(None),
                      pdf_password: Optional[str] = Form(None),
                      user: dict = Depends(auth.require("analyze"))):
    _t0 = time.perf_counter()
    # รับเฉพาะชนิดไฟล์ที่ระบบอ่านได้ (ขนาดจำกัดที่ด่าน middleware: MAX_UPLOAD_MB) ตรวจจากนามสกุล; เนื้อไฟล์จริงตรวจต่อใน ocr_service.check_file_signature
    fname = (file.filename or "").strip()
    ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
    if ext not in ALLOWED_UPLOAD_EXTS:
        raise HTTPException(status_code=400, detail="รองรับเฉพาะไฟล์ .pdf .png .jpg .jpeg .json .txt เท่านั้น")
    try:   # ตรวจช่องเวลาแจ้งก่อนอ่านไฟล์/OCR
        vendor_sla.parse_duration_text(vendor_notify)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    contents = await file.read()
    # PDF มีรหัสผ่าน: หน้าเว็บเด้งหน้าต่างถามรหัส แล้วส่งมาใน pdf_password ปลดรหัสในหน่วยความจำ (ไม่บันทึกรหัส/ไฟล์ที่ปลดแล้ว ไม่จดใน audit)
    # header X-Pdf-Password บอกหน้าเว็บว่าต้องถามรหัส (required) หรือรหัสผิด (wrong)
    if ext == "pdf" and pdf_password:
        try:
            contents = bulk_import._decrypt(contents, fname, pdf_password[:200])
        except bulk_import.BulkImportError as e:
            raise HTTPException(status_code=400, detail=str(e), headers={"X-Pdf-Password": "wrong"})
        except Exception:
            raise _server_error("อ่านไฟล์ไม่สำเร็จ")
    try:
        extracted_text = await extract_text_from_file(contents, file.filename)
    except FileRejectedError as e:   # PDF มีรหัสผ่าน / หน้าเกิน: ข้อความไทยที่ตั้งใจบอกผู้ใช้
        headers = {"X-Pdf-Password": "required"} if isinstance(e, PdfPasswordError) else None
        raise HTTPException(status_code=400, detail=str(e), headers=headers)
    except Exception:
        raise _server_error("อ่านไฟล์ไม่สำเร็จ")
    print(f"[timing] {file.filename}: อ่านไฟล์/OCR {time.perf_counter() - _t0:.1f}s")
    is_image = ext in ("png", "jpg", "jpeg")
    payload = LogPayload(raw_log=extracted_text, manual_incident_id=manual_incident_id, from_image=is_image, vendor_notify=vendor_notify)
    # 🎯 ใส่ await เพิ่มตรงนี้ครับ
    _t1 = time.perf_counter()
    result = await parse_and_validate(payload, user)
    print(f"[timing] {file.filename}: วิเคราะห์+บันทึกรวม {time.perf_counter() - _t1:.1f}s | ทั้งหมด {time.perf_counter() - _t0:.1f}s")
    return result

# ---------- นำเข้า PDF หลายไฟล์ผ่านหน้าเว็บ (backend/bulk_import.py) ----------
# start -> files (ทีละชุด ไม่เกินเพดานต่อคำขอ) -> run -> หน้าเว็บถาม GET ทุกไม่กี่วินาที; มีงานได้ทีละ 1 งานทั้งระบบ
class BulkStartPayload(BaseModel):
    force: bool = False               # วิเคราะห์ซ้ำและทับ Ticket ที่มีอยู่แล้ว (เสียค่า AI ซ้ำ)
    password: Optional[str] = None    # รหัสผ่าน PDF (เก็บในหน่วยความจำระหว่างทำงานเท่านั้น)


def _bulk_call(fn, *args):
    try:
        return bulk_import.job_view(fn(*args))
    except bulk_import.BulkImportError as e:
        raise HTTPException(status_code=e.status, detail=str(e))


@app.post("/api/v1/bulk-import/start")
async def bulk_import_start(payload: BulkStartPayload, user: dict = Depends(auth.require("analyze"))):
    return _bulk_call(bulk_import.create_job, user, payload.force, (payload.password or "")[:200])


@app.post("/api/v1/bulk-import/{job_id}/files")
async def bulk_import_files(job_id: str, files: List[UploadFile] = File(...), user: dict = Depends(auth.require("analyze"))):
    items = [(f.filename, await f.read()) for f in files]
    return _bulk_call(bulk_import.add_files, job_id, items)


@app.post("/api/v1/bulk-import/{job_id}/run")
async def bulk_import_run(job_id: str, user: dict = Depends(auth.require("analyze"))):
    return _bulk_call(bulk_import.start_job, job_id)


@app.post("/api/v1/bulk-import/{job_id}/cancel")
async def bulk_import_cancel(job_id: str, user: dict = Depends(auth.require("analyze"))):
    return _bulk_call(bulk_import.cancel_job, job_id)


@app.get("/api/v1/bulk-import/current")
async def bulk_import_current(user: dict = Depends(auth.require("analyze"))):
    return bulk_import.job_view(bulk_import.current_job())


@app.get("/api/v1/bulk-import/{job_id}")
async def bulk_import_status(job_id: str, user: dict = Depends(auth.require("analyze"))):
    return _bulk_call(bulk_import.get_job, job_id)


# เติมข้อมูลอ้างอิง MITRE ที่คำนวณสดจากรหัส technique + Log Source ที่บันทึกไว้ (ไม่เก็บใน DB จึงใช้ได้กับ Ticket เก่าด้วย)
# mitre_mitigations = วิธีป้องกัน, mitre_detections = log ที่ MITRE แนะนำเทียบกับชนิด Log Source ของ Ticket
def _with_mitre_ref(row):
    if isinstance(row, dict):
        row["mitre_mitigations"] = mitre_ref.mitigations_for(row.get("mitre_technique") or "")
        row["mitre_detections"] = mitre_ref.detections_for(row.get("mitre_technique") or "", row.get("log_source") or "")
    return row


# แนบ Raw Log ที่ vendor ส่งมาภายหลัง (.xlsx / .csv) ให้ Ticket ที่มีอยู่แล้ว: สรุปไฟล์ ตรวจ IP แล้วให้ AI วิเคราะห์ร่วมกับข้อมูล Ticket
# ไม่เปลี่ยน Verdict / Severity / ชื่อ Policy (ใช้เมื่อค้น raw log ใน SIEM ไม่เจอแล้ว vendor หาให้เป็นไฟล์)
@app.post("/api/v1/incidents/{incident_id}/raw-evidence")
async def upload_raw_evidence(incident_id: str, file: UploadFile = File(...), user: dict = Depends(auth.require("analyze"))):
    fname = os.path.basename((file.filename or "").replace("\\", "/")).strip()[:200]
    ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
    if ext not in excel_evidence.ALLOWED_EXTS:
        raise HTTPException(status_code=400, detail="รองรับเฉพาะไฟล์ .xlsx และ .csv (ไฟล์ .xls รุ่นเก่าให้เปิดใน Excel แล้วบันทึกเป็น .xlsx ก่อน)")
    incident = db_manager.get_incident_by_id(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"ไม่พบ Ticket {incident_id[:60]} กรุณาวิเคราะห์รายงาน PDF ของ Ticket นี้ก่อน แล้วค่อยแนบ Raw Log")
    contents = await file.read()
    try:
        evidence = await run_in_threadpool(excel_evidence.summarize, contents, fname)
    except excel_evidence.EvidenceFileError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise _server_error("อ่านไฟล์ไม่สำเร็จ")
    try:
        result = await analyze_raw_evidence(incident, evidence)
    except Exception:
        raise _server_error("วิเคราะห์ Raw Log ไม่สำเร็จ")
    ai = result["ai"]
    record = {
        "file": fname, "uploaded_by": user.get("username"), "uploaded_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "event_count": evidence["event_count"], "truncated": evidence["truncated"],
        "time_first": evidence["time_first"], "time_last": evidence["time_last"],
        "summary_text": evidence["summary_text"],
        "suggestions": evidence.get("suggestions") or {},   # ค่าที่เสนอให้ Analyst เลือกแทน Hostname/Username/IP (คนต้องยืนยันเอง)
        "intel_status": result["intel"]["status"], "ip_intel": result["intel"]["details"][:50],
        "ai_status": ai.get("ai_status"), "ai_error": ai.get("ai_error") if ai.get("ai_status") != "ok" else None,
    }
    try:
        saved = db_manager.save_raw_evidence(incident_id, record, ai, result["review_reasons"])
    except Exception:
        raise _server_error("บันทึกลง Database ไม่สำเร็จ")
    if saved is None:
        raise HTTPException(status_code=404, detail=f"ไม่พบ Ticket {incident_id[:60]}")
    auth.audit(user, "raw_evidence", incident_id, f"{evidence['event_count']} เหตุการณ์; AI={ai.get('ai_status')}")
    saved = _with_mitre_ref(saved)   # AI อาจเลือกรหัส MITRE ใหม่ (Ticket ที่เดิมเป็น N/A) ให้หน้า Ticket แสดงตามรหัสล่าสุด
    return {"incident": saved, "event_count": evidence["event_count"], "ai_status": ai.get("ai_status"),
            "review_reasons": result["review_reasons"]}

# นำเข้าเวลาแจ้งของ vendor (vendor_notify_minutes) จากไฟล์ Excel/CSV ของ vendor (ปุ่มในแท็บ History)
# apply=0 แสดงตัวอย่างอย่างเดียว ไม่บันทึก / apply=1 บันทึก; overwrite=1 ทับค่าเดิมที่ต่างจากไฟล์ (0 = ข้าม)
@app.post("/api/v1/vendor-sla/import")
async def import_vendor_sla(file: UploadFile = File(...), apply: bool = Form(False), overwrite: bool = Form(False),
                            user: dict = Depends(auth.require("edit_cases"))):
    fname = os.path.basename((file.filename or "").replace("\\", "/")).strip()[:200]
    contents = await file.read()
    try:
        parsed = await run_in_threadpool(vendor_sla_import.read_file, contents, fname)
    except excel_evidence.EvidenceFileError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise _server_error("อ่านไฟล์ไม่สำเร็จ")
    try:
        current = db_manager.get_vendor_notify_minutes([r[1] for r in parsed["rows"]])
        plan = vendor_sla_import.build_plan(parsed, current, overwrite)
        saved = db_manager.set_vendor_notify_bulk(plan["updates"]) if apply else 0
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    if apply:
        c = plan["counts"]
        auth.audit(user, "vendor_sla_import", f"{saved} Ticket",
                   f"ใหม่ {c['new']}; ทับ {c['changed']}; ข้าม {c['skipped']}; เท่าเดิม {c['same']}; "
                   f"ไม่มีในระบบ {c['missing']}; อ่านไม่ออก {c['errors']}")
    return {"applied": bool(apply), "saved": saved, "counts": plan["counts"], "items": plan["items"],
            "errors": parsed["errors"][:500], "columns": parsed["columns"], "sheet": parsed["sheet"],
            "truncated": parsed["truncated"]}

# Analyst ยืนยัน/เปลี่ยน Verdict และผลกระทบต่อบริการ แล้วคำนวณ Internal Severity ใหม่
@app.put("/api/v1/override-verdict")
async def override_verdict(payload: OverridePayload, user: dict = Depends(auth.require("override"))):
    if payload.new_verdict not in ("True Positive", "False Positive"):
        raise HTTPException(status_code=400, detail="new_verdict must be 'True Positive' or 'False Positive'")
    if payload.service_impact and payload.service_impact not in ("individual", "degraded", "partial_outage", "total_outage"):
        raise HTTPException(status_code=400, detail="invalid service_impact")
    try:
        change = db_manager.update_verdict_override(
            payload.incident_id,
            payload.new_verdict,
            payload.remark_category,
            payload.remark_detail,
            payload.service_impact or None
        )
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    if change is None:
        raise HTTPException(status_code=404, detail=f"Incident {payload.incident_id} not found")
    auth.audit(user, "override_verdict", payload.incident_id,
               f"{payload.new_verdict}; เหตุผล={payload.remark_category}; ผลกระทบ={payload.service_impact or '-'}")
    return {"status": "success", "message": "Verdict & Remark updated successfully", **change}

# รูปแบบข้อมูลที่รับเมื่อตั้งสถานะ Ticket ทีละรายการ
class CaseStatusPayload(BaseModel):
    incident_id: str
    status: str                                # pending | in_progress | closed
    assigned_team: Optional[str] = None        # Security | Infra | Security / Infra | Security / Support
    acknowledged_at: Optional[str] = None      # YYYY-MM-DD HH:MM[:SS] (ว่าง = ใช้ค่าเดิมหรือเวลาปัจจุบัน)
    resolved_at: Optional[str] = None

# ตั้งสถานะ/ทีม/เวลารับทราบ-ปิดงานของ Ticket เดียว
@app.put("/api/v1/case-status")
async def update_case_status(payload: CaseStatusPayload, user: dict = Depends(auth.require("edit_cases"))):
    try:
        result = db_manager.update_case_status(
            payload.incident_id, payload.status, payload.assigned_team,
            payload.acknowledged_at, payload.resolved_at)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    if result is None:
        raise HTTPException(status_code=404, detail=f"Incident {payload.incident_id} not found")
    auth.audit(user, "case_status", payload.incident_id, f"สถานะ={payload.status}; ทีม={payload.assigned_team or '-'}")
    return result

# รูปแบบข้อมูลที่รับเมื่อแก้คำอธิบายเหตุการณ์
class PolicyDescriptionPayload(BaseModel):
    policy_name: str
    description: str = ""          # ว่าง = ลบค่าที่แก้ กลับเป็นค่าเริ่มต้น
    description_en: str = ""       # ภาษาอังกฤษ ว่าง = ให้ AI แปลจากภาษาไทยครั้งเดียวตอนบันทึก (แปลไม่สำเร็จ = ไม่มี หน้าเว็บแสดงไทย)

@app.get("/api/v1/policy-descriptions")
async def get_policy_descriptions(user: dict = Depends(auth.require("view"))):
    """คำอธิบายเหตุการณ์ทั้งหมด (ค่าเริ่มต้น + ที่ Analyst แก้) คีย์ = ชื่อที่ normalize แล้ว"""
    try:
        return {"items": policy_info.get_all()}
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")

# บันทึกคำอธิบายเหตุการณ์ที่ Analyst แก้ (หรือลบเพื่อกลับไปใช้ค่าเริ่มต้น)
@app.put("/api/v1/policy-descriptions")
async def save_policy_description(payload: PolicyDescriptionPayload, user: dict = Depends(auth.require("edit_notes"))):
    desc_en = payload.description_en.strip()
    translated = False
    if payload.description.strip() and not desc_en and len(payload.description) <= policy_info.MAX_DESC_CHARS:
        desc_en = await log_parser.translate_to_english(payload.description) or ""
        translated = bool(desc_en)
    try:
        saved = policy_info.save(payload.policy_name, payload.description, desc_en)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    auth.audit(user, "policy_description", payload.policy_name[:120], "ล้างค่าที่แก้" if not payload.description.strip() else "แก้คำอธิบาย")
    return {**saved, "translated": translated}

# แปลคำอธิบายที่ Analyst แก้ไว้ก่อนมีปุ่ม TH/EN (ยังไม่มีภาษาอังกฤษ) ด้วย AI ครั้งเดียวแล้วเก็บไว้ ไม่เกิน 50 รายการต่อครั้ง
@app.post("/api/v1/policy-descriptions/translate-missing")
async def translate_missing_policy_descriptions(user: dict = Depends(auth.require("edit_notes"))):
    done = failed = 0
    missing = policy_info.missing_english()
    for name, desc in missing[:50]:
        en = await log_parser.translate_to_english(desc)
        if en:
            policy_info.save(name, desc, en)
            done += 1
        else:
            failed += 1
    if done:
        auth.audit(user, "policy_description", "translate-missing", f"แปลภาษาอังกฤษ {done} รายการ")
    return {"translated": done, "failed": failed, "remaining": max(0, len(missing) - done)}

# รูปแบบข้อมูลที่รับเมื่อส่งออก Excel (รหัส Ticket ที่เลือก)
class ExportIncidentsPayload(BaseModel):
    incident_ids: List[str]          # เคสที่ต้องการส่งออก (ตามลำดับในตาราง)
    filters_text: str = ""           # คำอธิบายตัวกรองที่ใช้ ใส่ในชีต Export Info

# สร้างไฟล์ Excel จาก Ticket ที่ระบุแล้วส่งให้ดาวน์โหลด
@app.post("/api/v1/export/incidents")
async def export_incidents_xlsx(payload: ExportIncidentsPayload, user: dict = Depends(auth.require("export"))):
    if not payload.incident_ids:
        raise HTTPException(status_code=400, detail="ไม่มีเคสให้ส่งออก")
    if len(payload.incident_ids) > 5000:
        raise HTTPException(status_code=400, detail="ส่งออกได้ครั้งละไม่เกิน 5,000 เคส")
    rows = db_manager.get_incidents_by_ids(payload.incident_ids)
    if not rows:
        raise HTTPException(status_code=404, detail="ไม่พบเคสที่ต้องการส่งออก")
    try:
        data = export_xlsx.build_incidents_workbook(rows, payload.filters_text[:500])
    except ImportError:
        raise HTTPException(status_code=501, detail="ยังไม่ได้ติดตั้ง openpyxl (pip install openpyxl)")
    auth.audit(user, "export", "incident_history.xlsx", f"{len(rows)} Ticket")
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="incident_history.xlsx"'})

# ส่งออก Incident Triage Summary: Ticket ที่สถานะรอดำเนินการ/กำลังดำเนินการทั้งหมด (ไม่ขึ้นกับตัวกรองหน้าเว็บ) แยกกลุ่มสำหรับ Recheck
@app.get("/api/v1/export/triage-summary")
async def export_triage_summary_xlsx(user: dict = Depends(auth.require("export"))):
    rows = [r for r in db_manager.get_all_incidents() if export_xlsx.is_open_ticket(r)]
    if not rows:
        raise HTTPException(status_code=404, detail="ไม่มี Ticket ที่สถานะรอดำเนินการหรือกำลังดำเนินการ")
    try:
        data = export_xlsx.build_triage_workbook(rows)
    except ImportError:
        raise HTTPException(status_code=501, detail="ยังไม่ได้ติดตั้ง openpyxl (pip install openpyxl)")
    except Exception:
        raise _server_error("สร้างไฟล์ Triage Summary ไม่สำเร็จ")
    auth.audit(user, "export", "incident_triage_summary.xlsx", f"{len(rows)} Ticket")
    from datetime import datetime
    filename = f"Incident_Triage_Summary_{datetime.now():%Y-%m-%d}.xlsx"
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'})

# คืนสถานะระบบ (DB/Threat Intel/AI/OCR) แบบตรวจเบา ไม่ยิง API ภายนอก
@app.get("/api/v1/system-status")
async def get_system_status(user: dict = Depends(auth.require("view", quiet=True))):
    # ไอคอนสถานะมุมขวาบน: ตรวจเบา ๆ ไม่ยิง API ภายนอก ไม่ส่งค่า key
    return system_status.get_system_status()

# รูปแบบข้อมูลที่รับเมื่อตรวจ IP (รายการ IP และจำนวนวันย้อนหลัง)
class IpCheckPayload(BaseModel):
    ips: List[str]
    max_age_days: int = 90      # ช่วงย้อนหลังที่ AbuseIPDB นับรายงาน: 30 / 90 / 365

# ตรวจชื่อเสียงของรายการ IP ผ่าน AbuseIPDB (Tab IP Quick Check)
@app.post("/api/v1/ip-check")
async def quick_ip_check(payload: IpCheckPayload, user: dict = Depends(auth.require("analyze"))):
    if payload.max_age_days not in ip_check_service.ALLOWED_DAYS:
        raise HTTPException(status_code=400, detail="max_age_days must be 30, 90 or 365")
    if len(payload.ips) > 5000:
        raise HTTPException(status_code=400, detail="too many items (max 5000)")
    valid, invalid = ip_check_service.parse_ips(payload.ips)
    if not valid:
        raise HTTPException(status_code=400, detail="ไม่พบ IP ที่ถูกต้องในข้อมูลที่ส่งมา")
    if len(valid) > ip_check_service.MAX_IPS_PER_REQUEST:
        raise HTTPException(status_code=400,
                            detail=f"ตรวจได้ครั้งละไม่เกิน {ip_check_service.MAX_IPS_PER_REQUEST} IP (พบ {len(valid)} IP) แบ่งเป็นหลายครั้ง")
    try:
        results, remaining = await ip_check_service.check_ips(valid, payload.max_age_days)
    except ip_check_service.NoApiKeyError:
        raise HTTPException(status_code=400, detail="ยังไม่ได้ตั้งค่า ABUSEIPDB_API_KEY ในไฟล์ .env")
    auth.audit(user, "ip_check", "", f"{len(valid)} IP")
    return {
        "results": results,
        "invalid": invalid,
        "requested": len(payload.ips),
        "unique": len(valid),
        "remaining_quota": remaining,
        "rate_limited": any(r["status"] == "rate_limited" for r in results),
    }

# รูปแบบข้อมูลของการ์ดข้อเสนอแนะ 1 ใบบน Dashboard
class DashCardPayload(BaseModel):
    title: str
    text: str = ""
    color: str = "sky"                         # amber | red | sky | emerald

# รูปแบบข้อมูลที่รับเมื่อบันทึกข้อความ Dashboard ของช่วงวันที่หนึ่ง
class DashboardNotesPayload(BaseModel):
    start: Optional[str] = None                # YYYY-MM-DD (ว่าง = ไม่จำกัด)
    end: Optional[str] = None
    summary_text: Optional[str] = None         # ว่าง/null = ใช้ข้อความอัตโนมัติ
    cards: Optional[List[DashCardPayload]] = None   # null = ใช้การ์ดอัตโนมัติ

# ดึงข้อความ Summary และการ์ดที่แก้ไว้ของช่วงวันที่ที่เลือก
@app.get("/api/v1/dashboard-notes")
async def get_dashboard_notes(start: Optional[str] = None, end: Optional[str] = None,
                              user: dict = Depends(auth.require("view"))):
    try:
        return db_manager.get_dashboard_notes(start, end)
    except ValueError:
        raise HTTPException(status_code=400, detail="start/end must be YYYY-MM-DD")

# บันทึกข้อความ Summary และการ์ดของช่วงวันที่ที่เลือก
@app.put("/api/v1/dashboard-notes")
async def save_dashboard_notes(payload: DashboardNotesPayload, user: dict = Depends(auth.require("edit_notes"))):
    cards = None if payload.cards is None else [
        {"title": c.title, "text": c.text, "color": c.color} for c in payload.cards]
    try:
        saved = db_manager.save_dashboard_notes(payload.start, payload.end, payload.summary_text, cards)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    auth.audit(user, "dashboard_notes", f"{payload.start or '-'} ถึง {payload.end or '-'}")
    return saved

# รูปแบบข้อมูลที่รับเมื่อแก้รายละเอียด Ticket
class IncidentDetailsPayload(BaseModel):
    policy_name: Optional[str] = None
    vendor_severity: Optional[str] = None
    event_timestamp: Optional[str] = None      # YYYY-MM-DD HH:MM[:SS]
    hostname: Optional[str] = None
    account_name: Optional[str] = None
    log_source: Optional[str] = None
    source_address: Optional[str] = None
    destination_address: Optional[str] = None
    vendor_notify_minutes: Optional[str] = None   # เวลาแจ้งของ vendor ข้อความแบบ "3 นาที" หรือตัวเลขนาที ("" = ล้างค่า)
    mark_reviewed: bool = False                # True = ปลดธงรอตรวจสอบ

# Analyst แก้รายละเอียด Ticket (เช่น ชื่อเครื่อง, Vendor Severity) โดยเก็บค่าเดิมไว้
@app.put("/api/v1/incidents/{incident_id}/details")
async def update_incident_details(incident_id: str, payload: IncidentDetailsPayload,
                                  user: dict = Depends(auth.require("edit_cases"))):
    changes = {k: getattr(payload, k) for k in db_manager.INCIDENT_EDITABLE_FIELDS}
    try:
        row = db_manager.update_incident_details(incident_id, changes, payload.mark_reviewed)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    if row is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    edited = [k for k, v in changes.items() if v is not None]
    auth.audit(user, "edit_details", incident_id,
               "แก้ฟิลด์: " + (", ".join(edited) or "-") + ("; ปลดธงรอตรวจสอบ" if payload.mark_reviewed else ""))
    return _with_mitre_ref(row)

# รูปแบบข้อมูลที่รับเมื่อตั้งสถานะหลาย Ticket พร้อมกัน
class BulkCaseStatusPayload(BaseModel):
    incident_ids: List[str]
    status: str
    assigned_team: Optional[str] = None
    keep_team: bool = False                    # True = ไม่เปลี่ยนทีมของแต่ละเคส
    acknowledged_at: Optional[str] = None
    resolved_at: Optional[str] = None

# ตั้งสถานะ/ทีมให้หลาย Ticket พร้อมกัน แบบทั้งหมดหรือไม่เลย
@app.put("/api/v1/case-status/bulk")
async def update_case_status_bulk(payload: BulkCaseStatusPayload, user: dict = Depends(auth.require("edit_cases"))):
    if not payload.incident_ids:
        raise HTTPException(status_code=400, detail="incident_ids is empty")
    if len(payload.incident_ids) > 2000:
        raise HTTPException(status_code=400, detail="too many incidents (max 2000 per request)")
    try:
        result = db_manager.update_case_status_bulk(
            payload.incident_ids, payload.status, payload.assigned_team, payload.keep_team,
            payload.acknowledged_at, payload.resolved_at)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    auth.audit(user, "case_status_bulk", f"{len(payload.incident_ids)} Ticket",
               f"สถานะ={payload.status}; ทีม={'คงเดิม' if payload.keep_team else (payload.assigned_team or '-')}")
    return result

# รูปแบบข้อมูลที่รับเมื่อปลดธงรอตรวจสอบหลาย Ticket
class BulkReviewPayload(BaseModel):
    incident_ids: List[str]

@app.put("/api/v1/review-clear/bulk")
async def clear_review_bulk(payload: BulkReviewPayload, user: dict = Depends(auth.require("edit_cases"))):
    """ปลดธงรอตรวจสอบหลาย Ticket (ผู้ตรวจยืนยันแล้ว) จดชื่อผู้ตรวจ+เวลา เก็บเหตุผลเดิมไว้"""
    if not payload.incident_ids:
        raise HTTPException(status_code=400, detail="incident_ids is empty")
    if len(payload.incident_ids) > 2000:
        raise HTTPException(status_code=400, detail="too many incidents (max 2000 per request)")
    try:
        result = db_manager.mark_reviewed_bulk(payload.incident_ids, user.get("username") or "")
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")
    auth.audit(user, "review_clear_bulk", f"{len(payload.incident_ids)} Ticket",
               f"ปลดธง {len(result['updated'])}; ไม่ติดธงอยู่แล้ว {len(result['already'])}")
    return result

@app.get("/api/v1/incidents")
async def get_all_incidents(response: Response, compact: bool = False,
                            limit: Optional[int] = Query(None, ge=1, le=5000), offset: int = Query(0, ge=0),
                            user: dict = Depends(auth.require("view"))):
    """รายการเคส  compact=1 ตัดข้อความยาว (บทวิเคราะห์ ฯลฯ)  limit/offset = ดึงเป็นช่วง  จำนวนเคสทั้งหมดอยู่ใน header X-Total-Count"""
    try:
        incidents = db_manager.get_all_incidents(compact=compact, limit=limit, offset=offset)
        response.headers["X-Total-Count"] = str(db_manager.count_incidents())
        return incidents
    except Exception:
        raise _server_error("ทำรายการไม่สำเร็จ")

@app.get("/api/v1/incidents/{incident_id}")
async def get_incident(incident_id: str, user: dict = Depends(auth.require("view"))):
    """ข้อมูลเต็มของเคสเดียว (รวมบทวิเคราะห์) ใช้ตอนเปิดหน้ารายละเอียดเคส"""
    row = db_manager.get_incident_by_id(incident_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return _with_mitre_ref(row)

# รูปแบบข้อมูลข้อความ "ผลเดือน" ของ Executive Report
class ExecNotesPayload(BaseModel):
    highlights: str = ""
    keynote: str = ""
    highlights_en: str = ""   # ภาษาอังกฤษ ว่าง = ให้ AI แปลจากภาษาไทยครั้งเดียวตอนบันทึก
    keynote_en: str = ""

# ตรวจว่าเดือนอยู่ในรูป YYYY-MM ไม่งั้นตอบ 400
def _check_month(month: str):
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
        raise HTTPException(status_code=400, detail="month must be YYYY-MM")

# ดึงข้อความ "ผลเดือน" ของ Executive Report
@app.get("/api/v1/executive-notes/{month}")
async def get_executive_notes(month: str, user: dict = Depends(auth.require("view"))):
    _check_month(month)
    return db_manager.get_exec_notes(month)

# บันทึกข้อความ "ผลเดือน" ของ Executive Report
@app.put("/api/v1/executive-notes/{month}")
async def save_executive_notes(month: str, payload: ExecNotesPayload, user: dict = Depends(auth.require("edit_notes"))):
    _check_month(month)
    if any(len(v) > 5000 for v in (payload.highlights, payload.keynote, payload.highlights_en, payload.keynote_en)):
        raise HTTPException(status_code=400, detail="text too long (max 5000 characters)")
    texts = {"highlights": payload.highlights.strip(), "keynote": payload.keynote.strip()}
    en = {"highlights": payload.highlights_en.strip(), "keynote": payload.keynote_en.strip()}
    for k in texts:   # ช่องอังกฤษว่างแต่มีภาษาไทย = ให้ AI แปลครั้งเดียว (ไม่สำเร็จ = ว่าง หน้าเว็บแสดงไทย)
        if texts[k] and not en[k]:
            en[k] = await log_parser.translate_to_english(texts[k]) or ""
    saved = db_manager.save_exec_notes(month, texts["highlights"], texts["keynote"], en["highlights"], en["keynote"])
    auth.audit(user, "executive_notes", month)
    return saved

# -----------------------------------------------
# 🎨 Run Server & Auto-open Browser
# -----------------------------------------------
# ค่าเริ่มต้นผูกเฉพาะเครื่องนี้ (127.0.0.1) ตอนขึ้น server ค่อยตั้ง SOC_HOST ใน .env (เช่น 0.0.0.0 หรือ IP ของ server) และควรมี HTTPS + SOC_COOKIE_SECURE=1
APP_HOST = os.getenv("SOC_HOST", "127.0.0.1")
try:
    APP_PORT = int(os.getenv("SOC_PORT", "8000") or 8000)
except ValueError:
    APP_PORT = 8000

# หน่วงเล็กน้อยแล้วเปิดหน้าเว็บของแอปในเบราว์เซอร์อัตโนมัติ
def open_browser():
    webbrowser.open(f"http://127.0.0.1:{APP_PORT}")

if __name__ == "__main__":
    import uvicorn

    # สั่งเปิดเบราว์เซอร์เฉพาะตอนไม่ได้ใช้ --reload (เช่น รันผ่าน .exe หรือ python main.py ตรงๆ) และเฉพาะตอนผูกกับเครื่องนี้
    if "--reload" not in sys.argv and APP_HOST in ("127.0.0.1", "localhost"):
        threading.Timer(1.5, open_browser).start()

    # .exe (PyInstaller) ใช้ reload ไม่ได้ และต้องส่งตัวแอปตรงๆ แทนชื่อ "main:app"
    # reload (โหลดโค้ดใหม่อัตโนมัติเมื่อไฟล์ .py เปลี่ยน) เปิดเฉพาะเมื่อตั้ง SOC_DEV=1 ใน .env (โหมดนักพัฒนา) ใช้งานจริง/ขึ้น server ห้ามเปิด
    frozen = getattr(sys, "frozen", False)
    dev_reload = not frozen and os.getenv("SOC_DEV", "0") == "1"
    uvicorn.run("main:app" if dev_reload else app, host=APP_HOST, port=APP_PORT, reload=dev_reload)