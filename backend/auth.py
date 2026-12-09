"""ระบบล็อกอิน / สิทธิ์ผู้ใช้ / Audit log (เพิ่ม 21 ต.ค. 2026)

- บัญชีเก็บในตาราง users (DB ไฟล์เดียวกับ vendor_incidents) รหัสผ่านเก็บเป็น scrypt hash ไม่เก็บรหัสจริง
- Session เก็บฝั่งเซิร์ฟเวอร์ (ตาราง sessions เก็บเฉพาะ hash ของ token) ส่งให้เบราว์เซอร์เป็น cookie HttpOnly + SameSite=Strict
  จึงเพิกถอนได้ทันที (ปิดบัญชี / รีเซ็ตรหัส / เปลี่ยนรหัส)
- สิทธิ์แบ่งตาม role (ROLE_PERMS) ทุก endpoint ต้องตรวจเองฝั่ง backend ด้วย Depends(require("สิทธิ์"))
- audit_log จดว่าใครทำอะไรเมื่อไร (ห้ามเก็บรหัสผ่านหรือเนื้อหา log ลงช่อง detail)
ค่าที่ปรับได้ผ่าน .env: SOC_SESSION_IDLE_MINUTES, SOC_SESSION_MAX_HOURS, SOC_MAX_FAILED_LOGINS, SOC_LOCK_MINUTES,
SOC_COOKIE_SECURE (=1 เมื่อขึ้น server ที่เปิดผ่าน HTTPS), SOC_TRUST_PROXY (=1 ถ้าอยู่หลัง reverse proxy เพื่อจด IP จริงใน audit),
SOC_REQUIRE_2FA (ค่าเริ่มต้น 1 = ทุกบัญชีต้องยืนยันตัวตนสองชั้นด้วย Google Authenticator / ตั้ง 0 = ปิดบังคับ)

2FA (เพิ่ม 29 ต.ค. 2026): TOTP มาตรฐาน RFC 6238 (SHA1 / 6 หลัก / 30 วินาที) เขียนเองด้วยไลบรารีมาตรฐาน ใช้ได้กับ Google/Microsoft Authenticator
- ล็อกอิน 2 ขั้น: รหัสผ่านถูก -> ได้ mfa_token อายุ 5 นาที (ยังไม่มี session) -> ส่งรหัส 6 หลักหรือรหัสสำรองที่ /auth/login/2fa ถึงได้ session
- บัญชีที่ยังไม่ตั้ง 2FA (และ SOC_REQUIRE_2FA=1) ล็อกอินด้วยรหัสผ่านได้แต่ใช้ได้เฉพาะ /auth/* จนกว่าจะสแกน QR ยืนยัน (เหมือนบังคับเปลี่ยนรหัสผ่าน)
- กันใช้รหัสซ้ำ (totp_last_step) และนับรหัสผิดรวมกับรหัสผ่านผิด (ครบ 5 ครั้งล็อกบัญชี)
- secret เก็บในตาราง users เป็นข้อความธรรมดา (ปกป้องด้วยสิทธิ์ไฟล์ DB เหมือนข้อมูลอื่น) รหัสสำรองเก็บเป็น hash

SSO ด้วยบัญชี Microsoft (เพิ่ม 8 ธ.ค. 2026, ตัวคุยกับ Microsoft อยู่ใน backend/sso.py):
- ตั้งค่า SOC_SSO_* ใน .env ครบ = เปิดปุ่ม "เข้าสู่ระบบด้วย Microsoft" และปิดรหัสผ่าน (เว้น SOC_LOCAL_LOGIN=1 = ทางฉุกเฉินเฉพาะ Admin)
- จับคู่บัญชีด้วยอีเมลที่ Admin ใส่ไว้ (users.email) แล้วผูกรหัสถาวรของ Microsoft (users.sso_oid) ครั้งแรก ไม่มีบัญชี = เข้าไม่ได้
- role ยังกำหนดในแอป; session ที่เข้าผ่าน Microsoft (sessions.method='sso') ไม่ต้องเปลี่ยนรหัสผ่าน/ตั้ง 2FA ของแอป
"""
import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา/แทนที่ข้อความด้วย regex
import time  # เวลาและหน่วงเวลา
import hmac  # เทียบค่าลับแบบปลอดภัยและคำนวณ HMAC
import base64  # แปลงข้อมูลเป็น/จากข้อความ base64
import hashlib  # คำนวณ hash (เช่น SHA)
import secrets  # สุ่มค่าลับระดับความปลอดภัยสูง
import sqlite3  # ฐานข้อมูล SQLite
import struct  # แปลงตัวเลขเป็นไบต์
import io  # จัดการข้อมูลในหน่วยความจำแบบไฟล์
import json  # แปลง Audit เป็น JSON ส่ง syslog
import logging  # ส่ง Audit ออก syslog ของเครื่อง
import logging.handlers  # SysLogHandler
from urllib.parse import quote  # แยกส่วนประกอบของ URL
from contextlib import contextmanager  # ตัวช่วยเขียน with-block
from datetime import datetime  # วันที่และเวลา
from typing import Optional  # ชนิดข้อมูลสำหรับ type hint

from fastapi import Depends, HTTPException, Request  # เฟรมเวิร์กสร้าง API

from backend import db_manager
from backend import sso

SESSION_COOKIE = "soc_session"


# อ่านตัวเลขจาก .env ถ้าไม่ตั้งหรือแปลงไม่ได้ใช้ค่าเริ่มต้น
def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        return default


SESSION_IDLE_MINUTES = _env_int("SOC_SESSION_IDLE_MINUTES", 30)    # ไม่ใช้งานเกินนี้ต้องล็อกอินใหม่
SESSION_MAX_HOURS = _env_int("SOC_SESSION_MAX_HOURS", 12)          # อายุสูงสุดของ session ต่อให้ใช้งานต่อเนื่อง
MAX_FAILED_LOGINS = _env_int("SOC_MAX_FAILED_LOGINS", 5)           # ใส่รหัสผิดติดกันเท่านี้ครั้ง -> ล็อกบัญชีชั่วคราว
LOCK_MINUTES = _env_int("SOC_LOCK_MINUTES", 15)
COOKIE_SECURE = os.getenv("SOC_COOKIE_SECURE", "0") == "1"
TRUST_PROXY = os.getenv("SOC_TRUST_PROXY", "0") == "1"
# IP ของ reverse proxy / อุปกรณ์ HTTPS ที่ส่งคำขอต่อมาให้แอป (คั่นด้วยจุลภาค เช่น 192.0.2.10) เพิ่ม 9 ธ.ค. 2026
# ตั้งแล้ว = เชื่อ X-Forwarded-For/Host เฉพาะจาก IP เหล่านี้ และเครื่องอื่นที่ต่อเข้าพอร์ตแอปตรง ๆ ได้ 403 (เครื่อง server เองยังเข้าได้)
# ไม่ตั้ง = ทำงานแบบเดิม
TRUSTED_PROXIES = {h.strip() for h in os.getenv("SOC_TRUSTED_PROXIES", "").split(",") if h.strip()}
LOCAL_PEERS = {"127.0.0.1", "::1"}
REQUIRE_2FA = os.getenv("SOC_REQUIRE_2FA", "1") != "0"                    # ทุกบัญชีต้องมี 2FA (ตั้ง 0 ใน .env เพื่อปิดบังคับ)
MFA_PENDING_SECONDS = 300                                          # เวลาที่มีให้กรอกรหัส 2FA หลังรหัสผ่านถูก
TOTP_ISSUER = "SOC Log Validation"                                 # ชื่อที่แสดงในแอป Authenticator
BACKUP_CODE_COUNT = 8
TOUCH_EVERY_SECONDS = 60                                           # อัปเดตเวลาใช้งานล่าสุดของ session อย่างมากนาทีละครั้ง

# SSO (Microsoft Entra ID, 8 ธ.ค. 2026): เมื่อตั้งค่า SSO ใน .env ครบ ล็อกอินด้วยรหัสผ่านถูกปิด
# เว้นตั้ง SOC_LOCAL_LOGIN=1 = ทางฉุกเฉิน (Azure ล่ม / client secret หมดอายุ) ใช้รหัสผ่าน + 2FA ได้เฉพาะบัญชี Admin
# ไม่ได้ตั้งค่า SSO = ล็อกอินด้วยรหัสผ่านได้ทุกบัญชีเหมือนเดิม
LOCAL_LOGIN = os.getenv("SOC_LOCAL_LOGIN", "0") == "1"
SSO_PENDING_SECONDS = 600                                          # เวลาที่มีให้ล็อกอินที่หน้า Microsoft ให้เสร็จ

MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 128
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,40}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# -----------------------------------------------
# Role และสิทธิ์ (แก้ที่นี่ที่เดียว)
# -----------------------------------------------
ROLES = {"admin": "Admin", "manager": "Manager", "analyst": "Analyst", "viewer": "Viewer"}

ROLE_PERMS = {
    # view = ดูข้อมูล / analyze = วิเคราะห์ Log + อัปโหลด + IP Quick Check / edit_cases = ตั้งสถานะ-ทีม-แก้รายละเอียด Ticket
    # override = เปลี่ยน Verdict + ยืนยันผลกระทบ / edit_notes = แก้ Summary Dashboard, ผลเดือน Executive, คำอธิบายเหตุการณ์
    # export = Export Excel / manage_users = จัดการบัญชี / view_audit = ดู Audit Log
    "admin":   {"view", "analyze", "edit_cases", "override", "edit_notes", "export", "manage_users", "view_audit"},
    "manager": {"view", "analyze", "edit_cases", "override", "edit_notes", "export"},
    "analyst": {"view", "analyze", "edit_cases", "override", "export"},
    "viewer":  {"view"},
}


# คืนรายการสิทธิ์ทั้งหมดของ role นั้น
def perms_of(role: str) -> list:
    return sorted(ROLE_PERMS.get(role, ()))


# -----------------------------------------------
# DB
# -----------------------------------------------
@contextmanager
def _db():
    conn = db_manager.get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# เวลาปัจจุบันเป็นข้อความ YYYY-MM-DD HH:MM:SS
def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# สร้างตารางของระบบล็อกอิน (users, sessions, audit_log ฯลฯ) ถ้ายังไม่มี
def init_auth_tables():
    with _db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                is_active INTEGER NOT NULL DEFAULT 1,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0,
                last_login_at TEXT,
                password_changed_at TEXT,
                created_at TEXT
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_epoch INTEGER NOT NULL,
                last_seen_epoch INTEGER NOT NULL
            )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")
        # คอลัมน์ 2FA เพิ่มทีหลัง: ALTER แยกทีละคอลัมน์ (ถ้ามีแล้วข้ามเงียบ ๆ) เหมือนที่ init_db ทำกับ vendor_incidents
        for col in ("totp_secret TEXT", "totp_enabled INTEGER NOT NULL DEFAULT 0", "totp_last_step INTEGER NOT NULL DEFAULT 0"):
            try:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass
        conn.execute("""
            CREATE TABLE IF NOT EXISTS mfa_pending (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_epoch INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS backup_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                used_at TEXT
            )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_user ON backup_codes(user_id)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                user_id INTEGER,
                username TEXT,
                action TEXT NOT NULL,
                target TEXT,
                detail TEXT,
                ip TEXT
            )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(id DESC)")
        # SSO: email = อีเมล Microsoft ที่ Admin ใส่ให้ (ใช้ผูกครั้งแรก), sso_oid = รหัสถาวรของบัญชี Microsoft ที่ผูกแล้ว
        # sessions.method = ล็อกอินด้วยวิธีไหน ('password' / 'sso') เข้าผ่าน Microsoft ไม่ต้องตั้ง 2FA ของแอปซ้ำ
        for table, col in (("users", "email TEXT"), ("users", "sso_oid TEXT"),
                           ("sessions", "method TEXT NOT NULL DEFAULT 'password'")):
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email COLLATE NOCASE) "
                     "WHERE email IS NOT NULL AND email != ''")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_sso_oid ON users(sso_oid) "
                     "WHERE sso_oid IS NOT NULL AND sso_oid != ''")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sso_pending (
                state_hash TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                verifier TEXT NOT NULL,
                created_epoch INTEGER NOT NULL
            )""")
        _seal_existing_secrets(conn)


# -----------------------------------------------
# รหัสผ่าน (scrypt ของ Python มาตรฐาน ไม่ต้องติดตั้งไลบรารีเพิ่ม)
# -----------------------------------------------
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
_SCRYPT_MAXMEM = 2 ** 26


# เข้ารหัสรหัสผ่านแบบ scrypt พร้อม salt สุ่ม (เก็บ hash ไม่เก็บรหัสจริง)
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
                        maxmem=_SCRYPT_MAXMEM, dklen=32)
    return "scrypt${}${}${}${}${}".format(_SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
                                          base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


# ตรวจรหัสผ่านที่กรอกเทียบกับ hash ที่เก็บไว้
def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), n=n, r=r, p=p,
                            maxmem=_SCRYPT_MAXMEM, dklen=len(expected))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


_DUMMY_HASH = hash_password("dummy-password-for-timing")   # ใช้ตรวจเทียมเมื่อไม่พบ username (ให้ใช้เวลาใกล้เคียงกัน)


def check_password_policy(password: str, username: str = "") -> Optional[str]:
    """คืนข้อความบอกว่าผิดกติกาข้อไหน หรือ None ถ้าผ่าน"""
    if len(password) < MIN_PASSWORD_LEN:
        return f"รหัสผ่านต้องยาวอย่างน้อย {MIN_PASSWORD_LEN} ตัวอักษร"
    if len(password) > MAX_PASSWORD_LEN:
        return f"รหัสผ่านยาวเกิน {MAX_PASSWORD_LEN} ตัวอักษร"
    if username and username.lower() in password.lower():
        return "รหัสผ่านต้องไม่มีชื่อผู้ใช้อยู่ในนั้น"
    if password.strip() != password:
        return "รหัสผ่านต้องไม่ขึ้นต้นหรือลงท้ายด้วยช่องว่าง"
    if len(set(password)) < 5:
        return "รหัสผ่านซ้ำตัวอักษรเดิมมากเกินไป"
    return None


_TEMP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"   # ตัดตัวที่อ่านสับสน (0 O 1 l I)


# สุ่มรหัสผ่านชั่วคราวที่ผ่านเกณฑ์ความยาว
def generate_temp_password() -> str:
    while True:
        pw = "".join(secrets.choice(_TEMP_ALPHABET) for _ in range(14))
        if any(c.isupper() for c in pw) and any(c.islower() for c in pw) and any(c.isdigit() for c in pw):
            return pw


# -----------------------------------------------
# Audit
# -----------------------------------------------
def _peer_ip(request: Optional[Request]) -> str:
    """IP ของเครื่องที่ต่อเข้ามาตรง ๆ (ไม่ใช่ค่าจาก header ที่ปลอมได้)"""
    return (request.client.host if request is not None and request.client else "") or ""


def from_trusted_proxy(request: Optional[Request]) -> bool:
    """เชื่อ header X-Forwarded-* ของคำขอนี้ได้ไหม: ต้องเปิด SOC_TRUST_PROXY และ (ถ้าตั้ง SOC_TRUSTED_PROXIES) ต้องมาจาก IP ในรายการ"""
    if not TRUST_PROXY or request is None:
        return False
    return not TRUSTED_PROXIES or _peer_ip(request) in TRUSTED_PROXIES


def direct_access_blocked(request: Optional[Request]) -> bool:
    """ตั้ง SOC_TRUSTED_PROXIES แล้ว: คำขอที่ไม่ได้มาผ่าน proxy และไม่ได้มาจากเครื่อง server เอง = ปิดทาง (กันเข้าพอร์ตแอปตรง ๆ ข้าม HTTPS)"""
    if not TRUSTED_PROXIES or request is None:
        return False
    peer = _peer_ip(request)
    return peer not in TRUSTED_PROXIES and peer not in LOCAL_PEERS


def client_ip(request: Optional[Request]) -> str:
    if request is None:
        return ""
    if from_trusted_proxy(request):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "")[:64]


# เขียน 1 แถวลง audit_log ด้วย connection ที่ส่งมา
def _audit(conn, user: Optional[dict], action: str, target: str = "", detail: str = "", ip: str = "",
           username: str = ""):
    row = (_now_text(), (user or {}).get("id"), (user or {}).get("username") or username,
           action[:60], str(target)[:200], str(detail)[:500], ip or (user or {}).get("ip", ""))
    conn.execute("INSERT INTO audit_log (ts, user_id, username, action, target, detail, ip) VALUES (?,?,?,?,?,?,?)", row)
    _syslog_audit(row, (user or {}).get("role", ""))


# ---------- ส่งสำเนา Audit ออก syslog ของเครื่อง (9 ธ.ค. 2026) ----------
# ให้ Wazuh บนเครื่องเดียวกันเก็บสำเนาที่แก้/ลบย้อนหลังจาก DB ไม่ได้ และตั้งแจ้งเตือนได้ (decoder/rule ตัวอย่างใน deploy/wazuh-soc-validator.xml)
# เปิดด้วย SOC_AUDIT_SYSLOG=1 ใน .env (ค่าเริ่มต้นปิด: Windows ไม่มี /dev/log) ส่งผ่าน /dev/log facility auth (Ubuntu ลง /var/log/auth.log + journald)
# ชื่อโปรแกรม soc-validator ข้อความ = JSON บรรทัดเดียว ฟิลด์เดียวกับตาราง audit_log (ไม่มีรหัสผ่าน/เนื้อหา log เพราะ detail ห้ามมีอยู่แล้ว)
# ส่งไม่ได้ = พิมพ์เตือนครั้งเดียวแล้วทำงานต่อ (ไม่ทำให้งานหลักล้ม) หมายเหตุ: ส่งทันทีตอนจด แม้ transaction ของ DB จะล้มทีหลัง (ถือเป็นบันทึกการพยายามทำ)
AUDIT_SYSLOG = os.getenv("SOC_AUDIT_SYSLOG", "0") == "1"
AUDIT_SYSLOG_ADDRESS = os.getenv("SOC_AUDIT_SYSLOG_ADDRESS", "/dev/log")
AUDIT_SYSLOG_IDENT = "soc-validator"
_syslog_logger = None
_syslog_failed = False


def _get_syslog_logger():
    global _syslog_logger, _syslog_failed
    if _syslog_logger is None and not _syslog_failed:
        try:
            handler = logging.handlers.SysLogHandler(address=AUDIT_SYSLOG_ADDRESS,
                                                     facility=logging.handlers.SysLogHandler.LOG_AUTH)
            handler.ident = AUDIT_SYSLOG_IDENT + ": "
            handler.append_nul = False   # ไม่ต่อ \0 ท้ายข้อความ (rsyslog จะแสดงเป็น #000 ทำให้ JSON อ่านไม่ได้)
            logger = logging.getLogger("soc_validator.audit")
            logger.setLevel(logging.INFO)
            logger.propagate = False
            logger.handlers = [handler]
            _syslog_logger = logger
        except Exception as e:
            _syslog_failed = True
            print(f"⚠️ [Audit] ส่ง syslog ไม่ได้ ({AUDIT_SYSLOG_ADDRESS}): {type(e).__name__}: {e} -> จดเฉพาะใน DB")
    return _syslog_logger


def _syslog_audit(row: tuple, role: str = ""):
    if not AUDIT_SYSLOG:
        return
    try:
        logger = _get_syslog_logger()
        if logger is None:
            return
        ts, user_id, username, action, target, detail, ip = row
        logger.info(json.dumps({"app": AUDIT_SYSLOG_IDENT, "ts": ts, "user": username or "", "user_id": user_id, "role": role or "",
                                "audit_action": action, "target": target, "detail": detail, "srcip": ip or ""},
                               ensure_ascii=False, separators=(",", ":")))
    except Exception as e:
        print(f"⚠️ [Audit] ส่ง syslog ไม่สำเร็จ: {type(e).__name__}")


def audit(user: Optional[dict], action: str, target: str = "", detail: str = ""):
    """จดเหตุการณ์ลง audit_log ไม่ให้ล้มงานหลักถ้าจดไม่ได้"""
    try:
        with _db() as conn:
            _audit(conn, user, action, target, detail)
    except Exception as e:
        print(f"⚠️ [Audit] จดไม่สำเร็จ: {type(e).__name__}: {e}")


# ดึงรายการ Audit Log (กรองตาม action/ผู้ใช้ได้) พร้อมจำนวนรวม
def list_audit(limit: int = 100, offset: int = 0, action: str = "", username: str = "") -> dict:
    where, params = [], []
    if action:
        where.append("action = ?")
        params.append(action)
    if username:
        where.append("username = ? COLLATE NOCASE")
        params.append(username)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    with _db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_log{clause}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT id, ts, username, action, target, detail, ip FROM audit_log{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [limit, offset]).fetchall()
        actions = [r[0] for r in conn.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    return {"total": total, "items": [dict(r) for r in rows], "actions": actions}


# -----------------------------------------------
# ผู้ใช้
# -----------------------------------------------
def _public_user(row, method: str = "password") -> dict:
    """ข้อมูลผู้ใช้ที่ส่งให้หน้าเว็บได้ (ไม่มี password_hash / secret)
    method = วิธีล็อกอินของ session นี้: 'sso' = Microsoft ยืนยันตัวตนแล้ว ไม่บังคับเปลี่ยนรหัสผ่าน/ตั้ง 2FA ของแอป"""
    now = int(time.time())
    via_sso = method == "sso"
    return {
        "id": row["id"], "username": row["username"], "display_name": row["display_name"],
        "role": row["role"], "role_label": ROLES.get(row["role"], row["role"]),
        "is_active": bool(row["is_active"]),
        "must_change_password": bool(row["must_change_password"]) and not via_sso,
        "locked": bool(row["locked_until"] and row["locked_until"] > now),
        "last_login_at": row["last_login_at"], "created_at": row["created_at"],
        "totp_enabled": bool(row["totp_enabled"]),
        "must_setup_2fa": REQUIRE_2FA and not bool(row["totp_enabled"]) and not via_sso,
        "email": row["email"] or "", "sso_linked": bool(row["sso_oid"]),
        "login_method": method,
        "perms": perms_of(row["role"]),
    }


def _clean_email(email: Optional[str]) -> str:
    """ตรวจรูปแบบอีเมล Microsoft คืนตัวพิมพ์เล็ก ('' = ไม่ผูก) ผิดรูปแบบ -> ValueError"""
    email = (email or "").strip().lower()
    if email and (len(email) > 254 or not EMAIL_RE.match(email)):
        raise ValueError("อีเมล Microsoft ไม่ถูกต้อง (เช่น name@dtgo.com)")
    return email


def password_login_allowed() -> bool:
    """ล็อกอินด้วยรหัสผ่านได้ไหม: ไม่ได้เปิด SSO = ได้ / เปิด SSO = ได้เฉพาะเมื่อตั้ง SOC_LOCAL_LOGIN=1 (และเฉพาะ Admin)"""
    return not sso.enabled() or LOCAL_LOGIN


def login_options() -> dict:
    """สาธารณะ: บอกหน้าล็อกอินว่าต้องแสดงปุ่ม Microsoft / ช่องรหัสผ่านหรือไม่ (ไม่มีค่าลับ)"""
    return {"has_users": has_any_user(), "sso_enabled": sso.enabled(), "password_login": password_login_allowed()}


# เช็กว่ามีบัญชีผู้ใช้อย่างน้อย 1 บัญชีหรือยัง
def has_any_user() -> bool:
    with _db() as conn:
        return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


# รายชื่อบัญชีทั้งหมด (ไม่รวม hash รหัสผ่าน)
def list_users() -> list:
    with _db() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
    return [_public_user(r) for r in rows]


# ดึงบัญชีเดียวตามเลข id
def get_user(user_id: int) -> Optional[dict]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _public_user(row) if row else None


def create_user(username: str, display_name: str, role: str, password: str, must_change: bool = True,
                email: str = "") -> dict:
    """สร้างบัญชี คืนข้อมูลผู้ใช้ (ไม่มีรหัสผ่าน) ผิดกติกา -> ValueError ข้อความภาษาไทย
    email = อีเมล Microsoft สำหรับล็อกอินด้วย SSO (เว้นว่างได้ ใส่ทีหลังได้)"""
    username = (username or "").strip()
    display_name = (display_name or "").strip()
    email = _clean_email(email)
    if not USERNAME_RE.match(username):
        raise ValueError("ชื่อผู้ใช้ต้องยาว 3-40 ตัว ใช้ได้เฉพาะ a-z A-Z 0-9 . _ -")
    if role not in ROLES:
        raise ValueError("role ไม่ถูกต้อง")
    if len(display_name) > 80:
        raise ValueError("ชื่อที่แสดงยาวเกิน 80 ตัวอักษร")
    err = check_password_policy(password, username)
    if err:
        raise ValueError(err)
    try:
        with _db() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, display_name, password_hash, role, must_change_password, "
                "password_changed_at, created_at, email) VALUES (?,?,?,?,?,?,?,?)",
                (username, display_name or username, hash_password(password), role,
                 1 if must_change else 0, _now_text(), _now_text(), email or None))
            user_id = cur.lastrowid
    except sqlite3.IntegrityError as e:
        raise ValueError("อีเมลนี้ผูกกับบัญชีอื่นแล้ว" if "email" in str(e) else "ชื่อผู้ใช้นี้มีอยู่แล้ว")
    return get_user(user_id)


# ลบ session ของผู้ใช้ (เตะออกจากระบบ) เว้น session ที่ระบุได้
def _delete_sessions(conn, user_id: int, except_hash: str = ""):
    if except_hash:
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user_id, except_hash))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


# นับ Admin ที่ยังใช้งานได้ ใช้กันไม่ให้ระบบไม่เหลือ Admin
def _active_admin_count(conn, excluding_id: int = 0) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
                        (excluding_id,)).fetchone()[0]


def update_user(actor: dict, user_id: int, role: Optional[str] = None, is_active: Optional[bool] = None,
                display_name: Optional[str] = None, email: Optional[str] = None) -> dict:
    """แก้ role / เปิด-ปิดบัญชี / ชื่อที่แสดง / อีเมล Microsoft
    กติกา: ห้ามแก้ role หรือปิดบัญชีของตัวเอง และต้องเหลือ Admin ที่ใช้งานได้อย่างน้อย 1 คน
    เปลี่ยนอีเมล = ยกเลิกการผูกบัญชี Microsoft เดิม (sso_oid) และเตะ session อื่นของบัญชีนั้น ('' = เลิกผูก)"""
    changes = []
    new_email = None if email is None else _clean_email(email)
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise LookupError("ไม่พบบัญชีนี้")
        is_self = row["id"] == actor["id"]
        if role is not None and role != row["role"]:
            if role not in ROLES:
                raise ValueError("role ไม่ถูกต้อง")
            if is_self:
                raise ValueError("ไม่สามารถเปลี่ยน role ของตัวเองได้")
            if row["role"] == "admin" and _active_admin_count(conn, row["id"]) < 1:
                raise ValueError("ต้องเหลือ Admin ที่ใช้งานได้อย่างน้อย 1 คน")
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
            changes.append(f"role {row['role']}->{role}")
        if is_active is not None and bool(row["is_active"]) != bool(is_active):
            if is_self:
                raise ValueError("ไม่สามารถปิดบัญชีของตัวเองได้")
            if not is_active and row["role"] == "admin" and _active_admin_count(conn, row["id"]) < 1:
                raise ValueError("ต้องเหลือ Admin ที่ใช้งานได้อย่างน้อย 1 คน")
            conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if is_active else 0, user_id))
            if not is_active:
                _delete_sessions(conn, user_id)
            changes.append("เปิดบัญชี" if is_active else "ปิดบัญชี")
        if display_name is not None and display_name.strip() != row["display_name"]:
            name = display_name.strip()
            if not name or len(name) > 80:
                raise ValueError("ชื่อที่แสดงต้องยาว 1-80 ตัวอักษร")
            conn.execute("UPDATE users SET display_name = ? WHERE id = ?", (name, user_id))
            changes.append("เปลี่ยนชื่อที่แสดง")
        if new_email is not None and new_email != (row["email"] or ""):
            try:
                conn.execute("UPDATE users SET email = ?, sso_oid = NULL WHERE id = ?", (new_email or None, user_id))
            except sqlite3.IntegrityError:
                raise ValueError("อีเมลนี้ผูกกับบัญชีอื่นแล้ว")
            _delete_sessions(conn, user_id, except_hash=actor.get("token_hash", "") if is_self else "")
            changes.append(f"อีเมล Microsoft -> {new_email}" if new_email else "เลิกผูกอีเมล Microsoft")
        if changes:
            _audit(conn, actor, "user_update", row["username"], ", ".join(changes))
    return get_user(user_id)


def reset_password(actor: dict, user_id: int) -> str:
    """Admin รีเซ็ตรหัสผ่านให้คนอื่น: สร้างรหัสชั่วคราว (คืนค่าครั้งเดียว) บังคับเปลี่ยนตอนเข้าครั้งแรก เตะ session เดิมทิ้ง และปลดล็อก"""
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise LookupError("ไม่พบบัญชีนี้")
        if row["id"] == actor["id"]:
            raise ValueError("รหัสผ่านของตัวเองให้ใช้ปุ่มเปลี่ยนรหัสผ่าน")
        temp = generate_temp_password()
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 1, failed_attempts = 0, locked_until = 0, "
            "password_changed_at = ? WHERE id = ?", (hash_password(temp), _now_text(), user_id))
        _delete_sessions(conn, user_id)
        _audit(conn, actor, "password_reset", row["username"], "Admin รีเซ็ตรหัสผ่านให้")
    return temp


# ปลดล็อกบัญชีที่ถูกล็อกจากใส่รหัสผิดหลายครั้ง
def unlock_user(actor: dict, user_id: int) -> dict:
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise LookupError("ไม่พบบัญชีนี้")
        conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user_id,))
        _audit(conn, actor, "user_unlock", row["username"])
    return get_user(user_id)


def set_password_cli(username: str, password: str) -> bool:
    """ใช้กับสคริปต์ create_admin.py --reset เท่านั้น (รีเซ็ตรหัสโดยไม่ต้องล็อกอิน เพราะรันบนเครื่องเซิร์ฟเวอร์เอง)"""
    err = check_password_policy(password, username)
    if err:
        raise ValueError(err)
    with _db() as conn:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return False
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0, failed_attempts = 0, locked_until = 0, "
            "is_active = 1, password_changed_at = ? WHERE id = ?", (hash_password(password), _now_text(), row["id"]))
        _delete_sessions(conn, row["id"])
        _audit(conn, None, "password_reset_cli", username, "รีเซ็ตผ่านสคริปต์บนเครื่องเซิร์ฟเวอร์", username=username)
    return True


def set_email_cli(username: str, email: str) -> bool:
    """ใช้กับสคริปต์ create_admin.py --set-email เท่านั้น: ใส่/เปลี่ยนอีเมล Microsoft ของบัญชี (ยกเลิกการผูกเดิม)
    ใช้ตอนเปิด SSO แล้วไม่มีใครล็อกอินเข้าไปใส่อีเมลในหน้าเว็บได้ ผิดรูปแบบ/ซ้ำบัญชีอื่น -> ValueError"""
    email = _clean_email(email)
    with _db() as conn:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return False
        try:
            conn.execute("UPDATE users SET email = ?, sso_oid = NULL WHERE id = ?", (email or None, row["id"]))
        except sqlite3.IntegrityError:
            raise ValueError("อีเมลนี้ผูกกับบัญชีอื่นแล้ว")
        _delete_sessions(conn, row["id"])
        _audit(conn, None, "email_set_cli", username, f"อีเมล Microsoft -> {email or '(เลิกผูก)'}", username=username)
    return True


# -----------------------------------------------
# ล็อกอิน / session
# -----------------------------------------------
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _new_session(conn, user_id: int, now: int, method: str = "password") -> str:
    """ลบ session ที่หมดอายุทิ้ง แล้วสร้าง session ใหม่ คืน token (ตัวจริงมีแค่ในเบราว์เซอร์ ใน DB เก็บเฉพาะ hash)"""
    conn.execute("DELETE FROM sessions WHERE last_seen_epoch < ? OR created_epoch < ?",
                 (now - SESSION_IDLE_MINUTES * 60, now - SESSION_MAX_HOURS * 3600))
    token = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO sessions (token_hash, user_id, created_epoch, last_seen_epoch, method) VALUES (?,?,?,?,?)",
                 (_token_hash(token), user_id, now, now, method))
    return token


def login(username: str, password: str, ip: str = "") -> tuple:
    """คืน (token, user, mfa_token) ขั้นที่ 1 ของล็อกอิน
    - บัญชีที่เปิด 2FA แล้ว: รหัสผ่านถูก -> (None, None, mfa_token) ยังไม่มี session ต้องส่งรหัส 2FA ที่ verify_second_factor ต่อ
    - บัญชีที่ยังไม่เปิด 2FA: (token, user, None) ได้ session ทันที (แต่ถ้าบังคับ 2FA จะใช้ได้เฉพาะ /auth/* จนกว่าจะตั้งค่า)
    ผิด -> raise HTTPException 401/429 (ข้อความผิดพลาดไม่บอกว่า username หรือรหัสผิด)"""
    if not password_login_allowed():
        raise HTTPException(status_code=403, detail="ระบบนี้เข้าสู่ระบบด้วยบัญชี Microsoft (กดปุ่ม \"เข้าสู่ระบบด้วย Microsoft\")")
    username = (username or "").strip()
    now = int(time.time())
    outcome = None   # (status, message)
    token = None
    user = None
    mfa_token = None
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None or not row["is_active"]:
            verify_password(password, _DUMMY_HASH)
            _audit(conn, None, "login_failed", username[:60], "ไม่พบบัญชี" if row is None else "บัญชีถูกปิด",
                   ip=ip, username=username[:60])
            outcome = (401, "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")
        elif row["locked_until"] and row["locked_until"] > now:
            wait = max(1, (row["locked_until"] - now + 59) // 60)
            _audit(conn, None, "login_blocked", username, "บัญชีถูกล็อกชั่วคราว", ip=ip, username=username)
            outcome = (429, f"บัญชีถูกล็อกชั่วคราวเพราะใส่รหัสผิดหลายครั้ง ลองใหม่ใน {wait} นาที (หรือให้ Admin ปลดล็อก)")
        elif not verify_password(password, row["password_hash"]):
            failed = row["failed_attempts"] + 1
            if failed >= MAX_FAILED_LOGINS:
                conn.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                             (now + LOCK_MINUTES * 60, row["id"]))
                _audit(conn, None, "login_locked", username, f"ผิดครบ {MAX_FAILED_LOGINS} ครั้ง ล็อก {LOCK_MINUTES} นาที",
                       ip=ip, username=username)
            else:
                conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed, row["id"]))
                _audit(conn, None, "login_failed", username, f"รหัสผ่านไม่ถูกต้อง ({failed}/{MAX_FAILED_LOGINS})",
                       ip=ip, username=username)
            outcome = (401, "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")
        elif sso.enabled() and row["role"] != "admin":
            # เปิด SSO + ทางฉุกเฉิน (SOC_LOCAL_LOGIN=1): รหัสผ่านใช้ได้เฉพาะ Admin คนอื่นต้องเข้าผ่าน Microsoft
            _audit(conn, None, "login_failed", username, "เปิด SSO อยู่: รหัสผ่านใช้ได้เฉพาะ Admin", ip=ip, username=username)
            outcome = (403, "ระบบนี้เข้าสู่ระบบด้วยบัญชี Microsoft (รหัสผ่านใช้ได้เฉพาะ Admin ในกรณีฉุกเฉิน)")
        elif row["totp_enabled"]:
            # รหัสผ่านถูก แต่ยังไม่ใช่การล็อกอินสำเร็จ: ไม่ล้างตัวนับผิด (กันเดารหัส 6 หลักไปเรื่อย ๆ) รอยืนยัน 2FA ก่อน
            conn.execute("DELETE FROM mfa_pending WHERE created_epoch < ? OR user_id = ?", (now - MFA_PENDING_SECONDS, row["id"]))
            mfa_token = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO mfa_pending (token_hash, user_id, created_epoch) VALUES (?,?,?)",
                         (_token_hash(mfa_token), row["id"], now))
            _audit(conn, None, "login_password_ok", username, "รอยืนยัน 2FA", ip=ip, username=username)
        else:
            conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = ? WHERE id = ?",
                         (_now_text(), row["id"]))
            token = _new_session(conn, row["id"], now)
            fresh = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            user = _public_user(fresh)
            _audit(conn, user, "login", user["username"], "", ip=ip)
    if outcome:
        raise HTTPException(status_code=outcome[0], detail=outcome[1])
    return token, user, mfa_token


# -----------------------------------------------
# 2FA (TOTP)
# -----------------------------------------------
# เข้ารหัส totp_secret ก่อนเก็บลง DB ด้วยกุญแจ SOC_SECRET_KEY ใน .env (Fernet = AES-128-CBC + HMAC จากไลบรารี cryptography)
# ไฟล์ DB/ไฟล์สำรองหลุดไปอย่างเดียว (ไม่มี .env) จะเอา secret ไปสร้างรหัส 2FA ไม่ได้
# ไม่ตั้งกุญแจ = เก็บข้อความธรรมดาเหมือนเดิม + เตือนตอนเปิดแอป (เจ้าของเลือก 4 พ.ย. 2026); ค่าที่ไม่มีคำนำหน้า enc:v1: = ข้อความธรรมดาแบบเดิม อ่านได้เสมอ
# กุญแจหาย/เปลี่ยน = ถอดรหัสไม่ได้ ทุกบัญชีต้องรีเซ็ต 2FA (create_admin.py --reset-2fa)
_ENC_PREFIX = "enc:v1:"
_KEY_HELP = 'สร้างกุญแจด้วย: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" แล้วใส่ SOC_SECRET_KEY=... ใน .env'


def _load_fernet():
    key = os.getenv("SOC_SECRET_KEY", "").strip()
    if not key:
        return None
    try:
        from cryptography.fernet import Fernet
        return Fernet(key.encode("ascii"))
    except ImportError:
        print("⚠️ [2FA] ไม่พบไลบรารี cryptography (pip install cryptography) จึงยังเก็บ secret ของ 2FA เป็นข้อความธรรมดา")
    except (ValueError, UnicodeEncodeError):
        print(f"⚠️ [2FA] SOC_SECRET_KEY ใน .env รูปแบบไม่ถูกต้อง จึงไม่ได้ใช้ {_KEY_HELP}")
    return None


_FERNET = _load_fernet()


def _seal_secret(secret: str) -> str:
    """แปลง secret เป็นค่าที่เก็บลง DB (เข้ารหัสถ้ามีกุญแจ)"""
    return _ENC_PREFIX + _FERNET.encrypt(secret.encode("ascii")).decode("ascii") if _FERNET else secret


def _open_secret(stored: Optional[str]) -> Optional[str]:
    """อ่าน secret จาก DB (ถอดรหัสถ้าเข้ารหัสไว้) ถอดไม่ได้ (ไม่มีกุญแจ/กุญแจผิด) -> None = ยืนยันรหัสไม่ผ่าน"""
    if not stored or not stored.startswith(_ENC_PREFIX):
        return stored
    if _FERNET is None:
        print("⚠️ [2FA] secret ถูกเข้ารหัสไว้ แต่ไม่มี SOC_SECRET_KEY ที่ใช้ได้ใน .env จึงตรวจรหัส 2FA ไม่ได้")
        return None
    try:
        return _FERNET.decrypt(stored[len(_ENC_PREFIX):].encode("ascii")).decode("ascii")
    except Exception:
        print("⚠️ [2FA] ถอดรหัส secret ไม่ได้ (SOC_SECRET_KEY ไม่ตรงกับตอนเข้ารหัส) ใส่กุญแจเดิม หรือรีเซ็ต 2FA ของบัญชีนั้น")
        return None


def _seal_existing_secrets(conn):
    """ตอนเปิดแอป: เข้ารหัส secret ที่ยังเป็นข้อความธรรมดา (ถ้ามีกุญแจ) หรือเตือนถ้ายังไม่มีกุญแจ"""
    if _FERNET is None:
        n_plain = conn.execute("SELECT COUNT(*) FROM users WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc:v1:%'").fetchone()[0]
        n_enc = conn.execute("SELECT COUNT(*) FROM users WHERE totp_secret LIKE 'enc:v1:%'").fetchone()[0]
        if n_enc:
            print(f"⚠️ [2FA] มี {n_enc} บัญชีที่ secret ถูกเข้ารหัสไว้ แต่ไม่มี SOC_SECRET_KEY ที่ใช้ได้ บัญชีเหล่านี้จะล็อกอินขั้น 2FA ไม่ผ่าน")
        if n_plain:
            print(f"⚠️ [2FA] ยังไม่ได้ตั้ง SOC_SECRET_KEY: secret ของ 2FA {n_plain} บัญชีเก็บเป็นข้อความธรรมดา {_KEY_HELP}")
        return
    rows = conn.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc:v1:%'").fetchall()
    for r in rows:
        conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (_seal_secret(r["totp_secret"]), r["id"]))
    if rows:
        print(f"🔐 [2FA] เข้ารหัส secret ที่ยังเป็นข้อความธรรมดาแล้ว {len(rows)} บัญชี")


def _totp_code(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{value:06d}"


def verify_totp(secret_b32: str, code: str, last_step: int = 0) -> Optional[int]:
    """ตรวจรหัส 6 หลัก ยอมคลาดเคลื่อนของนาฬิกา +-1 ช่วง (30 วินาที) และไม่รับช่วงที่เคยใช้แล้ว (กันใช้รหัสซ้ำ)
    ถูก -> คืนเลขช่วงที่ใช้ (ให้เก็บเป็น totp_last_step) ผิด -> None"""
    if not secret_b32 or not re.fullmatch(r"\d{6}", code or ""):
        return None
    now_step = int(time.time() // 30)
    for step in (now_step - 1, now_step, now_step + 1):
        if step > last_step and hmac.compare_digest(_totp_code(secret_b32, step), code):
            return step
    return None


_BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


# hash รหัสสำรอง 2FA ก่อนเก็บลง DB
def _backup_hash(code: str) -> str:
    return hashlib.sha256(("soc-backup:" + re.sub(r"[\s-]", "", code).upper()).encode("utf-8")).hexdigest()


def _new_backup_codes(conn, user_id: int) -> list:
    """สร้างรหัสสำรองชุดใหม่ (แทนชุดเก่าทั้งหมด) คืนรูปแบบ XXXXX-XXXXX เพื่อแสดงครั้งเดียว ใน DB เก็บเฉพาะ hash"""
    conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
    codes = []
    for _ in range(BACKUP_CODE_COUNT):
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(10))
        conn.execute("INSERT INTO backup_codes (user_id, code_hash) VALUES (?,?)", (user_id, _backup_hash(raw)))
        codes.append(raw[:5] + "-" + raw[5:])
    return codes


def _qr_data_uri(text: str) -> Optional[str]:
    """QR เป็น data URI (SVG) ถ้าติดตั้งไลบรารี qrcode (pip install qrcode) ไม่มี = None หน้าเว็บจะแสดงรหัสให้พิมพ์ลงแอปเองแทน"""
    try:
        import qrcode
        import qrcode.image.svg
        img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
        buf = io.BytesIO()
        img.save(buf)
        return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return None


def setup_2fa(user: dict) -> dict:
    """เริ่มตั้งค่า 2FA: สร้าง secret ใหม่ (ยังไม่เปิดใช้จนกว่าจะยืนยันรหัสที่ confirm_2fa) เรียกซ้ำ = ได้ secret ใหม่แทนอันเดิม
    บัญชีที่เปิดแล้วเรียกไม่ได้ (เปลี่ยนเครื่องให้ Admin รีเซ็ตให้)"""
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        if row is None:
            raise LookupError("ไม่พบบัญชีนี้")
        if row["totp_enabled"]:
            raise ValueError("บัญชีนี้เปิด 2FA แล้ว ถ้าเปลี่ยนโทรศัพท์หรือเครื่องหาย ให้ Admin รีเซ็ต 2FA ให้")
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        conn.execute("UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE id = ?", (_seal_secret(secret), user["id"]))
    label = quote(TOTP_ISSUER) + ":" + quote(user["username"])
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(TOTP_ISSUER)}&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "uri": uri, "qr": _qr_data_uri(uri)}


def confirm_2fa(user: dict, code: str) -> list:
    """ยืนยันรหัสแรกจากแอป -> เปิด 2FA จริง คืนรหัสสำรอง (แสดงครั้งเดียว) รหัสผิด -> ValueError"""
    code = re.sub(r"\s", "", code or "")
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        if row is None:
            raise LookupError("ไม่พบบัญชีนี้")
        if row["totp_enabled"]:
            raise ValueError("บัญชีนี้เปิด 2FA แล้ว")
        if not row["totp_secret"]:
            raise ValueError("ยังไม่ได้เริ่มตั้งค่า กรุณากดเริ่มตั้งค่า 2FA ใหม่")
        step = verify_totp(_open_secret(row["totp_secret"]), code, 0)
        if step is None:
            raise ValueError("รหัสไม่ถูกต้อง ตรวจว่าเวลาในโทรศัพท์ตรงและพิมพ์รหัสล่าสุดจากแอป")
        conn.execute("UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?", (step, user["id"]))
        codes = _new_backup_codes(conn, user["id"])
        _audit(conn, user, "twofa_enabled", user["username"])
    return codes


def verify_second_factor(mfa_token: str, code: str, ip: str = "") -> tuple:
    """ขั้นที่ 2 ของล็อกอิน: ส่งรหัส 6 หลักจากแอป หรือรหัสสำรอง (ใช้ได้ครั้งเดียว) คืน (token, user) ผิด -> HTTPException 401/429"""
    now = int(time.time())
    clean = re.sub(r"[\s-]", "", code or "").upper()
    outcome = None
    token = user = None
    with _db() as conn:
        conn.execute("DELETE FROM mfa_pending WHERE created_epoch < ?", (now - MFA_PENDING_SECONDS,))
        p = conn.execute("SELECT * FROM mfa_pending WHERE token_hash = ?", (_token_hash(mfa_token or ""),)).fetchone()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (p["user_id"],)).fetchone() if p else None
        if p is None or row is None or not row["is_active"] or not row["totp_enabled"]:
            outcome = (401, "หมดเวลายืนยันตัวตน กรุณากรอกชื่อผู้ใช้และรหัสผ่านใหม่")
        elif row["locked_until"] and row["locked_until"] > now:
            wait = max(1, (row["locked_until"] - now + 59) // 60)
            outcome = (429, f"บัญชีถูกล็อกชั่วคราวเพราะใส่รหัสผิดหลายครั้ง ลองใหม่ใน {wait} นาที (หรือให้ Admin ปลดล็อก)")
        else:
            step = None
            used_backup = False
            if re.fullmatch(r"\d{6}", clean):
                step = verify_totp(_open_secret(row["totp_secret"]), clean, row["totp_last_step"])
            elif clean:
                b = conn.execute("SELECT id FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
                                 (row["id"], _backup_hash(clean))).fetchone()
                if b:
                    conn.execute("UPDATE backup_codes SET used_at = ? WHERE id = ?", (_now_text(), b["id"]))
                    used_backup = True
            if step is None and not used_backup:
                failed = row["failed_attempts"] + 1
                attempts = p["attempts"] + 1
                if failed >= MAX_FAILED_LOGINS:
                    conn.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                                 (now + LOCK_MINUTES * 60, row["id"]))
                    conn.execute("DELETE FROM mfa_pending WHERE token_hash = ?", (p["token_hash"],))
                    _audit(conn, None, "login_locked", row["username"], f"รหัส 2FA ผิดครบ {MAX_FAILED_LOGINS} ครั้ง ล็อก {LOCK_MINUTES} นาที",
                           ip=ip, username=row["username"])
                else:
                    conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed, row["id"]))
                    conn.execute("UPDATE mfa_pending SET attempts = ? WHERE token_hash = ?", (attempts, p["token_hash"]))
                    _audit(conn, None, "login_2fa_failed", row["username"], f"รหัส 2FA ไม่ถูกต้อง ({failed}/{MAX_FAILED_LOGINS})",
                           ip=ip, username=row["username"])
                outcome = (401, "รหัสยืนยันไม่ถูกต้อง")
            else:
                conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = ?, totp_last_step = ? WHERE id = ?",
                             (_now_text(), step if step is not None else row["totp_last_step"], row["id"]))
                conn.execute("DELETE FROM mfa_pending WHERE token_hash = ?", (p["token_hash"],))
                token = _new_session(conn, row["id"], now)
                user = _public_user(conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone())
                if used_backup:
                    left = conn.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id = ? AND used_at IS NULL", (row["id"],)).fetchone()[0]
                    _audit(conn, user, "login_backup_code", user["username"], f"ใช้รหัสสำรอง เหลือ {left} ชุด", ip=ip)
                _audit(conn, user, "login", user["username"], "2FA", ip=ip)
    if outcome:
        raise HTTPException(status_code=outcome[0], detail=outcome[1])
    return token, user


# ล้าง secret และรหัสสำรอง 2FA ของผู้ใช้
def _clear_2fa(conn, user_id: int):
    conn.execute("UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0 WHERE id = ?", (user_id,))
    conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM mfa_pending WHERE user_id = ?", (user_id,))


def reset_2fa(actor: dict, user_id: int) -> dict:
    """Admin รีเซ็ต 2FA ของคนอื่น (เช่น เปลี่ยนโทรศัพท์/ทำหาย): ล้าง secret + รหัสสำรอง เตะ session เดิม ครั้งหน้าเขาต้องสแกน QR ใหม่
    ของตัวเองรีเซ็ตไม่ได้ (ถ้า Admin คนเดียวทำโทรศัพท์หาย ใช้ python create_admin.py --reset-2fa ชื่อผู้ใช้)"""
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise LookupError("ไม่พบบัญชีนี้")
        if row["id"] == actor["id"]:
            raise ValueError("รีเซ็ต 2FA ของตัวเองไม่ได้ ให้ Admin คนอื่นทำให้ (หรือรัน python create_admin.py --reset-2fa ชื่อผู้ใช้ บนเครื่องที่รันแอป)")
        _clear_2fa(conn, user_id)
        _delete_sessions(conn, user_id)
        _audit(conn, actor, "twofa_reset", row["username"], "Admin รีเซ็ต 2FA ให้")
    return get_user(user_id)


def reset_2fa_cli(username: str) -> bool:
    """ใช้กับ create_admin.py --reset-2fa เท่านั้น (รันบนเครื่องเซิร์ฟเวอร์เอง ไม่ต้องล็อกอิน)"""
    with _db() as conn:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return False
        _clear_2fa(conn, row["id"])
        _delete_sessions(conn, row["id"])
        _audit(conn, None, "twofa_reset_cli", username, "รีเซ็ต 2FA ผ่านสคริปต์บนเครื่องเซิร์ฟเวอร์", username=username)
    return True


# -----------------------------------------------
# SSO (Microsoft Entra ID) ตัวคุยกับ Microsoft อยู่ใน backend/sso.py
# -----------------------------------------------
class SsoDenied(Exception):
    """ล็อกอินด้วย Microsoft ไม่ผ่าน code = รหัสสั้นที่ส่งให้หน้าเว็บแปลเป็นข้อความไทย (ไม่มีรายละเอียดภายใน)"""
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def sso_begin() -> tuple:
    """เริ่มล็อกอิน Microsoft: เก็บ nonce/verifier ฝั่งเซิร์ฟเวอร์ (คีย์ = hash ของ state) คืน (url ของ Microsoft, state)
    state ไปเก็บใน cookie ของเบราว์เซอร์ด้วย ตอนกลับมาต้องตรงกันทั้งสองทาง (กันคนอื่นส่งลิงก์ล็อกอินของเขามาให้กด)"""
    vals = sso.new_login_values()
    now = int(time.time())
    with _db() as conn:
        conn.execute("DELETE FROM sso_pending WHERE created_epoch < ?", (now - SSO_PENDING_SECONDS,))
        conn.execute("INSERT INTO sso_pending (state_hash, nonce, verifier, created_epoch) VALUES (?,?,?,?)",
                     (_token_hash(vals["state"]), vals["nonce"], vals["verifier"], now))
    return sso.authorize_url(vals["state"], vals["nonce"], vals["verifier"]), vals["state"]


def sso_finish(state: str, cookie_state: str, code: str, ms_error: str = "", ip: str = "") -> tuple:
    """ปิดงานล็อกอิน Microsoft: ตรวจ state -> แลก code + ตรวจ id_token -> จับคู่บัญชี -> สร้าง session
    คืน (token, user) ไม่ผ่าน -> SsoDenied(code) (รายละเอียดพิมพ์ลงเทอร์มินัล + จด audit)"""
    now = int(time.time())
    pending = None
    if state:
        with _db() as conn:   # ใช้ได้ครั้งเดียว: ดึงแล้วลบทันที (กันส่งซ้ำ)
            pending = conn.execute("SELECT * FROM sso_pending WHERE state_hash = ?", (_token_hash(state),)).fetchone()
            conn.execute("DELETE FROM sso_pending WHERE state_hash = ?", (_token_hash(state),))
    if ms_error:
        with _db() as conn:
            _audit(conn, None, "login_sso_failed", "", f"Microsoft ตอบ error: {ms_error[:60]}", ip=ip)
        raise SsoDenied("ms_error")
    if (pending is None or not cookie_state or not hmac.compare_digest(state, cookie_state)
            or now - pending["created_epoch"] > SSO_PENDING_SECONDS):
        raise SsoDenied("expired")
    try:
        info = sso.complete_login(code, pending["verifier"], pending["nonce"])
    except sso.SsoError as e:
        print(f"[SSO] ตรวจผลล็อกอินไม่ผ่าน: {e}")
        with _db() as conn:
            _audit(conn, None, "login_sso_failed", "", f"ตรวจผลจาก Microsoft ไม่ผ่าน: {str(e)[:120]}", ip=ip)
        raise SsoDenied("failed")
    return login_sso(info, ip)


def login_sso(info: dict, ip: str = "") -> tuple:
    """จับคู่ผู้ที่ Microsoft ยืนยันแล้วกับบัญชีในแอป คืน (token, user)
    - เคยผูกแล้ว: ใช้ oid (รหัสถาวรของบัญชี Microsoft เปลี่ยนชื่อ/อีเมลก็ยังเป็นค่าเดิม)
    - ยังไม่ผูก: ใช้อีเมลที่ Admin ใส่ไว้ แล้วผูก oid ครั้งแรก
    ไม่มีบัญชี = เข้าไม่ได้ (ไม่สร้างบัญชีให้อัตโนมัติ) role มาจากในแอปเท่านั้น"""
    oid, email = info.get("oid", ""), info.get("email", "")
    now = int(time.time())
    denied = None   # (code, เหตุผลใน audit)
    token = user = None
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE sso_oid = ?", (oid,)).fetchone() if oid else None
        if row is None and email:
            row = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
            if row is not None and row["sso_oid"] and row["sso_oid"] != oid:
                denied = ("mismatch", "อีเมลนี้ผูกกับบัญชี Microsoft อื่นแล้ว")
        if denied is None and row is None:
            denied = ("no_account", "ไม่มีบัญชีในแอปที่ผูกกับอีเมลนี้")
        elif denied is None and not row["is_active"]:
            denied = ("disabled", "บัญชีถูกปิด")
        # ผูกครั้งแรก (จับคู่ด้วยอีเมล ซึ่งเปลี่ยนได้ ไม่ถาวรเท่า oid) ตรวจเข้มกว่า: ไม่รับบัญชี guest/องค์กรภายนอก + โดเมนที่อนุญาต
        first_bind = denied is None and not row["sso_oid"]
        if first_bind and info.get("external"):
            denied = ("external", "บัญชี guest/องค์กรภายนอก ผูกบัญชีครั้งแรกไม่ได้")
        elif first_bind and sso.ALLOWED_DOMAINS and email.rsplit("@", 1)[-1] not in sso.ALLOWED_DOMAINS:
            denied = ("domain", "โดเมนอีเมลไม่อยู่ในรายการ SOC_SSO_ALLOWED_DOMAINS")
        if denied:
            _audit(conn, None, "login_sso_failed", email[:60], denied[1], ip=ip, username=email[:60])
        else:
            if first_bind:
                conn.execute("UPDATE users SET sso_oid = ? WHERE id = ?", (oid, row["id"]))
                _audit(conn, {"id": row["id"], "username": row["username"], "role": row["role"]}, "sso_bind", row["username"],
                       f"ผูกบัญชี Microsoft ครั้งแรก: {email[:60]}", ip=ip)
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (_now_text(), row["id"]))
            token = _new_session(conn, row["id"], now, method="sso")
            fresh = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            user = _public_user(fresh, "sso")
            _audit(conn, user, "login_sso", user["username"], f"Microsoft: {email[:60]}", ip=ip)
    if denied:
        raise SsoDenied(denied[0])
    return token, user


# ลบ session ปัจจุบันและจดลง Audit Log
def logout(token: Optional[str], ip: str = ""):
    if not token:
        return
    with _db() as conn:
        row = conn.execute(
            "SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (_token_hash(token),)).fetchone()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
        if row:
            _audit(conn, {"id": row["id"], "username": row["username"]}, "logout", row["username"], ip=ip)


def user_from_token(token: Optional[str], touch: bool = True) -> Optional[dict]:
    """ตรวจ session: ไม่พบ / หมดอายุ (ไม่ใช้งานนานเกิน หรืออายุรวมเกิน) / บัญชีถูกปิด = None
    touch=False = ตรวจอย่างเดียว ไม่นับเป็นการใช้งาน (ใช้กับการเรียกอัตโนมัติ เช่น ไอคอนสถานะระบบ ไม่งั้น session ไม่มีวันหมดเพราะไม่ใช้งาน)"""
    if not token:
        return None
    now = int(time.time())
    th = _token_hash(token)
    with _db() as conn:
        s = conn.execute("SELECT * FROM sessions WHERE token_hash = ?", (th,)).fetchone()
        if s is None:
            return None
        if now - s["last_seen_epoch"] > SESSION_IDLE_MINUTES * 60 or now - s["created_epoch"] > SESSION_MAX_HOURS * 3600:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
            return None
        row = conn.execute("SELECT * FROM users WHERE id = ?", (s["user_id"],)).fetchone()
        if row is None or not row["is_active"]:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
            return None
        if touch and now - s["last_seen_epoch"] >= TOUCH_EVERY_SECONDS:
            conn.execute("UPDATE sessions SET last_seen_epoch = ? WHERE token_hash = ?", (now, th))
        user = _public_user(row, s["method"] or "password")
        user["token_hash"] = th
        return user


def change_password(user: dict, current_password: str, new_password: str) -> None:
    """เปลี่ยนรหัสผ่านของตัวเอง ต้องรู้รหัสเดิม ผ่านแล้วเตะ session อื่นของบัญชีนี้ทั้งหมด (คง session ปัจจุบัน)"""
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        if row is None or not verify_password(current_password, row["password_hash"]):
            raise ValueError("รหัสผ่านเดิมไม่ถูกต้อง")
        if new_password == current_password:
            raise ValueError("รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสเดิม")
        err = check_password_policy(new_password, row["username"])
        if err:
            raise ValueError(err)
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0, password_changed_at = ? WHERE id = ?",
            (hash_password(new_password), _now_text(), user["id"]))
        _delete_sessions(conn, user["id"], except_hash=user.get("token_hash", ""))
        _audit(conn, user, "password_change", user["username"])


# -----------------------------------------------
# Dependency ของ FastAPI
# -----------------------------------------------
def _authenticate(request: Request, touch: bool = True) -> dict:
    user = user_from_token(request.cookies.get(SESSION_COOKIE), touch=touch)
    if not user:
        raise HTTPException(status_code=401, detail="กรุณาเข้าสู่ระบบ")
    user["ip"] = client_ip(request)
    return user


def current_user_allow_pending(request: Request) -> dict:
    """ผู้ใช้ที่ล็อกอินแล้ว แม้ยังถูกบังคับเปลี่ยนรหัสผ่าน/ตั้ง 2FA (ใช้กับ /auth/* เท่านั้น)"""
    return _authenticate(request)


def _ensure_ready(user: dict) -> dict:
    """ผู้ใช้ที่ยังไม่พร้อมใช้งาน (ต้องเปลี่ยนรหัสผ่าน / ต้องตั้ง 2FA) เข้า endpoint ปกติไม่ได้ ใช้ได้เฉพาะ /auth/*"""
    if user["must_change_password"]:
        raise HTTPException(status_code=403, detail="ต้องเปลี่ยนรหัสผ่านก่อนใช้งาน")
    if user["must_setup_2fa"]:
        raise HTTPException(status_code=403, detail="ต้องตั้งค่ายืนยันตัวตนสองชั้น (2FA) ก่อนใช้งาน")
    return user


# ผู้ใช้ที่ล็อกอินและพร้อมใช้งานแล้ว ใช้เป็น dependency ของ endpoint ทั่วไป
def current_user(request: Request) -> dict:
    return _ensure_ready(_authenticate(request))


def current_user_quiet(request: Request) -> dict:
    """เหมือน current_user แต่ไม่นับเป็นการใช้งาน (สำหรับ endpoint ที่หน้าเว็บเรียกเองเป็นระยะ)"""
    return _ensure_ready(_authenticate(request, touch=False))


def require(perm: str, quiet: bool = False):
    """ใช้เป็น Depends(auth.require("override")) ใน endpoint  quiet=True = ไม่นับเป็นการใช้งานของ session"""
    if not any(perm in p for p in ROLE_PERMS.values()):
        raise ValueError(f"ไม่มีสิทธิ์ชื่อ {perm}")

    # ตัวตรวจจริงที่ FastAPI เรียก: ผู้ใช้ต้องมีสิทธิ์ที่ขอ ไม่งั้นตอบ 403
    def dependency(user: dict = Depends(current_user_quiet if quiet else current_user)) -> dict:
        if perm not in ROLE_PERMS.get(user["role"], ()):
            raise HTTPException(status_code=403, detail="คุณไม่มีสิทธิ์ทำรายการนี้")
        return user
    return dependency
