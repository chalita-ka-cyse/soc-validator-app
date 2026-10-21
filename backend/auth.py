"""ระบบล็อกอิน / สิทธิ์ผู้ใช้ / Audit log (เพิ่ม 21 ต.ค. 2026)

- บัญชีเก็บในตาราง users (DB ไฟล์เดียวกับ vendor_incidents) รหัสผ่านเก็บเป็น scrypt hash ไม่เก็บรหัสจริง
- Session เก็บฝั่งเซิร์ฟเวอร์ (ตาราง sessions เก็บเฉพาะ hash ของ token) ส่งให้เบราว์เซอร์เป็น cookie HttpOnly + SameSite=Strict
  จึงเพิกถอนได้ทันที (ปิดบัญชี / รีเซ็ตรหัส / เปลี่ยนรหัส)
- สิทธิ์แบ่งตาม role (ROLE_PERMS) ทุก endpoint ต้องตรวจเองฝั่ง backend ด้วย Depends(require("สิทธิ์"))
- audit_log จดว่าใครทำอะไรเมื่อไร (ห้ามเก็บรหัสผ่านหรือเนื้อหา log ลงช่อง detail)
ค่าที่ปรับได้ผ่าน .env: SOC_SESSION_IDLE_MINUTES, SOC_SESSION_MAX_HOURS, SOC_MAX_FAILED_LOGINS, SOC_LOCK_MINUTES,
SOC_COOKIE_SECURE (=1 เมื่อขึ้น server ที่เปิดผ่าน HTTPS), SOC_TRUST_PROXY (=1 ถ้าอยู่หลัง reverse proxy เพื่อจด IP จริงใน audit)
"""
import os
import re
import time
import hmac
import base64
import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Optional

from fastapi import Depends, HTTPException, Request

from backend import db_manager

SESSION_COOKIE = "soc_session"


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
TOUCH_EVERY_SECONDS = 60                                           # อัปเดตเวลาใช้งานล่าสุดของ session อย่างมากนาทีละครั้ง

MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 128
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,40}$")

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


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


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


# -----------------------------------------------
# รหัสผ่าน (scrypt ของ Python มาตรฐาน ไม่ต้องติดตั้งไลบรารีเพิ่ม)
# -----------------------------------------------
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
_SCRYPT_MAXMEM = 2 ** 26


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
                        maxmem=_SCRYPT_MAXMEM, dklen=32)
    return "scrypt${}${}${}${}${}".format(_SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
                                          base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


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


def generate_temp_password() -> str:
    while True:
        pw = "".join(secrets.choice(_TEMP_ALPHABET) for _ in range(14))
        if any(c.isupper() for c in pw) and any(c.islower() for c in pw) and any(c.isdigit() for c in pw):
            return pw


# -----------------------------------------------
# Audit
# -----------------------------------------------
def client_ip(request: Optional[Request]) -> str:
    if request is None:
        return ""
    if TRUST_PROXY:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "")[:64]


def _audit(conn, user: Optional[dict], action: str, target: str = "", detail: str = "", ip: str = "",
           username: str = ""):
    conn.execute(
        "INSERT INTO audit_log (ts, user_id, username, action, target, detail, ip) VALUES (?,?,?,?,?,?,?)",
        (_now_text(), (user or {}).get("id"), (user or {}).get("username") or username,
         action[:60], str(target)[:200], str(detail)[:500], ip or (user or {}).get("ip", "")))


def audit(user: Optional[dict], action: str, target: str = "", detail: str = ""):
    """จดเหตุการณ์ลง audit_log ไม่ให้ล้มงานหลักถ้าจดไม่ได้"""
    try:
        with _db() as conn:
            _audit(conn, user, action, target, detail)
    except Exception as e:
        print(f"⚠️ [Audit] จดไม่สำเร็จ: {type(e).__name__}: {e}")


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
def _public_user(row) -> dict:
    """ข้อมูลผู้ใช้ที่ส่งให้หน้าเว็บได้ (ไม่มี password_hash)"""
    now = int(time.time())
    return {
        "id": row["id"], "username": row["username"], "display_name": row["display_name"],
        "role": row["role"], "role_label": ROLES.get(row["role"], row["role"]),
        "is_active": bool(row["is_active"]), "must_change_password": bool(row["must_change_password"]),
        "locked": bool(row["locked_until"] and row["locked_until"] > now),
        "last_login_at": row["last_login_at"], "created_at": row["created_at"],
        "perms": perms_of(row["role"]),
    }


def has_any_user() -> bool:
    with _db() as conn:
        return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def list_users() -> list:
    with _db() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
    return [_public_user(r) for r in rows]


def get_user(user_id: int) -> Optional[dict]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _public_user(row) if row else None


def create_user(username: str, display_name: str, role: str, password: str, must_change: bool = True) -> dict:
    """สร้างบัญชี คืนข้อมูลผู้ใช้ (ไม่มีรหัสผ่าน) ผิดกติกา -> ValueError ข้อความภาษาไทย"""
    username = (username or "").strip()
    display_name = (display_name or "").strip()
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
                "password_changed_at, created_at) VALUES (?,?,?,?,?,?,?)",
                (username, display_name or username, hash_password(password), role,
                 1 if must_change else 0, _now_text(), _now_text()))
            user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise ValueError("ชื่อผู้ใช้นี้มีอยู่แล้ว")
    return get_user(user_id)


def _delete_sessions(conn, user_id: int, except_hash: str = ""):
    if except_hash:
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user_id, except_hash))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def _active_admin_count(conn, excluding_id: int = 0) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
                        (excluding_id,)).fetchone()[0]


def update_user(actor: dict, user_id: int, role: Optional[str] = None, is_active: Optional[bool] = None,
                display_name: Optional[str] = None) -> dict:
    """แก้ role / เปิด-ปิดบัญชี / ชื่อที่แสดง กติกา: ห้ามแก้ role หรือปิดบัญชีของตัวเอง และต้องเหลือ Admin ที่ใช้งานได้อย่างน้อย 1 คน"""
    changes = []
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


# -----------------------------------------------
# ล็อกอิน / session
# -----------------------------------------------
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def login(username: str, password: str, ip: str = "") -> tuple:
    """คืน (token, user) สำเร็จ หรือ raise HTTPException 401/429 (ข้อความผิดพลาดไม่บอกว่า username หรือรหัสผิด)"""
    username = (username or "").strip()
    now = int(time.time())
    outcome = None   # (status, message)
    token = None
    user = None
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
        else:
            conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = ? WHERE id = ?",
                         (_now_text(), row["id"]))
            # ลบ session ที่หมดอายุทิ้ง แล้วสร้างอันใหม่
            conn.execute("DELETE FROM sessions WHERE last_seen_epoch < ? OR created_epoch < ?",
                         (now - SESSION_IDLE_MINUTES * 60, now - SESSION_MAX_HOURS * 3600))
            token = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO sessions (token_hash, user_id, created_epoch, last_seen_epoch) VALUES (?,?,?,?)",
                         (_token_hash(token), row["id"], now, now))
            fresh = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            user = _public_user(fresh)
            _audit(conn, user, "login", user["username"], "", ip=ip)
    if outcome:
        raise HTTPException(status_code=outcome[0], detail=outcome[1])
    return token, user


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
        user = _public_user(row)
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
    """ผู้ใช้ที่ล็อกอินแล้ว แม้ยังถูกบังคับเปลี่ยนรหัสผ่าน (ใช้กับ /auth/me, /auth/change-password เท่านั้น)"""
    return _authenticate(request)


def current_user(request: Request) -> dict:
    user = _authenticate(request)
    if user["must_change_password"]:
        raise HTTPException(status_code=403, detail="ต้องเปลี่ยนรหัสผ่านก่อนใช้งาน")
    return user


def current_user_quiet(request: Request) -> dict:
    """เหมือน current_user แต่ไม่นับเป็นการใช้งาน (สำหรับ endpoint ที่หน้าเว็บเรียกเองเป็นระยะ)"""
    user = _authenticate(request, touch=False)
    if user["must_change_password"]:
        raise HTTPException(status_code=403, detail="ต้องเปลี่ยนรหัสผ่านก่อนใช้งาน")
    return user


def require(perm: str, quiet: bool = False):
    """ใช้เป็น Depends(auth.require("override")) ใน endpoint  quiet=True = ไม่นับเป็นการใช้งานของ session"""
    if not any(perm in p for p in ROLE_PERMS.values()):
        raise ValueError(f"ไม่มีสิทธิ์ชื่อ {perm}")

    def dependency(user: dict = Depends(current_user_quiet if quiet else current_user)) -> dict:
        if perm not in ROLE_PERMS.get(user["role"], ()):
            raise HTTPException(status_code=403, detail="คุณไม่มีสิทธิ์ทำรายการนี้")
        return user
    return dependency
