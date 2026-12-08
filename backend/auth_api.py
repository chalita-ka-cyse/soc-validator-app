"""เส้นทาง API ของระบบล็อกอินและจัดการบัญชี (ตัวตรวจสิทธิ์อยู่ใน backend/auth.py)"""
from typing import Optional  # ชนิดข้อมูลสำหรับ type hint

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Query  # เฟรมเวิร์กสร้าง API
from fastapi.responses import RedirectResponse  # ส่งเบราว์เซอร์ไป/กลับจากหน้าล็อกอิน Microsoft
from pydantic import BaseModel  # ตรวจรูปแบบข้อมูลที่ส่งเข้า API

from backend import auth, sso

router = APIRouter(prefix="/api/v1")


# รูปแบบข้อมูลล็อกอินขั้นแรก (ชื่อผู้ใช้ + รหัสผ่าน)
class LoginPayload(BaseModel):
    username: str
    password: str


# รูปแบบข้อมูลล็อกอินขั้นที่สอง (mfa_token + รหัส 6 หลักหรือรหัสสำรอง)
class Login2faPayload(BaseModel):
    mfa_token: str
    code: str


# รูปแบบข้อมูลยืนยันการตั้งค่า 2FA (รหัส 6 หลักจากแอป)
class Confirm2faPayload(BaseModel):
    code: str


# รูปแบบข้อมูลเปลี่ยนรหัสผ่าน (รหัสเดิม + รหัสใหม่)
class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str


# รูปแบบข้อมูลที่ Admin ใช้สร้างบัญชีใหม่
class CreateUserPayload(BaseModel):
    username: str
    display_name: str = ""
    role: str
    email: str = ""


# รูปแบบข้อมูลที่ Admin ใช้แก้ role/เปิด-ปิดบัญชี
class UpdateUserPayload(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None
    display_name: Optional[str] = None
    email: Optional[str] = None


# ตัดข้อมูลลับออก เหลือเฉพาะที่ส่งให้หน้าเว็บได้
def _public(user: dict) -> dict:
    return {k: v for k, v in user.items() if k not in ("token_hash", "ip")}


# ---------- ล็อกอิน / ออกจากระบบ / ข้อมูลตัวเอง ----------
@router.get("/auth/status")
def auth_status():
    """สาธารณะ: บอกหน้า Login ว่ายังไม่มีบัญชีเลย (ต้องรัน create_admin.py ก่อน) และต้องแสดงปุ่ม Microsoft / ช่องรหัสผ่านไหม"""
    return auth.login_options()


# ตั้ง cookie session แบบ HttpOnly + SameSite=Strict
def _set_session_cookie(response: Response, token: str):
    response.set_cookie(auth.SESSION_COOKIE, token, httponly=True, samesite="strict",
                        secure=auth.COOKIE_SECURE, path="/")


@router.post("/auth/login")
def login(payload: LoginPayload, request: Request, response: Response):
    """ขั้นที่ 1: ชื่อผู้ใช้ + รหัสผ่าน บัญชีที่เปิด 2FA จะได้ mfa_required + mfa_token (ยังไม่มี cookie) ต้องส่งรหัส 2FA ต่อที่ /auth/login/2fa"""
    token, user, mfa_token = auth.login(payload.username, payload.password, auth.client_ip(request))
    if mfa_token:
        return {"mfa_required": True, "mfa_token": mfa_token}
    _set_session_cookie(response, token)
    return {"user": _public(user)}


@router.post("/auth/login/2fa")
def login_2fa(payload: Login2faPayload, request: Request, response: Response):
    """ขั้นที่ 2: รหัส 6 หลักจาก Google Authenticator หรือรหัสสำรอง"""
    token, user = auth.verify_second_factor(payload.mfa_token, payload.code, auth.client_ip(request))
    _set_session_cookie(response, token)
    return {"user": _public(user)}


# ---------- ล็อกอินด้วยบัญชี Microsoft (SSO) ----------
# cookie เก็บ state ระหว่างไปหน้า Microsoft: ต้อง SameSite=Lax เพราะ Microsoft ส่งกลับมาแบบเปลี่ยนหน้าข้ามเว็บ (Strict จะไม่ถูกส่งมา)
SSO_STATE_COOKIE = "soc_sso_state"
SSO_COOKIE_PATH = "/api/v1/auth/sso"


@router.get("/auth/sso/start")
def sso_start():
    """สาธารณะ: ส่งเบราว์เซอร์ไปหน้าล็อกอินของ Microsoft"""
    if not sso.enabled():
        return RedirectResponse("/?sso_error=not_configured", status_code=303)
    url, state = auth.sso_begin()
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(SSO_STATE_COOKIE, state, max_age=auth.SSO_PENDING_SECONDS, httponly=True, samesite="lax",
                    secure=auth.COOKIE_SECURE, path=SSO_COOKIE_PATH)
    return resp


@router.get("/auth/sso/callback")
def sso_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    """สาธารณะ: Microsoft ส่งกลับมาที่นี่ ผ่าน = ได้ cookie session แล้วกลับหน้าแรก / ไม่ผ่าน = กลับหน้าแรกพร้อม ?sso_error=รหัส"""
    token = None
    err = "not_configured"
    if sso.enabled():
        try:
            token, _user = auth.sso_finish(state[:200], request.cookies.get(SSO_STATE_COOKIE, ""), code[:4000],
                                           error[:100], auth.client_ip(request))
        except auth.SsoDenied as e:
            err = e.code
    resp = RedirectResponse("/" if token else f"/?sso_error={err}", status_code=303)
    resp.delete_cookie(SSO_STATE_COOKIE, path=SSO_COOKIE_PATH)
    if token:
        _set_session_cookie(resp, token)
    return resp


# ออกจากระบบและลบ cookie
@router.post("/auth/logout")
def logout(request: Request, response: Response):
    auth.logout(request.cookies.get(auth.SESSION_COOKIE), auth.client_ip(request))
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return {"status": "success"}


# คืนข้อมูลผู้ใช้ที่ล็อกอินอยู่ (หน้าเว็บใช้เช็กว่ามี session ไหม)
@router.get("/auth/me")
def me(user: dict = Depends(auth.current_user_allow_pending)):
    return {"user": _public(user)}


# ผู้ใช้เปลี่ยนรหัสผ่านของตัวเอง (ต้องใส่รหัสเดิม)
@router.post("/auth/change-password")
def change_password(payload: ChangePasswordPayload, user: dict = Depends(auth.current_user_allow_pending)):
    try:
        auth.change_password(user, payload.current_password, payload.new_password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"status": "success"}


# ---------- ตั้งค่ายืนยันตัวตนสองชั้น (2FA) ของตัวเอง ----------
def _check_can_setup_2fa(user: dict):
    if user["must_change_password"]:
        raise HTTPException(status_code=403, detail="ต้องเปลี่ยนรหัสผ่านก่อน แล้วค่อยตั้งค่า 2FA")


@router.post("/auth/2fa/setup")
def twofa_setup(user: dict = Depends(auth.current_user_allow_pending)):
    """เริ่มตั้งค่า: คืน secret + otpauth uri + QR (ถ้าติดตั้งไลบรารี qrcode) ยังไม่เปิดใช้จนกว่าจะยืนยันรหัสที่ /auth/2fa/confirm"""
    _check_can_setup_2fa(user)
    try:
        return auth.setup_2fa(user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/auth/2fa/confirm")
def twofa_confirm(payload: Confirm2faPayload, user: dict = Depends(auth.current_user_allow_pending)):
    """ยืนยันรหัสแรกจากแอป -> เปิด 2FA คืนรหัสสำรอง 8 ชุด (แสดงครั้งเดียว)"""
    _check_can_setup_2fa(user)
    try:
        return {"backup_codes": auth.confirm_2fa(user, payload.code)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# ---------- จัดการบัญชี (เฉพาะ Admin) ----------
@router.get("/admin/users")
def admin_list_users(user: dict = Depends(auth.require("manage_users"))):
    return {"items": auth.list_users(), "roles": auth.ROLES, "sso_enabled": sso.enabled()}


@router.post("/admin/users")
def admin_create_user(payload: CreateUserPayload, user: dict = Depends(auth.require("manage_users"))):
    """สร้างบัญชีด้วยรหัสผ่านชั่วคราวที่ระบบสุ่มให้ (แสดงครั้งเดียวในคำตอบนี้) ผู้ใช้ต้องเปลี่ยนตอนเข้าครั้งแรก"""
    temp = auth.generate_temp_password()
    try:
        created = auth.create_user(payload.username, payload.display_name, payload.role, temp, must_change=True,
                                   email=payload.email)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    auth.audit(user, "user_create", created["username"],
               f"role={created['role']}" + (f", Microsoft={created['email']}" if created["email"] else ""))
    # เปิด SSO แล้วและผูกอีเมลไว้: เจ้าของบัญชีเข้าผ่าน Microsoft ไม่ต้องใช้รหัสผ่านชั่วคราว จึงไม่แสดง
    if sso.enabled() and created["email"]:
        temp = None
    return {"user": created, "temp_password": temp}


# Admin เปลี่ยน role หรือเปิด/ปิดบัญชี (แก้ของตัวเองไม่ได้)
@router.put("/admin/users/{user_id}")
def admin_update_user(user_id: int, payload: UpdateUserPayload, user: dict = Depends(auth.require("manage_users"))):
    try:
        return {"user": auth.update_user(user, user_id, payload.role, payload.is_active, payload.display_name,
                                          payload.email)}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# Admin รีเซ็ตรหัสผ่านให้ผู้อื่น ระบบสุ่มรหัสชั่วคราวให้ครั้งเดียว
@router.post("/admin/users/{user_id}/reset-password")
def admin_reset_password(user_id: int, user: dict = Depends(auth.require("manage_users"))):
    try:
        temp = auth.reset_password(user, user_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"temp_password": temp}


@router.post("/admin/users/{user_id}/reset-2fa")
def admin_reset_2fa(user_id: int, user: dict = Depends(auth.require("manage_users"))):
    """ล้าง 2FA ของบัญชีนั้น (เปลี่ยนโทรศัพท์/ทำหาย) เขาต้องสแกน QR ใหม่ตอนเข้าครั้งหน้า"""
    try:
        return {"user": auth.reset_2fa(user, user_id)}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# Admin ปลดล็อกบัญชีที่ถูกล็อก
@router.post("/admin/users/{user_id}/unlock")
def admin_unlock_user(user_id: int, user: dict = Depends(auth.require("manage_users"))):
    try:
        return {"user": auth.unlock_user(user, user_id)}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))


# Admin ดู Audit Log (แบ่งหน้า กรองได้)
@router.get("/admin/audit-log")
def admin_audit_log(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                    action: str = "", username: str = "",
                    user: dict = Depends(auth.require("view_audit"))):
    return auth.list_audit(limit, offset, action.strip(), username.strip())
