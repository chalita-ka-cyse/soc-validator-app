"""เส้นทาง API ของระบบล็อกอินและจัดการบัญชี (ตัวตรวจสิทธิ์อยู่ใน backend/auth.py)"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Query
from pydantic import BaseModel

from backend import auth

router = APIRouter(prefix="/api/v1")


class LoginPayload(BaseModel):
    username: str
    password: str


class ChangePasswordPayload(BaseModel):
    current_password: str
    new_password: str


class CreateUserPayload(BaseModel):
    username: str
    display_name: str = ""
    role: str


class UpdateUserPayload(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None
    display_name: Optional[str] = None


def _public(user: dict) -> dict:
    return {k: v for k, v in user.items() if k not in ("token_hash", "ip")}


# ---------- ล็อกอิน / ออกจากระบบ / ข้อมูลตัวเอง ----------
@router.get("/auth/status")
def auth_status():
    """สาธารณะ: ใช้บอกหน้า Login ว่ายังไม่มีบัญชีเลย (ต้องรัน create_admin.py ก่อน)"""
    return {"has_users": auth.has_any_user()}


@router.post("/auth/login")
def login(payload: LoginPayload, request: Request, response: Response):
    token, user = auth.login(payload.username, payload.password, auth.client_ip(request))
    response.set_cookie(auth.SESSION_COOKIE, token, httponly=True, samesite="strict",
                        secure=auth.COOKIE_SECURE, path="/")
    return {"user": _public(user)}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    auth.logout(request.cookies.get(auth.SESSION_COOKIE), auth.client_ip(request))
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return {"status": "success"}


@router.get("/auth/me")
def me(user: dict = Depends(auth.current_user_allow_pending)):
    return {"user": _public(user)}


@router.post("/auth/change-password")
def change_password(payload: ChangePasswordPayload, user: dict = Depends(auth.current_user_allow_pending)):
    try:
        auth.change_password(user, payload.current_password, payload.new_password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"status": "success"}


# ---------- จัดการบัญชี (เฉพาะ Admin) ----------
@router.get("/admin/users")
def admin_list_users(user: dict = Depends(auth.require("manage_users"))):
    return {"items": auth.list_users(), "roles": auth.ROLES}


@router.post("/admin/users")
def admin_create_user(payload: CreateUserPayload, user: dict = Depends(auth.require("manage_users"))):
    """สร้างบัญชีด้วยรหัสผ่านชั่วคราวที่ระบบสุ่มให้ (แสดงครั้งเดียวในคำตอบนี้) ผู้ใช้ต้องเปลี่ยนตอนเข้าครั้งแรก"""
    temp = auth.generate_temp_password()
    try:
        created = auth.create_user(payload.username, payload.display_name, payload.role, temp, must_change=True)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    auth.audit(user, "user_create", created["username"], f"role={created['role']}")
    return {"user": created, "temp_password": temp}


@router.put("/admin/users/{user_id}")
def admin_update_user(user_id: int, payload: UpdateUserPayload, user: dict = Depends(auth.require("manage_users"))):
    try:
        return {"user": auth.update_user(user, user_id, payload.role, payload.is_active, payload.display_name)}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/admin/users/{user_id}/reset-password")
def admin_reset_password(user_id: int, user: dict = Depends(auth.require("manage_users"))):
    try:
        temp = auth.reset_password(user, user_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"temp_password": temp}


@router.post("/admin/users/{user_id}/unlock")
def admin_unlock_user(user_id: int, user: dict = Depends(auth.require("manage_users"))):
    try:
        return {"user": auth.unlock_user(user, user_id)}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/admin/audit-log")
def admin_audit_log(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                    action: str = "", username: str = "",
                    user: dict = Depends(auth.require("view_audit"))):
    return auth.list_audit(limit, offset, action.strip(), username.strip())
