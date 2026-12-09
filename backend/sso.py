"""ล็อกอินด้วยบัญชี Microsoft (Entra ID SSO) แบบ OpenID Connect (เพิ่ม 8 ธ.ค. 2026)

ขั้นตอน (Authorization Code + PKCE):
  1. หน้าเว็บกดปุ่ม -> /api/v1/auth/sso/start สร้าง state / nonce / PKCE แล้วส่งเบราว์เซอร์ไปหน้าล็อกอินของ Microsoft
  2. Microsoft ส่งกลับมาที่ /api/v1/auth/sso/callback พร้อม code
  3. เซิร์ฟเวอร์นำ code + client secret ไปแลก id_token กับ Microsoft โดยตรง แล้วตรวจลายเซ็น (RS256 จาก JWKS ของ tenant),
     ผู้ออก (iss), ผู้รับ (aud = client id), tenant (tid), เวลาหมดอายุ และ nonce ก่อนเชื่อข้อมูลในนั้น
  4. backend/auth.py จับคู่บัญชีในแอปด้วย oid (ผูกครั้งแรกด้วยอีเมลที่ Admin ใส่ไว้) แล้วสร้าง session แบบเดิม

ค่าใน .env (ต้องครบทั้ง 4 ตัวถึงจะเปิด SSO; ห้ามพิมพ์ค่า secret ลง log หรือส่งกลับหน้าเว็บ):
  SOC_SSO_TENANT_ID      Directory (tenant) ID
  SOC_SSO_CLIENT_ID      Application (client) ID
  SOC_SSO_CLIENT_SECRET  ค่า Value ของ Client secret (มีวันหมดอายุ หมดแล้วล็อกอิน Microsoft ไม่ได้ทั้งระบบ)
  SOC_SSO_REDIRECT_URI   เช่น https://soc-validator.dtgo.com/api/v1/auth/sso/callback (ต้องตรงกับที่ลงทะเบียนใน Azure ทุกตัวอักษร)
ไม่ใช้ไลบรารีเพิ่ม: เรียก Microsoft ด้วย httpx และตรวจลายเซ็นด้วย cryptography (มีใน requirements.txt อยู่แล้ว)
"""
import os  # อ่านตัวแปรสภาพแวดล้อม
import re  # ตรวจรูปแบบค่า
import json  # แปลง JSON
import time  # เวลาปัจจุบัน (ตรวจวันหมดอายุของ token)
import hmac  # เทียบค่าลับแบบปลอดภัย
import base64  # ถอดรหัส base64url ของ JWT
import hashlib  # SHA256 ของ PKCE
import secrets  # สุ่มค่า state / nonce / verifier
import threading  # กันโหลด JWKS ซ้อนกัน
from typing import Optional  # ชนิดข้อมูลสำหรับ type hint
from urllib.parse import urlencode  # ต่อพารามิเตอร์ URL

import httpx  # เรียก API ของ Microsoft
from dotenv import load_dotenv  # อ่านค่าจาก .env
from cryptography.hazmat.primitives import hashes  # SHA256 สำหรับตรวจลายเซ็น
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # กุญแจสาธารณะ RSA
from cryptography.exceptions import InvalidSignature  # ลายเซ็นไม่ถูกต้อง

load_dotenv()

TENANT_ID = os.getenv("SOC_SSO_TENANT_ID", "").strip()
CLIENT_ID = os.getenv("SOC_SSO_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("SOC_SSO_CLIENT_SECRET", "").strip()
REDIRECT_URI = os.getenv("SOC_SSO_REDIRECT_URI", "").strip()
# โดเมนอีเมลที่ผูกบัญชีครั้งแรกได้ (คั่นด้วยจุลภาค เช่น dtgo.com) ว่าง = ไม่จำกัด (บัญชีที่ผูกแล้วเข้าด้วย oid ไม่ถูกตรวจซ้ำ)
ALLOWED_DOMAINS = {d.strip().lower().lstrip("@") for d in os.getenv("SOC_SSO_ALLOWED_DOMAINS", "").split(",") if d.strip()}

LOGIN_HOST = "https://login.microsoftonline.com"
SCOPES = "openid profile email"
HTTP_TIMEOUT = 15          # วินาที ต่อคำขอไป Microsoft
CLOCK_SKEW = 300           # ยอมนาฬิกาเซิร์ฟเวอร์คลาดกับ Microsoft ได้ 5 นาที
JWKS_MIN_REFRESH = 60      # เจอ kid ที่ไม่รู้จัก โหลดกุญแจใหม่ได้อย่างมากนาทีละครั้ง (กันถูกยิงให้โหลดถี่)

_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class SsoError(Exception):
    """ตรวจผลล็อกอินจาก Microsoft ไม่ผ่าน ข้อความใช้พิมพ์ลงเทอร์มินัลเท่านั้น (ไม่ส่งกลับหน้าเว็บ ไม่มีค่าลับ)"""


def config_problem() -> Optional[str]:
    """คืนข้อความบอกว่าตั้งค่าไม่ครบ/ผิดตรงไหน (None = พร้อมใช้ หรือไม่ได้ตั้งเลยสักตัว)"""
    values = {"SOC_SSO_TENANT_ID": TENANT_ID, "SOC_SSO_CLIENT_ID": CLIENT_ID,
              "SOC_SSO_CLIENT_SECRET": CLIENT_SECRET, "SOC_SSO_REDIRECT_URI": REDIRECT_URI}
    missing = [k for k, v in values.items() if not v]
    if len(missing) == len(values):
        return None
    if missing:
        return "ตั้งค่า SSO ไม่ครบ ขาด " + ", ".join(missing)
    if not _GUID_RE.match(TENANT_ID) or not _GUID_RE.match(CLIENT_ID):
        return "SOC_SSO_TENANT_ID / SOC_SSO_CLIENT_ID ต้องเป็นรหัสรูปแบบ xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    if not (REDIRECT_URI.startswith("https://") or REDIRECT_URI.startswith("http://localhost")
            or REDIRECT_URI.startswith("http://127.0.0.1")):
        return "SOC_SSO_REDIRECT_URI ต้องขึ้นต้นด้วย https:// (ยกเว้นทดสอบในเครื่องที่ http://localhost)"
    return None


def enabled() -> bool:
    """เปิด SSO เมื่อค่าใน .env ครบและรูปแบบถูกต้อง"""
    return bool(TENANT_ID and CLIENT_ID and CLIENT_SECRET and REDIRECT_URI) and config_problem() is None


def _issuer() -> str:
    return f"{LOGIN_HOST}/{TENANT_ID}/v2.0"


def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def new_login_values() -> dict:
    """ค่าใช้ครั้งเดียวต่อการล็อกอิน: state (กันปลอมคำขอ), nonce (ผูก id_token กับคำขอนี้), verifier (PKCE)"""
    return {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32), "verifier": secrets.token_urlsafe(64)}


def authorize_url(state: str, nonce: str, verifier: str) -> str:
    """URL หน้าล็อกอินของ Microsoft ที่จะส่งเบราว์เซอร์ไป"""
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    params = {
        "client_id": CLIENT_ID, "response_type": "code", "redirect_uri": REDIRECT_URI, "response_mode": "query",
        "scope": SCOPES, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account",
    }
    return f"{LOGIN_HOST}/{TENANT_ID}/oauth2/v2.0/authorize?{urlencode(params)}"


# ---------- คุยกับ Microsoft (smoke test แทนสองฟังก์ชันนี้ด้วยตัวจำลอง) ----------
def _post_token(data: dict) -> dict:
    """แลก code เป็น token ที่ token endpoint ของ tenant"""
    try:
        r = httpx.post(f"{LOGIN_HOST}/{TENANT_ID}/oauth2/v2.0/token", data=data, timeout=HTTP_TIMEOUT)
    except httpx.HTTPError as e:
        raise SsoError(f"ติดต่อ Microsoft ไม่ได้: {type(e).__name__}")
    try:
        body = r.json()
    except ValueError:
        raise SsoError(f"token endpoint ตอบ HTTP {r.status_code} ที่ไม่ใช่ JSON")
    if r.status_code != 200:
        # error / error_codes ไม่มีค่าลับ (เช่น AADSTS7000215 = client secret ผิด, AADSTS7000222 = secret หมดอายุ)
        raise SsoError(f"token endpoint ตอบ HTTP {r.status_code}: {body.get('error')} {body.get('error_codes')}")
    return body


def _fetch_jwks() -> dict:
    """กุญแจสาธารณะที่ Microsoft ใช้เซ็น id_token ของ tenant นี้"""
    try:
        r = httpx.get(f"{LOGIN_HOST}/{TENANT_ID}/discovery/v2.0/keys", timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        return r.json()
    except (httpx.HTTPError, ValueError) as e:
        raise SsoError(f"โหลดกุญแจของ Microsoft ไม่ได้: {type(e).__name__}")


_jwks_lock = threading.Lock()
_jwks_cache = {"keys": {}, "fetched": 0.0}


def _public_key(kid: str):
    """หากุญแจตาม kid จาก cache ไม่เจอค่อยโหลดใหม่ (Microsoft หมุนกุญแจเป็นระยะ)"""
    with _jwks_lock:
        key = _jwks_cache["keys"].get(kid)
        if key is None and time.time() - _jwks_cache["fetched"] >= JWKS_MIN_REFRESH:
            keys = {}
            for k in (_fetch_jwks().get("keys") or []):
                if k.get("kty") == "RSA" and k.get("kid") and k.get("n") and k.get("e"):
                    n = int.from_bytes(_b64url_decode(k["n"]), "big")
                    e = int.from_bytes(_b64url_decode(k["e"]), "big")
                    keys[k["kid"]] = rsa.RSAPublicNumbers(e, n).public_key()
            _jwks_cache["keys"] = keys
            _jwks_cache["fetched"] = time.time()
            key = keys.get(kid)
    if key is None:
        raise SsoError("ไม่พบกุญแจที่ใช้เซ็น id_token (kid ไม่ตรง)")
    return key


def validate_id_token(id_token: str, nonce: str) -> dict:
    """ตรวจ id_token ครบทุกข้อ ผ่านแล้วคืน claims (dict) ไม่ผ่าน = SsoError"""
    parts = (id_token or "").split(".")
    if len(parts) != 3:
        raise SsoError("id_token รูปแบบไม่ถูกต้อง")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except (ValueError, TypeError):
        raise SsoError("อ่าน id_token ไม่ได้")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise SsoError("id_token รูปแบบไม่ถูกต้อง")
    if header.get("alg") != "RS256":            # ไม่ยอม alg อื่น (รวม none) กันปลอมลายเซ็น
        raise SsoError(f"alg ไม่รองรับ: {header.get('alg')}")
    try:
        _public_key(str(header.get("kid") or "")).verify(
            signature, f"{parts[0]}.{parts[1]}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise SsoError("ลายเซ็น id_token ไม่ถูกต้อง")
    now = time.time()
    if claims.get("iss") != _issuer():
        raise SsoError("ผู้ออก token (iss) ไม่ใช่ tenant ของบริษัท")
    aud = claims.get("aud")
    if aud != CLIENT_ID and not (isinstance(aud, list) and CLIENT_ID in aud):
        raise SsoError("token ไม่ได้ออกให้แอปนี้ (aud)")
    if str(claims.get("tid", "")).lower() != TENANT_ID.lower():
        raise SsoError("tenant (tid) ไม่ตรง")
    try:
        exp = float(claims["exp"])
        nbf = float(claims.get("nbf", claims.get("iat", now)))
    except (KeyError, TypeError, ValueError):
        raise SsoError("token ไม่มีเวลาหมดอายุ")
    if now > exp + CLOCK_SKEW:
        raise SsoError("token หมดอายุ")
    if now < nbf - CLOCK_SKEW:
        raise SsoError("token ยังไม่ถึงเวลาใช้ (นาฬิกาเซิร์ฟเวอร์อาจคลาด)")
    if not nonce or not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise SsoError("nonce ไม่ตรง (token ไม่ได้มาจากคำขอนี้)")
    if not claims.get("oid"):
        raise SsoError("token ไม่มี oid (ต้องขอ scope profile)")
    return claims


def complete_login(code: str, verifier: str, nonce: str) -> dict:
    """แลก code -> id_token แล้วตรวจ คืน {oid, email, name} ของผู้ล็อกอิน"""
    if not code:
        raise SsoError("ไม่มี code จาก Microsoft")
    body = _post_token({
        "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "grant_type": "authorization_code",
        "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier, "scope": SCOPES,
    })
    claims = validate_id_token(body.get("id_token", ""), nonce)
    email = (claims.get("email") or claims.get("preferred_username") or claims.get("upn") or "").strip().lower()
    return {"oid": str(claims["oid"]), "email": email[:254], "name": str(claims.get("name") or "")[:80],
            "external": is_external_identity(claims)}


def is_external_identity(claims: dict) -> bool:
    """บัญชีผู้เยี่ยมชม (guest) / บัญชีจากองค์กรอื่นที่ถูกเชิญเข้า tenant: token มี claim idp ชี้ไปผู้ยืนยันตัวตนอื่น
    (สมาชิกของ tenant เองปกติไม่มี idp หรือ idp เป็น tenant ของบริษัท) อีเมลของบัญชีพวกนี้มาจากภายนอก จึงไม่ใช้ผูกบัญชีครั้งแรก"""
    idp = str(claims.get("idp") or "").strip().lower().rstrip("/")
    if not idp:
        return False
    own = {_issuer().lower().rstrip("/"), f"https://sts.windows.net/{TENANT_ID.lower()}"}
    return idp not in own


_problem = config_problem()
if _problem:
    print(f"[SSO] ⚠️ {_problem} -> ปิดการล็อกอินด้วย Microsoft ไว้ก่อน")
