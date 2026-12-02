import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา URL/โดเมนในข้อความ
import time  # จับเวลาพัก key ที่โดนจำกัด
import asyncio  # รอ key กลับมาใช้ได้ (พักครบนาที)
import base64  # สร้างรหัส URL ตามรูปแบบของ VirusTotal
import httpx  # ยิง HTTP request แบบ async
import ipaddress  # ตรวจและแยกประเภท IP
import pycountry  # แปลงรหัสประเทศเป็นชื่อประเทศ
from datetime import datetime, timedelta  # วันที่และเวลา
import zoneinfo  # โซนเวลา (เช่น Asia/Bangkok)
from dotenv import load_dotenv  # โหลดค่าจากไฟล์ .env

# โหลดค่าจากไฟล์ .env
load_dotenv()

# 🎯 อ่าน API Keys รองรับทั้งแบบ Key เดียวและหลาย Keys (ดึง Key ตัวแรกมาใช้)
ABUSEIPDB_KEYS = [k.strip() for k in os.getenv("ABUSEIPDB_API_KEYS", os.getenv("ABUSEIPDB_API_KEY", "")).split(",") if k.strip()]
VIRUSTOTAL_KEYS = [k.strip() for k in os.getenv("VIRUSTOTAL_API_KEYS", os.getenv("VIRUSTOTAL_API_KEY", "")).split(",") if k.strip()]

ABUSEIPDB_API_KEY = ABUSEIPDB_KEYS[0] if ABUSEIPDB_KEYS else ""   # ค่าเดิม (key แรก) เก็บไว้เพื่อความเข้ากันได้ โค้ดที่ยิง API ใช้ abuse_get() ที่หมุนทุก key
VIRUSTOTAL_API_KEY = VIRUSTOTAL_KEYS[0] if VIRUSTOTAL_KEYS else ""

# ===================== หมุนใช้ API key (VirusTotal / AbuseIPDB) =====================
# ทุกคำขอเริ่มที่ key ถัดไป (กระจายงานไปทุก key คำขอที่ทำพร้อมกันจึงใช้คนละ key)
# key ที่โควตาหมด/ใช้ไม่ได้ถูก "พัก" (ไม่ส่งคำขอไปอีกจนครบเวลา) แล้วใช้ key ที่เหลือต่อ ทุก key ถูกพัก = คืน 429 ทันทีโดยไม่ยิง API
# สถานะการพักเก็บในหน่วยความจำ รีสตาร์ตแอปแล้วเริ่มใหม่ (key ที่หมดจริงจะตอบ 429 แล้วถูกพักอีกรอบเอง)
# VirusTotal แบบฟรี: 4 ครั้ง/นาที และ 500 ครั้ง/วัน ต่อ key; ตอบ 429 เหมือนกันทั้งสองกรณี จึงแยกด้วยวิธีนี้:
#   429 ครั้งแรก = พัก VT_COOLDOWN_SECONDS (จำกัดรายนาที) ถ้ายัง 429 หลังพักครบ ติดกัน VT_DAILY_STRIKES ครั้ง = โควตารายวันหมด พักถึงเที่ยงคืน UTC (07:00 เวลาไทย)
#   ใช้ครบ VT_DAILY_LIMIT ครั้งในวัน (นับเฉพาะตั้งแต่เปิดแอป) = พักถึงเที่ยงคืน UTC ทันที ไม่ต้องรอโดน 429 (0 = ไม่จำกัด สำหรับ key แบบเสียเงิน)
# AbuseIPDB: 429 = โควตาหมด พักตาม header Retry-After (ไม่มี = ถึงเที่ยงคืน UTC), X-RateLimit-Remaining = 0 พักทันที
# 401/403 (key ผิด/ไม่มีสิทธิ์) พักถึงเที่ยงคืน UTC ทั้งสองบริการ
VT_COOLDOWN_SECONDS = 60
VT_DAILY_STRIKES = 3
VT_DAILY_LIMIT = int(os.getenv("VIRUSTOTAL_DAILY_LIMIT", "500") or 0)
KEY_WAIT_MAX_SECONDS = 65   # ทุก key พักอยู่แต่มี key ที่จะกลับมาภายในเวลานี้ = รอแล้วลองใหม่ 1 รอบ (ไม่ปล่อยให้ล้ม)

_key_block = {}     # (บริการ, key) -> (พักถึงเวลา epoch, เหตุผล)
_key_strikes = {}   # ("vt", key) -> (จำนวน 429 ที่เกิดหลังพักครบ, เวลาครั้งล่าสุด)
_key_used = {}      # ("vt", key) -> (จำนวนคำขอที่ได้คำตอบวันนี้, วันที่ UTC)


class _AllKeysBlocked:
    """คำตอบแทนเมื่อทุก key ถูกพัก (ไม่ได้ยิง API) ให้โค้ดเดิมเห็นเป็น 429"""
    status_code = 429
    headers = {}

    def json(self):
        return {}


def _seconds_to_utc_midnight() -> float:
    now = datetime.now(zoneinfo.ZoneInfo("UTC"))
    nxt = (now + timedelta(days=1)).replace(hour=0, minute=0, second=5, microsecond=0)
    return (nxt - now).total_seconds()


def _key_label(service: str, key: str) -> str:
    """ชื่อ key สำหรับพิมพ์ลงเทอร์มินัล (บอกแค่ลำดับ ไม่พิมพ์ค่า key)"""
    keys, name = (VIRUSTOTAL_KEYS, "VirusTotal") if service == "vt" else (ABUSEIPDB_KEYS, "AbuseIPDB")
    return f"{name} key ลำดับที่ {keys.index(key) + 1}" if key in keys else f"{name} key"


def _blocked_left(service: str, key: str) -> float:
    b = _key_block.get((service, key))
    return max(0.0, b[0] - time.time()) if b else 0.0


def _block_key(service: str, key: str, seconds: float, reason: str):
    until = time.time() + max(0.0, seconds)
    prev = _key_block.get((service, key))
    if prev and prev[0] >= until:
        return
    _key_block[(service, key)] = (until, reason)
    if seconds > KEY_WAIT_MAX_SECONDS:   # พิมพ์เฉพาะการพักยาว (พักรายนาทีเกิดบ่อย ไม่ต้องแจ้ง)
        th = datetime.fromtimestamp(until, zoneinfo.ZoneInfo("Asia/Bangkok")).strftime("%d/%m %H:%M")
        print(f"[Threat Intel] {_key_label(service, key)}: {reason} หยุดใช้ถึง {th} น. (เวลาไทย) ใช้ key ที่เหลือแทน")


def _rotated(service: str, keys: list, start: int) -> list:
    """key เรียงจากลำดับ start แล้ววนรอบ ตัด key ที่ถูกพักออก"""
    n = len(keys)
    return [keys[(start + i) % n] for i in range(n) if _blocked_left(service, keys[(start + i) % n]) == 0]


def key_pool_status() -> dict:
    """จำนวน key ทั้งหมด/ใช้ได้/ถูกพัก ของแต่ละบริการ (ไม่คืนค่า key)"""
    out = {}
    for name, svc, keys in (("virustotal", "vt", VIRUSTOTAL_KEYS), ("abuseipdb", "abuse", ABUSEIPDB_KEYS)):
        blocked = sum(1 for k in keys if _blocked_left(svc, k) > 0)
        out[name] = {"total": len(keys), "usable": len(keys) - blocked, "blocked": blocked}
    return out


def quota_exhausted() -> list:
    """ชื่อบริการที่ทุก key ถูกพักยาว (โควตาหมด/key ใช้ไม่ได้ ไม่นับการพักรายนาที) เช่น ["VirusTotal"] ใช้หยุด Bulk Import"""
    out = []
    for name, svc, keys in (("VirusTotal", "vt", VIRUSTOTAL_KEYS), ("AbuseIPDB", "abuse", ABUSEIPDB_KEYS)):
        if keys and all(_blocked_left(svc, k) > KEY_WAIT_MAX_SECONDS for k in keys):
            out.append(name)
    return out


def reset_key_pool():
    """ล้างสถานะการพัก key ทั้งหมด (ใช้ในเทส)"""
    _key_block.clear()
    _key_strikes.clear()
    _key_used.clear()


_vt_next = 0


def _vt_key_order() -> list:
    """ลำดับ key VirusTotal ที่จะลองสำหรับคำขอนี้ (เริ่มที่ key ถัดจากคำขอก่อน วนรอบ ข้าม key ที่ถูกพัก)"""
    global _vt_next
    if not VIRUSTOTAL_KEYS:
        return []
    start = _vt_next % len(VIRUSTOTAL_KEYS)
    _vt_next += 1
    return _rotated("vt", VIRUSTOTAL_KEYS, start)


def _vt_after_response(key: str, code: int):
    """จดผลคำขอ VirusTotal ของ key นี้ แล้วพัก key ตามกฎด้านบน"""
    k = ("vt", key)
    if code == 429:
        cnt, last = _key_strikes.get(k, (0, 0.0))
        now = time.time()
        if now - last >= VT_COOLDOWN_SECONDS:   # นับเฉพาะ 429 หลังพักครบ (คำขอพร้อมกันหลายอันไม่นับซ้ำ)
            cnt, last = cnt + 1, now
        _key_strikes[k] = (cnt, last)
        if cnt >= VT_DAILY_STRIKES:
            _block_key("vt", key, _seconds_to_utc_midnight(), "โควตารายวันหมด (ตอบ 429 ต่อเนื่องหลังพัก)")
        else:
            _block_key("vt", key, VT_COOLDOWN_SECONDS, "ถูกจำกัดความถี่รายนาที (429)")
    elif code in (401, 403):
        _block_key("vt", key, _seconds_to_utc_midnight(), f"key ใช้ไม่ได้ (HTTP {code})")
    else:
        _key_strikes.pop(k, None)
        today = datetime.now(zoneinfo.ZoneInfo("UTC")).date()
        n, d = _key_used.get(k, (0, today))
        n = n + 1 if d == today else 1
        _key_used[k] = (n, today)
        if VT_DAILY_LIMIT and n >= VT_DAILY_LIMIT:
            _block_key("vt", key, _seconds_to_utc_midnight(), f"ใช้ครบ {VT_DAILY_LIMIT} ครั้งวันนี้")


# AbuseIPDB หมุนใช้ทุก key แบบเดียวกับ VirusTotal (ใน .env: ABUSEIPDB_API_KEYS=key1,key2,...) ใช้ทั้งวิเคราะห์ Ticket และ IP Quick Check
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
_abuse_next = 0
# โควตาที่เหลือล่าสุดของแต่ละ key (ลำดับ key -> (ค่า, วันที่ UTC)) โควตา AbuseIPDB รีเซ็ตทุกวันตามเวลา UTC
_abuse_remaining = {}


def _abuse_key_order() -> list:
    """ลำดับ (ลำดับ key, key) ที่จะลองสำหรับคำขอนี้ (เริ่มที่ key ถัดจากคำขอก่อน วนรอบ ข้าม key ที่ถูกพัก)"""
    global _abuse_next
    if not ABUSEIPDB_KEYS:
        return []
    start = _abuse_next % len(ABUSEIPDB_KEYS)
    _abuse_next += 1
    return [(ABUSEIPDB_KEYS.index(k), k) for k in _rotated("abuse", ABUSEIPDB_KEYS, start)]


def abuse_keys_usable() -> int:
    """จำนวน key AbuseIPDB ที่ยังไม่ถูกพัก"""
    return sum(1 for k in ABUSEIPDB_KEYS if _blocked_left("abuse", k) == 0)


async def abuse_get(client, params: dict):
    """ยิง GET ไป AbuseIPDB โดยหมุน key (ข้าม key ที่ถูกพัก, key ที่ตอบ 429/401/403 ถูกพักแล้วลอง key ถัดไป)
    คืน response สุดท้าย, None ถ้าไม่มี key, หรือคำตอบ 429 แทน (ไม่ยิง API) ถ้าทุก key ถูกพัก
    จดโควตาที่เหลือของแต่ละ key จาก header X-RateLimit-Remaining (429 = เหลือ 0)"""
    if not ABUSEIPDB_KEYS:
        return None
    response = None
    for idx, key in _abuse_key_order():
        response = await client.get(ABUSEIPDB_URL, headers={"Accept": "application/json", "Key": key}, params=params)
        headers = getattr(response, "headers", None) or {}
        remaining = headers.get("X-RateLimit-Remaining")
        today = datetime.now(zoneinfo.ZoneInfo("UTC")).date()
        if response.status_code == 429:
            _abuse_remaining[idx] = (0, today)
            ra = str(headers.get("Retry-After") or "").strip()
            _block_key("abuse", key, int(ra) if ra.isdigit() and int(ra) > 0 else _seconds_to_utc_midnight(), "โควตาหมด (429)")
        elif response.status_code in (401, 403):
            _block_key("abuse", key, _seconds_to_utc_midnight(), f"key ใช้ไม่ได้ (HTTP {response.status_code})")
        elif remaining is not None and str(remaining).isdigit():
            _abuse_remaining[idx] = (int(remaining), today)
            if int(remaining) == 0:
                _block_key("abuse", key, _seconds_to_utc_midnight(), "ใช้โควตาวันนี้ครบแล้ว")
        if response.status_code not in (401, 403, 429):
            return response
    return response if response is not None else _AllKeysBlocked()


def abuse_remaining_total():
    """โควตาที่เหลือวันนี้รวมทุก key ที่รู้ค่า (key ที่ยังไม่ได้ใช้วันนี้ไม่นับ) หรือ None ถ้ายังไม่รู้ค่าเลย"""
    today = datetime.now(zoneinfo.ZoneInfo("UTC")).date()
    vals = [v for i, (v, d) in _abuse_remaining.items() if d == today and i < len(ABUSEIPDB_KEYS)]
    return sum(vals) if vals else None


def is_public_ip(ip_str: str) -> bool:
    """เช็คว่า IP เป็น Public IP (External) หรือไม่"""
    if not ip_str or ip_str in ["N/A", "127.0.0.1", "0.0.0.0", "UNKNOWN", ""]:
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not (ip.is_private or ip.is_loopback or ip.is_link_local)
    except ValueError:
        return False


def get_country_name(country_code: str) -> str:
    """
    แปลง ISO Country Code 2 หลักเป็นชื่อประเทศเต็มภาษาอังกฤษที่อ่านง่าย
    เช่น 'KR' -> 'South Korea', 'NL' -> 'Netherlands'
    """
    if not country_code or country_code in ["N/A", "UNKNOWN", ""]:
        return "Unknown Country"

    code_upper = country_code.upper().strip()

    # Custom Mapping สำหรับประเทศยอดนิยมให้ใช้คำสั้นกระชับอ่านง่าย
    custom_names = {
        "US": "USA",
        "GB": "UK",
        "UK": "UK",
        "TH": "Thailand",
        "KR": "South Korea",
        "KP": "North Korea",
        "CN": "China",
        "JP": "Japan",
        "RU": "Russia",
        "TW": "Taiwan",
        "SG": "Singapore",
        "VN": "Vietnam",
        "IN": "India",
        "DE": "Germany",
        "FR": "France",
        "NL": "Netherlands"
    }

    if code_upper in custom_names:
        return custom_names[code_upper]

    try:
        country = pycountry.countries.get(alpha_2=code_upper)
        if country:
            name = getattr(country, 'common_name', country.name)
            return name.split(',')[0]
    except Exception:
        pass

    return code_upper


def format_utc_to_bangkok(utc_string: str, include_time: bool = True) -> str:
    """
    แปลงสตริงเวลา UTC จาก AbuseIPDB เป็น Timezone Bangkok (UTC+7)
    รูปแบบ: '23 Sep 2026, 04:20 PM'
    """
    if not utc_string or utc_string in ["N/A", "Never", ""]:
        return "Never"

    try:
        clean_utc = utc_string.replace("Z", "+00:00")
        dt_utc = datetime.fromisoformat(clean_utc)

        bkk_tz = zoneinfo.ZoneInfo("Asia/Bangkok")
        dt_bkk = dt_utc.astimezone(bkk_tz)

        if include_time:
            return dt_bkk.strftime("%d %b %Y, %I:%M %p")
        else:
            return dt_bkk.strftime("%d %b %Y")
    except Exception as e:
        print(f"Time format conversion error: {e}")
        return utc_string.split("T")[0] if "T" in utc_string else utc_string


async def check_abuseipdb(ip: str) -> dict:
    """ดึงข้อมูล Threat Intelligence จาก AbuseIPDB API"""
    default_res = {
        "abuse_score": 0,
        "total_reports": 0,
        "last_reported_at": "Never",
        "distinct_reporters": 0,
        "isp": "N/A",
        "country": "Unknown Country",
        "country_code": "N/A",
        "is_malicious": False,
        "is_historical_threat": False,
        "status": "unavailable"
    }

    if not is_public_ip(ip):
        return {**default_res, "status": "skipped_private_ip"}
    if not ABUSEIPDB_KEYS:
        return {**default_res, "status": "no_api_key"}

    # ตรวจสอบประวัติย้อนหลัง 365 วัน (1 ปี)
    params = {"ipAddress": ip.strip(), "maxAgeInDays": "365", "verbose": ""}

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            res = await abuse_get(client, params)
            if res is not None and res.status_code == 200:
                data = res.json().get("data", {})

                score = data.get("abuseConfidenceScore", 0)
                total_reports = data.get("totalReports", 0)
                last_reported_raw = data.get("lastReportedAt", "N/A")
                distinct_users = data.get("numDistinctUsers", 0)
                country_code = data.get("countryCode", "N/A")

                formatted_last_report = format_utc_to_bangkok(last_reported_raw, include_time=True)
                country_full_name = get_country_name(country_code)

                # IP เคยถูกรายงานภัยคุกคามในระบบหรือไม่
                is_historical = (total_reports > 0 or distinct_users > 0)

                # อันตรายเมื่อ Score >= 20 หรือ เคยโดน Report ซ้ำเกิน 5 ครั้งขึ้นไป
                is_malicious = (score >= 20) or (total_reports >= 5)

                return {
                    "abuse_score": score,
                    "total_reports": total_reports,
                    "last_reported_at": formatted_last_report,
                    "distinct_reporters": distinct_users,
                    "isp": data.get("isp", "N/A"),
                    "country": country_full_name,
                    "country_code": country_code,
                    "is_malicious": is_malicious,
                    "is_historical_threat": is_historical,
                    "status": "ok"
                }
    except Exception as e:
        print(f"AbuseIPDB API Error for {ip}: {e}")

    return default_res


# ดึงผลตรวจ IP จาก VirusTotal (จำนวน engine ที่มองว่าอันตราย) ถ้าไม่ใช่ IP สาธารณะคืนค่าเริ่มต้น
async def check_virustotal(ip: str) -> dict:
    default_res = {"is_malicious": False, "vt_malicious_count": 0, "vt_suspicious_count": 0, "vt_total_engines": 0, "country": None, "status": "unavailable"}
    
    if not is_public_ip(ip):
        return {**default_res, "status": "skipped_private_ip"}
    if not VIRUSTOTAL_KEYS:
        return {**default_res, "status": "no_api_key"}

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip.strip()}"

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            response = await _vt_get(client, url)   # หมุน key + พัก key ที่หมด (ดู _vt_get)
            if response is not None and response.status_code in (401, 403, 429):
                print(f"VT: ทุก key ถูกจำกัดจำนวนครั้งหรือใช้ไม่ได้ ตรวจ {ip} ไม่สำเร็จ (HTTP {response.status_code})")
            if response is not None and response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                stats = attributes.get("last_analysis_stats", {})
                
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                # 🎯 รวมจำนวน Engines ทั้งหมดที่ VirusTotal ตอบกลับมาจริงในเคสนั้น
                total_engines = sum(stats.values()) if stats else 0
                country = attributes.get("country")

                return {
                    "is_malicious": (malicious >= 2 or (malicious + suspicious) >= 3),
                    "vt_malicious_count": malicious,
                    "vt_suspicious_count": suspicious,
                    "vt_total_engines": total_engines,
                    "country": country,
                    "status": "ok"
                }
    except Exception as e:
        print(f"VT Error for {ip}: {e}")

    return default_res


# ===================== URL / โดเมน (VirusTotal) =====================
# โดเมนภายใน: ไม่ส่งไปตรวจ VirusTotal และไม่แสดงในรายการ URL (กันชื่อระบบภายในหลุดออกไปภายนอก)
# เพิ่มโดเมนของบริษัทได้ที่นี่ (ใส่ชื่อโดเมนหลัก ระบบจับโดเมนย่อยให้เอง เช่น "dtgo.com" ครอบคลุม mail.dtgo.com)
INTERNAL_DOMAIN_SUFFIXES = ("local", "lan", "internal", "intranet", "corp", "home", "localdomain", "localhost",
                            "arpa", "test", "example", "invalid", "dtgo.com")
# ลิงก์ portal ของ vendor ที่แนบมาในรายงาน (ลิงก์ไปดู Ticket ฝั่ง vendor ไม่ใช่หลักฐานการโจมตี)
# ไม่ตรวจ VirusTotal และตัดออกจากเนื้อหา log ที่ส่งให้ AI (ครอบคลุมโดเมนย่อยด้วย) เจ้าของสั่ง 30 พ.ย. 2026
VENDOR_PORTAL_HOSTS = ("a3t7achi.securonix.net",)
URL_MAX_CHECK = 10   # ตรวจ URL/โดเมนไม่เกินจำนวนนี้ต่อ Ticket (VirusTotal ฟรีจำกัด 4 ครั้ง/นาที ต่อ key)

# โดเมนเปล่า (ไม่มี http://) รับเฉพาะนามสกุลประเทศ 2 ตัวอักษร หรือนามสกุลที่พบบ่อยในรายการนี้
# กันชื่อไฟล์/ชื่อ namespace หลุดมาเป็นโดเมน (chrome.exe, System.Management.Automation)
_COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "io", "xyz", "top", "online", "site", "club", "app", "dev", "cloud", "shop",
    "store", "live", "pro", "tech", "space", "website", "icu", "vip", "work", "link", "click", "fun", "buzz", "rest",
    "monster", "cyou", "sbs", "cfd", "lol", "quest", "bond", "win", "bid", "loan", "download", "stream", "party",
    "review", "trade", "science", "gov", "edu", "mil", "int", "name", "mobi", "asia", "news", "blog", "email",
    "digital", "network", "services", "support", "finance",
}
# นามสกุล 2 ตัวอักษรที่มักเป็นชื่อไฟล์มากกว่าโดเมน (main.py, run.sh, readme.md)
_FILE_LIKE_TLDS = {"py", "sh", "md", "ps", "so", "rb", "pm"}

_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>|`\\]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"(?<![A-Za-z0-9_@.\-\\/])((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9_\-])")


def is_internal_host(host: str) -> bool:
    """โดเมน/IP ที่เป็นของภายใน (ไม่ส่งไปตรวจภายนอก)"""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return True
    try:
        ipaddress.ip_address(host)
        return not is_public_ip(host)
    except ValueError:
        pass
    return "." not in host or any(host == s or host.endswith("." + s) for s in INTERNAL_DOMAIN_SUFFIXES)


def is_vendor_portal_host(host: str) -> bool:
    """โดเมนของ portal vendor (VENDOR_PORTAL_HOSTS รวมโดเมนย่อย)"""
    host = (host or "").strip().lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in VENDOR_PORTAL_HOSTS)


_PORTAL_URL_RE = re.compile(
    r"\b(?:h(?:tt|xx)ps?://)?(?:[A-Za-z0-9\-]+(?:\.|\[\.\]))*(?:"
    + "|".join(re.escape(h).replace(r"\.", r"(?:\.|\[\.\])") for h in VENDOR_PORTAL_HOSTS)
    + r")(?::\d+)?(?:[/?#][^\s\"'<>|`\\]*)?", re.IGNORECASE)


def strip_vendor_portal_urls(text: str) -> str:
    """แทนลิงก์ portal ของ vendor ในข้อความด้วยป้ายสั้น ๆ (ใช้ก่อนส่ง log ให้ AI)"""
    return _PORTAL_URL_RE.sub("[ลิงก์ portal ของ vendor]", text or "")


def url_host(target: str) -> str:
    """ชื่อโดเมน (ตัวพิมพ์เล็ก) ของ URL หรือโดเมนเปล่า"""
    t = (target or "").strip()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = re.split(r"[/?#]", t, maxsplit=1)[0]
    t = t.rsplit("@", 1)[-1]          # ตัดส่วน user:pass@ ออก
    t = re.sub(r":\d+$", "", t)         # ตัดเลขพอร์ต
    return t.strip().lower().rstrip(".")


def _valid_bare_domain(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower()
    if tld in _FILE_LIKE_TLDS:
        return False
    return len(tld) == 2 or tld in _COMMON_TLDS


def extract_urls(text: str, exclude_hosts=()) -> list:
    """ดึง URL (http/https) และโดเมนเปล่าจากข้อความ ไม่ซ้ำ เรียงตามลำดับที่พบ
    รองรับรูปแบบที่ทำให้กดไม่ได้ (hxxp://, [.]) ตัดโดเมนภายใน ชื่อไฟล์ อีเมล และชื่อเครื่องของ Ticket (exclude_hosts) ออก"""
    text = text or ""
    text = re.sub(r"\bhxxp(s?)://", r"http\1://", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", text)
    skip = {url_host(h) for h in exclude_hosts if h}
    found, hosts = [], set()

    def _add(item, host):
        if (host and not is_internal_host(host) and not is_vendor_portal_host(host)
                and host not in skip and item not in found):
            found.append(item)
            hosts.add(host)

    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:)]}'\"")
        _add(url, url_host(url))
    without_urls = _URL_RE.sub(" ", text)
    for m in _DOMAIN_RE.finditer(without_urls):
        dom = m.group(1).lower()
        if dom not in hosts and _valid_bare_domain(dom):
            _add(dom, dom)
    return found


async def _vt_get(client, url: str):
    """ยิง GET ไป VirusTotal โดยหมุน key (ข้าม key ที่ถูกพัก, key ที่ตอบ 429/401/403 ถูกพักแล้วลอง key ถัดไป)
    ทุก key พักแค่รายนาที (กลับมาภายใน KEY_WAIT_MAX_SECONDS) = รอแล้วลองใหม่ 1 รอบ
    คืน response สุดท้าย, None ถ้าไม่มี key, หรือคำตอบ 429 แทน (ไม่ยิง API) ถ้าทุก key ถูกพัก"""
    if not VIRUSTOTAL_KEYS:
        return None
    response = None
    for attempt in range(2):
        for key in _vt_key_order():
            response = await client.get(url, headers={"x-apikey": key})
            _vt_after_response(key, response.status_code)
            if response.status_code not in (401, 403, 429):
                return response
        wait = min(_blocked_left("vt", k) for k in VIRUSTOTAL_KEYS)
        if attempt == 0 and 0 < wait <= KEY_WAIT_MAX_SECONDS:
            await asyncio.sleep(wait + 0.2)
            continue
        break
    return response if response is not None else _AllKeysBlocked()


def _vt_stats(response) -> dict:
    stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {}) or {}
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    return {"vt_malicious": mal, "vt_suspicious": sus, "vt_total": sum(stats.values()) if stats else 0,
            "is_malicious": (mal >= 2 or (mal + sus) >= 3)}


# ตรวจ URL หรือโดเมนกับ VirusTotal (ดูผลที่มีอยู่แล้วเท่านั้น ไม่ส่ง URL ใหม่ให้สแกน)
# URL ที่ VirusTotal ไม่เคยเห็น (404) ตรวจที่โดเมนแทน (checked_as = "domain")
async def check_virustotal_url(target: str) -> dict:
    host = url_host(target)
    res = {"url": target, "host": host, "checked_as": None, "vt_malicious": 0, "vt_suspicious": 0, "vt_total": 0,
           "is_malicious": False, "status": "unavailable"}
    if is_internal_host(host):
        return {**res, "status": "skipped_internal"}
    if not VIRUSTOTAL_KEYS:
        return {**res, "status": "no_api_key"}

    lookups = []
    if "://" in target:
        url_id = base64.urlsafe_b64encode(target.encode("utf-8")).decode("ascii").strip("=")
        lookups.append(("url", f"https://www.virustotal.com/api/v3/urls/{url_id}"))
    lookups.append(("domain", f"https://www.virustotal.com/api/v3/domains/{host}"))

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            for kind, api_url in lookups:
                response = await _vt_get(client, api_url)
                if response is None:
                    break
                if response.status_code == 200:
                    return {**res, **_vt_stats(response), "checked_as": kind, "status": "ok"}
                if response.status_code == 404:
                    res = {**res, "status": "not_found"}   # VirusTotal ยังไม่มีข้อมูล ลองระดับโดเมนต่อ
                    continue
                print(f"VT: ตรวจ {kind} {host} ไม่สำเร็จ (HTTP {response.status_code})")
                return {**res, "status": "unavailable"}
    except Exception as e:
        print(f"VT URL Error for {host}: {type(e).__name__}")
        return {**res, "status": "unavailable"}
    return res


# ===================== Hash ของไฟล์ (VirusTotal) =====================
# ดึง hash จาก log แล้วดูผลที่ VirusTotal มีอยู่ (GET /files/{hash} ไม่อัปโหลดไฟล์ ไม่ส่งสแกนใหม่)
# SHA256 (64 ตัว) / SHA1 (40 ตัว) รับทุกค่า; MD5 (32 ตัว) รับเฉพาะเมื่อมีป้ายกำกับนำหน้า (md5 / hash / filehash / checksum)
# เพราะเลข hex 32 ตัวหน้าตาเหมือน GUID / session ID ใน log (เจ้าของเลือก 2 ธ.ค. 2026)
HASH_MAX_CHECK = 10   # ตรวจ hash ไม่เกินจำนวนนี้ต่อ Ticket (ใช้ key VirusTotal ชุดเดียวกับ IP/URL)
_HASH_LEN_TYPE = {64: "SHA256", 40: "SHA1", 32: "MD5"}
_HEX_RE = re.compile(r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40})(?![A-Fa-f0-9])")
# "Imphash" ไม่ใช่ hash ของไฟล์ จึงต้องไม่มีตัวอักษรอยู่หน้าคำ hash (ยกเว้น file / file_)
_MD5_LABELED_RE = re.compile(
    r"(?<![A-Za-z])(?:md5|file[_ ]?hash(?:es)?|hash(?:es)?|checksum)\b[^A-Za-z0-9\r\n]{0,6}"
    r"(?:(?:sha1|sha256)=[A-Fa-f0-9]+[,; ]*)*(?:md5=)?([A-Fa-f0-9]{32})(?![A-Fa-f0-9])", re.IGNORECASE)
_MD5_INLINE_RE = re.compile(r"(?<![A-Za-z])md5\s*[=:]\s*\"?([A-Fa-f0-9]{32})(?![A-Fa-f0-9])", re.IGNORECASE)


def _plausible_hash(h: str) -> bool:
    """ตัดค่าที่ไม่น่าใช่ hash จริง (ตัวเดียวซ้ำทั้งค่า เช่น 000...0 / fff...f หรือเป็นตัวเลขล้วน)"""
    return len(set(h)) > 4 and not h.isdigit()


def extract_hashes(text: str) -> list:
    """ดึง hash ของไฟล์จากข้อความ คืน [{"hash": ตัวพิมพ์เล็ก, "type": "SHA256"/"SHA1"/"MD5"}] ไม่ซ้ำ เรียงตามลำดับที่พบ
    ตัดลิงก์ portal ของ vendor ออกก่อน (รหัสในลิงก์ไม่ใช่ hash ของไฟล์)"""
    text = strip_vendor_portal_urls(text or "")
    found = []   # (ตำแหน่งที่พบ, hash)
    for m in _HEX_RE.finditer(text):
        found.append((m.start(1), m.group(1).lower()))
    for rx in (_MD5_LABELED_RE, _MD5_INLINE_RE):
        for m in rx.finditer(text):
            found.append((m.start(1), m.group(1).lower()))
    out, seen = [], set()
    for _, h in sorted(found):
        if h not in seen and _plausible_hash(h):
            seen.add(h)
            out.append({"hash": h, "type": _HASH_LEN_TYPE[len(h)]})
    return out


async def check_virustotal_hash(file_hash: str) -> dict:
    """ดูผล VirusTotal ของ hash ไฟล์ (ok / not_found = VirusTotal ไม่เคยเห็นไฟล์นี้ / no_api_key / unavailable)
    name = ชื่อไฟล์ที่ VirusTotal รู้จัก (meaningful_name) ไม่เกิน 120 ตัวอักษร"""
    h = (file_hash or "").strip().lower()
    res = {"hash": h, "type": _HASH_LEN_TYPE.get(len(h), ""), "name": "", "vt_malicious": 0, "vt_suspicious": 0,
           "vt_total": 0, "is_malicious": False, "status": "unavailable"}
    if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", h):
        return res
    if not VIRUSTOTAL_KEYS:
        return {**res, "status": "no_api_key"}
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            response = await _vt_get(client, f"https://www.virustotal.com/api/v3/files/{h}")
            if response is None:
                return {**res, "status": "no_api_key"}
            if response.status_code == 200:
                name = str(response.json().get("data", {}).get("attributes", {}).get("meaningful_name") or "")[:120]
                return {**res, **_vt_stats(response), "name": name, "status": "ok"}
            if response.status_code == 404:
                return {**res, "status": "not_found"}
            print(f"VT: ตรวจ hash {h[:12]}... ไม่สำเร็จ (HTTP {response.status_code})")
    except Exception as e:
        print(f"VT Hash Error for {h[:12]}...: {type(e).__name__}")
    return res
