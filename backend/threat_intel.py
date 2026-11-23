import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา URL/โดเมนในข้อความ
import base64  # สร้างรหัส URL ตามรูปแบบของ VirusTotal
import httpx  # ยิง HTTP request แบบ async
import ipaddress  # ตรวจและแยกประเภท IP
import pycountry  # แปลงรหัสประเทศเป็นชื่อประเทศ
from datetime import datetime  # วันที่และเวลา
import zoneinfo  # โซนเวลา (เช่น Asia/Bangkok)
from dotenv import load_dotenv  # โหลดค่าจากไฟล์ .env

# โหลดค่าจากไฟล์ .env
load_dotenv()

# 🎯 อ่าน API Keys รองรับทั้งแบบ Key เดียวและหลาย Keys (ดึง Key ตัวแรกมาใช้)
ABUSEIPDB_KEYS = [k.strip() for k in os.getenv("ABUSEIPDB_API_KEYS", os.getenv("ABUSEIPDB_API_KEY", "")).split(",") if k.strip()]
VIRUSTOTAL_KEYS = [k.strip() for k in os.getenv("VIRUSTOTAL_API_KEYS", os.getenv("VIRUSTOTAL_API_KEY", "")).split(",") if k.strip()]

ABUSEIPDB_API_KEY = ABUSEIPDB_KEYS[0] if ABUSEIPDB_KEYS else ""   # ค่าเดิม (key แรก) เก็บไว้เพื่อความเข้ากันได้ โค้ดที่ยิง API ใช้ abuse_get() ที่หมุนทุก key
VIRUSTOTAL_API_KEY = VIRUSTOTAL_KEYS[0] if VIRUSTOTAL_KEYS else ""

# VirusTotal แบบฟรีจำกัด 4 ครั้ง/นาที ต่อ key จึงหมุนใช้ทุก key (ใน .env: VIRUSTOTAL_API_KEYS=key1,key2,...)
# แต่ละคำขอเริ่มที่ key ถัดไป ถ้า key นั้นโดนจำกัด (429) หรือใช้ไม่ได้ (401/403) ลอง key ถัดไปจนครบ
_vt_next = 0


def _vt_key_order() -> list:
    """ลำดับ key ที่จะลองสำหรับคำขอนี้ (เริ่มที่ key ถัดจากคำขอก่อน แล้ววนรอบ)"""
    global _vt_next
    if not VIRUSTOTAL_KEYS:
        return []
    start = _vt_next % len(VIRUSTOTAL_KEYS)
    _vt_next += 1
    return VIRUSTOTAL_KEYS[start:] + VIRUSTOTAL_KEYS[:start]


# AbuseIPDB หมุนใช้ทุก key แบบเดียวกับ VirusTotal (ใน .env: ABUSEIPDB_API_KEYS=key1,key2,...) ใช้ทั้งวิเคราะห์ Ticket และ IP Quick Check
# key ที่ตอบ 429 (โควตาหมด) / 401 / 403 (key ใช้ไม่ได้) ข้ามไป key ถัดไป
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
_abuse_next = 0
# โควตาที่เหลือล่าสุดของแต่ละ key (ลำดับ key -> (ค่า, วันที่ UTC)) โควตา AbuseIPDB รีเซ็ตทุกวันตามเวลา UTC
_abuse_remaining = {}


def _abuse_key_order() -> list:
    """ลำดับ (ลำดับ key, key) ที่จะลองสำหรับคำขอนี้ (เริ่มที่ key ถัดจากคำขอก่อน แล้ววนรอบ)"""
    global _abuse_next
    if not ABUSEIPDB_KEYS:
        return []
    start = _abuse_next % len(ABUSEIPDB_KEYS)
    _abuse_next += 1
    order = list(range(start, len(ABUSEIPDB_KEYS))) + list(range(start))
    return [(i, ABUSEIPDB_KEYS[i]) for i in order]


async def abuse_get(client, params: dict):
    """ยิง GET ไป AbuseIPDB โดยหมุน key (ข้าม key ที่โดน 429/401/403) คืน response สุดท้าย หรือ None ถ้าไม่มี key
    จดโควตาที่เหลือของแต่ละ key จาก header X-RateLimit-Remaining (429 = เหลือ 0)"""
    response = None
    for idx, key in _abuse_key_order():
        response = await client.get(ABUSEIPDB_URL, headers={"Accept": "application/json", "Key": key}, params=params)
        remaining = (getattr(response, "headers", None) or {}).get("X-RateLimit-Remaining")
        today = datetime.now(zoneinfo.ZoneInfo("UTC")).date()
        if response.status_code == 429:
            _abuse_remaining[idx] = (0, today)
        elif remaining is not None and str(remaining).isdigit():
            _abuse_remaining[idx] = (int(remaining), today)
        if response.status_code not in (401, 403, 429):
            break
    return response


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
            response = None
            for key in _vt_key_order():
                response = await client.get(url, headers={"x-apikey": key})
                if response.status_code not in (401, 403, 429):
                    break   # ได้คำตอบแล้ว (สำเร็จหรือ error อื่น) ไม่ต้องลอง key อื่น
            else:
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
        if host and not is_internal_host(host) and host not in skip and item not in found:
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
    """ยิง GET ไป VirusTotal โดยหมุน key (ข้าม key ที่โดน 429/401/403) คืน response สุดท้าย หรือ None ถ้าไม่มี key"""
    response = None
    for key in _vt_key_order():
        response = await client.get(url, headers={"x-apikey": key})
        if response.status_code not in (401, 403, 429):
            break
    return response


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
