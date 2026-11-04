import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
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

ABUSEIPDB_API_KEY = ABUSEIPDB_KEYS[0] if ABUSEIPDB_KEYS else ""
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
    if not ABUSEIPDB_API_KEY:
        return {**default_res, "status": "no_api_key"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}
    # ตรวจสอบประวัติย้อนหลัง 365 วัน (1 ปี)
    params = {"ipAddress": ip.strip(), "maxAgeInDays": "365", "verbose": ""}

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            res = await client.get(url, headers=headers, params=params)
            if res.status_code == 200:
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