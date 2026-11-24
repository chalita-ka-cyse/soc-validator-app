"""
Quick IP Check: ตรวจหลาย IP กับ AbuseIPDB แบบด่วน (ย้ายมาจากสคริปต์ "check ip.py")
- ใช้ API key จาก .env ผ่าน backend/threat_intel.py (ห้ามฝัง key ในโค้ด)
- ตัด IP ซ้ำ, ข้าม IP ภายใน (private), ตรวจพร้อมกันได้ไม่เกิน CONCURRENCY
- หมุนใช้ทุก key ใน ABUSEIPDB_API_KEYS ผ่าน threat_intel.abuse_get (key ที่โดน 429/401/403 ถูกพัก แล้วใช้ key ที่เหลือ)
- ทุก key ถูกพัก (โควตาหมด) หยุดเรียก API ที่เหลือทั้งหมดทันที; ยังมี key ที่ใช้ได้แต่ได้ 429 ลองซ้ำไม่เกิน 2 ครั้ง
- เก็บผลไว้ในหน่วยความจำ CACHE_TTL_SECONDS กันตรวจ IP เดิมซ้ำเปลืองโควตา
"""
import asyncio  # งานแบบ async (ทำหลายอย่างพร้อมกัน)
import ipaddress  # ตรวจและแยกประเภท IP
import time  # เวลาและหน่วงเวลา
from datetime import datetime, timedelta, timezone  # วันที่และเวลา

import httpx  # ยิง HTTP request แบบ async

from backend import threat_intel as ti

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_IPS_PER_REQUEST = 500
ALLOWED_DAYS = (30, 90, 365)
CONCURRENCY = 5
CACHE_TTL_SECONDS = 3600
RETRY_SLEEP_SECONDS = 2   # รอก่อนลองใหม่เมื่อโดน HTTP 429

BKK = timezone(timedelta(hours=7))

# AbuseIPDB Report Categories
CATEGORY_MAP = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
    5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
    9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
    17: "Email Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
    21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
}

_cache = {}   # (ip, days) -> (เวลาที่เก็บ, ผลลัพธ์)


class NoApiKeyError(Exception):
    """ยังไม่ได้ตั้ง ABUSEIPDB_API_KEY ใน .env"""


def parse_ips(items):
    """คืน (IP ที่ถูกต้องและไม่ซ้ำ คงลำดับเดิม, ข้อความที่ไม่ใช่ IP)"""
    seen, valid, invalid = set(), [], []
    for raw in items:
        s = str(raw or "").strip()
        if not s:
            continue
        try:
            ip = str(ipaddress.ip_address(s))
        except ValueError:
            if s[:60] not in invalid:
                invalid.append(s[:60])
            continue
        if ip not in seen:
            seen.add(ip)
            valid.append(ip)
    return valid, invalid


def to_bangkok(raw_utc):
    """แปลงเวลา UTC จาก AbuseIPDB เป็น UTC+7 รูปแบบ YYYY-MM-DD HH:MM:SS"""
    if not raw_utc:
        return ""
    try:
        dt = datetime.fromisoformat(str(raw_utc).replace("Z", "+00:00"))
        return dt.astimezone(BKK).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return str(raw_utc)


# โครงผลลัพธ์ว่างของ IP หนึ่งตัว (ค่าเริ่มต้นของทุกช่อง)
def _blank(ip):
    return {"ip": ip, "status": "ok", "note": "", "country_code": "", "country": "", "score": None,
            "total_reports": None, "categories": "", "isp": "", "domain": "", "usage_type": "",
            "is_whitelisted": None, "last_reported": "", "cached": False}


# ตรวจ IP เดียวกับ AbuseIPDB (ใช้ cache 1 ชม. ก่อน) และจัดผลลัพธ์เป็นรูปแบบเดียวกัน
async def _check_one(client, sem, ip, days, state):
    hit = _cache.get((ip, days))
    if hit and time.time() - hit[0] < CACHE_TTL_SECONDS:
        return {**hit[1], "cached": True}

    res = _blank(ip)
    if not ti.is_public_ip(ip):
        res.update(status="private", note="IP ภายใน/loopback/link-local ไม่ส่งไปตรวจ")
        return res

    async with sem:
        for attempt in range(3):
            if state["rate_limited"]:
                break
            try:
                # หมุนใช้ทุก key ใน ABUSEIPDB_API_KEYS (ข้าม key ที่โดน 429/401/403) ได้ 429 = ทุก key โดนจำกัดแล้ว
                r = await ti.abuse_get(client, {"ipAddress": ip, "maxAgeInDays": str(days), "verbose": "true"})
            except Exception as e:
                res.update(status="error", note=f"เชื่อมต่อ AbuseIPDB ไม่สำเร็จ ({type(e).__name__})")
                return res
            if r is None:
                res.update(status="error", note="ไม่มี API key ของ AbuseIPDB")
                return res

            if r.status_code == 200:
                data = r.json().get("data", {})
                cat_ids = set()
                for report in data.get("reports", []) or []:
                    cat_ids.update(report.get("categories", []) or [])
                names = [CATEGORY_MAP.get(c, f"Category {c}") for c in sorted(cat_ids)]
                res.update(
                    country_code=data.get("countryCode") or "",
                    country=ti.get_country_name(data.get("countryCode") or ""),
                    score=data.get("abuseConfidenceScore"),
                    total_reports=data.get("totalReports"),
                    categories=", ".join(names) if names else "None Reported",
                    isp=data.get("isp") or "", domain=data.get("domain") or "",
                    usage_type=data.get("usageType") or "",
                    is_whitelisted=data.get("isWhitelisted"),
                    last_reported=to_bangkok(data.get("lastReportedAt")))
                _cache[(ip, days)] = (time.time(), dict(res))
                return res
            if r.status_code == 429:
                if attempt < 2 and ti.abuse_keys_usable():   # ทุก key ถูกพักแล้ว = ไม่ต้องรอลองซ้ำ
                    await asyncio.sleep(RETRY_SLEEP_SECONDS)
                    continue
                state["rate_limited"] = True   # หยุดเรียก API ของ IP ที่เหลือ ไม่ยิงซ้ำให้เปลืองและโดนบล็อก
                break
            if r.status_code in (401, 403):
                res.update(status="error", note=f"API key ไม่ถูกต้องหรือไม่มีสิทธิ์ (HTTP {r.status_code})")
            else:
                res.update(status="error", note=f"AbuseIPDB ตอบ HTTP {r.status_code}")
            return res

    res.update(status="rate_limited", note="โควตา AbuseIPDB หมด/ถูกจำกัดความถี่ (HTTP 429) ลองใหม่ภายหลัง")
    return res


async def check_ips(ips, days=90):
    """ตรวจรายการ IP (ผ่าน parse_ips แล้ว) คืน (ผลลัพธ์ตามลำดับเดิม, โควตาที่เหลือหรือ None)"""
    if not ti.ABUSEIPDB_KEYS:
        raise NoApiKeyError()
    state = {"rate_limited": False}
    sem = asyncio.Semaphore(CONCURRENCY)
    async with httpx.AsyncClient(timeout=10.0) as client:
        results = await asyncio.gather(*[_check_one(client, sem, ip, days, state) for ip in ips])
    # โควตาที่เหลือวันนี้รวมทุก key ที่รู้ค่า (key ที่ยังไม่ได้ใช้วันนี้ไม่นับ)
    return list(results), ti.abuse_remaining_total()
