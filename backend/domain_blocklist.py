"""รายชื่อโดเมน DNS blocklist (HaGeZi / OISD) ไว้เทียบ URL/โดเมนที่พบใน log (23 ธ.ค. 2026)
ใช้ double check ผล VirusTotal: บางโดเมน VirusTotal บอกว่าสะอาดแต่จริง ๆ เป็นโดเมนโฆษณา/ติดตาม หรืออยู่ในรายชื่อภัยคุกคาม
ดาวน์โหลดรายชื่อมาเก็บในไฟล์ SQLite แยก (blocklist.db ข้างไฟล์ DB หลัก หรือ env SOC_BLOCKLIST_DB) แล้วเทียบในเครื่อง
ไม่ส่งโดเมนจาก log ออกไปภายนอก ไม่มีโควตา
ประเภท: threat = ภัยคุกคาม (ติดธงความเสี่ยง ไม่เปลี่ยน Verdict) / ads = โฆษณา/ติดตาม (แสดงป้ายอย่างเดียว) เจ้าของเลือก 23 ธ.ค. 2026
อัปเดตวันละครั้งด้วยงานเบื้องหลังใน main.py (ปิดได้ด้วย SOC_BLOCKLIST_UPDATE=0) ดาวน์โหลดไม่ได้/ไฟล์ใหม่เล็กผิดปกติ = ใช้รายชื่อเดิมต่อ"""
import os
import re
import sqlite3
import time
import urllib.request

from backend import db_manager

# รายชื่อที่ใช้ (ลิงก์ตาม README ของ HaGeZi โฟลเดอร์ wildcard แบบ onlydomains = ชื่อโดเมนแม่ ครอบคลุมโดเมนย่อยทั้งหมด)
# kind: threat = ภัยคุกคาม / ads = โฆษณา/ติดตาม (ตรวจเงื่อนไขการใช้งานของแต่ละแหล่งก่อนเพิ่มรายชื่อใหม่)
FEEDS = {
    "hagezi_tif": {"url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
                   "kind": "threat", "label": "HaGeZi TIF"},
    "hagezi_multi": {"url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
                     "kind": "ads", "label": "HaGeZi Multi"},
    "oisd_big": {"url": "https://big.oisd.nl/domainswild", "kind": "ads", "label": "OISD Big"},
}

BLOCKLIST_DB = os.getenv("SOC_BLOCKLIST_DB") or os.path.join(os.path.dirname(os.path.abspath(db_manager.DB_NAME)), "blocklist.db")
AUTO_UPDATE = os.getenv("SOC_BLOCKLIST_UPDATE", "1").strip() != "0"   # 0 = ไม่ดาวน์โหลดอัตโนมัติ (smoke test ตั้งเป็น 0)
UPDATE_EVERY_SECONDS = 24 * 60 * 60   # อัปเดตวันละครั้ง
STALE_WARN_DAYS = 3                   # รายชื่อเก่าเกินนี้ = ไอคอน Threat Intel สีเหลือง
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024   # ไฟล์รายชื่อใหญ่ผิดปกติ = ไม่รับ
MIN_KEEP_RATIO = 0.5                  # ไฟล์ใหม่มีโดเมนน้อยกว่าครึ่งของเดิม = น่าจะเสีย ใช้ของเดิมต่อ
USER_AGENT = "soc-validator-blocklist/1.0"
DOWNLOAD_TIMEOUT = 120

_DOMAIN_OK = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?\.)+[a-z0-9\-]{2,63}$")
_IP_LIKE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+$")


def _connect():
    conn = sqlite3.connect(BLOCKLIST_DB, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")   # อ่านได้ระหว่างอัปเดต (เห็นรายชื่อเดิมจนกว่าอัปเดตเสร็จ)
    conn.execute("CREATE TABLE IF NOT EXISTS domains (domain TEXT NOT NULL, feed TEXT NOT NULL, "
                 "PRIMARY KEY (domain, feed)) WITHOUT ROWID")
    conn.execute("CREATE TABLE IF NOT EXISTS feeds (feed TEXT PRIMARY KEY, updated_at REAL, domain_count INTEGER)")
    return conn


def parse_line(line: str):
    """แปลงบรรทัดของไฟล์รายชื่อเป็นชื่อโดเมน (ตัวพิมพ์เล็ก) หรือ None ถ้าไม่ใช่โดเมน
    รับ: domain / *.domain / .domain / ||domain^ (adblock) / 0.0.0.0 domain (hosts)"""
    line = (line or "").strip().lower()
    if not line or line[0] in "#!":
        return None
    line = line.split("#", 1)[0].strip()
    parts = line.split()
    if len(parts) >= 2 and _IP_LIKE.match(parts[0]):   # รูปแบบ hosts
        line = parts[1]
    elif len(parts) != 1:
        return None
    if line.startswith("||"):
        line = line[2:].split("^", 1)[0]
    if line.startswith("*."):
        line = line[2:]
    line = line.lstrip(".").rstrip(".")
    if not _DOMAIN_OK.match(line) or _IP_LIKE.match(line):
        return None
    return line


def _fetch_lines(url: str):
    """ดาวน์โหลดไฟล์รายชื่อทีละบรรทัด (ไม่โหลดทั้งไฟล์เข้าหน่วยความจำ) เกิน MAX_DOWNLOAD_BYTES = error"""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    total = 0
    with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp:
        for raw in resp:
            total += len(raw)
            if total > MAX_DOWNLOAD_BYTES:
                # ข้อความนี้ลงเทอร์มินัลเท่านั้น ไม่ถึงหน้าเว็บ (จึงไม่ต้องมีคู่แปลใน messages_en)
                raise ValueError(f"blocklist file larger than {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB")
            yield raw.decode("utf-8", errors="ignore")


def update_feed(name: str) -> dict:
    """ดาวน์โหลด + บันทึกรายชื่อหนึ่งชุด แบบทั้งหมดหรือไม่เลย (ล้มกลางทาง/ไฟล์เล็กผิดปกติ = คงรายชื่อเดิม)"""
    feed = FEEDS[name]
    conn = _connect()
    try:
        row = conn.execute("SELECT domain_count FROM feeds WHERE feed = ?", (name,)).fetchone()
        old_count = row[0] if row else 0
        try:
            conn.execute("DELETE FROM domains WHERE feed = ?", (name,))
            batch, count = [], 0
            for line in _fetch_lines(feed["url"]):
                dom = parse_line(line)
                if dom:
                    batch.append((dom, name))
                    if len(batch) >= 5000:
                        conn.executemany("INSERT OR IGNORE INTO domains (domain, feed) VALUES (?, ?)", batch)
                        count += len(batch)
                        batch = []
            if batch:
                conn.executemany("INSERT OR IGNORE INTO domains (domain, feed) VALUES (?, ?)", batch)
                count += len(batch)
            count = conn.execute("SELECT COUNT(*) FROM domains WHERE feed = ?", (name,)).fetchone()[0]
            if count == 0 or (old_count and count < old_count * MIN_KEEP_RATIO):
                conn.rollback()
                msg = f"รายชื่อ {feed['label']} ใหม่มี {count:,} โดเมน (เดิม {old_count:,}) น้อยผิดปกติ ใช้รายชื่อเดิมต่อ"
                print(f"⚠️ [Blocklist] {msg}")
                return {"feed": name, "ok": False, "message": msg}
            conn.execute("INSERT INTO feeds (feed, updated_at, domain_count) VALUES (?, ?, ?) "
                         "ON CONFLICT(feed) DO UPDATE SET updated_at = excluded.updated_at, domain_count = excluded.domain_count",
                         (name, time.time(), count))
            conn.commit()
            print(f"[Blocklist] อัปเดต {feed['label']} แล้ว {count:,} โดเมน")
            return {"feed": name, "ok": True, "count": count}
        except Exception as e:
            conn.rollback()
            msg = f"ดาวน์โหลดรายชื่อ {feed['label']} ไม่สำเร็จ ({type(e).__name__}: {e}) ใช้รายชื่อเดิมต่อ"
            print(f"⚠️ [Blocklist] {msg}")
            return {"feed": name, "ok": False, "message": msg}
    finally:
        conn.close()


def _feed_ages() -> dict:
    """{ชื่อรายชื่อ: (เวลาที่อัปเดตล่าสุด, จำนวนโดเมน)} เฉพาะที่เคยดาวน์โหลดสำเร็จ (ไม่มีไฟล์ = {} และไม่สร้างไฟล์)"""
    if not os.path.isfile(BLOCKLIST_DB):
        return {}
    conn = _connect()
    try:
        return {r[0]: (r[1], r[2]) for r in conn.execute("SELECT feed, updated_at, domain_count FROM feeds")}
    finally:
        conn.close()


def update_if_needed(force: bool = False) -> list:
    """อัปเดตรายชื่อที่ยังไม่มีหรือเก่าเกิน UPDATE_EVERY_SECONDS (ทำงานแบบ blocking ให้เรียกใน thread แยก)"""
    ages = _feed_ages()
    now = time.time()
    return [update_feed(name) for name in FEEDS
            if force or name not in ages or now - (ages[name][0] or 0) >= UPDATE_EVERY_SECONDS]


def _candidates(host: str) -> list:
    """sub.example.com -> [sub.example.com, example.com] (ไม่เทียบถึงระดับ .com)"""
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def lookup(hosts) -> dict:
    """เทียบชื่อโดเมน (รวมโดเมนแม่) กับรายชื่อ คืน {host: [{"name": ป้ายชื่อรายชื่อ, "kind": threat/ads}]} เฉพาะที่พบ
    ยังไม่มีไฟล์รายชื่อ/อ่านไม่ได้ = {} (ไม่ทำให้การวิเคราะห์ล้ม)"""
    hosts = [h.strip().lower().rstrip(".") for h in hosts if h and "." in h]
    if not hosts or not os.path.isfile(BLOCKLIST_DB):
        return {}
    cand = {c for h in hosts for c in _candidates(h)}
    try:
        conn = _connect()
        try:
            found = {}
            cand = list(cand)
            for i in range(0, len(cand), 500):
                chunk = cand[i:i + 500]
                q = f"SELECT domain, feed FROM domains WHERE domain IN ({','.join('?' * len(chunk))})"
                for dom, feed in conn.execute(q, chunk):
                    found.setdefault(dom, set()).add(feed)
        finally:
            conn.close()
    except sqlite3.Error as e:
        print(f"⚠️ [Blocklist] อ่านรายชื่อไม่ได้ ({e})")
        return {}
    result = {}
    for h in hosts:
        feeds = set().union(*[found.get(c, set()) for c in _candidates(h)])
        if feeds:
            # ภัยคุกคามขึ้นก่อน แล้วเรียงตามลำดับใน FEEDS
            ordered = sorted((f for f in feeds if f in FEEDS), key=lambda f: (FEEDS[f]["kind"] != "threat", list(FEEDS).index(f)))
            result[h] = [{"name": FEEDS[f]["label"], "kind": FEEDS[f]["kind"]} for f in ordered]
    return result


def status():
    """สถานะสำหรับไอคอน Threat Intel: (ok/warn, ข้อความ) หรือ None ถ้าปิดอัปเดตและไม่เคยมีรายชื่อ (ไม่ได้ใช้ฟีเจอร์นี้)"""
    ages = _feed_ages()
    if not ages:
        return None if not AUTO_UPDATE else ("warn", "ยังไม่มีรายชื่อ DNS blocklist (HaGeZi/OISD) ระบบกำลังดาวน์โหลดหรือดาวน์โหลดไม่สำเร็จ")
    missing = [FEEDS[f]["label"] for f in FEEDS if f not in ages]
    stale_after = STALE_WARN_DAYS * 86400
    stale = [FEEDS[f]["label"] for f, (ts, _) in ages.items() if f in FEEDS and time.time() - (ts or 0) > stale_after]
    if missing or stale:
        parts = []
        if missing:
            parts.append("ยังไม่มีรายชื่อ " + ", ".join(missing))
        if stale:
            parts.append(f"รายชื่อเก่าเกิน {STALE_WARN_DAYS} วัน: " + ", ".join(stale))
        return "warn", "DNS blocklist: " + " / ".join(parts)
    total = sum(c or 0 for f, (_, c) in ages.items() if f in FEEDS)
    return "ok", f"DNS blocklist พร้อม ({total:,} โดเมน)"
