"""อ่านไฟล์ Raw Log ที่ vendor ส่งมาภายหลัง (Excel .xlsx / CSV) แล้วสรุปเป็นข้อความสั้นสำหรับ AI และหน้ารายละเอียด Ticket

ใช้เมื่อค้น raw log ใน SIEM ไม่เจอแล้ว vendor หาให้เป็นไฟล์ (นาน ๆ ครั้ง) รูปแบบไม่แน่นอน จึงไม่ผูกกับ product ใด:
- หลายคอลัมน์ที่มีหัวตาราง: นับค่าที่พบบ่อยของแต่ละคอลัมน์
- คอลัมน์ข้อความเดียว (เช่น rawevent ของ Windows Event แบบ Snare คั่นด้วย Tab): แยกช่องเอง
  ทั้งแบบ "Account Name:  ค่า" (Windows) และ "key=value" (Firewall / syslog)
ส่งให้ AI เฉพาะสรุป (ไม่เกิน SUMMARY_MAX_CHARS) ไม่ส่งข้อมูลทั้งไฟล์
"""
import io  # อ่านไฟล์จากหน่วยความจำ
import re  # ค้นหาข้อความด้วย regex
import csv  # อ่านไฟล์ CSV
import zipfile  # ตรวจขนาดหลังแตกของ .xlsx (ไฟล์ zip) ก่อนเปิด
import ipaddress  # ตรวจรูปแบบ IP
from collections import Counter  # นับค่าที่พบบ่อย
from datetime import datetime  # วันที่และเวลา

ALLOWED_EXTS = ("xlsx", "csv")
# .xlsx คือไฟล์ zip: ไฟล์ 30 MB อาจแตกออกเป็นหลาย GB (zip bomb) ตรวจขนาดหลังแตกจากสารบัญ zip ก่อนเปิด (9 ธ.ค. 2026)
XLSX_MAX_UNCOMPRESSED = 200 * 1024 * 1024   # ขนาดรวมหลังแตก (openpyxl โหลดข้อความทั้งหมดของชีตเข้าหน่วยความจำ)
XLSX_MAX_ENTRIES = 5000                     # จำนวนไฟล์ข้างใน (Excel ปกติไม่กี่สิบ)
XLSX_MAX_RATIO = 200                        # อัตราบีบอัดต่อไฟล์ (XML ปกติราว 5-30 เท่า)
MAX_EVENTS = 20000          # อ่านไม่เกินจำนวนแถวนี้ (กันไฟล์ใหญ่มากทำให้ช้า) เกินแล้วบอกในสรุปว่าตัดไว้
SUMMARY_MAX_CHARS = 6500    # ความยาวสูงสุดของสรุปที่ส่งให้ AI / เก็บใน DB
MAX_FIELDS = 35             # จำนวนช่องที่แสดงในสรุป
TOP_VALUES = 5              # ค่าที่พบบ่อยที่สุดต่อช่อง
MAX_IPS_SHOWN = 30
SAMPLE_EVENTS = 2           # ตัวอย่างเหตุการณ์ดิบ (ตัดให้สั้น)
SAMPLE_CHARS = 700
VALUE_CHARS = 80
SUGGEST_MAX = 5             # ค่าที่เสนอให้ Analyst เลือกต่อช่องของ Ticket

# ชื่อช่องในไฟล์ (เทียบส่วนท้ายหลัง " > " แบบไม่สนตัวพิมพ์/ช่องว่าง/ขีด) -> ช่องของ Ticket ที่เสนอให้ Analyst เลือกแทนค่าจาก PDF
# ระบบแค่เสนอ คนต้องติ๊กยืนยันในหน้ารายละเอียด Ticket (เช่น Workstation Name ของ Windows คือเครื่องต้นทาง ไม่ใช่เครื่องเป้าหมาย)
SUGGEST_FIELD_NAMES = {
    "hostname": ("computer", "computername", "hostname", "host", "devicehostname", "devicename", "device", "dvchost",
                 "workstationname"),
    "account_name": ("accountname", "username", "user", "targetusername", "subjectusername", "suser", "duser",
                     "srcuser", "dstuser", "usr"),
    "source_address": ("sourcenetworkaddress", "sourceaddress", "sourceipaddress", "sourceip", "srcip", "src",
                       "clientaddress", "clientip", "ipaddress"),
    "destination_address": ("destinationaddress", "destinationipaddress", "destinationip", "dstip", "dst", "destip"),
}
_IP_SUGGEST_KEYS = ("source_address", "destination_address")

_BINARY_SIGS = (b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"PK\x03\x04", b"MZ", b"\x7fELF", b"GIF8", b"Rar!", b"7z\xbc\xaf",
                b"\xd0\xcf\x11\xe0")   # \xd0\xcf... = ไฟล์ Office รุ่นเก่า (.xls)


class EvidenceFileError(ValueError):
    """ไฟล์ที่รับไม่ได้ ข้อความเป็นภาษาไทยที่ตั้งใจบอกผู้ใช้ (main.py ตอบ 400)"""


# ค่าที่ถือว่า "ไม่มีข้อมูล" ไม่นับในสรุป
_EMPTY_RE = re.compile(r"^(?:[\-–—_.\s]*|n/?a|null|none|\{\{.*\}\})$", re.IGNORECASE)
_LABEL_TOKEN_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 /()_\-]{0,48}?):$")            # "Account Name:" (ค่าอยู่ช่องถัดไป)
_LABEL_VALUE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 /()_\-]{0,48}?):\s+(\S.*)$")     # "Account Name: abc" (ค่าอยู่ช่องเดียวกัน)
_KV_RE = re.compile(r"(?<![\w.\-])([A-Za-z_][\w.\-]{0,40})=(\"[^\"]*\"|'[^']*'|[^\s,;|]+)")
_IP_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_TIME_PATTERNS = (
    (re.compile(r"\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})"), lambda m: f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S"),
    # รูปแบบ ctime ใน Windows Event แบบ Snare เช่น "Sun Nov 16 10:20:30 2026"
    (re.compile(rf"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+((?:{_MONTHS})\s+\d{{1,2}}\s+\d{{2}}:\d{{2}}:\d{{2}}\s+\d{{4}})\b"),
     lambda m: re.sub(r"\s+", " ", m.group(1)), "%b %d %H:%M:%S %Y"),
)


def _is_empty(v) -> bool:
    return v is None or bool(_EMPTY_RE.match(str(v).strip()))


def _short(v, n=VALUE_CHARS) -> str:
    s = re.sub(r"\s+", " ", str(v)).strip()
    return s[:n] + ("…" if len(s) > n else "")


def check_signature(file_bytes: bytes, ext: str):
    """ตรวจว่าเนื้อไฟล์ตรงนามสกุล: .xlsx ต้องเป็นไฟล์ zip / .csv ต้องเป็นข้อความ (ไม่ใช่ไฟล์ไบนารีที่รู้จัก)"""
    head = file_bytes[:1024]
    if not file_bytes.strip():
        raise EvidenceFileError("ไฟล์ว่างเปล่า")
    if ext == "xlsx":
        if head.startswith(b"\xd0\xcf\x11\xe0"):
            raise EvidenceFileError("ไฟล์นี้เป็น Excel รุ่นเก่า (.xls) ที่ตั้งชื่อเป็น .xlsx กรุณาเปิดใน Excel แล้วบันทึกเป็น .xlsx ก่อน")
        ok = head.startswith(b"PK\x03\x04")
    else:
        ok = not head.startswith(_BINARY_SIGS) and b"\x00" not in head
    if not ok:
        raise EvidenceFileError(f"เนื้อไฟล์ไม่ตรงกับนามสกุล .{ext} (ไฟล์อาจเสียหรือถูกเปลี่ยนนามสกุล) กรุณาตรวจไฟล์แล้วอัปโหลดใหม่")


def _check_xlsx_zip(file_bytes: bytes):
    """ปฏิเสธ .xlsx ที่แตกแล้วใหญ่ผิดปกติ ก่อนให้ openpyxl เปิด (zipfile อ่านแค่สารบัญ และไม่แตกเกินขนาดที่สารบัญระบุ)"""
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError):
        raise EvidenceFileError("เปิดไฟล์ Excel ไม่ได้ (ไฟล์อาจเสีย ถูกตั้งรหัสผ่าน หรือไม่ใช่ .xlsx จริง)")
    total = sum(i.file_size for i in infos)
    risky = any(i.compress_size > 0 and i.file_size / i.compress_size > XLSX_MAX_RATIO and i.file_size > 10 * 1024 * 1024
                for i in infos)
    if len(infos) > XLSX_MAX_ENTRIES or total > XLSX_MAX_UNCOMPRESSED or risky:
        raise EvidenceFileError("ไฟล์ Excel นี้มีขนาดหลังแตกไฟล์ใหญ่ผิดปกติ ระบบไม่เปิดเพื่อความปลอดภัย "
                                "กรุณาบันทึกเป็น .csv หรือแบ่งไฟล์ให้เล็กลงแล้วอัปโหลดใหม่")


def _read_xlsx(file_bytes: bytes):
    """คืน [(ชื่อชีต, [แถว...])] อ่านทุกชีต (แบบอ่านอย่างเดียว ค่าของสูตรเป็นผลลัพธ์)"""
    try:
        import openpyxl
    except ImportError:
        raise EvidenceFileError("เครื่องนี้ยังไม่ได้ติดตั้ง openpyxl (pip install openpyxl)")
    _check_xlsx_zip(file_bytes)
    try:
        wb = openpyxl.load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
    except Exception:
        raise EvidenceFileError("เปิดไฟล์ Excel ไม่ได้ (ไฟล์อาจเสีย ถูกตั้งรหัสผ่าน หรือไม่ใช่ .xlsx จริง)")
    sheets, total = [], 0
    try:
        for ws in wb.worksheets:
            rows = []
            for r in ws.iter_rows(values_only=True):
                if total >= MAX_EVENTS + 1:
                    break
                if r and any(not _is_empty(c) for c in r):
                    rows.append(list(r))
                    total += 1
            sheets.append((ws.title, rows))
    finally:
        wb.close()
    return sheets


def _read_csv(file_bytes: bytes):
    for enc in ("utf-8-sig", "cp874"):
        try:
            text = file_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise EvidenceFileError("อ่านตัวอักษรในไฟล์ CSV ไม่ได้ (รองรับ UTF-8 และ TIS-620/Windows-874)")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = []
    for r in csv.reader(io.StringIO(text), dialect):
        if len(rows) >= MAX_EVENTS + 1:
            break
        if any(not _is_empty(c) for c in r):
            rows.append(r)
    return [("CSV", rows)]


def _has_header(row) -> bool:
    """แถวแรกเป็นหัวตาราง: ทุกช่องที่มีค่าเป็นข้อความสั้น ไม่มี Tab ไม่ใช่ตัวเลข/เวลา/IP"""
    cells = [c for c in row if not _is_empty(c)]
    if not cells:
        return False
    for c in cells:
        if not isinstance(c, str) or len(c) > 60 or "\t" in c or _IP_RE.search(c) or re.fullmatch(r"[\d\s.:/\-]+", c):
            return False
    return True


def _parse_text(text: str):
    """แยกช่องจากข้อความ log ยาว คืน [(ชื่อช่อง, ค่า)]
    Windows Event: ช่องคั่นด้วยช่องว่าง 2 ตัวขึ้นไป/Tab, หัวข้อกลุ่ม (เช่น "Subject:", "Network Information:") ใช้นำหน้าชื่อช่อง
    เพราะชื่อเดียวกันมีหลายกลุ่ม (Account Name ของ Subject กับของบัญชีที่ล็อกอินไม่สำเร็จ) + รูปแบบ key=value"""
    out = []
    tokens = [t.strip() for t in re.split(r"\s{2,}|\t", text) if t.strip()]
    section, i = None, 0
    while i < len(tokens):
        tok = tokens[i]
        m = _LABEL_TOKEN_RE.match(tok)
        if m:
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            # ช่องถัดไปเป็นชื่อช่องอีกอัน (มี/ไม่มีค่าต่อท้าย) = ช่องนี้คือหัวข้อกลุ่ม เช่น "Network Information:" ตามด้วย "Workstation Name: PC1"
            if nxt is None or _LABEL_TOKEN_RE.match(nxt) or (_LABEL_VALUE_RE.match(nxt) and "=" not in nxt):
                section = m.group(1).strip()          # หัวข้อกลุ่ม (ไม่มีค่าของตัวเอง)
                i += 1
                continue
            name = f"{section} > {m.group(1).strip()}" if section else m.group(1).strip()
            out.append((name, nxt))
            i += 2
            continue
        m = _LABEL_VALUE_RE.match(tok)
        if m and "=" not in tok:
            name = f"{section} > {m.group(1).strip()}" if section else m.group(1).strip()
            out.append((name, m.group(2)))
        i += 1
    for k, v in _KV_RE.findall(text):
        out.append((k, v.strip("\"'")))
    return out


def _event_time(cells, text):
    for c in cells:
        if isinstance(c, datetime):
            return c
    for rx, fmt_val, fmt in _TIME_PATTERNS:
        m = rx.search(text)
        if m:
            try:
                return datetime.strptime(fmt_val(m), fmt)
            except ValueError:
                continue
    return None


def _valid_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


def _field_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).rsplit(">", 1)[-1].lower())


def suggest_values(fields) -> dict:
    """ค่าที่เสนอให้ Analyst เลือกแทน Hostname / Username / Source IP / Destination IP ของ Ticket
    คืน {ช่อง: [{value, count, source}]} เรียงตามจำนวนเหตุการณ์ ไม่เกิน SUGGEST_MAX ต่อช่อง (ช่องที่ไม่พบไม่อยู่ใน dict)"""
    out = {}
    for target, names in SUGGEST_FIELD_NAMES.items():
        best = {}
        for f in fields:
            if _field_key(f["name"]) not in names:
                continue
            for v, c in f["top"]:
                v = str(v).strip()
                if _is_empty(v) or v.endswith("…"):
                    continue
                if target in _IP_SUGGEST_KEYS and not (_IP_RE.fullmatch(v) and _valid_ip(v)):
                    continue
                if v not in best or c > best[v]["count"]:
                    best[v] = {"value": v, "count": c, "source": _short(f["name"], 60)}
        if best:
            out[target] = sorted(best.values(), key=lambda d: -d["count"])[:SUGGEST_MAX]
    return out


def summarize(file_bytes: bytes, filename: str) -> dict:
    """อ่านไฟล์แล้วสรุป คืน dict: event_count, truncated, sheets, time_first, time_last, ips [(ip, จำนวนเหตุการณ์)],
    fields [{name, distinct, coverage, top}], summary_text (ข้อความสำหรับ AI/หน้าเว็บ), ports_text (ข้อความให้ตารางพอร์ตอ่าน)"""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_EXTS:
        raise EvidenceFileError("รองรับเฉพาะไฟล์ .xlsx และ .csv (ไฟล์ .xls รุ่นเก่าให้เปิดใน Excel แล้วบันทึกเป็น .xlsx ก่อน)")
    check_signature(file_bytes, ext)
    sheets = _read_xlsx(file_bytes) if ext == "xlsx" else _read_csv(file_bytes)

    events = []          # [(cells, ชื่อคอลัมน์)]
    sheet_names = []
    for title, rows in sheets:
        if not rows:
            continue
        sheet_names.append(str(title))
        if _has_header(rows[0]):
            header = [str(c).strip() if not _is_empty(c) else f"คอลัมน์ {j + 1}" for j, c in enumerate(rows[0])]
            rows = rows[1:]
        else:
            header = []
        for r in rows:
            events.append((r, header))
    truncated = len(events) > MAX_EVENTS
    events = events[:MAX_EVENTS]
    if not events:
        raise EvidenceFileError("ไม่พบข้อมูลในไฟล์ (มีแต่หัวตารางหรือแถวว่าง)")

    field_counts = {}    # ชื่อช่อง -> Counter(ค่า -> จำนวนเหตุการณ์)
    field_events = Counter()   # ชื่อช่อง -> จำนวนเหตุการณ์ที่มีค่าในช่องนี้
    field_order = []
    ip_counts = Counter()
    times = []
    samples = []
    for cells, header in events:
        # คอลัมน์เดียวที่คั่นภายในด้วย Tab (เช่น Windows Event แบบ Snare) แยกเป็นช่องย่อย
        cells = list(cells)
        if len([c for c in cells if not _is_empty(c)]) == 1:
            only = next(c for c in cells if not _is_empty(c))
            if isinstance(only, str) and only.count("\t") >= 3:
                cells = only.split("\t")
                header = []
        text = "  ".join(str(c) for c in cells if c is not None)
        seen = {}
        for j, c in enumerate(cells):
            if _is_empty(c):
                continue
            s = c.strftime("%Y-%m-%d %H:%M:%S") if isinstance(c, datetime) else str(c).strip()
            name = header[j] if j < len(header) else f"ช่อง {j + 1}"
            if len(s) <= 120:
                seen.setdefault(name, set()).add(_short(s))
            else:
                for k, v in _parse_text(s):   # ข้อความยาว: แยกช่องย่อยข้างใน
                    if not _is_empty(v):
                        seen.setdefault(k, set()).add(_short(v))
        for name, vals in seen.items():
            if name not in field_counts:
                field_counts[name] = Counter()
                field_order.append(name)
            field_counts[name].update(vals)
            field_events[name] += 1
        for ip in {m for m in _IP_RE.findall(text) if _valid_ip(m)}:
            ip_counts[ip] += 1
        t = _event_time(cells, text)
        if t:
            times.append(t)
        if len(samples) < SAMPLE_EVENTS:
            samples.append(_short(text, SAMPLE_CHARS))

    n = len(events)
    fields = []
    for name in field_order:
        cnt = field_counts[name]
        fields.append({"name": name, "distinct": len(cnt), "coverage": field_events[name],
                       "unique_ids": len(cnt) == n and n > 10,   # ค่าไม่ซ้ำกันเลย (เช่นเลขลำดับ/เวลา) ไม่ต้องแสดงค่า
                       "top": cnt.most_common(TOP_VALUES)})
    # ช่องที่ค่าเหมือนกันทุกเหตุการณ์หรือมีไม่กี่ค่าบอกเรื่องได้มากกว่า เรียงตามจำนวนเหตุการณ์ที่มีค่า แล้วตามลำดับที่พบ
    shown = sorted((f for f in fields if not f["unique_ids"]), key=lambda f: -f["coverage"])[:MAX_FIELDS]
    shown_names = {f["name"] for f in shown}
    shown = [f for f in fields if f["name"] in shown_names]   # คงลำดับเดิมในไฟล์ อ่านง่ายกว่า

    first = min(times).strftime("%Y-%m-%d %H:%M:%S") if times else None
    last = max(times).strftime("%Y-%m-%d %H:%M:%S") if times else None
    ips = ip_counts.most_common()

    lines = [f"ไฟล์: {_short(filename, 120)} (ชีต: {', '.join(_short(s, 40) for s in sheet_names) or '-'})",
             f"จำนวนเหตุการณ์: {n}" + (f" (ไฟล์มีมากกว่านี้ ระบบอ่านเฉพาะ {MAX_EVENTS} แถวแรก)" if truncated else "")]
    lines.append(f"ช่วงเวลา: {first} ถึง {last}" if first else "ช่วงเวลา: ไม่พบเวลาที่อ่านได้ในไฟล์")
    if ips:
        more = f" และอีก {len(ips) - MAX_IPS_SHOWN} IP" if len(ips) > MAX_IPS_SHOWN else ""
        lines.append(f"IP ที่พบ ({len(ips)} IP, ตัวเลขในวงเล็บ = จำนวนเหตุการณ์): "
                     + ", ".join(f"{ip} ({c})" for ip, c in ips[:MAX_IPS_SHOWN]) + more)
    else:
        lines.append("IP ที่พบ: ไม่มี")
    if shown:
        lines.append("ค่าที่พบบ่อยของแต่ละช่อง (ตัวเลขในวงเล็บ = จำนวนเหตุการณ์):")
        for f in shown:
            vals = ", ".join(f"{v} ({c})" for v, c in f["top"])
            extra = f" [ทั้งหมด {f['distinct']} ค่า]" if f["distinct"] > TOP_VALUES else ""
            lines.append(f"- {_short(f['name'], 60)}: {vals}{extra}")
    unique = [f["name"] for f in fields if f["unique_ids"]]
    if unique:   # เช่น เลขลำดับ เวลา พอร์ตต้นทางชั่วคราว: บอกแค่ชื่อช่อง ไม่แสดงค่า
        lines.append("ช่องที่ค่าไม่ซ้ำกันเลยทุกเหตุการณ์ (ไม่แสดงค่า): " + ", ".join(_short(n_, 60) for n_ in unique[:15]))
    if samples:
        lines.append("ตัวอย่างเหตุการณ์ (ตัดให้สั้น):")
        lines += [f"{i + 1}. {s}" for i, s in enumerate(samples)]
    summary = "\n".join(lines)
    if len(summary) > SUMMARY_MAX_CHARS:
        summary = summary[:SUMMARY_MAX_CHARS] + "\n…(ตัดให้สั้นลง)"

    return {
        "event_count": n,
        "truncated": truncated,
        "sheets": sheet_names,
        "time_first": first,
        "time_last": last,
        "ips": ips,
        "fields": shown,
        "summary_text": summary,
        "suggestions": suggest_values(fields),   # ค้นจากทุกช่อง ไม่เฉพาะที่แสดงในสรุป; ไม่ส่งให้ AI
    }
