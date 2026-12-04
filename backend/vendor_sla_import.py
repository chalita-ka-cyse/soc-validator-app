# นำเข้าเวลาแจ้งของ vendor (TTI -> TTN, คอลัมน์ vendor_notify_minutes) จากไฟล์ Excel/CSV ที่ vendor ส่งมา
# รูปแบบไฟล์: คอลัมน์ Incident ID + คอลัมน์เวลา (หัวตารางมีคำว่า "SLA" หรือ "ส่งเมล") ค่าแบบ "12 วัน 10 ชม. 7 นาที" หรือตัวเลขนาที
# ขั้นตอน: preview (ไม่บันทึก) -> Analyst ยืนยัน -> apply (บันทึก) ไฟล์ถูกส่งมาทั้งสองครั้ง (ไม่เก็บไฟล์ไว้ฝั่งเซิร์ฟเวอร์)
import re

from backend.excel_evidence import ALLOWED_EXTS, EvidenceFileError, check_signature, _read_xlsx, _read_csv
from backend.vendor_sla import parse_duration_text
from backend.bulk_import import INCIDENT_ID_PATTERN

MAX_ROWS = 20000
_ID_HEADER_RE = re.compile(r"incident\s*id|inc\.?\s*no|ticket", re.IGNORECASE)
_TIME_HEADER_RE = re.compile(r"sla|ส่ง\s*(?:อี)?เมล|notify|sent", re.IGNORECASE)


class SlaImportError(EvidenceFileError):
    """ไฟล์ที่รับไม่ได้ ข้อความไทยสำหรับแสดงผู้ใช้ (main.py ตอบ 400)"""


def _find_columns(rows):
    """หาแถวหัวตาราง + ตำแหน่งคอลัมน์ Incident ID และคอลัมน์เวลา (ดู 10 แถวแรก)"""
    for hi, row in enumerate(rows[:10]):
        cells = [str(c or "").strip() for c in row]
        id_col = next((i for i, c in enumerate(cells) if _ID_HEADER_RE.search(c)), None)
        time_col = next((i for i, c in enumerate(cells) if i != id_col and _TIME_HEADER_RE.search(c)), None)
        if id_col is not None and time_col is not None:
            return hi, id_col, time_col, cells[id_col], cells[time_col]
    return None


def read_file(file_bytes: bytes, filename: str) -> dict:
    """อ่านไฟล์ -> {"rows": [(เลขแถว, incident_id, minutes)], "errors": [...], "columns": [...], "sheet": ...}
    errors = แถวที่อ่าน Incident ID หรือเวลาไม่ออก (ไม่หยุดทั้งไฟล์)"""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_EXTS:
        raise SlaImportError("รองรับเฉพาะไฟล์ .xlsx และ .csv (ไฟล์ .xls รุ่นเก่าให้เปิดใน Excel แล้วบันทึกเป็น .xlsx ก่อน)")
    check_signature(file_bytes, ext)
    sheets = _read_xlsx(file_bytes) if ext == "xlsx" else _read_csv(file_bytes)
    for sheet_name, rows in sheets:
        found = _find_columns(rows)
        if not found:
            continue
        hi, id_col, time_col, id_name, time_name = found
        out, errors = [], []
        for n, row in enumerate(rows[hi + 1:hi + 1 + MAX_ROWS], start=hi + 2):
            raw_id = str(row[id_col] if id_col < len(row) and row[id_col] is not None else "").strip()
            raw_time = row[time_col] if time_col < len(row) else None
            if not raw_id and raw_time in (None, ""):
                continue
            m = INCIDENT_ID_PATTERN.search(raw_id)
            if not m:
                errors.append({"row": n, "incident_id": raw_id[:60], "value": str(raw_time or "")[:60],
                               "reason": "อ่าน Incident ID ไม่ออก"})
                continue
            iid = m.group(0).upper()
            if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool):
                text = str(int(raw_time)) if float(raw_time).is_integer() else str(raw_time)
            else:
                text = str(raw_time or "").strip()
            try:
                minutes = parse_duration_text(text)
            except ValueError:
                minutes, text = None, text or "(ว่าง)"
            if minutes is None:
                errors.append({"row": n, "incident_id": iid, "value": text[:60] or "(ว่าง)", "reason": "อ่านเวลาไม่ออก"})
                continue
            out.append((n, iid, minutes))
        return {"rows": out, "errors": errors, "columns": [id_name[:60], time_name[:60]], "sheet": str(sheet_name)[:60],
                "truncated": len(rows) - hi - 1 > MAX_ROWS}
    raise SlaImportError('ไม่พบหัวตาราง "Incident ID" และคอลัมน์เวลา (หัวตารางต้องมีคำว่า SLA หรือ ส่งเมล) ใน 10 แถวแรกของไฟล์')


def build_plan(parsed: dict, current: dict, overwrite: bool) -> dict:
    """เทียบค่าในไฟล์กับ DB: current = {incident_id: นาทีปัจจุบัน (None = ไม่มีค่า)} เฉพาะ Ticket ที่มีใน DB
    รหัสซ้ำในไฟล์ใช้ค่าน้อยสุด (เจ้าของเลือก 1 ธ.ค. 2026)
    คืน {"items": [...], "updates": {id: นาที}, "counts": {...}}"""
    best = {}
    dup_ids = set()
    for _n, iid, minutes in parsed["rows"]:
        if iid in best:
            dup_ids.add(iid)
            best[iid] = min(best[iid], minutes)
        else:
            best[iid] = minutes
    items, updates = [], {}
    counts = {"new": 0, "changed": 0, "same": 0, "skipped": 0, "missing": 0, "errors": len(parsed["errors"]),
              "duplicates": len(dup_ids)}
    for iid, minutes in best.items():
        if iid not in current:
            status = "missing"
        else:
            old = current[iid]
            if old is None:
                status = "new"
            elif int(old) == minutes:
                status = "same"
            else:
                status = "changed" if overwrite else "skipped"
        counts[status] += 1
        if status in ("new", "changed"):
            updates[iid] = minutes
        items.append({"incident_id": iid, "minutes": minutes, "current": current.get(iid),
                      "status": status, "duplicate": iid in dup_ids})
    return {"items": items, "updates": updates, "counts": counts}
