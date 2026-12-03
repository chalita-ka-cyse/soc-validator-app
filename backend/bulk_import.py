"""
นำเข้า PDF หลายไฟล์ผ่านหน้าเว็บ (ปุ่ม "นำเข้าหลายไฟล์" ใน Tab 1)
ขั้นตอน: สร้างงาน (start) -> อัปโหลดไฟล์ทีละชุด (files) -> สั่งเริ่ม (run) -> หน้าเว็บถามความคืบหน้า (GET) ทุกไม่กี่วินาที
- ทำงานเบื้องหลังใน event loop ของเซิร์ฟเวอร์ ทีละ CONCURRENCY ไฟล์ (เหมือน bulk_import_pdf.py) ปิดหน้าเว็บแล้วงานยังทำต่อ
- มีงานได้ทีละ 1 งานทั้งระบบ (กันโควตา Threat Intel/AI ถูกใช้ซ้อนกัน) งานล่าสุดเก็บไว้ในหน่วยความจำให้กลับมาดูผลได้
- กฎเหมือนสคริปต์: ใช้ไฟล์ -v2 ล่าสุด, ข้าม Ticket ที่มีแล้ว (เว้นติ๊กทับ), สำรอง DB ก่อนนำเข้า
- โควตา AbuseIPDB/VirusTotal หมด (threat_intel.quota_exhausted) = หยุดงาน และไม่บันทึก Ticket ที่ผล Threat Intel ไม่ครบ
- รหัสผ่าน PDF เก็บเฉพาะในหน่วยความจำระหว่างทำงาน ล้างทิ้งเมื่องานจบ ไม่เขียนลง DB/ไฟล์/Audit Log
- เซิร์ฟเวอร์รีสตาร์ตระหว่างทำงาน = งานหาย ให้นำเข้าใหม่ (Ticket ที่บันทึกแล้วจะถูกข้ามเอง)
"""
import asyncio  # ทำงานเบื้องหลังหลายไฟล์พร้อมกัน
import hashlib  # สร้าง ID จากเนื้อหาเมื่อไม่พบ Incident ID
import os  # ตัด path ออกจากชื่อไฟล์
import re  # หา Incident ID / เลขเวอร์ชันในชื่อไฟล์
import time  # เวลาเริ่ม/จบงาน
import traceback  # พิมพ์ error ที่ไม่คาดคิดลงเทอร์มินัล
import uuid  # รหัสงาน

from backend import db_manager
from backend import threat_intel
from backend import ocr_service
from backend import log_parser
from backend import auth

INCIDENT_ID_PATTERN = re.compile(r"DTGO-(?:INC|UAT)-[0-9]+", re.IGNORECASE)
VERSION_PATTERN = re.compile(r"[-_. ]v(\d+)", re.IGNORECASE)

CONCURRENCY = 2                     # ไฟล์ที่ทำพร้อมกัน (Threat Intel แบบฟรีจำกัดจำนวนครั้งต่อนาที)
MAX_FILES_PER_JOB = 500             # ไฟล์สูงสุดต่องาน
MAX_JOB_BYTES = 300 * 1024 * 1024   # ขนาดรวมสูงสุดต่องาน (ไฟล์เก็บในหน่วยความจำจนกว่าจะประมวลผล)
ALLOWED_EXTS = {"pdf"}              # รายงาน vendor เป็น PDF (ไฟล์เดี่ยวชนิดอื่นใช้ Import File เดิม)

STATUS_ACTIVE = ("uploading", "running")


class BulkImportError(Exception):
    """ข้อความไทยที่ตั้งใจบอกผู้ใช้ พร้อมรหัส HTTP"""
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


_jobs = {}          # job_id -> งาน
_latest_id = None   # งานล่าสุด (กำลังทำหรือจบแล้ว)
_tasks = set()      # อ้างอิง task ไว้ ไม่ให้ถูกเก็บขยะกลางทาง


def resolve_incident_id(filename: str, text: str):
    """หา Incident ID ตามลำดับ: ในเนื้อหา -> ชื่อไฟล์ -> hash ของเนื้อหา คืน (incident_id, แหล่งที่มา, คำเตือน)"""
    text_match = INCIDENT_ID_PATTERN.search(text)
    file_match = INCIDENT_ID_PATTERN.search(filename)
    text_id = text_match.group(0).upper() if text_match else None
    file_id = file_match.group(0).upper() if file_match else None
    if text_id:
        warn = ""
        if file_id and file_id != text_id:
            warn = f"ID ในชื่อไฟล์ ({file_id}) ไม่ตรงกับในเนื้อหา ({text_id}) ใช้ค่าในเนื้อหา"
        return text_id, "text", warn
    if file_id:
        return file_id, "filename", ""
    digest = hashlib.sha1(text.encode("utf-8", errors="ignore")).hexdigest()[:8].upper()
    return f"DTGO-AUTO-{digest}", "content-hash", "ไม่พบ Incident ID ในไฟล์ (สร้าง ID จากเนื้อหา)"


def pick_latest_by_name(items: list):
    """ไฟล์ที่ชื่อมี Incident ID เดียวกัน ใช้เลขเวอร์ชันสูงสุด (-v2, -v3) ถ้าเท่ากันใช้ไฟล์ที่อัปโหลดทีหลัง
    คืน (ไฟล์ที่จะประมวลผล, [(ไฟล์เก่า, incident_id, ชื่อไฟล์ที่ใช้แทน)])"""
    groups, keep, dropped = {}, [], []
    for order, it in enumerate(items):
        m = INCIDENT_ID_PATTERN.search(it["name"])
        if not m:
            keep.append(it)
            continue
        v = VERSION_PATTERN.search(it["name"][m.end():])
        groups.setdefault(m.group(0).upper(), []).append((int(v.group(1)) if v else 0, order, it))
    for key, group in groups.items():
        group.sort(key=lambda t: (t[0], t[1]), reverse=True)
        keep.append(group[0][2])
        for _, _, it in group[1:]:
            dropped.append((it, key, group[0][2]["name"]))
    keep.sort(key=lambda it: it["name"].lower())
    return keep, dropped


def _row(name: str, status: str = "failed", note: str = "", **extra) -> dict:
    row = {"file": name, "status": status, "incident_id": "", "verdict": "", "internal_severity": "",
           "needs_review": "", "note": note}
    row.update(extra)
    return row


def job_view(job: dict) -> dict:
    """ข้อมูลงานที่ส่งให้หน้าเว็บ (ไม่มีรหัสผ่านและเนื้อไฟล์)"""
    if not job:
        return {"job": None}
    rows = job["rows"]
    counts = {k: 0 for k in ("new", "updated", "skipped", "failed", "stopped", "superseded")}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"job": {
        "job_id": job["job_id"], "status": job["status"], "owner": job["owner"], "force": job["force"],
        "has_password": bool(job["password"]) or job["had_password"],
        "uploaded": len(job["items"]), "uploaded_bytes": job["bytes"], "total": job["total"],
        "processed": sum(1 for r in rows if r["status"] != "superseded"),
        "counts": counts, "review": sum(1 for r in rows if r.get("needs_review") == 1),
        "current": sorted(job["current"]), "stop_reason": job["stop_reason"],
        "created_at": job["created_at"], "started_at": job["started_at"], "finished_at": job["finished_at"],
        "rows": rows,
    }}


def current_job():
    return _jobs.get(_latest_id)


def get_job(job_id: str) -> dict:
    job = _jobs.get(job_id)
    if not job:
        raise BulkImportError("ไม่พบงานนำเข้านี้ (เซิร์ฟเวอร์อาจรีสตาร์ต) กรุณาเริ่มนำเข้าใหม่ Ticket ที่บันทึกแล้วจะถูกข้ามเอง", 404)
    return job


def create_job(user: dict, force: bool, password) -> dict:
    """สร้างงานใหม่ (ยังไม่เริ่ม) ถ้ามีงานที่กำลังอัปโหลด/ทำอยู่ ไม่ให้เริ่มซ้อน"""
    global _latest_id
    cur = current_job()
    if cur and cur["status"] in STATUS_ACTIVE:
        raise BulkImportError(f"มีงานนำเข้าที่ยังทำอยู่ (เริ่มโดย {cur['owner']}) กรุณารอให้เสร็จหรือกดหยุดก่อน", 409)
    job_id = uuid.uuid4().hex
    _jobs.clear()   # เก็บไว้เฉพาะงานล่าสุด (ไฟล์อยู่ในหน่วยความจำ)
    _jobs[job_id] = {
        "job_id": job_id, "status": "uploading", "owner": user.get("username", "?"), "user": user,
        "force": bool(force), "password": (password or "") or None, "had_password": bool(password),
        "items": [], "bytes": 0, "total": 0, "rows": [], "current": set(), "seen": set(),
        "cancel": False, "stop_reason": "",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"), "started_at": None, "finished_at": None,
    }
    _latest_id = job_id
    return _jobs[job_id]


def add_files(job_id: str, files: list) -> dict:
    """รับไฟล์ชุดหนึ่ง [(ชื่อไฟล์, bytes)] เข้าคิวของงาน (ยังไม่ประมวลผล)"""
    job = get_job(job_id)
    if job["status"] != "uploading":
        raise BulkImportError("งานนี้เริ่มประมวลผลแล้ว เพิ่มไฟล์ไม่ได้", 409)
    for name, data in files:
        name = os.path.basename((name or "").replace("\\", "/")).strip()[:200] or "unnamed"
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext not in ALLOWED_EXTS:
            raise BulkImportError(f"รองรับเฉพาะไฟล์ .pdf ({name})")
        if len(job["items"]) >= MAX_FILES_PER_JOB:
            raise BulkImportError(f"นำเข้าได้ไม่เกิน {MAX_FILES_PER_JOB} ไฟล์ต่อครั้ง กรุณาแบ่งเป็นหลายรอบ")
        if job["bytes"] + len(data) > MAX_JOB_BYTES:
            raise BulkImportError(f"ขนาดไฟล์รวมเกิน {MAX_JOB_BYTES // (1024 * 1024)} MB ต่อครั้ง กรุณาแบ่งเป็นหลายรอบ")
        job["items"].append({"name": name, "data": data})
        job["bytes"] += len(data)
    return job


def cancel_job(job_id: str) -> dict:
    job = get_job(job_id)
    if job["status"] == "uploading":
        _finish(job, "cancelled")
    elif job["status"] == "running":
        job["cancel"] = True   # ไฟล์ที่กำลังทำอยู่ทำให้จบก่อน แล้วหยุด
    return job


def start_job(job_id: str) -> dict:
    """เริ่มประมวลผลเบื้องหลัง (เรียกหลังอัปโหลดครบ)"""
    job = get_job(job_id)
    if job["status"] != "uploading":
        raise BulkImportError("งานนี้เริ่มไปแล้ว", 409)
    if not job["items"]:
        raise BulkImportError("ยังไม่มีไฟล์ PDF ในงานนี้")
    keep, dropped = pick_latest_by_name(job["items"])
    for it, key, chosen in dropped:
        job["rows"].append(_row(it["name"], "superseded", f"ใช้ไฟล์ {chosen} แทน (เวอร์ชันใหม่กว่า)", incident_id=key))
        it["data"] = None
    job["queue"] = keep
    job["total"] = len(keep)
    job["status"] = "running"
    job["started_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    task = asyncio.get_running_loop().create_task(_run(job))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return job


def _decrypt(data: bytes, name: str, password):
    """PDF ที่ตั้งรหัสผ่านเปิดอ่าน: ปลดรหัสในหน่วยความจำด้วยรหัสที่ผู้ใช้ใส่ (ไม่เขียนไฟล์ที่ปลดรหัสลงดิสก์)
    ใช้ทั้งนำเข้าหลายไฟล์และ /upload-file ไฟล์เดียว (หน้าต่างถามรหัสใน Tab 1)"""
    if not data[:1024].lstrip().startswith(b"%PDF"):
        return data   # ให้ ocr_service ตรวจชนิดไฟล์และแจ้ง error เอง
    import fitz
    doc = fitz.open(stream=data, filetype="pdf")
    try:
        if not doc.needs_pass or doc.authenticate(""):
            return data
        if not password:
            raise BulkImportError("PDF มีรหัสผ่าน กรุณาใส่รหัสผ่าน PDF แล้วนำเข้าใหม่")
        if not doc.authenticate(password):
            raise BulkImportError("รหัสผ่าน PDF ไม่ถูกต้อง")
        return doc.tobytes(encryption=fitz.PDF_ENCRYPT_NONE)
    finally:
        doc.close()


def _intel_incomplete(result: dict) -> bool:
    """ผล Threat Intel ของ Ticket นี้ไม่ครบ (IP ตรวจไม่ได้บางตัว/ทั้งหมด หรือ URL / hash ตรวจไม่สำเร็จ)"""
    if result.get("intel_status") in ("partial", "unavailable"):
        return True
    return any(isinstance(d, dict) and d.get("status") == "unavailable"
               for d in (result.get("url_intel_details") or []) + (result.get("hash_intel_details") or []))


def _quota_message(services: list) -> str:
    return f"โควตา {' / '.join(services)} หมด (ทุก key) หยุดนำเข้า ไฟล์ที่เหลือนำเข้าใหม่ได้เมื่อโควตารีเซ็ต (07:00 น. เวลาไทย)"


async def _process_one(job: dict, item: dict) -> dict:
    name = item["name"]
    data, item["data"] = item["data"], None   # คืนหน่วยความจำทันทีที่หยิบไฟล์มาใช้
    try:
        data = _decrypt(data, name, job["password"])
        text = await ocr_service.extract_text_from_file(data, name)
    except (BulkImportError, ocr_service.FileRejectedError) as e:
        return _row(name, note=str(e))
    except Exception as e:
        traceback.print_exc()
        return _row(name, note=f"อ่านไฟล์ไม่สำเร็จ ({type(e).__name__})")
    if not (text or "").strip():
        return _row(name, note="ไม่พบข้อความในไฟล์ (อาจเป็น PDF สแกนภาพ)")

    incident_id, _, warn = resolve_incident_id(name, text)
    if incident_id in job["seen"]:
        return _row(name, "skipped", "ซ้ำกับไฟล์อื่นในรอบนี้ (Incident ID เดียวกัน)", incident_id=incident_id)
    job["seen"].add(incident_id)
    existing = db_manager.get_incident_by_id(incident_id)
    if existing and not job["force"]:
        return _row(name, "skipped", "มีอยู่ใน DB แล้ว", incident_id=incident_id)
    if job["stop_reason"] or job["cancel"]:
        return _row(name, "stopped", "ยังไม่ได้นำเข้า (งานหยุดก่อน)", incident_id=incident_id)

    try:
        result = await log_parser.process_log_analysis(text, manual_incident_id=incident_id)
    except Exception as e:
        traceback.print_exc()
        return _row(name, note=f"วิเคราะห์ไม่สำเร็จ ({type(e).__name__})", incident_id=incident_id)
    result["incident_id"] = incident_id

    exhausted = threat_intel.quota_exhausted()
    if exhausted and _intel_incomplete(result):
        job["stop_reason"] = job["stop_reason"] or _quota_message(exhausted)
        return _row(name, "stopped", "ไม่บันทึก: ผล Threat Intel ไม่ครบเพราะโควตาหมด", incident_id=incident_id)
    try:
        db_manager.save_incident(result)
    except Exception as e:
        traceback.print_exc()
        return _row(name, note=f"บันทึกลง Database ไม่สำเร็จ ({type(e).__name__})", incident_id=incident_id)
    if not db_manager.get_incident_by_id(incident_id):
        return _row(name, note="บันทึกลง Database ไม่สำเร็จ", incident_id=incident_id)
    if exhausted:
        job["stop_reason"] = job["stop_reason"] or _quota_message(exhausted)
    return _row(name, "updated" if existing else "new", warn, incident_id=incident_id,
                verdict=result.get("verdict", ""), internal_severity=result.get("internal_severity", ""),
                needs_review=int(bool(result.get("needs_review"))))


async def _run(job: dict):
    try:
        try:
            db_manager.backup_database(tag="before_import")   # สำรองก่อนนำเข้าทุกครั้ง (เหมือนสคริปต์)
        except Exception:
            traceback.print_exc()
        queue = job["queue"]
        pos = {"i": 0}

        async def worker():
            while not (job["cancel"] or job["stop_reason"]):
                if pos["i"] >= len(queue):
                    return
                item = queue[pos["i"]]
                pos["i"] += 1
                job["current"].add(item["name"])
                try:
                    row = await _process_one(job, item)
                except Exception as e:
                    traceback.print_exc()
                    row = _row(item["name"], note=f"เกิดข้อผิดพลาด ({type(e).__name__})")
                finally:
                    job["current"].discard(item["name"])
                job["rows"].append(row)

        await asyncio.gather(*[worker() for _ in range(CONCURRENCY)])
        why = "ยังไม่ได้นำเข้า (กดหยุด)" if job["cancel"] else "ยังไม่ได้นำเข้า (งานหยุดเพราะโควตาหมด)"
        for item in queue[pos["i"]:]:
            job["rows"].append(_row(item["name"], "stopped", why))
            item["data"] = None
        _finish(job, "cancelled" if job["cancel"] else ("stopped" if job["stop_reason"] else "done"))
    except Exception:
        traceback.print_exc()
        _finish(job, "error")


def _finish(job: dict, status: str):
    job["status"] = status
    job["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    job["password"] = None   # ล้างรหัสผ่าน PDF ทันทีที่งานจบ
    for it in job["items"]:
        it["data"] = None
    counts = job_view(job)["job"]["counts"]
    try:
        auth.audit(job["user"], "bulk_import", f"{len(job['items'])} ไฟล์",
                   f"ผล={status}; ใหม่ {counts['new']}; อัปเดต {counts['updated']}; ข้าม {counts['skipped']}; "
                   f"ล้มเหลว {counts['failed']}; ยังไม่ได้นำเข้า {counts['stopped']}; ทับของเดิม={'ใช่' if job['force'] else 'ไม่'}")
    except Exception:
        traceback.print_exc()
