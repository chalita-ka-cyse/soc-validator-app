"""
นำเข้ารายงาน PDF จาก vendor เข้า database (vendor_incidents.db)

วิธีใช้ (รันที่โฟลเดอร์โปรเจกต์ ที่เดียวกับ main.py):
    python bulk_import_pdf.py                       # ใช้โฟลเดอร์ PDF_FOLDER_PATH ด้านล่าง
    python bulk_import_pdf.py --dry-run             # ลองวิเคราะห์ให้ดูผล แต่ยังไม่บันทึกลง DB
    python bulk_import_pdf.py --folder "D:\\Reports" --recursive
    python bulk_import_pdf.py --force               # วิเคราะห์ซ้ำและทับเคสที่เคยนำเข้าแล้ว
"""
import os  # อ่านตัวแปรสภาพแวดล้อมและจัดการ path ไฟล์
import re  # ค้นหา/แทนที่ข้อความด้วย regex
import sys  # ข้อมูลระบบ/ตัวรันโปรแกรม (เช่น argv, exit)
import csv  # อ่าน/เขียนไฟล์ CSV
import asyncio  # งานแบบ async (ทำหลายอย่างพร้อมกัน)
import hashlib  # คำนวณ hash (เช่น SHA)
import argparse  # อ่านออปชันจากบรรทัดคำสั่ง
from collections import Counter  # โครงสร้างข้อมูลช่วยนับ (เช่น Counter)
from datetime import datetime  # วันที่และเวลา
from pathlib import Path  # จัดการ path ไฟล์แบบวัตถุ

# ให้ import backend ได้ ไม่ว่าจะสั่งรันจากโฟลเดอร์ไหน
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

# กัน Error ตัวอักษรไทย/อีโมจิ ตอนพิมพ์ลงคอนโซลหรือ redirect ไปไฟล์
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from backend import db_manager
from backend.ocr_service import extract_text_from_file
from backend.log_parser import process_log_analysis

# 📁 โฟลเดอร์เริ่มต้นที่เก็บไฟล์ PDF (ใช้ --folder เพื่อเปลี่ยนโดยไม่ต้องแก้ไฟล์)
PDF_FOLDER_PATH = r"C:\Users\chalita_ka\OneDrive - DT Group of Company\Desktop\SOC\BMSP Incident Report\Sep 2026"

# 🎯 จำนวนไฟล์ที่ทำขนานกัน (ลดจาก 5 เหลือ 2 เพราะ API Threat Intel แบบฟรีจำกัดจำนวนครั้งต่อนาที
#    ถ้าโดน rate limit เคสจะถูกติดธง "ต้องตรวจสอบ" ว่า Threat Intel ตรวจไม่สำเร็จ)
CONCURRENCY_LIMIT = 2

INCIDENT_ID_PATTERN = re.compile(r"DTGO-(?:INC|UAT)-[0-9]+", re.IGNORECASE)


VERSION_PATTERN = re.compile(r"[-_. ]v(\d+)", re.IGNORECASE)


def pick_latest_versions(files):
    """
    ไฟล์ที่ชื่อมี Incident ID เดียวกัน (เช่น ...000004.pdf กับ ...000004-v2.pdf) ให้ใช้ไฟล์ล่าสุดเพียงไฟล์เดียว
    เรียงตาม: เลขเวอร์ชันสูงสุด (-v2, -v3) แล้วค่อยดูวันที่แก้ไขไฟล์
    ไฟล์ที่ไม่มี Incident ID ในชื่อจะไม่ถูกจัดกลุ่ม
    คืนค่า (ไฟล์ที่จะประมวลผล, [(ไฟล์เก่า, incident_id, ไฟล์ที่ใช้แทน)])
    """
    groups, keep, dropped = {}, [], []
    for p in files:
        m = INCIDENT_ID_PATTERN.search(p.name)
        if not m:
            keep.append(p)
            continue
        v = VERSION_PATTERN.search(p.name[m.end():])
        version = int(v.group(1)) if v else 0
        groups.setdefault(m.group(0).upper(), []).append((version, p.stat().st_mtime, p))
    for key, items in groups.items():
        items.sort(key=lambda t: (t[0], t[1]), reverse=True)
        keep.append(items[0][2])
        for _, _, p in items[1:]:
            dropped.append((p, key, items[0][2]))
    return sorted(keep), dropped


def resolve_incident_id(filename: str, text: str):
    """
    หา Incident ID ตามลำดับ: ในเนื้อหา PDF -> ชื่อไฟล์ -> hash ของเนื้อหา
    (hash ทำให้ไฟล์ไม่มี ID ได้ ID คงที่ทุกครั้งที่รัน และไม่ชนกันเวลารันขนาน)
    คืนค่า (incident_id, แหล่งที่มา, คำเตือน)
    """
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


# อ่าน PDF ไฟล์เดียว วิเคราะห์ แล้วบันทึกลง DB (ข้ามถ้ามี Ticket แล้วและไม่ใช้ --force)
async def process_single_pdf(filepath: Path, idx: int, total_files: int,
                             semaphore: asyncio.Semaphore, seen_ids: set,
                             force: bool, dry_run: bool) -> dict:
    filename = filepath.name
    row = {"file": filename, "status": "failed", "incident_id": "", "id_source": "",
           "verdict": "", "internal_severity": "", "needs_review": "", "review_reasons": "", "note": ""}

    async with semaphore:
        print(f"[{idx}/{total_files}] ⏳ กำลังประมวลผล: {filename} ...")
        try:
            loop = asyncio.get_running_loop()
            # 1. อ่านไฟล์แบบ Non-blocking (read_bytes ปิดไฟล์ให้เอง)
            file_bytes = await loop.run_in_executor(None, filepath.read_bytes)

            # 2. ดึงข้อความจาก PDF / OCR
            text = await extract_text_from_file(file_bytes, filename)
            if not text.strip():
                row["note"] = "ไม่พบข้อความในไฟล์ (อาจเป็น PDF สแกนภาพ)"
                print(f"⚠️ [{idx}/{total_files}] {row['note']}: {filename}")
                return row

            # 3. หา Incident ID ที่ไม่ซ้ำกัน
            incident_id, id_source, warn = resolve_incident_id(filename, text)
            row.update(incident_id=incident_id, id_source=id_source, note=warn)

            # ไฟล์ซ้ำกันในรอบเดียวกัน (ไม่มี await ระหว่างเช็กกับเพิ่ม จึงไม่ชนกัน)
            if incident_id in seen_ids:
                row["status"] = "skipped"
                row["note"] = "ซ้ำกับไฟล์อื่นในรอบนี้ (Incident ID เดียวกัน)"
                print(f"⏭️ [{idx}/{total_files}] ข้าม (ซ้ำในรอบนี้): {incident_id}")
                return row
            seen_ids.add(incident_id)

            # 4. ข้ามเคสที่เคยนำเข้าแล้ว (ประหยัดโควตา Threat Intel + AI)
            existing = db_manager.get_incident_by_id(incident_id)
            if existing and not force:
                row["status"] = "skipped"
                row["note"] = "มีอยู่ใน DB แล้ว (ใช้ --force เพื่อวิเคราะห์ซ้ำ)"
                print(f"⏭️ [{idx}/{total_files}] ข้าม (มีอยู่แล้ว): {incident_id}")
                return row

            # 5. วิเคราะห์ (Threat Intel + AI)
            result = await process_log_analysis(text, manual_incident_id=incident_id)
            result["incident_id"] = incident_id
            row.update(verdict=result.get("verdict", ""),
                       internal_severity=result.get("internal_severity", ""),
                       needs_review=int(bool(result.get("needs_review"))),
                       review_reasons=result.get("review_reasons", ""))

            # 6. บันทึกลง Database แล้วอ่านกลับมายืนยัน
            #    (save_incident จับ error ไว้เองและไม่ raise จึงต้องเช็กเอง)
            if dry_run:
                row["status"] = "dry-run"
            else:
                db_manager.save_incident(result)
                if not db_manager.get_incident_by_id(incident_id):
                    row["note"] = "บันทึกลง Database ไม่สำเร็จ (ดู error ด้านบน)"
                    print(f"❌ [{idx}/{total_files}] {row['note']}: {incident_id}")
                    return row
                row["status"] = "updated" if existing else "new"

            flag = " ⚠️ ต้องตรวจสอบ" if row["needs_review"] else ""
            print(f"✅ [{idx}/{total_files}] {row['status'].upper()} | {incident_id} | "
                  f"{result['verdict']} | Internal: {result['internal_severity']}{flag}")
            return row

        except Exception as e:
            row["note"] = f"{type(e).__name__}: {e}"
            print(f"❌ [{idx}/{total_files}] เกิดข้อผิดพลาดกับไฟล์ {filename}: {e}")
            return row


# วนนำเข้า PDF ทั้งโฟลเดอร์ทีละชุดแบบขนาน แล้วสรุปผลเป็น CSV
async def process_batch_pdfs(folder: str, recursive: bool, force: bool, dry_run: bool, concurrency: int):
    base = Path(folder)
    if not base.is_dir():
        print(f"❌ ไม่พบโฟลเดอร์: {folder}")
        return

    candidates = base.rglob("*") if recursive else base.glob("*")
    pdf_files = sorted(p for p in candidates if p.is_file() and p.suffix.lower() == ".pdf")
    pdf_files, dropped = pick_latest_versions(pdf_files)
    total_files = len(pdf_files)

    if total_files == 0:
        print(f"❌ ไม่พบไฟล์ PDF ในโฟลเดอร์: {folder}")
        return

    db_manager.init_db()
    if not dry_run:
        db_manager.backup_database(tag="before_import")   # สำรองทันทีก่อนนำเข้าทุกครั้ง (แยกจากไฟล์สำรองรายวัน)
    mode = "DRY-RUN (ไม่บันทึกลง DB)" if dry_run else ("FORCE (ทับเคสเดิม)" if force else "ปกติ (ข้ามเคสที่มีอยู่แล้ว)")
    print(f"🚀 เริ่มนำเข้า {total_files} ไฟล์ (ข้ามเวอร์ชันเก่า {len(dropped)} ไฟล์) | โหมด: {mode} | ขนาน: {concurrency}")
    print(f"📁 โฟลเดอร์: {base}")
    print(f"🗄️ Database: {os.path.abspath(db_manager.DB_NAME)}")
    print("=" * 60)

    start_time = datetime.now()
    semaphore = asyncio.Semaphore(concurrency)
    seen_ids: set = set()

    rows = await asyncio.gather(*[
        process_single_pdf(fp, idx, total_files, semaphore, seen_ids, force, dry_run)
        for idx, fp in enumerate(pdf_files, 1)
    ])

    rows = list(rows)
    for p, key, chosen in dropped:
        rows.append({"file": p.name, "status": "superseded", "incident_id": key, "id_source": "filename",
                     "verdict": "", "internal_severity": "", "needs_review": "", "review_reasons": "",
                     "note": f"ใช้ไฟล์ {chosen.name} แทน (เวอร์ชันใหม่กว่า หรือแก้ไขล่าสุด)"})

    elapsed = (datetime.now() - start_time).total_seconds()
    counts = Counter(r["status"] for r in rows)
    review_rows = [r for r in rows if r["needs_review"] == 1]
    failed_rows = [r for r in rows if r["status"] == "failed"]

    print("=" * 60)
    print(f"🎉 เสร็จสิ้นใน {elapsed:.1f} วินาที")
    print(f"✔️ ใหม่: {counts['new']} | อัปเดต: {counts['updated']} | dry-run: {counts['dry-run']}")
    print(f"⏭️ ข้าม: {counts['skipped']} | 🔁 เวอร์ชันเก่า: {counts['superseded']} | ❌ ล้มเหลว: {counts['failed']}")
    print(f"⚠️ เคสที่ควรให้คนตรวจซ้ำ: {len(review_rows)}")

    if failed_rows:
        print("\n❌ ไฟล์ที่ล้มเหลว:")
        for r in failed_rows:
            print(f"   - {r['file']}: {r['note']}")

    # รายงานฉบับเต็มเป็น CSV (utf-8-sig ให้ Excel อ่านภาษาไทยได้)
    report_path = os.path.join(BASE_DIR, f"bulk_import_report_{start_time.strftime('%Y%m%d_%H%M%S')}.csv")
    with open(report_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n📄 รายงานฉบับเต็ม: {report_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="นำเข้ารายงาน PDF จาก vendor เข้า database")
    parser.add_argument("--folder", default=PDF_FOLDER_PATH, help="โฟลเดอร์ที่เก็บไฟล์ PDF")
    parser.add_argument("--recursive", action="store_true", help="รวมโฟลเดอร์ย่อย")
    parser.add_argument("--force", action="store_true", help="วิเคราะห์ซ้ำและทับเคสที่เคยนำเข้าแล้ว")
    parser.add_argument("--dry-run", action="store_true", help="วิเคราะห์อย่างเดียว ไม่บันทึกลง DB")
    parser.add_argument("--concurrency", type=int, default=CONCURRENCY_LIMIT, help="จำนวนไฟล์ที่ทำขนานกัน")
    args = parser.parse_args()

    asyncio.run(process_batch_pdfs(args.folder, args.recursive, args.force, args.dry_run, max(1, args.concurrency)))
