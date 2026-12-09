import io  # จัดการข้อมูลในหน่วยความจำแบบไฟล์
import asyncio  # งานแบบ async (ทำหลายอย่างพร้อมกัน)
from concurrent.futures import ThreadPoolExecutor  # รันงานหนักใน thread แยก
import fitz  # PyMuPDF สำหรับอ่าน PDF
from PIL import Image, ImageEnhance  # ประมวลผลภาพ (Pillow)
import threading  # รันงานเบื้องหลังด้วย thread

# โหลดโมเดล EasyOCR เมื่อมีงาน OCR ครั้งแรกเท่านั้น (เดิมโหลดตอนเปิดโปรแกรม ช้าและกินแรมแม้ไม่ได้ใช้ OCR)
# การ import easyocr เองก็หนัก (ดึง torch) จึง import ตอนโหลดโมเดลเช่นกัน
_readers = {}
_readers_lock = threading.Lock()

def get_reader(english_only: bool = False):
    """คืน EasyOCR reader (ไทย+อังกฤษ หรืออังกฤษอย่างเดียว) โหลดครั้งแรกครั้งเดียว ปลอดภัยเมื่อเรียกจากหลายเธรด
    รูป screenshot ของ SIEM เป็นภาษาอังกฤษล้วน: โมเดลอังกฤษอย่างเดียวรักษา = _ - และตัวพิมพ์ใหญ่ได้ดีกว่ามาก"""
    langs = ('en',) if english_only else ('th', 'en')
    with _readers_lock:
        if langs not in _readers:
            import easyocr
            print(f"⏳ Loading EasyOCR Model ({'+'.join(l.upper() for l in langs)})...")
            _readers[langs] = easyocr.Reader(list(langs), gpu=False)
            print("✅ EasyOCR Engine Ready!")
        return _readers[langs]

# ใช้ ThreadPool เพื่อไม่ให้ EasyOCR ไปค้าง Async Event Loop
ocr_executor = ThreadPoolExecutor(max_workers=4)

def preprocess_image(pil_img: Image.Image) -> Image.Image:
    """ ปรับ Contrast และแปลงเป็น Grayscale เพื่อให้ OCR อ่านข้อความได้ชัดเจนที่สุด """
    gray_img = pil_img.convert('L')
    enhancer = ImageEnhance.Contrast(gray_img)
    enhanced_img = enhancer.enhance(2.0)
    return enhanced_img

def preprocess_screenshot(pil_img: Image.Image):
    """ รูป screenshot: แปลงเป็น Grayscale และขยาย 2 เท่า (ถ้ารูปเล็ก) ให้ตัวอักษรเล็กอ่านออก คืนค่า (รูป, ตัวคูณ) """
    gray_img = pil_img.convert('L')
    scale = 2 if max(gray_img.size) < 2000 else 1
    if scale > 1:
        gray_img = gray_img.resize((gray_img.width * scale, gray_img.height * scale), Image.Resampling.LANCZOS)
    return gray_img, scale

def _run_easyocr_sync(image_bytes: bytes, english_only: bool = False, line_tol: int = 12) -> str:
    """ รัน EasyOCR แบบ Sync พร้อมจัดเรียงข้อความตามบรรทัด (Top-to-Bottom) ป้องกันข้อความตารางตีกัน
    line_tol = ระยะ Y (px) ที่ถือว่าเป็นบรรทัดเดียวกัน (ต้องคูณตามตัวขยายของรูป) """
    try:
        # อ่านข้อความพร้อมดึง Bounding Box (detail=1)
        results = get_reader(english_only).readtext(image_bytes, detail=1, paragraph=False)
        
        if not results:
            return ""

        # จัดเรียงลำดับข้อความตามพิกัด Y (แนวตั้ง) ก่อน เพื่อให้อ่านไล่ลงมาจากบนลงล่างเป็นบรรทัด
        # ถ้าอยู่ในบรรทัดใกล้เคียงกัน (Y ห่างกันไม่เกิน 10px) ให้เรียงตามพิกัด X (ซ้ายไปขวา)
        results.sort(key=lambda res: (round(res[0][0][1] / line_tol) * line_tol, res[0][0][0]))

        lines = []
        current_y = None
        current_line = []

        for bbox, text, prob in results:
            if prob < 0.2:  # กรองข้อความขยะที่มีความมั่นใจต่ำมากออก
                continue
            
            y_top = bbox[0][1]
            if current_y is None or abs(y_top - current_y) <= line_tol:
                current_line.append(text)
                current_y = y_top
            else:
                lines.append("  ".join(current_line))
                current_line = [text]
                current_y = y_top

        if current_line:
            lines.append("  ".join(current_line))

        return "\n".join(lines)
    except Exception as e:
        print(f"EasyOCR Error: {e}")
        return ""

def _pdf_table_text(page) -> str:
    """อ่านตาราง 2 คอลัมน์ (ชื่อช่อง | ค่า) ของ PDF vendor เป็นบรรทัด "ชื่อช่อง: ค่า"
    เพราะ get_text("text") เรียงชื่อช่องทั้งหมดก่อนแล้วค่อยตามด้วยค่า ทำให้ parser จับคู่ผิด
    ถ้าอ่านตารางไม่ได้ คืนค่าว่าง (ใช้ข้อความธรรมดาต่อ)"""
    try:
        lines = []
        for table in page.find_tables().tables:
            for row in table.rows:
                # อ่านข้อความทีละช่องจากกรอบ (table.extract() ทำ "_" ใน username เพี้ยน)
                cells = [c for c in row.cells if c]
                if len(cells) < 2:
                    continue
                key = " ".join(page.get_text("text", clip=fitz.Rect(cells[0])).split())
                val = " ".join(page.get_text("text", clip=fitz.Rect(cells[1])).split())
                if key and val:
                    lines.append(f"{key}: {val}")
        return "\n".join(lines)
    except Exception as e:
        print(f"PDF table read error: {e}")
        return ""

# PDF ที่มีตัวอักษรดิจิทัลรวมตั้งแต่ค่านี้ขึ้นไป ถือว่าไม่ใช่ภาพสแกน: หน้าที่ตัวอักษรน้อยจะไม่ถูกส่งเข้า OCR (ประหยัดเวลา 15-20 วินาทีต่อหน้า)
OCR_SKIP_IF_DIGITAL_CHARS = 200

# จำนวนหน้าสูงสุดของ PDF ที่รับ (กัน PDF หลายพันหน้าทำให้อ่าน/OCR ค้างนาน; รายงาน vendor ปกติไม่กี่หน้า)
PDF_MAX_PAGES = 20

class FileRejectedError(ValueError):
    """ไฟล์ที่ระบบไม่รับด้วยเหตุผลที่บอกผู้ใช้ได้ (ข้อความไทยส่งกลับหน้าเว็บเป็น 400) main.py ดักตัวนี้"""

class PdfPasswordError(FileRejectedError):
    """PDF ถูกป้องกันด้วยรหัสผ่านที่ต้องใส่ก่อนเปิดอ่าน (อ่านข้อความไม่ได้ ต้องให้ผู้ส่งปลดรหัสก่อน)"""

class PdfTooManyPagesError(FileRejectedError):
    """PDF มีจำนวนหน้าเกิน PDF_MAX_PAGES"""

class FileTypeMismatchError(FileRejectedError):
    """เนื้อไฟล์ไม่ตรงกับนามสกุล (ไฟล์เสีย หรือถูกเปลี่ยนนามสกุล)"""

class ImageTooLargeError(FileRejectedError):
    """รูปมีจำนวน pixel เกิน MAX_IMAGE_PIXELS"""

# จำนวน pixel สูงสุดของรูปที่จะ OCR (9 ธ.ค. 2026 กันรูปใหญ่มากทำให้หน่วยความจำ server เต็ม; ไฟล์รูปบีบอัดเล็กแต่แตกออกเป็นภาพใหญ่ได้)
# 25 ล้าน pixel = ราว 5000x5000 ภาพหน้าจอ 4K (8.3 ล้าน) ผ่านสบาย; หน้า PDF สแกนที่ใหญ่กว่านี้ลด DPI ลงแทนการปฏิเสธ
MAX_IMAGE_PIXELS = 25_000_000


def _check_image_size(img: Image.Image):
    w, h = img.size   # อ่านจากหัวไฟล์ ยังไม่แตกภาพทั้งรูป
    if w * h > MAX_IMAGE_PIXELS:
        raise ImageTooLargeError(f"รูปใหญ่เกินไป ({w}x{h} pixel) รับได้ไม่เกิน {MAX_IMAGE_PIXELS // 1_000_000} ล้าน pixel กรุณาย่อรูปหรือตัดเฉพาะส่วนที่ต้องการแล้วอัปโหลดใหม่")


def _safe_dpi(page, dpi: int = 200) -> int:
    """DPI สำหรับแปลงหน้า PDF เป็นภาพ ลดลงถ้าหน้ากระดาษใหญ่จนภาพเกิน MAX_IMAGE_PIXELS (หน้า PDF กำหนดขนาดได้หลายเมตร)"""
    w_in, h_in = page.rect.width / 72, page.rect.height / 72
    area = max(w_in * h_in, 1e-6)
    if area * dpi * dpi <= MAX_IMAGE_PIXELS:
        return dpi
    return max(int((MAX_IMAGE_PIXELS / area) ** 0.5), 1)

# ไบต์ขึ้นต้นของไฟล์แต่ละชนิด (magic bytes) ตรวจเนื้อไฟล์จริงนอกจากนามสกุล
_PDF_SIG = b"%PDF-"
_IMAGE_SIGS = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")   # PNG / JPEG (รับทั้งคู่ไม่ว่านามสกุลเป็นแบบไหน: รูปที่ตั้งนามสกุลสลับกันอ่านได้ปกติ)
_BINARY_SIGS = (_PDF_SIG, *_IMAGE_SIGS, b"PK\x03\x04", b"MZ", b"\x7fELF", b"GIF8", b"Rar!", b"7z\xbc\xaf")   # ไฟล์ไบนารีที่ไม่ใช่ข้อความ

def check_file_signature(file_bytes: bytes, file_ext: str):
    """ตรวจว่าเนื้อไฟล์ตรงกับนามสกุล ไม่ตรง -> FileTypeMismatchError
    PDF: มี %PDF- ใน 1024 ไบต์แรก (มาตรฐานยอมให้มีข้อมูลนำหน้า) / รูป: ขึ้นต้นแบบ PNG หรือ JPEG
    txt/json: ห้ามขึ้นต้นแบบไฟล์ไบนารีที่รู้จัก (ไม่ห้ามตัวอักษร NUL เพราะข้อความที่ดึงจาก PDF ของ vendor มี NUL ได้)"""
    head = file_bytes[:1024]
    if file_ext == "pdf":
        ok = _PDF_SIG in head
    elif file_ext in ("png", "jpg", "jpeg"):
        ok = head.startswith(_IMAGE_SIGS)
    elif file_ext in ("txt", "json"):
        ok = not head.startswith(_BINARY_SIGS)
    else:
        return
    if not ok:
        raise FileTypeMismatchError(f"เนื้อไฟล์ไม่ตรงกับนามสกุล .{file_ext} (ไฟล์อาจเสียหรือถูกเปลี่ยนนามสกุล) กรุณาตรวจไฟล์แล้วอัปโหลดใหม่")

# ดึงข้อความจาก PDF (ข้อความจริงก่อน ถ้าเป็นภาพสแกนค่อยใช้ OCR) หรือรูป ด้วย EasyOCR
async def extract_text_from_file(file_bytes: bytes, filename: str) -> str:
    extracted_text = ""
    file_ext = filename.lower().split('.')[-1]
    check_file_signature(file_bytes, file_ext)
    loop = asyncio.get_event_loop()

    if file_ext == "pdf":
        doc = fitz.open(stream=file_bytes, filetype="pdf")
        # PDF ที่ตั้งรหัสผ่านเปิดอ่าน: ลองรหัสว่างก่อน (บางไฟล์ล็อกแค่การแก้ไข/พิมพ์ เปิดอ่านได้) ถ้ายังเปิดไม่ได้ให้แจ้งชัดเจน
        # (เดิมไม่ตรวจ ทำให้ page.get_text ล้มด้วย "document closed or encrypted" ซึ่งอ่านไม่รู้เรื่อง)
        if doc.needs_pass and not doc.authenticate(""):
            raise PdfPasswordError("PDF ไฟล์นี้ถูกป้องกันด้วยรหัสผ่าน อ่านข้อความไม่ได้ กรุณาปลดรหัส (หรือขอไฟล์ที่ไม่มีรหัสผ่าน) แล้วอัปโหลดใหม่")
        if doc.page_count > PDF_MAX_PAGES:
            raise PdfTooManyPagesError(f"PDF ไฟล์นี้มี {doc.page_count} หน้า เกินที่รับได้ ({PDF_MAX_PAGES} หน้า) กรุณาแบ่งไฟล์แล้วอัปโหลดใหม่")
        # 1. ดึงข้อความดิจิทัลของทุกหน้าก่อน (ถ้าเป็น PDF แบบพิมพ์ตัวอักษร) หน้าที่ตัวอักษรน้อย (ภาพ/แบนเนอร์) เก็บไว้ตัดสินใจทีหลัง
        parts = []          # ข้อความต่อหน้า (ตามลำดับหน้า) None = รอตัดสินใจเรื่อง OCR
        low_pages = []      # (ลำดับหน้า, หน้า) ที่ตัวอักษรน้อย
        digital_chars = 0
        for i, page in enumerate(doc):
            text = page.get_text("text")
            if text and len(text.strip()) > 50:
                table_text = _pdf_table_text(page)
                parts.append((table_text + "\n" if table_text else "") + text + "\n")
                digital_chars += len(text.strip())
            else:
                parts.append(None)
                low_pages.append((i, page))

        # 2. OCR (EasyOCR บน CPU ช้า ~15-20 วินาทีต่อหน้า) ทำเฉพาะเมื่อ PDF ทั้งไฟล์แทบไม่มีตัวอักษร (= ภาพสแกน)
        #    ถ้าเป็น PDF ตัวอักษรปกติ หน้าที่ตัวอักษรน้อยมักเป็นแบนเนอร์/ภาพประกอบ ข้ามได้ (ทดสอบแล้วผลวิเคราะห์ไม่เปลี่ยน)
        if low_pages and digital_chars < OCR_SKIP_IF_DIGITAL_CHARS:
            for i, page in low_pages:
                # เรนเดอร์ภาพ DPI 200 แล้วส่งเข้า EasyOCR ใน ThreadPool
                pix = page.get_pixmap(dpi=_safe_dpi(page, 200))
                img = Image.open(io.BytesIO(pix.tobytes("png")))
                processed_img = preprocess_image(img)

                img_byte_arr = io.BytesIO()
                processed_img.save(img_byte_arr, format='PNG')

                # ส่งไปทำ OCR ใน ThreadPool เพื่อไม่ให้ค้าง UI/Async Loop
                parts[i] = (await loop.run_in_executor(
                    ocr_executor,
                    _run_easyocr_sync,
                    img_byte_arr.getvalue()
                )) + "\n"
        extracted_text = "".join(p for p in parts if p)

    elif file_ext in ["txt", "json"]:
        # ไฟล์ข้อความ: ไม่ต้อง OCR ถอดรหัส UTF-8 (รองรับ BOM) ถ้าไม่ได้ลองไทย Windows (cp874) สุดท้ายแทนตัวอักษรที่อ่านไม่ได้
        for enc in ("utf-8-sig", "cp874"):
            try:
                extracted_text = file_bytes.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            extracted_text = file_bytes.decode("utf-8", errors="replace")

    elif file_ext in ["png", "jpg", "jpeg", "webp"]:
        try:
            img = Image.open(io.BytesIO(file_bytes))
        except Image.DecompressionBombError:   # Pillow ปฏิเสธเองเมื่อใหญ่มาก (เกิน 2 เท่าของค่าเตือนของ Pillow)
            raise ImageTooLargeError(f"รูปใหญ่เกินไป รับได้ไม่เกิน {MAX_IMAGE_PIXELS // 1_000_000} ล้าน pixel กรุณาย่อรูปแล้วอัปโหลดใหม่")
        _check_image_size(img)
        processed_img, scale = preprocess_screenshot(img)

        img_byte_arr = io.BytesIO()
        processed_img.save(img_byte_arr, format='PNG')

        extracted_text = await loop.run_in_executor(
            ocr_executor,
            _run_easyocr_sync,
            img_byte_arr.getvalue(),
            True,
            12 * scale
        )

    return extracted_text.strip()