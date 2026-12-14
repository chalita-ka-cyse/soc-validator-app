# แปลข้อความ error จาก backend เป็นภาษาอังกฤษ (TH/EN เฟส 3c, 14 ธ.ค. 2026)
# หน้าเว็บตั้ง cookie soc_lang=en เมื่อผู้ใช้เลือก EN (i18n.js) -> main.py แปล detail ของ error ก่อนตอบกลับ
# ข้อความในโค้ดยังเป็นภาษาไทยเหมือนเดิม (ค่าเริ่มต้น) ตารางนี้จับคู่ข้อความไทยทั้งประโยค -> อังกฤษ
# {} ในข้อความไทย = ค่าที่เปลี่ยนได้ (ตัวเลข/ชื่อ) ใส่ในคำแปลด้วย {0} {1} ... ตามลำดับ
# เพิ่ม error ภาษาไทยใหม่ = เพิ่มคู่ในตารางนี้ด้วย (smoke test ไล่หาข้อความไทยใน raise/HTTPException/JSONResponse แล้วเช็กว่าแปลได้ครบ)
# ไม่มีคู่ = ส่งข้อความไทยเดิม (ไม่ล้ม)
import re  # จับคู่ข้อความด้วย regex

LANG_COOKIE = "soc_lang"

_PAIRS = [
    # main.py
    ("{} (ดูรายละเอียดในหน้าต่างเทอร์มินัลที่รันโปรแกรม)", "{0} (see details in the server terminal)"),
    ("รองรับเฉพาะไฟล์ .pdf .png .jpg .jpeg .json .txt เท่านั้น", "Only .pdf .png .jpg .jpeg .json .txt files are supported."),
    ("รองรับเฉพาะไฟล์ .xlsx และ .csv (ไฟล์ .xls รุ่นเก่าให้เปิดใน Excel แล้วบันทึกเป็น .xlsx ก่อน)",
     "Only .xlsx and .csv files are supported (open old .xls files in Excel and save as .xlsx first)."),
    ("ไม่พบ Ticket {} กรุณาวิเคราะห์รายงาน PDF ของ Ticket นี้ก่อน แล้วค่อยแนบ Raw Log",
     "Ticket {0} not found. Analyze this Ticket's PDF report first, then attach the Raw Log."),
    ("ไม่พบ Ticket {}", "Ticket {0} not found"),
    ("ไม่มีเคสให้ส่งออก", "No Tickets to export."),
    ("ส่งออกได้ครั้งละไม่เกิน 5,000 เคส", "You can export at most 5,000 Tickets at a time."),
    ("ไม่พบเคสที่ต้องการส่งออก", "The Tickets to export were not found."),
    ("ไม่มี Ticket ที่สถานะรอดำเนินการหรือกำลังดำเนินการ", "No Tickets are Pending or In Progress."),
    ("ไม่พบ IP ที่ถูกต้องในข้อมูลที่ส่งมา", "No valid IPs found in the input."),
    ("ตรวจได้ครั้งละไม่เกิน {} IP (พบ {} IP) แบ่งเป็นหลายครั้ง", "At most {0} IPs per check ({1} found). Please split into several checks."),
    ("วิเคราะห์ Log ไม่สำเร็จ", "Log analysis failed"),
    ("บันทึกลง Database ไม่สำเร็จ", "Saving to the database failed"),
    ("อ่านไฟล์ไม่สำเร็จ", "Could not read the file"),
    ("วิเคราะห์ Raw Log ไม่สำเร็จ", "Raw Log analysis failed"),
    ("ทำรายการไม่สำเร็จ", "The operation failed"),
    ("ยังไม่ได้ติดตั้ง openpyxl (pip install openpyxl)", "openpyxl is not installed (pip install openpyxl)"),
    ("สร้างไฟล์ Triage Summary ไม่สำเร็จ", "Could not create the Triage Summary file"),
    ("ยังไม่ได้ตั้งค่า ABUSEIPDB_API_KEY ในไฟล์ .env", "ABUSEIPDB_API_KEY is not set in the .env file"),
    # main.py: ด่านตรวจคำขอ (middleware)
    ("กรุณาเข้าใช้งานผ่านที่อยู่เว็บ HTTPS ของระบบ", "Please use the system's HTTPS web address."),
    ("กรุณาเข้าสู่ระบบก่อนส่งข้อมูลหรือไฟล์ขนาดใหญ่", "Please sign in before sending data or large files."),
    ("คำขอต้องระบุขนาดข้อมูล (Content-Length)", "The request must include its size (Content-Length)."),
    ("ไฟล์ใหญ่เกิน {} MB กรุณาลดขนาดหรือแบ่งไฟล์แล้วอัปโหลดใหม่", "File larger than {0} MB. Reduce or split the file and upload again."),
    ("Origin ไม่ได้รับอนุญาต", "Origin not allowed"),
    # auth.py / auth_api.py
    ("อีเมล Microsoft ไม่ถูกต้อง (เช่น name@dtgo.com)", "Invalid Microsoft email (e.g. name@dtgo.com)"),
    ("ชื่อผู้ใช้ต้องยาว 3-40 ตัว ใช้ได้เฉพาะ a-z A-Z 0-9 . _ -", "Username must be 3-40 characters using only a-z A-Z 0-9 . _ -"),
    ("role ไม่ถูกต้อง", "Invalid role"),
    ("ชื่อที่แสดงยาวเกิน 80 ตัวอักษร", "Display name is longer than 80 characters"),
    ("ระบบนี้เข้าสู่ระบบด้วยบัญชี Microsoft (กดปุ่ม \"เข้าสู่ระบบด้วย Microsoft\")", "This system uses Microsoft sign-in (click \"Sign in with Microsoft\")."),
    ("ระบบนี้เข้าสู่ระบบด้วยบัญชี Microsoft (รหัสผ่านใช้ได้เฉพาะ Admin ในกรณีฉุกเฉิน)", "This system uses Microsoft sign-in (passwords are for Admin emergency access only)."),
    ("กรุณาเข้าสู่ระบบ", "Please sign in"),
    ("ต้องเปลี่ยนรหัสผ่านก่อนใช้งาน", "You must change your password before continuing"),
    ("ต้องตั้งค่ายืนยันตัวตนสองชั้น (2FA) ก่อนใช้งาน", "You must set up two-factor authentication (2FA) before continuing"),
    ("ต้องเปลี่ยนรหัสผ่านก่อน แล้วค่อยตั้งค่า 2FA", "Change your password first, then set up 2FA"),
    ("ไม่มีสิทธิ์ชื่อ {}", "Unknown permission {0}"),
    ("คุณไม่มีสิทธิ์ทำรายการนี้", "You do not have permission to do this"),
    ("ไม่พบบัญชีนี้", "Account not found"),
    ("รหัสผ่านของตัวเองให้ใช้ปุ่มเปลี่ยนรหัสผ่าน", "To change your own password, use the Change password button"),
    ("ไม่สามารถเปลี่ยน role ของตัวเองได้", "You cannot change your own role"),
    ("ต้องเหลือ Admin ที่ใช้งานได้อย่างน้อย 1 คน", "At least one active Admin must remain"),
    ("ไม่สามารถปิดบัญชีของตัวเองได้", "You cannot disable your own account"),
    ("ชื่อที่แสดงต้องยาว 1-80 ตัวอักษร", "Display name must be 1-80 characters"),
    ("อีเมลนี้ผูกกับบัญชีอื่นแล้ว", "This email is already linked to another account"),
    ("ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", "Incorrect username or password"),
    ("บัญชีถูกล็อกชั่วคราวเพราะใส่รหัสผิดหลายครั้ง ลองใหม่ใน {} นาที (หรือให้ Admin ปลดล็อก)",
     "Account temporarily locked after too many failed attempts. Try again in {0} minutes (or ask an Admin to unlock it)."),
    ("หมดเวลายืนยันตัวตน กรุณากรอกชื่อผู้ใช้และรหัสผ่านใหม่", "Verification timed out. Please enter your username and password again."),
    ("รหัสยืนยันไม่ถูกต้อง", "Incorrect verification code"),
    ("รหัสผ่านเดิมไม่ถูกต้อง", "Current password is incorrect"),
    ("รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสเดิม", "The new password must differ from the current one"),
    ("บัญชีนี้เปิด 2FA แล้ว ถ้าเปลี่ยนโทรศัพท์หรือเครื่องหาย ให้ Admin รีเซ็ต 2FA ให้",
     "2FA is already on for this account. If you changed or lost your phone, ask an Admin to reset 2FA."),
    ("บัญชีนี้เปิด 2FA แล้ว", "2FA is already on for this account"),
    ("ยังไม่ได้เริ่มตั้งค่า กรุณากดเริ่มตั้งค่า 2FA ใหม่", "Setup has not started. Please start the 2FA setup again."),
    ("รหัสไม่ถูกต้อง ตรวจว่าเวลาในโทรศัพท์ตรงและพิมพ์รหัสล่าสุดจากแอป",
     "Incorrect code. Check that your phone's clock is correct and enter the latest code from the app."),
    ("รีเซ็ต 2FA ของตัวเองไม่ได้ ให้ Admin คนอื่นทำให้ (หรือรัน python create_admin.py --reset-2fa ชื่อผู้ใช้ บนเครื่องที่รันแอป)",
     "You cannot reset your own 2FA. Ask another Admin (or run python create_admin.py --reset-2fa USERNAME on the app server)."),
    # bulk_import.py
    ("ไม่พบงานนำเข้านี้ (เซิร์ฟเวอร์อาจรีสตาร์ต) กรุณาเริ่มนำเข้าใหม่ Ticket ที่บันทึกแล้วจะถูกข้ามเอง",
     "Import job not found (the server may have restarted). Start a new import; Tickets already saved will be skipped."),
    ("มีงานนำเข้าที่ยังทำอยู่ (เริ่มโดย {}) กรุณารอให้เสร็จหรือกดหยุดก่อน",
     "Another import is still running (started by {0}). Wait for it to finish or stop it first."),
    ("งานนี้เริ่มประมวลผลแล้ว เพิ่มไฟล์ไม่ได้", "This job has already started; files cannot be added."),
    ("งานนี้เริ่มไปแล้ว", "This job has already started."),
    ("ยังไม่มีไฟล์ PDF ในงานนี้", "This job has no PDF files yet."),
    ("รองรับเฉพาะไฟล์ .pdf ({})", "Only .pdf files are supported ({0})"),
    ("นำเข้าได้ไม่เกิน {} ไฟล์ต่อครั้ง กรุณาแบ่งเป็นหลายรอบ", "At most {0} files per import. Please split into several runs."),
    ("ขนาดไฟล์รวมเกิน {} MB ต่อครั้ง กรุณาแบ่งเป็นหลายรอบ", "Total file size exceeds {0} MB per import. Please split into several runs."),
    ("PDF มีรหัสผ่าน กรุณาใส่รหัสผ่าน PDF แล้วนำเข้าใหม่", "The PDF is password-protected. Enter the PDF password and import again."),
    ("รหัสผ่าน PDF ไม่ถูกต้อง", "Incorrect PDF password"),
    # excel_evidence.py / vendor_sla_import.py
    ("ไฟล์ว่างเปล่า", "The file is empty"),
    ("เนื้อไฟล์ไม่ตรงกับนามสกุล .{} (ไฟล์อาจเสียหรือถูกเปลี่ยนนามสกุล) กรุณาตรวจไฟล์แล้วอัปโหลดใหม่",
     "The file content does not match the .{0} extension (the file may be damaged or renamed). Check the file and upload again."),
    ("ไฟล์ Excel นี้มีขนาดหลังแตกไฟล์ใหญ่ผิดปกติ ระบบไม่เปิดเพื่อความปลอดภัย กรุณาบันทึกเป็น .csv หรือแบ่งไฟล์ให้เล็กลงแล้วอัปโหลดใหม่",
     "This Excel file expands to an unusually large size and was not opened for safety. Save it as .csv or split it into smaller files and upload again."),
    ("อ่านตัวอักษรในไฟล์ CSV ไม่ได้ (รองรับ UTF-8 และ TIS-620/Windows-874)", "Could not read the CSV text encoding (UTF-8 and TIS-620/Windows-874 are supported)."),
    ("ไม่พบข้อมูลในไฟล์ (มีแต่หัวตารางหรือแถวว่าง)", "No data found in the file (only headers or empty rows)."),
    ("ไฟล์นี้เป็น Excel รุ่นเก่า (.xls) ที่ตั้งชื่อเป็น .xlsx กรุณาเปิดใน Excel แล้วบันทึกเป็น .xlsx ก่อน",
     "This is an old Excel (.xls) file named .xlsx. Open it in Excel and save as .xlsx first."),
    ("เปิดไฟล์ Excel ไม่ได้ (ไฟล์อาจเสีย ถูกตั้งรหัสผ่าน หรือไม่ใช่ .xlsx จริง)",
     "Could not open the Excel file (it may be damaged, password-protected, or not a real .xlsx)."),
    ("เครื่องนี้ยังไม่ได้ติดตั้ง openpyxl (pip install openpyxl)", "openpyxl is not installed on this server (pip install openpyxl)"),
    ("ไม่พบหัวตาราง \"Incident ID\" และคอลัมน์เวลา (หัวตารางต้องมีคำว่า SLA หรือ ส่งเมล) ใน 10 แถวแรกของไฟล์",
     "Could not find the \"Incident ID\" header and a time column (the header must mention SLA or the email time) in the first 10 rows of the file."),
    # ocr_service.py
    ("รูปใหญ่เกินไป ({}x{} pixel) รับได้ไม่เกิน {} ล้าน pixel กรุณาย่อรูปหรือตัดเฉพาะส่วนที่ต้องการแล้วอัปโหลดใหม่",
     "Image too large ({0}x{1} pixels); the limit is {2} million pixels. Resize or crop it and upload again."),
    ("รูปใหญ่เกินไป รับได้ไม่เกิน {} ล้าน pixel กรุณาย่อรูปแล้วอัปโหลดใหม่", "Image too large; the limit is {0} million pixels. Resize it and upload again."),
    ("PDF ไฟล์นี้ถูกป้องกันด้วยรหัสผ่าน อ่านข้อความไม่ได้ กรุณาปลดรหัส (หรือขอไฟล์ที่ไม่มีรหัสผ่าน) แล้วอัปโหลดใหม่",
     "This PDF is password-protected and cannot be read. Remove the password (or request an unprotected file) and upload again."),
    ("PDF ไฟล์นี้มี {} หน้า เกินที่รับได้ ({} หน้า) กรุณาแบ่งไฟล์แล้วอัปโหลดใหม่",
     "This PDF has {0} pages, more than the limit ({1} pages). Split the file and upload again."),
    # vendor_sla.py
    ("รูปแบบเวลาแจ้งของ vendor ไม่ถูกต้อง ใส่เป็นตัวเลขนาที หรือแบบ \"3 นาที\" / \"1 ชั่วโมง 20 นาที\" / \"4 วัน 21 ชั่วโมง\"",
     "Invalid vendor notification time. Enter minutes as a number (e.g. 3 or 80)."),
    ("เวลาแจ้งของ vendor มากผิดปกติ (เกิน 1 ปี) ตรวจตัวเลขอีกครั้ง", "Vendor notification time is unusually large (over 1 year). Check the number again."),
]


def _compile(th: str) -> "re.Pattern":
    parts = th.split("{}")
    return re.compile("^" + "(.+?)".join(re.escape(p) for p in parts) + "$", re.S)


# ข้อความยาวก่อน (เช่น "ไม่พบ Ticket {} กรุณา..." ต้องจับก่อน "ไม่พบ Ticket {}")
_RULES = sorted(((_compile(th), en) for th, en in _PAIRS), key=lambda r: -len(r[0].pattern))


def to_english(text: str) -> str:
    """แปลข้อความ error ไทยเป็นอังกฤษตามตาราง ไม่มีคู่ = คืนข้อความเดิม"""
    if not isinstance(text, str) or not text:
        return text
    for rx, en in _RULES:
        m = rx.match(text)
        if m:
            # ค่าที่แทรก (เช่นข้อความของ _server_error) อาจเป็นประโยคไทยในตารางด้วย แปลซ้ำทีละค่า
            return en.format(*(to_english(g) for g in m.groups()))
    return text


def wants_english(request) -> bool:
    """ผู้ใช้เลือก EN ในหน้าเว็บหรือไม่ (cookie soc_lang ตั้งโดย i18n.js)"""
    try:
        return request.cookies.get(LANG_COOKIE) == "en"
    except Exception:
        return False


def localize(request, text: str) -> str:
    """แปลเป็นอังกฤษเฉพาะเมื่อผู้ใช้เลือก EN"""
    return to_english(text) if wants_english(request) else text
