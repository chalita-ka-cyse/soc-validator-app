# SOC Log Validation & Executive Summary (soc-validator-app)

เครื่องมือภายใน SOC สำหรับรีวิวรายงาน incident ที่ vendor ส่งมา (PDF / รูป / ข้อความ) แล้วกำหนด
**Internal Severity ตามระเบียบบริษัท** พร้อม Dashboard สำหรับผู้บริหาร (C-level)

## Stack และวิธีรัน
- Backend: FastAPI + SQLite (`vendor_incidents.db`), OCR ด้วย EasyOCR, Threat Intel (AbuseIPDB / VirusTotal),
  AI เขียนคำวิเคราะห์ผ่าน OpenRouter (โมเดลหลัก `anthropic/claude-haiku-5.5` ลอง 2 ครั้ง แล้วสลับไปโมเดลสำรอง `google/gemini-3.1-flash-lite` อีก 2 ครั้ง (เปลี่ยนจาก deepseek-chat / gemini-2.5-flash-lite เมื่อ 27 ต.ค. 2026 เพื่อความเสถียรและคุณภาพ; ต่างค่ายกัน) ตั้งใน `attempt_models` ของ `log_parser.py`), ส่งออก Excel ด้วย openpyxl
- โมดูลใน `backend/`: `auth` (ล็อกอิน/สิทธิ์/audit) + `auth_api` (เส้นทาง `/auth/*` `/admin/*`), `db_manager` (DB ทั้งหมด), `log_parser` (parser + verdict + AI), `internal_policy` (ตารางระเบียบ),
  `threat_intel`, `ocr_service`, `ip_check` (Tab IP Quick Check), `export_xlsx` (ส่งออก Excel),
  `system_status` (ตรวจสถานะ db/intel/ai/ocr ให้ไอคอนมุมขวาบน เรียก `GET /api/v1/system-status` ตรวจเบา ไม่ยิง API ภายนอก ไม่ส่งค่า key; หน้าเว็บเรียกใน `ui.js` ทุก 2 นาที), `mitre_ref` (ตาราง MITRE ATT&CK ออฟไลน์ `backend/mitre_attack.json` แปลงชื่อ technique ของ vendor เป็นรหัส + ตรวจรหัสที่ AI ตอบ อัปเดตด้วย `python update_mitre_table.py` ถ้า build .exe ต้องรวมไฟล์นี้ (4 ธ.ค. 2026 ตารางเป็น v20.1 และเก็บต่อ technique เพิ่ม: `mitigations` รหัส M (ชื่ออยู่ใน `mitigations` ระดับบนสุด) + `detections` [ระบบ, ชื่อ log, ช่อง/Event ID] จาก detection strategy/analytic ของ ATT&CK v18 ขึ้นไป **แอปยังไม่ได้ใช้ 2 ช่องนี้** แผน: รอบ 2 ส่ง Mitigation เข้า prompt + โชว์ในหน้า Ticket, รอบ 3 Detection เทียบ Log Source, รอบ 4 heatmap ใน Tab Executive แยกรหัสจาก vendor/ที่ระบบเดา); MITRE ใช้ช่อง vendor ก่อน แล้วกฎคำค้นเฉพาะชื่อ policy), `log_source_ref` (ตารางชนิด Device/Log Source เช่น Firewall / Microsoft Windows / Cloud Application Audit ที่ vendor ให้มา 21 ต.ค. 2026 แก้ใน `LOG_SOURCE_TYPES` ที่ไฟล์เดียว จับคู่ไม่สนตัวพิมพ์/คำนำหน้า `DTGO_` ส่งชื่อ+ชนิดเข้า prompt ของ AI เป็นบริบท ถ้าไม่อยู่ในตารางจะบอก AI ว่าไม่รู้ชนิด), `port_ref` (ตารางพอร์ตมาตรฐาน `PORT_SERVICES` เช่น 22 SSH / 443 HTTPS + พอร์ต SAP instance 00 เพิ่ม 12 พ.ย. 2026: ดึงพอร์ตจาก log ส่งความหมายเข้า prompt และเติมวงเล็บหลังเลขพอร์ตในคำตอบ AI ที่ลืมบอก (`annotate_ports`) พอร์ตต้นทาง เช่น log SSH `from IP port 36000` หรือเลข >= 32768 ที่ไม่อยู่ในตาราง = พอร์ตชั่วคราวฝั่งผู้เชื่อมต่อ ไม่บอกชนิดบริการ ห้ามเดาชื่อบริการ; มีผลเฉพาะ Ticket ที่วิเคราะห์ใหม่), `excel_evidence` (อ่าน/สรุป Raw Log .xlsx/.csv ที่ vendor ส่งมาภายหลัง ดูหัวข้อ History), `policy_info` (คำอธิบายเหตุการณ์ภาษาไทย ค่าเริ่มต้นอยู่ใน `backend/policy_descriptions_th.json` ถ้า build เป็น .exe ต้องรวมไฟล์นี้ด้วย), `seed_data` / `clear_db` (ยังไม่เคยถูกทดสอบ)
- Frontend: HTML + vanilla JS + Tailwind (CDN) + Chart.js ใน `frontend/`
  ลำดับโหลดสคริปต์: config → auth (ล็อกอิน ครอบ fetch เด้งหน้าล็อกอินเมื่อ 401) → history → historycase → historybulk (ทั้ง 3 ไฟล์ใช้ฟังก์ชัน/ตัวแปรร่วมกัน แยกจาก history.js เดิม) → dashinsights → charts → dashnotes → executive → execcharts (กราฟของ Tab Executive) → execpresent (โหมดพรีเซนต์ แบ่ง Tab Executive เป็นสไลด์ 4 หน้า) → reportpdf (รายงาน PDF แบบทางการของ Dashboard และ Executive) → ipcheck → bulkimport (นำเข้า PDF หลายไฟล์ ใช้ `ipCsvCell` จาก ipcheck) → admin (หน้าต่างจัดการบัญชี + Audit Log) → ui → app (ธีมสี Dark/Light: ตัวแปรสีและกฎสีทั้งแอปอยู่ใน `css/theme.css` โหลดหลัง `style.css`, ตัวสลับและสีกราฟอยู่ใน `config.js`)
  ลำดับ CSS: style → theme → icons → typography (`css/icons.css` = ไอคอนเส้นแทน emoji ใช้เป็น `<i class="ic ic-ชื่อ"></i>`) smoke test เช็กลำดับ JS/CSS ทั้งหมดนี้ให้
  ทรัพยากรภายนอกที่หน้าเว็บโหลด (ต้องมีอินเทอร์เน็ต): Tailwind (cdn.tailwindcss.com), Chart.js 4.6.1 (cdn.jsdelivr.net) (ล็อกเวอร์ชัน + `integrity` (SRI) แล้ว 3 พ.ย. 2026 อัปเกรดต้องเปลี่ยน URL กับค่า integrity คู่กัน smoke test เช็กให้; html2pdf ถอดออกแล้ว 3 พ.ย. 2026 เพราะภาษาไทยเพี้ยน), ฟอนต์ Google Fonts (JetBrains Mono, Sarabun) smoke test อนุญาตเฉพาะโดเมนเหล่านี้ ถ้าจะเพิ่มโดเมนใหม่ต้องถามเจ้าของและแก้รายการใน smoke_test.py
- รันจากโฟลเดอร์โปรเจกต์: `python main.py` (เปิดที่ http://127.0.0.1:8000 ควรเปิดผ่านที่อยู่นี้ ไม่ใช่ดับเบิลคลิกไฟล์ index.html)
- นำเข้า PDF เป็นชุด: `python bulk_import_pdf.py [--dry-run] [--force] [--folder PATH]` (สคริปต์นี้ไม่รองรับ PDF ที่มีรหัสผ่าน) หรือผ่านหน้าเว็บ ปุ่ม "นำเข้าหลายไฟล์" ใน Tab 1 (ดูหัวข้อหน้าเว็บ)
- สคริปต์ใน `backend/` ต้องรันแบบ `python -m backend.seed_data` (ใช้ `from backend...`)
- **ทดสอบความสอดคล้องของทั้งโปรเจกต์: `python smoke_test.py`** (ใช้ DB ชั่วคราว จำลอง AI/Threat Intel/AbuseIPDB ปลอดภัยต่อข้อมูลจริง)
  ควรรันทุกครั้งหลังแก้โค้ด และเพิ่มเช็กใหม่ที่นั่นเมื่อเพิ่มฟีเจอร์ ปัจจุบัน 403 ข้อ (เทสพิมพ์ยอดรวม "ผ่านทุกข้อ (N/N)" ท้ายผลเอง; บรรทัด ✅ ที่เห็นจะเกิน 1 เพราะมีข้อความ "[Database] Ready" จาก db_manager) ครอบคลุม backend ทั้งหมดที่ระบุด้านล่าง (รวมเช็ก `.gitignore` กันไฟล์ลับ, `core.autocrlf=false`, สลับโมเดล AI สำรอง/ข้าม AI เมื่อไม่มี key, ตาราง MITRE, `/system-status`, อัปโหลด PDF มีรหัสผ่าน/error เป็น JSON, ทุกเส้นทางจริงใต้ `/api/v1` ที่ไล่จาก `app.routes` ต้องตอบ 401 ถ้าไม่ล็อกอิน เว้นเส้นสาธารณะ 4 เส้น: `auth/login` `auth/login/2fa` `auth/logout` `auth/status`; ไฟล์ในโปรเจกต์ เช่น CLAUDE.md / .env / DB / โค้ด ต้องเปิดผ่าน URL ไม่ได้ (รวม `../`) และ StaticFiles ต้อง mount เฉพาะใต้ `frontend/`)
  smoke_test.py บังคับ stdout เป็น UTF-8 เอง (คอนโซลไทย cp874 พิมพ์ ✅/❌ ไม่ได้ เคยทำให้เทสล้มทั้งที่โค้ดไม่ผิด) ใช้เวลารันราว 15 วินาที
  (เทสจะพิมพ์บรรทัด ℹ️ แจ้ง CDN ที่ยังไม่ล็อกเวอร์ชัน ไม่นับเป็นข้อที่ไม่ผ่าน)
  + ตรวจโค้ดหน้าเว็บแบบกว้าง (ตัวแปรประกาศซ้ำ, ปุ่มเรียกฟังก์ชันที่มีจริง, id ซ้ำ, getElementById, line ending ปนกัน)
  **ข้อจำกัด: เทสนี้รัน JavaScript ไม่ได้และไม่เปิดเบราว์เซอร์** (ผ่านทุกข้อ ไม่ได้แปลว่าหน้าเว็บแสดงผลถูก ต้องลองกดในหน้าเว็บเสมอ)
  เครื่องนี้ติดตั้ง Node.js แล้ว (ผ่าน winget, 9 ต.ค. 2026) เทสจะรัน `node --check` ตรวจไวยากรณ์ JS ให้เอง (ต้องเปิดเทอร์มินัลใหม่ให้ PATH อัปเดต) แต่ยังตรวจได้แค่ไวยากรณ์ ไม่ได้รันหน้าเว็บ

## หน้าเว็บ (ลำดับเมนูที่เห็น)
1. Log Analyzer & Validation (`analyzer`) 2. Internal Summary & Dashboard (`dashboard`) 3. Executive Report (`executive`)
4. IP Quick Check (`ipcheck`) 5. Incident History Logs (`history` อยู่แท็บสุดท้าย)
**แท็บเรียกด้วยชื่อ ไม่ใช่เลข** (เปลี่ยนเมื่อ 15 ต.ค. 2026): `switchMainTab('history')`, id ใน HTML คือ `mainTab-ชื่อ` / `mainPage-ชื่อ` รายการแท็บและฟังก์ชันที่ต้องโหลดตอนเปิดแท็บอยู่ที่ `MAIN_TABS` ใน `ui.js` ที่เดียว (ลำดับในเมนูกำหนดที่ลำดับปุ่มใน `index.html`) เพิ่มแท็บใหม่ = เพิ่มชื่อใน `MAIN_TABS` + ปุ่ม + หน้าใน index.html (smoke test เช็กว่าชื่อที่เรียกมีจริงและปุ่ม/หน้าครบ)
- Dashboard (tab 2): Summary และการ์ดข้อเสนอแนะแก้เองได้ เก็บแยกตามช่วงวันที่ที่เลือก (ตาราง `dashboard_notes`) มีร่างอัตโนมัติเป็นจุดเริ่มต้น
  ร่างอัตโนมัติสร้างด้วยกฎใน `frontend/js/dashinsights.js` (มุม Cyber Security Manager, เทียบช่วงก่อนหน้าที่ยาวเท่ากัน, เกณฑ์ตัวเลขทั้งหมดอยู่ที่ `INSIGHT_RULES`,
  สีการ์ดอัตโนมัติ 5 สีตามลำดับความสำคัญ (แดง เหลือง ฟ้า ขาว เขียว ตั้งที่ `INSIGHT_RULES.cardColors`; ขาว = ดำในธีมสว่าง, `db_manager.DASH_CARD_COLORS` ต้องตรงกับ `DASH_COLORS` ใน dashnotes.js) การ์ดขึ้นเฉพาะที่เข้าเงื่อนไข: Case Backlog / Repeated Attack / Core Asset / Detection Tuning / Verdict Rule Review / Visibility & Data Quality ไม่ใช้ AI)
  กฎกลุ่มบัญชี/สิทธิ์ห้ามแนะนำ Whitelist ทั้งกฎ และการ์ด Detection Tuning ขึ้นเฉพาะกฎที่ไม่มี TP เลยในช่วงนั้น
  (เคยทำปุ่ม "✨ ให้ AI เรียบเรียง" แต่ลบทิ้งแล้ว เพราะล้มบ่อย ใช้ยุ่งยาก ไม่คุ้มกับประโยชน์ ร่างจากกฎอ่านเข้าใจอยู่แล้ว ถ้าจะทำใหม่ ให้ผ่อนตัวตรวจเป็น "ห้ามมีตัวเลขที่ไม่มีในร่าง" แทน "ต้องครบทุกตัว")
- **โหมดพรีเซนต์ของ Tab Executive (เพิ่ม 21 ต.ค. 2026, `execpresent.js`, ปุ่ม "โหมดพรีเซนต์" บนหัวแท็บ):** แบ่งหน้าเป็นสไลด์ 4 หน้า (1 Monthly Overview (ภาพรวมเดือน) / 2 Trends & Handling (แนวโน้มและการจัดการ): Severity + รายวัน + เทียบรายเดือน + สถานะ / 3 Top 5 Overview: Events + Systems + Users + Hosts / 4 Key Events: ตาราง Top 5 รวมพร้อมคำอธิบาย + Ticket ระดับ Medium ขึ้นไป สร้างโดย `execPresentFillEvents` ใน execpresent.js) ใช้ลูกศรซ้าย/ขวาเปลี่ยนหน้า Esc ออก มีโหมดเต็มจอ (ปุ่มเต็มจอขยาย **ทั้งเอกสาร** (`document.documentElement`) ไม่ใช่เฉพาะหน้า Executive ถ้าทำเฉพาะหน้า Executive พอคลิกไปดู Ticket ใน History หน้านั้นถูกซ่อนแล้วหน้าอื่นไม่โผล่ กดแท็บไม่ได้ ห้ามเปลี่ยนกลับ; ข้อแลกเปลี่ยนคือแถบเมนูแท็บมองเห็นตอนเต็มจอ)
  ทำงานโดยโชว์/ซ่อนส่วนเดิมตามแอตทริบิวต์ `data-slide="เลขหน้า"` (ใส่ใน `execcharts.js` / `executive.js`) ไม่สร้างกราฟซ้ำ กฎ CSS อยู่ท้าย `style.css` ส่วนที่ไม่มี data-slide (ตาราง Top 5 แยก Severity) ถูกซ่อนเฉพาะในโหมดนี้ ปุ่มส่งออก PDF ถูกซ่อนในโหมดนี้
  **ยังไม่เคยทดสอบในเบราว์เซอร์จริง** ป้าย "คาดการณ์"/"แก้ไขโดย Analyst" ไม่แสดงในโหมดนี้ (ยังเห็นในหน้าปกติ) ส่วนที่ติด class `exec-present-only` โชว์เฉพาะในโหมดนี้ (เจ้าของสั่งไม่ทำช่องสคริปต์พูด/ข้อเสนอแนะต่อหน้า 21 ต.ค. 2026 เพราะจะจำสคริปต์เอง)
- Executive Report เป็นหน้าเดียวเลื่อนลง (เดิมมีปุ่มสลับ 2 มุมมอง `execView` ลบแล้ว smoke test เช็กว่าไม่มี) ส่วนบนคือ **ภาพรวมผู้บริหาร (`execcharts.js`)** = การ์ดตัวเลข 4 ใบเทียบเดือนก่อน + กราฟ 6 อัน
  (สัดส่วน Severity, แนวโน้มรายวัน, Top 5 เหตุการณ์, สถานะเทียบรายเดือน, เทียบย้อนหลังตาม Severity, Top 5 ระบบ/Log Source; ตัวเลือก "เปรียบเทียบ" 2/3/6/12 เดือน (นับรวมเดือนที่เลือก 12 = ถอยไปอีก 11 เดือน) ค่าเริ่มต้น 2 ใช้กับ 2 กราฟหลัง; สถานะของเดือนเก่าคือสถานะปัจจุบันของเคส ไม่ใช่ภาพ ณ สิ้นเดือนนั้น) คลิกกราฟไปดูเคสใน History ได้, ปุ่ม 🔢 แสดงตัวเลข (เปิดเป็นค่าเริ่มต้น จำค่าใน localStorage `soc_exec_values`; ตัวเลขบนกราฟวาดด้วยปลั๊กอิน `execValueLabelsPlugin` ของเราเอง ไม่ใช้ไลบรารีเพิ่ม; PDF แสดงตัวเลขเสมอ), ปุ่ม 📄 ส่งออก PDF (ดูหัวข้อ "รายงาน PDF แบบทางการ" ด้านล่าง)
  ต่อด้วยส่วน **รายละเอียด** (`executive.js`) ด้านล่าง กล่อง "ผลเดือน" อยู่ตำแหน่งบนสุดของหน้า
- Executive Report (ส่วนรายละเอียด): เลือกเดือน, นับตาม **Vendor Severity** (เจ้าของโปรเจกต์กำหนด), Top 5 เหตุการณ์ต่อระดับ + สถานะ/ทีม, กล่อง "ผลเดือน" พิมพ์เอง (`exec_monthly_notes`), คลิกกล่อง/ชื่อเหตุการณ์ไปดูเคสใน History,
  ส่วน "📖 คำอธิบายเหตุการณ์" ใต้การ์ดทั้งหมด (คำอธิบายไทยสั้นๆ ของเหตุการณ์ใน Top 5 ของเดือน สำหรับผู้บริหาร Analyst แก้ได้ ป้าย "คาดการณ์" = ไม่มีใน Rule Set ของ vendor)
  ยังไม่มีการ์ด SLA เพราะยังไม่ได้ทำการคำนวณ SLA จริง
- **รายงาน PDF แบบทางการ (3 พ.ย. 2026, `reportpdf.js`):** ปุ่ม Download Report (Tab Dashboard = รายงาน Internal ตามช่วงวันที่) และปุ่มส่งออก PDF (Tab Executive = รายงานประจำเดือน) ใช้ไฟล์นี้ทั้งคู่ A4 แนวตั้ง
  **ทำ PDF ด้วยการพิมพ์ของเบราว์เซอร์** (เปิดหน้าต่างพิมพ์ผ่าน iframe ที่มองไม่เห็น ผู้ใช้เลือก "Save as PDF" เอง) เพราะเดิมใช้ html2pdf แล้วสระ/วรรณยุกต์ไทยเพี้ยน เนื้อหาตกหน้า/ล้นขอบ (เจ้าของเลือกทางนี้ 3 พ.ย. 2026; ทางเลือกถัดไปถ้าอยากให้ดาวน์โหลดอัตโนมัติ = Playwright ฝั่งเซิร์ฟเวอร์, ถ้าอยากแก้ข้อความ = ส่งออก .docx)
  หน้า 1 = หน้าปก (ชื่อรายงาน ไทย+อังกฤษ, ช่วงเวลา, เลขที่เอกสาร `SOC-INT-วันที่` / `SOC-EXE-ปีเดือน`, ผู้จัดทำ = ผู้ใช้ที่ล็อกอิน, วันที่ออก, CONFIDENTIAL) หน้า 2 เป็นต้นไป = หัวข้อมีเลขลำดับ 7 หัวข้อ (ไทย + อังกฤษกำกับ)
  หัว/ท้ายกระดาษ + เลขหน้า (ภาษาไทยได้) ใช้ `@page` margin boxes ของ CSS ต้อง Chrome/Edge 131 ขึ้นไป (เบราว์เซอร์เก่าไม่ขึ้นหัว/ท้ายกระดาษ) หน้าปกไม่มีหัว/ท้ายกระดาษ
  ขนาดตัวอักษร (เจ้าของเลือก): เนื้อหา 12pt / ตาราง 11pt / หัวข้อ 18pt / ชื่อบนปก 28pt (Sarabun 12pt ดูใกล้เคียง TH Sarabun 16pt) ข้อความหน่วยงาน/ชั้นความลับแก้ที่ค่าคงที่ `RP_*` บนสุดของไฟล์
  กราฟ: สลับธีมสว่างชั่วคราว วาดกราฟเดิมใหม่แล้วแปลงเป็นรูป จากนั้นคืนธีมเดิม (หน้าจอกะพริบสั้นๆ ตอนกดเป็นเรื่องปกติ) ตัวเลข Dashboard มาจาก `dashReportData` ใน charts.js
  ตัวเลขบนกราฟในรายงาน (เจ้าของขอ 3 พ.ย. 2026): วงกลมมีเส้นชี้ออกไปที่ป้าย "ชื่อ, จำนวน, %" + ยอดรวมกลางวง, แท่งมียอดที่หัว/ท้ายแท่ง วาดเพิ่มบนรูปกราฟใน `rpChartImage` (กราฟหน้าเว็บไม่เปลี่ยน)
  กราฟ Executive ที่มีตัวเลขจาก `execValueLabelsPlugin` อยู่แล้วไม่วาดซ้ำ; กราฟรายวันของ Executive ตอนส่งออกใส่ยอดทุกวัน (หน้าเว็บติดเฉพาะวันสูงสุด)
  สีรายงาน = สีธีม Light ของแอป (หัวปกใช้กรมท่าของธีม Dark) ตั้งที่ `RP_TONES` / `RP_SEV_TONE` / `RP_STATUS_TONE` บนสุดของ reportpdf.js
  Internal ใช้ Internal Severity / Executive ใช้ Vendor Severity เหมือนหน้าเว็บ **แบบพิมพ์ผ่านเบราว์เซอร์ยังไม่เคยลองจริง**
- History: **ตัวกรองอยู่ในแผงลอย (ปุ่ม "ตัวกรอง" ข้างช่องค้นหา, 17 พ.ย. 2026, กดนอกแผง/Esc ปิด มีผลทันทีที่กด)** Status และ IP / URL Intel เลือกได้หลายค่า (24-25 พ.ย. 2026, select `multiple` อ่านด้วย `histMultiValues`; IP / URL Intel = Malicious/Suspicious/Clean/Not checked/No public IP / URL ค่าเดียวต่อ Ticket จาก `intelLevelOf` ใช้เกณฑ์ป้ายคอลัมน์ IP (`ipBadgeLevels`) + ผล URL) ค่าจริงยังอยู่ใน `<select>` เดิมที่ซ่อนไว้ (id เดิม โค้ดอื่นตั้งค่าได้ตามเดิม) ปุ่มในแผงสร้างจาก option ของ select (`buildHistPills`) และ `syncHistFilterUi` (เรียกใน `filterHistoryTable`) วาดปุ่มที่เลือก + ป้าย "กรองอยู่" ใต้ช่องค้นหา + ตัวเลขบนปุ่ม **ยังไม่เคยดูในเบราว์เซอร์จริง**
  ค้นหา, กรอง (วันที่/Severity/สถานะ/ชื่อเหตุการณ์/ธงรอตรวจสอบแยกประเภท: ความเสี่ยง / ข้อมูลไม่ครบ / นำเข้าจาก Excel / AI ล้มเหลว ตัดสินจากข้อความ `review_reasons` ด้วย `reviewKindOf` ใน history.js ไม่แก้ DB), มุมมอง Severity Internal/Vendor/เปรียบเทียบ, คลิก Incident ID = รายละเอียด + แก้ข้อมูล,
  ตั้งสถานะ/ทีม/เวลารับทราบ-ปิดงานแก้ได้ในหน้ารายละเอียดเคสโดยตรง (ฟอร์มเหนือชื่อเหตุการณ์ กด "บันทึกสถานะ") ไม่มีปุ่ม/หน้าต่างแยกและไม่มีคอลัมน์ท้ายตารางแล้วเพราะแถวยาวเกิน, ติ๊กหลายเคสตั้งสถานะพร้อมกัน, ติ๊กหลายเคส "ปลดธงรอตรวจสอบ" (ผู้ตรวจยืนยันแล้ว: `needs_review`=0 จดชื่อผู้ตรวจ+เวลาใน `reviewed_by` / `reviewed_at` เก็บ `review_reasons` เดิมไว้ ข้ามเคสที่ไม่ติดธง; `db_manager.mark_reviewed_bulk`), Export Excel (เฉพาะเคสที่กรองอยู่)
  **หน้าดู Ticket ผัง 3 คอลัมน์ (3 ธ.ค. 2026 เจ้าของกำหนด, `detailGrid` ใน historycase.js, ป๊อปอัปกว้าง 70% ของจอไม่เกิน 1200px เมื่อจอ >= 1280px):** Ticket ID | Alert Name / Detected Time | Log Source | Action / Hostname | Username / Internal | Vendor Severity | Verdict (TP แดง FP เขียว)
  / แถว IP (Source, Destination, IP อื่นใน log) Hash URL แถวละรายการ: ค่า | Country (Internal IP) หรือชื่อไฟล์/โดเมน | วงกลมคะแนน (IP = AbuseIPDB + VirusTotal, Hash/URL = VirusTotal) / Vendor SLA | MITRE
  สีวงกลม (เจ้าของเลือก): AbuseIPDB 0 เขียว / 1-24 เหลือง / 25-74 ส้ม / 75+ แดง; VirusTotal (จำนวน engine) 0 / 1-2 / 3-4 / 5+; เทา = IP ภายใน/ไม่มีผล; ส่วน Threat Intelligence เดิมถูกรวมเข้าแถวเหล่านี้ (Ticket เก่าไม่มีผลแยก IP ใช้ค่ารวมเมื่อมี IP สาธารณะตัวเดียว) **ยังไม่เคยดูในเบราว์เซอร์**
  ค่าทุกช่องอยู่ในกรอบ + ปุ่ม copy (`copyCaseValue` อ่านข้อความจาก `data-copy-text` ตอนกด ไม่ฝังข้อความใน onclick; ค่าว่าง/"—" ปุ่มกดไม่ได้; ไอคอน `ic-copy`) ปุ่ม แก้ไขข้อมูล / แก้ Verdict / แนบ Raw Log อยู่แถบติดขอบล่างของป๊อปอัป (sticky) หน้าแก้ไขข้อมูลเรียงช่องตามผังเดียวกัน
- **Export Triage (Recheck) (27 พ.ย. 2026, ปุ่มข้าง Export Excel ใน History, `GET /api/v1/export/triage-summary` สิทธิ์ `export`, `export_xlsx.build_triage_workbook`):** ไฟล์ `Incident_Triage_Summary_วันที่.xlsx` เฉพาะ Ticket สถานะรอดำเนินการ/กำลังดำเนินการ **ทั้งหมด ไม่ขึ้นกับตัวกรอง** โครงสร้างตามไฟล์ตัวอย่างที่เจ้าของเคยทำด้วย AI: ชีต Summary / TP_Ready_to_Close / Block IP / FP_Ready_to_Close / Needs_Review
  แบ่งกลุ่ม: ติดธง `needs_review` = Needs_Review (มีคอลัมน์ Review Type ตามกฎเดียวกับ `reviewKindOf`) ที่เหลือแยกตาม Verdict สุดท้าย; Close Action + คำแนะนำใน Summary มาจากกฎ ไม่ใช้ AI (TP แนะนำตรวจ/บล็อก IP ก่อนปิด); Ticket ค้างเก่า = อายุเกิน `BACKLOG_DAYS`=7 วันนับจากเวลาเกิดเหตุ
  Block IP = IP สาธารณะ AbuseIPDB >= 75% (`BLOCK_IP_MIN_SCORE` ต้องเท่า `INTEL_TP_ABUSE_SCORE`; รายการคำธงต้องตรง history.js smoke test เช็กให้) ระบบแยกต้นทาง/ปลายทางไม่ได้ ต้องตรวจก่อนบล็อก; audit action `export` **ยังไม่เคยกดในเบราว์เซอร์จริง**
- **แนบ Raw Log ภายหลัง (16 พ.ย. 2026, ปุ่ม "แนบ Raw Log (Excel/CSV)" ในหน้ารายละเอียด Ticket):** ใช้เมื่อค้น raw log ใน SIEM ไม่เจอแล้ว vendor ส่งมาเป็นไฟล์ (นาน ๆ ครั้ง ปกติ vendor ส่งแค่ PDF) Ticket ต้องมีอยู่แล้ว (ไม่มี = 404 ให้วิเคราะห์ PDF ก่อน)
  รับ .xlsx / .csv (ตรวจเนื้อไฟล์จริง; .xls รุ่นเก่าไม่รับ) รูปแบบไม่ผูกกับ product: หลายคอลัมน์ใช้หัวตาราง, คอลัมน์เดียว (เช่น `rawevent` แบบ Windows Event/Snare คั่น Tab) แยกช่อง `Label:  ค่า` ตามหัวข้อกลุ่ม + `key=value` เอง (`excel_evidence.summarize`)
  ส่งให้ AI เฉพาะสรุป (จำนวน/ช่วงเวลา/IP/ค่าที่พบบ่อยต่อช่อง/ตัวอย่าง 2 แถว ไม่เกิน 6,500 ตัวอักษร) ร่วมกับข้อมูล Ticket + บทวิเคราะห์เดิม (DB ไม่เก็บข้อความ PDF ดิบ) **บทวิเคราะห์/คำแนะนำใหม่แทนที่ของเดิม (เจ้าของเลือก)** ของเดิมก่อนแนบครั้งแรกเก็บใน `analysis_before_evidence`; AI ล้ม = คงของเดิม
  **เสนอค่า Hostname / Username / Source IP / Destination IP จากไฟล์ (30 พ.ย. 2026, `excel_evidence.suggest_values` จับชื่อช่องตาม `SUGGEST_FIELD_NAMES` ต้องตรง `RAW_SUGGEST_FIELDS` ใน historycase.js) ไม่เปลี่ยนเอง Analyst ติ๊กเลือกในกล่อง "ค่าที่พบใน Raw Log" แล้วบันทึกผ่าน `/details` (เก็บค่าเดิม + audit) ไม่ส่งให้ AI; Raw Log ที่แนบก่อนวันนี้ต้องแนบซ้ำถึงจะมีค่าเสนอ ยังไม่เคยดูในเบราว์เซอร์**
  **ไม่เปลี่ยน Verdict/Severity/ชื่อ Policy/สถานะ** IP สาธารณะในไฟล์ตรวจ Threat Intel (ไม่เกิน 20 ตัวที่พบบ่อยสุด) AbuseIPDB >= 75% หรือถูกรายงาน = ติดธงประเภทความเสี่ยงเท่านั้น ให้คน Override เอง (เจ้าของสั่ง)
  เก็บเป็น JSON ในคอลัมน์ `raw_evidence` (เขียนได้เฉพาะ `db_manager.save_raw_evidence` ไฟล์ใหม่ทับไฟล์เดิม) Ticket ที่มี `raw_evidence` แล้ว วิเคราะห์/นำเข้า PDF ซ้ำจะไม่ทับบทวิเคราะห์/คำแนะนำ/MITRE; audit action `raw_evidence`
  **หน้าเว็บส่วนนี้ยังไม่เคยลองในเบราว์เซอร์จริง และยังไม่เคยยิง AI จริงกับไฟล์จริง** (ทดสอบตัวอ่านกับไฟล์จริง DTGO-INC-000581 แล้ว: 138 เหตุการณ์ แยกช่องถูก)
- **นำเข้า PDF หลายไฟล์ผ่านหน้าเว็บ (27 พ.ย. 2026, ปุ่มใต้ช่อง Import File ใน Tab 1, `backend/bulk_import.py` + `frontend/js/bulkimport.js`):** เลือกไฟล์/ทั้งโฟลเดอร์ (เฉพาะ .pdf ไม่เกิน 500 ไฟล์ / 300 MB ต่องาน) + ช่องรหัสผ่าน PDF + ติ๊กทับ Ticket เดิม
  ขั้นตอน API: `bulk-import/start` -> `bulk-import/{id}/files` (หน้าเว็บส่งทีละ 10 ไฟล์ / 20 MB ไม่ให้เกินเพดาน 30 MB ต่อคำขอ) -> `bulk-import/{id}/run` -> หน้าเว็บถาม `GET bulk-import/{id}` ทุก 3 วิ (`bulk-import/current` = งานล่าสุด, `bulk-import/{id}/cancel` = หยุด) สิทธิ์ `analyze` ทุกเส้น
  ทำเบื้องหลังใน event loop ของเซิร์ฟเวอร์ทีละ 2 ไฟล์ ปิดหน้าต่างแล้วงานยังทำต่อ มีงานได้ทีละ 1 งานทั้งระบบ (ซ้อน = 409) เก็บเฉพาะงานล่าสุดในหน่วยความจำ **เซิร์ฟเวอร์รีสตาร์ต = งานหาย ให้นำเข้าใหม่** (Ticket ที่บันทึกแล้วถูกข้าม)
  กฎเหมือนสคริปต์ (ใช้ `resolve_incident_id` / `INCIDENT_ID_PATTERN` ชุดเดียวกัน สคริปต์ import จาก bulk_import.py): ใช้ไฟล์ -v2 ล่าสุด (ตัดสินจากชื่อไฟล์ เท่ากันใช้ไฟล์ที่อัปโหลดทีหลัง), ข้าม Ticket ที่มีแล้ว, สำรอง DB ก่อนเริ่ม (tag `before_import`)
  **โควตา Threat Intel หมด** (`threat_intel.quota_exhausted()` = ทุก key ถูกพักนานกว่าการพักรายนาที) = หยุดงาน Ticket ที่ผล Threat Intel ไม่ครบไม่ถูกบันทึก ไฟล์ที่เหลือเป็น "ยังไม่ได้นำเข้า"
  รหัสผ่าน PDF ปลดรหัสในหน่วยความจำ (`_decrypt`, ไม่เขียนไฟล์ที่ปลดรหัสลงดิสก์) ล้างทิ้งเมื่องานจบ ไม่ส่งกลับหน้าเว็บ ไม่จดใน Audit; audit action `bulk_import` จดตอนงานจบ (จำนวนผลแต่ละแบบ)
  ผลแต่ละไฟล์แสดงในตาราง + ดาวน์โหลด CSV (กันสูตรด้วย `ipCsvCell`) **ยังไม่เคยลองในเบราว์เซอร์จริงและยังไม่เคยนำเข้าจริงผ่านหน้าเว็บ** (เทสจำลอง AI/DB; ทดสอบปลดรหัสกับ PDF สังเคราะห์แล้ว)
- **ตรวจ URL/โดเมนด้วย VirusTotal (18 พ.ย. 2026):** ตอนวิเคราะห์ Ticket ระบบดึง URL (http/https รวม `hxxp://` และ `[.]`) และโดเมนเปล่าจาก log (`threat_intel.extract_urls`; โดเมนเปล่ารับเฉพาะนามสกุลประเทศ 2 ตัวอักษรหรือใน `_COMMON_TLDS` ตัดชื่อไฟล์ อีเมล ชื่อเครื่องของ Ticket และโดเมนภายใน `INTERNAL_DOMAIN_SUFFIXES` ซึ่งเจ้าของควรเติมโดเมนบริษัทเอง; ลิงก์ portal ของ vendor `VENDOR_PORTAL_HOSTS` (a3t7achi.securonix.net รวมโดเมนย่อย, 30 พ.ย. 2026) ไม่ตรวจ VirusTotal และ `log_excerpt` แทนด้วย "[ลิงก์ portal ของ vendor]" ก่อนส่งให้ AI)
  ตรวจไม่เกิน `URL_MAX_CHECK`=10 รายการต่อ Ticket ด้วย key VirusTotal ชุดเดียวกับ IP (ดูผลที่มีอยู่ ไม่ส่งสแกนใหม่; URL ที่ VT ไม่รู้จักตรวจระดับโดเมนแทน) แสดงบรรทัด `URL:` ต่อจาก Action ในรายงาน Tab 1 และในหน้ารายละเอียด Ticket ใต้ Threat Intelligence เก็บในคอลัมน์ `url_intel_details` (JSON) ส่งผลให้ AI ด้วย
  **URL อันตรายติดธงความเสี่ยงอย่างเดียว ไม่เปลี่ยน Verdict (เจ้าของเลือก)** ข้อความธงขึ้นต้น "Threat Intel พบ URL" (อยู่ใน `REVIEW_RISK_PATTERNS`); ตรวจไม่สำเร็จติดธงข้อมูลไม่ครบ; มีผลเฉพาะ Ticket ที่วิเคราะห์ใหม่ ยังไม่ใช้กับ Raw Log ที่แนบภายหลัง **ยังไม่เคยยิง VirusTotal จริงและยังไม่เคยดูในเบราว์เซอร์**
- **ตรวจ hash ไฟล์ด้วย VirusTotal (2 ธ.ค. 2026, แบบเดียวกับ URL):** `threat_intel.extract_hashes` ดึง SHA256/SHA1 ทุกค่า + MD5 เฉพาะที่มีป้ายนำหน้า (md5 / hash / filehash / checksum เพราะ hex 32 ตัวซ้ำกับ GUID; ไม่เอา Imphash, ค่าตัวเดียวซ้ำ, รหัสในลิงก์ portal vendor) (เจ้าของเลือก)
  `check_virustotal_hash` ดูผลที่มีอยู่ `GET /files/{hash}` (ไม่อัปโหลดไฟล์) ได้ชื่อไฟล์ `meaningful_name` + engine ไม่เกิน `HASH_MAX_CHECK`=10 ค่าต่อ Ticket key ชุดเดียวกับ IP/URL เก็บในคอลัมน์ `hash_intel_details` (JSON) ส่งผลให้ AI (`hash_line`)
  แสดงบรรทัด `Hash:` ต่อจาก URL ในรายงาน Tab 1 และในหน้ารายละเอียด Ticket ใต้ URL; ตัวกรอง History เปลี่ยนชื่อเป็น "IP / URL / Hash Intel" (`intelLevelOf` นับ hash เกณฑ์เดียวกับ URL)
  **hash อันตรายติดธงความเสี่ยงอย่างเดียว ไม่เปลี่ยน Verdict (เจ้าของเลือก)** ข้อความธงขึ้นต้น "Threat Intel พบ hash" (ใน `REVIEW_RISK_PATTERNS` ทั้ง history.js และ export_xlsx.py); ตรวจไม่สำเร็จติดธงข้อมูลไม่ครบ; นำเข้าหลายไฟล์นับเป็นผล Threat Intel ไม่ครบด้วย
  มีผลเฉพาะ Ticket ที่วิเคราะห์ใหม่ ไม่ใช้กับ Raw Log ที่แนบภายหลัง; คอลัมน์เก่า `file_hash_md5/sha1/sha256` ยังไม่ได้ใช้ **ยังไม่เคยยิง VirusTotal จริงและยังไม่เคยดูในเบราว์เซอร์**
- API หลัก (`/api/v1/...`): `parse-and-validate`, `upload-file`, `override-verdict`, `incidents` (รองรับ `?compact=1` ตัดข้อความยาว, `?limit=&offset=` แบ่งช่วง, header `X-Total-Count`), `incidents/{id}` (GET ข้อมูลเต็มเคสเดียว), `incidents/{id}/details`, `incidents/{id}/raw-evidence` (POST แนบ Raw Log),
  `bulk-import/*` (start, current, {id}, {id}/files, {id}/run, {id}/cancel), `case-status`, `case-status/bulk`, `review-clear/bulk`, `executive-notes/{month}`, `dashboard-notes`, `policy-descriptions`, `ip-check`, `export/incidents`, `export/triage-summary` (GET), `system-status` (GET), `auth/login` `auth/login/2fa` `auth/logout` `auth/me` `auth/status` `auth/change-password` `auth/2fa/setup` `auth/2fa/confirm`, `admin/users` (+ `/{id}`, `/{id}/reset-password`, `/{id}/reset-2fa`, `/{id}/unlock`), `admin/audit-log`

## ระบบล็อกอินและสิทธิ์ (เพิ่ม 21 ต.ค. 2026, `backend/auth.py` + `backend/auth_api.py` + `frontend/js/auth.js` + `admin.js`)
- ผู้ใช้จริง 2 คน: เจ้าของโปรเจกต์ = **Admin**, หัวหน้าทีม Cyber = **Manager** (ในโค้ดมี role `analyst` / `viewer` เผื่อไว้ด้วย)
  สิทธิ์ทั้งหมดอยู่ที่ `ROLE_PERMS` ใน auth.py ที่เดียว: `view` / `analyze` (วิเคราะห์ Log + อัปโหลด + IP Check) / `edit_cases` (สถานะ-ทีม-แก้รายละเอียด Ticket) / `override` /
  `edit_notes` (ข้อความ Dashboard-Executive-คำอธิบายเหตุการณ์ ต้อง Manager ขึ้นไป) / `export` / `manage_users` / `view_audit` (สองอันหลัง Admin เท่านั้น)
  **ทุก endpoint ต้องมี `Depends(auth.require("สิทธิ์"))`** (smoke test ยิงทุกเส้นโดยไม่ล็อกอินต้องได้ 401) เพิ่ม endpoint ใหม่ต้องใส่เสมอ และถ้าแก้ข้อมูลให้ `auth.audit(user, "action", target, detail)` ด้วย
  (ห้ามใส่รหัสผ่านหรือเนื้อหา log ลงช่อง detail; ถ้าเพิ่มชื่อ action ใหม่ ให้เพิ่มชื่อไทยใน `AUDIT_ACTION_TH` ของ admin.js)
- รหัสผ่านเก็บเป็น scrypt (ไลบรารีมาตรฐาน ไม่ต้องติดตั้งเพิ่ม) ยาว >= 12 ตัวอักษร ห้ามมีชื่อผู้ใช้อยู่ในรหัส; session เก็บฝั่งเซิร์ฟเวอร์ (เก็บ hash ของ token) ส่งเป็น cookie `soc_session`
  HttpOnly + SameSite=Strict; ไม่ใช้งานเกิน 30 นาทีต้องล็อกอินใหม่ (อายุรวมไม่เกิน 12 ชม.); ผิดติดกัน 5 ครั้งล็อกบัญชี 15 นาที (Admin ปลดล็อกได้)
  `/system-status` ที่หน้าเว็บเรียกอัตโนมัติทุก 2 นาทีใช้ `quiet=True` (ไม่นับเป็นการใช้งาน ไม่งั้น session ไม่มีวันหมดเพราะไม่ใช้งาน)
- Admin สร้างบัญชี/รีเซ็ตรหัส -> ระบบสุ่มรหัสชั่วคราวแสดงครั้งเดียว บัญชีนั้นต้องตั้งรหัสใหม่ตอนเข้าครั้งแรก (ก่อนเปลี่ยนจะได้ 403 ทุก endpoint ยกเว้น `/auth/*`)
  กฎกันพลาด: แก้ role/ปิดบัญชีตัวเองไม่ได้, ต้องเหลือ Admin ที่ใช้งานได้ >= 1 คน, รีเซ็ตรหัสของตัวเองไม่ได้ (ใช้ปุ่มเปลี่ยนรหัสผ่าน), ปิดบัญชี/รีเซ็ต/เปลี่ยนรหัส = เตะ session เดิมทันที
- Admin คนแรกสร้างด้วย `python create_admin.py` (ถามรหัสในเทอร์มินัล ไม่มีรหัสเริ่มต้นฝังในโค้ด); ลืมรหัส Admin และไม่มี Admin คนอื่นช่วย: `python create_admin.py --reset ชื่อผู้ใช้`; ทำโทรศัพท์ (2FA) หาย: `python create_admin.py --reset-2fa ชื่อผู้ใช้`
  ทั้งสองแบบเขียน DB จริงตาม `SOC_DB_PATH` (ต้องรันจากโฟลเดอร์โปรเจกต์ให้อ่าน `.env` เจอ) **ผมยังไม่เคยรันกับ DB จริง** เจ้าของต้องรันเองครั้งแรก
- หน้าเว็บ: `index.html` เสิร์ฟได้โดยไม่ล็อกอิน (ไม่มีข้อมูลลับ) แต่มีหน้าล็อกอิน (`loginOverlay`) คลุมทั้งหน้าจนกว่าจะรู้ว่ามี session; เมนูผู้ใช้มุมขวาบน (เปลี่ยนรหัสผ่าน / จัดการบัญชี & Audit Log เฉพาะ Admin / ออกจากระบบ)
  ปุ่มแก้ไขต่าง ๆ **ยังไม่ซ่อนตาม role** (Admin/Manager ทำได้ทุกปุ่มอยู่แล้ว) ถ้าสร้างบัญชี Analyst/Viewer จะเห็นปุ่มแต่กดแล้วได้ข้อความ "คุณไม่มีสิทธิ์ทำรายการนี้" จาก backend; ถ้าจะใช้ role เหล่านี้จริงควรซ่อนปุ่มด้วย `hasPerm()`
  หน้าล็อกอิน/เปลี่ยนรหัสผ่าน/จัดการบัญชี/Audit Log **ยังไม่เคยดูในเบราว์เซอร์จริง** (เทสรัน JS ไม่ได้) ต้องลองกดเอง
- ความปลอดภัยเพิ่มใน `main.py`: ปิด `/docs` `/redoc` `/openapi.json` (3 พ.ย. 2026), error 500 ตอบข้อความกลาง ๆ ผ่าน `_server_error()` (รายละเอียดพิมพ์ลงเทอร์มินัล ห้ามส่ง `str(e)` กลับหน้าเว็บ; error 400 ยังส่งข้อความไทยที่ตั้งใจบอกผู้ใช้ได้), ตรวจ Origin ของคำขอ POST/PUT/DELETE (กัน CSRF ซ้ำอีกชั้น; อยู่หลัง proxy ที่เปลี่ยนชื่อโฮสต์ให้ตั้ง `SOC_ALLOWED_ORIGINS`), header `X-Frame-Options: DENY`, `nosniff`, `Cache-Control: no-store` เฉพาะ `/api/`
- **2FA ด้วย Google Authenticator (เพิ่ม 29 ต.ค. 2026, บังคับทุกบัญชี):** TOTP มาตรฐาน RFC 6238 (SHA1 / 6 หลัก / 30 วินาที) เขียนเองใน auth.py ด้วยไลบรารีมาตรฐาน (เทสเทียบค่าอ้างอิงของ RFC) ใช้ได้กับ Google/Microsoft Authenticator
  ล็อกอิน 2 ขั้น: `/auth/login` (รหัสผ่านถูก + บัญชีเปิด 2FA -> ได้ `mfa_token` อายุ 5 นาที ยังไม่มี cookie/session) -> `/auth/login/2fa` (รหัส 6 หลักหรือรหัสสำรอง) ถึงได้ session
  รหัสผิดนับรวมกับรหัสผ่านผิด (ครบ 5 ครั้งล็อกบัญชี 15 นาที) ตัวนับไม่ถูกล้างจนกว่าจะผ่านขั้นที่ 2 และรหัสช่วงเวลาเดิมใช้ซ้ำไม่ได้ (`totp_last_step`, ยอมนาฬิกาคลาด +-1 ช่วง)
  บัญชีที่ยังไม่ตั้ง 2FA (บัญชีเดิมทุกบัญชีตอนเปิดฟีเจอร์) ล็อกอินด้วยรหัสผ่านได้ แต่ endpoint อื่น 403 (`must_setup_2fa`) ใช้ได้เฉพาะ `/auth/*` หน้าเว็บเด้งหน้าต่างตั้งค่า (สแกน QR -> กรอกรหัส 6 หลัก -> ได้รหัสสำรอง 8 ชุดแสดงครั้งเดียว เก็บใน DB เป็น hash) ปิดหน้าต่างไม่ได้จนกว่าจะเสร็จ
  ต้องเปลี่ยนรหัสผ่านชั่วคราวก่อนตั้ง 2FA; ตั้ง 2FA แล้วบัญชีตัวเองปิด/เปลี่ยนเครื่องเองไม่ได้ ต้องให้ Admin คนอื่นกด "รีเซ็ต 2FA" (ล้าง secret + รหัสสำรอง เตะ session) หรือรัน `create_admin.py --reset-2fa`
  ปิดการบังคับได้ด้วย `SOC_REQUIRE_2FA=0` ใน `.env` (ค่าเริ่มต้น 1)
  **QR ต้องมีไลบรารี `qrcode`** (อยู่ใน requirements.txt แล้ว `pip install qrcode`) ถ้ายังไม่ได้ติดตั้งระบบไม่ล้ม แต่หน้าตั้งค่าจะไม่มีรูป QR แสดงเฉพาะรหัสตั้งค่าให้พิมพ์ลงแอปเอง (smoke test ผ่านทั้งสองกรณี ทดสอบสร้าง QR จริงกับ qrcode 8.2 แล้ว)
  **secret ของ TOTP เข้ารหัสในตาราง `users` (4 พ.ย. 2026)** ด้วย Fernet (ไลบรารี `cryptography`) กุญแจ `SOC_SECRET_KEY` ใน `.env` ค่าที่เข้ารหัสขึ้นต้น `enc:v1:` ไม่มีคำนำหน้า = ข้อความธรรมดาแบบเดิม (อ่านได้เสมอ)
  เปิดแอปเมื่อมีกุญแจ = `init_auth_tables` เข้ารหัสของเดิมอัตโนมัติ (ไม่ต้องสแกน QR ใหม่); ไม่ตั้งกุญแจ = เก็บข้อความธรรมดา + เตือนในเทอร์มินัล (เจ้าของเลือก)
  **กุญแจหาย/เปลี่ยน = ถอดรหัสไม่ได้ ทุกบัญชีต้องรีเซ็ต 2FA** (`create_admin.py --reset-2fa`) เก็บสำเนากุญแจไว้ที่ปลอดภัยแยกจากไฟล์สำรอง DB; smoke test ตั้งกุญแจทดสอบเอง ไม่ใช้ค่าใน `.env`
  ข้อจำกัดที่รู้: (1) ถ้า `.env` หลุดพร้อม DB ก็ยังถอด secret ได้ (2) ตอนตั้ง 2FA ครั้งแรกใครรู้รหัสผ่านก่อนก็สแกนตั้งก่อนเจ้าของได้
  (ลดความเสี่ยงโดย Admin สร้างบัญชีแล้วให้เจ้าของล็อกอินตั้งค่าทันที) (3) ยังไม่มีปุ่มสร้างรหัสสำรองชุดใหม่ด้วยตัวเอง (หมดแล้วต้องให้ Admin รีเซ็ต) **หน้าล็อกอินขั้นที่ 2 / หน้าต่างตั้งค่า 2FA ยังไม่เคยดูในเบราว์เซอร์จริง**
- ค่าใน `.env` (ไม่ตั้งก็ใช้ค่าเริ่มต้น): `SOC_SECRET_KEY` (กุญแจเข้ารหัส secret ของ 2FA ไม่มีค่าเริ่มต้น สร้างด้วย `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`), `SOC_REQUIRE_2FA`=1, `SOC_SESSION_IDLE_MINUTES`=30, `SOC_SESSION_MAX_HOURS`=12, `SOC_MAX_FAILED_LOGINS`=5, `SOC_LOCK_MINUTES`=15,
  `SOC_HOST`=127.0.0.1 / `SOC_PORT`=8000 (ตอนขึ้น server เปลี่ยน host), `SOC_DEV`=0 (=1 เปิด reload โหลดโค้ดใหม่อัตโนมัติ เฉพาะตอนพัฒนา ห้ามเปิดบน server), **`SOC_COOKIE_SECURE=1` เมื่อเปิดผ่าน HTTPS** (ต้องตั้งตอนขึ้น server), `SOC_TRUST_PROXY=1` ถ้าอยู่หลัง reverse proxy (จด IP จริงใน audit)
- **ก่อนขึ้น server ต้องทำ:** ติดต่อ IT เรื่อง HTTPS/โดเมน, ที่เก็บ+สำรอง DB (เจ้าของยืนยัน 4 พ.ย. 2026: เครื่อง server ออกอินเทอร์เน็ตได้ จึงใช้ CDN ต่อได้ ไม่ต้องทำโหมดออฟไลน์; ขนาดไฟล์ตัดสินแล้ว)
  จำกัดชนิดไฟล์แล้ว (30 ต.ค. 2026, `ALLOWED_UPLOAD_EXTS` ใน main.py: pdf/png/jpg/jpeg/json/txt ตรวจจากนามสกุล ชนิดอื่น/ไม่มีนามสกุล = 400; ช่องเลือกไฟล์ในหน้าเว็บตรงกัน; 4 พ.ย. 2026 ตรวจเนื้อไฟล์ตรงนามสกุลด้วย `ocr_service.check_file_signature` (PDF ต้องมี `%PDF-`, รูปต้องเป็น PNG/JPEG จริง สลับนามสกุลกันได้, txt/json ห้ามเป็นไฟล์ไบนารีที่รู้จัก แต่ยอมตัวอักษร NUL) ไม่ตรง = `FileTypeMismatchError` -> 400 ข้อความไทย ใช้กับ bulk import ด้วย) **ขนาด: เพดานรวม 30 MB ทุกคน** (`MAX_UPLOAD_MB` ใน main.py, เจ้าของกำหนด 4 พ.ย. 2026 เดิมไม่จำกัดสำหรับคนที่ล็อกอิน) ตรวจจาก Content-Length ก่อนอ่านข้อมูล เกิน = 413 ข้อความไทย, คนที่ล็อกอินส่งแบบไม่บอกขนาด = 411; ส่วนคนที่ยังไม่ล็อกอิน middleware ใน main.py ตอบ 401 ทันทีถ้าข้อมูลเกิน 1 MB หรือส่งแบบไม่บอกขนาด (chunked) (`ANON_MAX_BODY_BYTES`, 3 พ.ย. 2026; เพราะ FastAPI อ่าน body ก่อนรัน dependency ตรวจสิทธิ์) ถ้าเปิดให้เครือข่ายเข้าถึง ยังควรให้ reverse proxy/IT จำกัดขนาดคำขอรวมอีกชั้น
- Audit Log จดแล้ว: ล็อกอิน/ล็อกอินพลาด/ล็อกบัญชี/ออกจากระบบ, จัดการบัญชี, เปลี่ยน-รีเซ็ตรหัสผ่าน, วิเคราะห์ Log, Override, ตั้งสถานะ (ทีละหลาย Ticket จดเป็นจำนวน), แก้รายละเอียด Ticket (ชื่อฟิลด์ที่แก้),
  Export, IP Check (จำนวน), แก้ข้อความ Dashboard/Executive/คำอธิบายเหตุการณ์ **ยังไม่มีคอลัมน์ "ผู้แก้" ทั่วไปในตาราง `vendor_incidents`** (มีเฉพาะ `reviewed_by` / `reviewed_at` ของการปลดธง; ที่เหลือดูได้จาก audit_log เท่านั้น และ Ticket เดิมก่อน 21 ต.ค. 2026 ไม่มีประวัติ)

## กฎสำคัญ (ห้ามเปลี่ยนโดยไม่ถาม)
- **Verdict (TP/FP) มาจากกฎ keyword ใน `log_parser.py`** AI แค่เขียนเหตุผลรองรับ ไม่ใช่ผู้ตัดสิน
  (ตั้งแต่ 9 ต.ค. 2026: ค้น keyword เฉพาะ **ชื่อ policy** ตาม `VERDICT_POLICY_KEYWORDS` ไม่ค้นทั้ง log; IP ที่ Threat Intel ว่าอันตรายอย่างเดียว **ไม่ตัดสิน TP** แต่ติดธง `needs_review` **ยกเว้น AbuseIPDB >= 75% (`INTEL_TP_ABUSE_SCORE`, เจ้าของกำหนด 10 พ.ย. 2026) = TP ทันทีแต่ยังติดธงให้คนยืนยัน** เพราะระบบแยกไม่ได้ว่า IP เป็นต้นทางหรือปลายทาง (ข้อความธงขึ้นต้น "Threat Intel พบ IP" ให้ History จัดเป็นประเภทความเสี่ยง และบอก AI ผ่าน `verdict_basis`);
  FP ที่ log กล่าวถึง Domain Controller ติดธงด้วย เคสที่นำเข้าก่อนวันนี้ยังใช้กฎเก่า ต้องนำเข้าซ้ำด้วย `--force` ถึงจะใช้กฎใหม่ ซึ่งอาจเปลี่ยน verdict บางเคส ควรดูผล `--dry-run` ก่อน)
  (เปลี่ยน policy_name ทีหลังไม่ทำให้ verdict/MITRE คำนวณใหม่ ต้องนำเข้าซ้ำด้วย `--force`)
  **AI วิเคราะห์จากหลักฐานใน log (26 พ.ย. 2026 เจ้าของสั่ง):** prompt ได้เนื้อหา log (`log_excerpt` ไม่เกิน `LOG_EXCERPT_CHARS`=4000) + ส่วน **Rawevent** ใน PDF (หัวข้อ "Rawevent" บรรทัดเดียว ถึงหัวข้อ THREAT INTELLIGENCE ฯลฯ, `extract_rawevent` / `rawevent_fields` แยก JSON `"key": "value"` + `key=value` + `Label: ค่า`, ไม่เกิน `RAWEVENT_CHARS`=3000)
  FP เพราะชื่อ policy ไม่ตรงคำค้น = `verdict_basis="policy_default"` บอก AI ว่าเป็นค่าเริ่มต้น ห้ามใช้เป็นเหตุผลว่าปลอดภัย; หลักฐานขัด = `conflicts_with_verdict` -> ติดธงความเสี่ยง ("ขัดกับผลตัดสิน") **ไม่เปลี่ยน Verdict เอง** มีผลเฉพาะ Ticket ที่วิเคราะห์ใหม่ ค่า AI ต่อ Ticket สูงขึ้น **ยังไม่เคยยิง AI จริงกับ PDF ที่มี Rawevent**
- **Internal Severity ตามตารางที่ 1 ของระเบียบ ตัดสินจาก "ผลกระทบต่อบริการ"** (ไม่ใช่ vendor severity)
  - Critical: SLA 4 ชม. / High: 8 ชม. / Medium: 24 ชม. / Low: 48 ชม. (ค่าใน `internal_policy.py` ตรงกันแล้ว เจ้าของแก้ Low เป็น 48 แล้ว **อย่าแก้ตัวเลขนี้**)
  - Critical และ High ต้องรายงาน Technology C-Cell ภายใน 1 ชม.; Medium ไม่ต้องรายงาน C-Cell
- `service_impact` (Analyst ยืนยันผ่านหน้าต่าง Override) -> `individual`=Low, `degraded`=Medium,
  `partial_outage`=High, `total_outage`=Critical (ดู `IMPACT_TO_SEVERITY` ใน `internal_policy.py`)
- TP ที่ยังไม่ยืนยันผลกระทบ: ระบบเสนอได้สูงสุด **Medium** (เครื่อง core ถูกโจมตีแต่บริการยังปกติ = Medium)
  ดังนั้น High/Critical บน Dashboard = เคสที่คนยืนยันแล้วเท่านั้น
- FP ให้ Low แต่ถ้า vendor บอก High/Critical ได้ Medium เป็นพื้นขั้นต่ำ (`FP_FLOOR_FOR_HIGH_VENDOR`)
- เครื่อง core กำหนดใน `CORE_HOST_PATTERNS` / `CORE_HOST_EXACT` (`internal_policy.py`) เจ้าของโปรเจกต์ต้องเติมชื่อเครื่องจริงเอง
- Dashboard (tab 2) และ History ค่าเริ่มต้นใช้ `internal_severity` (ฟังก์ชัน `sevOf` ใน `config.js`) verdict สุดท้ายคือ `override_verdict || verdict`
  ข้อยกเว้นที่เจ้าของสั่ง: Executive Report ใช้ `vendor_severity`, History มีตัวเลือกดู Vendor / เปรียบเทียบ
- **SLA ของ vendor (`sla_vendor_minutes`) ยังไม่ทราบความหมายแน่ชัด** (ข้อมูล ก.ย.: Low 110 เคสเป็น 240 นาทีทั้งหมด ระดับอื่นแทบว่าง ไม่ตรงกับ SLA ตามสัญญาในสไลด์ผู้บริหาร)
  เก็บเป็นข้อมูลดิบเท่านั้น **ห้ามเอาไปคำนวณ % ผ่าน SLA หรือแสดงเป็น SLA ตามสัญญา** จนกว่าจะถาม vendor ให้ชัด และไม่ปนกับ SLA ตามระเบียบบริษัท
  (1 ธ.ค. 2026 เจ้าของบอกว่า vendor ตอบว่าคอลัมน์นี้คือ Response แต่ 240 นาทีไม่ตรงกับ Low ≤ 24 ชม. เจ้าของไม่แน่ใจ จึงยังเป็นข้อมูลดิบเหมือนเดิม)
- **SLA ตามสัญญา vendor + เวลาแจ้งเตือนจากเมล (1 ธ.ค. 2026, `backend/vendor_sla.py`):** ตาราง `VENDOR_SLA` ตาม Vendor Severity: Critical P1 Response ≤ 15 นาที / Resolution ≤ 2 ชม., High P2 30 นาที / 8 ชม., Medium P3 8 ชม. / 24 ชม., Low P4 24 ชม. / 48 ชม. (คนละชุดกับ SLA ตามระเบียบบริษัท)
  เมลแจ้งเตือนของ vendor มีบรรทัด "ส่งเมลครั้งแรกเมื่อ: ..." และ "ระยะเวลา ตั้งแต่พบเคส - ส่งเมล: N นาที" (N = TTI -> TTN เทียบกับ Response) **มีเฉพาะในเมล ไม่มีใน PDF** ต้องวางเนื้อเมลลง Tab 1 ทีละ Ticket
  `parse_vendor_notify` เก็บลงคอลัมน์ `vendor_email_sent_at` / `vendor_notify_minutes` (ไม่ใช่ `sla_vendor_minutes`; ON CONFLICT ใช้ COALESCE วิเคราะห์ซ้ำจาก PDF ไม่ลบค่า) บรรทัดเหล่านี้ถูกตัดออกก่อนหาเวลาเกิดเหตุ
  หน้ารายละเอียด Ticket แสดง "ทัน SLA / เกิน SLA" ตาม Vendor Severity ปัจจุบัน (`vendorNotifyHtml` ใน historycase.js, ตาราง `VENDOR_SLA_RESPONSE` ต้องตรง `VENDOR_SLA` smoke test เช็กให้) Resolution ยังไม่คำนวณ (ยังไม่ชัดว่าวัดใคร) **ยังไม่เคยลองในเบราว์เซอร์และยังไม่เคยวางเมลจริง**
  1 ธ.ค. 2026 นำเข้า `vendor_notify_minutes` จาก Excel ของ vendor (คอลัมน์ Incident ID + "ระยะเวลา ตั้งแต่พบเคส - ส่งเมล") ลง DB จริง 2,146 Ticket ด้วยสคริปต์ชั่วคราว (ID ซ้ำใช้ค่าน้อยสุด เจ้าของเลือก; Ticket ที่ยังไม่มีใน DB ข้าม ต้องรันซ้ำถ้านำเข้าทีหลัง)
  **Tab Executive (1 ธ.ค. 2026):** การ์ด "Vendor แจ้งทัน SLA" ต่อจากการ์ด FP (แถวเดียวกัน 3 ใบ) + ตาราง "Vendor SLA (Response)" แยกระดับในสไลด์ 2 + หัวข้อย่อยในหัวข้อ 3 ของรายงาน PDF (ยังคง 7 หัวข้อ) ทั้งหมดใช้ `execVendorSlaStats` ใน execcharts.js
  เป้าหมาย ≥ 99% (`EXEC_VENDOR_SLA_TARGET` เจ้าของกำหนด) % คิดเฉพาะ Ticket ที่มีเวลาแจ้งและรู้ระดับ ปัดลงทศนิยม 1 ตำแหน่ง (มี Ticket เกินแล้วไม่ขึ้น 100%) ระดับที่ไม่มี Ticket แสดง "—"
  History มีตัวกรอง "Vendor SLA" (`vendorSlaSelectFilter`: ทัน / เกิน / ไม่มีข้อมูล ตัดสินด้วย `vendorSlaStatusOf` ใน historycase.js) กดการ์ด/ตัวเลขเกิน SLA ไปดู Ticket ได้ (`execGoToVendorSla`) **ยังไม่เคยดูในเบราว์เซอร์และยังไม่เคยพิมพ์ PDF จริง**
  **นำเข้าเวลาแจ้งจาก Excel/CSV (4 ธ.ค. 2026, ปุ่ม "นำเข้า Vendor SLA" ใน History, `POST /api/v1/vendor-sla/import` สิทธิ์ `edit_cases`, `backend/vendor_sla_import.py`):** หาคอลัมน์จากหัวตาราง (Incident ID + หัวที่มี SLA/ส่งเมล) ค่าแบบ "12 วัน 10 ชม. 7 นาที" หรือตัวเลขนาที
  ขั้นตอน: ตรวจไฟล์ (`apply=0` ไม่บันทึก แสดงเพิ่มใหม่/ทับ/ข้าม/เท่าเดิม/ไม่มีในระบบ/อ่านไม่ออก) -> ยืนยัน (`apply=1`) ไฟล์ส่งมาทั้งสองครั้ง ไม่เก็บไฟล์; รหัสซ้ำใช้ค่าน้อยสุด; ติ๊ก `overwrite` = ทับค่าเดิมที่ต่าง (ไม่ติ๊ก = ข้าม)
  บันทึกด้วย `db_manager.set_vendor_notify_bulk` (ทั้งหมดหรือไม่เลย ไม่จดเป็น edited_fields) audit action `vendor_sla_import` **ยังไม่เคยลองในเบราว์เซอร์**
  **กรอกเวลาแจ้งเอง (1 ธ.ค. 2026):** ช่อง Optional ใน Tab 1 ใต้ Incident ID (`customVendorNotify` -> `vendor_notify` ของ parse-and-validate / upload-file ตรวจรูปแบบก่อนเรียก AI ผิด = 400; ค่าที่กรอกชนะค่าในเนื้อเมล; นำเข้าหลายไฟล์ไม่มีช่องนี้)
  และแก้ในหน้ารายละเอียด Ticket (`vendor_notify_minutes` อยู่ใน `INCIDENT_EDITABLE_FIELDS` แก้แล้ววิเคราะห์ซ้ำไม่ทับ เว้นว่าง = ล้างค่า) แปลงข้อความด้วย `vendor_sla.parse_duration_text` (ตัวเลขเปล่า = นาที, "3 นาที", "1 ชั่วโมง 20 นาที", "1 ชม. 20 นาที", "4 วัน 21 ชั่วโมง") **ยังไม่เคยลองในเบราว์เซอร์**

## ข้อมูลและ schema
- path ของ DB ตรึงใน `db_manager.DB_NAME` (หรือ env `SOC_DB_PATH` ซึ่งตั้งในไฟล์ `.env` ได้ เพราะ db_manager เรียก `load_dotenv()`) สคริปต์ทุกตัวต้อง import ค่านี้ ห้ามใช้ path แบบ relative
  DB เปิดโหมด WAL (มีไฟล์ `-wal`/`-shm` ข้างไฟล์ DB เป็นเรื่องปกติ ห้ามลบ/ย้ายไฟล์ .db ขณะแอปเปิดอยู่) และ timeout 30 วิ
  `backup_database()` สำรองวันละไฟล์ตอนเปิดแอป (โฟลเดอร์ `backups` ข้างไฟล์ DB หรือ env `SOC_BACKUP_DIR` เก็บ 14 ไฟล์ล่าสุด) และ `bulk_import_pdf.py` สำรองก่อนนำเข้า (tag `before_import`) ถ้าไม่ตั้ง `SOC_DB_PATH` ไฟล์สำรองจะไปอยู่โฟลเดอร์โปรเจกต์ (ใน OneDrive) ซึ่งไม่ควร
- คอลัมน์ใหม่เพิ่มผ่านลูป ALTER ใน `init_db()` (แต่ละคอลัมน์แยก try) ตารางใหม่ใช้ `CREATE TABLE IF NOT EXISTS`
- ตารางอื่นนอกจาก `vendor_incidents`: `users` / `sessions` / `audit_log` / `mfa_pending` / `backup_codes` (ระบบล็อกอิน + 2FA ดูหัวข้อ "ระบบล็อกอินและสิทธิ์"), `exec_monthly_notes` (ข้อความรายเดือนของ Executive),
  `policy_descriptions` (คำอธิบายเหตุการณ์ที่ Analyst แก้ ทับค่าเริ่มต้นในไฟล์ JSON จับคู่ด้วย `policy_info.normalize` ซึ่งต้องตรงกับ `execPolicyKey` ใน `executive.js` ทุกประการ), `dashboard_notes` (ข้อความ Dashboard ตามช่วงวันที่,
  คีย์ `"YYYY-MM-DD|YYYY-MM-DD"` ฝั่งที่ว่าง = ไม่จำกัด `NULL` = ใช้ข้อความอัตโนมัติ)
- **ฟิลด์ที่ Analyst เขียนเอง ห้ามใส่ใน ON CONFLICT ของ `save_incident` (กันวิเคราะห์/นำเข้าซ้ำทับ) และเขียนได้เฉพาะฟังก์ชันของมัน:**
  - `service_impact`, `override_*` -> `update_verdict_override()`
  - `status`, `assigned_team`, `acknowledged_at`, `resolved_at` -> `update_case_status()` / `update_case_status_bulk()` (ทั้งหมดหรือไม่เลย)
  - `sla_vendor_minutes` ไม่อยู่ใน ON CONFLICT (ไม่ถูกทับ)
  - ฟิลด์ที่แก้ได้ในหน้ารายละเอียดเคส (`INCIDENT_EDITABLE_FIELDS`: policy_name, vendor_severity, event_timestamp, hostname, account_name, log_source,
    source_address, destination_address, vendor_notify_minutes) -> `update_incident_details()` จด `edited_fields` / `edited_at` / `original_values` (ค่าเดิมจาก PDF)
    ON CONFLICT ใช้ `_keep_if_edited()` คงค่าที่แก้ไว้ และแก้ vendor_severity/hostname จะคำนวณ internal_severity ใหม่ (`needs_review` ของเคสที่เคยแก้จะไม่ถูกตั้งกลับ)
- สถานะเคส: `pending` (รอดำเนินการ) / `in_progress` / `closed` ทีม: `Security` / `Infra` / `Support` / `DevOps` / `Security / Infra` (รายชื่ออยู่ที่ `CASE_TEAMS` ใน db_manager.py เพิ่มทีมต้องเพิ่มใน index.html 2 จุด + historycase.js ด้วย smoke test เช็กให้)
  กฎเวลา: pending ล้างเวลา, in_progress ตั้งเวลารับทราบ (ค่าที่ให้ > ค่าเดิม > เวลาปัจจุบัน), closed ตั้งเวลาปิดเพิ่ม และเวลาปิดห้ามก่อนเวลารับทราบ
  **เคสที่ปิดจากไฟล์ Export ของ vendor ไม่มีเวลารับทราบ/ปิด (NULL)** การคำนวณ SLA/MTTR ในอนาคตต้องข้ามเคสพวกนี้ (ห้ามสร้างเวลาปลอม)
- **ต้นทุน AI (เพิ่ม 21 ต.ค. 2026):** คอลัมน์ `ai_cost_usd` (USD) / `ai_tokens` / `ai_model` ขอจาก OpenRouter ด้วย `usage: {include: true}` (ต้นทุนจริงต่อคำขอ)
  ใน ON CONFLICT เป็นยอด **สะสม** (วิเคราะห์ซ้ำ = จ่ายเงินซ้ำจริง) นับรวมครั้งที่ AI ตอบแต่คำตอบใช้ไม่ได้ด้วย; `NULL` = ไม่มีบันทึก (Ticket ก่อนวันนี้ และกลุ่ม Excel) ไม่ใช่ 0
  แสดงบนการ์ด ROI ของ Tab Dashboard เป็น USD เฉพาะ Ticket ที่มีบันทึก (เจ้าของสั่งไม่คำนวณค่าแรง/Net saving/แปลงเป็นบาท) **ยังไม่เคยทดสอบกับ OpenRouter จริง** ต้องดูว่าค่า `usage.cost` กลับมาจริงหลังวิเคราะห์ Ticket ใหม่
- `is_business_disrupted` เป็นคอลัมน์เดิมที่ไม่ใช้แล้ว (เป็น 0 ตลอด) เก็บไว้เพื่อความเข้ากันได้
- เคส vendor รุ่นแรก (กลาง ก.ย.) มี field ผิดจากฝั่ง vendor (hostname "User"/"Logon"/"Device Hostname"/"Violator ID", severity "—", `{{cnvalue}}`)
  ระบบตั้งใจให้เป็น `UNKNOWN` + ติดธง `needs_review` (ค่าที่เป็นชื่อช่องบางแบบยังหลุดเป็น hostname ได้ ดูงานค้าง)
- รูป (OCR): ใช้โมเดลอังกฤษอย่างเดียว + ขยายภาพ 2 เท่า; ข้อความที่ได้คั่นช่องด้วยช่องว่างคู่ (parser ตัดค่าที่ช่องว่างคู่) จุดใน hostname มักหาย
  (เช่น `UAT-SOC dtgsiam local`) ระบบจึงติด `needs_review` ให้เคสจากรูปที่ hostname/username/policy ดูผิดปกติ (ส่งตัวบอก `from_image`)

## ข้อห้ามและวิธีทำงาน (สำคัญ)
- ข้อมูลจริงเป็นความลับของ SOC: **ห้ามอ่านหรือพิมพ์เนื้อหา `.env`, `vendor_incidents.db` หรือ PDF รายงานจริง** (สรุปเป็นจำนวน/ค่าเฉลี่ยได้ ห้ามแสดงแถวข้อมูลดิบ)
- ห้ามฝัง API key ในโค้ด/สคริปต์/เอกสาร ใช้ `.env` เท่านั้น (IP Quick Check ใช้ `ABUSEIPDB_API_KEY` จาก `.env` ผ่าน `threat_intel.py`)
- ห้ามรันสคริปต์ที่เขียน/ลบ DB จริง (`seed_data`, `clear_db`, `create_admin`, `bulk_import_pdf` แบบไม่มี `--dry-run`) โดยไม่ถามก่อน
  ถ้าต้องทดสอบ ให้ตั้ง `SOC_DB_PATH` ไปไฟล์ชั่วคราว ก่อนแก้/ลบ/นำเข้าข้อมูลจริงให้ copy `vendor_incidents.db` สำรองไว้ก่อนเสมอ
  (ไฟล์สำรองมีข้อมูลจริง ลบทิ้งเมื่อไม่ต้องใช้แล้ว ไม่ปล่อยทิ้งไว้ใน OneDrive นาน)
- สคริปต์ชั่วคราว (ลองข้อมูล/แก้ข้อมูลครั้งเดียว) ให้เขียนในโฟลเดอร์ scratchpad ไม่ใส่ในโปรเจกต์ ใช้ `dry-run` ก่อนแก้จริงเสมอ
- ขออนุญาตก่อนแก้ไฟล์ แสดงสิ่งที่จะเปลี่ยน แก้เฉพาะที่จำเป็น และ **อ่านไฟล์ใหม่ทุกครั้งก่อนแก้** (เจ้าของอาจทับไฟล์ระหว่างทำงาน)
- คงรูปแบบ line ending เดิมของไฟล์ (โค้ดโปรเจกต์ส่วนใหญ่ = CRLF, `CLAUDE.md` และ `smoke_test.py` = LF) ห้ามให้ปนกันในไฟล์เดียว (smoke test เช็กให้)
- ฝั่ง frontend ข้อความจาก log ที่ใส่ `innerHTML` ต้องผ่าน `escapeHtml()` เสมอ (log อาจมีเนื้อหาอันตราย) ห้ามฝังข้อความจาก log ลงใน `onclick`
  ค่าที่ส่งออก Excel/CSV ต้องกันสูตร (ขึ้นต้น `= + - @`)
- สีของแอปมาจากตัวแปรใน `css/theme.css` ถ้าเพิ่มคลาสสี Tailwind ใหม่ (เช่น `text-pink-400`) ต้องเพิ่มกฎใน theme.css หรือใส่ชื่อคลาสในบรรทัด `THEME-KEEP`
  (ไม่งั้นธีมสว่างจะสีเพี้ยน smoke test จับให้) สีของกราฟ Chart.js ต้องใช้ `chartTheme()` ห้ามฝัง hex และทุกกราฟต้องใส่ `devicePixelRatio: chartDpr()` (วาดละเอียด 2 เท่า กันตัวอักษรบนกราฟเบลอเมื่อ Windows ตั้งสเกล 125%/150%)
  ขนาดตัวอักษรทั้งแอปควบคุมที่ `css/typography.css` (ตัวแปร `--fs-*` เล็กสุด 14px เมื่อจอ >= 1280px, ต่ำกว่านั้นลดลง 1px) ห้ามใช้ขนาดนอกสเกล (เช่น `text-[9px]`) ถ้าเพิ่มคลาสขนาดใหม่ต้องใส่ใน typography.css ตัวหนังสือบนกราฟต้องใช้ `chartFontSize()` ห้ามฝังเลข px กล่องกราฟสูง 540px (smoke test เช็กให้)
- แก้ JS ต้องระวังตัวแปร `const` ชื่อซ้ำในฟังก์ชันเดียว (ทำให้ทั้งไฟล์โหลดไม่ขึ้น เคยทำให้ Tab Executive ว่างเปล่า) และต้องมีเช็กใน smoke test

## เจ้าของโปรเจกต์ (สำคัญต่อวิธีสื่อสาร)
- เป็น SOC analyst ไม่ใช่โปรแกรมเมอร์ ตอบ **ภาษาไทย** อธิบายสั้น ๆ เข้าใจง่าย บอกทีละขั้น ไม่ใช้ศัพท์เทคนิคเกินจำเป็น
- **ข้อความที่แสดงในหน้าเว็บ/Excel ใช้คำว่า "Ticket" แทน "เคส"** (เจ้าของสั่ง 12 ต.ค. 2026; คำว่าเคสในคอมเมนต์โค้ดไม่ได้แก้) ข้อความใหม่ต้องใช้ Ticket และเว้นวรรคระหว่างคำไทยกับ Ticket
- โควตา Claude Pro จำกัด: ทำทีละงานเล็ก ๆ ไม่ต้องอ่านทั้งโปรเจกต์ถ้าไม่จำเป็น และสรุปผลให้กระชับ
- ใช้ git แล้ว (12 ต.ค. 2026, branch `main`) **มี remote บน GitHub แล้ว (1 ธ.ค. 2026): `origin` = https://github.com/chalita-ka-cyse/soc-validator-app (Private, SHA-1; repo แบบ SHA-256 ใช้กับ repo ในเครื่องไม่ได้)** ติดตั้งผ่าน winget ที่ `%LOCALAPPDATA%\Programs\Git\cmd\git.exe`
  (เทอร์มินัลเก่าอาจยังไม่เจอคำสั่ง `git` ให้เปิดใหม่ หรือเรียกด้วย path เต็ม) ตั้ง user เฉพาะ repo นี้ (`soc-validator-app` / `chalita_ka@dtgo.com`) และ `core.autocrlf=false` (ห้ามเปิด เพราะโปรเจกต์ตั้งใจใช้ CRLF/LF ต่างกันตามไฟล์)
  `.gitignore` กัน `.env`, `*.db`, `backups/`, PDF/CSV/XLSX, `.vscode/` ห้ามใช้ `git add -f` กับไฟล์เหล่านี้
  วิธี commit: รัน `python smoke_test.py` ให้ผ่านก่อน -> `git status` -> `git add -A` -> `git commit -m "ข้อความสั้น ๆ"` (commit เมื่อผู้ใช้สั่งเท่านั้น); ย้อนไฟล์เดียว: `git restore ชื่อไฟล์`
  วิธี push ขึ้น GitHub: `git push` (push เมื่อผู้ใช้สั่งเท่านั้น) ล็อกอินผ่าน Git Credential Manager ของ Windows เก็บไว้แล้ว ถ้าล็อกอินหมดอายุ เทอร์มินัลของ Claude เปิดหน้าต่างล็อกอินไม่ได้ ให้เจ้าของรัน `git push` ใน Terminal ของ VS Code เอง
  โฟลเดอร์ `.git` อยู่ใน OneDrive อาจซิงก์แล้วเสียหายได้ ถ้าเจอปัญหาให้ย้ายโปรเจกต์ไปไว้นอก OneDrive; GitHub สำรองเฉพาะโค้ดที่ push แล้ว **ไม่รวม DB และ `.env`** ต้องสำรองสองอย่างนี้แยกเอง
  โปรเจกต์อยู่ใน OneDrive ของบริษัท ก่อนแก้ครั้งใหญ่ให้เตือนให้ copy โฟลเดอร์สำรอง
- หลังแก้โค้ดทุกครั้งให้รัน `python smoke_test.py` และรายงานผลตามจริง บอกข้อจำกัด (ยังไม่ได้เปิดหน้าเว็บ) และบอกวิธีลองกดในหน้าเว็บ
- ถ้ามีเรื่องที่ตัดสินใจไม่ได้ (เช่น ความหมายของข้อมูล vendor) ให้ถามหรือบอกข้อสันนิษฐานชัดๆ อย่าเดา และอย่าลืมแก้คำที่เคยบอกผิดเมื่อพบว่าผิด
- ชอบให้เสนอทางเลือกพร้อมคำแนะนำก่อนทำงานใหญ่ และให้แสดงสิ่งที่จะเปลี่ยนก่อนแก้

## ลักษณะ PDF รายงานของ vendor (เรียนรู้จากไฟล์จริง)
- ข้อความที่ดึงจาก PDF มีตัวอักษร NUL (`\x00`) แทนวรรณยุกต์ไทยบางตัว และบรรทัดอาจถูกตัดกลางประโยค (เช่น Policy Name ยาว)
- ช่องที่ไม่มีข้อมูลเป็น `—` (em dash) หรือ `{{cnvalue}}` ซึ่ง parser ต้องถือว่า "ไม่มีข้อมูล"
- **PDF ที่ตั้งรหัสผ่านเปิดอ่าน (พบ 27 ต.ค. 2026 กับ DTGO-INC-000545):** อ่านข้อความไม่ได้ (PyMuPDF ล้มด้วย "document closed or encrypted") `ocr_service.extract_text_from_file` (อ่าน .txt/.json ตรงโดยไม่ผ่าน OCR: UTF-8 มี/ไม่มี BOM แล้วลอง cp874) จึงตรวจ `doc.needs_pass` (ลองรหัสว่างก่อน)
  แล้ว raise `PdfPasswordError` -> `/upload-file` ตอบ 400 ข้อความไทย "PDF ไฟล์นี้ถูกป้องกันด้วยรหัสผ่าน..." ให้ปลดรหัสก่อนอัปโหลดใหม่ (เจ้าของยืนยันแล้วว่าปลดรหัสแล้ววิเคราะห์ได้ปกติ) **ตั้งแต่ 3 ธ.ค. 2026 หน้าเว็บ Tab 1 เด้งหน้าต่างถามรหัส (`pdfPwModal` / `askPdfPassword` ใน app.js) ไม่ต้องปลดรหัสเอง:** 400 นี้มี header `X-Pdf-Password: required` -> ส่งใหม่พร้อม `pdf_password` -> ปลดรหัสในหน่วยความจำด้วย `bulk_import._decrypt` (รหัสผิด = 400 header `wrong` ถามใหม่) ไม่บันทึกรหัส/ไม่จด audit **ยังไม่เคยลองในเบราว์เซอร์** PDF ที่ล็อกแค่เจ้าของ (เปิดอ่านได้) อ่านได้ตามปกติ
  error ที่ไม่คาดคิดในขั้นอ่านไฟล์/วิเคราะห์ของ `upload-file` และ `parse-and-validate` พิมพ์ traceback ลงเทอร์มินัลที่รัน `python main.py` และตอบ 500 เป็น JSON (`detail`) หน้าเว็บ (`app.js`) อ่าน error แบบไม่พังแม้ตอบไม่ใช่ JSON (เดิมขึ้น "Unexpected token 'I'")
  **PDF รับได้ไม่เกิน 20 หน้า** (3 พ.ย. 2026 เจ้าของกำหนด, `PDF_MAX_PAGES` ใน ocr_service.py) เกิน = `PdfTooManyPagesError` -> 400 ข้อความไทยให้แบ่งไฟล์ (`bulk_import_pdf.py` ข้ามไฟล์นั้นและจดในรายงาน)
  error ที่บอกผู้ใช้ได้สืบจาก `FileRejectedError` (main.py ดักตัวนี้เป็น 400)
  smoke test แทน `backend.ocr_service` ด้วยตัวปลอม (กันโหลด EasyOCR) ตัวปลอมต้องมี `extract_text_from_file`, `PdfPasswordError` และ `FileRejectedError` ด้วย ไม่งั้น `main.py` import ไม่ผ่าน และมีเช็กกับ OCR ตัวจริงด้วย PDF สังเคราะห์ที่ใส่รหัสผ่าน
- ชื่อไฟล์รูปแบบ `incident-report-DTGO-INC-000001.pdf` และอาจมีฉบับแก้ไข `...-v2.pdf` (ใช้ฉบับ v ล่าสุด)
- โฟลเดอร์ `datafortest/` ถูกลบแล้ว (12 ต.ค. 2026 เจ้าของสั่ง ไม่ได้ใช้) ถ้าจะทดสอบนำเข้า PDF ให้ใช้ `bulk_import_pdf.py --folder PATH --dry-run` กับโฟลเดอร์นอกโปรเจกต์ (ห้ามอ่านเนื้อหา PDF จริง)
- เคสตัวอย่างที่เป็นบทเรียน: DTGO-INC-000001 = TP (brute force จาก IP ภายนอก), 000002 = Remote logon เข้า Domain Controller
  โดยบัญชี non-admin (ระบบตัดสิน FP แต่ vendor บอกผลกระทบรุนแรง จึงต้องให้คนตัดสิน), 000003 = รีเซ็ตรหัสผ่านโดยบัญชี agent ของ cloud
- **ไฟล์ Export ตารางจากระบบ vendor** (PDF ตาราง ใน Downloads): มี 2 แบบ คือ (ก) `INC No. | Priority | Status | SLA(นาที)` (ข) `INC No. | Incident Name`
  ใช้เติมค่าที่ PDF รายเคสขาด: Priority -> `vendor_severity`, Status: `In Progress` = pending, `False Positive` / `Closed` = closed, Incident Name -> `policy_name`
  INC ที่ยังไม่มีใน DB ข้าม รหัสที่ปรากฏซ้ำด้วยชื่อต่างกัน (เช่น 000470, 000469) = กำกวม ต้องถามก่อน
  ทำผ่านสคริปต์ชั่วคราว (อ่าน PDF ด้วย PyMuPDF, dry-run ก่อน, แก้ผ่าน `update_incident_details`) ยังไม่ได้ทำเป็นเครื่องมือถาวรในโปรเจกต์ ถ้า vendor ส่งมาอีกให้ขอเจ้าของว่าจะทำเป็นเครื่องมือไหม

## สถานะปัจจุบัน
- `python smoke_test.py` ผ่านทั้งหมด 403 ข้อ (ข้อจำกัดของเทสดูหัวข้อ Stack)
- **ที่เก็บ DB จริงย้ายแล้ว (9 ต.ค. 2026): `C:\SOC-Validator\data\vendor_incidents.db`** ตั้งผ่าน `SOC_DB_PATH` ใน `.env` (สำรองอัตโนมัติรายวันที่ `C:\SOC-Validator\data\backups\`)
  (12 ต.ค. 2026 เจ้าของสั่งลบสำเนา `vendor_incidents.OLD_use_local_copy.db` และ `backups\vendor_incidents_20261009.db` ในโฟลเดอร์โปรเจกต์แล้ว; โฟลเดอร์ `backups` ในโปรเจกต์ว่างเปล่า ถ้ามีไฟล์ใหม่โผล่ที่นี่แปลว่าลืมตั้ง `SOC_DB_PATH`)
  ไฟล์สำรองเก่า `vendor_incidents.backup_before_policy_names_...db` เจ้าของสั่งลบแล้ว (12 ต.ค. 2026) ตอนนี้โฟลเดอร์โปรเจกต์ไม่มีไฟล์ .db ของข้อมูลจริงเหลือ
  ถ้าจะรันสคริปต์ที่แตะ DB ต้องรันจากโฟลเดอร์โปรเจกต์ เพื่อให้อ่าน `.env` เจอ
- **DB จริงมีข้อมูลแล้ว** (นำเข้าเมื่อ 5-6 ต.ค. 2026 ตอนนั้น 262 เคส จาก PDF โฟลเดอร์ Sep 224 ไฟล์ + Oct 38 ไฟล์ ใช้เวลา ~2.5 ชม. + ~18 นาที ทำทีละ 2 ไฟล์) เติม Vendor Severity / สถานะ / SLA vendor / ชื่อเหตุการณ์จากไฟล์ Export แล้ว
  **สรุปตัวเลขจริง ณ 19 ต.ค. 2026 (นับรวมอย่างเดียว ไม่ดูแถวดิบ): 529 Ticket** (วันที่เหตุการณ์ 14 ก.ย. - 19 ต.ค. 2026) Verdict สุดท้าย FP 517 / TP 12, Internal Severity Low 521 / Medium 8 (ไม่มี High/Critical เพราะยังไม่มีใครยืนยันผลกระทบ, `service_impact` ตั้งแล้ว 3 Ticket, Override 16 Ticket),
  Vendor Severity Low 468 / Medium 60 / High 1, สถานะ closed 527 / in_progress 2, ติดธง `needs_review` 271 (51%), ชื่อเครื่องเป็น UNKNOWN/N/A 126, `intel_status` ส่วนใหญ่ `no_public_ip` (520) มี IP สาธารณะที่ตรวจได้ 9 Ticket,
  MITRE เป็น `N/A` 197 Ticket, `ai_status` = ok 331 / **skipped 197** / fallback 1, ปิดแล้วแต่ไม่มีเวลารับทราบ 197 Ticket (ตรงกับกลุ่มที่ปิดจากไฟล์ Export ของ vendor), ไฟล์สำรองรายวันที่ `C:\SOC-Validator\data\backups\` 8 ไฟล์ (รวมที่สำรองก่อนนำเข้า)
  **กลุ่ม `ai_status='skipped'` 197 Ticket (เจ้าของยืนยัน 19 ต.ค. 2026):** คือ Ticket ที่ vendor ไม่มีอีเมลแจ้งเตือน จึงทำไฟล์ Excel ส่งมาให้ และนำเข้าด้วยสคริปต์ชั่วคราวแบบ bulk (ไม่มี log ดิบ ไม่ใช้ AI/Threat Intel จึง MITRE เป็น N/A และไม่มีเวลารับทราบ/ปิด)
  ค่า `ai_status`: ok = AI วิเคราะห์สำเร็จ / fallback = ลองครบทุกโมเดลแล้วล้ม ใช้ข้อความสำรอง / **skipped = ไม่ได้เรียก AI** (ตั้งโดยโค้ดเมื่อไม่มี `OPENROUTER_API_KEY` ใน `.env` ข้ามทันที ไม่ยิงคำขอ และติดธง `needs_review` เหตุผล "ข้ามการเรียก AI ..." หรือตั้งโดยสคริปต์ชั่วคราวของกลุ่ม Excel)
  ข้อความเหตุผลที่ติดธงของกลุ่ม Excel คือ "นำเข้าจาก Excel ของ vendor: ไม่มี log ดิบ ไม่ได้ใช้ AI/Threat Intel" ตัวกรอง "รอตรวจสอบ: นำเข้าจาก Excel" ใน History จับจากข้อความนี้ ถ้าเปลี่ยนข้อความต้องแก้ `reviewKindOf` ใน history.js ด้วย
  ถ้านำเข้า Excel อีกให้ใช้ค่า `skipped` และข้อความเหตุผลเดิม และอย่าให้ `--force` นำเข้าซ้ำจาก PDF ทับ Ticket กลุ่มนี้ (ไม่มี PDF ต้นฉบับ)
  vendor ส่งข้อมูลผิด (parser ฝั่ง vendor) จะแก้ให้ถึงสิ้นเดือน ต.ค. 2026 -> **นำเข้าซ้ำด้วย `--force` หลังนั้น** (ฟิลด์ที่ Analyst แก้ สถานะ ทีม Override ไม่ถูกทับ)
  ตัวเลข Executive Report ของ ก.ย./ต.ค. ยังเชื่อถือไม่ได้เต็มที่จนกว่าจะนำเข้าซ้ำ (เดิมระบุว่า vendor ยังไม่ส่งเคสอีกราว 200 เคส ซึ่งตรงกับกลุ่ม Excel 197 Ticket ข้างบนที่นำเข้ามาแล้ว)
- IP Quick Check ยังไม่เคยลองยิง AbuseIPDB จริงผ่านหน้าเว็บ (เทสใช้ตัวจำลอง) ต้องมี `ABUSEIPDB_API_KEY` ใน `.env`
- ธีมสี: ออกแบบพาเลตต์จริงแล้วใน `css/theme.css` (Dark = กรมท่าเข้มปรับให้อ่านสบาย, Light = ฟ้าเทาอ่อน + กล่องขาว + ป้ายพาสเทลสด) แทนวิธีกลับสีเดิม
  ธีม Light ปรับตามที่เจ้าของขอ (เจ้าของยืนยันว่า Dark อ่านง่ายขึ้นแล้ว): **การ์ดพื้นขาวล้วน** (ไม่ใส่พื้นสีอ่อน) กรอบสีสด ตัวหนังสือสีสด
  (ตัวใหญ่ใช้เฉด 600 / ตัวเล็กใช้เฉดสดที่ยังอ่านชัดบนขาว >= 4.5:1 สีเหลืองตัวเล็กจะเข้มกว่าสีอื่นเพราะเหลืองสว่างกว่านี้อ่านไม่ชัด)
  smoke test เช็กว่าทุกคลาสสีมีกฎในธีม, คอนทราสต์ตัวหนังสือ >= 4.5:1 ทั้งสองธีม, ตัวใหญ่สีสด >= 3:1, ตัวเล็กสีสด >= 4.5:1 บนขาว แต่ **ยังไม่ได้ดูหน้าตาจริงทุกจุด** (เทสดูสีในเบราว์เซอร์ไม่ได้) เจ้าของต้องช่วยดูแล้วบอกจุดที่ต้องปรับ
- `backend/seed_data.py` และ `backend/clear_db.py` ยังไม่เคยถูกทดสอบอย่างเป็นระบบ (`clear_db` เคยใช้จริงครั้งเดียวหลังสำรอง DB)

## งานที่ทำไปแล้ว
`service_impact` + Override, คำนวณ severity ใหม่ตอน Override (วิเคราะห์ซ้ำไม่ทับ), ธง `needs_review` + `review_reasons`, `intel_status` / `ai_status` / `time_source`,
parser กรองค่า placeholder, AI retry, bulk import (เวอร์ชันล่าสุดของ `-v2`, ข้ามเคสที่มีแล้ว, CSV รายงาน), escapeHtml, DB path ตรึง,
OCR รูป (โมเดลอังกฤษ + ขยายภาพ + parser ตัดช่อง + ดึงเวลา `15.11.44` + ธงตรวจซ้ำ), รูปแบบเวลาแสดงผล `28 Aug 2026, 03:11:44 PM`,
สถานะเคส/ทีม/เวลา + ตั้งทีละหลายเคส, แก้รายละเอียดเคส (ป้องกันการทับ + เก็บค่าเดิม), ค้นหา/กรองสถานะ/ชื่อเหตุการณ์/มุมมอง Severity ใน History, Export Excel,
Tab Executive (เลือกเดือน, Top 5, ข้อความรายเดือน, คลิกไปดูเคส), Dashboard แก้ Summary/การ์ดได้ตามช่วงวันที่, IP Quick Check (ย้ายจากสคริปต์ `check ip.py`),
ธีม Dark/Light (พาเลตต์จริงใน `css/theme.css` + สีกราฟตามธีม), ปุ่ม Clear ล้างครบ, smoke test ครอบคลุมกว้าง,
ตรวจโปรเจกต์ทั้งหมดและแก้ความปลอดภัยเบื้องต้น (9 ต.ค. 2026): หน้าเว็บเรียก API ด้วย path `/api/v1` (ไม่ฝัง `localhost`) และ **ปิด CORS** แล้ว
(เดิมเปิด `*` ทำให้เว็บอื่นในเบราว์เซอร์อ่านข้อมูลเคสได้ อย่าเปิดกลับ), `save_incident` ส่ง error ต่อ (`/parse-and-validate` ตอบ 500 ถ้าบันทึกไม่สำเร็จ),
เพิ่ม `requirements.txt`, ลบ `config.py` (ไม่มีใครใช้) และ import `pypdf` ที่ไม่ใช้, ติดตั้ง Node.js,
**ระบบล็อกอิน (21 ต.ค. 2026):** role Admin/Manager/Analyst/Viewer + `ROLE_PERMS`, ตรวจสิทธิ์ทุก endpoint, จัดการบัญชี, เปลี่ยน/รีเซ็ตรหัสผ่าน (รหัสชั่วคราว บังคับเปลี่ยน), ล็อกบัญชีเมื่อใส่รหัสผิด, session หมดอายุเมื่อไม่ใช้งาน,
Audit Log, `create_admin.py`, ตรวจ Origin กัน CSRF, ตั้ง host/port/cookie Secure ผ่าน `.env` เตรียมขึ้น server, smoke test เพิ่มเป็น 249 ข้อ (ปัจจุบัน 277);
**2FA Google Authenticator (29 ต.ค. 2026):** ล็อกอิน 2 ขั้น, ตั้งค่า+รหัสสำรอง, Admin รีเซ็ต 2FA, `create_admin.py --reset-2fa`, เทส 277 ข้อ (ปัจจุบัน 290);
แก้เมนูผู้ใช้ถูกกล่องกระจกของเนื้อหาทับ (หัวเว็บ `.glass-shell` ใน theme.css ต้องมี `z-index: 40` เพราะ backdrop-filter ทำให้แต่ละกล่องเป็นชั้นของตัวเอง ห้ามเอาออก)

## งานค้าง (เรียงตามความสำคัญ ยังไม่ได้ตัดสินใจทำ)
0. ให้ vendor ยืนยันคำอธิบายเหตุการณ์ 10 รายการที่ติดป้าย "คาดการณ์" (ไม่มีใน Rule Set: ESET x2, Multiple Lockouts, Multiple Accounts Locked Out, Scheduled Task with Password Content,
   MS Exchange UM, User Account Deleted, Brute Force Attempt, Spike in number of password resets, Activity towards a rare hostname) และเมื่อ vendor ส่ง Rule Set ฉบับใหม่ให้ปรับ `policy_descriptions_th.json`
1. SLA จริงและ MTTR จากเวลารับทราบ->ปิดงาน (เคสที่ปิดจาก vendor ยังไม่มีเวลา ต้องกรอกหรือข้ามเคสพวกนั้น) และกฎระเบียบ "Medium แก้ไม่ได้ใน 24 ชม. ให้ยกเป็น High" (SLA นับตั้งแต่รับทราบ)
   + ต้องถาม vendor ว่าคอลัมน์ SLA ใน Export หมายถึงอะไร แล้วค่อยทำการ์ด SLA ใน Executive
2. (เสร็จแล้ว 12 ต.ค. 2026: ป้าย FP ใน Tab 1 เป็นสีเหลือง "รอตรวจสอบ" เมื่อติดธง `needs_review` ยังไม่ได้ดูหน้าตาจริงในเบราว์เซอร์; และ FP ที่ vendor ประเมิน Medium/High/Critical ติดธงทั้งหมด เดิมเฉพาะ High/Critical)
2.5 (ปิดแล้ว 12 ต.ค. 2026: เจ้าของตรวจ policy ที่ตกเป็น FP ทั้งหมดใน DB จริงแล้ว ยืนยันว่าเป็น False Positive จริง **ไม่ต้องเพิ่ม keyword** `VERDICT_POLICY_KEYWORDS` คงเดิม)
   หมายเหตุ: ระบบตัดสิน TP เฉพาะชื่อ policy ที่ตรง keyword ที่เหลือเป็น FP โดยปริยาย (fail-open) ถ้า vendor เพิ่ม policy ใหม่ ควรตรวจชื่อ policy ใหม่เป็นครั้งคราว
   **30 พ.ย. 2026 เจ้าของอนุมัติเพิ่ม keyword ตาม MITRE ATT&CK** (ตรวจชื่อ policy ทั้ง 47 ชื่อใน DB): ชุด ก (พบจริง) password spraying, mimikatz, hash passing, unpac-the-hash, cobalt strike, cryptocurrency mining, log clearing, pre-authentication, unified messaging, threat detected and not remediated
   + ชุด ข (กันไว้ ยังไม่พบ) lsass, dcsync, ntds, golden ticket, kerberoast, as-rep, pass the hash, ransomware, web shell; **ไม่ใส่โดยตั้งใจ:** privesc (NoFilter PrivEsc 11 Ticket ยืนยันเป็น FP), lolbin, กลุ่มบัญชี/สิทธิ์ (smoke test เช็กทั้งสองฝั่ง)
   Ticket เดิมยังใช้ผลเก่า ถ้านำเข้าซ้ำ `--force` จะเปลี่ยน FP->TP ราว 60 Ticket (ส่วนใหญ่ Password spraying 44) ที่ไม่มี Override ให้รัน `--dry-run` ก่อน
3. (เสร็จแล้ว 9 ต.ค. 2026: ติดธงเมื่อ FP แต่ log กล่าวถึง Domain Controller)
4. Parser: กรองค่าที่เป็นชื่อช่องหลุดเป็น hostname/user (เช่น "Device Hostname", "Violator ID", "Process", "Sourceusername") อัตโนมัติ
   (แก้แล้ว 19 ต.ค. 2026: `looks_like_label()` ใน `log_parser.py` ไม่สนตัวพิมพ์/ช่องว่าง/ขีดล่าง และเพิ่ม "process" ใน `JUNK_VALUES`; ชื่อเครื่องจริงที่มีขีด/จุด/ตัวเลขไม่ถูกจับ มีเช็กใน smoke test
   **แต่ Ticket เดิมใน DB ยังไม่เปลี่ยน** (ปัจจุบันชื่อเครื่อง UNKNOWN/N/A 126 จาก 529) ต้องนำเข้า PDF ซ้ำด้วย `--force` หลังสิ้นเดือน ต.ค. (รัน `--dry-run` ก่อนเสมอ; กลุ่ม Excel 197 Ticket ไม่มี PDF จึงไม่ถูกกระทบ))
5. Threat Intel ของการวิเคราะห์เคส: cache IP ซ้ำข้ามไฟล์ (4 พ.ย. 2026 ทำแล้ว: ตรวจทุก IP สาธารณะในเคส ไม่ตัดที่ 5, VirusTotal หมุนใช้ทุก key ใน `VIRUSTOTAL_API_KEYS` (คั่นด้วย comma) key ที่โดน 429/401/403 ข้ามไป key ถัดไป, ผลแยกทีละ IP เก็บในคอลัมน์ `ip_intel_details` (JSON) แสดง 1 IP ต่อบรรทัดในรายงาน Tab 1 และหน้ารายละเอียด Ticket, Ticket เก่าไม่มีค่านี้แสดงค่าสูงสุดแบบเดิม; 23 พ.ย. 2026 AbuseIPDB หมุนใช้ทุก key ใน `ABUSEIPDB_API_KEYS` แบบเดียวกัน ทั้งวิเคราะห์ Ticket และ IP Quick Check ผ่าน `threat_intel.abuse_get` โควตาที่ IP Quick Check แสดง = ผลรวมของ key ที่รู้ค่าวันนี้ (UTC) จำในหน่วยความจำ รีสตาร์ตแอปแล้วนับใหม่;
   **24 พ.ย. 2026 พัก key ที่หมด** (`_key_block` ใน threat_intel.py): key ที่หมด/ใช้ไม่ได้ไม่ถูกส่งคำขออีกจนครบเวลา ใช้ key ที่เหลือต่อ ทุก key พัก = คืน 429 ทันทีไม่ยิง API (`_AllKeysBlocked`)
   AbuseIPDB 429 พักตาม `Retry-After` (ไม่มี = ถึงเที่ยงคืน UTC), เหลือ 0 พักทันที; VirusTotal 429 แยกรายนาที/รายวันไม่ได้ จึงพัก `VT_COOLDOWN_SECONDS`=60 ก่อน ถ้ายัง 429 หลังพักครบติดกัน `VT_DAILY_STRIKES`=3 ครั้ง = พักถึงเที่ยงคืน UTC (07:00 ไทย),
   ใช้ครบ `VIRUSTOTAL_DAILY_LIMIT` (ค่าใน .env ได้ ค่าเริ่มต้น 500, 0 = ไม่จำกัด สำหรับ key เสียเงิน) พักทันที, ทุก key พักแค่รายนาทีรอแล้วลองใหม่ 1 รอบ (ไม่เกิน 65 วิ); 401/403 พักถึงเที่ยงคืน UTC; สถานะอยู่ในหน่วยความจำ รีสตาร์ตแล้วเริ่มใหม่; `key_pool_status()` บอกจำนวน key ใช้ได้/พัก (ไม่คืนค่า key)) ตอนนี้ `.env` มี key อย่างละ 1 ตัว ถ้าจะหมุนจริงต้องเติม key (ควรเป็นบัญชีที่บริษัทใช้ได้ถูกต้อง ไม่ใช่สมัครหลายบัญชีฟรีเลี่ยงโควตา)
6. OCR: มี fallback สำหรับ PDF ภาพสแกนในโค้ด (ภาพ 200 DPI, โมเดลไทย+อังกฤษ) ทดสอบกับ PDF สแกนจำลองแล้วว่ายังทำงาน แต่ยังไม่เคยทดสอบกับ PDF สแกนจริงของ vendor (PDF ตัวอักษรปกติจะข้ามหน้าที่ตัวอักษรน้อย เพราะ OCR ช้า 15-40 วิ/ไฟล์ และทดสอบแล้วผลวิเคราะห์ไม่เปลี่ยน ค่าที่ OCR_SKIP_IF_DIGITAL_CHARS ใน ocr_service.py), ยังไม่เก็บ `ocr_confidence`, จุดใน hostname จากรูปหาย
7. Analyst override rate และตาราง vendor vs internal แบบสรุป (ตอนนี้มีมุมมองเปรียบเทียบใน History แล้ว)
8. audit trail: (ทำบางส่วนแล้ว 21 ต.ค. 2026: มี login + `audit_log` จดว่าใครทำอะไรเมื่อไร) ที่ยังเหลือ: ยังไม่มี `verdict_history` (ค่า Verdict เก่าก่อน Override ถูกเก็บแค่ `severity_before_override`) และยังไม่มีคอลัมน์ผู้แก้ทั่วไปในตาราง `vendor_incidents` (มีแค่ `reviewed_by` ของการปลดธง)
9. (ปิด reload เมื่อรันแบบ frozen แล้ว แต่ยังไม่เคย build .exe จริง) ถ้า build ต้องรวม openpyxl, `backend/policy_descriptions_th.json`, โมเดล EasyOCR (โหลดเมื่อใช้งานครั้งแรก ต้องมีเน็ตหรือรวมไฟล์โมเดลไปด้วย)
9.5 ผลตรวจโปรเจกต์ที่ยังไม่ได้แก้ (9 ต.ค. 2026): (ก) log ดิบถูกส่งไป OpenRouter/DeepSeek ทั้งก้อน (ฝ่ายความปลอดภัยของบริษัทอนุมัติแล้ว เจ้าของยืนยัน 9 ต.ค. 2026 ไม่ต้องเปลี่ยน; 14 ต.ค. 2026 เจ้าของยืนยันว่าการอนุมัติครอบคลุมทุกโมเดลบน OpenRouter เลือกโมเดลที่ถูกและประหยัดงบได้ เช่น Gemini สำรอง) แต่ยังเหลือ prompt injection จาก log
    (นำเข้าซ้ำ `--force` ให้รอหลังสิ้นเดือน ต.ค. 2026 ตามเดิม; ไฟล์ DB สำรองเก่า `backup_before_policy_names` ถูกลบแล้ว 12 ต.ค. 2026 ตามคำสั่งเจ้าของ จึงไม่มีสำเนาข้อมูลก่อนเปลี่ยนชื่อ policy อีก)
    (ข) (แก้แล้ว 9 ต.ค. 2026: กฎ Verdict ค้นเฉพาะชื่อ policy และ IP อย่างเดียวติดธงแทน) ที่ยังเหลือ: เกณฑ์ AbuseIPDB `total_reports >= 5` ไม่ดูคะแนน/อายุ ใช้แค่ติดธง (ส่วน TP ใช้คะแนน AbuseIPDB >= 75% อย่างเดียว ไม่ใช้ VirusTotal)
    (ค) (ย้าย DB ออกนอก OneDrive + WAL + สำรองอัตโนมัติ เสร็จแล้ว 9 ต.ค. 2026) ที่ยังเหลือ: `.env` ยังอยู่ใน OneDrive (เจ้าของสั่ง 12 ต.ค. 2026 ว่ายังไม่ต้องย้าย),
    ไฟล์สำรองรายวันอยู่ดิสก์เดียวกับ DB (ควรคัดลอกไปที่อื่นเป็นครั้งคราว), และป้องกัน prompt injection ทำแล้ว (system/user แยก + ล้างข้อความ + ตรวจคำตอบ AI/MITRE)
    (ง) (EasyOCR lazy load แล้ว; History แยก 3 ไฟล์ + API compact/แบ่งช่วงแล้ว แต่ตารางประวัติยังกรอง/ค้นหาฝั่งหน้าเว็บจากข้อมูลทั้งหมด ยังไม่ได้ย้ายไปกรองฝั่งเซิร์ฟเวอร์; **เกณฑ์ที่ตกลงกับเจ้าของ 4 พ.ย. 2026: ทำเมื่อ Ticket เกินราว 2,000 หรือเปิดแท็บเริ่มช้า** ยังไม่ทำตอนนี้เพราะ (1) Dashboard (`charts.js`) และ Executive (`executive.js`) ก็ดึง `/incidents?compact=1` ทั้งหมดเพื่อนับ/ทำกราฟ ถ้าทำต้องย้ายการนับไปฝั่งเซิร์ฟเวอร์พร้อมกัน ทำแค่ History ไม่แก้ปัญหา (2) ตัวกรองของ History (ค้นหา วันที่ มุมมอง Severity สถานะ ชื่อเหตุการณ์ ธงรอตรวจสอบ 4 ประเภทจาก `reviewKindOf`) + ติ๊กหลาย Ticket + Export + คลิกจากกราฟ ต้องย้ายไป SQL ให้ผลตรงเดิมทุกตัว เทสรัน JS ไม่ได้จึงเสี่ยงผลไม่ตรง) อัปโหลดไม่จำกัดขนาด/ชนิดไฟล์, ใช้ CDN (Tailwind/Chart.js) ต้องมีอินเทอร์เน็ต, ยังไม่มี pytest ทดสอบ parser
9.6 ผลตรวจโปรเจกต์ครั้งที่ 2 (19 ต.ค. 2026) ที่ยังไม่ได้แก้ (เรียงตามความสำคัญ):
    (ก) (แก้แล้ว 19 ต.ค. 2026: History กรองธงรอตรวจสอบแยกประเภทได้) ธง `needs_review` 271 จาก 529 Ticket (51%) แต่ส่วนใหญ่คือกลุ่ม Excel (189) และข้อมูลไม่ครบ (68) ส่วนที่เป็นความเสี่ยงจริงมีแค่ 14 Ticket ควรดูกลุ่ม "ความเสี่ยง" ก่อน
    (ข) AI: (แก้แล้ว 19 ต.ค. 2026: ไม่มี `OPENROUTER_API_KEY` = ข้ามทันที ตั้ง `ai_status='skipped'`) ที่ยังเหลือ: key มีแต่ผิด/หมดอายุ/provider ล่ม ยังลองครบ 4 ครั้ง กรณีเลวร้ายสุด (แต่ละครั้งรอ timeout 90 วิ x 4 + รอระหว่างครั้ง ~15 วิ) หนึ่งคำขอวิเคราะห์ค้างได้ราว 6 นาที (ควรลด timeout ถ้าพบว่าช้าจริง)
    (ค) MITRE ที่เดาจากคำใน policy (ใช้เมื่อ vendor ไม่ใส่ช่อง MITRE) หยาบ เพราะจับด้วย substring เช่น "disable" -> T1218, "cmd"/"script"/"execution" -> T1059, "password reset" -> T1110 ควรตรวจก่อนนำตัวเลข MITRE ไปรายงาน
    (ง) CDN: (Chart.js ล็อกเวอร์ชัน + SRI แล้ว 3 พ.ย. 2026; html2pdf ถอดออกแล้ว) ที่ยังเหลือ: Tailwind CDN ไม่ล็อกเวอร์ชันและทำ SRI ไม่ได้ (ต้องเปลี่ยนเป็นไฟล์ CSS ที่ build เก็บในโปรเจกต์) และยังไม่มี header CSP; ทั้งหมดรวม Google Fonts ต้องมีอินเทอร์เน็ต (smoke test แสดง ℹ️ ให้; server ออกอินเทอร์เน็ตได้ เจ้าของยืนยัน 4 พ.ย. 2026 จึงไม่ต้องทำโหมดออฟไลน์ เหตุผลที่เหลือของการ build Tailwind คือ SRI/CSP เท่านั้น)
    (จ) (เสร็จแล้ว) `upload-file`: จำกัดชนิดไฟล์ 30 ต.ค. 2026, คนไม่ล็อกอิน 1 MB 3 พ.ย. 2026, ตรวจเนื้อไฟล์จริง + เพดาน 30 MB ทุกคน 4 พ.ย. 2026
    (ฉ) (แก้แล้ว 4 พ.ย. 2026: ทุกฟังก์ชันใน `db_manager.py` ปิดการเชื่อมต่อใน `finally` แล้ว เดิมขาด 2 จุดคือ `init_db` และ `get_incident_by_id`; smoke test เช็กด้วย ast) ที่ยังเหลือ: endpoint เป็น `async` แต่เรียก SQLite แบบ blocking
    (ช) `edited_fields` มี 271 Ticket น่าจะมาจากการเติมค่าจากไฟล์ Export ผ่าน `update_incident_details` ไม่ใช่ Analyst แก้เอง จึงแยกไม่ได้ว่าใครแก้ (เกี่ยวกับข้อ 8 audit trail)
10. (เสร็จแล้ว: ติดตั้ง Node.js แล้ว) ถ้าต้องการตรวจหน้าเว็บจริงอัตโนมัติ ให้พิจารณา Playwright
11. เบ็ดเตล็ด: ตัวนับตัวอักษรช่อง Paste Log (`charCount`) ไม่มีใน HTML แล้ว, การ์ด ROI "ประหยัดเวลา" ใช้ค่าสมมติ 15 นาที/เคส ตายตัวในโค้ด (ควรเป็นค่าที่ตั้งได้),
    IP Quick Check ส่งออกเป็น CSV (ยังไม่ใช่ .xlsx), ปรับสีธีมตามที่เจ้าของเห็นหน้าตาจริง (แก้ที่ตัวแปรใน `css/theme.css` ที่เดียว)
