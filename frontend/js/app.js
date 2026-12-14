// ==========================================
// 🚀 APP LOGIC & API CALLS (js/app.js)
// ==========================================

// กดปุ่มวิเคราะห์: ส่ง log (ข้อความหรือไฟล์) ไปเซิร์ฟเวอร์ แล้วแสดงผลลัพธ์ในหน้า Analyzer
async function processValidation() {
    const rawLog = document.getElementById('rawLogInput')?.value.trim();
    const customIncId = document.getElementById('customIncId')?.value.trim();
    const vendorNotify = document.getElementById('customVendorNotify')?.value.trim() || '';   // เวลาแจ้งของ vendor (ไม่บังคับ) เซิร์ฟเวอร์ตรวจรูปแบบก่อนเรียก AI
    
    // ตรวจสอบว่ามีไฟล์ที่เลือกไว้ หรือมีข้อความใน Textarea
    const hasFile = window.selectedFile !== null && window.selectedFile !== undefined;
    const hasText = rawLog && rawLog.length > 0;

    if (!hasFile && !hasText) {
        alert(T('กรุณากรอก Raw Log หรืออัปโหลดไฟล์ก่อนทำการวิเคราะห์ครับ', 'Please paste a Raw Log or upload a file before analyzing.'));
        return;
    }

    // ซ่อนหน้าว่าง แล้วเปิด Loading
    document.getElementById('emptyState')?.classList.add('hidden');
    document.getElementById('reportBox')?.classList.add('hidden');
    document.getElementById('actionFooter')?.classList.add('hidden');
    document.getElementById('loadingState')?.classList.remove('hidden');

    // ล้าง AI Verdict Status ของเคสก่อนหน้า (กลับเป็น Awaiting Log) ระหว่างรอผลของเคสใหม่
    updateVerdictBadges(null);

    try {
        let response;

        // 1. กรณีมีการเลือกไฟล์ (PDF, PNG, JPG, TXT)
        if (hasFile && (window.currentTab === 'file' || !hasText)) {
            // PDF มีรหัสผ่าน: เซิร์ฟเวอร์ตอบ 400 + header X-Pdf-Password (required / wrong) -> เด้งหน้าต่างถามรหัสแล้วส่งใหม่
            // รหัสเก็บในตัวแปรของรอบนี้เท่านั้น ไม่จำไว้ใช้รอบหน้า
            let pdfPassword = '';
            while (true) {
                const formData = new FormData();
                formData.append('file', window.selectedFile);
                // 🎯 แนบ Incident ID ที่พิมพ์ในช่อง (ถ้ามี)
                if (customIncId && customIncId !== '') {
                    formData.append('manual_incident_id', customIncId);
                }
                if (vendorNotify) formData.append('vendor_notify', vendorNotify);
                if (pdfPassword) formData.append('pdf_password', pdfPassword);

                response = await fetch(`${CONFIG.API_BASE_URL}/upload-file`, {
                    method: 'POST',
                    body: formData
                });
                const pwState = response.status === 400 ? response.headers.get('X-Pdf-Password') : null;
                if (!pwState) break;
                pdfPassword = await askPdfPassword(window.selectedFile.name, pwState === 'wrong');
                if (!pdfPassword) {   // กด Cancel: กลับหน้าว่าง ไม่แจ้ง error
                    document.getElementById('loadingState')?.classList.add('hidden');
                    document.getElementById('emptyState')?.classList.remove('hidden');
                    return;
                }
            }
        }
        // 2. กรณีเป็นการวาง Raw Log ใน Textarea
        else {
            response = await fetch(`${CONFIG.API_BASE_URL}/parse-and-validate`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    raw_log: rawLog, 
                    manual_incident_id: customIncId || null,
                    vendor_notify: vendorNotify || null
                })
            });
        }

        if (!response.ok) {
            // เซิร์ฟเวอร์ล้มแบบไม่คาดคิดจะตอบเป็นข้อความธรรมดา (ไม่ใช่ JSON) ต้องอ่านแบบไม่พังเพื่อให้เห็นข้อความที่เป็นประโยชน์
            let errMsg = '';
            try {
                const errorData = await response.json();
                errMsg = typeof errorData.detail === 'string' ? errorData.detail : '';
            } catch (_) { /* ตัวตอบไม่ใช่ JSON */ }
            throw new Error(errMsg || `${T('เซิร์ฟเวอร์ตอบผิดพลาด', 'Server error')} (HTTP ${response.status}) ${T('ดูรายละเอียดในหน้าต่างเทอร์มินัลที่รัน python main.py', 'see details in the server log')}`);
        }

        const data = await response.json();
        
        // Render ผลลัพธ์
        renderReport(data);

    } catch (err) {
        alert('Error: ' + err.message);
        document.getElementById('loadingState')?.classList.add('hidden');
        document.getElementById('emptyState')?.classList.remove('hidden');
    }
}

// หน้าต่างถามรหัสผ่าน PDF (pdfPwModal) คืนค่าเป็น Promise: รหัสที่พิมพ์ หรือ null ถ้ากด Cancel
let pdfPwResolve = null;
function askPdfPassword(fileName, wrong) {
    const modal = document.getElementById('pdfPwModal');
    const input = document.getElementById('pdfPwInput');
    if (!modal || !input) return Promise.resolve(null);
    document.getElementById('pdfPwFile').textContent = fileName || '';
    document.getElementById('pdfPwError').textContent = wrong ? T('รหัสผ่านไม่ถูกต้อง ลองใหม่อีกครั้ง', 'Wrong password, try again') : '';
    input.value = '';
    modal.classList.remove('hidden');
    setTimeout(() => input.focus(), 0);
    return new Promise(resolve => { pdfPwResolve = resolve; });
}

function closePdfPassword(value) {
    document.getElementById('pdfPwModal')?.classList.add('hidden');
    const input = document.getElementById('pdfPwInput');
    if (input) input.value = '';
    const resolve = pdfPwResolve;
    pdfPwResolve = null;
    if (resolve) resolve(value ? value : null);
}

// ปุ่ม Clear: ใช้ resetAllInputs() (ui.js) ล้างครบทุกอย่าง ทั้งช่อง Incident ID / ข้อความ / ไฟล์ที่เลือก (selectedFile)
// / รายงานผล / AI Verdict Status (เดิมไม่ล้าง selectedFile ทำให้กด Validate ต่อแล้วส่งไฟล์เดิมซ้ำ และไม่ซ่อนรายงาน)
function clearAllInputs() {
    resetAllInputs();
}

// โหลด Preset ตัวอย่างสำหรับทดสอบ
function loadPreset(type) {
    if (typeof switchTab === 'function') switchTab('text');
    window.selectedFile = null;
    
    const nameDisplay = document.getElementById('fileNameDisplay');
    if (nameDisplay) nameDisplay.classList.add('hidden');

    const input = document.getElementById('rawLogInput');
    if (input) {
        if (type === 'tp') {
            input.value = `accountname = THIPPAYANATE_KL , destinationprocessname = vssadmin.exe , policyname = Use of credential dumpers , criticality = Medium`;
        } else {
            input.value = `Incident ID: DTGO-INC-000267\nPolicyname: User Account Disabled\nSeverity: Low`;
        }
    }
    if (typeof updateCharCount === 'function') updateCharCount();
}