// ================================================
// 🎨 UI & REPORT MANAGEMENT (frontend/js/ui.js)
// ================================================

// ฟังก์ชันสลับไฟปุ่ม Status Indicator (True Positive / False Positive)
function updateVerdictBadges(verdict, needsReview) {
    const badgeTP = document.getElementById('badgeTP');
    const badgeFP = document.getElementById('badgeFP');
    const badgeStateText = document.getElementById('badgeStateText');

    if (!badgeTP || !badgeFP) return;

    if (verdict === 'True Positive') {
        badgeTP.className = "vcard vcard-tp";
        badgeTP.querySelector('div').className = "text-sm font-bold text-red-400 flex items-center gap-1.5";
        badgeTP.querySelector('span').className = "w-2 h-2 rounded-full bg-red-500 animate-pulse";

        badgeFP.className = "vcard vcard-off";
        badgeFP.querySelector('div').className = "text-sm font-bold text-slate-400 flex items-center gap-1.5";
        badgeFP.querySelector('span').className = "w-2 h-2 rounded-full bg-slate-600";

        if (badgeStateText) {
            badgeStateText.innerText = "THREAT DETECTED";
            badgeStateText.className = "vchip vchip-tp text-xs font-mono text-red-400 font-bold";
        }
    } else if (verdict === 'False Positive') {
        badgeFP.className = "vcard vcard-fp";
        badgeFP.querySelector('div').className = "text-sm font-bold text-emerald-400 flex items-center gap-1.5";
        badgeFP.querySelector('span').className = "w-2 h-2 rounded-full bg-emerald-500 animate-pulse";

        badgeTP.className = "vcard vcard-off";
        badgeTP.querySelector('div').className = "text-sm font-bold text-slate-400 flex items-center gap-1.5";
        badgeTP.querySelector('span').className = "w-2 h-2 rounded-full bg-slate-600";

        if (badgeStateText) {
            badgeStateText.innerText = "CLEAN / BENIGN";
            badgeStateText.className = "vchip vchip-fp text-xs font-mono text-emerald-400 font-bold";
        }
        // FP เบื้องต้นแต่ระบบติดธงให้ตรวจซ้ำ: ไม่แสดงสีเขียว "สะอาด" ให้เป็นสีเหลือง "รอตรวจสอบ"
        if (needsReview) {
            badgeFP.className = "vcard vcard-rev";
            badgeFP.querySelector('div').className = "text-sm font-bold text-amber-400 flex items-center gap-1.5";
            badgeFP.querySelector('span').className = "w-2 h-2 rounded-full bg-amber-500 animate-pulse";
            if (badgeStateText) {
                badgeStateText.innerText = T('รอตรวจสอบ', 'Needs Review');
                badgeStateText.className = "vchip vchip-rev text-xs font-mono text-amber-400 font-bold";
            }
        }
    } else {
        badgeTP.className = "vcard vcard-off";
        badgeFP.className = "vcard vcard-off";
        // คืนสีตัวหนังสือและจุดข้างในเป็นสีเทา (ไม่ให้ค้างสีเขียว/แดง และจุดกะพริบของเคสก่อนหน้า)
        [badgeTP, badgeFP].forEach(b => {
            const label = b.querySelector('div');
            const dot = b.querySelector('span');
            if (label) label.className = "text-sm font-bold text-slate-400 flex items-center gap-1.5";
            if (dot) dot.className = "w-2 h-2 rounded-full bg-slate-600";
        });
        if (badgeStateText) {
            badgeStateText.innerText = "Awaiting Log";
            badgeStateText.className = "vchip vchip-off text-xs font-mono text-slate-400";
        }
    }
}

// สลับวิธีใส่ข้อมูลในหน้า Analyzer ระหว่างวางข้อความ (text) กับอัปโหลดไฟล์ (file)
function switchTab(tab) {
    window.currentTab = tab;
    const isText = tab === 'text';
    
    const secText = document.getElementById('sectionText');
    const secFile = document.getElementById('sectionFile');
    const tabText = document.getElementById('tabText');
    const tabFile = document.getElementById('tabFile');

    if (secText) secText.classList.toggle('hidden', !isText);
    if (secFile) secFile.classList.toggle('hidden', isText);
    
    if (tabText) tabText.className = isText ? 'flex-1 py-3 text-center cyber-tab-active font-semibold cursor-pointer' : 'flex-1 py-3 text-center text-slate-400 hover:text-slate-200 cursor-pointer';
    if (tabFile) tabFile.className = !isText ? 'flex-1 py-3 text-center cyber-tab-active font-semibold cursor-pointer' : 'flex-1 py-3 text-center text-slate-400 hover:text-slate-200 cursor-pointer';
}

// อัปเดตตัวนับตัวอักษรของช่องวาง log (ถ้ามีในหน้า)
function updateCharCount() {
    const input = document.getElementById('rawLogInput');
    const countElem = document.getElementById('charCount');
    if (input && countElem) {
        countElem.innerText = `${input.value.length} chars`;
    }
}

// Map ฟังก์ชันเก่าเข้าฟังก์ชันหลักเพื่อป้องกัน Error
function displayReport(data) {
    renderReport(data);
}

// วาดรายงานผลวิเคราะห์ของ Ticket หนึ่งในหน้า Analyzer
function renderReport(data) {
    window.globalReportData = data;

    const loadingState = document.getElementById('loadingState');
    const emptyState = document.getElementById('emptyState');
    const reportBox = document.getElementById('reportBox');
    const reportTextContent = document.getElementById('reportTextContent');
    const actionFooter = document.getElementById('actionFooter');

    if (loadingState) loadingState.classList.add('hidden');
    if (emptyState) emptyState.classList.add('hidden');

    const recsList = Array.isArray(data.recommendations) 
        ? data.recommendations.map((r, i) => `${i + 1}. ${r.replace(/^[0-9]+\.\s*/, '').trim()}`).join('\n')
        : (data.recommendations || '');
    
    let duplicateBanner = "";
    if (data.is_duplicate) {
        const prevAt = data.previous_analyzed_at ? formatDateTime(data.previous_analyzed_at) : T('ก่อนหน้านี้', 'earlier');
        const ovNote = data.override_verdict
            ? T(`Analyst เคย Override Ticket นี้เป็น ${data.override_verdict} (Internal Severity ยึดตามคำตัดสินของ Analyst)\n`, `An Analyst previously overrode this Ticket to ${data.override_verdict} (Internal Severity follows the Analyst decision)\n`) : '';
        duplicateBanner = T(`[WARNING]: Ticket นี้ (${data.incident_id}) เคยถูกวิเคราะห์ไปแล้วเมื่อ ${prevAt}\nระบบได้ทำการอัปเดตข้อมูลล่าสุดลง Database เรียบร้อยแล้ว\n`, `[WARNING]: This Ticket (${data.incident_id}) was already analyzed at ${prevAt}\nThe latest data has been updated in the Database\n`)
            + `${ovNote}--------------------------------------------------\n`;
    }

    // 🎯 จัดฟอร์แมตรายงานบรรทัดต่อบรรทัด ป้องกันคำขยะหรือบรรทัดหลุด
    const reviewBanner = data.needs_review
        ? `${T('[ต้องตรวจสอบด้วยตนเอง]', '[Manual review required]')} ${data.review_reasons || ''}\n\n`
        : '';
    const reportText = `${duplicateBanner}${reviewBanner}Incident ID: ${data.incident_id || 'N/A'}
Severity: ${data.vendor_severity || 'Medium'}
Internal Severity: ${data.internal_severity || 'Low'}
Log Source: ${data.log_source || 'N/A'}
Hostname: ${data.hostname || 'N/A'}
Username: ${data.username || 'N/A'}
Source IP: ${String(data.source_ip || 'N/A').split('\n').join('\n' + ' '.repeat('Source IP: '.length))}
Destination IP: ${data.destination_ip || 'N/A'}
Detected Time: ${data.detected_time ? formatDateTime(data.detected_time) : 'N/A'}
Action: ${data.action || 'Detected'}
URL: ${String(data.url_display || 'N/A').split('\n').join('\n' + ' '.repeat('URL: '.length))}
Hash: ${String(data.hash_display || 'N/A').split('\n').join('\n' + ' '.repeat('Hash: '.length))}

${data.analysis || ''}

${T('คำแนะนำเพิ่มเติม', 'Recommendations')}:
${recsList}`;

    if (reportTextContent) reportTextContent.innerText = reportText.trim();
    if (reportBox) reportBox.classList.remove('hidden');
    if (actionFooter) {
        if (data.is_duplicate) {
            actionFooter.innerHTML = `<span class="text-xs font-mono text-amber-400 font-semibold flex items-center gap-1.5"><i class="ic ic-refresh"></i> ${T('อัปเดตข้อมูล Ticket เดิมลง Database เรียบร้อยแล้ว', 'Existing Ticket updated in the Database')}</span>`;
        } else {
            actionFooter.innerHTML = `<span class="text-xs font-mono text-emerald-400 font-semibold flex items-center gap-1.5"><i class="ic ic-check"></i> ${T('บันทึกลง Database สำเร็จ', 'Saved to the Database')}</span>`;
        }
        actionFooter.classList.remove('hidden');
    }

    updateVerdictBadges(data.verdict, !!data.needs_review);
    loadInternalDashboardData();
}

// คัดลอกรายงานผลวิเคราะห์ลงคลิปบอร์ด
async function copyReportToClipboard() {
    const copyBtn = document.getElementById('btnCopyReport');
    const reportTextContent = document.getElementById('reportTextContent');

    if (!reportTextContent || !reportTextContent.innerText) return;

    const formattedText = reportTextContent.innerText;

    try {
        await navigator.clipboard.writeText(formattedText);

        if (copyBtn) {
            const originalHTML = copyBtn.innerHTML;
            const originalClass = copyBtn.className;

            copyBtn.innerHTML = `
                <svg class="w-4 h-4 text-emerald-400 inline mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/>
                </svg>
                <span class="text-emerald-400 font-bold">${T('คัดลอกสำเร็จ!', 'Copied!')}</span>
            `;
            copyBtn.className = "px-3 py-1.5 bg-emerald-950/80 border border-emerald-500/50 rounded-lg text-xs font-mono transition-all duration-200 flex items-center gap-1.5";

            setTimeout(() => {
                copyBtn.innerHTML = originalHTML;
                copyBtn.className = originalClass;
            }, 2000);
        }
    } catch (err) {
        const textArea = document.createElement("textarea");
        textArea.value = formattedText;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand("copy");
        document.body.removeChild(textArea);
    }
}

// Modal Control for Override
function toggleImpactSelect() {
    const v = document.getElementById('modalVerdictSelect')?.value;
    const box = document.getElementById('modalImpactBox');
    if (box) box.classList.toggle('hidden', v !== 'True Positive');
}

// เคสที่กำลังแก้ Verdict: Tab 1 = เคสที่เพิ่งวิเคราะห์ (ไม่ส่ง caseId), History = ส่งรหัสเคสจากหน้ารายละเอียด
let overrideTargetId = null;
let overrideFromHistory = false;

// เปิดหน้าต่าง Override Verdict ของ Ticket ที่กำลังดู
function openOverrideModal(caseId) {
    setTimeout(toggleImpactSelect, 0);
    overrideFromHistory = typeof caseId === 'string' && caseId !== '';
    if (overrideFromHistory) {
        const item = findCase(caseId);
        if (!item) return;
        overrideTargetId = item.incident_id;
        const cur = item.override_verdict || item.verdict;
        document.getElementById('modalVerdictSelect').value = cur === 'True Positive' ? 'True Positive' : 'False Positive';
        document.getElementById('modalImpactSelect').value = item.service_impact || '';
        toggleImpactSelect();
    } else {
        if (!window.globalReportData) return;
        overrideTargetId = window.globalReportData.incident_id;
    }
    // ล้างเหตุผล/รายละเอียดที่ค้างจาก Ticket ก่อน ทุกครั้งที่เปิด (ทั้งจาก Tab 1 และ History)
    const catSel = document.getElementById('modalCategorySelect');
    if (catSel) catSel.selectedIndex = 0;
    const detailInput = document.getElementById('modalDetailInput');
    if (detailInput) detailInput.value = '';
    const modal = document.getElementById('overrideModal');
    if (modal) modal.classList.remove('hidden');
}

// ปิดหน้าต่าง Override
function closeOverrideModal() {
    const modal = document.getElementById('overrideModal');
    if (modal) modal.classList.add('hidden');
}

// ส่ง Verdict และผลกระทบต่อบริการที่ Analyst ยืนยันไปเซิร์ฟเวอร์
async function submitOverride() {
    if (!overrideTargetId) return;

    const newVerdict = document.getElementById('modalVerdictSelect').value;
    const category = document.getElementById('modalCategorySelect').value;
    const detail = document.getElementById('modalDetailInput').value.trim();
    const impactEl = document.getElementById('modalImpactSelect');
    const impact = (newVerdict === 'True Positive' && impactEl && impactEl.value) ? impactEl.value : null;

    try {
        const apiUrl = (typeof CONFIG !== 'undefined' && CONFIG.API_BASE_URL) ? CONFIG.API_BASE_URL : '/api/v1';
        const res = await fetch(`${apiUrl}/override-verdict`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                incident_id: overrideTargetId,
                new_verdict: newVerdict,
                remark_category: category,
                remark_detail: detail,
                service_impact: impact
            })
        });

        if (!res.ok) throw new Error('Failed to update verdict');
        const out = await res.json();

        if (overrideFromHistory) {
            // แก้จากหน้ารายละเอียดเคสใน History: อัปเดตแถวในหน่วยความจำ แล้ววาดตาราง/หน้ารายละเอียดใหม่
            const item = findCase(overrideTargetId);
            if (item) {
                Object.assign(item, {
                    override_verdict: newVerdict, remark_category: category, remark_detail: detail,
                    internal_severity: out.internal_severity || item.internal_severity,
                    service_impact: out.service_impact || null
                });
                renderPaginatedTable();
                renderCaseDetail(false, T('เปลี่ยน Verdict แล้ว ✓', 'Verdict changed ✓'));
            }
        } else {
            let currentText = document.getElementById('reportTextContent').innerText;
            if (newVerdict === 'False Positive') {
                currentText = currentText.replace(/True Positive/g, 'False Positive');
            } else {
                currentText = currentText.replace(/False Positive/g, 'True Positive');
            }

            if (out.internal_severity) {
                currentText = currentText.replace(/Internal Severity: \w+/, `Internal Severity: ${out.internal_severity}`);
            }
            currentText += `\n\n[Analyst Remark]: (${category}) ${detail}`;
            document.getElementById('reportTextContent').innerText = currentText;

            updateVerdictBadges(newVerdict);
        }
        closeOverrideModal();
        const sevNote = (out.internal_severity && out.previous_internal_severity && out.internal_severity !== out.previous_internal_severity)
            ? `\nInternal Severity: ${out.previous_internal_severity} → ${out.internal_severity}` : '';
        alert(T('เปลี่ยน Verdict & บันทึก Remark เรียบร้อยแล้ว!', 'Verdict changed and Remark saved!') + sevNote);
        
        loadInternalDashboardData();

    } catch (e) {
        alert('Error: ' + e.message);
    }
}

// ล้างช่อง log รหัส Ticket ไฟล์ และผลลัพธ์ในหน้า Analyzer
function resetAllInputs() {
    const rawInput = document.getElementById('rawLogInput');
    const manualIdInput = document.getElementById('customIncId');
    const fileInput = document.getElementById('fileInput');
    const nameDisplay = document.getElementById('fileNameDisplay');
    const reportBox = document.getElementById('reportBox');
    const emptyState = document.getElementById('emptyState');
    const actionFooter = document.getElementById('actionFooter');

    if (rawInput) rawInput.value = '';
    if (manualIdInput) manualIdInput.value = '';
    const vendorNotifyInput = document.getElementById('customVendorNotify');
    if (vendorNotifyInput) vendorNotifyInput.value = '';
    if (fileInput) fileInput.value = '';
    if (nameDisplay) {
        nameDisplay.innerText = '';
        nameDisplay.classList.add('hidden');
    }
    window.selectedFile = null;
    window.globalReportData = null;

    document.getElementById('loadingState')?.classList.add('hidden');
    if (reportBox) reportBox.classList.add('hidden');
    if (actionFooter) actionFooter.classList.add('hidden');
    if (emptyState) emptyState.classList.remove('hidden');

    updateCharCount();
    updateVerdictBadges(null);
}

// กันเบราว์เซอร์เปิดไฟล์เองเมื่อลากมาวางในกรอบอัปโหลด
function preventDefaults(e) { e.preventDefault(); e.stopPropagation(); }

// จัดการไฟล์ที่เลือกหรือลากมาวาง แล้วแสดงชื่อไฟล์
function handleFileSelect(event) {
    const files = event.target.files;
    const nameDisplay = document.getElementById('fileNameDisplay');
    if (files && files.length > 0) {
        window.selectedFile = files[0];
        window.currentTab = 'file';
        if (nameDisplay) {
            nameDisplay.innerText = `${T('เลือกไฟล์', 'Selected file')}: ${files[0].name} (${(files[0].size / 1024).toFixed(1)} KB)`;
            nameDisplay.classList.remove('hidden');
        }
    }
}

// =========================================================
// MAIN NAVIGATION TABS & INTERNAL DASHBOARD MODULE
// =========================================================

// เม็ดกระจกที่เลื่อนตามแท็บที่เลือก (ตำแหน่งจากแท็บ is-active ไม่ผูกกับเลขรหัสแท็บ)
function moveGlassPill() {
    const pill = document.getElementById('glassPill');
    const active = document.querySelector('#glassTrack .glass-tab.is-active');
    if (!pill || !active) return;
    pill.style.width = active.offsetWidth + 'px';
    pill.style.transform = `translateX(${active.offsetLeft}px)`;
    active.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}
window.addEventListener('resize', moveGlassPill);
window.addEventListener('load', moveGlassPill);
if (document.fonts && document.fonts.ready) document.fonts.ready.then(moveGlassPill);

// รายการแท็บทั้งหมด เรียกด้วยชื่อ เช่น switchMainTab('history') (ลำดับในเมนูกำหนดที่ index.html)
// เพิ่มแท็บใหม่: เพิ่มชื่อที่นี่ + ปุ่ม id="mainTab-ชื่อ" + หน้า id="mainPage-ชื่อ" ใน index.html
// onShow = ฟังก์ชันที่ต้องโหลดข้อมูลทุกครั้งที่เปิดแท็บ (ไม่ใส่ = ไม่โหลดอะไร)
const MAIN_TABS = {
    analyzer: {},
    dashboard: { onShow: () => loadInternalDashboardData() },
    executive: { onShow: () => loadExecutiveReport() },
    ipcheck: {},
    history: { onShow: () => loadHistoryTable() },
};

// สลับแท็บหลักตามชื่อ (analyzer/dashboard/...) แล้วโหลดข้อมูลของแท็บนั้น
function switchMainTab(name) {
    if (!MAIN_TABS[name]) {
        console.warn('switchMainTab: ไม่รู้จักแท็บ', name);
        return;
    }
    Object.keys(MAIN_TABS).forEach(key => {
        const page = document.getElementById(`mainPage-${key}`);
        const tab = document.getElementById(`mainTab-${key}`);
        if (page) page.classList.add('hidden');
        if (tab) tab.className = 'glass-tab';
    });

    const activePage = document.getElementById(`mainPage-${name}`);
    const activeTab = document.getElementById(`mainTab-${name}`);
    if (activePage) activePage.classList.remove('hidden');
    if (activeTab) activeTab.className = 'glass-tab is-active';
    moveGlassPill();

    const onShow = MAIN_TABS[name].onShow;
    if (onShow) onShow();
}

// Event Listeners สำหรับการลากวางไฟล์
document.addEventListener('DOMContentLoaded', () => {
    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('fileInput');

    if (dropzone && fileInput) {
        ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
            dropzone.addEventListener(eventName, preventDefaults, false);
            document.body.addEventListener(eventName, preventDefaults, false);
        });

        ['dragenter', 'dragover'].forEach(eventName => {
            dropzone.addEventListener(eventName, () => dropzone.classList.add('border-sky-400', 'bg-slate-900/50'), false);
        });

        ['dragleave', 'drop'].forEach(eventName => {
            dropzone.addEventListener(eventName, () => dropzone.classList.remove('border-sky-400', 'bg-slate-900/50'), false);
        });

        dropzone.addEventListener('drop', (e) => {
            const files = e.dataTransfer.files;
            if (files && files.length > 0) {
                fileInput.files = files;
                handleFileSelect({ target: { files: files } });
            }
        }, false);
    }

    // โหลดข้อมูลเข้าตารางตั้งแต่ครั้งแรกที่เปิดเว็บ
    loadInternalDashboardData();
});

// ---------- สถานะระบบมุมขวาบน (เรียก /system-status ตอนเปิดหน้าและทุก 2 นาที) ----------
const SYSTEM_STATUS_LABELS = {   // getter = อ่านตามภาษาปัจจุบัน (ข้อความสถานะ message มาจาก backend)
    get db() { return T('ฐานข้อมูล', 'Database'); }, intel: 'Threat Intel', ai: 'AI', ocr: 'OCR', get secrets() { return T('ความปลอดภัย', 'Security'); }
};

// แสดงผลสถานะระบบเป็นไอคอนมุมขวาบน
function applySystemStatus(data, offlineMessage) {
    Object.keys(SYSTEM_STATUS_LABELS).forEach(key => {
        const el = document.getElementById(`status-${key}`);
        if (!el) return;
        const item = data && data[key];
        const status = item ? item.status : 'error';
        const message = item ? item.message : offlineMessage;
        const text = `${SYSTEM_STATUS_LABELS[key]}: ${message}`;
        el.classList.remove('is-ok', 'is-warn', 'is-error');
        el.classList.add(status === 'ok' ? 'is-ok' : (status === 'warn' ? 'is-warn' : 'is-error'));
        el.setAttribute('title', text);
        el.setAttribute('aria-label', text);
    });
}

// เรียก /system-status มาแสดง (เรียกซ้ำทุก 2 นาที)
async function loadSystemStatus() {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/system-status`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        applySystemStatus(await res.json(), '');
    } catch (e) {
        applySystemStatus(null, T('เชื่อมต่อเซิร์ฟเวอร์ไม่ได้', 'Cannot reach the server'));
    }
}
document.addEventListener('DOMContentLoaded', () => {
    loadSystemStatus();
    setInterval(loadSystemStatus, 120000);
});
