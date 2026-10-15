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
        badgeTP.className = "p-3 rounded-lg bg-red-950/80 border-2 border-red-500 text-left transition-all duration-300 shadow-[0_0_15px_rgba(239,68,68,0.3)] opacity-100";
        badgeTP.querySelector('div').className = "text-sm font-bold text-red-400 flex items-center gap-1.5";
        badgeTP.querySelector('span').className = "w-2 h-2 rounded-full bg-red-500 animate-pulse";

        badgeFP.className = "p-3 rounded-lg bg-slate-900/40 border border-slate-800 opacity-30 text-left transition-all duration-300 pointer-events-none";
        badgeFP.querySelector('div').className = "text-sm font-bold text-slate-400 flex items-center gap-1.5";
        badgeFP.querySelector('span').className = "w-2 h-2 rounded-full bg-slate-600";

        if (badgeStateText) {
            badgeStateText.innerText = "THREAT DETECTED";
            badgeStateText.className = "text-xs font-mono text-red-400 bg-red-950/80 px-2 py-0.5 rounded border border-red-800 font-bold";
        }
    } else if (verdict === 'False Positive') {
        badgeFP.className = "p-3 rounded-lg bg-emerald-950/80 border-2 border-emerald-500 text-left transition-all duration-300 shadow-[0_0_15px_rgba(16,185,129,0.3)] opacity-100";
        badgeFP.querySelector('div').className = "text-sm font-bold text-emerald-400 flex items-center gap-1.5";
        badgeFP.querySelector('span').className = "w-2 h-2 rounded-full bg-emerald-500 animate-pulse";

        badgeTP.className = "p-3 rounded-lg bg-slate-900/40 border border-slate-800 opacity-30 text-left transition-all duration-300 pointer-events-none";
        badgeTP.querySelector('div').className = "text-sm font-bold text-slate-400 flex items-center gap-1.5";
        badgeTP.querySelector('span').className = "w-2 h-2 rounded-full bg-slate-600";

        if (badgeStateText) {
            badgeStateText.innerText = "CLEAN / BENIGN";
            badgeStateText.className = "text-xs font-mono text-emerald-400 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-800 font-bold";
        }
        // FP เบื้องต้นแต่ระบบติดธงให้ตรวจซ้ำ: ไม่แสดงสีเขียว "สะอาด" ให้เป็นสีเหลือง "รอตรวจสอบ"
        if (needsReview) {
            badgeFP.className = "p-3 rounded-lg bg-amber-950/80 border-2 border-amber-800/70 text-left transition-all duration-300 opacity-100";
            badgeFP.querySelector('div').className = "text-sm font-bold text-amber-400 flex items-center gap-1.5";
            badgeFP.querySelector('span').className = "w-2 h-2 rounded-full bg-amber-500 animate-pulse";
            if (badgeStateText) {
                badgeStateText.innerText = "รอตรวจสอบ";
                badgeStateText.className = "text-xs font-mono text-amber-400 bg-amber-950/80 px-2 py-0.5 rounded border border-amber-800/60 font-bold";
            }
        }
    } else {
        badgeTP.className = "p-3 rounded-lg bg-slate-900/60 border border-slate-800 opacity-40 text-left transition-all duration-300 pointer-events-none";
        badgeFP.className = "p-3 rounded-lg bg-slate-900/60 border border-slate-800 opacity-40 text-left transition-all duration-300 pointer-events-none";
        // คืนสีตัวหนังสือและจุดข้างในเป็นสีเทา (ไม่ให้ค้างสีเขียว/แดง และจุดกะพริบของเคสก่อนหน้า)
        [badgeTP, badgeFP].forEach(b => {
            const label = b.querySelector('div');
            const dot = b.querySelector('span');
            if (label) label.className = "text-sm font-bold text-slate-400 flex items-center gap-1.5";
            if (dot) dot.className = "w-2 h-2 rounded-full bg-slate-600";
        });
        if (badgeStateText) {
            badgeStateText.innerText = "Awaiting Log";
            badgeStateText.className = "text-xs font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800";
        }
    }
}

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
        duplicateBanner = `[WARNING]: Ticket นี้ (${data.incident_id}) เคยถูกวิเคราะห์ไปแล้วเมื่อ ${data.previous_analyzed_at ? formatDateTime(data.previous_analyzed_at) : 'ก่อนหน้านี้'}\nระบบได้ทำการอัปเดตข้อมูลล่าสุดลง Database เรียบร้อยแล้ว\n${data.override_verdict ? `Analyst เคย Override Ticket นี้เป็น ${data.override_verdict} (Internal Severity ยึดตามคำตัดสินของ Analyst)\n` : ''}--------------------------------------------------\n`;
    }

    // 🎯 จัดฟอร์แมตรายงานบรรทัดต่อบรรทัด ป้องกันคำขยะหรือบรรทัดหลุด
    const reviewBanner = data.needs_review
        ? `[ต้องตรวจสอบด้วยตนเอง] ${data.review_reasons || ''}\n\n`
        : '';
    const reportText = `${duplicateBanner}${reviewBanner}Incident ID: ${data.incident_id || 'N/A'}
Severity: ${data.vendor_severity || 'Medium'}
Internal Severity: ${data.internal_severity || 'Low'}
Log Source: ${data.log_source || 'N/A'}
Hostname: ${data.hostname || 'N/A'}
Username: ${data.username || 'N/A'}
Source IP: ${data.source_ip || 'N/A'}
Destination IP: ${data.destination_ip || 'N/A'}
Detected Time: ${data.detected_time ? formatDateTime(data.detected_time) : 'N/A'}
Action: ${data.action || 'Detected'}

${data.analysis || ''}

คำแนะนำเพิ่มเติม:
${recsList}`;

    if (reportTextContent) reportTextContent.innerText = reportText.trim();
    if (reportBox) reportBox.classList.remove('hidden');
    if (actionFooter) {
        if (data.is_duplicate) {
            actionFooter.innerHTML = `<span class="text-xs font-mono text-amber-400 font-semibold flex items-center gap-1.5"><i class="ic ic-refresh"></i> อัปเดตข้อมูล Ticket เดิมลง Database เรียบร้อยแล้ว</span>`;
        } else {
            actionFooter.innerHTML = `<span class="text-xs font-mono text-emerald-400 font-semibold flex items-center gap-1.5"><i class="ic ic-check"></i> บันทึกลง Database สำเร็จ</span>`;
        }
        actionFooter.classList.remove('hidden');
    }

    updateVerdictBadges(data.verdict, !!data.needs_review);
    loadInternalDashboardData();
}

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
                <span class="text-emerald-400 font-bold">คัดลอกสำเร็จ!</span>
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
        document.getElementById('modalDetailInput').value = '';
        toggleImpactSelect();
    } else {
        if (!window.globalReportData) return;
        overrideTargetId = window.globalReportData.incident_id;
    }
    const modal = document.getElementById('overrideModal');
    if (modal) modal.classList.remove('hidden');
}

function closeOverrideModal() {
    const modal = document.getElementById('overrideModal');
    if (modal) modal.classList.add('hidden');
}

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
                renderCaseDetail(false, 'เปลี่ยน Verdict แล้ว ✓');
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
        alert('เปลี่ยน Verdict & บันทึก Remark เรียบร้อยแล้ว!' + sevNote);
        
        loadInternalDashboardData();

    } catch (e) {
        alert('Error: ' + e.message);
    }
}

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

function preventDefaults(e) { e.preventDefault(); e.stopPropagation(); }

function handleFileSelect(event) {
    const files = event.target.files;
    const nameDisplay = document.getElementById('fileNameDisplay');
    if (files && files.length > 0) {
        window.selectedFile = files[0];
        window.currentTab = 'file';
        if (nameDisplay) {
            nameDisplay.innerText = `เลือกไฟล์: ${files[0].name} (${(files[0].size / 1024).toFixed(1)} KB)`;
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

// Custom Report
function downloadCustomInternalReport() {
    // 1. ดึงข้อมูลสถิติล่าสุด
    const total = document.getElementById('kpiTotal')?.innerText || '0';
    const tp = document.getElementById('kpiTP')?.innerText || '0';
    const fp = document.getElementById('kpiFP')?.innerText || '0';
    const execEl = document.getElementById('execSummaryText');
    const execText = execEl?.dataset.raw || execEl?.innerText || '-';
    const startDate = document.getElementById('dashStartDate')?.value || 'All Time';
    const endDate = document.getElementById('dashEndDate')?.value || 'Present';

    // 2. สร้าง Layout HTML Custom A4 พรีเมียมสำหรับ DTGO Group
    const templateHTML = `
        <div id="pdfContainer" style="padding: 30px; font-family: 'Sarabun', sans-serif; color: #1e293b; background: #ffffff;">
            <!-- Header & Branding -->
            <div style="display: flex; justify-between; align-items: center; border-bottom: 2px solid #334155; padding-bottom: 15px; margin-bottom: 20px;">
                <div>
                    <h1 style="font-size: 20px; font-weight: bold; color: #0f172a; margin: 0;">DTGO SOC SECURITY REPORT</h1>
                    <p style="font-size: 12px; color: #64748b; margin: 4px 0 0 0;">DTGO Cybersecurity</p>
                </div>
                <div style="text-align: right; font-size: 11px; color: #475569;">
                    <p style="margin: 0;"><strong>Date Range:</strong> ${startDate} to ${endDate}</p>
                    <p style="margin: 2px 0 0 0;"><strong>Generated:</strong> ${new Date().toLocaleDateString('th-TH')}</p>
                </div>
            </div>

            <!-- KPI Summary Cards -->
            <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 25px;">
                <div style="background: #f8fafc; border: 1px solid #e2e8f0; padding: 12px; border-radius: 8px;">
                    <span style="font-size: 11px; color: #64748b; font-weight: bold;">TOTAL INCIDENTS</span>
                    <p style="font-size: 22px; font-weight: bold; color: #0284c7; margin: 4px 0 0 0;">${total}</p>
                </div>
                <div style="background: #fef2f2; border: 1px solid #fecaca; padding: 12px; border-radius: 8px;">
                    <span style="font-size: 11px; color: #991b1b; font-weight: bold;">TRUE POSITIVES (THREATS)</span>
                    <p style="font-size: 22px; font-weight: bold; color: #dc2626; margin: 4px 0 0 0;">${tp}</p>
                </div>
                <div style="background: #f0fdf4; border: 1px solid #bbf7d0; padding: 12px; border-radius: 8px;">
                    <span style="font-size: 11px; color: #166534; font-weight: bold;">FILTERED NOISE (FP)</span>
                    <p style="font-size: 22px; font-weight: bold; color: #16a34a; margin: 4px 0 0 0;">${fp}</p>
                </div>
            </div>

            <!-- Summary Paragraph -->
            <div style="margin-bottom: 25px;">
                <h3 style="font-size: 14px; font-weight: bold; color: #0f172a; margin-bottom: 8px;">Summary & Findings</h3>
                <div style="background: #f8fafc; border: 1px solid #cbd5e1; padding: 15px; border-radius: 8px; font-size: 12px; line-height: 1.6; white-space: pre-wrap;">
                    ${escapeHtml(execText)}
                </div>
            </div>

            <!-- Footer Baseline -->
            <div style="border-top: 1px solid #e2e8f0; pt-10px; margin-top: 40px; font-size: 10px; color: #94a3b8; display: flex; justify-content: space-between;">
                <span>DTGO Group Confidential - SOC Pre-closure Report</span>
                <span>Page 1 of 1</span>
            </div>
        </div>
    `;

    // 3. แปลง HTML เป็นไฟล์ PDF ดาวน์โหลดสเปค A4
    const element = document.createElement('div');
    element.innerHTML = templateHTML;

    const opt = {
        margin:       10,
        filename:     `DTGO_Internal_SOC_Report_${new Date().toISOString().split('T')[0]}.pdf`,
        image:        { type: 'jpeg', quality: 0.98 },
        html2canvas:  { scale: 2, logging: false },
        jsPDF:        { unit: 'mm', format: 'a4', orientation: 'portrait' }
    };

    html2pdf().set(opt).from(element).save();
}

// ---------- สถานะระบบมุมขวาบน (เรียก /system-status ตอนเปิดหน้าและทุก 2 นาที) ----------
const SYSTEM_STATUS_LABELS = { db: 'ฐานข้อมูล', intel: 'Threat Intel', ai: 'AI', ocr: 'OCR' };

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

async function loadSystemStatus() {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/system-status`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        applySystemStatus(await res.json(), '');
    } catch (e) {
        applySystemStatus(null, 'เชื่อมต่อเซิร์ฟเวอร์ไม่ได้');
    }
}
document.addEventListener('DOMContentLoaded', () => {
    loadSystemStatus();
    setInterval(loadSystemStatus, 120000);
});
