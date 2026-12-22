// =========================================================
// 📁 HISTORY TABLE & PAGINATION MODULE (js/history.js)
// =========================================================

let rawIncidentsData = [];     // เก็บ Data ทั้งหมดจาก API
let filteredIncidentsData = []; // เก็บ Data หลังผ่าน Filter Date/Severity
let currentPage = 1;
const rowsPerPage = 20;        // 🎯 กำหนดให้แสดง 20 รายการต่อหน้า
let historyPolicyFilter = '';   // กรองตามชื่อเหตุการณ์ (policy_name) แบบตรงตัว ตั้งจากการคลิกชื่อเหตุการณ์ใน Tab 4 ('' = ไม่กรอง)
const selectedCaseIds = new Set(); // incident_id ที่ติ๊กเลือกไว้ (คงอยู่ข้ามหน้า/ตัวกรอง) สำหรับตั้งสถานะทีละหลาย Ticket

// แยกประเภทของ Ticket ที่ติดธงรอตรวจสอบ จากข้อความเหตุผล (review_reasons) เพื่อให้กรองดูเฉพาะที่ควรดูก่อนได้ (ไม่ต้องเปลี่ยนฐานข้อมูล ใช้ได้กับ Ticket เดิมทันที)
//   risk  = ความเสี่ยง: IP อันตราย / เกิดบน Domain Controller / vendor ประเมินสูงแต่ระบบตัดสิน FP / AI เห็นว่าขัดกับผลตัดสิน (ควรดูก่อน)
//   excel = นำเข้าจาก Excel ของ vendor (ไม่มี log ดิบ ตรวจรายละเอียดจากต้นฉบับไม่ได้)
//   ai    = AI ทำงานไม่สำเร็จ/ถูกข้าม (ใช้ข้อความสำรองแทนคำวิเคราะห์ ควรวิเคราะห์ซ้ำเมื่อ AI กลับมาใช้ได้)
//   data  = ข้อมูลไม่ครบ/อ่านไม่ได้ เช่น ไม่พบชื่อเครื่อง, ไม่พบ Severity/เวลา, อ่านรูปผิดปกติ, Threat Intel ทำงานไม่สำเร็จ
// ลำดับ: ถ้ามีเหตุผลด้านความเสี่ยงให้นับเป็น risk ก่อน ไม่งั้นถ้ามาจาก Excel เป็น excel ไม่งั้นถ้า AI ล้มเหลวเป็น ai ที่เหลือเป็น data (เหตุผลใหม่ที่ไม่รู้จักจึงไม่หายไป)
const REVIEW_RISK_PATTERNS = ['Threat Intel พบ IP', 'Threat Intel พบ URL', 'Threat Intel พบ hash', 'Domain Controller', 'Vendor ประเมิน', 'ขัดกับผลตัดสิน', 'คำสั่งถึง AI'];
const REVIEW_AI_PATTERNS = ['AI วิเคราะห์ไม่สำเร็จ', 'ข้ามการเรียก AI'];
// จัดประเภทธงรอตรวจสอบ (ความเสี่ยง / ข้อมูลไม่ครบ / นำเข้าจาก Excel) จากข้อความ review_reasons
function reviewKindOf(item) {
    if (!item || !item.needs_review) return '';
    const text = String(item.review_reasons || '');
    if (REVIEW_RISK_PATTERNS.some(p => text.includes(p))) return 'risk';
    if (text.includes('นำเข้าจาก Excel ของ vendor')) return 'excel';
    if (REVIEW_AI_PATTERNS.some(p => text.includes(p))) return 'ai';
    return 'data';
}
const REVIEW_FILTER_TH = {   // getter = อ่านตามภาษาปัจจุบัน (ปุ่ม TH/EN)
    get REVIEW() { return T('เฉพาะ Ticket รอตรวจสอบ (ทุกประเภท)', 'Needs review only (all types)'); },
    get REVIEW_RISK() { return T('เฉพาะ Ticket รอตรวจสอบ: ความเสี่ยง', 'Needs review: risk'); },
    get REVIEW_DATA() { return T('เฉพาะ Ticket รอตรวจสอบ: ข้อมูลไม่ครบ', 'Needs review: incomplete data'); },
    get REVIEW_EXCEL() { return T('เฉพาะ Ticket รอตรวจสอบ: นำเข้าจาก Excel', 'Needs review: imported from Excel'); },
    get REVIEW_AI() { return T('เฉพาะ Ticket รอตรวจสอบ: AI ล้มเหลว', 'Needs review: AI failed'); },
    get OK() { return T('เฉพาะ Ticket ที่ไม่ติดธงรอตรวจสอบ', 'Not flagged for review only'); }
};

// สร้างป้ายสี Severity (Critical/High/Medium/Low) ในสไตล์เดียวกันทั้งตาราง
function getNotionSeverityBadge(sev) {
    const s = (sev || 'low').toLowerCase();
    if (s === 'critical') {
        return `<span class="px-2 py-0.5 rounded-md text-[11px] font-medium bg-red-950/80 text-red-300 border border-red-800/60 inline-flex items-center gap-1.5"><span class="w-1.5 h-1.5 rounded-full bg-red-400"></span>Critical</span>`;
    } else if (s === 'high') {
        return `<span class="px-2 py-0.5 rounded-md text-[11px] font-medium bg-orange-950/80 text-orange-300 border border-orange-800/60 inline-flex items-center gap-1.5"><span class="w-1.5 h-1.5 rounded-full bg-orange-400"></span>High</span>`;
    } else if (s === 'medium') {
        return `<span class="px-2 py-0.5 rounded-md text-[11px] font-medium bg-amber-950/80 text-amber-300 border border-amber-800/60 inline-flex items-center gap-1.5"><span class="w-1.5 h-1.5 rounded-full bg-amber-400"></span>Medium</span>`;
    } else {
        return `<span class="px-2 py-0.5 rounded-md text-[11px] font-medium bg-emerald-950/80 text-emerald-300 border border-emerald-800/60 inline-flex items-center gap-1.5"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>Low</span>`;
    }
}

// สถานะเคส: pending / in_progress / closed (เคสเก่าที่ไม่มีค่า ถือเป็น pending)
const STATUS_LABELS = {
    pending: { th: 'รอดำเนินการ', en: 'Pending', cls: 'bg-slate-800 text-slate-300 border-slate-600' },
    in_progress: { th: 'กำลังดำเนินการ', en: 'In Progress', cls: 'bg-amber-950/80 text-amber-300 border-amber-800/60' },
    closed: { th: 'ปิดแล้ว', en: 'Closed', cls: 'bg-emerald-950/80 text-emerald-300 border-emerald-800/60' }
};

// สร้างป้ายสถานะ Ticket (ตามภาษาที่เลือก i18n.js)
function getStatusBadge(status) {
    const s = STATUS_LABELS[status] || STATUS_LABELS.pending;
    return `<span class="px-2 py-0.5 rounded-md text-[11px] font-medium border whitespace-nowrap ${s.cls}">${T(s.th, s.en)}</span>`;
}

// โหลด Ticket ทั้งหมด กรองตามตัวกรองที่เลือก แล้ววาดตาราง History
async function loadHistoryTable() {
    const tableBody = document.getElementById('historyTableBody');
    if (!tableBody) return;

    try {
        const response = await fetch(`${CONFIG.API_BASE_URL}/incidents?compact=1`);
        if (!response.ok) throw new Error(T('ไม่สามารถดึงข้อมูลประวัติได้', 'Could not load history'));

        rawIncidentsData = await response.json();
        filterHistoryTable(); // กรองและ Render หน้าแรก

    } catch (err) {
        console.error("Error loading history:", err);
        tableBody.innerHTML = `<tr><td colspan="11" class="text-center py-6 text-red-400 font-mono text-xs"><i class="ic ic-warn"></i> ${T('เกิดข้อผิดพลาดในการดึงข้อมูลประวัติ', 'Error loading history')}</td></tr>`;
    }
}

// ⬇️ ส่งออกเป็น Excel: เฉพาะเคสที่กรอง/ค้นหาอยู่ตอนนี้ (ทุกหน้า) ตามลำดับในตาราง ข้อมูลดึงจาก DB ฝั่งเซิร์ฟเวอร์ตอนส่งออก
function describeHistoryFilters() {
    const parts = [];
    const val = id => document.getElementById(id)?.value || '';
    const view = getSeverityView();
    const sevPicked = histMultiValues('severitySelectFilter');
    if (sevPicked.length) {
        parts.push(`Severity (${view === 'vendor' ? 'Vendor' : view === 'compare' ? T('เปรียบเทียบ', 'Compare') : 'Internal'}) = ${sevPicked.join(' / ')}`);
    }
    if (view === 'compare' && document.getElementById('mismatchOnlyCheck')?.checked) parts.push(T('เฉพาะที่ Vendor กับ Internal ไม่ตรงกัน', 'Vendor and Internal differ only'));
    if (val('verdictSelectFilter') && val('verdictSelectFilter') !== 'ALL') parts.push(`Verdict = ${val('verdictSelectFilter')}`);
    if (val('vendorSlaSelectFilter') && val('vendorSlaSelectFilter') !== 'ALL') {
        parts.push(`Vendor SLA = ${{ met: T('ทัน SLA', 'Within SLA'), breached: T('เกิน SLA', 'SLA breached'), nodata: T('ไม่มีข้อมูล', 'No data') }[val('vendorSlaSelectFilter')] || val('vendorSlaSelectFilter')}`);
    }
    const statusPicked = histMultiValues('statusSelectFilter');
    if (statusPicked.length) parts.push(`${T('สถานะ', 'Status')} = ${statusPicked.map(s => { const l = STATUS_LABELS[s]; return l ? T(l.th, l.en) : s; }).join(' / ')}`);
    if (val('teamSelectFilter') && val('teamSelectFilter') !== 'ALL') parts.push(`${T('ทีม', 'Team')} = ${val('teamSelectFilter') === 'NONE' ? T('ยังไม่มีทีม', 'No team') : val('teamSelectFilter')}`);
    if (val('reviewSelectFilter') && val('reviewSelectFilter') !== 'ALL') parts.push(REVIEW_FILTER_TH[val('reviewSelectFilter')] || val('reviewSelectFilter'));
    if (val('startDateFilter') || val('endDateFilter')) parts.push(`${T('วันที่', 'Date')} ${val('startDateFilter') || T('เริ่มต้น', 'start')} ${T('ถึง', 'to')} ${val('endDateFilter') || T('ปัจจุบัน', 'today')}`);
    if (historyPolicyFilter) parts.push(`${T('ชื่อเหตุการณ์', 'Event')} = ${historyPolicyFilter}`);
    if (val('historySearchInput').trim()) parts.push(`${T('ค้นหา', 'Search')}: ${val('historySearchInput').trim()}`);
    return parts.join(' | ');
}

// ส่งออก Excel เฉพาะ Ticket ที่กรองอยู่
async function exportHistoryExcel() {
    const ids = filteredIncidentsData.map(x => x.incident_id);
    const btn = document.getElementById('btnExportHistory');
    if (!ids.length) { alert(T('ไม่มี Ticket ให้ส่งออก (ตามตัวกรองตอนนี้)', 'No Tickets to export (with the current filters)')); return; }
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = T(`กำลังสร้างไฟล์ ${ids.length} Ticket...`, `Building file for ${ids.length} Tickets...`);
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/export/incidents`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_ids: ids, filters_text: describeHistoryFilters() })
        });
        if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            throw new Error(err.detail || `HTTP ${res.status}`);
        }
        const blob = await res.blob();
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `Incident_History_${new Date().toISOString().split('T')[0]}.xlsx`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (e) {
        alert(`${T('ส่งออกไม่สำเร็จ', 'Export failed')}: ${e.message}`);
    } finally {
        btn.disabled = false;
        btn.textContent = label;
    }
}

// ส่งออก Incident Triage Summary: Ticket ที่รอดำเนินการ/กำลังดำเนินการทั้งหมด (ไม่ขึ้นกับตัวกรอง) แยกกลุ่มสำหรับ Recheck
async function exportTriageExcel() {
    const btn = document.getElementById('btnExportTriage');
    const label = btn.innerHTML;
    btn.disabled = true;
    btn.textContent = T('กำลังสร้างไฟล์ Triage...', 'Building Triage file...');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/export/triage-summary`);
        if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            throw new Error(err.detail || `HTTP ${res.status}`);
        }
        const blob = await res.blob();
        const d = new Date();   // วันที่ตามเวลาเครื่อง (ไม่ใช้ UTC กันวันที่เลื่อนช่วงเช้า)
        const day = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `Incident_Triage_Summary_${day}.xlsx`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (e) {
        alert(`${T('ส่งออกไม่สำเร็จ', 'Export failed')}: ${e.message}`);
    } finally {
        btn.disabled = false;
        btn.innerHTML = label;
    }
}

// นำเข้าเวลาแจ้งของ vendor (vendor_notify_minutes) จาก Excel/CSV: ตรวจไฟล์ (ไม่บันทึก) -> ยืนยันนำเข้า
// ไฟล์ถูกส่งไปทั้งสองครั้ง เซิร์ฟเวอร์ไม่เก็บไฟล์ไว้ (POST /vendor-sla/import)
const VENDOR_SLA_STATUS_TH = {   // getter = อ่านตามภาษาปัจจุบัน
    get new() { return T('เพิ่มใหม่', 'New'); }, get changed() { return T('ทับค่าเดิม', 'Overwrite'); },
    get skipped() { return T('ข้าม (มีค่าเดิม)', 'Skipped (has value)'); }, get same() { return T('เท่าเดิม', 'Unchanged'); },
    get missing() { return T('ไม่มีในระบบ', 'Not in system'); }
};

function openVendorSlaImport() {
    document.getElementById('vendorSlaFile').value = '';
    document.getElementById('vendorSlaOverwrite').checked = false;
    vendorSlaReset();
    document.getElementById('vendorSlaModal').classList.remove('hidden');
}

function closeVendorSlaImport() {
    document.getElementById('vendorSlaModal').classList.add('hidden');
}

// เปลี่ยนไฟล์/ตัวเลือก = ต้องตรวจไฟล์ใหม่ก่อนยืนยัน
function vendorSlaReset() {
    document.getElementById('vendorSlaMsg').textContent = '';
    document.getElementById('vendorSlaPreview').innerHTML = '';
    document.getElementById('vendorSlaApplyBtn').disabled = true;
}

async function vendorSlaRun(apply) {
    const file = document.getElementById('vendorSlaFile').files[0];
    const msg = document.getElementById('vendorSlaMsg');
    const checkBtn = document.getElementById('vendorSlaCheckBtn');
    const applyBtn = document.getElementById('vendorSlaApplyBtn');
    if (!file) { msg.textContent = T('กรุณาเลือกไฟล์ .xlsx หรือ .csv', 'Please choose an .xlsx or .csv file'); return; }
    const fd = new FormData();
    fd.append('file', file);
    fd.append('apply', apply ? 'true' : 'false');
    fd.append('overwrite', document.getElementById('vendorSlaOverwrite').checked ? 'true' : 'false');
    checkBtn.disabled = true;
    applyBtn.disabled = true;
    msg.textContent = apply ? T('กำลังบันทึก...', 'Saving...') : T('กำลังตรวจไฟล์...', 'Checking file...');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/vendor-sla/import`, { method: 'POST', body: fd });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        vendorSlaRenderPreview(data);
        const toSave = data.counts.new + data.counts.changed;
        if (apply) {
            msg.textContent = T(`บันทึกแล้ว ${data.saved} Ticket`, `Saved ${data.saved} Tickets`);
            if (typeof loadHistoryTable === 'function') loadHistoryTable();
        } else {
            msg.textContent = toSave ? T(`พร้อมนำเข้า ${toSave} Ticket ตรวจรายการด้านล่างแล้วกด "ยืนยันนำเข้า"`, `Ready to import ${toSave} Tickets. Check the list below, then click "Confirm Import"`)
                                     : T('ไม่มี Ticket ที่ต้องบันทึก', 'No Tickets to save');
            applyBtn.disabled = !toSave;
            applyBtn.textContent = toSave ? T(`ยืนยันนำเข้า ${toSave} Ticket`, `Confirm Import (${toSave} Tickets)`) : T('ยืนยันนำเข้า', 'Confirm Import');
        }
    } catch (e) {
        msg.textContent = `${T('ไม่สำเร็จ', 'Failed')}: ${e.message}`;
    } finally {
        checkBtn.disabled = false;
    }
}

function vendorSlaRenderPreview(data) {
    const c = data.counts;
    const fmt = m => (m === null || m === undefined) ? '—'
        : (typeof vendorMinutesText === 'function' ? vendorMinutesText(m) : `${m} min`);
    const summary = `
        <div class="text-slate-400 mb-2">${T('ชีต', 'Sheet')} ${escapeHtml(data.sheet)} | ${T('คอลัมน์', 'Columns')} ${escapeHtml(data.columns[0])} + ${escapeHtml(data.columns[1])}${data.truncated ? T(' | ไฟล์ยาวเกิน อ่านแค่ 20,000 แถวแรก', ' | File too long, read only the first 20,000 rows') : ''}</div>
        <div class="flex flex-wrap gap-3 mb-3 text-slate-200">
            <span>${VENDOR_SLA_STATUS_TH.new} <b class="text-emerald-400">${c.new}</b></span>
            <span>${VENDOR_SLA_STATUS_TH.changed} <b class="text-amber-400">${c.changed}</b></span>
            <span>${VENDOR_SLA_STATUS_TH.skipped} <b>${c.skipped}</b></span>
            <span>${VENDOR_SLA_STATUS_TH.same} <b>${c.same}</b></span>
            <span>${VENDOR_SLA_STATUS_TH.missing} <b>${c.missing}</b></span>
            <span>${T('อ่านไม่ออก', 'Unreadable')} <b class="text-red-400">${c.errors}</b></span>
            <span>${T('รหัสซ้ำในไฟล์', 'Duplicate IDs in file')} <b>${c.duplicates}</b></span>
        </div>`;
    // แสดงเฉพาะรายการที่ต้องดู (ไม่แสดงแถวที่เท่าเดิม) ไม่เกิน 300 แถว
    const order = { changed: 0, skipped: 1, new: 2, missing: 3 };
    const rows = data.items.filter(x => x.status !== 'same')
        .sort((a, b) => order[a.status] - order[b.status]).slice(0, 300);
    const itemRows = rows.map(x => `<tr class="border-t border-slate-800">
        <td class="py-1 pr-3">${escapeHtml(x.incident_id)}${x.duplicate ? ` <span class="text-slate-500">(${T('ซ้ำ', 'duplicate')})</span>` : ''}</td>
        <td class="py-1 pr-3">${escapeHtml(VENDOR_SLA_STATUS_TH[x.status] || x.status)}</td>
        <td class="py-1 pr-3">${escapeHtml(fmt(x.current))}</td>
        <td class="py-1">${escapeHtml(fmt(x.minutes))}</td></tr>`).join('');
    const errRows = (data.errors || []).slice(0, 100).map(e => `<tr class="border-t border-slate-800 text-red-400">
        <td class="py-1 pr-3">${T('แถว', 'Row')} ${e.row}: ${escapeHtml(e.incident_id || '—')}</td>
        <td class="py-1 pr-3">${escapeHtml(e.reason)}</td>
        <td class="py-1" colspan="2">${escapeHtml(e.value)}</td></tr>`).join('');
    const table = (itemRows || errRows) ? `
        <table class="w-full text-left">
            <thead class="text-slate-400"><tr><th class="pr-3">Ticket</th><th class="pr-3">${T('ผล', 'Result')}</th><th class="pr-3">${T('ค่าเดิม', 'Current')}</th><th>${T('ค่าในไฟล์', 'In File')}</th></tr></thead>
            <tbody class="text-slate-200">${errRows}${itemRows}</tbody>
        </table>` : '';
    document.getElementById('vendorSlaPreview').innerHTML = summary + table;
}

// 🏷️ ตัวกรองชื่อเหตุการณ์ (แสดงเป็นป้ายใต้แถวตัวกรอง กด ✕ เพื่อล้าง)
function renderPolicyChip() {
    const chip = document.getElementById('policyFilterChip');
    if (!chip) return;
    chip.classList.toggle('hidden', !historyPolicyFilter);
    chip.innerHTML = historyPolicyFilter
        ? `<span class="text-slate-400">${T('กรองชื่อเหตุการณ์', 'Event filter')}:</span> <strong class="text-sky-300 break-all">${escapeHtml(historyPolicyFilter)}</strong>
           <button onclick="clearPolicyFilter()" title="${T('ล้างตัวกรองนี้', 'Clear this filter')}" class="ml-1 px-1.5 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200"><i class="ic ic-x"></i> ${T('ล้าง', 'Clear')}</button>`
        : '';
}

// ตั้งตัวกรองชื่อเหตุการณ์ (เช่น มาจากการคลิกกราฟ)
function setPolicyFilter(name) {
    historyPolicyFilter = String(name || '').trim();
    renderPolicyChip();
}

// ล้างตัวกรองชื่อเหตุการณ์
function clearPolicyFilter() {
    setPolicyFilter('');
    filterHistoryTable();
}

// ⚖️ มุมมอง Severity ของตาราง: internal (ตามระเบียบ) / vendor / compare (แสดงทั้งสองค่า)
function getSeverityView() {
    return document.getElementById('severityViewSelect')?.value || 'internal';
}

// Severity ที่ vendor ให้ของ Ticket
function vendorSevOf(item) {
    const s = String(item.vendor_severity || 'low').toLowerCase();
    return s === 'info' ? 'low' : s;   // Info นับรวมใน Low เหมือน Tab 4
}

// Severity ภายในตามระเบียบบริษัทของ Ticket
function internalSevOf(item) {
    return String(item.internal_severity || item.vendor_severity || 'low').toLowerCase();
}

// เมื่อเปลี่ยนมุมมอง Severity (Internal/Vendor/เปรียบเทียบ) ให้ปรับหัวตารางและวาดใหม่
function onSeverityViewChange() {
    const view = getSeverityView();
    document.getElementById('mismatchOnlyWrap')?.classList.toggle('hidden', view !== 'compare');
    const header = document.getElementById('severityHeader');
    if (header) header.textContent = view === 'vendor' ? 'Severity (Vendor)' : view === 'compare' ? 'Vendor → Internal' : 'Severity (Internal)';
    filterHistoryTable();
}

// 🔎 รวมข้อความที่ใช้ค้นหาของแต่ละเคส (ตัวพิมพ์เล็ก) เฉพาะคอลัมน์ที่เห็นในตาราง
// ไม่ค้นฟิลด์ในหน้ารายละเอียด (remark, review_reasons, mitre) เพราะทำให้ค้นชื่อเหตุการณ์แล้วได้ Ticket ที่ไม่ตรง
function caseSearchText(item) {
    const statusTh = (STATUS_LABELS[item.status] || STATUS_LABELS.pending).th;
    const rawTime = item.event_timestamp || item.created_at || '';
    return [
        item.incident_id, item.policy_name,
        item.vendor_severity, item.internal_severity,
        item.hostname, item.account_name, item.source_address, item.destination_address,
        item.verdict, item.override_verdict,
        item.status, statusTh, item.assigned_team,
        rawTime, formatDateTime(rawTime),
        item.needs_review ? 'รอตรวจสอบ needs review' : ''
    ].map(v => String(v ?? '')).join(' \n ').toLowerCase();
}

let historySearchTimer = null;
// รอจังหวะพิมพ์เสร็จก่อนค้นหา จะได้ไม่วาดตารางทุกตัวอักษร
function onHistorySearchInput() {
    clearTimeout(historySearchTimer);
    historySearchTimer = setTimeout(filterHistoryTable, 200);   // รอให้หยุดพิมพ์ก่อนค่อยกรอง
}

// 🌐 คอลัมน์ IP: แสดง Source / Destination (ไม่มี = ไม่แสดงบรรทัดนั้น) พร้อมป้าย malicious / suspicious ตามผล Threat Intel (เกณฑ์ดูใน levelOf ด้านล่าง)
// หมายเหตุ: DB เก็บ VirusTotal รวมทุก IP ของเคส (ไม่แยกรายตัว) ป้ายฝั่ง Source จึงอิงค่ารวม ส่วน Destination อิงคะแนน AbuseIPDB ของฝั่งนั้นเท่านั้น
// ป้าย malicious / suspicious ของ IP ฝั่ง Source / Destination ('' = ไม่มีป้าย) ใช้ทั้งคอลัมน์ IP และตัวกรอง IP / URL Intel ให้เกณฑ์ตรงกันเสมอ
function ipBadgeLevels(item) {
    const checked = ['ok', 'partial'].includes(item.intel_status);
    const vtMal = Number(item.vt_malicious_count || 0), vtSus = Number(item.vt_suspicious_count || 0);
    const vtHit = vtMal >= 2 || (vtMal + vtSus) >= 3;
    // ป้ายตามคะแนน AbuseIPDB (เจ้าของกำหนด 16 พ.ย. 2026): >= 75 = malicious, 1-74 = suspicious;
    // VirusTotal เจอแต่ AbuseIPDB ไม่ถึง = suspicious (VirusTotal ใช้กับฝั่ง Source เพราะ DB เก็บค่ารวม)
    const levelOf = (score, vt) => !checked ? '' : score >= 75 ? 'malicious' : (score >= 1 || vt) ? 'suspicious' : '';
    return { src: levelOf(Number(item.src_abuse_score || 0), vtHit), dst: levelOf(Number(item.dest_abuse_score || 0), false) };
}

// 🛡️ ระดับ Threat Intel ของทั้ง Ticket (IP + URL + hash ไฟล์) สำหรับตัวกรอง IP / URL / Hash Intel ได้ค่าเดียวต่อ Ticket เรียงจากร้ายสุด:
// malicious > suspicious > not_checked (มีของให้ตรวจแต่ตรวจไม่สำเร็จ/ไม่ครบ ผล 0 ไม่ได้แปลว่าปลอดภัย) > clean > none (ไม่มี IP สาธารณะ/URL)
// URL: is_malicious (VT malicious >= 2 หรือ malicious+suspicious >= 3 เกณฑ์เดียวกับ backend ที่ติดธง) = malicious, VT เจอน้อยกว่านั้น = suspicious
function intelLevelOf(item) {
    const ip = ipBadgeLevels(item);
    let urls = [];
    try { urls = JSON.parse(item.url_intel_details || '[]'); } catch (e) { urls = []; }
    if (!Array.isArray(urls)) urls = [];
    // hash ไฟล์ (hash_intel_details) ใช้เกณฑ์เดียวกับ URL จึงรวมเป็นรายการเดียวกัน
    let hashes = [];
    try { hashes = JSON.parse(item.hash_intel_details || '[]'); } catch (e) { hashes = []; }
    if (Array.isArray(hashes)) urls = urls.concat(hashes);
    const urlMal = urls.some(d => d.status === 'ok' && (d.is_malicious || Number(d.vt_malicious || 0) >= 2
        || Number(d.vt_malicious || 0) + Number(d.vt_suspicious || 0) >= 3));
    const urlSus = urls.some(d => d.status === 'ok' && Number(d.vt_malicious || 0) + Number(d.vt_suspicious || 0) >= 1);
    if (ip.src === 'malicious' || ip.dst === 'malicious' || urlMal) return 'malicious';
    if (ip.src === 'suspicious' || ip.dst === 'suspicious' || urlSus) return 'suspicious';
    // IP: ok = ตรวจครบ, no_public_ip = ไม่มีให้ตรวจ, ค่าอื่น (partial / unavailable / ไม่มีค่า เช่นกลุ่มนำเข้าจาก Excel) = ตรวจไม่ครบ
    const ipState = item.intel_status === 'ok' ? 'clean' : item.intel_status === 'no_public_ip' ? 'none' : 'not_checked';
    // URL ที่ VirusTotal ไม่มีข้อมูล / เกินจำนวนที่ตรวจ / ตรวจไม่สำเร็จ = ตรวจไม่ครบ
    const urlState = !urls.length ? 'none' : urls.some(d => d.status !== 'ok') ? 'not_checked' : 'clean';
    if (ipState === 'not_checked' || urlState === 'not_checked') return 'not_checked';
    if (ipState === 'clean' || urlState === 'clean') return 'clean';
    return 'none';
}

function historyIpCell(item) {
    const isIp = v => { const s = String(v ?? '').trim(); return s && !['n/a', 'none', 'unknown', '—', '-'].includes(s.toLowerCase()); };
    // บางเคสมีหลาย IP (เช่น brute force จากหลายร้อย IP) แยกด้วย , ; หรือช่องว่าง
    const listOf = v => String(v ?? '').split(/[,;\s]+/).map(s => s.trim()).filter(isIp);
    const { src: srcLevel, dst: dstLevel } = ipBadgeLevels(item);
    const BADGES = {
        malicious: ' <span class="px-1.5 py-0.5 rounded border border-red-800/80 bg-red-950/80 text-red-400 text-[11px] font-bold">malicious</span>',
        suspicious: ' <span class="px-1.5 py-0.5 rounded border border-yellow-800/70 bg-amber-950/80 text-yellow-400 text-[11px] font-bold">suspicious</span>',
    };
    const MAX_SHOW = 2;
    const group = (label, ips, level) => {
        if (!ips.length) return '';
        const badge = BADGES[level] || '';
        const lbl = `<span class="text-slate-500 text-[11px]">${label}</span>`;
        if (ips.length === 1) {
            // ใช้รูปแบบเดียวกับหลาย IP (ป้ายอยู่บรรทัดหัวกลุ่ม) กันบรรทัดยาวเกินคอลัมน์จนล้นไปทับคอลัมน์ Verdict
            return `<div class="whitespace-nowrap">${lbl}${badge}</div><div class="text-slate-200 whitespace-nowrap">${escapeHtml(ips[0])}</div>`;
        }
        // หลาย IP: หัวกลุ่ม (จำนวน + ป้าย) แล้วแสดงแค่ไม่กี่ตัวแรก ที่เหลือดูได้เมื่อเอาเมาส์ชี้ หรือในหน้ารายละเอียด
        const shown = ips.slice(0, MAX_SHOW).map(ip => `<div class="text-slate-200 whitespace-nowrap">${escapeHtml(ip)}</div>`).join('');
        const more = ips.length > MAX_SHOW
            ? `<div class="text-slate-400 text-[11px]" title="${escapeHtml(ips.join(', '))}">+${ips.length - MAX_SHOW} ${T('IP อื่น (ชี้เพื่อดูทั้งหมด)', 'more IPs (hover to see all)')}</div>` : '';
        return `<div class="whitespace-nowrap">${lbl} <span class="text-slate-400 text-[11px]">${ips.length} IP</span>${badge}</div>${shown}${more}`;
    };
    const html = group('SRC', listOf(item.source_address), srcLevel) + group('DST', listOf(item.destination_address), dstLevel);
    return html || '<span class="text-slate-500">—</span>';
}
// 🖱️ คลิกที่แถว = เปิดรายละเอียดเคส (ไม่ทำงานเมื่อคลิกปุ่ม/ช่องติ๊ก หรือกำลังลากเลือกข้อความ)
function onHistoryRowClick(ev, tr) {
    if (ev.target.closest('button, input, a, select, textarea')) return;
    if (window.getSelection && String(window.getSelection()).trim()) return;
    if (tr.dataset.id) openCaseDetail(tr.dataset.id);
}

// 🔍 ฟังก์ชันกรองข้อมูลตาม Date Range และ Severity
// 🎛️ แผงตัวกรอง History: ปุ่มในแผงสร้างจาก <select> ที่ซ่อนไว้ ค่าจริงยังอยู่ใน select เดิม
// (filterHistoryTable / Export / การคลิกกราฟจาก Dashboard-Executive อ่าน-ตั้งค่า select ตามเดิม แล้ว syncHistFilterUi วาดปุ่ม+ป้ายตาม)
function buildHistPills() {
    document.querySelectorAll('.hist-pills[data-for]').forEach(box => {
        const sel = document.getElementById(box.dataset.for);
        if (!sel || box.childElementCount) return;
        box.innerHTML = [...sel.options].map(o =>
            `<button type="button" class="hist-pill" data-value="${escapeHtml(o.value)}">${escapeHtml(o.textContent)}</button>`).join('');
    });
}

// ค่าที่เลือกของ select แบบเลือกได้หลายค่า (เช่น Status) ไม่นับ ALL; คืน [] = ไม่กรอง
// select ธรรมดาก็ใช้ได้ (ได้ค่าเดียว)
function histMultiValues(id) {
    const sel = document.getElementById(id);
    if (!sel) return [];
    return [...sel.options].filter(o => o.selected && o.value !== 'ALL').map(o => o.value);
}

// กดปุ่มในแผง = ตั้งค่า select ที่ซ่อนอยู่ แล้วกรองทันที
function onHistPillClick(e) {
    const btn = e.target.closest('.hist-pills .hist-pill');
    if (!btn) return;
    const sel = document.getElementById(btn.closest('.hist-pills').dataset.for);
    if (!sel) return;
    if (sel.multiple) {
        // เลือกได้หลายค่า: กด All = ล้าง, กดค่าอื่น = สลับเปิด/ปิดค่านั้น; ไม่เหลือค่าไหนหรือเลือกครบทุกค่า = กลับเป็น All
        const opts = [...sel.options], allOpt = opts.find(o => o.value === 'ALL');
        const others = opts.filter(o => o.value !== 'ALL');
        if (btn.dataset.value === 'ALL') {
            opts.forEach(o => { o.selected = o === allOpt; });
        } else {
            const o = others.find(x => x.value === btn.dataset.value);
            if (o) o.selected = !o.selected;
            const n = others.filter(x => x.selected).length;
            if (n === 0 || n === others.length) opts.forEach(x => { x.selected = x === allOpt; });
            else if (allOpt) allOpt.selected = false;
        }
        filterHistoryTable();
        return;
    }
    if (sel.value === btn.dataset.value) return;
    sel.value = btn.dataset.value;
    if (sel.id === 'severityViewSelect') onSeverityViewChange(); else filterHistoryTable();
}

// ป้ายตัวกรองที่ใช้อยู่ (แสดงใต้ช่องค้นหา) key = ตัวกรองที่จะล้างเมื่อกด ✕
function histActiveFilterList() {
    const val = id => document.getElementById(id)?.value || '';
    const text = id => { const s = document.getElementById(id); return s ? (s.options[s.selectedIndex]?.textContent || s.value) : ''; };
    const list = [];
    if (val('startDateFilter') || val('endDateFilter'))
        list.push({ key: 'date', label: `Date: ${val('startDateFilter') || 'any'} to ${val('endDateFilter') || 'now'}` });
    if (val('severityViewSelect') && val('severityViewSelect') !== 'internal')
        list.push({ key: 'severityViewSelect', label: `Rated by: ${text('severityViewSelect')}` });
    if (getSeverityView() === 'compare' && document.getElementById('mismatchOnlyCheck')?.checked)
        list.push({ key: 'mismatch', label: T('เฉพาะที่ไม่ตรงกัน', 'Mismatches only') });
    // ตัวกรองแบบเลือกได้หลายค่า: ป้ายแสดงทุกค่าที่เลือก
    [['severitySelectFilter', 'Severity'], ['statusSelectFilter', 'Status'], ['intelSelectFilter', 'IP / URL / Hash Intel']].forEach(([id, name]) => {
        const sel = document.getElementById(id);
        const picked = sel ? [...sel.options].filter(o => o.selected && o.value !== 'ALL').map(o => o.textContent) : [];
        if (picked.length) list.push({ key: id, label: `${name}: ${picked.join(', ')}` });
    });
    [['verdictSelectFilter', 'Verdict'], ['vendorSlaSelectFilter', 'Vendor SLA'],
     ['teamSelectFilter', 'Team'], ['reviewSelectFilter', 'Review']].forEach(([id, name]) => {
        if (val(id) && val(id) !== 'ALL') list.push({ key: id, label: `${name}: ${text(id)}` });
    });
    return list;
}

// วาดปุ่มที่เลือกอยู่ในแผง + ป้ายตัวกรอง + ตัวเลขบนปุ่ม "ตัวกรอง" ให้ตรงกับค่าใน select
function syncHistFilterUi() {
    buildHistPills();
    document.querySelectorAll('.hist-pills[data-for]').forEach(box => {
        const sel = document.getElementById(box.dataset.for);
        const on = sel?.multiple ? [...sel.options].filter(o => o.selected).map(o => o.value) : [sel?.value];
        if (sel?.multiple && !on.length) on.push('ALL');
        box.querySelectorAll('.hist-pill').forEach(b => b.classList.toggle('is-on', on.includes(b.dataset.value)));
    });
    document.querySelectorAll('select.hist-filter').forEach(sel => sel.classList.toggle('is-active', sel.value !== 'ALL'));

    const list = histActiveFilterList();
    const badge = document.getElementById('histFilterCount');
    if (badge) { badge.textContent = list.length; badge.classList.toggle('hidden', !list.length); }
    const chips = document.getElementById('histActiveChips');
    if (chips) {
        chips.classList.toggle('hidden', !list.length);
        chips.innerHTML = list.length
            ? '<span class="text-slate-500">Active filters:</span> ' + list.map(f =>
                `<span class="hist-chip">${escapeHtml(f.label)}<button type="button" data-clear="${escapeHtml(f.key)}" title="${T('ล้างตัวกรองนี้', 'Clear this filter')}"><i class="ic ic-x"></i></button></span>`).join('')
              + ' <button type="button" data-clear="ALL" class="hist-chip-clear">Clear all</button>'
            : '';
    }
}

// กด ✕ บนป้าย = ล้างตัวกรองนั้นตัวเดียว
function onHistChipClick(e) {
    const btn = e.target.closest('[data-clear]');
    if (!btn) return;
    const key = btn.dataset.clear;
    if (key === 'ALL') { resetHistoryFilters(); return; }
    if (key === 'date') {
        document.getElementById('startDateFilter').value = '';
        document.getElementById('endDateFilter').value = '';
    } else if (key === 'mismatch') {
        document.getElementById('mismatchOnlyCheck').checked = false;
    } else if (key === 'severityViewSelect') {
        document.getElementById('severityViewSelect').value = 'internal';
        onSeverityViewChange();
        return;
    } else {
        const sel = document.getElementById(key);
        if (sel) sel.value = 'ALL';
    }
    filterHistoryTable();
}

function toggleHistFilterPanel() {
    const panel = document.getElementById('histFilterPanel');
    if (!panel) return;
    const open = panel.classList.contains('hidden');
    panel.classList.toggle('hidden', !open);
    document.getElementById('histFilterBtn')?.setAttribute('aria-expanded', String(open));
    if (open) syncHistFilterUi();
}

function closeHistFilterPanel() {
    document.getElementById('histFilterPanel')?.classList.add('hidden');
    document.getElementById('histFilterBtn')?.setAttribute('aria-expanded', 'false');
}

// กดนอกแผง หรือกด Esc = ปิดแผง (กดในแผง/ปุ่มตัวกรองเองไม่ปิด)
document.addEventListener('click', e => {
    const panel = document.getElementById('histFilterPanel');
    if (!panel || panel.classList.contains('hidden')) return;
    if (!e.target.closest('#histFilterWrap')) closeHistFilterPanel();
});
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeHistFilterPanel(); });
// ปุ่มในแผงและป้ายตัวกรองถูกสร้างใหม่ด้วย JS จึงดักคลิกที่ document แทนการใส่ onclick ทีละปุ่ม
document.addEventListener('click', e => {
    if (e.target.closest('#histFilterPanel')) onHistPillClick(e);
    else if (e.target.closest('#histActiveChips')) onHistChipClick(e);
});

function filterHistoryTable() {
    syncHistFilterUi();
    const startDateVal = document.getElementById('startDateFilter')?.value;
    const endDateVal = document.getElementById('endDateFilter')?.value;
    const severityVals = histMultiValues('severitySelectFilter').map(s => s.toLowerCase());   // [] = ทุกระดับ
    const verdictVal = document.getElementById('verdictSelectFilter')?.value || 'ALL';
    const vendorSlaVal = document.getElementById('vendorSlaSelectFilter')?.value || 'ALL';
    const statusVals = histMultiValues('statusSelectFilter');   // [] = ทุกสถานะ
    const intelVals = histMultiValues('intelSelectFilter');     // [] = ไม่กรอง
    const teamVal = document.getElementById('teamSelectFilter')?.value || 'ALL';
    const reviewVal = document.getElementById('reviewSelectFilter')?.value || 'ALL';
    const sevView = getSeverityView();
    const mismatchOnly = sevView === 'compare' && !!document.getElementById('mismatchOnlyCheck')?.checked;
    const searchTerms =(document.getElementById('historySearchInput')?.value || '').toLowerCase().split(/\s+/).filter(Boolean);

    filteredIncidentsData = rawIncidentsData.filter(item => {
        const rawDate = item.event_timestamp || item.created_at;
        // ใช้วันที่ในข้อความตรงๆ (YYYY-MM-DD) ไม่แปลงผ่าน UTC ไม่งั้นเคสช่วง 00:00-07:00 จะถูกนับเป็นวันก่อนหน้า
        const itemDateStr = rawDate
            ? (/^\d{4}-\d{2}-\d{2}/.test(String(rawDate)) ? String(rawDate).slice(0, 10) : new Date(rawDate).toISOString().split('T')[0])
            : '';

        if (startDateVal && itemDateStr < startDateVal) return false;
        if (endDateVal && itemDateStr > endDateVal) return false;

        // Severity: ตามมุมมองที่เลือก (Internal / Vendor / เปรียบเทียบ = ตรงถ้าฝั่งใดฝั่งหนึ่งเป็นค่านั้น)
        const vSev = vendorSevOf(item), iSev = internalSevOf(item);
        // เลือกหลายระดับ = ตรงระดับใดระดับหนึ่ง
        if (severityVals.length) {
            const ok = sevView === 'vendor' ? severityVals.includes(vSev)
                : sevView === 'compare' ? (severityVals.includes(vSev) || severityVals.includes(iSev))
                : severityVals.includes(iSev);
            if (!ok) return false;
        }
        if (mismatchOnly && vSev === iSev) return false;

        // ชื่อเหตุการณ์ตรงตัว (จัดรูปแบบเดียวกับ Tab 4: ตัดช่องว่าง ไม่สนตัวพิมพ์ ว่าง = Unknown Policy)
        if (historyPolicyFilter && ((String(item.policy_name || '').trim() || 'Unknown Policy').toLowerCase() !== historyPolicyFilter.toLowerCase())) return false;

        // Verdict สุดท้าย (override_verdict ถ้ามี ไม่งั้น verdict) เหมือนที่แสดงในตาราง
        if (verdictVal !== 'ALL' && (item.override_verdict || item.verdict) !== verdictVal) return false;

        // ผลเทียบ SLA Response ของ vendor (vendorSlaStatusOf ใน historycase.js)
        if (vendorSlaVal !== 'ALL' && vendorSlaStatusOf(item) !== vendorSlaVal) return false;

        // สถานะเคส (เคสที่ไม่มีค่าถือเป็น pending เหมือนที่แสดงในตาราง)
        if (statusVals.length && !statusVals.includes(item.status || 'pending')) return false;

        // ผล Threat Intel ของ IP + URL (เลือกหลายค่า = ตรงค่าใดค่าหนึ่ง)
        if (intelVals.length && !intelVals.includes(intelLevelOf(item))) return false;

        // ธงรอตรวจสอบ (needs_review)
        if (reviewVal === 'REVIEW' && !item.needs_review) return false;
        if (reviewVal === 'REVIEW_RISK' && reviewKindOf(item) !== 'risk') return false;
        if (reviewVal === 'REVIEW_DATA' && reviewKindOf(item) !== 'data') return false;
        if (reviewVal === 'REVIEW_EXCEL' && reviewKindOf(item) !== 'excel') return false;
        if (reviewVal === 'REVIEW_AI' && reviewKindOf(item) !== 'ai') return false;
        if (reviewVal === 'OK' && item.needs_review) return false;

        // ทีมที่รับเคส (NONE = ยังไม่มีทีม)
        if (teamVal === 'NONE' && String(item.assigned_team || '').trim()) return false;
        if (teamVal !== 'ALL' && teamVal !== 'NONE' && (item.assigned_team || '') !== teamVal) return false;

        // ค้นหา: ต้องเจอทุกคำที่พิมพ์ (คั่นด้วยช่องว่าง)
        if (searchTerms.length) {
            const hay = caseSearchText(item);
            if (!searchTerms.every(t => hay.includes(t))) return false;
        }

        return true;
    });

    currentPage = 1; // รีเซ็ตไปหน้าแรกเมื่อมีการเปลี่ยน Filter
    renderPaginatedTable();
}

// ล้างตัวกรองและช่องค้นหาทั้งหมดของ History
function resetHistoryFilters() {
    if (document.getElementById('startDateFilter')) document.getElementById('startDateFilter').value = '';
    if (document.getElementById('endDateFilter')) document.getElementById('endDateFilter').value = '';
    if (document.getElementById('severitySelectFilter')) document.getElementById('severitySelectFilter').value = 'ALL';
    if (document.getElementById('verdictSelectFilter')) document.getElementById('verdictSelectFilter').value = 'ALL';
    if (document.getElementById('vendorSlaSelectFilter')) document.getElementById('vendorSlaSelectFilter').value = 'ALL';
    if (document.getElementById('statusSelectFilter')) document.getElementById('statusSelectFilter').value = 'ALL';
    if (document.getElementById('intelSelectFilter')) document.getElementById('intelSelectFilter').value = 'ALL';
    if (document.getElementById('teamSelectFilter')) document.getElementById('teamSelectFilter').value = 'ALL';
    if (document.getElementById('reviewSelectFilter')) document.getElementById('reviewSelectFilter').value = 'ALL';
    setPolicyFilter('');
    if (document.getElementById('severityViewSelect')) document.getElementById('severityViewSelect').value = 'internal';
    if (document.getElementById('mismatchOnlyCheck')) document.getElementById('mismatchOnlyCheck').checked = false;
    document.getElementById('mismatchOnlyWrap')?.classList.add('hidden');
    const sevHeader = document.getElementById('severityHeader');
    if (sevHeader) sevHeader.textContent = 'Severity (Internal)';
    if (document.getElementById('historySearchInput')) document.getElementById('historySearchInput').value = '';
    filterHistoryTable();
}

// 📄 ฟังก์ชันคำนวณและตัดข้อมูลเฉพาะหน้านั้นๆ มาแสดงผล
function renderPaginatedTable() {
    const tableBody = document.getElementById('historyTableBody');
    if (!tableBody) return;

    const totalItems = filteredIncidentsData.length;
    const totalPages = Math.ceil(totalItems / rowsPerPage) || 1;

    // กันไม่ให้ currentPage เกินช่วงจำนวนหน้า
    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;

    const startIndex = (currentPage - 1) * rowsPerPage;
    const endIndex = Math.min(startIndex + rowsPerPage, totalItems);
    const pageItems = filteredIncidentsData.slice(startIndex, endIndex);

    if (totalItems === 0) {
        tableBody.innerHTML = `<tr><td colspan="11" class="text-center py-8 text-slate-500 font-mono text-xs">${T('ไม่พบข้อมูลประวัติตามเงื่อนไขที่กรอง', 'No history matches the current filters')}</td></tr>`;
    } else {
        tableBody.innerHTML = pageItems.map(item => {
            const finalVerdict = item.override_verdict || item.verdict || 'Under Review';
            const isTP = finalVerdict === 'True Positive';
            const badgeClass = isTP ? 'bg-red-950/80 text-red-400 border-red-800/80' : 'bg-emerald-950/80 text-emerald-400 border-emerald-800/80';
            const sevView = getSeverityView();
            const severity = item.internal_severity || item.vendor_severity || item.severity || 'Low';
            const differs = vendorSevOf(item) !== internalSevOf(item);
            const severityCell = sevView === 'vendor'
                ? getNotionSeverityBadge(item.vendor_severity || 'Low')
                : sevView === 'compare'
                    ? `<span class="inline-flex flex-wrap items-center gap-1.5 ${differs ? 'bg-amber-950/30 border border-amber-800/50 rounded-lg px-1.5 py-0.5' : ''}">${getNotionSeverityBadge(item.vendor_severity || 'Low')}<span class="text-slate-500">→</span>${getNotionSeverityBadge(severity)}</span>`
                    : getNotionSeverityBadge(severity);
            const displayTimestamp = formatDateTime(item.event_timestamp || item.created_at || 'N/A');
            const ipCell = historyIpCell(item);

            return `
                <tr data-id="${escapeHtml(String(item.incident_id || ''))}" onclick="onHistoryRowClick(event, this)" title="${T('คลิกที่แถวเพื่อดูรายละเอียด / แก้ไขข้อมูล Ticket', 'Click the row to view / edit the Ticket')}"
                    class="border-b border-slate-800/60 hover:bg-slate-900/50 transition-colors text-[13px] font-mono cursor-pointer">
                    <td class="py-3 px-4"><input type="checkbox" class="accent-sky-500"
                        data-id="${escapeHtml(String(item.incident_id || ''))}"
                        ${selectedCaseIds.has(String(item.incident_id)) ? 'checked' : ''}
                        onchange="toggleSelectCase(this.dataset.id, this.checked)"></td>
                    <td class="py-3 px-4 whitespace-nowrap">
                        <button data-id="${escapeHtml(String(item.incident_id || ''))}" onclick="openCaseDetail(this.dataset.id)"
                            title="${T('ดูรายละเอียด / แก้ไขข้อมูล Ticket', 'View / edit Ticket')}"
                            class="text-sky-400 hover:text-sky-300 hover:underline text-left">${escapeHtml(item.incident_id || 'N/A')}</button>
                    </td>
                    <td class="py-3 px-4 text-slate-200 whitespace-nowrap">${escapeHtml(displayTimestamp).replace(', ', ',<br>')}</td>
                    <td class="py-3 px-4 text-slate-200 max-w-[260px] truncate" title="${escapeHtml(item.policy_name || '')}">${escapeHtml(item.policy_name || '—')}</td>
                    <td class="py-3 px-4 whitespace-nowrap">${severityCell}</td>
                    <td class="py-3 px-4 text-slate-200 break-words">${escapeHtml(item.hostname || 'N/A')}</td>
                    <td class="py-3 px-4 text-slate-200 break-words">${escapeHtml(item.account_name || item.username || 'N/A')}</td>
                    <td class="py-3 px-4">${ipCell}</td>
                    <td class="py-3 px-4 whitespace-nowrap">
                        <span class="px-2.5 py-1 rounded border text-[11px] font-bold tracking-wide uppercase ${badgeClass}">
                            ${escapeHtml(finalVerdict)}
                        </span>
                    </td>
                    <td class="py-3 px-4 whitespace-nowrap">${getStatusBadge(item.status)}</td>
                    <td class="py-3 px-4 text-slate-200 break-words">${escapeHtml(item.assigned_team || '—')}</td>
                </tr>
            `;
        }).join('');
    }

    updateBulkBar(pageItems);

    // 🎯 อัปเดต UI Pagination Bar
    const pageInfoDisplay = document.getElementById('pageInfoDisplay');
    const currentPageBadge = document.getElementById('currentPageBadge');
    const btnPrev = document.getElementById('btnPrevPage');
    const btnNext = document.getElementById('btnNextPage');

    if (pageInfoDisplay) {
        pageInfoDisplay.innerText = totalItems > 0 
            ? `Showing ${startIndex + 1}-${endIndex} of ${totalItems} entries` 
            : `Showing 0-0 of 0 entries`;
    }

    if (currentPageBadge) {
        currentPageBadge.innerText = `Page ${currentPage} / ${totalPages}`;
    }

    if (btnPrev) btnPrev.disabled = (currentPage <= 1);
    if (btnNext) btnNext.disabled = (currentPage >= totalPages || totalItems === 0);
    const btnFirst = document.getElementById('btnFirstPage');
    const btnLast = document.getElementById('btnLastPage');
    if (btnFirst) btnFirst.disabled = (currentPage <= 1);
    if (btnLast) btnLast.disabled = (currentPage >= totalPages || totalItems === 0);
}


// ⏮ ⏭ ปุ่มไปหน้าแรก / หน้าสุดท้าย (renderPaginatedTable จำกัดเลขหน้าให้อยู่ในช่วงเอง)
function goToPage(where) {
    currentPage = where === 'last' ? Number.MAX_SAFE_INTEGER : 1;
    changePage(0);
}

// ◀ ▶ ปุ่มสลับหน้า (พร้อม Scroll ขึ้นบนสุดของตาราง)
function changePage(direction) {
    currentPage += direction;
    renderPaginatedTable();

    // 🎯 สั่งให้หน้าจอ Scroll เลื่อนขึ้นไปที่หัวตาราง Tab 3
    const tableHeader = document.getElementById('mainPage-history');
    if (tableHeader) {
        tableHeader.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
}
