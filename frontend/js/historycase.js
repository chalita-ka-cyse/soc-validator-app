// =========================================================
// 📄 CASE STATUS & DETAIL MODALS (js/historycase.js) แยกจาก history.js — ต้องโหลดหลัง history.js
// =========================================================

// แปลงเวลาข้อความ YYYY-MM-DD HH:MM:SS เป็นรูปแบบของช่อง datetime-local
function toDateTimeLocal(v, withSeconds) {
    // "2026-09-30 10:00:00" -> "2026-09-30T10:00" (รูปแบบของ input datetime-local) withSeconds = เก็บวินาทีด้วย
    return v ? String(v).replace(' ', 'T').slice(0, withSeconds ? 19 : 16) : '';
}

// ⚙️ ส่วนตั้งสถานะเคส / ทีมที่รับเรื่อง / เวลารับทราบ-ปิดงาน อยู่ในหน้ารายละเอียดเคส (เดิมเป็นปุ่ม + หน้าต่างแยก)
function caseStatusSectionHtml(item) {
    const selCls = 'w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-sky-500';
    const status = item.status || 'pending';
    const opt = (value, label, cur) => `<option value="${value}" ${cur === value ? 'selected' : ''}>${label}</option>`;
    const timeCls = 'w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-sky-500';
    return `
        <div class="mt-3 border border-slate-800 rounded-lg p-3 bg-slate-900/40">
            <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                    <label class="block text-xs font-mono text-slate-300 mb-1">${T('สถานะ', 'Status')}:</label>
                    <select id="csf_status" onchange="onCaseStatusChange()" class="${selCls} text-sky-300">
                        ${opt('pending', T('รอดำเนินการ', 'Pending'), status)}${opt('in_progress', T('กำลังดำเนินการ', 'In Progress'), status)}${opt('closed', T('ปิดแล้ว', 'Closed'), status)}
                    </select>
                </div>
                <div>
                    <label class="block text-xs font-mono text-slate-300 mb-1">${T('ทีมที่รับเรื่อง', 'Assigned Team')}:</label>
                    <select id="csf_team" class="${selCls} text-slate-200">
                        ${opt('', T('— ยังไม่ระบุ —', '— Not set —'), item.assigned_team || '')}${opt('Security', 'Security', item.assigned_team)}${opt('Infra', 'Infra', item.assigned_team)}${opt('Security / Infra', 'Security / Infra', item.assigned_team)}${opt('Security / Support', 'Security / Support', item.assigned_team)}
                    </select>
                </div>
            </div>
            <div id="csf_times" class="hidden mt-3">
                <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div class="flex flex-col justify-end">
                        <label class="block text-xs font-mono text-slate-300 mb-1">${T('เวลารับทราบ (SLA นับจากเวลานี้)', 'Acknowledged At (SLA counts from here)')}:</label>
                        <input type="datetime-local" id="csf_ack" value="${escapeHtml(toDateTimeLocal(item.acknowledged_at))}" class="${timeCls}">
                    </div>
                    <div id="csf_resolved_box" class="hidden flex flex-col justify-end">
                        <label class="block text-xs font-mono text-slate-300 mb-1">${T('เวลาปิดงาน', 'Resolved At')}:</label>
                        <input type="datetime-local" id="csf_res" value="${escapeHtml(toDateTimeLocal(item.resolved_at))}" class="${timeCls}">
                    </div>
                </div>
                <div class="text-[11px] font-mono text-slate-500 mt-1">${T('เว้นว่าง = ใช้เวลาปัจจุบัน', 'Leave blank = current time')}</div>
            </div>
            <div class="flex items-center gap-3 mt-3">
                <button onclick="saveCaseStatus()" class="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-mono font-bold"><i class="ic ic-save"></i> ${T('บันทึกสถานะ', 'Save Status')}</button>
                <span id="csf_msg" class="text-xs font-mono text-slate-400"></span>
            </div>
        </div>`;
}

// รอดำเนินการ = ไม่มีเวลา, กำลังดำเนินการ = มีเวลารับทราบ, ปิดแล้ว = มีทั้งเวลารับทราบและเวลาปิด
function onCaseStatusChange() {
    const s = document.getElementById('csf_status')?.value;
    const times = document.getElementById('csf_times');
    const resolved = document.getElementById('csf_resolved_box');
    if (times) times.classList.toggle('hidden', s === 'pending');
    if (resolved) resolved.classList.toggle('hidden', s !== 'closed');
}

// บันทึกสถานะ/ทีม/เวลารับทราบ-ปิดงานของ Ticket ที่เปิดอยู่
async function saveCaseStatus() {
    const item = findCase(caseDetailId);
    if (!item) return;
    const msg = document.getElementById('csf_msg');
    const payload = {
        incident_id: item.incident_id,
        status: document.getElementById('csf_status').value,
        assigned_team: document.getElementById('csf_team').value || null,
        acknowledged_at: document.getElementById('csf_ack').value || null,
        resolved_at: document.getElementById('csf_res').value || null
    };
    msg.className = 'text-xs font-mono text-slate-400';
    msg.textContent = T('กำลังบันทึก...', 'Saving...');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/case-status`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        // อัปเดตแถวในหน่วยความจำ (filteredIncidentsData ชี้ไปที่ object เดียวกัน) แล้ววาดตารางและหน้ารายละเอียดใหม่
        Object.assign(item, data);
        renderPaginatedTable();
        renderCaseDetail(false);
        const done = document.getElementById('csf_msg');
        if (done) { done.className = 'text-xs font-mono text-emerald-400'; done.textContent = T('บันทึกสถานะแล้ว ✓', 'Status saved ✓'); }
    } catch (e) {
        msg.className = 'text-xs font-mono text-red-400';
        msg.textContent = `${T('บันทึกไม่สำเร็จ', 'Save failed')}: ${e.message}`;
    }
}

// 📄 หน้าต่างรายละเอียดเคส + แก้ไขข้อมูล (เช่นเติมข้อมูลที่ vendor ส่งมาไม่ครบ)
let caseDetailId = null;

const CASE_EDIT_FIELDS = [
    { key: 'policy_name', get label() { return T('ชื่อเหตุการณ์ (Policy)', 'Event (Policy)'); }, type: 'text', wide: true },
    { key: 'vendor_severity', label: 'Vendor Severity', type: 'severity' },
    { key: 'event_timestamp', label: 'Detected Time', type: 'datetime' },
    { key: 'log_source', label: 'Log Source', type: 'text' },
    { key: 'hostname', label: 'Hostname', type: 'text' },
    { key: 'account_name', label: 'Username', type: 'text' },
    { key: 'source_address', label: 'Source IP', type: 'text' },
    { key: 'destination_address', label: 'Destination IP', type: 'text' },
    // เวลาแจ้งของ vendor (นาที) แก้เป็นข้อความ "3 นาที" ได้ ตอนดูแสดงในบรรทัด "Vendor แจ้งเตือน" (vendorNotifyHtml) ไม่ซ้ำในกลุ่มนี้
    { key: 'vendor_notify_minutes', get label() { return T('Vendor SLA: ระยะเวลา ตั้งแต่พบเคส - ส่งเมล', 'Vendor SLA: time from detection to email'); }, type: 'duration', wide: true }
];

// ค่าที่แสดงในช่องแก้ไขของแต่ละฟิลด์ (ใช้เทียบว่าเปลี่ยนไหมตอนบันทึกด้วย)
function caseEditValue(f, v) {
    if (f.type === 'datetime') return toDateTimeLocal(v, true);
    if (f.type === 'duration') return (v === null || v === undefined || v === '') ? '' : vendorMinutesText(v);
    return String(v ?? '');
}

// หา Ticket ตามรหัสจากข้อมูลที่โหลดไว้แล้ว
function findCase(id) {
    return rawIncidentsData.find(x => String(x.incident_id) === String(id));
}

// เปิดหน้าต่างรายละเอียด Ticket (โหลดข้อมูลเต็มจากเซิร์ฟเวอร์)
async function openCaseDetail(id) {
    const item = findCase(id);
    if (!item) return;
    caseDetailId = item.incident_id;
    document.getElementById('caseDetailTitle').textContent = item.incident_id;
    renderCaseDetail(false);
    document.getElementById('caseDetailModal').classList.remove('hidden');

    // รายการในตารางเป็นแบบ compact (ไม่มีบทวิเคราะห์/ค่าเดิม) จึงดึงข้อมูลเต็มของเคสนี้มาเติมแล้ววาดใหม่
    // (ถ้าผู้ใช้เริ่มกดแก้ไขแล้วหรือปิดหน้าต่าง/เปลี่ยนเคสไปแล้ว จะไม่วาดทับ)
    if (item.risk_analysis !== undefined) return;
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents/${encodeURIComponent(item.incident_id)}`);
        if (!res.ok) return;
        const full = await res.json();
        Object.assign(item, full);
        if (caseDetailId === item.incident_id && !document.querySelector('[id^="cdf_"]')) renderCaseDetail(false);
    } catch (e) { /* ดึงเต็มไม่ได้ ก็ยังแสดงข้อมูลย่อได้ */ }
}

// ปิดหน้าต่างรายละเอียด Ticket
function closeCaseDetail() {
    document.getElementById('caseDetailModal').classList.add('hidden');
    caseDetailId = null;
}

// คลิกที่ว่าง (พื้นหลังมืด) หรือกด Esc = ปิดรายละเอียดเคส ยกเว้นตอนกำลังแก้ไขข้อมูล (กันข้อมูลที่พิมพ์ค้างหายโดยไม่ตั้งใจ)
// ต้องกดเมาส์ลงและปล่อยบนพื้นหลังทั้งคู่ กันกรณีลากเลือกข้อความในหน้าต่างแล้วปล่อยเมาส์นอกกรอบ
// (สคริปต์นี้โหลดก่อนที่ตัวหน้าต่างจะถูกสร้างบนหน้า จึงต้องดักที่ document ไม่ใช่ที่ตัวหน้าต่างโดยตรง)
(function () {
    const getModal = () => document.getElementById('caseDetailModal');
    let downOnBackdrop = false;
    const editing = () => !!document.querySelector('[id^="cdf_"]');
    document.addEventListener('mousedown', ev => { downOnBackdrop = (ev.target === getModal()); });
    document.addEventListener('click', ev => {
        const modal = getModal();
        if (modal && ev.target === modal && downOnBackdrop && !modal.classList.contains('hidden') && !editing()) closeCaseDetail();
        downOnBackdrop = false;
    });
    document.addEventListener('keydown', ev => {
        const modal = getModal();
        if (ev.key === 'Escape' && modal && !modal.classList.contains('hidden') && !editing()) closeCaseDetail();
    });
})();

// ปุ่ม "เปลี่ยนผ่าน Override" ในโหมดแก้: บันทึก Override แล้วหน้ารายละเอียดจะวาดใหม่ ข้อมูลในฟอร์มที่ยังไม่บันทึกจะหาย จึงถามก่อน
function caseOverrideFromEdit() {
    if (!confirm(T('ข้อมูลที่แก้ในฟอร์มนี้ยังไม่ได้บันทึก ถ้าบันทึก Override ข้อมูลนั้นจะหาย\nต้องการเปิดหน้าต่าง Override ต่อไหม?', 'Changes in this form are not saved yet and will be lost if you save an Override.\nOpen the Override window anyway?'))) return;
    openOverrideModal(String(caseDetailId || ''));
}

// อ่านค่าเดิมจาก PDF ที่เก็บไว้ก่อน Analyst แก้ไข
function caseOriginalValues(item) {
    try { return JSON.parse(item.original_values || '{}'); } catch (e) { return {}; }
}

// วางเนื้อหารายละเอียด Ticket (โหมดดู/โหมดแก้) พร้อมฟอร์มสถานะ
function renderCaseDetail(editing, msg) {
    const item = findCase(caseDetailId);
    const body = document.getElementById('caseDetailBody');
    if (!item || !body) return;
    const edited = String(item.edited_fields || '').split(',').filter(Boolean);
    const original = caseOriginalValues(item);
    const inputCls = 'w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-sky-500';
    const msgHtml = `<span id="caseDetailMsg" class="text-xs font-mono text-emerald-400">${escapeHtml(msg || '')}</span>`;

    if (editing) {
        const box = {};   // กล่องกรอกแยกตาม key แล้ววางตามผังเดียวกับหน้าดู (detailGrid) ด้านล่าง
        CASE_EDIT_FIELDS.forEach(f => {
            const cur = item[f.key] ?? '';
            let input;
            if (f.type === 'severity') {
                input = `<select id="cdf_${f.key}" class="${inputCls}">${['Critical', 'High', 'Medium', 'Low']
                    .map(s => `<option value="${s}" ${String(cur).toLowerCase() === s.toLowerCase() ? 'selected' : ''}>${s}</option>`).join('')}</select>`;
            } else if (f.type === 'datetime') {
                input = `<input type="datetime-local" step="1" id="cdf_${f.key}" value="${escapeHtml(toDateTimeLocal(cur, true))}" class="${inputCls}">`;
            } else if (f.type === 'duration') {
                input = `<input type="text" maxlength="60" id="cdf_${f.key}" value="${escapeHtml(caseEditValue(f, item[f.key]))}" placeholder="${T('เช่น 3 นาที / 1 ชั่วโมง 20 นาที (เว้นว่าง = ไม่มีข้อมูล)', 'Minutes as a number, e.g. 3 or 80 (blank = no data)')}" class="${inputCls}">`;
            } else {
                input = `<input type="text" maxlength="500" id="cdf_${f.key}" value="${escapeHtml(cur)}" class="${inputCls}">`;
            }
            const was = (edited.includes(f.key) && f.key in original)
                ? `<div class="text-[11px] text-slate-500 mt-1">${f.type === 'duration' ? T('ค่าเดิม', 'Previous') : T('ค่าเดิมจาก PDF', 'Original from PDF')}: ${escapeHtml(f.type === 'datetime' ? formatDateTime(original[f.key]) : (f.type === 'duration' ? (caseEditValue(f, original[f.key]) || '—') : (original[f.key] || '—')))}</div>` : '';
            const label = f.key === 'policy_name' ? 'Alert Name (Policy)' : f.key === 'vendor_notify_minutes' ? T('SLA Response (ระยะเวลาตรวจพบ ถึง ส่งเมล)', 'SLA Response (detection to email)') : f.label;
            box[f.key] = `<div class="${f.key === 'policy_name' ? 'md:col-span-2' : ''} min-w-0"><label class="block text-xs font-mono text-slate-300 mb-1">${label}</label>${input}${was}</div>`;
        });
        // ช่องที่แก้ตรงนี้ไม่ได้ (Ticket ID / Action / Verdict) แสดงเป็นกล่องอ่านอย่างเดียว ให้ผังตรงกับหน้าดู
        const roBox = (label, valueHtml) => `<div class="min-w-0"><label class="block text-xs font-mono text-slate-300 mb-1">${label}</label><div class="${inputCls} text-slate-400">${valueHtml}</div></div>`;
        const blank = '<div class="hidden md:block"></div>';
        // ช่องที่วางในผังแล้ว ช่องใหม่ที่เพิ่มใน CASE_EDIT_FIELDS ภายหลังแต่ยังไม่ได้วาง จะต่อท้ายให้เอง (กันช่องหาย)
        const EDIT_LAYOUT_KEYS = ['policy_name', 'event_timestamp', 'log_source', 'hostname', 'account_name', 'vendor_severity', 'source_address', 'destination_address', 'vendor_notify_minutes'];
        const editVerdict = item.override_verdict || item.verdict || '—';
        // Internal Severity คำนวณตามระเบียบ แก้ตรงๆ ไม่ได้ ต้องเปลี่ยนผ่าน Override (ยืนยัน Verdict + ผลกระทบต่อบริการ)
        const sevBox = `<div><label class="block text-xs font-mono text-slate-300 mb-1">${T('Internal Severity (คำนวณตามระเบียบ)', 'Internal Severity (per company policy)')}</label>
            <div class="flex items-center gap-2"><div class="${inputCls} flex-1">${escapeHtml(item.internal_severity || '—')}</div>
            <button type="button" onclick="caseOverrideFromEdit()" class="px-3 py-2 bg-amber-950/80 hover:bg-slate-700 border border-amber-800/60 text-amber-300 rounded-lg text-xs font-mono whitespace-nowrap"><i class="ic ic-scale"></i> ${T('เปลี่ยนผ่าน Override', 'Change via Override')}</button></div>
            <div class="text-[11px] text-slate-500 mt-1">${T('เปลี่ยนได้โดยยืนยัน Verdict + ผลกระทบต่อบริการ', 'Change by confirming Verdict + service impact')}</div></div>`;
        const reviewBox = item.needs_review
            ? `<label class="flex items-start gap-2 text-xs font-mono text-amber-300 mt-3"><input type="checkbox" id="cdf_mark_reviewed" checked class="accent-sky-500 mt-0.5">
                ${T('ตรวจแล้ว ปลดธง "รอตรวจสอบ" ของ Ticket นี้', 'Reviewed: clear the "needs review" flag on this Ticket')}<br><span class="text-slate-500">(${T('เหตุผลที่ติดธง', 'Flag reason')}: ${escapeHtml(item.review_reasons || '—')})</span></label>` : '';
        body.innerHTML = `
            <div class="text-[11px] font-mono text-slate-500 mb-3">${T('บันทึกแล้วจะทับค่าเดิม Internal Severity จะคำนวณใหม่อัตโนมัติ ฟิลด์ที่แก้จะไม่ถูกทับเมื่อนำเข้า PDF ซ้ำ', 'Saving replaces the old values; Internal Severity is recalculated automatically; edited fields are not overwritten when the PDF is re-imported')}</div>
            <div class="grid grid-cols-1 md:grid-cols-3 gap-4 items-start">
                ${roBox('Ticket ID', `<span class="font-mono">${escapeHtml(item.incident_id || '—')}</span>`)}${box.policy_name}
                ${box.event_timestamp}${box.log_source}${roBox('Action', escapeHtml(item.first_action || '—'))}
                ${box.hostname}${box.account_name}${blank}
                ${sevBox}${box.vendor_severity}${roBox(T('Verdict (สุดท้าย)', 'Final Verdict'), escapeHtml(editVerdict))}
                ${box.source_address}${box.destination_address}${blank}
                ${box.vendor_notify_minutes}
                ${CASE_EDIT_FIELDS.filter(f => !EDIT_LAYOUT_KEYS.includes(f.key)).map(f => box[f.key]).join('')}
            </div>${reviewBox}
            <div class="flex items-center gap-2 mt-4">
                <button onclick="saveCaseDetail()" class="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-mono font-bold"><i class="ic ic-save"></i> ${T('บันทึก', 'Save')}</button>
                <button onclick="renderCaseDetail(false)" class="px-4 py-2 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">${T('ยกเลิก', 'Cancel')}</button>
                <span id="caseDetailMsg" class="text-xs font-mono text-slate-400"></span>
            </div>`;
        return;
    }

    // ผังหน้าดู Ticket (เจ้าของกำหนด 3 ธ.ค. 2026): 3 คอลัมน์ IP / Hash / URL แถวละ 1 รายการ + วงกลมคะแนน (แทนส่วน Threat Intelligence เดิมที่ซ้ำกับช่อง IP)
    // ค่าแต่ละช่องอยู่ในกรอบ + ปุ่ม copy (เจ้าของสั่ง 3 ธ.ค. 2026) mode: (ไม่ระบุ) = กรอบ + copy / 'box' = กรอบอย่างเดียว / 'plain' = ไม่มีกรอบ
    // ปุ่ม copy อ่านข้อความจากกรอบตอนกด (copyCaseValue) ไม่ฝังข้อความจาก log ใน onclick; ค่าว่าง/"—" ปุ่มกดไม่ได้
    const row = (label, valueHtml, span, mode) => {
        const spanCls = span === 3 ? 'md:col-span-3' : span === 2 ? 'md:col-span-2' : '';
        const head = `<div class="text-[11px] font-mono text-slate-500 mb-1">${label}</div>`;
        if (mode === 'plain') return `<div class="${spanCls} min-w-0">${head}<div class="text-sm text-slate-200 break-words">${valueHtml}</div></div>`;
        const plain = String(valueHtml).replace(/<[^>]*>/g, '').trim();
        const empty = !plain || plain.startsWith('—') || plain === '-';
        const btn = mode === 'box' ? '' : empty
            ? '<button type="button" disabled class="shrink-0 text-slate-500 opacity-40 cursor-not-allowed" title="' + T('ไม่มีข้อมูลให้ copy', 'Nothing to copy') + '"><i class="ic ic-copy"></i></button>'
            : '<button type="button" onclick="copyCaseValue(this)" class="shrink-0 text-slate-400 hover:text-sky-300" title="Copy"><i class="ic ic-copy"></i></button>';
        return `<div class="${spanCls} min-w-0">${head}<div class="flex items-start gap-2 bg-slate-900/60 border border-slate-800 rounded-lg px-3 py-2">
            <div data-copy-text class="flex-1 min-w-0 text-sm text-slate-200 break-words">${valueHtml}</div>${btn}</div></div>`;
    };
    const tag = key => edited.includes(key) ? ' <span class="text-[10px] text-amber-300 border border-amber-800/60 rounded px-1">' + T('แก้ไขแล้ว', 'Edited') + '</span>' : '';
    const fieldRow = (key, span, label) => {
        const f = CASE_EDIT_FIELDS.find(x => x.key === key) || { label: key };
        const v = f.type === 'datetime' ? formatDateTime(item[key] || '') : (item[key] || '');
        return row((label || f.label) + tag(key), escapeHtml(v || '—'), span);
    };
    const finalVerdict = item.override_verdict || item.verdict || '—';
    const verdictCls = /true/i.test(finalVerdict) ? 'text-red-400' : /false/i.test(finalVerdict) ? 'text-emerald-400' : 'text-slate-200';
    const reviewHtml = item.needs_review
        ? `<div class="text-xs font-mono text-amber-300 bg-amber-950/30 border border-amber-800/60 rounded-lg p-3"><i class="ic ic-warn"></i> ${T('รอตรวจสอบ', 'Needs review')}: ${escapeHtml(item.review_reasons || '—')}</div>` : '';
    const INTEL_STATUS_TH = {
        ok: T('ตรวจสำเร็จ', 'Checked'),
        partial: T('ตรวจสำเร็จบางส่วน (ค่าอาจต่ำกว่าความจริง)', 'Partly checked (values may be understated)'),
        unavailable: T('ตรวจไม่สำเร็จ (ผล 0 ไม่ได้แปลว่าสะอาด)', 'Check failed (0 does not mean clean)'),
        no_public_ip: T('ไม่มี IP สาธารณะให้ตรวจ', 'No public IP to check')
    };
    const NO_RESULT = T('ไม่มีผลตรวจ', 'No result'), CHECK_FAILED = T('ตรวจไม่สำเร็จ', 'Check failed');
    const intelChecked = ['ok', 'partial'].includes(item.intel_status);

    // วงกลมคะแนน 4 สี (เจ้าของเลือก 3 ธ.ค. 2026): AbuseIPDB 0 เขียว / 1-24 เหลือง / 25-74 ส้ม / 75+ แดง (ตรงกับ INTEL_TP_ABUSE_SCORE)
    // VirusTotal (จำนวน engine ที่ตรวจพบ) 0 เขียว / 1-2 เหลือง / 3-4 ส้ม / 5+ แดง; เทา = IP ภายใน / ไม่มีผลตรวจ
    const scoreCls = (kind, v) => kind === 'abuse'
        ? (v >= 75 ? 'text-red-400' : v >= 25 ? 'text-orange-400' : v >= 1 ? 'text-yellow-400' : 'text-emerald-400')
        : (v >= 5 ? 'text-red-400' : v >= 3 ? 'text-orange-400' : v >= 1 ? 'text-yellow-400' : 'text-emerald-400');
    const RING_C = 2 * Math.PI * 22;
    const ring = (name, centerHtml, frac, cls, title) => {
        const arc = frac > 0
            ? `<circle cx="28" cy="28" r="22" fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="round" stroke-dasharray="${(Math.min(frac, 1) * RING_C).toFixed(1)} ${RING_C.toFixed(1)}" transform="rotate(-90 28 28)"/>` : '';
        return `<div class="flex flex-col items-center gap-1 ${cls}" title="${escapeHtml(title || '')}">
            <div class="relative w-14 h-14"><svg viewBox="0 0 56 56" class="w-14 h-14"><circle cx="28" cy="28" r="22" fill="none" stroke="currentColor" stroke-opacity="0.2" stroke-width="5"/>${arc}</svg>
            <div class="absolute inset-0 flex items-center justify-center text-xs font-bold font-mono">${centerHtml}</div></div>
            <div class="text-[11px] font-mono text-slate-400">${name}</div></div>`;
    };
    const grayRing = (name, why) => ring(name, '—', 0, 'text-slate-500', why);
    const abuseRing = a => ring('AbuseIPDB', `${a}%`, a / 100, scoreCls('abuse', a), `AbuseIPDB Abuse Confidence Score ${a}%`);
    // ส่วนโค้งของ VirusTotal = สัดส่วน engine ที่ตรวจพบ (อย่างน้อย 4% ให้มองเห็นเมื่อพบ 1 ตัวขึ้นไป) สีตัดสินจากจำนวน
    const vtRing = (m, t) => ring('VirusTotal', `${m}<span class="text-[11px] font-normal text-slate-400">/${t}</span>`,
        m > 0 ? Math.max(t > 0 ? m / t : 1, 0.04) : 0, scoreCls('vt', m), T(`VirusTotal: engine ที่ตรวจพบ malicious ${m} จาก ${t}`, `VirusTotal: ${m} of ${t} engines flagged malicious`));
    const ringsCell = rings => `<div class="min-w-0"><div class="text-[11px] font-mono text-slate-500 mb-1">Score</div><div class="flex items-start gap-4">${rings.join('')}</div></div>`;
    const note = (txt, cls) => ` <span class="${cls || 'text-slate-500'} text-xs">${txt}</span>`;
    const intelRow = (label, mainHtml, midLabel, midHtml, rings) => row(label, mainHtml) + row(midLabel, midHtml) + ringsCell(rings);

    // IP: Ticket ที่วิเคราะห์หลัง 4 พ.ย. 2026 มีผลแยกทีละ IP (ip_intel_details); Ticket เก่ามีแค่ค่าสูงสุดรวม ใช้ได้เฉพาะเมื่อมี IP สาธารณะตัวเดียว
    let ipIntel = [];
    try { ipIntel = JSON.parse(item.ip_intel_details || '[]'); } catch (e) { ipIntel = []; }
    if (!Array.isArray(ipIntel)) ipIntel = [];
    const ipMap = {};
    ipIntel.forEach(d => { if (d && d.ip) ipMap[String(d.ip).trim()] = d; });
    const isPrivateIp = ip => /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) || /^(::1$|f[cd]|fe80:)/i.test(ip);
    const splitList = v => String(v || '').split(',').map(s => s.trim()).filter(s => s && !['N/A', '—', '-', 'UNKNOWN', 'NONE'].includes(s.toUpperCase()));
    const publicIps = [...new Set([...splitList(item.source_address), ...splitList(item.destination_address)])].filter(ip => !isPrivateIp(ip));
    const legacyOne = !ipIntel.length && intelChecked && publicIps.length === 1;
    const validCountry = c => c && !['N/A', 'Unknown', 'Unknown Country'].includes(c);
    const usedIps = new Set();
    const ipRow = (label, ip) => {
        usedIps.add(ip);
        const d = ipMap[ip];
        const ipHtml = `<span class="font-mono">${escapeHtml(ip)}</span>`;
        if ((d && d.type !== 'public') || (!d && isPrivateIp(ip)))
            // IP ภายในไม่ได้ตรวจ Threat Intel: ช่อง Score แสดง "—" ไม่วาดวงกลม (เจ้าของสั่ง 3 ธ.ค. 2026)
            return row(label, ipHtml) + row('Country', '<span class="text-slate-400">Internal IP</span>')
                + row('Score', '<span class="text-slate-500" title="' + T('IP ภายใน ไม่ตรวจ Threat Intel', 'Internal IP, not checked by Threat Intel') + '">—</span>', undefined, 'plain');
        if (d) {
            const country = validCountry(d.country) ? escapeHtml(d.country) : '—';
            if (d.status === 'unavailable')
                return intelRow(label, ipHtml, 'Country', country + note(INTEL_STATUS_TH.unavailable, 'text-amber-400'),
                    [grayRing('AbuseIPDB', CHECK_FAILED), grayRing('VirusTotal', CHECK_FAILED)]);
            return intelRow(label, ipHtml, 'Country', country + (d.status === 'partial' ? note(T('[ตรวจได้บางส่วน]', '[partly checked]'), 'text-amber-400') : ''),
                [abuseRing(Number(d.abuse_score || 0)), vtRing(Number(d.vt_malicious || 0), Number(d.vt_total || 0))]);
        }
        if (legacyOne) {
            const vtT = Number(item.vt_total_engines || 0);
            return intelRow(label, ipHtml, 'Country', validCountry(item.src_country) ? escapeHtml(item.src_country) : '—',
                [abuseRing(Number(item.src_abuse_score || 0)), vtT > 0 ? vtRing(Number(item.vt_malicious_count || 0), vtT) : grayRing('VirusTotal', T('ไม่มีข้อมูล', 'No data'))]);
        }
        return intelRow(label, ipHtml, 'Country', '—' + note(NO_RESULT),
            [grayRing('AbuseIPDB', NO_RESULT), grayRing('VirusTotal', NO_RESULT)]);
    };
    const ipRowsFor = (label, key) => {
        const ips = splitList(item[key]);
        if (!ips.length) return row(label + tag(key), '—') + row('Country', '—') + row('Score', '—', undefined, 'plain');
        return ips.map((ip, i) => ipRow(i ? label : label + tag(key), ip)).join('');
    };
    const srcRows = ipRowsFor('Source IP', 'source_address');
    const dstRows = ipRowsFor('Destination IP', 'destination_address');
    // IP ที่ตรวจแล้วแต่ไม่อยู่ในช่อง Source/Destination (ระบบตรวจทุก IP สาธารณะใน log)
    const extraIpRows = ipIntel.filter(d => d && d.ip && !usedIps.has(String(d.ip).trim()))
        .map(d => ipRow(T('IP อื่นใน log', 'Other IP in log'), String(d.ip).trim())).join('');

    // ผล VirusTotal ที่ไม่สำเร็จ: ข้อความใต้ชื่อ (ใช้ร่วมกันทั้ง Hash และ URL)
    const vtFailNote = d => d.status === 'unchecked' ? note(T('ไม่ได้ตรวจ (เกินจำนวนที่ตรวจต่อ Ticket)', 'Not checked (over the per-Ticket limit)'))
        : d.status === 'not_found' ? note(T('VirusTotal ยังไม่มีข้อมูล', 'Not known to VirusTotal'))
        : note(T('ตรวจไม่สำเร็จ (ไม่มีผล ไม่ได้แปลว่าปลอดภัย)', 'Check failed (no result does not mean safe)'), 'text-amber-400');
    // Hash ไฟล์ (hash_intel_details) Ticket ที่ไม่พบ hash หรือวิเคราะห์ก่อน 2 ธ.ค. 2026 ไม่มีแถวนี้
    let hashIntel = [];
    try { hashIntel = JSON.parse(item.hash_intel_details || '[]'); } catch (e) { hashIntel = []; }
    if (!Array.isArray(hashIntel)) hashIntel = [];
    const hashRows = hashIntel.map(d => {
        const main = `<span class="font-mono break-all">${escapeHtml(d.hash || '')}</span>${d.type ? ` <span class="text-slate-500">(${escapeHtml(d.type)})</span>` : ''}`;
        const name = d.name ? `<span class="break-all">${escapeHtml(d.name)}</span>` : '—';
        return d.status === 'ok'
            ? intelRow('Hash', main, 'File Name', name, [vtRing(Number(d.vt_malicious || 0), Number(d.vt_total || 0))])
            : intelRow('Hash', main, 'File Name', name + vtFailNote(d), [grayRing('VirusTotal', NO_RESULT)]);
    }).join('');
    // URL/โดเมน (url_intel_details) Ticket ที่ไม่พบ URL หรือวิเคราะห์ก่อน 18 พ.ย. 2026 ไม่มีแถวนี้
    let urlIntel = [];
    try { urlIntel = JSON.parse(item.url_intel_details || '[]'); } catch (e) { urlIntel = []; }
    if (!Array.isArray(urlIntel)) urlIntel = [];
    const urlHost = u => { try { return new URL(u.includes('://') ? u : 'http://' + u).hostname; } catch (e) { return ''; } };
    // ป้าย DNS blocklist (d.blocklists, 23 ธ.ค. 2026): ภัยคุกคาม = แดง (ติดธงความเสี่ยงแล้ว), โฆษณา/ติดตาม = เหลือง (ป้ายอย่างเดียว)
    const blocklistBadges = d => (Array.isArray(d.blocklists) ? d.blocklists : []).map(b => {
        const threat = b && b.kind === 'threat';
        const cls = threat ? 'text-red-300 border-red-800/60' : 'text-amber-300 border-amber-800/60';
        const kind = threat ? T('ภัยคุกคาม', 'Threat') : T('โฆษณา/ติดตาม', 'Ads/Tracking');
        return ` <span class="text-[10px] ${cls} border rounded px-1 whitespace-nowrap">${kind}: ${escapeHtml(String((b && b.name) || ''))}</span>`;
    }).join('');
    const urlRows = urlIntel.map(d => {
        const u = String(d.url || '');
        const main = `<span class="font-mono break-all">${escapeHtml(d.url || '')}</span>`;
        const host = (urlHost(u) ? `<span class="break-all">${escapeHtml(urlHost(u))}</span>` : '—') + blocklistBadges(d);
        const asDomain = d.checked_as === 'domain' && u.includes('://') ? note(T('(ผลระดับโดเมน)', '(domain-level result)')) : '';
        return d.status === 'ok'
            ? intelRow('URL', main, 'Domain', host + asDomain, [vtRing(Number(d.vt_malicious || 0), Number(d.vt_total || 0))])
            : intelRow('URL', main, 'Domain', host + vtFailNote(d), [grayRing('VirusTotal', NO_RESULT)]);
    }).join('');
    const divider = label => `<div class="md:col-span-3 border-t border-slate-800 pt-3${label ? ' text-[11px] font-mono text-slate-500' : ''}">${label || ''}</div>`;
    const detailGrid = `
        <div class="grid grid-cols-1 md:grid-cols-3 gap-x-6 gap-y-3 mt-3 items-start">
            ${row('Ticket ID', `<span class="font-mono">${escapeHtml(item.incident_id || '—')}</span>`)}
            ${fieldRow('policy_name', 2, 'Alert Name (Policy)')}
            ${fieldRow('event_timestamp')}${fieldRow('log_source')}${row('Action', escapeHtml(item.first_action || '—'))}
            ${fieldRow('hostname')}${fieldRow('account_name')}<div class="hidden md:block"></div>
            ${row(T('Internal Severity (คำนวณตามระเบียบ)', 'Internal Severity (per company policy)'), escapeHtml(item.internal_severity || '—'))}
            ${fieldRow('vendor_severity')}
            ${row(T('Verdict (สุดท้าย)', 'Final Verdict'), `<span class="${verdictCls} font-bold">${escapeHtml(finalVerdict)}</span>` + (item.override_verdict ? ` <span class="text-[10px] text-amber-300 border border-amber-800/60 rounded px-1">${T('Analyst แก้', 'Analyst override')}</span>` : ''), undefined, 'box')}
            ${divider(`Threat Intelligence · ${escapeHtml(INTEL_STATUS_TH[item.intel_status] || T('ไม่ทราบสถานะ', 'Unknown status'))} · ${T('ผล ณ ตอนวิเคราะห์', 'result at analysis time')}`)}
            ${srcRows}${dstRows}${extraIpRows}${hashRows}${urlRows}
            ${divider('')}
            ${vendorNotifyHtml(item, row) || row('SLA Response', `<span class="text-slate-500">— ${T('ไม่มีข้อมูล', 'No data')}</span>`)}
            ${row('MITRE', escapeHtml([item.mitre_tactic, item.mitre_technique].filter(Boolean).join(' · ') || '—'), 2)}
            ${mitigationRowHtml(item, row)}
            ${mitreDetectionRowHtml(item, row)}
            ${item.override_verdict ? row(T('เหตุผลที่ Analyst แก้ Verdict', 'Analyst override reason'), escapeHtml([item.remark_category, item.remark_detail].filter(Boolean).join(' · ') || '—'), 3) : ''}
        </div>`;
    const editedInfo = item.edited_at
        ? `<div class="text-[11px] font-mono text-slate-500">${T('แก้ไขล่าสุด', 'Last edited')} ${escapeHtml(formatDateTime(item.edited_at))}</div>` : '';
    const evidence = caseRawEvidence(item);
    const analysis = item.risk_analysis
        ? `<div><div class="text-[11px] font-mono text-slate-500 mb-1">Analysis (AI)${evidence && evidence.ai_status === 'ok' ? T(' · วิเคราะห์ร่วมกับ Raw Log ที่แนบภายหลัง', ' · analyzed with the Raw Log attached later') : ''}</div><div class="flex items-start gap-2 bg-slate-900/60 border border-slate-800 rounded-lg p-3"><div data-copy-text class="flex-1 min-w-0 text-sm text-slate-300 whitespace-pre-wrap">${escapeHtml(item.risk_analysis)}</div><button type="button" onclick="copyCaseValue(this)" class="shrink-0 text-slate-400 hover:text-sky-300" title="Copy"><i class="ic ic-copy"></i></button></div></div>` : '';
    const evidenceHtml = caseRawEvidenceHtml(item, evidence);

    const recs = parseRecommendations(item.recommended_actions);
    // first_action ใน DB คือสถานะที่ vendor ทำ (Detected / Log Only / Allowed) แสดงเป็นช่อง "Action" ต่อจาก Destination IP (ไม่ใช่คำแนะนำ) ข้อแรกของลิสต์คือ (First Action) ที่ AI เขียน
    const recItems = recs.map(r => r.replace(/^\s*\(First Action\)\s*/i, '').trim()).filter(Boolean);
    const recsHtml = recItems.length
        ? `<div class="mt-4"><div class="text-[11px] font-mono text-slate-500 mb-1">Recommendation</div>
            <div class="flex items-start gap-2 bg-slate-900/60 border border-slate-800 rounded-lg p-3"><ol data-copy-text class="flex-1 min-w-0 list-decimal list-inside space-y-1.5 text-sm text-slate-300">${recItems.map((r, i) => `<li>${i === 0 ? `<span class="text-sky-300 font-bold">${T('ทำก่อน', 'Do first')}:</span> ` : ''}${escapeHtml(r)}</li>`).join('')}</ol><button type="button" onclick="copyCaseValue(this)" class="shrink-0 text-slate-400 hover:text-sky-300" title="Copy"><i class="ic ic-copy"></i></button></div></div>`
        : '';

    body.innerHTML = `
        ${reviewHtml}
        ${caseStatusSectionHtml(item)}
        ${detailGrid}
        <div class="mt-4">${analysis}</div>
        ${recsHtml}
        ${evidenceHtml}
        <!-- แถบปุ่มติดขอบล่างของป๊อปอัป (เจ้าของเลือก 3 ธ.ค. 2026) เลื่อนอ่านตรงไหนก็กดได้ ไม่ต้องเลื่อนลงล่างสุด -->
        <div class="sticky bottom-0 z-10 -mx-6 -mb-6 mt-4 px-6 py-3 bg-[#0b0f19] border-t border-slate-800 flex flex-wrap items-center gap-3">
            <button onclick="renderCaseDetail(true)" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 rounded-lg text-xs font-mono"><i class="ic ic-edit"></i> ${T('แก้ไขข้อมูล', 'Edit Details')}</button>
            <button data-id="${escapeHtml(String(item.incident_id || ''))}" onclick="openOverrideModal(this.dataset.id)" class="px-4 py-2 bg-amber-950/80 hover:bg-slate-700 border border-amber-800/60 text-amber-300 rounded-lg text-xs font-mono"><i class="ic ic-scale"></i> ${T('แก้ Verdict', 'Override Verdict')}</button>
            <button id="caseEvidenceBtn" onclick="pickRawEvidence()" title="${T('ใช้เมื่อค้น raw log ใน SIEM ไม่เจอแล้ว vendor ส่งมาเป็นไฟล์', 'Use when the raw log is not in the SIEM and the vendor sent it as a file')}" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 rounded-lg text-xs font-mono"><i class="ic ic-file"></i> ${T('แนบ Raw Log (Excel/CSV)', 'Attach Raw Log (Excel/CSV)')}</button>
            ${msgHtml}<span class="ml-auto">${editedInfo}</span>
        </div>`;
    onCaseStatusChange();   // แสดง/ซ่อนช่องเวลาตามสถานะปัจจุบัน
}

// ปุ่ม copy ในหน้ารายละเอียด Ticket: copy ข้อความในกรอบเดียวกัน (data-copy-text) รายการลำดับ (Recommendation) ใส่เลขข้อให้
// clipboard API ใช้ได้เฉพาะ https/localhost ถ้าใช้ไม่ได้ (เปิดผ่าน http ชื่อเครื่อง) ใช้ textarea + execCommand แทน
async function copyCaseValue(btn) {
    const el = btn && btn.parentElement ? btn.parentElement.querySelector('[data-copy-text]') : null;
    if (!el) return;
    const items = el.tagName === 'OL' ? [...el.querySelectorAll('li')] : [];
    const text = (items.length ? items.map((li, i) => `${i + 1}. ${li.innerText.trim()}`).join(String.fromCharCode(10)) : el.innerText).trim();
    if (!text) return;
    let ok = false;
    try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); ok = true; } } catch (e) { ok = false; }
    if (!ok) {
        const ta = document.createElement('textarea');
        ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        ta.remove();
    }
    const icon = btn.querySelector('i');
    if (!icon) return;
    icon.className = ok ? 'ic ic-check' : 'ic ic-x';
    btn.title = ok ? T('Copy แล้ว', 'Copied') : T('Copy ไม่สำเร็จ', 'Copy failed');
    btn.classList.add(ok ? 'text-emerald-400' : 'text-red-400');
    setTimeout(() => { icon.className = 'ic ic-copy'; btn.title = 'Copy'; btn.classList.remove('text-emerald-400', 'text-red-400'); }, 1500);
}

// นาที -> ข้อความอ่านง่าย เช่น 3 นาที / 1 ชม. 30 นาที / 1 วัน 2 ชม.
function vendorMinutesText(min) {
    const m = Number(min);
    const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60), r = m % 60;
    const parts = [];
    if (d) parts.push(T(`${d} วัน`, `${d} d`));
    if (h) parts.push(T(`${h} ชม.`, `${h} h`));
    if (r || !parts.length) parts.push(T(`${r} นาที`, `${r} min`));
    return parts.join(' ');
}

// SLA Response ตามสัญญา vendor (นาที) ต้องตรงกับ VENDOR_SLA ใน backend/vendor_sla.py (smoke test เช็กให้)
const VENDOR_SLA_RESPONSE = {
    Critical: { priority: 'P1', minutes: 15 },
    High: { priority: 'P2', minutes: 30 },
    Medium: { priority: 'P3', minutes: 480 },
    Low: { priority: 'P4', minutes: 1440 }
};

// เวลาที่ vendor ใช้แจ้งเรา (TTI -> TTN จากเนื้อเมลที่วางใน Tab 1) เทียบ SLA Response ตามสัญญา vendor ตาม Vendor Severity ปัจจุบัน
// คนละอย่างกับ SLA ตามระเบียบบริษัท; Ticket ที่ไม่ได้วางเนื้อเมลไม่มีส่วนนี้
// ระดับตามตาราง SLA ของ vendor ('Critical' / 'High' / 'Medium' / 'Low') ไม่รู้ระดับ = null
function vendorSlaKeyOf(item) {
    const k = String(item.vendor_severity || '').trim().toLowerCase().replace(/^./, c => c.toUpperCase());
    return VENDOR_SLA_RESPONSE[k] ? k : null;
}

// ผลเทียบ SLA Response ของ vendor ต่อ Ticket: 'met' / 'breached' / 'nodata' (ไม่มีเวลาแจ้ง) / 'unknown' (มีเวลาแต่ไม่รู้ระดับ)
// ใช้ร่วมกันทั้งหน้ารายละเอียด Ticket, ตัวกรอง History และ Tab Executive (ต้องตรงกับ notify_sla_status ใน vendor_sla.py)
function vendorSlaStatusOf(item) {
    const min = item.vendor_notify_minutes;
    if (min === null || min === undefined || min === '') return 'nodata';
    const k = vendorSlaKeyOf(item);
    if (!k) return 'unknown';
    return Number(min) <= VENDOR_SLA_RESPONSE[k].minutes ? 'met' : 'breached';
}

// วิธีป้องกันตาม MITRE ATT&CK (mitre_mitigations จาก GET /incidents/{id} คำนวณสดจากรหัส technique) ไม่มีข้อมูล = ไม่แสดงแถว
// แต่ละป้ายเป็นลิงก์ไปหน้าคำอธิบายของ MITRE (เปิดแท็บใหม่ ไม่โหลดอะไรจากเว็บนั้นเข้าหน้าเรา) รหัสต้องเป็นรูป M + 4 หลักเท่านั้นถึงสร้างลิงก์
function mitigationRowHtml(item, row) {
    const mit = item.mitre_mitigations;
    const items = mit && Array.isArray(mit.items) ? mit.items.filter(x => x && /^M\d{4}$/.test(String(x.id || ''))) : [];
    if (!items.length) return '';
    const chips = items.map(x => `<a href="https://attack.mitre.org/mitigations/${escapeHtml(x.id)}/" target="_blank" rel="noopener noreferrer" title="${T('เปิดคำอธิบายของ MITRE (ภาษาอังกฤษ)', 'Open the MITRE description')}" class="inline-block mr-2 mb-1 px-2 py-0.5 border border-slate-700 rounded bg-slate-900/60 text-xs text-slate-300 hover:text-sky-300"><span class="font-mono">${escapeHtml(x.id)}</span> ${escapeHtml(x.name || '')}</a>`).join('');
    const from = mit.from_parent ? ` <span class="text-slate-500 text-xs">(${T('ของ technique หลัก', 'from parent technique')} ${escapeHtml(mit.technique || '')})</span>` : '';
    return row(T('MITRE Mitigation (วิธีป้องกันตาม ATT&CK)', 'MITRE Mitigation (ATT&CK)'), chips + from, 3, 'plain');
}

// log ที่ MITRE แนะนำให้ดูเพื่อตรวจจับ technique นี้ เทียบกับชนิด Log Source ของ Ticket (mitre_detections จาก GET /incidents/{id} ไม่ใช้ AI)
// status: match / no_match / unknown_source / no_data (no_data = ไม่แสดงแถว); แก้ Log Source แล้วผลเปลี่ยนเมื่อเปิด Ticket ใหม่
function mitreDetectionRowHtml(item, row) {
    const det = item.mitre_detections;
    const items = det && Array.isArray(det.items) ? det.items.filter(x => x && x.log) : [];
    if (!items.length || det.status === 'no_data') return '';
    const type = escapeHtml(det.source_type || '');
    const statusHtml = det.status === 'match'
        ? `<span class="text-emerald-400 font-bold">✓ ${T('ตรง', 'Match')}</span> <span class="text-slate-300">${T(`Log Source ของ Ticket นี้ (${type}) อยู่ในชนิด log ที่ MITRE แนะนำ`, `This Ticket's Log Source (${type}) is among the log types MITRE recommends`)}</span>`
        : det.status === 'no_match'
            ? `<span class="text-amber-400 font-bold">${T('ไม่ตรง', 'No match')}</span> <span class="text-slate-300">${T(`Log Source ของ Ticket นี้ (${type}) ไม่อยู่ในรายการที่ MITRE แนะนำ ควรค้นหลักฐานเพิ่มใน SIEM จาก log ด้านล่าง`, `This Ticket's Log Source (${type}) is not among the logs MITRE recommends; look for more evidence in the SIEM in the logs below`)}</span>`
            : `<span class="text-slate-500">${T('ไม่ทราบชนิด Log Source ของ Ticket นี้ (ไม่อยู่ในตารางชนิด Log Source) จึงเทียบไม่ได้', 'Unknown Log Source type for this Ticket (not in the Log Source table), so it cannot be compared')}</span>`;
    const line = x => `<li><span class="text-slate-500">${escapeHtml(x.platform || '—')} ·</span> <span class="font-mono${x.match ? ' text-emerald-400' : ''}">${escapeHtml(x.log)}</span>${x.channel ? ` <span class="text-slate-400">· ${escapeHtml(x.channel)}</span>` : ''}</li>`;
    const matched = items.filter(x => x.match);
    const matchedHtml = matched.length ? `<ul class="mt-1 space-y-0.5 text-xs">${matched.map(line).join('')}</ul>` : '';
    const allHtml = `<details class="mt-1"><summary class="cursor-pointer text-xs text-slate-400 hover:text-sky-300">${T(`ดู log ที่ MITRE แนะนำทั้งหมด (${items.length} รายการ)`, `Show all logs MITRE recommends (${items.length})`)}</summary><ul class="mt-1 space-y-0.5 text-xs">${items.map(line).join('')}</ul></details>`;
    const from = det.from_parent ? ` <span class="text-slate-500 text-xs">(${T('ของ technique หลัก', 'from parent technique')} ${escapeHtml(det.technique || '')})</span>` : '';
    return row(T('MITRE Detection (log ที่ควรดู)', 'MITRE Detection (logs to check)'), `<div class="text-xs">${statusHtml}${from}</div>${matchedHtml}${allHtml}`, 3, 'plain');
}

function vendorNotifyHtml(item, row) {
    const min = item.vendor_notify_minutes;
    if ((min === null || min === undefined) && !item.vendor_email_sent_at) return '';
    const sla = VENDOR_SLA_RESPONSE[vendorSlaKeyOf(item)];
    const status = vendorSlaStatusOf(item);
    const info = (status === 'met' || status === 'breached') ? { status, priority: sla.priority, target_minutes: sla.minutes } : {};
    const within = `(${escapeHtml(info.priority || '')} ${T('ไม่เกิน', 'within')} ${vendorMinutesText(info.target_minutes)})`;
    let badge = `<span class="text-slate-500">${T('(ไม่ทราบ Vendor Severity เทียบ SLA ไม่ได้)', '(Vendor Severity unknown, cannot compare with SLA)')}</span>`;
    if (info.status === 'met') badge = `<span class="text-emerald-400 font-bold">${T('ทัน SLA', 'Within SLA')}</span> <span class="text-slate-500">${within}</span>`;
    else if (info.status === 'breached') badge = `<span class="text-red-400 font-bold">${T('เกิน SLA', 'SLA breached')}</span> <span class="text-slate-500">${within}</span>`;
    else if (min === null || min === undefined) badge = `<span class="text-slate-500">${T('(เมลไม่ระบุระยะเวลา)', '(email has no duration)')}</span>`;
    const took = (min === null || min === undefined) ? '—' : vendorMinutesText(min);
    const sent = item.vendor_email_sent_at ? ` · ${T('ส่งเมลครั้งแรก', 'first email')} ${escapeHtml(formatDateTime(item.vendor_email_sent_at))}` : '';
    const editedTag = String(item.edited_fields || '').split(',').includes('vendor_notify_minutes')
        ? ' <span class="text-[10px] text-amber-300 border border-amber-800/60 rounded px-1">' + T('แก้ไขแล้ว', 'Edited') + '</span>' : '';
    // หัวข้อสั้น "SLA Response" (เจ้าของสั่ง 3 ธ.ค. 2026) = ระยะเวลาที่ vendor ใช้ตั้งแต่ตรวจพบถึงส่งเมลแจ้ง เทียบ SLA Response ของ vendor
    return row(`SLA Response${editedTag}`, `${escapeHtml(took)} ${badge}${sent}`);
}

// Raw Log ที่ vendor ส่งมาภายหลัง (DB เก็บเป็น JSON ในคอลัมน์ raw_evidence) ไม่มี/อ่านไม่ได้ = null
function caseRawEvidence(item) {
    if (!item || !item.raw_evidence) return null;
    try { const ev = JSON.parse(item.raw_evidence); return ev && typeof ev === 'object' ? ev : null; } catch (e) { return null; }
}

// ส่วน "หลักฐาน Raw Log" ในหน้ารายละเอียด Ticket (ข้อความทั้งหมดมาจากไฟล์ของ vendor ต้องผ่าน escapeHtml)
function caseRawEvidenceHtml(item, ev) {
    if (!ev) return '';
    const AI_TH = { ok: T('AI วิเคราะห์ร่วมแล้ว (แทนที่บทวิเคราะห์เดิม)', 'AI re-analyzed (replaced the previous analysis)'), fallback: T('AI วิเคราะห์ไม่สำเร็จ บทวิเคราะห์เดิมยังอยู่', 'AI analysis failed; the previous analysis is kept'), skipped: T('ไม่ได้เรียก AI (ไม่ได้ตั้ง key) บทวิเคราะห์เดิมยังอยู่', 'AI not called (no key set); the previous analysis is kept') };
    const period = ev.time_first ? ` · ${T('ช่วงเวลา', 'period')} ${escapeHtml(formatDateTime(ev.time_first))} ${T('ถึง', 'to')} ${escapeHtml(formatDateTime(ev.time_last))}` : '';
    const ips = Array.isArray(ev.ip_intel) ? ev.ip_intel : [];
    const ipLine = d => {
        const ip = `<span class="font-mono text-slate-200">${escapeHtml(d.ip || '')}</span>`;
        if (d.type === 'internal') return `<div>${ip} <span class="text-slate-500">· ${T('IP ภายใน ไม่ตรวจ Threat Intel', 'internal IP, not checked by Threat Intel')}</span></div>`;
        if (d.type !== 'public') return `<div>${ip} <span class="text-slate-500">· ${T('IP สาธารณะ ไม่ได้ตรวจ (เกินจำนวนที่ตรวจต่อครั้ง)', 'public IP, not checked (over the per-run limit)')}</span></div>`;
        const a = Number(d.abuse_score || 0), m = Number(d.vt_malicious || 0);
        const aCls = a >= 75 ? 'text-red-400' : a >= 25 ? 'text-amber-400' : 'text-emerald-400';
        return `<div>${ip} · AbuseIPDB <span class="${aCls} font-bold">${a}%</span> · VirusTotal ${m} / ${Number(d.vt_total || 0)}${d.status && d.status !== 'ok' ? ` <span class="text-amber-400">${T('[ตรวจไม่ครบ]', '[incomplete]')}</span>` : ''}</div>`;
    };
    const before = item.analysis_before_evidence
        ? `<details class="mt-2"><summary class="text-[11px] font-mono text-slate-500 cursor-pointer">${T('บทวิเคราะห์เดิมก่อนแนบ Raw Log', 'Analysis before the Raw Log was attached')}</summary>
            <div class="text-sm text-slate-300 whitespace-pre-wrap bg-slate-900/60 border border-slate-800 rounded-lg p-3 mt-1">${escapeHtml(item.analysis_before_evidence)}</div></details>` : '';
    return `
        <div class="border-t border-slate-800 mt-4 pt-4">
            <div class="text-[11px] font-mono text-slate-500 mb-1"><i class="ic ic-file"></i> ${T('หลักฐาน Raw Log ที่ vendor ส่งมาภายหลัง', 'Raw Log evidence sent later by the vendor')} · ${escapeHtml(AI_TH[ev.ai_status] || ev.ai_status || '')}</div>
            <div class="text-xs font-mono text-slate-400 mb-2">${T('ไฟล์', 'File')} ${escapeHtml(ev.file || '—')} · ${Number(ev.event_count || 0)} ${T('เหตุการณ์', 'events')}${ev.truncated ? T(' (อ่านเฉพาะส่วนแรก)', ' (first part only)') : ''}${period} · ${T('แนบโดย', 'attached by')} ${escapeHtml(ev.uploaded_by || '—')} ${T('เมื่อ', 'at')} ${escapeHtml(formatDateTime(ev.uploaded_at || ''))}</div>
            ${ips.length ? `<div class="text-sm text-slate-300 space-y-1 mb-2">${ips.map(ipLine).join('')}</div>` : ''}
            ${caseRawSuggestHtml(item, ev)}
            <details><summary class="text-[11px] font-mono text-slate-500 cursor-pointer">${T('สรุปที่ระบบอ่านจากไฟล์ (ส่วนนี้ส่งให้ AI)', 'Summary read from the file (sent to AI)')}</summary>
                <div class="text-xs font-mono text-slate-300 whitespace-pre-wrap break-words bg-slate-900/60 border border-slate-800 rounded-lg p-3 mt-1">${escapeHtml(ev.summary_text || '')}</div></details>
            ${before}
        </div>`;
}

// ช่องของ Ticket ที่ระบบเสนอค่าจาก Raw Log ได้ (ชื่อต้องตรงกับ SUGGEST_FIELD_NAMES ใน excel_evidence.py)
const RAW_SUGGEST_FIELDS = [['hostname', 'Hostname'], ['account_name', 'Username'], ['source_address', 'Source IP'], ['destination_address', 'Destination IP']];

// กล่อง "ค่าที่พบใน Raw Log": ให้ Analyst ติ๊กเลือกค่าแทนค่าจาก PDF (ไม่ติ๊กไว้ก่อน คนต้องยืนยันเอง)
function caseRawSuggestHtml(item, ev) {
    const box = inner => `<div class="bg-slate-900/60 border border-slate-800 rounded-lg p-3 mb-2">
        <div class="text-[11px] font-mono text-slate-500 mb-2">${T('ค่าที่พบใน Raw Log · ติ๊กช่องที่ต้องการแล้วกด "ใช้ค่าที่เลือก" (ค่าเดิมจาก PDF ถูกเก็บไว้)', 'Values found in the Raw Log · tick the fields you want, then click "Use Selected" (original PDF values are kept)')}</div>${inner}</div>`;
    if (!ev.suggestions || typeof ev.suggestions !== 'object') {
        return box(`<div class="text-xs font-mono text-slate-400">${T('Raw Log นี้แนบก่อนมีระบบเสนอค่า ถ้าต้องการให้ระบบเสนอ Hostname / Username / IP ให้แนบไฟล์เดิมซ้ำ (AI จะวิเคราะห์ใหม่อีกครั้ง)', 'This Raw Log was attached before value suggestions existed. Re-attach the file to get Hostname / Username / IP suggestions (AI will re-analyze)')}</div>`);
    }
    const sg = ev.suggestions;
    const rows = RAW_SUGGEST_FIELDS.filter(([k]) => Array.isArray(sg[k]) && sg[k].length).map(([k, label]) => {
        const opts = sg[k].slice(0, 5).map((c, i) =>
            `<option value="${i}">${escapeHtml(c.value)} (${Number(c.count || 0)} ${T('เหตุการณ์', 'events')}) · ${T('จากช่อง', 'from field')} ${escapeHtml(c.source || '')}</option>`).join('');
        return `<div class="grid grid-cols-1 md:grid-cols-12 gap-2 items-center text-sm mb-2">
            <label class="md:col-span-3 flex items-center gap-2 text-slate-300"><input type="checkbox" id="crs_chk_${k}"> ${label}</label>
            <div class="md:col-span-3 text-slate-400 break-words">${T('เดิม', 'Current')}: ${escapeHtml(item[k] || '—')}</div>
            <select id="crs_val_${k}" class="md:col-span-6 bg-slate-900 border border-slate-700 rounded-lg px-2 py-1.5 text-slate-200 text-sm">${opts}</select>
        </div>`;
    });
    if (!rows.length) return box(`<div class="text-xs font-mono text-slate-400">${T('ไม่พบช่อง Hostname / Username / IP ที่ระบบรู้จักในไฟล์นี้ ถ้าต้องการแก้ให้กด "แก้ไขข้อมูล"', 'No known Hostname / Username / IP fields in this file. To change values, click "Edit Details"')}</div>`);
    return box(`${rows.join('')}
        <button onclick="applyRawSuggestions()" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 rounded-lg text-xs font-mono"><i class="ic ic-edit"></i> ${T('ใช้ค่าที่เลือก', 'Use Selected')}</button>
        <span id="caseSuggestMsg" class="text-xs font-mono text-slate-400 ml-2"></span>`);
}

// บันทึกค่าที่ติ๊กเลือกจาก Raw Log ผ่านช่องทางแก้รายละเอียด Ticket เดิม (เก็บค่าเดิม + Audit Log + คำนวณ Internal Severity ใหม่ถ้า Hostname เปลี่ยน)
async function applyRawSuggestions() {
    const item = findCase(caseDetailId);
    if (!item) return;
    const ev = caseRawEvidence(item);
    const sg = (ev && ev.suggestions) || {};
    const msg = document.getElementById('caseSuggestMsg');
    const changes = {};
    RAW_SUGGEST_FIELDS.forEach(([k]) => {
        const chk = document.getElementById(`crs_chk_${k}`);
        const sel = document.getElementById(`crs_val_${k}`);
        if (!chk || !chk.checked || !sel) return;
        const c = (sg[k] || [])[Number(sel.value)];   // อ่านค่าจากข้อมูลที่บันทึกไว้ ไม่ใช่ข้อความในหน้าเว็บ
        if (c && String(c.value) !== String(item[k] ?? '')) changes[k] = String(c.value);
    });
    if (!Object.keys(changes).length) {
        if (msg) { msg.className = 'text-xs font-mono text-amber-400 ml-2'; msg.textContent = T('ยังไม่ได้ติ๊กช่องที่ต้องการ หรือค่าที่เลือกเหมือนค่าเดิม', 'Nothing ticked, or the selected values match the current ones'); }
        return;
    }
    if (msg) { msg.className = 'text-xs font-mono text-slate-400 ml-2'; msg.textContent = T('กำลังบันทึก...', 'Saving...'); }
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents/${encodeURIComponent(item.incident_id)}/details`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(changes)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        Object.assign(item, data);
        renderPaginatedTable();
        renderCaseDetail(false, T(`ใช้ค่าจาก Raw Log แล้ว ✓ (${Object.keys(changes).length} ช่อง)`, `Raw Log values applied ✓ (${Object.keys(changes).length} fields)`));
    } catch (e) {
        const m = document.getElementById('caseSuggestMsg');
        if (m) { m.className = 'text-xs font-mono text-red-400 ml-2'; m.textContent = `${T('บันทึกไม่สำเร็จ', 'Save failed')}: ${e.message}`; }
    }
}

// ปุ่ม "แนบ Raw Log": เปิดหน้าต่างเลือกไฟล์ (สร้างช่องเลือกไฟล์ที่มองไม่เห็นครั้งแรกที่กด)
let caseEvidenceInput = null;
function pickRawEvidence() {
    let input = caseEvidenceInput;
    if (!input) {
        input = caseEvidenceInput = document.createElement('input');
        input.type = 'file';
        input.accept = '.xlsx,.csv';
        input.className = 'hidden';
        input.addEventListener('change', () => { const f = input.files && input.files[0]; input.value = ''; if (f) uploadRawEvidence(f); });
        document.body.appendChild(input);
    }
    input.click();
}

// อัปโหลดไฟล์ Raw Log ให้ Ticket ที่เปิดอยู่ แล้ววาดรายละเอียดใหม่ (ใช้เวลาเท่ากับการวิเคราะห์ 1 Ticket เพราะเรียก AI + Threat Intel)
async function uploadRawEvidence(file) {
    const item = findCase(caseDetailId);
    if (!item) return;
    const id = item.incident_id;
    if (item.raw_evidence && !confirm(T('Ticket นี้แนบ Raw Log ไว้แล้ว ไฟล์ใหม่จะแทนที่ไฟล์เดิมและให้ AI วิเคราะห์ใหม่อีกครั้ง ต้องการทำต่อไหม?', 'This Ticket already has a Raw Log. The new file will replace it and AI will re-analyze. Continue?'))) return;
    const msg = document.getElementById('caseDetailMsg');
    const btn = document.getElementById('caseEvidenceBtn');
    if (btn) btn.disabled = true;
    if (msg) { msg.className = 'text-xs font-mono text-slate-400'; msg.textContent = T('กำลังอ่านไฟล์และวิเคราะห์ร่วมกับ AI... (อาจใช้เวลาเป็นนาที)', 'Reading the file and analyzing with AI... (may take minutes)'); }
    const form = new FormData();
    form.append('file', file);
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents/${encodeURIComponent(id)}/raw-evidence`, { method: 'POST', body: form });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        Object.assign(item, data.incident || {});
        renderPaginatedTable();
        if (caseDetailId !== id) return;   // ผู้ใช้ปิด/เปลี่ยน Ticket ไประหว่างรอ
        const note = data.ai_status === 'ok' ? T('แนบ Raw Log และวิเคราะห์ใหม่แล้ว ✓', 'Raw Log attached and re-analyzed ✓')
            : T('แนบ Raw Log แล้ว แต่ AI วิเคราะห์ไม่สำเร็จ (บทวิเคราะห์เดิมยังอยู่)', 'Raw Log attached, but AI analysis failed (the previous analysis is kept)');
        renderCaseDetail(false, `${note} (${Number(data.event_count || 0)} ${T('เหตุการณ์', 'events')})${(data.review_reasons || []).length ? T(' · ติดธงรอตรวจสอบเพิ่ม', ' · flagged for review') : ''}`);
    } catch (e) {
        const m = document.getElementById('caseDetailMsg');
        if (m) { m.className = 'text-xs font-mono text-red-400'; m.textContent = `${T('แนบ Raw Log ไม่สำเร็จ', 'Attaching Raw Log failed')}: ${e.message}`; }
    } finally {
        const b = document.getElementById('caseEvidenceBtn');
        if (b) b.disabled = false;
    }
}

// 💡 คำแนะนำ: DB เก็บ recommended_actions เป็นข้อความรูปแบบลิสต์ (เช่น "['ข้อ 1', 'ข้อ 2']") แยกเป็นข้อๆ ก่อนแสดง
function parseRecommendations(raw) {
    const s = String(raw ?? '').trim();
    if (!s) return [];
    const clean = t => t.replace(/^\s*(?:\d+[.)]\s*)+/, '').trim();
    if (s.startsWith('[')) {
        try { const arr = JSON.parse(s); if (Array.isArray(arr)) return arr.map(x => clean(String(x))).filter(Boolean); } catch (e) { /* ไม่ใช่ JSON ลองแบบ Python */ }
        const out = [];
        const re = /'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"/g;
        let m;
        while ((m = re.exec(s)) !== null) {
            const v = (m[1] !== undefined ? m[1] : m[2]).replace(/\\n/g, ' ').replace(/\\(['"\\])/g, '$1');
            if (clean(v)) out.push(clean(v));
        }
        return out;
    }
    return s.split(/\r?\n/).map(clean).filter(Boolean);
}

// บันทึกรายละเอียด Ticket ที่แก้ (ส่งเฉพาะฟิลด์ที่เปลี่ยน)
async function saveCaseDetail() {
    const item = findCase(caseDetailId);
    if (!item) return;
    const msg = document.getElementById('caseDetailMsg');
    const changes = {};
    CASE_EDIT_FIELDS.forEach(f => {
        const el = document.getElementById(`cdf_${f.key}`);
        if (!el) return;
        const cur = caseEditValue(f, item[f.key]);
        let val = el.value.trim();
        if (f.type === 'datetime' && val.length === 16) val += ':00';   // เบราว์เซอร์ตัดวินาทีทิ้งเมื่อเป็น :00
        if (val !== cur.trim() && !(f.type === 'severity' && val.toLowerCase() === cur.toLowerCase())) changes[f.key] = val;
    });
    const reviewEl = document.getElementById('cdf_mark_reviewed');
    changes.mark_reviewed = !!(reviewEl && reviewEl.checked);

    if (Object.keys(changes).length === 1 && !changes.mark_reviewed) {
        msg.className = 'text-xs font-mono text-slate-400';
        msg.textContent = T('ไม่มีการเปลี่ยนแปลง', 'No changes');
        return;
    }
    msg.className = 'text-xs font-mono text-slate-400';
    msg.textContent = T('กำลังบันทึก...', 'Saving...');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents/${encodeURIComponent(item.incident_id)}/details`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(changes)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        Object.assign(item, data);   // อัปเดตแถวในหน่วยความจำ แล้ววาดตารางใหม่ (Dashboard / Tab 4 จะดึงข้อมูลใหม่ตอนเปิดแท็บ)
        renderPaginatedTable();
        renderCaseDetail(false, T('บันทึกแล้ว ✓', 'Saved ✓'));
    } catch (e) {
        msg.className = 'text-xs font-mono text-red-400';
        msg.textContent = `${T('บันทึกไม่สำเร็จ', 'Save failed')}: ${e.message}`;
    }
}
