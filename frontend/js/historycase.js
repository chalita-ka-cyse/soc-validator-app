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
                    <label class="block text-xs font-mono text-slate-300 mb-1">สถานะ:</label>
                    <select id="csf_status" onchange="onCaseStatusChange()" class="${selCls} text-sky-300">
                        ${opt('pending', 'รอดำเนินการ', status)}${opt('in_progress', 'กำลังดำเนินการ', status)}${opt('closed', 'ปิดแล้ว', status)}
                    </select>
                </div>
                <div>
                    <label class="block text-xs font-mono text-slate-300 mb-1">ทีมที่รับเรื่อง:</label>
                    <select id="csf_team" class="${selCls} text-slate-200">
                        ${opt('', '— ยังไม่ระบุ —', item.assigned_team || '')}${opt('Security', 'Security', item.assigned_team)}${opt('Infra', 'Infra', item.assigned_team)}${opt('Support', 'Support', item.assigned_team)}${opt('DevOps', 'DevOps', item.assigned_team)}${opt('Security / Infra', 'Security / Infra', item.assigned_team)}
                    </select>
                </div>
            </div>
            <div id="csf_times" class="hidden mt-3">
                <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div class="flex flex-col justify-end">
                        <label class="block text-xs font-mono text-slate-300 mb-1">เวลารับทราบ (SLA นับจากเวลานี้):</label>
                        <input type="datetime-local" id="csf_ack" value="${escapeHtml(toDateTimeLocal(item.acknowledged_at))}" class="${timeCls}">
                    </div>
                    <div id="csf_resolved_box" class="hidden flex flex-col justify-end">
                        <label class="block text-xs font-mono text-slate-300 mb-1">เวลาปิดงาน:</label>
                        <input type="datetime-local" id="csf_res" value="${escapeHtml(toDateTimeLocal(item.resolved_at))}" class="${timeCls}">
                    </div>
                </div>
                <div class="text-[11px] font-mono text-slate-500 mt-1">เว้นว่าง = ใช้เวลาปัจจุบัน</div>
            </div>
            <div class="flex items-center gap-3 mt-3">
                <button onclick="saveCaseStatus()" class="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-mono font-bold"><i class="ic ic-save"></i> บันทึกสถานะ</button>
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
    msg.textContent = 'กำลังบันทึก...';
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
        if (done) { done.className = 'text-xs font-mono text-emerald-400'; done.textContent = 'บันทึกสถานะแล้ว ✓'; }
    } catch (e) {
        msg.className = 'text-xs font-mono text-red-400';
        msg.textContent = `บันทึกไม่สำเร็จ: ${e.message}`;
    }
}

// 📄 หน้าต่างรายละเอียดเคส + แก้ไขข้อมูล (เช่นเติมข้อมูลที่ vendor ส่งมาไม่ครบ)
let caseDetailId = null;

const CASE_EDIT_FIELDS = [
    { key: 'policy_name', label: 'ชื่อเหตุการณ์ (Policy)', type: 'text', wide: true },
    { key: 'vendor_severity', label: 'Vendor Severity', type: 'severity' },
    { key: 'event_timestamp', label: 'Detected Time', type: 'datetime' },
    { key: 'hostname', label: 'Hostname', type: 'text' },
    { key: 'account_name', label: 'Username', type: 'text' },
    { key: 'log_source', label: 'Log Source', type: 'text' },
    { key: 'source_address', label: 'Source IP', type: 'text' },
    { key: 'destination_address', label: 'Destination IP', type: 'text' },
    // เวลาแจ้งของ vendor (นาที) แก้เป็นข้อความ "3 นาที" ได้ ตอนดูแสดงในบรรทัด "Vendor แจ้งเตือน" (vendorNotifyHtml) ไม่ซ้ำในกลุ่มนี้
    { key: 'vendor_notify_minutes', label: 'Vendor SLA: ระยะเวลา ตั้งแต่พบเคส - ส่งเมล', type: 'duration', wide: true }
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
    if (!confirm('ข้อมูลที่แก้ในฟอร์มนี้ยังไม่ได้บันทึก ถ้าบันทึก Override ข้อมูลนั้นจะหาย\nต้องการเปิดหน้าต่าง Override ต่อไหม?')) return;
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
        const fields = CASE_EDIT_FIELDS.map(f => {
            const cur = item[f.key] ?? '';
            let input;
            if (f.type === 'severity') {
                input = `<select id="cdf_${f.key}" class="${inputCls}">${['Critical', 'High', 'Medium', 'Low']
                    .map(s => `<option value="${s}" ${String(cur).toLowerCase() === s.toLowerCase() ? 'selected' : ''}>${s}</option>`).join('')}</select>`;
            } else if (f.type === 'datetime') {
                input = `<input type="datetime-local" step="1" id="cdf_${f.key}" value="${escapeHtml(toDateTimeLocal(cur, true))}" class="${inputCls}">`;
            } else if (f.type === 'duration') {
                input = `<input type="text" maxlength="60" id="cdf_${f.key}" value="${escapeHtml(caseEditValue(f, item[f.key]))}" placeholder="เช่น 3 นาที / 1 ชั่วโมง 20 นาที (เว้นว่าง = ไม่มีข้อมูล)" class="${inputCls}">`;
            } else {
                input = `<input type="text" maxlength="500" id="cdf_${f.key}" value="${escapeHtml(cur)}" class="${inputCls}">`;
            }
            const was = (edited.includes(f.key) && f.key in original)
                ? `<div class="text-[11px] text-slate-500 mt-1">${f.type === 'duration' ? 'ค่าเดิม' : 'ค่าเดิมจาก PDF'}: ${escapeHtml(f.type === 'datetime' ? formatDateTime(original[f.key]) : (f.type === 'duration' ? (caseEditValue(f, original[f.key]) || '—') : (original[f.key] || '—')))}</div>` : '';
            return `<div class="${f.wide ? 'md:col-span-2' : ''}"><label class="block text-xs font-mono text-slate-300 mb-1">${f.label}</label>${input}${was}</div>`;
        }).join('');
        // Internal Severity คำนวณตามระเบียบ แก้ตรงๆ ไม่ได้ ต้องเปลี่ยนผ่าน Override (ยืนยัน Verdict + ผลกระทบต่อบริการ)
        const sevBox = `<div><label class="block text-xs font-mono text-slate-300 mb-1">Internal Severity (คำนวณตามระเบียบ)</label>
            <div class="flex items-center gap-2"><div class="${inputCls} flex-1">${escapeHtml(item.internal_severity || '—')}</div>
            <button type="button" onclick="caseOverrideFromEdit()" class="px-3 py-2 bg-amber-950/80 hover:bg-slate-700 border border-amber-800/60 text-amber-300 rounded-lg text-xs font-mono whitespace-nowrap"><i class="ic ic-scale"></i> เปลี่ยนผ่าน Override</button></div>
            <div class="text-[11px] text-slate-500 mt-1">เปลี่ยนได้โดยยืนยัน Verdict + ผลกระทบต่อบริการ</div></div>`;
        const reviewBox = item.needs_review
            ? `<label class="flex items-start gap-2 text-xs font-mono text-amber-300 mt-3"><input type="checkbox" id="cdf_mark_reviewed" checked class="accent-sky-500 mt-0.5">
                ตรวจแล้ว ปลดธง "รอตรวจสอบ" ของ Ticket นี้<br><span class="text-slate-500">(เหตุผลที่ติดธง: ${escapeHtml(item.review_reasons || '—')})</span></label>` : '';
        body.innerHTML = `
            <div class="text-[11px] font-mono text-slate-500 mb-3">บันทึกแล้วจะทับค่าเดิม Internal Severity จะคำนวณใหม่อัตโนมัติ ฟิลด์ที่แก้จะไม่ถูกทับเมื่อนำเข้า PDF ซ้ำ</div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4">${fields}${sevBox}</div>${reviewBox}
            <div class="flex items-center gap-2 mt-4">
                <button onclick="saveCaseDetail()" class="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-mono font-bold"><i class="ic ic-save"></i> บันทึก</button>
                <button onclick="renderCaseDetail(false)" class="px-4 py-2 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">ยกเลิก</button>
                <span id="caseDetailMsg" class="text-xs font-mono text-slate-400"></span>
            </div>`;
        return;
    }

    const row = (label, valueHtml, wide) => `<div class="${wide ? 'md:col-span-2' : ''}"><div class="text-[11px] font-mono text-slate-500">${label}</div><div class="text-sm text-slate-200 break-words">${valueHtml}</div></div>`;
    const tag = key => edited.includes(key) ? ' <span class="text-[10px] text-amber-300 border border-amber-800/60 rounded px-1">แก้ไขแล้ว</span>' : '';
    const IP_LIST_FIELDS = ['source_address', 'destination_address'];   // DB เก็บหลาย IP คั่นด้วย comma แสดง 1 IP ต่อ 1 บรรทัด
    const fieldRows = CASE_EDIT_FIELDS.filter(f => f.type !== 'duration').map(f => {
        const v = f.type === 'datetime' ? formatDateTime(item[f.key] || '') : (item[f.key] || '');
        const html = IP_LIST_FIELDS.includes(f.key) && v
            ? String(v).split(',').map(s => s.trim()).filter(Boolean).map(escapeHtml).join('<br>')
            : escapeHtml(v || '—');
        return row(f.label + tag(f.key), html || '—', f.wide);
    }).join('');
    const finalVerdict = item.override_verdict || item.verdict || '—';
    const reviewHtml = item.needs_review
        ? `<div class="text-xs font-mono text-amber-300 bg-amber-950/30 border border-amber-800/60 rounded-lg p-3"><i class="ic ic-warn"></i> รอตรวจสอบ: ${escapeHtml(item.review_reasons || '—')}</div>` : '';
    // Threat Intel: DB เก็บค่าสูงสุดของทุก IP สาธารณะที่ตรวจ (ไม่ได้แยกรายตัว) ถ้าไม่ได้ตรวจสำเร็จ ค่า 0 ไม่ได้แปลว่าสะอาด
    const INTEL_STATUS_TH = {
        ok: 'ตรวจสำเร็จ',
        partial: 'ตรวจสำเร็จบางส่วน (ค่าอาจต่ำกว่าความจริง)',
        unavailable: 'ตรวจไม่สำเร็จ (ผล 0 ไม่ได้แปลว่าสะอาด)',
        no_public_ip: 'ไม่มี IP สาธารณะให้ตรวจ'
    };
    const intelChecked = ['ok', 'partial'].includes(item.intel_status);
    const abuse = Number(item.src_abuse_score || 0);
    const abuseCls = abuse >= 75 ? 'text-red-400' : abuse >= 25 ? 'text-amber-400' : 'text-emerald-400';
    const vtMal = Number(item.vt_malicious_count || 0);
    const vtTotal = Number(item.vt_total_engines || 0);
    const vtCls = vtMal >= 5 ? 'text-red-400' : vtMal >= 1 ? 'text-amber-400' : 'text-emerald-400';
    const country = item.src_country && !['N/A', 'Unknown'].includes(item.src_country) ? ` · ${escapeHtml(item.src_country)}` : '';
    // Ticket ที่วิเคราะห์หลังมีฟีเจอร์นี้เก็บผลแยกทีละ IP (ip_intel_details) แสดง 1 IP ต่อ 1 บรรทัด; Ticket เก่าแสดงค่าสูงสุดแบบเดิม
    let ipIntel = [];
    try { ipIntel = JSON.parse(item.ip_intel_details || '[]'); } catch (e) { ipIntel = []; }
    if (!Array.isArray(ipIntel)) ipIntel = [];
    const ipIntelLine = d => {
        const ip = `<span class="font-mono text-slate-200">${escapeHtml(d.ip || '')}</span>`;
        if (d.type !== 'public') return `<div>${ip} <span class="text-slate-500">· IP ภายใน ไม่ตรวจ Threat Intel</span></div>`;
        const a = Number(d.abuse_score || 0), m = Number(d.vt_malicious || 0), t = Number(d.vt_total || 0);
        const aCls = a >= 75 ? 'text-red-400' : a >= 25 ? 'text-amber-400' : 'text-emerald-400';
        const mCls = m >= 5 ? 'text-red-400' : m >= 1 ? 'text-amber-400' : 'text-emerald-400';
        const c = d.country && !['N/A', 'Unknown', 'Unknown Country'].includes(d.country) ? ` · ${escapeHtml(d.country)}` : '';
        const st = d.status === 'partial' ? ' <span class="text-amber-400">[ตรวจได้บางส่วน]</span>'
            : d.status === 'unavailable' ? ' <span class="text-amber-400">[ตรวจไม่สำเร็จ ผล 0 ไม่ได้แปลว่าสะอาด]</span>' : '';
        return `<div>${ip}${c} · AbuseIPDB <span class="${aCls} font-bold">${a}%</span> · VirusTotal <span class="${mCls} font-bold">${m}</span> / ${t}${st}</div>`;
    };
    const intelBody = ipIntel.length
        ? `<div class="text-sm text-slate-300 space-y-1">${ipIntel.map(ipIntelLine).join('')}</div>`
        : `<div class="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-3">
                ${row('AbuseIPDB (Abuse Confidence Score)', intelChecked
                    ? `<span class="${abuseCls} font-bold">${abuse}%</span>${country}` : '<span class="text-slate-500">— ไม่มีข้อมูล</span>')}
                ${row('VirusTotal (engine ที่ตรวจพบ malicious)', intelChecked && vtTotal > 0
                    ? `<span class="${vtCls} font-bold">${vtMal}</span> / ${vtTotal} engines` : '<span class="text-slate-500">— ไม่มีข้อมูล</span>')}
            </div>`;
    // URL/โดเมนที่พบใน log ตรวจกับ VirusTotal (url_intel_details) Ticket ที่ไม่พบ URL หรือวิเคราะห์ก่อน 18 พ.ย. 2026 ไม่มีส่วนนี้
    let urlIntel = [];
    try { urlIntel = JSON.parse(item.url_intel_details || '[]'); } catch (e) { urlIntel = []; }
    if (!Array.isArray(urlIntel)) urlIntel = [];
    const urlIntelLine = d => {
        const u = `<span class="font-mono text-slate-200 break-all">${escapeHtml(d.url || '')}</span>`;
        if (d.status === 'unchecked') return `<div>${u} <span class="text-slate-500">· ไม่ได้ตรวจ (เกินจำนวนที่ตรวจต่อ Ticket)</span></div>`;
        if (d.status === 'not_found') return `<div>${u} <span class="text-slate-500">· VirusTotal ยังไม่มีข้อมูล</span></div>`;
        if (d.status !== 'ok') return `<div>${u} <span class="text-amber-400">· ตรวจไม่สำเร็จ (ไม่มีผล ไม่ได้แปลว่าปลอดภัย)</span></div>`;
        const m = Number(d.vt_malicious || 0), t = Number(d.vt_total || 0);
        const mCls = m >= 5 ? 'text-red-400' : m >= 1 ? 'text-amber-400' : 'text-emerald-400';
        const asDomain = d.checked_as === 'domain' && String(d.url || '').includes('://') ? ' <span class="text-slate-500">(ผลระดับโดเมน)</span>' : '';
        return `<div>${u} · VirusTotal <span class="${mCls} font-bold">${m}</span> / ${t}${asDomain}</div>`;
    };
    const urlHtml = urlIntel.length
        ? `<div class="text-[11px] font-mono text-slate-500 mt-4 mb-2">URL / โดเมน · ผล VirusTotal แยกทีละรายการ (ณ ตอนวิเคราะห์)</div>
           <div class="text-sm text-slate-300 space-y-1">${urlIntel.map(urlIntelLine).join('')}</div>` : '';
    // hash ไฟล์ที่พบใน log ตรวจกับ VirusTotal (hash_intel_details) Ticket ที่ไม่พบ hash หรือวิเคราะห์ก่อน 2 ธ.ค. 2026 ไม่มีส่วนนี้
    let hashIntel = [];
    try { hashIntel = JSON.parse(item.hash_intel_details || '[]'); } catch (e) { hashIntel = []; }
    if (!Array.isArray(hashIntel)) hashIntel = [];
    const hashIntelLine = d => {
        const h = `<span class="font-mono text-slate-200 break-all">${escapeHtml(d.hash || '')}</span>`
            + (d.type ? ` <span class="text-slate-500">(${escapeHtml(d.type)})</span>` : '');
        if (d.status === 'unchecked') return `<div>${h} <span class="text-slate-500">· ไม่ได้ตรวจ (เกินจำนวนที่ตรวจต่อ Ticket)</span></div>`;
        if (d.status === 'not_found') return `<div>${h} <span class="text-slate-500">· VirusTotal ยังไม่มีข้อมูล</span></div>`;
        if (d.status !== 'ok') return `<div>${h} <span class="text-amber-400">· ตรวจไม่สำเร็จ (ไม่มีผล ไม่ได้แปลว่าปลอดภัย)</span></div>`;
        const m = Number(d.vt_malicious || 0), t = Number(d.vt_total || 0);
        const mCls = m >= 5 ? 'text-red-400' : m >= 1 ? 'text-amber-400' : 'text-emerald-400';
        const name = d.name ? ` · <span class="text-slate-300 break-all">${escapeHtml(d.name)}</span>` : '';
        return `<div>${h}${name} · VirusTotal <span class="${mCls} font-bold">${m}</span> / ${t}</div>`;
    };
    const hashHtml = hashIntel.length
        ? `<div class="text-[11px] font-mono text-slate-500 mt-4 mb-2">Hash ไฟล์ · ผล VirusTotal แยกทีละรายการ (ณ ตอนวิเคราะห์)</div>
           <div class="text-sm text-slate-300 space-y-1">${hashIntel.map(hashIntelLine).join('')}</div>` : '';
    const intelHtml = `
        <div class="border-t border-slate-800 mt-4 pt-4">
            <div class="text-[11px] font-mono text-slate-500 mb-2">Threat Intelligence · ${escapeHtml(INTEL_STATUS_TH[item.intel_status] || 'ไม่ทราบสถานะ')}${ipIntel.length ? ' · ผลแยกทีละ IP (ณ ตอนวิเคราะห์)' : ''}</div>
            ${intelBody}
            ${urlHtml}
            ${hashHtml}
        </div>`;
    const editedInfo = item.edited_at
        ? `<div class="text-[11px] font-mono text-slate-500">แก้ไขล่าสุด ${escapeHtml(formatDateTime(item.edited_at))}</div>` : '';
    const evidence = caseRawEvidence(item);
    const analysis = item.risk_analysis
        ? `<div><div class="text-[11px] font-mono text-slate-500 mb-1">บทวิเคราะห์ (AI)${evidence && evidence.ai_status === 'ok' ? ' · วิเคราะห์ร่วมกับ Raw Log ที่แนบภายหลัง' : ''}</div><div class="text-sm text-slate-300 whitespace-pre-wrap bg-slate-900/60 border border-slate-800 rounded-lg p-3">${escapeHtml(item.risk_analysis)}</div></div>` : '';
    const evidenceHtml = caseRawEvidenceHtml(item, evidence);

    const recs = parseRecommendations(item.recommended_actions);
    // first_action ใน DB คือสถานะที่ vendor ทำ (Detected / Log Only / Allowed) แสดงเป็นช่อง "Action" ต่อจาก Destination IP (ไม่ใช่คำแนะนำ) ข้อแรกของลิสต์คือ (First Action) ที่ AI เขียน
    const recItems = recs.map(r => r.replace(/^\s*\(First Action\)\s*/i, '').trim()).filter(Boolean);
    const recsHtml = recItems.length
        ? `<div class="mt-4"><div class="text-[11px] font-mono text-slate-500 mb-1">คำแนะนำ (สิ่งที่ควรทำ)</div>
            <ol class="list-decimal list-inside space-y-1.5 text-sm text-slate-300 bg-slate-900/60 border border-slate-800 rounded-lg p-3">${recItems.map((r, i) => `<li>${i === 0 ? '<span class="text-sky-300 font-bold">ทำก่อน:</span> ' : ''}${escapeHtml(r)}</li>`).join('')}</ol></div>`
        : '';

    body.innerHTML = `
        ${reviewHtml}
        ${caseStatusSectionHtml(item)}
        <div class="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-3 mt-3">${fieldRows}${row('Action', escapeHtml(item.first_action || '—'))}</div>
        <div class="border-t border-slate-800 mt-4 pt-4 grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-3">
            ${row('Internal Severity (คำนวณตามระเบียบ)', escapeHtml(item.internal_severity || '—'))}
            ${row('Verdict (สุดท้าย)', escapeHtml(finalVerdict) + (item.override_verdict ? ' <span class="text-[10px] text-amber-300 border border-amber-800/60 rounded px-1">Analyst แก้</span>' : ''))}
            ${row('MITRE', escapeHtml([item.mitre_tactic, item.mitre_technique].filter(Boolean).join(' · ') || '—'))}
            ${vendorNotifyHtml(item, row)}
            ${item.override_verdict ? row('เหตุผลที่ Analyst แก้ Verdict', escapeHtml([item.remark_category, item.remark_detail].filter(Boolean).join(' · ') || '—'), true) : ''}
        </div>
        ${intelHtml}
        <div class="mt-4">${analysis}</div>
        ${recsHtml}
        ${evidenceHtml}
        <div class="flex flex-wrap items-center gap-3 mt-4">
            <button onclick="renderCaseDetail(true)" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 rounded-lg text-xs font-mono"><i class="ic ic-edit"></i> แก้ไขข้อมูล</button>
            <button onclick="openOverrideModal(${escapeHtml(JSON.stringify(String(item.incident_id || '')))})" class="px-4 py-2 bg-amber-950/80 hover:bg-slate-700 border border-amber-800/60 text-amber-300 rounded-lg text-xs font-mono"><i class="ic ic-scale"></i> แก้ Verdict</button>
            <button id="caseEvidenceBtn" onclick="pickRawEvidence()" title="ใช้เมื่อค้น raw log ใน SIEM ไม่เจอแล้ว vendor ส่งมาเป็นไฟล์" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 rounded-lg text-xs font-mono"><i class="ic ic-file"></i> แนบ Raw Log (Excel/CSV)</button>
            ${msgHtml}${editedInfo}
        </div>`;
    onCaseStatusChange();   // แสดง/ซ่อนช่องเวลาตามสถานะปัจจุบัน
}

// นาที -> ข้อความอ่านง่าย เช่น 3 นาที / 1 ชม. 30 นาที / 1 วัน 2 ชม.
function vendorMinutesText(min) {
    const m = Number(min);
    const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60), r = m % 60;
    const parts = [];
    if (d) parts.push(`${d} วัน`);
    if (h) parts.push(`${h} ชม.`);
    if (r || !parts.length) parts.push(`${r} นาที`);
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

function vendorNotifyHtml(item, row) {
    const min = item.vendor_notify_minutes;
    if ((min === null || min === undefined) && !item.vendor_email_sent_at) return '';
    const sla = VENDOR_SLA_RESPONSE[vendorSlaKeyOf(item)];
    const status = vendorSlaStatusOf(item);
    const info = (status === 'met' || status === 'breached') ? { status, priority: sla.priority, target_minutes: sla.minutes } : {};
    let badge = '<span class="text-slate-500">(ไม่ทราบ Vendor Severity เทียบ SLA ไม่ได้)</span>';
    if (info.status === 'met') badge = `<span class="text-emerald-400 font-bold">ทัน SLA</span> <span class="text-slate-500">(${escapeHtml(info.priority || '')} ไม่เกิน ${vendorMinutesText(info.target_minutes)})</span>`;
    else if (info.status === 'breached') badge = `<span class="text-red-400 font-bold">เกิน SLA</span> <span class="text-slate-500">(${escapeHtml(info.priority || '')} ไม่เกิน ${vendorMinutesText(info.target_minutes)})</span>`;
    else if (min === null || min === undefined) badge = '<span class="text-slate-500">(เมลไม่ระบุระยะเวลา)</span>';
    const took = (min === null || min === undefined) ? '—' : vendorMinutesText(min);
    const sent = item.vendor_email_sent_at ? ` · ส่งเมลครั้งแรก ${escapeHtml(formatDateTime(item.vendor_email_sent_at))}` : '';
    const editedTag = String(item.edited_fields || '').split(',').includes('vendor_notify_minutes')
        ? ' <span class="text-[10px] text-amber-300 border border-amber-800/60 rounded px-1">แก้ไขแล้ว</span>' : '';
    return row(`Vendor แจ้งเตือน (ตรวจพบ ถึง ส่งเมล) เทียบ SLA Response ของ vendor${editedTag}`, `${escapeHtml(took)} ${badge}${sent}`, true);
}

// Raw Log ที่ vendor ส่งมาภายหลัง (DB เก็บเป็น JSON ในคอลัมน์ raw_evidence) ไม่มี/อ่านไม่ได้ = null
function caseRawEvidence(item) {
    if (!item || !item.raw_evidence) return null;
    try { const ev = JSON.parse(item.raw_evidence); return ev && typeof ev === 'object' ? ev : null; } catch (e) { return null; }
}

// ส่วน "หลักฐาน Raw Log" ในหน้ารายละเอียด Ticket (ข้อความทั้งหมดมาจากไฟล์ของ vendor ต้องผ่าน escapeHtml)
function caseRawEvidenceHtml(item, ev) {
    if (!ev) return '';
    const AI_TH = { ok: 'AI วิเคราะห์ร่วมแล้ว (แทนที่บทวิเคราะห์เดิม)', fallback: 'AI วิเคราะห์ไม่สำเร็จ บทวิเคราะห์เดิมยังอยู่', skipped: 'ไม่ได้เรียก AI (ไม่ได้ตั้ง key) บทวิเคราะห์เดิมยังอยู่' };
    const period = ev.time_first ? ` · ช่วงเวลา ${escapeHtml(formatDateTime(ev.time_first))} ถึง ${escapeHtml(formatDateTime(ev.time_last))}` : '';
    const ips = Array.isArray(ev.ip_intel) ? ev.ip_intel : [];
    const ipLine = d => {
        const ip = `<span class="font-mono text-slate-200">${escapeHtml(d.ip || '')}</span>`;
        if (d.type === 'internal') return `<div>${ip} <span class="text-slate-500">· IP ภายใน ไม่ตรวจ Threat Intel</span></div>`;
        if (d.type !== 'public') return `<div>${ip} <span class="text-slate-500">· IP สาธารณะ ไม่ได้ตรวจ (เกินจำนวนที่ตรวจต่อครั้ง)</span></div>`;
        const a = Number(d.abuse_score || 0), m = Number(d.vt_malicious || 0);
        const aCls = a >= 75 ? 'text-red-400' : a >= 25 ? 'text-amber-400' : 'text-emerald-400';
        return `<div>${ip} · AbuseIPDB <span class="${aCls} font-bold">${a}%</span> · VirusTotal ${m} / ${Number(d.vt_total || 0)}${d.status && d.status !== 'ok' ? ' <span class="text-amber-400">[ตรวจไม่ครบ]</span>' : ''}</div>`;
    };
    const before = item.analysis_before_evidence
        ? `<details class="mt-2"><summary class="text-[11px] font-mono text-slate-500 cursor-pointer">บทวิเคราะห์เดิมก่อนแนบ Raw Log</summary>
            <div class="text-sm text-slate-300 whitespace-pre-wrap bg-slate-900/60 border border-slate-800 rounded-lg p-3 mt-1">${escapeHtml(item.analysis_before_evidence)}</div></details>` : '';
    return `
        <div class="border-t border-slate-800 mt-4 pt-4">
            <div class="text-[11px] font-mono text-slate-500 mb-1"><i class="ic ic-file"></i> หลักฐาน Raw Log ที่ vendor ส่งมาภายหลัง · ${escapeHtml(AI_TH[ev.ai_status] || ev.ai_status || '')}</div>
            <div class="text-xs font-mono text-slate-400 mb-2">ไฟล์ ${escapeHtml(ev.file || '—')} · ${Number(ev.event_count || 0)} เหตุการณ์${ev.truncated ? ' (อ่านเฉพาะส่วนแรก)' : ''}${period} · แนบโดย ${escapeHtml(ev.uploaded_by || '—')} เมื่อ ${escapeHtml(formatDateTime(ev.uploaded_at || ''))}</div>
            ${ips.length ? `<div class="text-sm text-slate-300 space-y-1 mb-2">${ips.map(ipLine).join('')}</div>` : ''}
            ${caseRawSuggestHtml(item, ev)}
            <details><summary class="text-[11px] font-mono text-slate-500 cursor-pointer">สรุปที่ระบบอ่านจากไฟล์ (ส่วนนี้ส่งให้ AI)</summary>
                <div class="text-xs font-mono text-slate-300 whitespace-pre-wrap break-words bg-slate-900/60 border border-slate-800 rounded-lg p-3 mt-1">${escapeHtml(ev.summary_text || '')}</div></details>
            ${before}
        </div>`;
}

// ช่องของ Ticket ที่ระบบเสนอค่าจาก Raw Log ได้ (ชื่อต้องตรงกับ SUGGEST_FIELD_NAMES ใน excel_evidence.py)
const RAW_SUGGEST_FIELDS = [['hostname', 'Hostname'], ['account_name', 'Username'], ['source_address', 'Source IP'], ['destination_address', 'Destination IP']];

// กล่อง "ค่าที่พบใน Raw Log": ให้ Analyst ติ๊กเลือกค่าแทนค่าจาก PDF (ไม่ติ๊กไว้ก่อน คนต้องยืนยันเอง)
function caseRawSuggestHtml(item, ev) {
    const box = inner => `<div class="bg-slate-900/60 border border-slate-800 rounded-lg p-3 mb-2">
        <div class="text-[11px] font-mono text-slate-500 mb-2">ค่าที่พบใน Raw Log · ติ๊กช่องที่ต้องการแล้วกด "ใช้ค่าที่เลือก" (ค่าเดิมจาก PDF ถูกเก็บไว้)</div>${inner}</div>`;
    if (!ev.suggestions || typeof ev.suggestions !== 'object') {
        return box('<div class="text-xs font-mono text-slate-400">Raw Log นี้แนบก่อนมีระบบเสนอค่า ถ้าต้องการให้ระบบเสนอ Hostname / Username / IP ให้แนบไฟล์เดิมซ้ำ (AI จะวิเคราะห์ใหม่อีกครั้ง)</div>');
    }
    const sg = ev.suggestions;
    const rows = RAW_SUGGEST_FIELDS.filter(([k]) => Array.isArray(sg[k]) && sg[k].length).map(([k, label]) => {
        const opts = sg[k].slice(0, 5).map((c, i) =>
            `<option value="${i}">${escapeHtml(c.value)} (${Number(c.count || 0)} เหตุการณ์) · จากช่อง ${escapeHtml(c.source || '')}</option>`).join('');
        return `<div class="grid grid-cols-1 md:grid-cols-12 gap-2 items-center text-sm mb-2">
            <label class="md:col-span-3 flex items-center gap-2 text-slate-300"><input type="checkbox" id="crs_chk_${k}"> ${label}</label>
            <div class="md:col-span-3 text-slate-400 break-words">เดิม: ${escapeHtml(item[k] || '—')}</div>
            <select id="crs_val_${k}" class="md:col-span-6 bg-slate-900 border border-slate-700 rounded-lg px-2 py-1.5 text-slate-200 text-sm">${opts}</select>
        </div>`;
    });
    if (!rows.length) return box('<div class="text-xs font-mono text-slate-400">ไม่พบช่อง Hostname / Username / IP ที่ระบบรู้จักในไฟล์นี้ ถ้าต้องการแก้ให้กด "แก้ไขข้อมูล"</div>');
    return box(`${rows.join('')}
        <button onclick="applyRawSuggestions()" class="px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 rounded-lg text-xs font-mono"><i class="ic ic-edit"></i> ใช้ค่าที่เลือก</button>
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
        if (msg) { msg.className = 'text-xs font-mono text-amber-400 ml-2'; msg.textContent = 'ยังไม่ได้ติ๊กช่องที่ต้องการ หรือค่าที่เลือกเหมือนค่าเดิม'; }
        return;
    }
    if (msg) { msg.className = 'text-xs font-mono text-slate-400 ml-2'; msg.textContent = 'กำลังบันทึก...'; }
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
        renderCaseDetail(false, `ใช้ค่าจาก Raw Log แล้ว ✓ (${Object.keys(changes).length} ช่อง)`);
    } catch (e) {
        const m = document.getElementById('caseSuggestMsg');
        if (m) { m.className = 'text-xs font-mono text-red-400 ml-2'; m.textContent = `บันทึกไม่สำเร็จ: ${e.message}`; }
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
    if (item.raw_evidence && !confirm('Ticket นี้แนบ Raw Log ไว้แล้ว ไฟล์ใหม่จะแทนที่ไฟล์เดิมและให้ AI วิเคราะห์ใหม่อีกครั้ง ต้องการทำต่อไหม?')) return;
    const msg = document.getElementById('caseDetailMsg');
    const btn = document.getElementById('caseEvidenceBtn');
    if (btn) btn.disabled = true;
    if (msg) { msg.className = 'text-xs font-mono text-slate-400'; msg.textContent = 'กำลังอ่านไฟล์และวิเคราะห์ร่วมกับ AI... (อาจใช้เวลาเป็นนาที)'; }
    const form = new FormData();
    form.append('file', file);
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents/${encodeURIComponent(id)}/raw-evidence`, { method: 'POST', body: form });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        Object.assign(item, data.incident || {});
        renderPaginatedTable();
        if (caseDetailId !== id) return;   // ผู้ใช้ปิด/เปลี่ยน Ticket ไประหว่างรอ
        const note = data.ai_status === 'ok' ? 'แนบ Raw Log และวิเคราะห์ใหม่แล้ว ✓'
            : 'แนบ Raw Log แล้ว แต่ AI วิเคราะห์ไม่สำเร็จ (บทวิเคราะห์เดิมยังอยู่)';
        renderCaseDetail(false, `${note} (${Number(data.event_count || 0)} เหตุการณ์)${(data.review_reasons || []).length ? ' · ติดธงรอตรวจสอบเพิ่ม' : ''}`);
    } catch (e) {
        const m = document.getElementById('caseDetailMsg');
        if (m) { m.className = 'text-xs font-mono text-red-400'; m.textContent = `แนบ Raw Log ไม่สำเร็จ: ${e.message}`; }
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
        msg.textContent = 'ไม่มีการเปลี่ยนแปลง';
        return;
    }
    msg.className = 'text-xs font-mono text-slate-400';
    msg.textContent = 'กำลังบันทึก...';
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
        renderCaseDetail(false, 'บันทึกแล้ว ✓');
    } catch (e) {
        msg.className = 'text-xs font-mono text-red-400';
        msg.textContent = `บันทึกไม่สำเร็จ: ${e.message}`;
    }
}
