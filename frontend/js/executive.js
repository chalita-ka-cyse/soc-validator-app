// =========================================================
// 👔 EXECUTIVE REPORT MODULE (js/executive.js) - Tab 4
// รายงานรายเดือนสำหรับผู้บริหาร: จำนวนตาม Vendor Severity + Top 5 เหตุการณ์ของแต่ละระดับ
// + สถานะ / ทีมที่รับเรื่อง (จาก Tab 3) ยังไม่มีการ์ด SLA เพราะยังไม่ได้ทำการคำนวณ SLA จริง
// =========================================================

const EXEC_SEVERITIES = [
    { key: 'critical', label: 'Critical', th: 'วิกฤต', text: 'text-red-400', border: 'border-red-800/70 acc-red' },
    { key: 'high',     label: 'High',     th: 'ร้ายแรง', text: 'text-orange-400', border: 'border-orange-800/70 acc-orange' },
    { key: 'medium',   label: 'Medium',   th: 'ปานกลาง', text: 'text-yellow-400', border: 'border-yellow-800/70 acc-yellow' },
    { key: 'low',      label: 'Low',      th: 'ต่ำ', text: 'text-emerald-400', border: 'border-emerald-800/70 acc-green' }
];
const EXEC_MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const EXEC_TOP_N = 5;

let execAllItems = [];
let execEventNames = {};   // ชื่อเหตุการณ์ของแต่ละแถวใน Top 5 (key "ระดับ:ลำดับ") ใช้ตอนคลิกชื่อ ไม่ฝังข้อความจาก log ลงใน onclick
let execGlossaryNames = []; // ชื่อเหตุการณ์ที่ปรากฏในตาราง Top 5 ของเดือนที่เลือก (ไม่ซ้ำ) ใช้ทำส่วน "คำอธิบายเหตุการณ์" ด้านล่าง
let execPolicyDesc = null;  // คำอธิบายเหตุการณ์จาก API (คีย์ = execPolicyKey) null = โหลดไม่สำเร็จ
let execNotes = null;   // ข้อความสรุปของเดือนที่เลือก (null = โหลดไม่สำเร็จ)

// Tab 4 ใช้ Vendor Severity (ตามที่เจ้าของโปรเจกต์กำหนด ต่างจาก Dashboard/History ที่ใช้ Internal)
// Info นับรวมใน Low ค่าอื่นที่ไม่รู้จักคืน null
function execBucketOf(item) {
    const s = String(item.vendor_severity || '').toLowerCase();
    if (s === 'info') return 'low';
    return EXEC_SEVERITIES.some(x => x.key === s) ? s : null;
}

// สถานะเคส (เคสที่ไม่มีค่าหรือค่าแปลกถือเป็น pending) ใช้ STATUS_LABELS / getStatusBadge จาก history.js
function execStatusOf(item) {
    return ['in_progress', 'closed'].includes(item.status) ? item.status : 'pending';
}

// นับจำนวน Ticket แยกตามสถานะ
function execStatusCounts(items) {
    const c = { pending: 0, in_progress: 0, closed: 0 };
    items.forEach(it => c[execStatusOf(it)]++);
    return c;
}

// สถานะรวมของเหตุการณ์: ปิดครบทุกเคส = ปิดแล้ว, ยังไม่เริ่มเลย = รอดำเนินการ, นอกนั้น = กำลังดำเนินการ (บอกจำนวนที่ปิดแล้ว)
function execEventStatusHtml(g) {
    const key = g.st.closed === g.count ? 'closed' : (g.st.pending === g.count ? 'pending' : 'in_progress');
    const partial = (key === 'in_progress' && g.st.closed > 0)
        ? `<div class="text-[11px] text-slate-500 mt-1">${T('ปิดแล้ว', 'Closed')} ${fmtNum(g.st.closed)}/${fmtNum(g.count)}</div>` : '';
    return getStatusBadge(key) + partial;
}

// รวมชื่อทีมของกลุ่ม Ticket เป็นข้อความเดียวแบบไม่ซ้ำ
function execTeamText(g) {
    // แตก "Security / Infra" เป็นทีมเดี่ยวก่อนรวม กันแสดงซ้ำ เช่น "Infra, Security / Infra"
    const parts = new Set();
    g.teams.forEach(t => String(t).split('/').forEach(p => { if (p.trim()) parts.add(p.trim()); }));
    const order = ['Security', 'Infra', 'Support', 'DevOps'];
    const sorted = [...parts].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
    return sorted.length ? sorted.join(' / ') : '—';
}

// ดึงเดือน (YYYY-MM) จากเวลาของ Ticket
function execMonthOf(item) {
    const raw = String(item.event_timestamp || item.created_at || '');
    const m = /^(\d{4}-\d{2})/.exec(raw);
    return m ? m[1] : null;
}

// คลิกกล่อง Severity: ไป Tab 3 พร้อมตั้งตัวกรองให้ตรงกับตัวเลขในกล่อง (Vendor Severity + เดือนที่เลือก)
// sevLabel = Critical / High / Medium / Low หรือ '' (= ทุกระดับ) ต้องตั้งค่าตัวกรองก่อน switchMainTab('history') เพราะตารางจะกรองตอนโหลดเสร็จ
// policyName (ไม่บังคับ) = กรองเฉพาะเหตุการณ์ชื่อนั้นด้วย (ใช้ตอนคลิกชื่อเหตุการณ์ในตาราง Top 5)
// status (ไม่บังคับ) = กรองสถานะด้วย (ใช้ตอนคลิกการ์ดปิดแล้ว / กำลังดำเนินการ / รอดำเนินการ)
function execGoToHistory(sevLabel, policyName, status) {
    const ym = document.getElementById('execMonthSelect').value;
    if (!ym) return;
    const [y, m] = ym.split('-').map(Number);
    const lastDay = new Date(y, m, 0).getDate();

    selectedCaseIds.clear();
    resetHistoryFilters();   // ล้างตัวกรองเดิม (สถานะ / ค้นหา / ฯลฯ) ให้จำนวน Ticket ตรงกับกล่อง
    if (policyName) setPolicyFilter(policyName);
    if (status) document.getElementById('statusSelectFilter').value = status;   // pending / in_progress / closed
    document.getElementById('severityViewSelect').value = 'vendor';
    // sevLabel เป็น array ได้ (เช่น ['Critical', 'High'] ของการ์ด Critical + High) = เลือกหลายระดับ
    const sevSel = document.getElementById('severitySelectFilter');
    const sevWant = (Array.isArray(sevLabel) ? sevLabel : [sevLabel]).filter(Boolean);
    [...sevSel.options].forEach(o => { o.selected = sevWant.length ? sevWant.includes(o.value) : o.value === 'ALL'; });
    document.getElementById('startDateFilter').value = `${ym}-01`;
    document.getElementById('endDateFilter').value = `${ym}-${String(lastDay).padStart(2, '0')}`;
    onSeverityViewChange();  // อัปเดตหัวคอลัมน์ + กรองข้อมูลที่มีอยู่
    switchMainTab('history');        // โหลดข้อมูลล่าสุดแล้วกรองด้วยค่าที่ตั้งไว้
}

// คลิกแถบเตือน 'รอตรวจสอบ': ไป Tab 3 เฉพาะเคสที่ติดธงรอตรวจสอบของเดือนที่เลือก (ทุกระดับ Severity)
function execGoToReview() {
    execGoToHistory('');
    document.getElementById('reviewSelectFilter').value = 'REVIEW';
    filterHistoryTable();
}

// คลิกการ์ด True Positive / False Positive: ไป Tab 3 เฉพาะ Ticket ของเดือนที่เลือกที่มี Verdict สุดท้ายตามนั้น (ทุกระดับ Severity)
function execGoToVerdict(verdict) {
    execGoToHistory('');
    document.getElementById('verdictSelectFilter').value = verdict;
    filterHistoryTable();
}

// คลิกการ์ด / ตาราง Vendor SLA: ไป Tab 3 เฉพาะ Ticket ของเดือนที่เลือกที่ผลเทียบ SLA เป็นค่านั้น (met / breached / nodata)
function execGoToVendorSla(status, sevLabel) {
    execGoToHistory(sevLabel || '');
    document.getElementById('vendorSlaSelectFilter').value = status;
    filterHistoryTable();
}

// คลิกชื่อเหตุการณ์ในตาราง Top 5: ไป Tab 3 เฉพาะเคสของเหตุการณ์นั้น (ระดับ Vendor Severity ของส่วนนั้น + เดือนที่เลือก)
function execGoToEvent(sevLabel, ref) {
    const name = execEventNames[ref];
    if (name) execGoToHistory(sevLabel, name);
}

// แปลง YYYY-MM เป็นชื่อเดือนที่อ่านง่าย
function execMonthLabel(ym) {
    const [y, m] = ym.split('-');
    return `${EXEC_MONTHS[parseInt(m, 10) - 1] || m} ${y}`;
}

// โหลด Ticket ทั้งหมดมาเตรียมเมนูเลือกเดือนและวาดรายงาน Executive
async function loadExecutiveReport() {
    const content = document.getElementById('execContent');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents?compact=1`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        execAllItems = await res.json();
    } catch (e) {
        if (content) content.innerHTML = `<div class="cyber-panel p-5 rounded-xl text-center text-red-400 font-mono text-sm">${T('โหลดข้อมูลไม่สำเร็จ ตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่', 'Failed to load data. Please check the server is running.')}</div>`;
        return;
    }

    const select = document.getElementById('execMonthSelect');
    const months = [...new Set(execAllItems.map(execMonthOf).filter(Boolean))].sort().reverse();
    const previous = select.value;
    select.innerHTML = months.map(ym => `<option value="${escapeHtml(ym)}">${escapeHtml(execMonthLabel(ym))}</option>`).join('');
    if (months.includes(previous)) select.value = previous;  // เปิดแท็บซ้ำแล้วคงเดือนที่เลือกไว้ (ค่าเริ่มต้น = เดือนล่าสุด)
    await execLoadPolicyDescriptions();
    renderExecutiveReport();
}

// จัดอันดับ Top 5 เหตุการณ์ต่อระดับ Severity ของเดือนที่เลือก
function execTopEvents(items) {
    const groups = new Map();
    items.forEach(it => {
        const name = String(it.policy_name || 'Unknown Policy').trim() || 'Unknown Policy';
        const key = name.toLowerCase();
        if (!groups.has(key)) groups.set(key, { name, count: 0, sources: new Map(), hosts: new Set(), teams: new Set(), st: { pending: 0, in_progress: 0, closed: 0 } });
        const g = groups.get(key);
        g.count++;
        g.st[execStatusOf(it)]++;
        if (it.assigned_team) g.teams.add(it.assigned_team);
        const src = String(it.log_source || '').trim();
        if (src) g.sources.set(src, (g.sources.get(src) || 0) + 1);
        const host = String(it.hostname || '').trim();
        if (host && !['UNKNOWN', 'N/A'].includes(host.toUpperCase())) g.hosts.add(host);
    });
    return [...groups.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

// ชื่อระบบ/Log Source หลักของเหตุการณ์ (บวกจำนวนที่เหลือ)
function execSystemText(g) {
    const names = [...g.sources.entries()].sort((a, b) => b[1] - a[1]).map(e => e[0]);
    if (!names.length) return '—';
    return names.length > 1 ? `${names[0]} (+${names.length - 1})` : names[0];
}

// ชื่อเครื่องหลักของเหตุการณ์ (บวกจำนวนที่เหลือ)
function execHostText(g) {
    const hosts = [...g.hosts];
    if (!hosts.length) return '—';
    return hosts.length > 2 ? `${hosts.slice(0, 2).join(', ')} (+${hosts.length - 2})` : hosts.join(', ');
}

// วาดรายงาน Executive ของเดือนที่เลือก (การ์ด Top 5, สถานะ, ทีม)
async function renderExecutiveReport() {
    const content = document.getElementById('execContent');
    const subtitle = document.getElementById('execSubtitle');
    execUpdateViewButtons();
    execDestroyCharts();
    const ym = document.getElementById('execMonthSelect').value;
    if (!ym) {
        subtitle.textContent = '';
        content.innerHTML = `<div class="cyber-panel p-5 rounded-xl text-center text-slate-500 font-mono text-sm">${T('ยังไม่มีข้อมูล Incident ในระบบ', 'No incident data in the system yet')}</div>`;
        return;
    }

    const items = execAllItems.filter(it => execMonthOf(it) === ym);
    const buckets = { critical: [], high: [], medium: [], low: [] };
    let unknownSev = 0;
    items.forEach(it => {
        const b = execBucketOf(it);
        if (b) buckets[b].push(it); else unknownSev++;
    });

    // หน้าเดียว: ส่วนกราฟ (execcharts.js) อยู่บน ส่วนรายละเอียด (โค้ดด้านล่าง) ต่อท้าย
    execEventNames = {};
    execGlossaryNames = [];
    // แต่ละระดับที่ไม่มีเคส (เช่น Critical) จะไม่แสดงส่วนนั้น
    const sections = EXEC_SEVERITIES.filter(s => buckets[s.key].length > 0).map(s => {
        const events = execTopEvents(buckets[s.key]);
        const top = events.slice(0, EXEC_TOP_N);
        const rest = events.slice(EXEC_TOP_N);
        const restCases = rest.reduce((sum, g) => sum + g.count, 0);
        const rows = top.map((g, idx) => {
            const ref = `${s.key}:${idx}`;
            execEventNames[ref] = g.name;
            if (!execGlossaryNames.some(n => execPolicyKey(n) === execPolicyKey(g.name))) execGlossaryNames.push(g.name);
            return `
            <tr class="border-b border-slate-800/60">
                <td class="p-2.5 text-slate-200 break-words">
                    <button type="button" onclick="execGoToEvent('${s.label}', '${ref}')" title="${T('ดู Ticket ของเหตุการณ์นี้ใน Tab 3', 'View tickets of this event in History')}"
                        class="text-left text-slate-200 hover:text-sky-300 hover:underline cursor-pointer break-words max-w-full">${escapeHtml(g.name)}</button>
                </td>
                <td class="p-2.5 text-slate-200 whitespace-nowrap">${fmtNum(g.count)} Ticket</td>
                <td class="p-2.5 text-slate-300 break-words">${escapeHtml(execSystemText(g))}</td>
                <td class="p-2.5 text-slate-300 break-words">${escapeHtml(execHostText(g))}</td>
                <td class="p-2.5 text-slate-300 break-words">${escapeHtml(execTeamText(g))}</td>
                <td class="p-2.5">${execEventStatusHtml(g)}</td>
            </tr>`;
        }).join('');
        const stc = execStatusCounts(buckets[s.key]);
        const chip = (n, label, cls) => `<div class="cyber-panel rounded-lg px-4 py-3 border border-slate-700 flex items-baseline gap-2"><span class="text-3xl font-bold ${cls}">${fmtNum(n)}</span> <span class="text-base text-slate-300">${label}</span></div>`;
        const statusChips = `<div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4 font-mono">
            ${chip(buckets[s.key].length, T('Ticket ทั้งหมด', 'Total Tickets'), s.text)}
            ${chip(stc.closed, T('ปิดแล้ว', 'Closed'), 'text-emerald-400')}
            ${chip(stc.in_progress, T('กำลังดำเนินการ', 'In Progress'), 'text-amber-400')}
            ${chip(stc.pending, T('รอดำเนินการ', 'Pending'), 'text-slate-300')}
        </div>`;
        const restHtml = rest.length
            ? `<div class="text-xs font-mono text-slate-500 mt-2">${T(`และอีก ${fmtNum(rest.length)} เหตุการณ์ (รวม ${fmtNum(restCases)} Ticket)`, `and ${fmtNum(rest.length)} more events (${fmtNum(restCases)} Tickets)`)}</div>` : '';
        return `
        <section class="cyber-panel p-5 rounded-xl border ${s.border.replace(/\s*acc-\S+/, '')}">
            <h4 class="font-bold text-lg mb-1"><span class="${s.text}">${T(`Incident ${s.th} (${s.label})`, `${s.label} Incidents`)}</span></h4>
            <p class="text-xs text-slate-400 mb-3 font-mono">${T(`Top ${Math.min(EXEC_TOP_N, events.length)} เหตุการณ์ เรียงตามจำนวนที่พบ`, `Top ${Math.min(EXEC_TOP_N, events.length)} events by count`)}, ${escapeHtml(execMonthLabel(ym))}</p>
            ${statusChips}
            <div class="overflow-x-auto">
                <table class="w-full table-fixed text-left font-mono text-xs">
                    <!-- สัดส่วนคอลัมน์ตายตัว ทุกตารางกว้างเท่ากัน (รวม 100%) -->
                    <colgroup>
                        <col style="width: 32%"><col style="width: 9%"><col style="width: 13%">
                        <col style="width: 22%"><col style="width: 13%"><col style="width: 11%">
                    </colgroup>
                    <thead><tr class="border-b border-slate-700 text-slate-400">
                        <th class="p-2.5">${T('เหตุการณ์', 'Event')}</th>
                        <th class="p-2.5">${T('จำนวนที่พบ', 'Count')}</th>
                        <th class="p-2.5">${T('ระบบที่เกี่ยวข้อง', 'Systems')}</th>
                        <th class="p-2.5">${T('เครื่องที่เกี่ยวข้อง', 'Hosts')}</th>
                        <th class="p-2.5">${T('ทีมที่รับเรื่อง', 'Assigned Team')}</th>
                        <th class="p-2.5">${T('สถานะ', 'Status')}</th>
                    </tr></thead>
                    <tbody>${rows}</tbody>
                </table>
            </div>
            ${restHtml}
        </section>`;
    }).join('');

    const detailHtml = `<div id="execDetailView" class="space-y-6">`
        + `<div class="cyber-panel p-5 rounded-xl"><h4 class="text-sm font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between gap-2"><span><i class="ic ic-clipboard"></i> Severity Breakdown</span><span class="text-[10px] text-slate-500 font-normal normal-case">Top  Events per Level</span></h4><p class="text-xs text-slate-400 font-mono mt-1">${T(`Top ${EXEC_TOP_N} เหตุการณ์ของแต่ละระดับ พร้อมระบบ เครื่อง ทีม และสถานะ`, `Top ${EXEC_TOP_N} events per severity, with systems, hosts, team and status`)}</p></div>`
        + (sections || `<div class="cyber-panel p-5 rounded-xl text-center text-slate-500 font-mono text-sm">${T('ไม่มี Incident ที่ระบุระดับความรุนแรงในเดือนนี้', 'No incidents with a severity this month')}</div>`)
        + '<section id="execGlossary" class="cyber-panel p-5 rounded-xl"></section></div>';
    await execRenderChartsView(ym, items, buckets, unknownSev, detailHtml);   // วาดกราฟ + ใส่ส่วนรายละเอียด + โหลดกล่อง "ผลเดือน"
}

// ---------- คำอธิบายเหตุการณ์ (ส่วนล่างสุดของหน้า) ----------
// ต้องทำเหมือน backend/policy_info.normalize ทุกประการ: ตัวพิมพ์เล็ก ตัด [DTGO] และ (Sandbox) แล้วเหลือเฉพาะ a-z 0-9 คั่นด้วยช่องว่าง
function execPolicyKey(name) {
    return String(name || '').toLowerCase().replace(/\[dtgo\]/g, ' ').replace(/\(\s*sandbox\s*\)/g, ' ')
        .replace(/[^a-z0-9]+/g, ' ').trim();
}

// โหลดคำอธิบายเหตุการณ์ภาษาไทยจากเซิร์ฟเวอร์
async function execLoadPolicyDescriptions() {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/policy-descriptions`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        execPolicyDesc = (await res.json()).items || {};
    } catch (e) {
        execPolicyDesc = null;
    }
}

// วางส่วน "คำอธิบายเหตุการณ์" ใต้การ์ด
function execRenderGlossary() {
    const box = document.getElementById('execGlossary');
    if (!box) return;
    if (!execGlossaryNames.length) { box.classList.add('hidden'); return; }
    box.classList.remove('hidden');

    const rows = execGlossaryNames.map((name, i) => {
        const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(name)] : null;
        const tag = !item ? '' : item.source === 'inferred'
            ? ` <span class="text-[11px] text-amber-300 border border-amber-800/60 rounded px-1 whitespace-nowrap" title="${T('ไม่มีใน Rule Set ของ vendor อธิบายจากชื่อกฎ ควรให้ vendor ยืนยัน', 'Not in the vendor Rule Set; described from the rule name, pending vendor confirmation')}">${T('คาดการณ์', 'Inferred')}</span>`
            : item.source === 'custom'
                ? ` <span class="text-[11px] text-sky-300 border border-sky-800/60 rounded px-1 whitespace-nowrap" title="${T('Analyst แก้ไขเอง', 'Edited by an Analyst')}">${T('แก้ไขโดย Analyst', 'Edited by Analyst')}</span>` : '';
        // ภาษาอังกฤษมาจากไฟล์ค่าเริ่มต้น / ที่ AI แปลตอนบันทึก (ยังไม่มี = แสดงภาษาไทย)
        const desc = item ? escapeHtml(T(item.description, item.description_en || item.description))
            : `<span class="text-slate-500">${T('ยังไม่มีคำอธิบายของเหตุการณ์นี้ กด <i class="ic ic-edit"></i> เพื่อเพิ่ม', 'No description yet. Click <i class="ic ic-edit"></i> to add.')}</span>`;
        return `<tr class="border-b border-slate-800/60 align-top">
            <td class="p-2.5 text-slate-200 break-words">${escapeHtml(name)}</td>
            <td class="p-2.5 text-slate-300 break-words font-sans text-sm" id="execDescCell_${i}">${desc}${tag}</td>
            <td class="p-2.5 text-right"><button type="button" onclick="execEditPolicyDesc(${i})" title="${T('แก้ไขคำอธิบาย', 'Edit description')}"
                class="px-2 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px]"><i class="ic ic-edit"></i> </button></td>
        </tr>`;
    }).join('');

    const warn = execPolicyDesc === null
        ? `<div class="text-xs font-mono text-red-400 mb-2">${T('โหลดคำอธิบายไม่สำเร็จ (ตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่ แล้วเปิดแท็บนี้ใหม่)', 'Failed to load descriptions (check the server is running, then reopen this tab)')}</div>` : '';
    // คำอธิบายที่ Analyst แก้ไว้ก่อนมีปุ่ม TH/EN ยังไม่มีภาษาอังกฤษ: ปุ่มให้ AI แปลครั้งเดียวแล้วเก็บไว้
    const missingEn = execPolicyDesc ? Object.values(execPolicyDesc).filter(it => it.source === 'custom' && !it.description_en).length : 0;
    const translateBtn = missingEn
        ? `<button type="button" id="execTranslateMissingBtn" onclick="execTranslateMissing()" title="${T('ให้ AI แปลคำอธิบายที่ยังไม่มีภาษาอังกฤษ แล้วเก็บไว้ใช้ต่อ (แปลครั้งเดียว)', 'Let AI translate descriptions that have no English yet and keep them (one-time)')}"
            class="px-2.5 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono font-normal">${T(`แปลเป็นภาษาอังกฤษ (${fmtNum(missingEn)} รายการ)`, `Translate to English (${fmtNum(missingEn)} items)`)}</button>` : '';
    box.innerHTML = `
        <h4 class="font-bold text-lg mb-1 text-slate-100 flex flex-wrap items-center justify-between gap-2"><span><i class="ic ic-book"></i> ${T('คำอธิบายเหตุการณ์', 'Event Glossary')}</span>${translateBtn}</h4>
        <p class="text-xs text-slate-400 mb-3 font-mono">${T('เหตุการณ์ในตาราง Top 5 ด้านบนของเดือนนี้ คืออะไรโดยสังเขป · เรียบเรียงจาก Rule Set ของ vendor (BMSP) · ป้าย "คาดการณ์" = ไม่มีใน Rule Set อธิบายจากชื่อกฎ ยังไม่ได้รับการยืนยันจาก vendor',
            'Brief description of events in the Top 5 tables above · Based on the vendor (BMSP) Rule Set · "Inferred" = not in the Rule Set, described from the rule name, not yet confirmed by vendor')}</p>
        ${warn}
        <div class="overflow-x-auto">
            <table class="w-full table-fixed text-left font-mono text-xs">
                <colgroup><col style="width: 34%"><col style="width: 58%"><col style="width: 8%"></colgroup>
                <thead><tr class="border-b border-slate-700 text-slate-400">
                    <th class="p-2.5">${T('เหตุการณ์', 'Event')}</th><th class="p-2.5">${T('คืออะไร', 'Description')}</th><th class="p-2.5"></th>
                </tr></thead>
                <tbody>${rows}</tbody>
            </table>
        </div>`;
}

// เข้าโหมดแก้คำอธิบายเหตุการณ์ 1 รายการ
function execEditPolicyDesc(i) {
    const name = execGlossaryNames[i];
    const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(name)] : null;
    const cell = document.getElementById(`execDescCell_${i}`);
    if (!cell || execPolicyDesc === null) return;
    const resetBtn = item && item.source === 'custom' && item.default_description
        ? `<button type="button" onclick="execResetPolicyDesc(${i})" class="px-2.5 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-mono">↺ ${T('ใช้ค่าเริ่มต้น', 'Reset to default')}</button>` : '';
    const label = 'block text-[11px] font-mono text-slate-400 mb-1';
    cell.innerHTML = `
        <label class="${label}">${T('ภาษาไทย', 'Thai')}</label>
        <textarea id="execDescInput_${i}" rows="2" maxlength="600"
            class="w-full bg-[#030509] border border-slate-700 rounded p-2 text-sm text-slate-200 focus:outline-none focus:border-sky-500">${escapeHtml(item ? item.description : '')}</textarea>
        <label class="${label} mt-2">${T('ภาษาอังกฤษ (เว้นว่าง = ให้ AI แปลให้ตอนบันทึก)', 'English (leave empty = AI translates on save)')}</label>
        <textarea id="execDescInputEn_${i}" rows="2" maxlength="1200"
            class="w-full bg-[#030509] border border-slate-700 rounded p-2 text-sm text-slate-200 focus:outline-none focus:border-sky-500">${escapeHtml(item ? (item.description_en || '') : '')}</textarea>
        <div class="flex flex-wrap items-center gap-2 mt-2">
            <button type="button" onclick="execSavePolicyDesc(${i})" class="px-3 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-mono font-bold"><i class="ic ic-save"></i> ${T('บันทึก', 'Save')}</button>
            <button type="button" onclick="execRenderGlossary()" class="px-2.5 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-mono">${T('ยกเลิก', 'Cancel')}</button>
            ${resetBtn}
            <span id="execDescMsg_${i}" class="text-[11px] font-mono text-slate-400"></span>
        </div>`;
}

// ส่งคำอธิบายเหตุการณ์ที่แก้ไปบันทึกที่เซิร์ฟเวอร์
async function execPutPolicyDesc(i, description, descriptionEn) {
    const name = execGlossaryNames[i];
    const msg = document.getElementById(`execDescMsg_${i}`);
    if (msg) msg.textContent = descriptionEn || !description.trim() ? T('กำลังบันทึก...', 'Saving...') : T('กำลังบันทึกและแปลเป็นภาษาอังกฤษ...', 'Saving and translating...');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/policy-descriptions`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ policy_name: name, description, description_en: descriptionEn || '' })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        if (data.item) execPolicyDesc[data.key] = data.item; else delete execPolicyDesc[data.key];
        execRenderGlossary();
    } catch (e) {
        if (msg) msg.textContent = T(`บันทึกไม่สำเร็จ: ${e.message} (ข้อความที่พิมพ์ยังอยู่)`, `Save failed: ${e.message} (your text is kept)`);
    }
}

// กดบันทึกคำอธิบายเหตุการณ์ที่พิมพ์
// แก้ภาษาไทยแต่ไม่ได้แตะช่องอังกฤษ = คำแปลเดิมไม่ตรงแล้ว ส่งว่างให้ AI แปลใหม่
function execSavePolicyDesc(i) {
    const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(execGlossaryNames[i])] : null;
    const th = document.getElementById(`execDescInput_${i}`).value;
    let en = document.getElementById(`execDescInputEn_${i}`).value.trim();
    if (item && th.trim() !== item.description && en === (item.description_en || '')) en = '';
    execPutPolicyDesc(i, th, en);
}

// ล้างคำอธิบายที่แก้ กลับไปใช้ค่าเริ่มต้น
function execResetPolicyDesc(i) {
    if (confirm(T('ล้างข้อความที่แก้ไว้ และกลับไปใช้คำอธิบายเริ่มต้น?', 'Clear the edited text and use the default description?'))) execPutPolicyDesc(i, '', '');
}

// ให้ AI แปลคำอธิบายที่ Analyst แก้ไว้แต่ยังไม่มีภาษาอังกฤษ (ครั้งเดียว เก็บผลไว้ใน DB)
async function execTranslateMissing() {
    const btn = document.getElementById('execTranslateMissingBtn');
    if (btn) { btn.disabled = true; btn.textContent = T('กำลังแปล...', 'Translating...'); }
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/policy-descriptions/translate-missing`, { method: 'POST' });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        await execLoadPolicyDescriptions();
        execRenderGlossary();
        if (data.failed) alert(T(`แปลสำเร็จ ${data.translated} รายการ ไม่สำเร็จ ${data.failed} รายการ (ลองกดอีกครั้งภายหลัง)`, `Translated ${data.translated}, failed ${data.failed} (please try again later)`));
    } catch (e) {
        alert(T(`แปลไม่สำเร็จ: ${e.message}`, `Translation failed: ${e.message}`));
        execRenderGlossary();
    }
}

// โหลดข้อความ "ผลเดือน" ของเดือนที่เลือก
async function execLoadNotes(ym) {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/executive-notes/${encodeURIComponent(ym)}`);
        if (res.ok) return await res.json();
    } catch (e) { /* คืน null ด้านล่าง */ }
    return null;
}

// วางกล่อง "ผลเดือน" (โหมดดู/โหมดแก้)
function execRenderNotesBox(editing, statusMsg) {
    const box = document.getElementById('execNotesBox');
    if (!box) return;
    const ym = document.getElementById('execMonthSelect').value;
    const title = `<i class="ic ic-note"></i> Monthly Highlights · ${escapeHtml(execMonthLabel(ym))}`;
    const titleCls = 'text-sm font-bold text-sky-400 uppercase tracking-wider';
    box.className = 'cyber-panel acc-sky p-5 pl-6 rounded-xl font-sans';   // ฟอนต์ปกติ (ไม่ใช่ mono) + ขอบซ้ายสีฟ้าเหมือนกล่อง Summary
    const btn = 'px-3 py-1 rounded border text-xs font-mono transition-colors';

    if (!execNotes) {
        // โหลดไม่สำเร็จ: ไม่เปิดให้แก้ เพื่อไม่ให้บันทึกทับข้อความเดิมโดยไม่รู้ตัว
        box.innerHTML = `<h4 class="${titleCls} mb-2">${title}</h4><div class="text-xs font-mono text-red-400">${T('โหลดข้อความสรุปไม่สำเร็จ (ตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่ แล้วลองเปลี่ยนเดือนหรือรีเฟรช)', 'Failed to load summary (check the server is running, then change month or refresh)')}</div>`;
        return;
    }

    if (editing) {
        box.innerHTML = `
            <h4 class="${titleCls} mb-3">${title} <span class="text-xs text-slate-400 font-normal">(${T('แก้ไข', 'Edit')})</span></h4>
            <label class="block text-xs font-mono text-slate-400 mb-1">${T('ผลของเดือน (1 บรรทัด = 1 ข้อ)', 'Monthly Highlights (one item per line)')}</label>
            <textarea id="execHighlightsInput" rows="6" maxlength="5000"
                class="w-full bg-[#030509] border border-slate-700 text-slate-200 rounded p-2 text-sm focus:outline-none focus:border-sky-500">${escapeHtml(execNotes.highlights)}</textarea>
            <label class="block text-xs font-mono text-slate-400 mt-3 mb-1">Keynote</label>
            <textarea id="execKeynoteInput" rows="3" maxlength="5000"
                class="w-full bg-[#030509] border border-slate-700 text-slate-200 rounded p-2 text-sm focus:outline-none focus:border-sky-500">${escapeHtml(execNotes.keynote)}</textarea>
            <div class="text-xs font-mono text-slate-400 mt-4 mb-1">${T('ภาษาอังกฤษ (สำหรับปุ่ม EN) เว้นว่าง = ให้ AI แปลจากภาษาไทยให้ตอนบันทึก', 'English (for the EN button). Leave empty = AI translates from Thai on save')}</div>
            <label class="block text-xs font-mono text-slate-400 mb-1">Monthly Highlights (English)</label>
            <textarea id="execHighlightsInputEn" rows="6" maxlength="5000"
                class="w-full bg-[#030509] border border-slate-700 text-slate-200 rounded p-2 text-sm focus:outline-none focus:border-sky-500">${escapeHtml(execNotes.highlights_en || '')}</textarea>
            <label class="block text-xs font-mono text-slate-400 mt-3 mb-1">Keynote (English)</label>
            <textarea id="execKeynoteInputEn" rows="3" maxlength="5000"
                class="w-full bg-[#030509] border border-slate-700 text-slate-200 rounded p-2 text-sm focus:outline-none focus:border-sky-500">${escapeHtml(execNotes.keynote_en || '')}</textarea>
            <div class="flex items-center gap-2 mt-3">
                <button onclick="execSaveNotes()" class="${btn} bg-sky-900/60 border-sky-700 text-sky-200 hover:bg-sky-800"><i class="ic ic-save"></i> ${T('บันทึก', 'Save')}</button>
                <button onclick="execRenderNotesBox(false)" class="${btn} bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700">${T('ยกเลิก', 'Cancel')}</button>
                <span id="execNotesStatus" class="text-xs font-mono text-slate-400">${escapeHtml(statusMsg || '')}</span>
            </div>`;
        return;
    }

    const notesText = execNotesText(execNotes);
    const lines = notesText.highlights.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const items = lines.map(l => `<li>${escapeHtml(l)}</li>`);
    if (notesText.keynote.trim()) items.push(`<li><strong>Keynote:</strong> ${escapeHtml(notesText.keynote.trim())}</li>`);
    const body = items.length
        ? `<ul class="list-disc pl-5 space-y-2 text-base leading-relaxed text-slate-200">${items.join('')}</ul>`
        : `<div class="text-xs font-mono text-slate-500">${T('ยังไม่มีข้อความสรุปของเดือนนี้ กด "แก้ไข" เพื่อเพิ่ม', 'No summary for this month yet. Click "Edit" to add.')}</div>`;
    const updated = execNotes.updated_at
        ? `<span class="text-xs font-mono text-slate-500">${T('อัปเดตล่าสุด', 'Last updated')} ${escapeHtml(formatDateTime(execNotes.updated_at))}</span>` : '';
    box.innerHTML = `
        <div class="flex justify-between items-center mb-3">
            <h4 class="${titleCls}">${title}</h4>
            <div class="flex items-center gap-3">
                ${updated}
                <button data-html2canvas-ignore="true" onclick="execRenderNotesBox(true)" class="${btn} bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700"><i class="ic ic-edit"></i> ${T('แก้ไข', 'Edit')}</button>
            </div>
        </div>${body}`;
}

// ข้อความ "ผลเดือน" ตามภาษาที่เลือก (ภาษาอังกฤษยังว่าง = ใช้ภาษาไทย) ใช้ทั้งหน้าเว็บและรายงาน PDF
function execNotesText(notes) {
    const en = getLang() === 'en';
    return {
        highlights: (en && (notes.highlights_en || '').trim()) ? notes.highlights_en : (notes.highlights || ''),
        keynote: (en && (notes.keynote_en || '').trim()) ? notes.keynote_en : (notes.keynote || '')
    };
}

// บันทึกข้อความ "ผลเดือน"
// แก้ภาษาไทยแต่ไม่ได้แตะช่องอังกฤษ = คำแปลเดิมไม่ตรงแล้ว ส่งว่างให้ AI แปลใหม่
async function execSaveNotes() {
    const ym = document.getElementById('execMonthSelect').value;
    const status = document.getElementById('execNotesStatus');
    const payload = {
        highlights: document.getElementById('execHighlightsInput').value,
        keynote: document.getElementById('execKeynoteInput').value,
        highlights_en: document.getElementById('execHighlightsInputEn').value.trim(),
        keynote_en: document.getElementById('execKeynoteInputEn').value.trim()
    };
    ['highlights', 'keynote'].forEach(k => {
        if (payload[k].trim() !== (execNotes[k] || '') && payload[`${k}_en`] === (execNotes[`${k}_en`] || '')) payload[`${k}_en`] = '';
    });
    const willTranslate = ['highlights', 'keynote'].some(k => payload[k].trim() && !payload[`${k}_en`]);
    if (status) status.textContent = willTranslate ? T('กำลังบันทึกและแปลเป็นภาษาอังกฤษ...', 'Saving and translating...') : T('กำลังบันทึก...', 'Saving...');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/executive-notes/${encodeURIComponent(ym)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        execNotes = await res.json();
        execRenderNotesBox(false);
    } catch (e) {
        if (status) status.textContent = T(`บันทึกไม่สำเร็จ (${e.message}) ข้อความที่พิมพ์ยังอยู่ ลองกดบันทึกอีกครั้ง`, `Save failed (${e.message}). Your text is kept; please try saving again.`);
    }
}
