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

let execView = 'charts';   // มุมมองที่แสดง: 'charts' = ภาพรวมผู้บริหาร (execcharts.js) / 'detail' = รายละเอียด (ตารางเดิม)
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

function execStatusCounts(items) {
    const c = { pending: 0, in_progress: 0, closed: 0 };
    items.forEach(it => c[execStatusOf(it)]++);
    return c;
}

// สถานะรวมของเหตุการณ์: ปิดครบทุกเคส = ปิดแล้ว, ยังไม่เริ่มเลย = รอดำเนินการ, นอกนั้น = กำลังดำเนินการ (บอกจำนวนที่ปิดแล้ว)
function execEventStatusHtml(g) {
    const key = g.st.closed === g.count ? 'closed' : (g.st.pending === g.count ? 'pending' : 'in_progress');
    const partial = (key === 'in_progress' && g.st.closed > 0)
        ? `<div class="text-[11px] text-slate-500 mt-1">ปิดแล้ว ${g.st.closed}/${g.count}</div>` : '';
    return getStatusBadge(key) + partial;
}

function execTeamText(g) {
    // แตก "Security / Infra" เป็นทีมเดี่ยวก่อนรวม กันแสดงซ้ำ เช่น "Infra, Security / Infra"
    const parts = new Set();
    g.teams.forEach(t => String(t).split('/').forEach(p => { if (p.trim()) parts.add(p.trim()); }));
    const order = ['Security', 'Infra'];
    const sorted = [...parts].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
    return sorted.length ? sorted.join(' / ') : '—';
}

function execMonthOf(item) {
    const raw = String(item.event_timestamp || item.created_at || '');
    const m = /^(\d{4}-\d{2})/.exec(raw);
    return m ? m[1] : null;
}

// คลิกกล่อง Severity: ไป Tab 3 พร้อมตั้งตัวกรองให้ตรงกับตัวเลขในกล่อง (Vendor Severity + เดือนที่เลือก)
// sevLabel = Critical / High / Medium / Low หรือ '' (= ทุกระดับ) ต้องตั้งค่าตัวกรองก่อน switchMainTab(3) เพราะตารางจะกรองตอนโหลดเสร็จ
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
    document.getElementById('severitySelectFilter').value = sevLabel || 'ALL';
    document.getElementById('startDateFilter').value = `${ym}-01`;
    document.getElementById('endDateFilter').value = `${ym}-${String(lastDay).padStart(2, '0')}`;
    onSeverityViewChange();  // อัปเดตหัวคอลัมน์ + กรองข้อมูลที่มีอยู่
    switchMainTab(3);        // โหลดข้อมูลล่าสุดแล้วกรองด้วยค่าที่ตั้งไว้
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

// คลิกชื่อเหตุการณ์ในตาราง Top 5: ไป Tab 3 เฉพาะเคสของเหตุการณ์นั้น (ระดับ Vendor Severity ของส่วนนั้น + เดือนที่เลือก)
function execGoToEvent(sevLabel, ref) {
    const name = execEventNames[ref];
    if (name) execGoToHistory(sevLabel, name);
}

function execMonthLabel(ym) {
    const [y, m] = ym.split('-');
    return `${EXEC_MONTHS[parseInt(m, 10) - 1] || m} ${y}`;
}

async function loadExecutiveReport() {
    const content = document.getElementById('execContent');
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents?compact=1`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        execAllItems = await res.json();
    } catch (e) {
        if (content) content.innerHTML = '<div class="cyber-panel p-5 rounded-xl text-center text-red-400 font-mono text-sm">โหลดข้อมูลไม่สำเร็จ ตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่</div>';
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

function execSystemText(g) {
    const names = [...g.sources.entries()].sort((a, b) => b[1] - a[1]).map(e => e[0]);
    if (!names.length) return '—';
    return names.length > 1 ? `${names[0]} (+${names.length - 1})` : names[0];
}

function execHostText(g) {
    const hosts = [...g.hosts];
    if (!hosts.length) return '—';
    return hosts.length > 2 ? `${hosts.slice(0, 2).join(', ')} (+${hosts.length - 2})` : hosts.join(', ');
}

async function renderExecutiveReport() {
    const content = document.getElementById('execContent');
    const subtitle = document.getElementById('execSubtitle');
    execUpdateViewButtons();
    execDestroyCharts();
    const ym = document.getElementById('execMonthSelect').value;
    if (!ym) {
        subtitle.textContent = '';
        content.innerHTML = '<div class="cyber-panel p-5 rounded-xl text-center text-slate-500 font-mono text-sm">ยังไม่มีข้อมูล Incident ในระบบ</div>';
        return;
    }

    const items = execAllItems.filter(it => execMonthOf(it) === ym);
    const buckets = { critical: [], high: [], medium: [], low: [] };
    let unknownSev = 0;
    items.forEach(it => {
        const b = execBucketOf(it);
        if (b) buckets[b].push(it); else unknownSev++;
    });
    const needReview = items.filter(it => it.needs_review).length;

    if (execView === 'charts') {   // มุมมองกราฟ (execcharts.js) ส่วนมุมมองรายละเอียดคือโค้ดเดิมด้านล่าง
        await execRenderChartsView(ym, items, buckets, unknownSev);
        return;
    }

    subtitle.textContent = `Incident ทั้งหมดในเดือน ${execMonthLabel(ym)} (แยกตาม Vendor Severity) · คลิกกล่องตัวเลขเพื่อดู Ticket ใน Tab Incident History Logs`;

    const cards = `
        <div class="grid grid-cols-2 md:grid-cols-5 gap-4 font-mono">
            <button type="button" onclick="execGoToHistory('')" title="ดู Ticket ทั้งหมดของเดือนนี้ใน Tab 3"
                class="cyber-panel rounded-xl p-4 border border-slate-700 acc-white text-center cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors">
                <div class="text-4xl font-bold font-mono text-slate-200">${items.length}</div>
                <div class="text-xs text-slate-400 mt-1">Total</div>
            </button>
            ${EXEC_SEVERITIES.map(s => `
            <button type="button" onclick="execGoToHistory('${s.label}')" title="ดู Ticket ${s.label} ของเดือนนี้ใน Tab 3"
                class="cyber-panel rounded-xl p-4 border ${s.border} text-center cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors">
                <div class="text-4xl font-bold font-mono ${s.text}">${buckets[s.key].length}</div>
                <div class="text-xs ${s.text} mt-1">${s.label}</div>
            </button>`).join('')}
        </div>`;

    // สรุปสถานะรวมทั้งเดือน (นับเฉพาะเคสที่ระบุระดับความรุนแรงได้ ให้ตรงกับตารางด้านล่าง)
    const counted = EXEC_SEVERITIES.flatMap(s => buckets[s.key]);
    const stAll = execStatusCounts(counted);
    const severe = [...buckets.critical, ...buckets.high];
    const severeClosed = severe.filter(it => execStatusOf(it) === 'closed').length;
    const closedPct = execPctText(stAll.closed, counted.length);
    const statusCards = `
        <div class="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono">
            <button type="button" onclick="execGoToHistory('', '', 'closed')" title="ดู Ticket ที่ปิดแล้วของเดือนนี้ใน Tab 3"
                class="cyber-panel rounded-xl p-4 pl-8 border border-emerald-800/70 acc-green cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors text-left">
                <div class="text-4xl font-bold font-mono text-emerald-400">${stAll.closed}</div>
                <div class="text-xs text-slate-200 mt-1">Tickets ที่ปิดงานแล้ว (${closedPct}%)</div>
                <div class="text-[11px] text-slate-500 mt-1">ร้ายแรง (Critical + High) ปิดแล้ว ${severeClosed} จาก ${severe.length} รายการ</div>
            </button>
            <button type="button" onclick="execGoToHistory('', '', 'in_progress')" title="ดู Ticket ที่กำลังดำเนินการของเดือนนี้ใน Tab 3"
                class="cyber-panel rounded-xl p-4 pl-8 border border-amber-800/70 acc-amber cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors text-left">
                <div class="text-4xl font-bold font-mono text-amber-400">${stAll.in_progress}</div>
                <div class="text-xs text-slate-200 mt-1">กำลังดำเนินการ</div>
            </button>
            <button type="button" onclick="execGoToHistory('', '', 'pending')" title="ดู Ticket ที่รอดำเนินการของเดือนนี้ใน Tab 3"
                class="cyber-panel rounded-xl p-4 pl-8 border border-slate-700 acc-slate cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors text-left">
                <div class="text-4xl font-bold font-mono text-slate-300">${stAll.pending}</div>
                <div class="text-xs text-slate-200 mt-1">รอดำเนินการ</div>
            </button>
        </div>`;

    const notes = [];
    const reviewHtml = needReview > 0
        ? `<button type="button" onclick="execGoToReview()" title="ดูเฉพาะ Ticket ที่รอตรวจสอบใน Tab Incident History Logs" class="block w-full text-left cursor-pointer underline-offset-2 hover:underline">⚠️ มี ${needReview} Ticket ที่ยังรอ Analyst ตรวจสอบ (ติดธงรอตรวจสอบ) ตัวเลขอาจเปลี่ยนหลังยืนยัน · คลิกเพื่อดูรายการ Ticket</button>`
        : '';
    if (unknownSev > 0) notes.push(`มี ${unknownSev} Ticket ที่ไม่ระบุระดับความรุนแรง (ไม่นับในตารางด้านล่าง)`);
    const noteHtml = (notes.length || reviewHtml)
        ? `<div class="text-xs font-mono text-amber-300 bg-amber-950/30 border border-amber-800/60 rounded-lg p-3 space-y-1">${reviewHtml}${notes.map(n => `<div>⚠️ ${escapeHtml(n)}</div>`).join('')}</div>`
        : '';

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
                    <button type="button" onclick="execGoToEvent('${s.label}', '${ref}')" title="ดู Ticket ของเหตุการณ์นี้ใน Tab 3"
                        class="text-left text-slate-200 hover:text-sky-300 hover:underline cursor-pointer break-words max-w-full">${escapeHtml(g.name)}</button>
                </td>
                <td class="p-2.5 text-slate-200 whitespace-nowrap">${g.count} Ticket</td>
                <td class="p-2.5 text-slate-300 break-words">${escapeHtml(execSystemText(g))}</td>
                <td class="p-2.5 text-slate-300 break-words">${escapeHtml(execHostText(g))}</td>
                <td class="p-2.5 text-slate-300 break-words">${escapeHtml(execTeamText(g))}</td>
                <td class="p-2.5">${execEventStatusHtml(g)}</td>
            </tr>`;
        }).join('');
        const stc = execStatusCounts(buckets[s.key]);
        const chip = (n, label, cls) => `<div class="cyber-panel rounded-lg px-4 py-3 border border-slate-700 flex items-baseline gap-2"><span class="text-3xl font-bold ${cls}">${n}</span> <span class="text-base text-slate-300">${label}</span></div>`;
        const statusChips = `<div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4 font-mono">
            ${chip(buckets[s.key].length, 'Ticket ทั้งหมด', s.text)}
            ${chip(stc.closed, 'ปิดแล้ว', 'text-emerald-400')}
            ${chip(stc.in_progress, 'กำลังดำเนินการ', 'text-amber-400')}
            ${chip(stc.pending, 'รอดำเนินการ', 'text-slate-300')}
        </div>`;
        const restHtml = rest.length
            ? `<div class="text-xs font-mono text-slate-500 mt-2">และอีก ${rest.length} เหตุการณ์ (รวม ${restCases} Ticket)</div>` : '';
        return `
        <section class="cyber-panel p-5 rounded-xl border ${s.border.replace(/\s*acc-\S+/, '')}">
            <h4 class="font-bold text-lg mb-1"><span class="${s.text}">Incident ${s.th} (${s.label})</span></h4>
            <p class="text-xs text-slate-400 mb-3 font-mono">Top ${Math.min(EXEC_TOP_N, events.length)} เหตุการณ์ เรียงตามจำนวนที่พบ, ${escapeHtml(execMonthLabel(ym))}</p>
            ${statusChips}
            <div class="overflow-x-auto">
                <table class="w-full table-fixed text-left font-mono text-xs">
                    <!-- สัดส่วนคอลัมน์ตายตัว ทุกตารางกว้างเท่ากัน (รวม 100%) -->
                    <colgroup>
                        <col style="width: 32%"><col style="width: 9%"><col style="width: 13%">
                        <col style="width: 22%"><col style="width: 13%"><col style="width: 11%">
                    </colgroup>
                    <thead><tr class="border-b border-slate-700 text-slate-400">
                        <th class="p-2.5">เหตุการณ์</th>
                        <th class="p-2.5">จำนวนที่พบ</th>
                        <th class="p-2.5">ระบบที่เกี่ยวข้อง</th>
                        <th class="p-2.5">เครื่องที่เกี่ยวข้อง</th>
                        <th class="p-2.5">ทีมที่รับเรื่อง</th>
                        <th class="p-2.5">สถานะ</th>
                    </tr></thead>
                    <tbody>${rows}</tbody>
                </table>
            </div>
            ${restHtml}
        </section>`;
    }).join('');

    content.innerHTML = cards + statusCards + noteHtml
        + '<div id="execNotesBox" class="cyber-panel p-5 rounded-xl text-xs font-mono text-slate-500">กำลังโหลดข้อความสรุป...</div>'
        + (sections || '<div class="cyber-panel p-5 rounded-xl text-center text-slate-500 font-mono text-sm">ไม่มี Incident ที่ระบุระดับความรุนแรงในเดือนนี้</div>')
        + '<section id="execGlossary" class="cyber-panel p-5 rounded-xl"></section>';
    execRenderGlossary();

    // ข้อความสรุปรายเดือน (พิมพ์เอง เก็บใน DB)
    const monthNotes = await execLoadNotes(ym);
    if (document.getElementById('execMonthSelect').value !== ym) return;  // ผู้ใช้เปลี่ยนเดือนระหว่างรอ
    execNotes = monthNotes;
    execRenderNotesBox(false);
}

// ---------- คำอธิบายเหตุการณ์ (ส่วนล่างสุดของหน้า) ----------
// ต้องทำเหมือน backend/policy_info.normalize ทุกประการ: ตัวพิมพ์เล็ก ตัด [DTGO] และ (Sandbox) แล้วเหลือเฉพาะ a-z 0-9 คั่นด้วยช่องว่าง
function execPolicyKey(name) {
    return String(name || '').toLowerCase().replace(/\[dtgo\]/g, ' ').replace(/\(\s*sandbox\s*\)/g, ' ')
        .replace(/[^a-z0-9]+/g, ' ').trim();
}

async function execLoadPolicyDescriptions() {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/policy-descriptions`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        execPolicyDesc = (await res.json()).items || {};
    } catch (e) {
        execPolicyDesc = null;
    }
}

function execRenderGlossary() {
    const box = document.getElementById('execGlossary');
    if (!box) return;
    if (!execGlossaryNames.length) { box.classList.add('hidden'); return; }
    box.classList.remove('hidden');

    const rows = execGlossaryNames.map((name, i) => {
        const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(name)] : null;
        const tag = !item ? '' : item.source === 'inferred'
            ? ' <span class="text-[11px] text-amber-300 border border-amber-800/60 rounded px-1 whitespace-nowrap" title="ไม่มีใน Rule Set ของ vendor อธิบายจากชื่อกฎ ควรให้ vendor ยืนยัน">คาดการณ์</span>'
            : item.source === 'custom'
                ? ' <span class="text-[11px] text-sky-300 border border-sky-800/60 rounded px-1 whitespace-nowrap" title="Analyst แก้ไขเอง">แก้ไขโดย Analyst</span>' : '';
        const desc = item ? escapeHtml(item.description)
            : '<span class="text-slate-500">ยังไม่มีคำอธิบายของเหตุการณ์นี้ กด ✏️ เพื่อเพิ่ม</span>';
        return `<tr class="border-b border-slate-800/60 align-top">
            <td class="p-2.5 text-slate-200 break-words">${escapeHtml(name)}</td>
            <td class="p-2.5 text-slate-300 break-words font-sans text-sm" id="execDescCell_${i}">${desc}${tag}</td>
            <td class="p-2.5 text-right"><button type="button" onclick="execEditPolicyDesc(${i})" title="แก้ไขคำอธิบาย"
                class="px-2 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px]">✏️</button></td>
        </tr>`;
    }).join('');

    const warn = execPolicyDesc === null
        ? '<div class="text-xs font-mono text-red-400 mb-2">โหลดคำอธิบายไม่สำเร็จ (ตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่ แล้วเปิดแท็บนี้ใหม่)</div>' : '';
    box.innerHTML = `
        <h4 class="font-bold text-lg mb-1 text-slate-100">📖 คำอธิบายเหตุการณ์</h4>
        <p class="text-xs text-slate-400 mb-3 font-mono">เหตุการณ์ในตาราง Top 5 ด้านบนของเดือนนี้ คืออะไรโดยสังเขป · เรียบเรียงจาก Rule Set ของ vendor (BMSP) ·
            ป้าย "คาดการณ์" = ไม่มีใน Rule Set อธิบายจากชื่อกฎ ยังไม่ได้รับการยืนยันจาก vendor</p>
        ${warn}
        <div class="overflow-x-auto">
            <table class="w-full table-fixed text-left font-mono text-xs">
                <colgroup><col style="width: 34%"><col style="width: 58%"><col style="width: 8%"></colgroup>
                <thead><tr class="border-b border-slate-700 text-slate-400">
                    <th class="p-2.5">เหตุการณ์</th><th class="p-2.5">คืออะไร</th><th class="p-2.5"></th>
                </tr></thead>
                <tbody>${rows}</tbody>
            </table>
        </div>`;
}

function execEditPolicyDesc(i) {
    const name = execGlossaryNames[i];
    const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(name)] : null;
    const cell = document.getElementById(`execDescCell_${i}`);
    if (!cell || execPolicyDesc === null) return;
    const resetBtn = item && item.source === 'custom' && item.default_description
        ? `<button type="button" onclick="execResetPolicyDesc(${i})" class="px-2.5 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-mono">↺ ใช้ค่าเริ่มต้น</button>` : '';
    cell.innerHTML = `
        <textarea id="execDescInput_${i}" rows="2" maxlength="600"
            class="w-full bg-[#030509] border border-slate-700 rounded p-2 text-sm text-slate-200 focus:outline-none focus:border-sky-500">${escapeHtml(item ? item.description : '')}</textarea>
        <div class="flex flex-wrap items-center gap-2 mt-2">
            <button type="button" onclick="execSavePolicyDesc(${i})" class="px-3 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-mono font-bold">💾 บันทึก</button>
            <button type="button" onclick="execRenderGlossary()" class="px-2.5 py-1 rounded border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-mono">ยกเลิก</button>
            ${resetBtn}
            <span id="execDescMsg_${i}" class="text-[11px] font-mono text-slate-400"></span>
        </div>`;
}

async function execPutPolicyDesc(i, description) {
    const name = execGlossaryNames[i];
    const msg = document.getElementById(`execDescMsg_${i}`);
    if (msg) msg.textContent = 'กำลังบันทึก...';
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/policy-descriptions`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ policy_name: name, description })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        if (data.item) execPolicyDesc[data.key] = data.item; else delete execPolicyDesc[data.key];
        execRenderGlossary();
    } catch (e) {
        if (msg) msg.textContent = `บันทึกไม่สำเร็จ: ${e.message} (ข้อความที่พิมพ์ยังอยู่)`;
    }
}

function execSavePolicyDesc(i) {
    execPutPolicyDesc(i, document.getElementById(`execDescInput_${i}`).value);
}

function execResetPolicyDesc(i) {
    if (confirm('ล้างข้อความที่แก้ไว้ และกลับไปใช้คำอธิบายเริ่มต้น?')) execPutPolicyDesc(i, '');
}

async function execLoadNotes(ym) {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/executive-notes/${encodeURIComponent(ym)}`);
        if (res.ok) return await res.json();
    } catch (e) { /* คืน null ด้านล่าง */ }
    return null;
}

function execRenderNotesBox(editing, statusMsg) {
    const box = document.getElementById('execNotesBox');
    if (!box) return;
    const ym = document.getElementById('execMonthSelect').value;
    const title = `📝 Monthly Highlights · ${escapeHtml(execMonthLabel(ym))}`;
    const titleCls = 'text-sm font-bold text-sky-400 uppercase tracking-wider';
    box.className = 'cyber-panel acc-sky p-5 pl-6 rounded-xl font-sans';   // ฟอนต์ปกติ (ไม่ใช่ mono) + ขอบซ้ายสีฟ้าเหมือนกล่อง Summary
    const btn = 'px-3 py-1 rounded border text-xs font-mono transition-colors';

    if (!execNotes) {
        // โหลดไม่สำเร็จ: ไม่เปิดให้แก้ เพื่อไม่ให้บันทึกทับข้อความเดิมโดยไม่รู้ตัว
        box.innerHTML = `<h4 class="${titleCls} mb-2">${title}</h4><div class="text-xs font-mono text-red-400">โหลดข้อความสรุปไม่สำเร็จ (ตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่ แล้วลองเปลี่ยนเดือนหรือรีเฟรช)</div>`;
        return;
    }

    if (editing) {
        box.innerHTML = `
            <h4 class="${titleCls} mb-3">${title} <span class="text-xs text-slate-400 font-normal">(แก้ไข)</span></h4>
            <label class="block text-xs font-mono text-slate-400 mb-1">ผลของเดือน (1 บรรทัด = 1 ข้อ)</label>
            <textarea id="execHighlightsInput" rows="6" maxlength="5000"
                class="w-full bg-[#030509] border border-slate-700 text-slate-200 rounded p-2 text-sm focus:outline-none focus:border-sky-500">${escapeHtml(execNotes.highlights)}</textarea>
            <label class="block text-xs font-mono text-slate-400 mt-3 mb-1">Keynote</label>
            <textarea id="execKeynoteInput" rows="3" maxlength="5000"
                class="w-full bg-[#030509] border border-slate-700 text-slate-200 rounded p-2 text-sm focus:outline-none focus:border-sky-500">${escapeHtml(execNotes.keynote)}</textarea>
            <div class="flex items-center gap-2 mt-3">
                <button onclick="execSaveNotes()" class="${btn} bg-sky-900/60 border-sky-700 text-sky-200 hover:bg-sky-800">💾 บันทึก</button>
                <button onclick="execRenderNotesBox(false)" class="${btn} bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700">ยกเลิก</button>
                <span id="execNotesStatus" class="text-xs font-mono text-slate-400">${escapeHtml(statusMsg || '')}</span>
            </div>`;
        return;
    }

    const lines = execNotes.highlights.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const items = lines.map(l => `<li>${escapeHtml(l)}</li>`);
    if (execNotes.keynote.trim()) items.push(`<li><strong>Keynote:</strong> ${escapeHtml(execNotes.keynote.trim())}</li>`);
    const body = items.length
        ? `<ul class="list-disc pl-5 space-y-2 text-base leading-relaxed text-slate-200">${items.join('')}</ul>`
        : '<div class="text-xs font-mono text-slate-500">ยังไม่มีข้อความสรุปของเดือนนี้ กด "แก้ไข" เพื่อเพิ่ม</div>';
    const updated = execNotes.updated_at
        ? `<span class="text-xs font-mono text-slate-500">อัปเดตล่าสุด ${escapeHtml(formatDateTime(execNotes.updated_at))}</span>` : '';
    box.innerHTML = `
        <div class="flex justify-between items-center mb-3">
            <h4 class="${titleCls}">${title}</h4>
            <div class="flex items-center gap-3">
                ${updated}
                <button data-html2canvas-ignore="true" onclick="execRenderNotesBox(true)" class="${btn} bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700">✏️ แก้ไข</button>
            </div>
        </div>${body}`;
}

async function execSaveNotes() {
    const ym = document.getElementById('execMonthSelect').value;
    const status = document.getElementById('execNotesStatus');
    const payload = {
        highlights: document.getElementById('execHighlightsInput').value,
        keynote: document.getElementById('execKeynoteInput').value
    };
    if (status) status.textContent = 'กำลังบันทึก...';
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
        if (status) status.textContent = `บันทึกไม่สำเร็จ (${e.message}) ข้อความที่พิมพ์ยังอยู่ ลองกดบันทึกอีกครั้ง`;
    }
}
