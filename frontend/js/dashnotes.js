// =========================================================
// ✍️ DASHBOARD NOTES MODULE (js/dashnotes.js) - Tab 2
// Summary & Case Findings + การ์ด Recommended Security Tuning Actions
// ระบบสร้าง "ร่างอัตโนมัติ" ให้ Analyst แก้เองและบันทึกได้ แยกตามช่วงวันที่ที่เลือกบน Dashboard
// (ช่วงวันที่ไหนยังไม่เคยบันทึก = ใช้ร่างอัตโนมัติ)
// =========================================================

const DASH_COLORS = {
    amber:   { label: 'เหลือง', box: 'bg-amber-950/40 border-amber-600/60 text-amber-100', title: 'text-amber-300' },
    red:     { label: 'แดง',    box: 'bg-red-950/40 border-red-600/60 text-red-100',       title: 'text-red-300' },
    sky:     { label: 'ฟ้า',    box: 'bg-slate-900/90 border-sky-600/50 text-slate-100',   title: 'text-sky-300' },
    emerald: { label: 'เขียว',  box: 'bg-emerald-950/40 border-emerald-600/50 text-emerald-100', title: 'text-emerald-300' },
    white:   { label: 'ขาว',    box: 'dash-card-white', title: 'dash-title-white' }   // ธีมสว่างแสดงเป็นสีดำ (กฎอยู่ใน css/theme.css)
};
const DASH_MAX_CARDS = 10;

const dashState = {
    start: '', end: '',
    autoSummary: '', autoCards: [],
    loaded: false,      // โหลดข้อความที่บันทึกไว้เสร็จแล้วหรือยัง
    notes: null,        // ผลจาก API (null = โหลดไม่สำเร็จ)
    draft: [],          // การ์ดที่กำลังแก้
    token: 0            // กันผลของคำขอเก่าทับของใหม่เมื่อเปลี่ยนช่วงวันที่เร็วๆ
};

const dashBtn = 'px-2.5 py-1 rounded border text-[11px] font-mono transition-colors border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200';

// กล่องข้อความขยายความสูงตามเนื้อหา (ไม่ต้องลากขยายเอง)
function dashAutoGrow(el) {
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = (el.scrollHeight + 4) + 'px';
}

function dashPeriodLabel() {
    if (!dashState.start && !dashState.end) return 'ทุกช่วงเวลา (ไม่กรองวันที่)';
    return `${dashState.start || 'เริ่มต้น'} ถึง ${dashState.end || 'ปัจจุบัน'}`;
}

// เรียกจาก charts.js ทุกครั้งที่โหลด Dashboard (ส่งร่างอัตโนมัติเข้ามา)
async function applyDashboardNotes(start, end, autoSummary, autoCards) {
    Object.assign(dashState, { start: start || '', end: end || '', autoSummary, autoCards, loaded: false, notes: null });
    const token = ++dashState.token;
    dashRenderSummary(false);
    dashRenderCards(false);

    let notes = null;
    try {
        const qs = new URLSearchParams();
        if (dashState.start) qs.set('start', dashState.start);
        if (dashState.end) qs.set('end', dashState.end);
        const res = await fetch(`${CONFIG.API_BASE_URL}/dashboard-notes?${qs.toString()}`);
        if (res.ok) notes = await res.json();
    } catch (e) { /* notes = null */ }
    if (token !== dashState.token) return;   // ผู้ใช้เปลี่ยนช่วงวันที่ระหว่างรอ
    dashState.notes = notes;
    dashState.loaded = true;
    dashRenderSummary(false);
    dashRenderCards(false);
}

// ช่วงวันที่ที่เลือกไม่มีข้อมูลเลย: ล้างสถานะและซ่อนปุ่มแก้ไข (กันบันทึกข้อความผิดช่วง)
function dashNotesReset() {
    dashState.token++;
    Object.assign(dashState, { loaded: false, notes: null });
    ['dashSummaryTools', 'dashCardsTools'].forEach(id => { const el = document.getElementById(id); if (el) el.innerHTML = ''; });
    const badge = document.getElementById('dashSummaryBadge'); if (badge) badge.textContent = '';
    document.getElementById('dashSummaryEditBox')?.classList.add('hidden');
}

async function dashPut(summaryText, cards) {
    const res = await fetch(`${CONFIG.API_BASE_URL}/dashboard-notes`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ start: dashState.start || null, end: dashState.end || null, summary_text: summaryText, cards: cards })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    dashState.notes = data;
}

// ---------- Summary ----------
function dashRenderSummary(editing, msg) {
    const p = document.getElementById('execSummaryText');
    if (!p) return;
    const notes = dashState.notes;
    const custom = notes && notes.summary_text;
    const text = custom ? notes.summary_text : dashState.autoSummary;

    p.style.whiteSpace = 'pre-wrap';
    p.innerText = text;
    p.classList.toggle('hidden', !!editing);

    const tools = document.getElementById('dashSummaryTools');
    const canEdit = dashState.loaded && notes;
    tools.innerHTML = (canEdit && !editing)
        ? `<button onclick="dashRenderSummary(true)" class="${dashBtn}">✏️ แก้ไข</button>`
          + (custom ? `<button onclick="dashResetSummary()" class="${dashBtn}">↺ ใช้ข้อความอัตโนมัติ</button>` : '')
        : '';

    const badge = document.getElementById('dashSummaryBadge');
    const period = `ช่วงที่เลือก: ${dashPeriodLabel()}`;
    if (!dashState.loaded) badge.textContent = '';
    else if (!notes) badge.textContent = `⚠️ โหลดข้อความที่บันทึกไว้ไม่สำเร็จ (แสดงข้อความอัตโนมัติ และปิดการแก้ไข) · ${period}`;
    else if (custom) badge.textContent = `✍️ ข้อความที่ Analyst แก้ไข (อัปเดต ${formatDateTime(notes.updated_at)}) · ${period}`;
    else badge.textContent = `🤖 ข้อความอัตโนมัติ · ${period}`;
    if (msg) badge.textContent = msg;

    const box = document.getElementById('dashSummaryEditBox');
    box.classList.toggle('hidden', !editing);
    if (editing) {
        document.getElementById('dashSummaryInput').value = text;
        dashAutoGrow(document.getElementById('dashSummaryInput'));
        document.getElementById('dashSummaryMsg').textContent = `บันทึกสำหรับช่วง: ${dashPeriodLabel()}`;
    }
}

async function dashSaveSummary() {
    const val = document.getElementById('dashSummaryInput').value.trim();
    const msg = document.getElementById('dashSummaryMsg');
    // ข้อความเหมือนร่างอัตโนมัติทุกตัวอักษร = ไม่ต้องเก็บเป็นข้อความที่แก้เอง
    const summary = (val && val !== dashState.autoSummary) ? val : null;
    msg.textContent = 'กำลังบันทึก...';
    try {
        await dashPut(summary, dashState.notes ? dashState.notes.cards : null);
        dashRenderSummary(false, '✅ บันทึกแล้ว');
        dashRenderCards(false);
    } catch (e) {
        msg.textContent = `บันทึกไม่สำเร็จ: ${e.message} (ข้อความที่พิมพ์ยังอยู่)`;
    }
}

async function dashResetSummary() {
    if (!confirm('ล้างข้อความที่แก้ไว้ของช่วงนี้ และกลับไปใช้ข้อความอัตโนมัติ?')) return;
    try {
        await dashPut(null, dashState.notes ? dashState.notes.cards : null);
        dashRenderSummary(false, '✅ กลับไปใช้ข้อความอัตโนมัติแล้ว');
    } catch (e) {
        dashRenderSummary(false, `ไม่สำเร็จ: ${e.message}`);
    }
}

// ---------- การ์ดข้อเสนอแนะ ----------
function dashCardsToShow() {
    const notes = dashState.notes;
    return (notes && notes.cards !== null && notes.cards !== undefined) ? { custom: true, cards: notes.cards }
        : { custom: false, cards: dashState.autoCards };
}

function dashRenderCards(editing, msg) {
    const list = document.getElementById('tuningAdviceList');
    if (!list) return;
    const tools = document.getElementById('dashCardsTools');
    const notes = dashState.notes;
    const { custom, cards } = dashCardsToShow();
    const canEdit = dashState.loaded && notes;

    tools.innerHTML = (canEdit && !editing)
        ? `<button onclick="dashStartEditCards()" class="${dashBtn}">✏️ แก้ไขการ์ด</button>`
          + (custom ? `<button onclick="dashResetCards()" class="${dashBtn}">↺ ใช้การ์ดอัตโนมัติ</button>` : '')
        : '';

    if (editing) {
        const colorOpts = c => Object.entries(DASH_COLORS).map(([k, v]) => `<option value="${k}" ${k === c ? 'selected' : ''}>${v.label}</option>`).join('');
        const inputCls = 'w-full bg-[#030509] border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-sky-500';
        list.innerHTML = dashState.draft.map((c, i) => `
            <div class="p-3 rounded-lg border border-slate-700 bg-slate-900/60 space-y-2">
                <div class="flex gap-2">
                    <input type="text" id="dashCardTitle_${i}" maxlength="100" value="${escapeHtml(c.title)}" placeholder="หัวข้อการ์ด" class="${inputCls} flex-1">
                    <select id="dashCardColor_${i}" class="bg-[#030509] border border-slate-700 rounded px-2 text-sm text-slate-200">${colorOpts(c.color)}</select>
                    <button onclick="dashCardsDelete(${i})" title="ลบการ์ดนี้" class="${dashBtn}">🗑</button>
                </div>
                <textarea id="dashCardText_${i}" rows="3" maxlength="1000" oninput="dashAutoGrow(this)" placeholder="รายละเอียด" class="${inputCls} font-sans">${escapeHtml(c.text)}</textarea>
            </div>`).join('')
            + `<div class="flex flex-wrap items-center gap-2 pt-1">
                <button onclick="dashCardsAdd()" ${dashState.draft.length >= DASH_MAX_CARDS ? 'disabled' : ''} class="${dashBtn} disabled:opacity-40">➕ เพิ่มการ์ด</button>
                <button onclick="dashSaveCards()" class="px-3 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-mono font-bold">💾 บันทึก</button>
                <button onclick="dashRenderCards(false)" class="${dashBtn}">ยกเลิก</button>
                <span id="dashCardsMsg" class="text-[11px] text-slate-400">${escapeHtml(msg || `บันทึกสำหรับช่วง: ${dashPeriodLabel()}`)}</span>
               </div>`;
        list.querySelectorAll('textarea').forEach(dashAutoGrow);
        return;
    }

    const info = !dashState.loaded ? ''
        : !notes ? '⚠️ โหลดการ์ดที่บันทึกไว้ไม่สำเร็จ (แสดงการ์ดอัตโนมัติ และปิดการแก้ไข)'
        : custom ? `✍️ การ์ดที่ Analyst แก้ไข (อัปเดต ${formatDateTime(notes.updated_at)}) · ช่วงที่เลือก: ${dashPeriodLabel()}`
        : `🤖 การ์ดอัตโนมัติ · ช่วงที่เลือก: ${dashPeriodLabel()}`;
    const infoHtml = (msg || info) ? `<div class="text-[11px] text-slate-500 font-mono">${escapeHtml(msg || info)}</div>` : '';
    const body = cards.length ? cards.map((c, i) => {
        const col = DASH_COLORS[c.color] || DASH_COLORS.sky;
        const content = c.html !== undefined ? c.html : escapeHtml(c.text);   // การ์ดอัตโนมัติมี html (ตัวหนา) การ์ดที่แก้เองเป็นข้อความล้วน
        return `<div class="p-3.5 rounded-lg border ${col.box}">
                <div class="font-bold ${col.title} text-sm tracking-wide mb-1">${i + 1}. ${escapeHtml(c.title)}</div>
                <div class="text-sm text-slate-200 leading-relaxed font-sans whitespace-pre-wrap">${content}</div>
            </div>`;
    }).join('') : '<div class="text-slate-500 py-4 text-center">ไม่มีข้อเสนอแนะ (ลบการ์ดทั้งหมดแล้ว)</div>';
    list.innerHTML = body + infoHtml;
}

function dashCardsSyncDraft() {
    dashState.draft = dashState.draft.map((c, i) => ({
        title: document.getElementById(`dashCardTitle_${i}`)?.value ?? c.title,
        text: document.getElementById(`dashCardText_${i}`)?.value ?? c.text,
        color: document.getElementById(`dashCardColor_${i}`)?.value ?? c.color
    }));
}

function dashStartEditCards() {
    // เริ่มจากการ์ดที่แสดงอยู่ตอนนี้ (อัตโนมัติหรือที่เคยแก้) เป็นข้อความล้วน
    dashState.draft = dashCardsToShow().cards.map(c => ({ title: c.title, text: c.text, color: c.color || 'sky' }));
    dashRenderCards(true);
}

function dashCardsAdd() {
    dashCardsSyncDraft();
    if (dashState.draft.length < DASH_MAX_CARDS) dashState.draft.push({ title: '', text: '', color: 'sky' });
    dashRenderCards(true);
}

function dashCardsDelete(i) {
    dashCardsSyncDraft();
    dashState.draft.splice(i, 1);
    dashRenderCards(true);
}

async function dashSaveCards() {
    dashCardsSyncDraft();
    const cards = dashState.draft.map(c => ({ title: c.title.trim(), text: c.text.trim(), color: c.color }))
        .filter(c => c.title || c.text);                      // ข้ามการ์ดที่เว้นว่างทั้งหมด
    if (cards.some(c => !c.title)) {
        document.getElementById('dashCardsMsg').textContent = 'ทุกการ์ดต้องมีหัวข้อ';
        return;
    }
    const msg = document.getElementById('dashCardsMsg');
    msg.textContent = 'กำลังบันทึก...';
    try {
        await dashPut(dashState.notes ? dashState.notes.summary_text : null, cards);
        dashRenderCards(false, '✅ บันทึกแล้ว');
        dashRenderSummary(false);
    } catch (e) {
        msg.textContent = `บันทึกไม่สำเร็จ: ${e.message} (ข้อความที่พิมพ์ยังอยู่)`;
    }
}

async function dashResetCards() {
    if (!confirm('ล้างการ์ดที่แก้ไว้ของช่วงนี้ และกลับไปใช้การ์ดอัตโนมัติ?')) return;
    try {
        await dashPut(dashState.notes ? dashState.notes.summary_text : null, null);
        dashRenderCards(false, '✅ กลับไปใช้การ์ดอัตโนมัติแล้ว');
        dashRenderSummary(false);
    } catch (e) {
        dashRenderCards(false, `ไม่สำเร็จ: ${e.message}`);
    }
}
