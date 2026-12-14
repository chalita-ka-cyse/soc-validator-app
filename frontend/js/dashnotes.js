// =========================================================
// ✍️ DASHBOARD NOTES MODULE (js/dashnotes.js) - Tab 2
// Summary & Case Findings + การ์ด Recommended Security Tuning Actions
// ระบบสร้าง "ร่างอัตโนมัติ" ให้ Analyst แก้เองและบันทึกได้ แยกตามช่วงวันที่ที่เลือกบน Dashboard
// (ช่วงวันที่ไหนยังไม่เคยบันทึก = ใช้ร่างอัตโนมัติ)
// =========================================================

const DASH_COLORS = {   // การ์ดพื้นเรียบเหมือนกันทุกสี ต่างกันที่ขอบซ้ายหนา (คลาส dash-acc-* ใน css/theme.css) ค่า key เก็บใน DB ห้ามเปลี่ยน
    amber:   { get label() { return T('เหลือง', 'Yellow'); }, box: 'dash-acc dash-acc-amber', title: 'text-slate-100' },
    red:     { get label() { return T('แดง', 'Red'); }, box: 'dash-acc dash-acc-red', title: 'text-slate-100' },
    sky:     { get label() { return T('ฟ้า', 'Blue'); }, box: 'dash-acc dash-acc-sky', title: 'text-slate-100' },
    emerald: { get label() { return T('เขียว', 'Green'); }, box: 'dash-acc dash-acc-emerald', title: 'text-slate-100' },
    white:   { get label() { return T('ขาว', 'White'); }, box: 'dash-acc dash-card-white', title: 'dash-title-white' }   // ธีมสว่างขอบแสดงเป็นสีดำ (กฎอยู่ใน css/theme.css)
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

// ข้อความบอกช่วงวันที่ที่กำลังดูอยู่
function dashPeriodLabel() {
    if (!dashState.start && !dashState.end) return T('ทุกช่วงเวลา (ไม่กรองวันที่)', 'All time (no date filter)');
    return `${dashState.start || T('เริ่มต้น', 'start')} ${T('ถึง', 'to')} ${dashState.end || T('ปัจจุบัน', 'today')}`;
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

// บันทึก Summary/การ์ดของช่วงวันที่นี้ไปเซิร์ฟเวอร์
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
// แสดงทีละบรรทัด: ป้ายหัวข้อ (ภาพรวม / ความเสี่ยง / ...) ซ้าย ข้อความขวา ข้อความที่ Analyst พิมพ์เองไม่มีป้ายก็แสดงเต็มบรรทัด (ทุกอย่างผ่าน escapeHtml)
// ป้ายหน้าบรรทัดของ Summary ทั้งไทยและอังกฤษ (ร่างอัตโนมัติจาก dashinsights.js ตามปุ่ม TH/EN)
const DASH_SUMMARY_LABEL_RE = /^(ภาพรวม|ความเสี่ยง|⚠️ เร่งด่วน|สิ่งที่ควรจับตา|สถานะงาน|ข้อควรระวังข้อมูล|Overview|Risk|⚠️ Urgent|Watch|Work Status|Data Caveat):\s*/;
// แปลงข้อความ Summary ทีละบรรทัดเป็น HTML โดยแยกหัวข้อกับเนื้อหา (ผ่าน escapeHtml)
function dashSummaryHtml(text) {
    const rows = String(text || '').split('\n').map(l => l.trim()).filter(Boolean).map(line => {
        const m = DASH_SUMMARY_LABEL_RE.exec(line);
        const urgent = m && m[1].startsWith('⚠️');
        if (m && (m[1] === 'ภาพรวม' || m[1] === 'Overview')) {   // แถวภาพรวมเป็นพาดหัว: ใหญ่/เข้มกว่า มีเส้นคั่นก่อนรายละเอียด
            return `<div class="pb-4 border-b border-slate-700">
                    <div class="text-xs font-mono uppercase tracking-wide text-slate-400 mb-1">${escapeHtml(m[1])}</div>
                    <div class="text-lg font-semibold text-slate-100 leading-relaxed">${escapeHtml(line.slice(m[0].length))}</div></div>`;
        }
        return m
            ? `<div class="sm:grid sm:grid-cols-[10rem_1fr] sm:gap-x-4">
                    <div class="text-xs font-mono uppercase tracking-wide pt-1 ${urgent ? 'text-red-400' : 'text-slate-400'}">${urgent ? '<i class="ic ic-warn"></i> ' : ''}${escapeHtml(m[1].replace('⚠️ ', ''))}</div>
                    <div>${escapeHtml(line.slice(m[0].length))}</div></div>`
            : `<div>${escapeHtml(line)}</div>`;
    });
    return `<div class="space-y-4 w-full">${rows.join('')}</div>`;
}
// วางกล่อง Summary ในหน้า (โหมดดู/โหมดแก้)
function dashRenderSummary(editing, msg) {
    const p = document.getElementById('execSummaryText');
    if (!p) return;
    const notes = dashState.notes;
    const custom = notes && notes.summary_text;
    const text = custom ? notes.summary_text : dashState.autoSummary;

    p.dataset.raw = text;   // ข้อความล้วน (ใช้ตอนส่งออกรายงาน PDF)
    p.innerHTML = dashSummaryHtml(text);
    p.classList.toggle('hidden', !!editing);

    const tools = document.getElementById('dashSummaryTools');
    const canEdit = dashState.loaded && notes;
    tools.innerHTML = (canEdit && !editing)
        ? `<button onclick="dashRenderSummary(true)" class="${dashBtn}"><i class="ic ic-edit"></i> ${T('แก้ไข', 'Edit')}</button>`
          + (custom ? `<button onclick="dashResetSummary()" class="${dashBtn}">↺ ${T('ใช้ข้อความอัตโนมัติ', 'Use auto-generated text')}</button>` : '')
        : '';

    const badge = document.getElementById('dashSummaryBadge');
    const period = `${T('ช่วงที่เลือก', 'Selected period')}: ${dashPeriodLabel()}`;
    if (!dashState.loaded) badge.textContent = '';
    else if (!notes) badge.textContent = `${T('โหลดข้อความที่บันทึกไว้ไม่สำเร็จ (แสดงข้อความอัตโนมัติ และปิดการแก้ไข)', 'Could not load saved text (showing auto-generated text, editing disabled)')} · ${period}`;
    else if (custom) badge.textContent = `${T('ข้อความที่ Analyst แก้ไข (อัปเดต', 'Edited by Analyst (updated')} ${formatDateTime(notes.updated_at)}) · ${period}`;
    else badge.textContent = `${T('ข้อความอัตโนมัติ', 'Auto-generated text')} · ${period}`;
    if (msg) badge.textContent = msg;

    const box = document.getElementById('dashSummaryEditBox');
    box.classList.toggle('hidden', !editing);
    if (editing) {
        document.getElementById('dashSummaryInput').value = text;
        dashAutoGrow(document.getElementById('dashSummaryInput'));
        document.getElementById('dashSummaryMsg').textContent = `${T('บันทึกสำหรับช่วง', 'Saving for period')}: ${dashPeriodLabel()}`;
    }
}

// บันทึกข้อความ Summary ที่แก้
async function dashSaveSummary() {
    const val = document.getElementById('dashSummaryInput').value.trim();
    const msg = document.getElementById('dashSummaryMsg');
    // ข้อความเหมือนร่างอัตโนมัติทุกตัวอักษร = ไม่ต้องเก็บเป็นข้อความที่แก้เอง
    const summary = (val && val !== dashState.autoSummary) ? val : null;
    msg.textContent = T('กำลังบันทึก...', 'Saving...');
    try {
        await dashPut(summary, dashState.notes ? dashState.notes.cards : null);
        dashRenderSummary(false, T('บันทึกแล้ว', 'Saved'));
        dashRenderCards(false);
    } catch (e) {
        msg.textContent = T(`บันทึกไม่สำเร็จ: ${e.message} (ข้อความที่พิมพ์ยังอยู่)`, `Save failed: ${e.message} (your text is kept)`);
    }
}

// ล้าง Summary ที่แก้ไว้ กลับไปใช้ร่างอัตโนมัติ
async function dashResetSummary() {
    if (!confirm(T('ล้างข้อความที่แก้ไว้ของช่วงนี้ และกลับไปใช้ข้อความอัตโนมัติ?', 'Clear the edited text for this period and go back to the auto-generated text?'))) return;
    try {
        await dashPut(null, dashState.notes ? dashState.notes.cards : null);
        dashRenderSummary(false, T('กลับไปใช้ข้อความอัตโนมัติแล้ว', 'Back to auto-generated text'));
    } catch (e) {
        dashRenderSummary(false, `${T('ไม่สำเร็จ', 'Failed')}: ${e.message}`);
    }
}

// ---------- การ์ดข้อเสนอแนะ ----------
function dashCardsToShow() {
    const notes = dashState.notes;
    return (notes && notes.cards !== null && notes.cards !== undefined) ? { custom: true, cards: notes.cards }
        : { custom: false, cards: dashState.autoCards };
}

// วางการ์ดข้อเสนอแนะ (โหมดดู/โหมดแก้)
function dashRenderCards(editing, msg) {
    const list = document.getElementById('tuningAdviceList');
    if (!list) return;
    const tools = document.getElementById('dashCardsTools');
    const notes = dashState.notes;
    const { custom, cards } = dashCardsToShow();
    const canEdit = dashState.loaded && notes;

    tools.innerHTML = (canEdit && !editing)
        ? `<button onclick="dashStartEditCards()" class="${dashBtn}"><i class="ic ic-edit"></i> ${T('แก้ไขการ์ด', 'Edit Cards')}</button>`
          + (custom ? `<button onclick="dashResetCards()" class="${dashBtn}">↺ ${T('ใช้การ์ดอัตโนมัติ', 'Use auto-generated cards')}</button>` : '')
        : '';

    if (editing) {
        const colorOpts = c => Object.entries(DASH_COLORS).map(([k, v]) => `<option value="${k}" ${k === c ? 'selected' : ''}>${v.label}</option>`).join('');
        const inputCls = 'w-full bg-[#030509] border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-sky-500';
        list.innerHTML = dashState.draft.map((c, i) => `
            <div class="p-3 rounded-lg border border-slate-700 bg-slate-900/60 space-y-2">
                <div class="flex gap-2">
                    <input type="text" id="dashCardTitle_${i}" maxlength="100" value="${escapeHtml(c.title)}" placeholder="${T('หัวข้อการ์ด', 'Card title')}" class="${inputCls} flex-1">
                    <select id="dashCardColor_${i}" class="bg-[#030509] border border-slate-700 rounded px-2 text-sm text-slate-200">${colorOpts(c.color)}</select>
                    <button onclick="dashCardsDelete(${i})" title="${T('ลบการ์ดนี้', 'Delete this card')}" class="${dashBtn}"><i class="ic ic-trash"></i> </button>
                </div>
                <textarea id="dashCardText_${i}" rows="3" maxlength="1000" oninput="dashAutoGrow(this)" placeholder="${T('รายละเอียด', 'Details')}" class="${inputCls} font-sans">${escapeHtml(c.text)}</textarea>
            </div>`).join('')
            + `<div class="flex flex-wrap items-center gap-2 pt-1">
                <button onclick="dashCardsAdd()" ${dashState.draft.length >= DASH_MAX_CARDS ? 'disabled' : ''} class="${dashBtn} disabled:opacity-40"><i class="ic ic-plus"></i> ${T('เพิ่มการ์ด', 'Add Card')}</button>
                <button onclick="dashSaveCards()" class="px-3 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-mono font-bold"><i class="ic ic-save"></i> ${T('บันทึก', 'Save')}</button>
                <button onclick="dashRenderCards(false)" class="${dashBtn}">${T('ยกเลิก', 'Cancel')}</button>
                <span id="dashCardsMsg" class="text-[11px] text-slate-400">${escapeHtml(msg || `${T('บันทึกสำหรับช่วง', 'Saving for period')}: ${dashPeriodLabel()}`)}</span>
               </div>`;
        list.querySelectorAll('textarea').forEach(dashAutoGrow);
        return;
    }

    const info = !dashState.loaded ? ''
        : !notes ? T('โหลดการ์ดที่บันทึกไว้ไม่สำเร็จ (แสดงการ์ดอัตโนมัติ และปิดการแก้ไข)', 'Could not load saved cards (showing auto-generated cards, editing disabled)')
        : custom ? `${T('การ์ดที่ Analyst แก้ไข (อัปเดต', 'Edited by Analyst (updated')} ${formatDateTime(notes.updated_at)}) · ${T('ช่วงที่เลือก', 'Selected period')}: ${dashPeriodLabel()}`
        : `${T('การ์ดอัตโนมัติ', 'Auto-generated cards')} · ${T('ช่วงที่เลือก', 'Selected period')}: ${dashPeriodLabel()}`;
    const infoHtml = (msg || info) ? `<div class="text-[11px] text-slate-500 font-mono">${escapeHtml(msg || info)}</div>` : '';
    const body = cards.length ? cards.map((c, i) => {
        const col = DASH_COLORS[c.color] || DASH_COLORS.sky;
        const content = c.html !== undefined ? c.html : escapeHtml(c.text);   // การ์ดอัตโนมัติมี html (ตัวหนา) การ์ดที่แก้เองเป็นข้อความล้วน
        const { finding, proposal } = dashSplitProposal(content);
        const proposalHtml = proposal
            ? `<div class="mt-2 pt-2 border-t border-slate-700 text-sm text-slate-200 leading-relaxed font-sans whitespace-pre-wrap"><span class="text-xs font-mono uppercase tracking-wide text-slate-400 mr-2">${T('ข้อเสนอ', 'Recommendation')}</span>${proposal}</div>` : '';
        return `<div class="p-3.5 rounded-lg border ${col.box}">
                <div class="font-bold ${col.title} text-sm tracking-wide mb-1">${i + 1}. ${escapeHtml(c.title)}</div>
                <div class="text-sm text-slate-200 leading-relaxed font-sans whitespace-pre-wrap">${finding}</div>${proposalHtml}
            </div>`;
    }).join('') : `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อเสนอแนะ (ลบการ์ดทั้งหมดแล้ว)', 'No recommendations (all cards deleted)')}</div>`;
    list.innerHTML = body + infoHtml;
}

// แยกเนื้อการ์ด (HTML ที่ escape แล้ว) เป็น "สิ่งที่พบ" กับ "ข้อเสนอ" ที่ข้อความ "ข้อเสนอ:" หรือ "Recommendation:" ตัวแรก (การ์ดภาษาอังกฤษ)
// ไม่แยกถ้าตัดแล้วแท็ก <strong>/<span> ขาด (กันโครงสร้าง HTML พัง)
function dashSplitProposal(html) {
    const hit = ['ข้อเสนอ:', 'Recommendation:'].map(mk => [mk, html.indexOf(mk)]).filter(x => x[1] >= 0).sort((a, b) => a[1] - b[1])[0];
    const marker = hit ? hit[0] : '';
    const i = hit ? hit[1] : -1;
    if (i < 0) return { finding: html, proposal: '' };
    const head = html.slice(0, i);
    const count = s => (head.match(new RegExp(s, 'g')) || []).length;
    if (count('<strong>') !== count('</strong>') || count('<span') !== count('</span>')) return { finding: html, proposal: '' };
    return { finding: head.trim(), proposal: html.slice(i + marker.length).trim() };
}

// อ่านค่าที่พิมพ์ในช่องแก้การ์ดกลับเข้าตัวแปรฉบับร่าง
function dashCardsSyncDraft() {
    dashState.draft = dashState.draft.map((c, i) => ({
        title: document.getElementById(`dashCardTitle_${i}`)?.value ?? c.title,
        text: document.getElementById(`dashCardText_${i}`)?.value ?? c.text,
        color: document.getElementById(`dashCardColor_${i}`)?.value ?? c.color
    }));
}

// เริ่มแก้การ์ด โดยคัดลอกการ์ดปัจจุบันเป็นฉบับร่าง
function dashStartEditCards() {
    // เริ่มจากการ์ดที่แสดงอยู่ตอนนี้ (อัตโนมัติหรือที่เคยแก้) เป็นข้อความล้วน
    dashState.draft = dashCardsToShow().cards.map(c => ({ title: c.title, text: c.text, color: c.color || 'sky' }));
    dashRenderCards(true);
}

// เพิ่มการ์ดใหม่ในฉบับร่าง
function dashCardsAdd() {
    dashCardsSyncDraft();
    if (dashState.draft.length < DASH_MAX_CARDS) dashState.draft.push({ title: '', text: '', color: 'sky' });
    dashRenderCards(true);
}

// ลบการ์ดออกจากฉบับร่าง
function dashCardsDelete(i) {
    dashCardsSyncDraft();
    dashState.draft.splice(i, 1);
    dashRenderCards(true);
}

// บันทึกการ์ดทั้งชุดที่แก้
async function dashSaveCards() {
    dashCardsSyncDraft();
    const cards = dashState.draft.map(c => ({ title: c.title.trim(), text: c.text.trim(), color: c.color }))
        .filter(c => c.title || c.text);                      // ข้ามการ์ดที่เว้นว่างทั้งหมด
    if (cards.some(c => !c.title)) {
        document.getElementById('dashCardsMsg').textContent = T('ทุกการ์ดต้องมีหัวข้อ', 'Every card needs a title');
        return;
    }
    const msg = document.getElementById('dashCardsMsg');
    msg.textContent = T('กำลังบันทึก...', 'Saving...');
    try {
        await dashPut(dashState.notes ? dashState.notes.summary_text : null, cards);
        dashRenderCards(false, T('บันทึกแล้ว', 'Saved'));
        dashRenderSummary(false);
    } catch (e) {
        msg.textContent = T(`บันทึกไม่สำเร็จ: ${e.message} (ข้อความที่พิมพ์ยังอยู่)`, `Save failed: ${e.message} (your text is kept)`);
    }
}

// ล้างการ์ดที่แก้ไว้ กลับไปใช้การ์ดอัตโนมัติ
async function dashResetCards() {
    if (!confirm(T('ล้างการ์ดที่แก้ไว้ของช่วงนี้ และกลับไปใช้การ์ดอัตโนมัติ?', 'Clear the edited cards for this period and go back to the auto-generated cards?'))) return;
    try {
        await dashPut(dashState.notes ? dashState.notes.summary_text : null, null);
        dashRenderCards(false, T('กลับไปใช้การ์ดอัตโนมัติแล้ว', 'Back to auto-generated cards'));
        dashRenderSummary(false);
    } catch (e) {
        dashRenderCards(false, `${T('ไม่สำเร็จ', 'Failed')}: ${e.message}`);
    }
}
