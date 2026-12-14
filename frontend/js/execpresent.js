// =========================================================
// 🎬 EXECUTIVE PRESENT MODULE (js/execpresent.js) - โหมดพรีเซนต์ของ Tab Executive
// แบ่งหน้า Executive เป็นแท็บย่อยแบบสไลด์ (5 หน้า) ใช้ส่วนประกอบเดิมของหน้าทั้งหมด ไม่สร้างกราฟ/ข้อมูลซ้ำ
// วิธีทำงาน: ส่วนที่อยู่ในสไลด์ใดมีแอตทริบิวต์ data-slide="เลขสไลด์" (ใส่ใน execcharts.js / executive.js)
// เปิดโหมดนี้ = ใส่คลาส exec-present ที่หน้า Executive แล้วโชว์เฉพาะส่วนของสไลด์ปัจจุบัน (กฎ CSS อยู่ใน style.css)
// ส่วนที่ไม่มี data-slide (เช่น ตาราง Top 5 แยกตาม Severity) จะถูกซ่อนในโหมดนี้ แต่ยังอยู่ในหน้าปกติ
// =========================================================

const EXEC_SLIDES = [
    { n: 1, name: 'Monthly Overview' },
    { n: 2, name: 'Trends & Handling' },
    { n: 3, name: 'Top 5 Overview' },
    { n: 4, name: 'Attack Techniques' },   // MITRE ATT&CK Heatmap (execMitrePanel ใน execcharts.js)
    { n: 5, name: 'Key Events' }
];

let execPresentOn = false;
let execPresentSlide = 1;

// คลาสสีของปุ่มโหมดพรีเซนต์ ตามว่าเปิดอยู่หรือไม่
function execPresentBtnClass() {
    const base = 'px-3 py-1 rounded border font-mono text-xs transition-colors ';
    return base + (execPresentOn ? 'bg-sky-900/60 border-sky-700 text-sky-200' : 'bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700');
}

// วาดแถบควบคุมโหมดพรีเซนต์ (เลขหน้า ปุ่มก่อนหน้า/ถัดไป เต็มจอ)
function execPresentRenderBar() {
    const bar = document.getElementById('execPresentBar');
    if (!bar) return;
    bar.classList.toggle('hidden', !execPresentOn);
    if (!execPresentOn) { bar.innerHTML = ''; return; }
    const base = 'px-3 py-1 rounded border font-mono text-xs transition-colors ';
    const on = 'bg-sky-900/60 border-sky-700 text-sky-200';
    const off = 'bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700';
    const full = !!document.fullscreenElement;
    const tabs = EXEC_SLIDES.map(s =>
        `<button type="button" onclick="execPresentGo(${s.n})" class="${base}${s.n === execPresentSlide ? on : off}">${s.n}. ${s.name}</button>`).join('');
    bar.innerHTML = `
        <div class="flex flex-wrap items-center gap-2">
            ${tabs}
            <span class="flex-1"></span>
            <span class="text-xs text-slate-400 font-mono">${execPresentSlide} / ${EXEC_SLIDES.length}</span>
            <button type="button" onclick="execPresentStep(-1)" title="${T('หน้าก่อนหน้า (ปุ่มลูกศรซ้าย)', 'Previous slide (Left arrow)')}" class="${base}${off}">◀</button>
            <button type="button" onclick="execPresentStep(1)" title="${T('หน้าถัดไป (ปุ่มลูกศรขวา)', 'Next slide (Right arrow)')}" class="${base}${off}">▶</button>
            <button type="button" onclick="execPresentFullscreen()" title="${full ? T('ย่อกลับเป็นจอปกติ', 'Exit full screen') : T('ขยายเต็มจอ', 'Full screen')}" class="${base}${off}"><i class="ic ic-monitor"></i> ${full ? T('ย่อหน้าจอ', 'Exit Full Screen') : T('เต็มจอ', 'Full Screen')}</button>
            <button type="button" onclick="execPresentStop()" title="${T('ออกจากโหมดพรีเซนต์ กลับหน้า Executive ปกติ (ปุ่ม Esc)', 'Exit presentation mode (Esc)')}" class="${base}${off}"><i class="ic ic-x"></i> ${T('ออกพรีเซนต์', 'Exit Presentation')}</button>
        </div>`;
}

// หน้า 5: ตาราง Top 5 เหตุการณ์ของเดือน (รวมทุกระดับ) พร้อมคำอธิบายไทย + รายการ Ticket ระดับ Medium ขึ้นไป (ตาม Vendor Severity)
// ไม่แสดงป้าย "คาดการณ์" / "แก้ไขโดย Analyst" ในโหมดนี้ (ยังเห็นในหน้า Executive ปกติ) ชื่อเหตุการณ์มาจาก log ต้อง escapeHtml และไม่ฝังลงใน onclick (ใช้ execEventNames)
const EXEC_PRESENT_MAX_SEVERE_ROWS = 6;

// คำอธิบายไทยของเหตุการณ์สำหรับตารางสไลด์ 5
function execPresentDescOf(name) {
    const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(name)] : null;
    return item ? escapeHtml(T(item.description, item.description_en || item.description)) : '<span class="text-slate-500">—</span>';
}

// สร้างแถวเหตุการณ์ 1 แถวของสไลด์ Key Events (ชื่อเหตุการณ์คลิกไปดู Ticket ได้)
function execPresentEventRow(g, ref, sevLabel, lead) {
    return `
        <tr class="border-b border-slate-800/60 align-top">
            <td class="p-2.5 whitespace-nowrap">${lead}</td>
            <td class="p-2.5 break-words">
                <button type="button" onclick="execGoToEvent('${sevLabel}', '${ref}')" title="${T('ดู Ticket ของเหตุการณ์นี้ใน Tab Incident History Logs', 'View tickets of this event in Incident History Logs')}"
                    class="text-left text-slate-200 hover:text-sky-300 hover:underline cursor-pointer break-words max-w-full font-bold">${escapeHtml(g.name)}</button>
            </td>
            <td class="p-2.5 text-slate-200 whitespace-nowrap">${fmtNum(g.count)} Ticket</td>
            <td class="p-2.5 text-slate-300 break-words font-sans text-sm">${execPresentDescOf(g.name)}</td>
            <td class="p-2.5">${execEventStatusHtml(g)}</td>
        </tr>`;
}

// ครอบแถวเหตุการณ์ด้วยตารางพร้อมหัวคอลัมน์ของสไลด์ Key Events
function execPresentTable(rowsHtml, leadTitle) {
    return `
        <div class="overflow-x-auto">
            <table class="w-full table-fixed text-left font-mono text-xs">
                <colgroup><col style="width: 9%"><col style="width: 27%"><col style="width: 11%"><col style="width: 38%"><col style="width: 15%"></colgroup>
                <thead><tr class="border-b border-slate-700 text-slate-400">
                    <th class="p-2.5">${leadTitle}</th><th class="p-2.5">${T('เหตุการณ์', 'Event')}</th><th class="p-2.5">${T('จำนวนที่พบ', 'Count')}</th><th class="p-2.5">${T('คืออะไร', 'Description')}</th><th class="p-2.5">${T('สถานะ', 'Status')}</th>
                </tr></thead>
                <tbody>${rowsHtml}</tbody>
            </table>
        </div>`;
}

// เติมเนื้อหาสไลด์ 5 (Key Events) จากข้อมูลเดือนที่เลือก
function execPresentFillEvents() {
    const box = document.getElementById('execPresentEvents');
    const st = execChartState;
    if (!box || !st) return;
    const monthText = escapeHtml(execMonthLabel(st.ym));

    const top = execTopEvents(st.items).slice(0, EXEC_TOP_N);
    const topRows = top.map((g, i) => {
        execEventNames[`all:${i}`] = g.name;
        return execPresentEventRow(g, `all:${i}`, '', `<span class="text-sky-400 font-bold text-base">${i + 1}</span>`);
    }).join('');
    const topHtml = top.length ? execPresentTable(topRows, T('อันดับ', 'Rank'))
        : `<div class="text-center text-slate-500 font-mono text-sm py-4">${T('ไม่มี Ticket ในเดือนนี้', 'No tickets this month')}</div>`;

    const severe = [];
    ['critical', 'high', 'medium'].forEach(key => {
        const s = EXEC_SEVERITIES.find(x => x.key === key);
        execTopEvents(st.buckets[key]).forEach((g, i) => severe.push({ s, g, ref: `${key}:p${i}` }));
    });
    const shown = severe.slice(0, EXEC_PRESENT_MAX_SEVERE_ROWS);
    const sevRows = shown.map(r => {
        execEventNames[r.ref] = r.g.name;
        return execPresentEventRow(r.g, r.ref, r.s.label, `<span class="${r.s.text} font-bold">${r.s.label}</span>`);
    }).join('');
    const sevCounts = ['critical', 'high', 'medium'].map(k => `${EXEC_SEVERITIES.find(x => x.key === k).label} ${fmtNum(st.buckets[k].length)}`).join(' · ');
    const moreNote = severe.length > shown.length
        ? `<div class="text-xs font-mono text-slate-500 mt-2">${T(`และอีก ${fmtNum(severe.length - shown.length)} เหตุการณ์ (ดูทั้งหมดได้ในหน้า Executive ปกติหรือ Tab Incident History Logs)`, `and ${fmtNum(severe.length - shown.length)} more events (see the normal Executive view or Incident History Logs)`)}</div>` : '';
    const sevHtml = severe.length ? execPresentTable(sevRows, T('ระดับ', 'Severity')) + moreNote
        : `<div class="text-center text-emerald-400 font-mono text-sm py-4">${T('เดือนนี้ไม่มี Ticket ระดับ Critical / High / Medium', 'No Critical / High / Medium tickets this month')}</div>`;

    box.innerHTML = `
        <section class="cyber-panel p-5 rounded-xl border border-slate-700">
            <h4 class="text-sm font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between gap-2"><span><i class="ic ic-target"></i> Top ${EXEC_TOP_N} Events</span><span class="text-[10px] text-slate-500 font-normal normal-case">All Severities</span></h4>
            <p class="text-xs text-slate-400 mt-1 mb-3 font-mono">${monthText} · ${T('รวมทุกระดับ เรียงตามจำนวนที่พบ (คลิกชื่อเหตุการณ์เพื่อดู Ticket)', 'All severities, sorted by count (click an event to view tickets)')}</p>
            ${topHtml}
        </section>
        <section class="cyber-panel p-5 rounded-xl border border-slate-700">
            <h4 class="text-sm font-bold text-yellow-400 uppercase tracking-wider flex items-center justify-between gap-2"><span><i class="ic ic-warn"></i> Medium &amp; Above</span><span class="text-[10px] text-slate-500 font-normal normal-case">By Vendor Severity</span></h4>
            <p class="text-xs text-slate-400 mt-1 mb-3 font-mono">${monthText} · ${T('Ticket ระดับ Medium ขึ้นไป ตาม Vendor Severity', 'Medium and above tickets (Vendor Severity)')} · ${escapeHtml(sevCounts)}</p>
            ${sevHtml}
        </section>`;
}

// ใช้สถานะปัจจุบันกับหน้าจอ (เรียกซ้ำได้ เรียกจาก execRenderChartsView ทุกครั้งที่วาดหน้าใหม่ เช่น เปลี่ยนเดือน)
function execPresentApply() {
    const root = document.getElementById('mainPage-executive');
    if (!root) return;
    root.classList.toggle('exec-present', execPresentOn);
    root.querySelectorAll('[data-slide]').forEach(el => {
        el.classList.toggle('slide-on', Number(el.dataset.slide) === execPresentSlide);
    });
    const btn = document.getElementById('execPresentBtn');
    if (btn) btn.className = execPresentBtnClass();
    execPresentRenderBar();
    if (execPresentOn) execPresentFillEvents();
    // กราฟที่เพิ่งโผล่จากที่ซ่อนอยู่ ให้วาดใหม่ตามขนาดจริง
    if (execPresentOn && typeof execRedrawCharts === 'function') execRedrawCharts();
}

// เปิด/ปิดโหมดพรีเซนต์
function execPresentToggle() {
    execPresentOn ? execPresentStop() : execPresentStart();
}

// เข้าโหมดพรีเซนต์ เริ่มที่สไลด์ 1
function execPresentStart() {
    execPresentOn = true;
    execPresentSlide = 1;
    execPresentApply();
    window.scrollTo({ top: 0 });
}

// ออกจากโหมดพรีเซนต์ คืนหน้าปกติ
function execPresentStop() {
    execPresentOn = false;
    try { if (document.fullscreenElement) document.exitFullscreen(); } catch (e) { /* ออกไม่ได้ก็ไม่เป็นไร */ }
    execPresentApply();
}

// ไปสไลด์หมายเลขที่ระบุ
function execPresentGo(n) {
    if (!EXEC_SLIDES.some(s => s.n === n)) return;
    execPresentSlide = n;
    execPresentApply();
    window.scrollTo({ top: 0 });
}

// เลื่อนสไลด์ไปข้างหน้า/ถอยหลัง (ไม่เกินจำนวนหน้า)
function execPresentStep(delta) {
    const next = execPresentSlide + delta;
    if (next >= 1 && next <= EXEC_SLIDES.length) execPresentGo(next);
}

// เต็มจอทั้งเอกสาร (ไม่ใช่เฉพาะหน้า Executive) เพื่อให้คลิกไปดู Ticket ใน History แล้วกดแท็บกลับมาได้โดยไม่หลุดเต็มจอ
// ถ้าทำเต็มจอเฉพาะหน้า Executive พอหน้าถูกซ่อน หน้าอื่นจะไม่โผล่และกดแท็บไม่ได้
function execPresentFullscreen() {
    const root = document.documentElement;
    try {
        if (document.fullscreenElement) document.exitFullscreen();
        else if (root.requestFullscreen) root.requestFullscreen().catch(() => { /* เบราว์เซอร์ไม่อนุญาตก็ใช้โหมดปกติต่อได้ */ });
    } catch (e) { /* เหมือนด้านบน */ }
}

// ลูกศรซ้าย/ขวา = เปลี่ยนหน้า, Esc = ออก (ไม่ทำงานตอนกำลังพิมพ์ในช่องข้อความหรือเลือกเดือน)
document.addEventListener('keydown', (e) => {
    if (!execPresentOn) return;
    const tag = e.target && e.target.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if (e.key === 'ArrowRight' || e.key === 'PageDown') { e.preventDefault(); execPresentStep(1); }
    else if (e.key === 'ArrowLeft' || e.key === 'PageUp') { e.preventDefault(); execPresentStep(-1); }
    else if (e.key === 'Escape') { execPresentStop(); }
});

// เข้า/ออกเต็มจอ (รวมกด Esc ของเบราว์เซอร์) ให้ป้ายปุ่มเปลี่ยนตาม
document.addEventListener('fullscreenchange', execPresentRenderBar);
