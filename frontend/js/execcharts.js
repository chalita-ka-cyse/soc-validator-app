// =========================================================
// 📊 EXECUTIVE CHARTS MODULE (js/execcharts.js) - มุมมองกราฟของ Tab 4
// มุมมอง "ภาพรวมผู้บริหาร": การ์ดตัวเลขเทียบเดือนก่อน + กราฟ 6 อัน (นับตาม Vendor Severity เหมือนมุมมองรายละเอียด)
// ใช้ข้อมูลและฟังก์ชันร่วมกับ executive.js (execAllItems, execBucketOf, execGoToHistory ฯลฯ) ไม่ดึงข้อมูลเพิ่ม
// ชื่อเหตุการณ์/ระบบมาจาก log: ใส่ใน HTML ต้องผ่าน escapeHtml, ส่งให้กราฟเป็นข้อความล้วน, ห้ามฝังลงใน onclick
// =========================================================

const EXEC_SEV_COLORS = { critical: '#ef4444', high: '#f97316', medium: '#facc15', low: '#10b981' };
const EXEC_STATUS_DEFS = [
    { key: 'closed', get label() { return T('ปิดแล้ว', 'Closed'); }, color: '#10b981' },   // get = อ่านตามภาษาปัจจุบันทุกครั้ง (i18n.js)
    { key: 'in_progress', get label() { return T('กำลังดำเนินการ', 'In Progress'); }, color: '#f59e0b' },
    { key: 'pending', get label() { return T('รอดำเนินการ', 'Pending'); }, color: '#94a3b8' }
];
const EXEC_COMPARE_DEFAULT = 2;   // จำนวนเดือนที่เทียบ รวมเดือนที่เลือก (ค่าจากตัวเลือก "เปรียบเทียบ" บนหัวแท็บ; เดือนแรกๆ ที่ไม่มีข้อมูลถูกตัดทิ้ง)
const EXEC_LABEL_MAX = 34;       // ตัดชื่อยาวบนแกนกราฟ (ชื่อเต็มอยู่ใน tooltip)

let execChartInstances = {};
let execChartState = null;   // ข้อมูลที่เตรียมไว้ของเดือนที่แสดง ใช้วาดกราฟใหม่ตอนเปลี่ยนธีม / ส่งออก PDF
let execShowValues = true;   // ปุ่ม "แสดงตัวเลข" บนกราฟ (จำค่าไว้ในเบราว์เซอร์)
try { if (localStorage.getItem('soc_exec_values') === '0') execShowValues = false; } catch (e) { /* ไม่จำค่าก็ใช้ได้ */ }
let execForceValues = false; // บังคับแสดงตัวเลขตอนส่งออก PDF (บนกระดาษเลื่อนเมาส์ดูไม่ได้)
const execLabelSpec = {};    // วิธีใส่ตัวเลขของแต่ละกราฟ (คีย์ = id ของ canvas) อ่านโดยปลั๊กอิน execValueLabelsPlugin

// ---------- ปุ่ม ----------
function execUpdateViewButtons() {
    const base = 'px-3 py-1 rounded border font-mono text-xs transition-colors ';
    const on = 'bg-sky-900/60 border-sky-700 text-sky-200';
    const off = 'bg-slate-800 border-slate-600 text-slate-300 hover:bg-slate-700';
    const btnPdf = document.getElementById('execPdfBtn');
    if (btnPdf) btnPdf.className = base + off;
    const btnVals = document.getElementById('execValuesBtn');
    if (btnVals) btnVals.className = base + (execShowValues ? on : off);
}

// เปิด/ปิดตัวเลขบนกราฟและจำค่าไว้ใน localStorage
function execToggleValues() {
    execShowValues = !execShowValues;
    try { localStorage.setItem('soc_exec_values', execShowValues ? '1' : '0'); } catch (e) { /* ไม่จำค่าก็ใช้ได้ */ }
    execUpdateViewButtons();
    execRedrawCharts();
}

// ---------- ตัวช่วยคำนวณ ----------
function execShiftMonth(ym, delta) {
    const [y, m] = ym.split('-').map(Number);
    const d = new Date(y, m - 1 + delta, 1);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

// แปลง YYYY-MM เป็นชื่อเดือนสั้น เช่น Sep 2026 สำหรับแกนกราฟ
function execMonthShort(ym) {
    const [y, m] = ym.split('-');
    return `${(EXEC_MONTHS[parseInt(m, 10) - 1] || m).slice(0, 3)} ${y}`;
}

// นับ Ticket แยกตามระดับ Severity (Critical/High/Medium/Low)
function execCountByBucket(items) {
    const c = { critical: 0, high: 0, medium: 0, low: 0 };
    items.forEach(it => { const b = execBucketOf(it); if (b) c[b]++; });
    return c;
}

// ข้อความเปอร์เซ็นต์ปิดงาน: ไม่ปัดขึ้นเป็น 100% ถ้ายังปิดไม่ครบ (252 จาก 253 = 99.6% ไม่ใช่ 100%) ใกล้ 0 หรือ 100 แสดงทศนิยม 1 ตำแหน่ง (ปัดลง)
function execPctText(part, total) {
    if (!total) return '0';
    if (part >= total) return '100';
    const p = (part / total) * 100;
    return fmtNum((p >= 99 || (p < 1 && part > 0)) ? Math.floor(p * 10) / 10 : Math.round(p));
}

// สัดส่วนปิดงาน นับเฉพาะเคสที่ระบุระดับความรุนแรงได้ (ให้ตรงกับการ์ดสถานะในมุมมองรายละเอียด)
function execClosedStats(items) {
    const counted = items.filter(it => execBucketOf(it));
    const closed = counted.filter(it => execStatusOf(it) === 'closed').length;
    return { counted: counted.length, closed, pct: counted.length ? Math.round((closed / counted.length) * 100) : 0, text: execPctText(closed, counted.length) };
}

// สร้างข้อความเทียบเดือนก่อน (เพิ่ม/ลดกี่ % สีแดงถ้าทิศทางแย่ลง ตามค่า upIsBad)
// ---------- Vendor SLA (Response = เวลาจาก vendor ตรวจพบ ถึงส่งเมลแจ้ง เทียบตาราง VENDOR_SLA_RESPONSE ใน historycase.js) ----------
const EXEC_VENDOR_SLA_TARGET = 99;   // % เป้าหมาย Ticket ที่ vendor แจ้งทัน SLA (เจ้าของกำหนด 1 ธ.ค. 2026) ใช้ทั้งหน้าเว็บและรายงาน PDF

function execMedian(nums) {
    if (!nums.length) return null;
    const s = [...nums].sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}

// สถิติ Vendor SLA ของชุด Ticket: คิด % เฉพาะ Ticket ที่มีเวลาแจ้งและรู้ระดับ (judged)
// % ปัดลงทศนิยม 1 ตำแหน่ง กันกรณีมี Ticket เกิน SLA แล้วยังแสดง 100%
function execVendorSlaStats(items) {
    const rows = items.map(it => ({ st: vendorSlaStatusOf(it), key: vendorSlaKeyOf(it), min: Number(it.vendor_notify_minutes) }));
    const judged = rows.filter(r => r.st === 'met' || r.st === 'breached');
    const pctOf = rs => rs.length ? Math.floor(rs.filter(r => r.st === 'met').length * 1000 / rs.length) / 10 : null;
    const met = judged.filter(r => r.st === 'met').length;
    return {
        total: items.length,
        withData: rows.filter(r => r.st !== 'nodata').length,
        judged: judged.length, met, breached: judged.length - met,
        pct: pctOf(judged),
        median: execMedian(judged.map(r => r.min)),
        bySev: Object.keys(VENDOR_SLA_RESPONSE).map(k => {
            const rs = judged.filter(r => r.key === k);
            const mins = rs.map(r => r.min);
            return { key: k, priority: VENDOR_SLA_RESPONSE[k].priority, target: VENDOR_SLA_RESPONSE[k].minutes,
                n: rs.length, breached: rs.filter(r => r.st === 'breached').length, pct: pctOf(rs),
                median: execMedian(mins), max: mins.length ? Math.max(...mins) : null };
        })
    };
}

// ตาราง Vendor SLA แยกตามระดับ (สไลด์ 2) ระดับที่ไม่มี Ticket แสดง "—" ไม่แสดง 100%
function execVendorSlaPanel(sla) {
    const dash = '<span class="text-slate-500">—</span>';
    const rows = sla.bySev.map(r => {
        const sev = EXEC_SEVERITIES.find(s => s.label === r.key) || {};
        const pctCls = r.pct === null ? '' : 'text-emerald-400';   // สีเขียวเสมอ (เจ้าของสั่ง 9 ธ.ค. 2026 เดิมแดงเมื่อต่ำกว่าเป้า)
        const breached = r.breached
            ? `<button type="button" onclick="execGoToVendorSla('breached', '${r.key}')" class="text-red-400 font-bold hover:underline" title="${T(`ดู Ticket ${r.key} ที่เกิน SLA ใน Tab 3`, `View ${r.key} tickets over SLA in History`)}">${fmtNum(r.breached)}</button>`
            : (r.n ? '0' : dash);
        return `<tr class="border-t border-slate-800">
            <td class="py-2 pr-3 ${sev.text || 'text-slate-200'} font-bold">${r.key} (${r.priority})</td>
            <td class="py-2 pr-3 text-slate-300">≤ ${vendorMinutesText(r.target)}</td>
            <td class="py-2 pr-3 text-right text-slate-200">${r.n ? fmtNum(r.n) : dash}</td>
            <td class="py-2 pr-3 text-right font-bold ${pctCls}">${r.pct === null ? dash : `${r.pct}%`}</td>
            <td class="py-2 pr-3 text-right">${breached}</td>
            <td class="py-2 pr-3 text-right text-slate-300">${r.median === null ? dash : vendorMinutesText(r.median)}</td>
            <td class="py-2 text-right text-slate-300">${r.max === null ? dash : vendorMinutesText(r.max)}</td>
        </tr>`;
    }).join('');
    const cover = sla.total
        ? T(`มีข้อมูลเวลาแจ้ง ${fmtNum(sla.withData)} จาก ${fmtNum(sla.total)} Ticket`, `Notification data: ${fmtNum(sla.withData)} of ${fmtNum(sla.total)} Tickets`)
        : T('ไม่มี Ticket ในเดือนนี้', 'No tickets this month');
    return `
        <section class="lg:col-span-12 cyber-panel p-5 rounded-xl border border-slate-700 space-y-3">
            <h4 class="text-sm font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between gap-2"><span><i class="ic ic-bolt"></i> Vendor SLA (Response)</span><span class="text-[10px] text-slate-500 font-normal normal-case">By Vendor Severity · ${T('เป้าหมาย', 'Target')} ≥ ${EXEC_VENDOR_SLA_TARGET}%</span></h4>
            <div class="text-xs font-mono text-slate-400">${T('เวลาตั้งแต่ vendor ตรวจพบ ถึงส่งเมลแจ้ง เทียบ Response ตามสัญญา vendor', 'Time from vendor detection to email notification vs. contractual Response time')} · ${cover}</div>
            <div class="overflow-x-auto"><table class="w-full font-mono text-sm">
                <thead><tr class="text-xs text-slate-400 text-left">
                    <th class="py-1 pr-3 font-normal">${T('ระดับความรุนแรง', 'Severity')}</th><th class="py-1 pr-3 font-normal">${T('ต้องแจ้งภายใน', 'Notify within')}</th>
                    <th class="py-1 pr-3 font-normal text-right">${T('จำนวน Ticket', 'Tickets')}</th><th class="py-1 pr-3 font-normal text-right">${T('% แจ้งทันกำหนด', '% On Time')}</th>
                    <th class="py-1 pr-3 font-normal text-right">${T('แจ้งช้าเกินกำหนด (Ticket)', 'Late (Tickets)')}</th><th class="py-1 pr-3 font-normal text-right" title="${T('ค่ากลาง: ครึ่งหนึ่งของ Ticket แจ้งเร็วกว่านี้ ไม่เพี้ยนเพราะ Ticket ที่ช้าผิดปกติ', 'Median: half of tickets were notified faster than this; not skewed by outliers')}">${T('เวลาแจ้งปกติ', 'Typical Notify Time')}</th><th class="py-1 font-normal text-right">${T('Ticket ที่แจ้งช้าที่สุด', 'Slowest Ticket')}</th>
                </tr></thead>
                <tbody>${rows}</tbody>
            </table></div>
        </section>`;
}

function execDeltaHtml(cur, prev, upIsBad) {
    if (!prev) return `<div class="text-xs text-slate-500 mt-1">${execNoPrevText()}</div>`;
    const diff = cur - prev;
    if (diff === 0) return `<div class="text-xs text-slate-400 mt-1">${T(`เท่าเดือนก่อน (${fmtNum(prev)} Ticket)`, `Same as last month (${fmtNum(prev)} Tickets)`)}</div>`;
    const pct = Math.round((Math.abs(diff) / prev) * 100);
    const bad = (diff > 0) === upIsBad;
    return `<div class="text-xs ${bad ? 'text-red-400' : 'text-emerald-400'} mt-1">${diff > 0 ? '▲' : '▼'} ${fmtNum(pct)}% ${T(`จากเดือนก่อน (${fmtNum(prev)} Ticket)`, `vs last month (${fmtNum(prev)} Tickets)`)}</div>`;
}

// ข้อความร่วมของการ์ดเทียบเดือนก่อน (ใช้หลายจุดในไฟล์นี้)
function execNoPrevText() {
    return T('เดือนก่อนไม่มีข้อมูลเทียบ', 'No data for previous month');
}

// "▲ เพิ่มขึ้น 5% / ▼ ลดลง 5% / = เท่าเดิม จากเดือนก่อน (40%)" d = ผลต่างเป็นจุด %, prevPct = % ของเดือนก่อน
function execPctDeltaText(d, prevPct) {
    const dir = d > 0 ? T(`▲ เพิ่มขึ้น ${d}%`, `▲ Up ${d}%`) : (d < 0 ? T(`▼ ลดลง ${Math.abs(d)}%`, `▼ Down ${Math.abs(d)}%`) : T('= เท่าเดิม', '= No change'));
    return `${dir} ${T('จากเดือนก่อน', 'vs last month')} (${prevPct}%)`;
}

// จัดกลุ่มเคสตามชื่อ (เหตุการณ์ / ระบบ) แยกจำนวนตามระดับ เอา Top N; nameOf คืนค่าว่าง = ไม่ระบุ (นับแยก)
function execGroupBySeverity(buckets, nameOf) {
    const map = new Map();
    let missing = 0;
    EXEC_SEVERITIES.forEach(s => buckets[s.key].forEach(it => {
        const name = nameOf(it);
        if (!name) { missing++; return; }
        const key = name.toLowerCase();
        if (!map.has(key)) map.set(key, { name, total: 0, sev: { critical: 0, high: 0, medium: 0, low: 0 } });
        const g = map.get(key);
        g.total++;
        g.sev[s.key]++;
    }));
    const rows = [...map.values()].sort((a, b) => b.total - a.total || a.name.localeCompare(b.name)).slice(0, EXEC_TOP_N);
    return { rows, missing };
}

// คลิกจุดบนกราฟรายวัน: ไป Tab 3 เฉพาะวันนั้น (และระดับที่คลิก)
function execGoToDay(sevLabel, day) {
    const ym = document.getElementById('execMonthSelect').value;
    if (!ym) return;
    execGoToHistory(sevLabel);
    const dd = `${ym}-${String(day).padStart(2, '0')}`;
    document.getElementById('startDateFilter').value = dd;
    document.getElementById('endDateFilter').value = dd;
    filterHistoryTable();
}

// ไปดู Ticket ทุกระดับของเดือนที่ระบุใน Tab 3 โดยไม่เปลี่ยนเดือนที่เลือกไว้ใน Tab Executive (execGoToHistory อ่านเดือนจากช่องเลือกเดือน จึงสลับค่าชั่วคราว)
function execGoToMonthHistory(ym) {
    const select = document.getElementById('execMonthSelect');
    if (!select || ![...select.options].some(o => o.value === ym)) return;   // เดือนที่ไม่มีข้อมูลเลยไม่มีให้ดู
    const previous = select.value;
    select.value = ym;
    execGoToHistory('');
    select.value = previous;
}

// ---------- ตัวช่วยกราฟ ----------
function execChartScales(stacked, horizontal) {
    const t = chartTheme();
    const tick = { color: t.tick, font: { family: 'JetBrains Mono', size: chartFontSize() } };
    const cat = { stacked, grid: { display: false }, ticks: horizontal ? { ...tick, autoSkip: false } : tick };
    const val = { stacked, beginAtZero: true, grace: '12%', grid: { color: t.grid }, ticks: { ...tick, precision: 0 } };
    return horizontal ? { x: val, y: cat } : { x: cat, y: val };
}

// ตั้งค่า legend ของกราฟให้ใช้สีตามธีม
function execLegend() {
    return {
        position: 'bottom',
        labels: {
            color: chartTheme().label,
            font: { family: 'JetBrains Mono', size: chartFontSize() },
            usePointStyle: true, pointStyle: 'rect', boxWidth: 10, boxHeight: 10, padding: 15
        }
    };
}

// สร้างกราฟ Chart.js ลง canvas (ปรับตั้งค่ากลาง เช่น ความหนาแท่ง ความละเอียด)
function execMakeChart(id, config) {
    const canvas = document.getElementById(id);
    if (!canvas) return;
    if (config.type === 'bar') {   // จำกัดความหนาแท่ง ไม่ให้อ้วนเมื่อมีข้อมูลน้อย (กรอบกราฟยังสูงเท่าเดิม)
        const horizontal = (config.options || {}).indexAxis === 'y';
        const stacked = !!(((config.options || {}).scales || {}).x || {}).stacked;
        config.data.datasets.forEach(ds => { ds.maxBarThickness = horizontal ? 30 : (stacked ? 48 : 28); });
    }
    if (execChartInstances[id]) execChartInstances[id].destroy();
    config.options = Object.assign({
        responsive: true,
        maintainAspectRatio: false,
        animation: false,   // วาดทันที (ส่งออก PDF ไม่ติดกราฟที่ยังวาดไม่เสร็จ)
        devicePixelRatio: chartDpr()   // วาดละเอียดอย่างน้อย 2 เท่า ตัวอักษรบนกราฟจะไม่เบลอ
    }, config.options);
    config.plugins = (config.plugins || []).concat([execValueLabelsPlugin]);
    execChartInstances[id] = new Chart(canvas, config);
}

// ทำลายกราฟเดิมก่อนวาดใหม่ กัน canvas ซ้อนกัน
function execDestroyCharts() {
    Object.values(execChartInstances).forEach(c => c.destroy());
    execChartInstances = {};
}

// ---------- ตัวเลขบนกราฟ (ปลั๊กอินเล็กๆ ของเราเอง ไม่ใช้ไลบรารีเพิ่ม) ----------
// ใส่เฉพาะตัวเลขสำคัญ: ซ่อนค่า 0 และช่วงที่เล็กเกินจะอ่านออก ส่วนรายละเอียดทั้งหมดยังดูได้ตอนเลื่อนเมาส์
// โหมด (execLabelSpec): donut = ยอดรวมกลางวง + จำนวน/% บนชิ้น, stack-h = จำนวนในช่วงสี + ยอดรวมท้ายแท่ง,
//   stack-v = จำนวนในช่วงสี + ข้อความเหนือแท่ง (spec.top), peak = ป้ายวันสูงสุด, grouped = จำนวนบนหัวแท่ง
const execValueLabelsPlugin = {
    id: 'execValueLabels',
    afterDatasetsDraw(chart) {
        const spec = execLabelSpec[chart.canvas.id];
        if (!spec || !(execShowValues || execForceValues)) return;
        const ctx = chart.ctx;
        const fs = chartFontSize();
        const outside = chartTheme().label;
        const onFill = '#0b1220';   // ตัวหนังสือสีเข้มบนแท่งสี (อ่านชัดทุกสีที่ใช้)
        const fontOf = (px) => `bold ${px}px "JetBrains Mono", monospace`;
        const put = (str, x, y, color, align, base) => {
            ctx.fillStyle = color;
            ctx.textAlign = align || 'center';
            ctx.textBaseline = base || 'middle';
            ctx.fillText(str, x, y);
        };
        const datasets = chart.data.datasets;
        const metas = datasets.map((ds, i) => chart.getDatasetMeta(i));
        ctx.save();
        ctx.font = fontOf(fs);

        if (spec.mode === 'donut') {
            const values = datasets[0].data.map((v, i) => (chart.getDataVisibility(i) ? v : 0));
            const total = values.reduce((a, b) => a + b, 0);
            metas[0].data.forEach((arc, i) => {
                const share = total ? values[i] / total : 0;
                if (values[i] <= 0 || share < 0.06) return;   // ชิ้นเล็กไม่ใส่ตัวเลข (มีใน legend แล้ว)
                const mid = (arc.startAngle + arc.endAngle) / 2;
                const r = (arc.innerRadius + arc.outerRadius) / 2;
                const x = arc.x + Math.cos(mid) * r;
                const y = arc.y + Math.sin(mid) * r;
                if (share >= 0.1) {
                    put(fmtNum(values[i]), x, y - fs * 0.55, onFill);
                    put(`${Math.round(share * 100)}%`, x, y + fs * 0.55, onFill);
                } else {
                    put(fmtNum(values[i]), x, y, onFill);
                }
            });
            const center = metas[0].data[0];
            if (total && center) {
                ctx.font = fontOf(Math.round(fs * 2));
                put(fmtNum(total), center.x, center.y - fs * 0.5, outside);
                ctx.font = fontOf(fs);
                put('Ticket', center.x, center.y + fs * 1.2, outside);
            }
        } else if (spec.mode === 'grouped') {
            metas.forEach((meta, d) => {
                if (!chart.isDatasetVisible(d)) return;
                meta.data.forEach((el, i) => {
                    if (datasets[d].data[i] > 0) put(fmtNum(datasets[d].data[i]), el.x, el.y - 4, outside, 'center', 'bottom');
                });
            });
        } else {
            const horizontal = chart.options.indexAxis === 'y';
            let peaks = [];   // วันที่สูงสุด (ถ้าเท่ากันหลายวันติดป้ายทุกวัน)
            for (let i = 0; i < chart.data.labels.length; i++) {
                let total = 0;
                let edge = null;   // ส่วนปลายสุดของแท่งซ้อน (ขวาสุดถ้าแนวนอน / บนสุดถ้าแนวตั้ง)
                metas.forEach((meta, d) => {
                    const v = datasets[d].data[i];
                    const el = meta.data[i];
                    if (!v || !el || !chart.isDatasetVisible(d)) return;
                    total += v;
                    if (horizontal) {
                        if (!edge || el.x > edge.x) edge = el;
                        if (spec.mode === 'stack-h' && Math.abs(el.x - el.base) >= fs * 1.6) put(fmtNum(v), (el.x + el.base) / 2, el.y, onFill);
                    } else {
                        if (!edge || el.y < edge.y) edge = el;
                        if (spec.mode === 'stack-v' && Math.abs(el.base - el.y) >= fs * 1.5) put(fmtNum(v), el.x, (el.y + el.base) / 2, onFill);
                    }
                });
                if (!total || !edge) continue;
                if (spec.mode === 'stack-h') put(fmtNum(total), edge.x + 6, edge.y, outside, 'left');
                if (spec.mode === 'stack-v' && spec.top && spec.top[i]) put(spec.top[i], edge.x, edge.y - 6, outside, 'center', 'bottom');
                if (spec.mode === 'peak') {
                    // ส่งออกรายงาน (execForceValues): ใส่ยอดทุกวัน เพราะบนกระดาษเลื่อนเมาส์ดูไม่ได้ (หน้าเว็บยังติดป้ายเฉพาะวันสูงสุด)
                    if (execForceValues) { put(fmtNum(total), edge.x, edge.y - 4, outside, 'center', 'bottom'); continue; }
                    if (!peaks.length || total > peaks[0].total) peaks = [{ total, x: edge.x, y: edge.y }];
                    else if (total === peaks[0].total) peaks.push({ total, x: edge.x, y: edge.y });
                }
            }
            // วันแรกใส่ข้อความเต็ม วันที่เท่ากันถัดไปใส่แค่ตัวเลข (ข้อความเต็มกว้างจนทับแท่งข้างเคียง)
            peaks.forEach((pk, n) => {
                const label = n === 0 ? T(`สูงสุด ${fmtNum(pk.total)} Ticket`, `Peak ${fmtNum(pk.total)} Tickets`) : fmtNum(pk.total);
                const half = ctx.measureText(label).width / 2;
                const x = Math.min(Math.max(pk.x, chart.chartArea.left + half), chart.chartArea.right - half);
                put(label, x, pk.y - 6, outside, 'center', 'bottom');
            });
        }
        ctx.restore();
    }
};

// ---------- กราฟทั้ง 6 ----------
function execDrawSeverityDonut() {
    const st = execChartState;
    const counts = EXEC_SEVERITIES.map(s => st.buckets[s.key].length);
    execMakeChart('execChartSeverity', {
        type: 'doughnut',
        data: {
            labels: EXEC_SEVERITIES.map(s => s.label),
            datasets: [{
                data: counts,
                backgroundColor: EXEC_SEVERITIES.map(s => EXEC_SEV_COLORS[s.key]),
                borderColor: chartTheme().sliceBorder, borderWidth: 3, hoverOffset: 6
            }]
        },
        options: {
            cutout: '45%',
            plugins: {
                legend: { display: false },   // ตัวเลขและ % อยู่ในกล่องสรุปใต้กราฟ (เหมือน Severity Ratio ใน Dashboard)
                tooltip: { callbacks: { label: (c) => {
                    const total = c.dataset.data.reduce((a, b) => a + b, 0);
                    return ` ${fmtNum(c.raw)} Ticket (${total ? ((c.raw / total) * 100).toFixed(1) : 0}%)`;
                } } }
            },
            onClick: (evt, els) => { if (els.length) execGoToHistory(EXEC_SEVERITIES[els[0].index].label); }
        }
    });
}

// วาดกราฟแนวโน้มจำนวน Ticket รายวันของเดือนที่เลือก
function execDrawDailyTrend() {
    const st = execChartState;
    const [y, m] = st.ym.split('-').map(Number);
    const days = new Date(y, m, 0).getDate();
    const perSev = {};
    EXEC_SEVERITIES.forEach(s => { perSev[s.key] = new Array(days).fill(0); });
    EXEC_SEVERITIES.forEach(s => st.buckets[s.key].forEach(it => {
        const hit = /^\d{4}-\d{2}-(\d{2})/.exec(String(it.event_timestamp || it.created_at || ''));
        const d = hit ? parseInt(hit[1], 10) : 0;
        if (d >= 1 && d <= days) perSev[s.key][d - 1]++;
    }));
    execLabelSpec.execChartDaily = { mode: 'peak' };
    execMakeChart('execChartDaily', {
        type: 'bar',
        data: {
            labels: Array.from({ length: days }, (_, i) => String(i + 1)),
            datasets: EXEC_SEVERITIES.map(s => ({ label: s.label, data: perSev[s.key], backgroundColor: EXEC_SEV_COLORS[s.key], borderRadius: 2 }))
        },
        options: {
            scales: execChartScales(true, false),
            interaction: { mode: 'index', intersect: false },
            plugins: { legend: execLegend() },
            onClick: (evt, els, chart) => {
                // คลิกตรงไหนในคอลัมน์ของวันก็ได้ (ไม่ต้องคลิกโดนแท่งสี) เปิด Ticket ทุกระดับของวันนั้น วันที่ไม่มี Ticket ไม่ทำอะไร
                const hit = chart.getElementsAtEventForMode(evt, 'index', { intersect: false }, true);
                if (hit.length && chart.data.datasets.some(ds => ds.data[hit[0].index] > 0)) execGoToDay('', hit[0].index + 1);
            }
        }
    });
}

// แท่งแนวนอนซ้อนตามระดับ ใช้กับ Top เหตุการณ์ และ Top ระบบ
function execDrawHBar(canvasId, rows, onPick) {
    const names = rows.map(r => r.name);
    execLabelSpec[canvasId] = { mode: 'stack-h' };
    execMakeChart(canvasId, {
        type: 'bar',
        data: {
            labels: names.map(n => (n.length > EXEC_LABEL_MAX ? n.slice(0, EXEC_LABEL_MAX - 1) + '…' : n)),
            datasets: EXEC_SEVERITIES.map(s => ({ label: s.label, data: rows.map(r => r.sev[s.key]), backgroundColor: EXEC_SEV_COLORS[s.key], borderRadius: 2 }))
        },
        options: {
            indexAxis: 'y',
            scales: execChartScales(true, true),
            plugins: {
                legend: execLegend(),
                tooltip: { callbacks: { title: (tips) => names[tips[0].dataIndex] } }
            },
            onClick: (evt, els) => { if (els.length && onPick) onPick(els[0].datasetIndex, els[0].index); }
        }
    });
}

// วาดกราฟสถานะ Ticket เทียบรายเดือน
function execDrawStatusBars() {
    const st = execChartState;
    const hist = st.history;
    execLabelSpec.execChartStatus = {
        mode: 'stack-v',
        top: hist.map(h => {   // ข้อความเหนือแท่ง: % ปิดงานของเดือนนั้น
            const total = h.status.closed + h.status.in_progress + h.status.pending;
            return total ? T(`ปิดแล้ว ${execPctText(h.status.closed, total)}%`, `${execPctText(h.status.closed, total)}% closed`) : '';
        })
    };
    execMakeChart('execChartStatus', {
        type: 'bar',
        data: {
            labels: hist.map(h => execMonthShort(h.ym)),
            datasets: EXEC_STATUS_DEFS.map(d => ({ label: d.label, data: hist.map(h => h.status[d.key]), backgroundColor: d.color, borderRadius: 2 }))
        },
        options: {
            scales: execChartScales(true, false),
            plugins: {
                legend: execLegend(),
                tooltip: { callbacks: { footer: (tips) => {
                    const h = hist[tips[0].dataIndex];
                    const total = h.status.closed + h.status.in_progress + h.status.pending;
                    return T(`ปิดแล้ว ${execPctText(h.status.closed, total)}% จาก ${fmtNum(total)} Ticket`, `${execPctText(h.status.closed, total)}% closed of ${fmtNum(total)} Tickets`);
                } } }
            },
            // คลิกตรงไหนในคอลัมน์ของเดือนก็ได้ (แท่งเล็กก็คลิกง่าย) เปิด Ticket ทุกสถานะของเดือนนั้นใน Tab 3
            onClick: (evt, els, chart) => {
                const hit = chart.getElementsAtEventForMode(evt, 'index', { intersect: false }, true);
                if (hit.length) execGoToMonthHistory(hist[hit[0].index].ym);
            }
        }
    });
}

// วาดกราฟเทียบย้อนหลังตาม Severity หลายเดือน
function execDrawHistory() {
    const hist = execChartState.history;
    execLabelSpec.execChartHistory = { mode: 'grouped' };
    execMakeChart('execChartHistory', {
        type: 'bar',
        data: {
            labels: hist.map(h => execMonthShort(h.ym)),
            datasets: EXEC_SEVERITIES.map(s => ({ label: s.label, data: hist.map(h => h.counts[s.key]), backgroundColor: EXEC_SEV_COLORS[s.key], borderRadius: 2 }))
        },
        options: {
            scales: execChartScales(false, false),
            plugins: { legend: execLegend() },
            // คลิกตรงไหนในคอลัมน์ของเดือนก็ได้ เปิด Ticket ทุกระดับของเดือนนั้นใน Tab 3
            onClick: (evt, els, chart) => {
                const hit = chart.getElementsAtEventForMode(evt, 'index', { intersect: false }, true);
                if (hit.length) execGoToMonthHistory(hist[hit[0].index].ym);
            }
        }
    });
}

// วาดกราฟทั้งหมดของมุมมองภาพรวมผู้บริหาร
function execDrawAllCharts() {
    const st = execChartState;
    if (!st) return;
    execDrawSeverityDonut();
    execDrawDailyTrend();
    execDrawHBar('execChartEvents', st.events.rows, (ds, idx) => execGoToHistory(EXEC_SEVERITIES[ds].label, st.events.rows[idx].name));
    execDrawStatusBars();
    execDrawHistory();
    execDrawHBar('execChartSystems', st.systems.rows, null);
}

// วาดกราฟใหม่ด้วยสีของธีมปัจจุบัน (เรียกจาก setTheme ใน config.js)
function execRedrawCharts() {
    if (!execChartState || !document.getElementById('execChartsView')) return;
    execDrawAllCharts();
}

// ---------- ประกอบหน้า ----------
// กราฟสัดส่วน Severity: วงแหวนล้วน + กล่องสรุป 4 ช่อง (จำนวนและ %) แบบเดียวกับ Severity Ratio ใน Dashboard; กดกล่องเพื่อดู Ticket ระดับนั้น
function execSeverityPanel(span, counts, hasData) {
    const total = counts.reduce((a, b) => a + b, 0);
    const boxes = EXEC_SEVERITIES.map((s, i) => `
        <button type="button" onclick="execGoToHistory('${s.label}')" title="${T(`ดู Ticket ${s.label} ของเดือนนี้ใน Tab 3`, `View ${s.label} tickets for this month in History`)}"
            class="cyber-panel rounded-xl p-3 border border-slate-700 ${s.border.replace(/^border-\S+\s*/, '')} text-center cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors font-mono${counts[i] ? '' : ' opacity-50'}">
            <div class="text-4xl font-bold ${s.text}">${fmtNum(counts[i])}</div>
            <div class="text-sm ${s.text} mt-1">${s.label}</div>
            <div class="text-xs text-slate-400">${total ? ((counts[i] / total) * 100).toFixed(1) : 0}%</div>
        </button>`).join('');
    const body = hasData
        ? '<div class="relative h-[240px]"><canvas id="execChartSeverity"></canvas></div>'
        : `<div class="h-[240px] flex items-center justify-center text-xs font-mono text-slate-500">${T('ไม่มีข้อมูลในเดือนนี้', 'No data for this month')}</div>`;
    return `
        <section class="${span} cyber-panel p-5 rounded-xl border border-slate-700">
            <h4 class="text-sm font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between gap-2"><span><i class="ic ic-donut"></i> Severity Distribution</span><span class="text-[10px] text-slate-500 font-normal normal-case">By Severity</span></h4>
            <p class="text-xs text-slate-400 mt-1 mb-3 font-mono">${T('Severity ของ Ticket ทั้งเดือน (คลิกเพื่อดู Ticket)', 'Severity of all tickets this month (click to view)')}</p>
            ${body}
            <div class="grid grid-cols-2 gap-3 pt-3 mt-3 border-t border-slate-800/80">${boxes}</div>
        </section>`;
}

// Top User / Host ของเดือน: แถบแยกสีตาม Vendor Severity เหมือนกราฟ Top Events (นับเฉพาะ Ticket ที่ระบุ Severity ได้)
// ชื่อมาจาก log ต้อง escapeHtml; execGroupBySeverity ตัดเหลือ EXEC_TOP_N แถวและรวมชื่อซ้ำ (ไม่สนตัวพิมพ์)
function execAssetName(v) {
    const name = String(v || '').trim().toUpperCase();
    return (name === 'N/A' || name === 'UNKNOWN') ? '' : name;
}

// สร้างแผง Top 5 ระบบ/Log Source แยกตามระดับความรุนแรง
function execAssetPanel(span, title, tag, group, titleCls, emptyText) {
    const dotCls = { critical: 'bg-red-500', high: 'bg-orange-500', medium: 'bg-yellow-400', low: 'bg-emerald-500' };
    const rows = group.rows;
    const max = rows.length ? rows[0].total : 0;
    const list = rows.length ? rows.map(g => `
        <div class="p-2 rounded bg-slate-900/60 border border-slate-800/80">
            <div class="flex justify-between items-center mb-1">
                <span class="text-slate-200 truncate max-w-[260px]" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}</span>
                <span class="text-slate-300 font-bold text-xs">${fmtNum(g.total)} <span class="text-[10px] font-normal text-slate-400">Ticket</span></span>
            </div>
            <div class="w-full bg-slate-800/80 h-2 rounded-full overflow-hidden flex">
                ${EXEC_SEVERITIES.filter(sv => g.sev[sv.key] > 0).map(sv =>
                    `<div class="${dotCls[sv.key]} h-full" style="width: ${(g.sev[sv.key] / max) * 100}%" title="${sv.label}: ${fmtNum(g.sev[sv.key])}"></div>`).join('')}
            </div>
        </div>`).join('') : `<div class="text-slate-500 py-4 text-center">${emptyText}</div>`;
    const legend = EXEC_SEVERITIES.map(sv =>
        `<span class="flex items-center gap-1.5"><span class="w-2.5 h-2.5 rounded-sm ${dotCls[sv.key]}"></span>${sv.label}</span>`).join('');
    return `
        <section class="${span} cyber-panel p-5 rounded-xl border border-slate-700 space-y-3">
            <h4 class="text-sm font-bold ${titleCls} uppercase tracking-wider flex items-center justify-between gap-2"><span>${title}</span><span class="text-[10px] text-slate-500 font-normal normal-case">${tag}</span></h4>
            <div class="space-y-2 font-mono text-xs pt-1">${list}</div>
            <div class="flex flex-wrap justify-center gap-4 pt-1 font-mono text-xs text-slate-300">${legend}</div>
        </section>`;
}

// fill = true: กราฟยืดตามความสูงของการ์ด (ใช้กับการ์ดที่อยู่แถวเดียวกับการ์ดที่สูงกว่า) ต่ำสุด 320px
function execChartPanel(span, title, tag, sub, canvasId, hasData, fill) {
    const body = hasData
        ? (fill
            ? `<div class="relative flex-1 min-h-[320px]"><div class="absolute inset-0"><canvas id="${canvasId}"></canvas></div></div>`
            : `<div class="relative h-[320px]"><canvas id="${canvasId}"></canvas></div>`)
        : `<div class="${fill ? 'flex-1 min-h-[320px]' : 'h-[320px]'} flex items-center justify-center text-xs font-mono text-slate-500">${T('ไม่มีข้อมูลในเดือนนี้', 'No data for this month')}</div>`;
    return `
        <section class="${span} cyber-panel p-5 rounded-xl border border-slate-700${fill ? ' flex flex-col' : ''}">
            <h4 class="text-sm font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between gap-2"><span>${title}</span><span class="text-[10px] text-slate-500 font-normal normal-case">${tag}</span></h4>
            <p class="text-xs text-slate-400 mt-1 mb-3 font-mono">${sub}</p>
            ${body}
        </section>`;
}

// ---------- MITRE ATT&CK Heatmap (4 ธ.ค. 2026) ----------
// นับ Ticket ทุกระดับของเดือนตามรหัส technique ที่บันทึกไว้ (mitre_technique) จัดคอลัมน์ตาม tactic ของ Ticket (mitre_tactic, 1 Ticket อยู่ช่องเดียว)
// แสดงเฉพาะ technique ที่พบ เรียงคอลัมน์ตามขั้นของการโจมตี tactic ที่ไม่พบแสดงเป็นรายชื่อจาง ๆ ใต้ตาราง; N/A = ไม่นับ (แจ้งจำนวนไว้)
// ชื่อ policy มาจาก log: ใส่ใน title ผ่าน escapeHtml (escape เครื่องหมายคำพูดด้วย) ไม่ใส่ใน onclick
const EXEC_MITRE_TACTICS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation',
    'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];

// แยกรหัสและชื่อจาก 'T1110.003 - Password Spraying' (ไม่มีรหัส / N/A = null)
function execMitreCode(it) {
    const m = String(it.mitre_technique || '').trim().match(/^(T\d{4}(?:\.\d{3})?)\b\s*(?:-\s*(.*))?$/i);
    return m ? { code: m[1].toUpperCase(), name: (m[2] || '').trim() } : null;
}

// สรุปจำนวนต่อ tactic/technique ของ Ticket ชุดหนึ่ง (ใช้ทั้งหน้าเว็บและรายงาน PDF)
function execMitreStats(items) {
    const byTactic = {};
    let unknown = 0;
    items.forEach(it => {
        const t = execMitreCode(it);
        if (!t) { unknown++; return; }
        const tactic = String(it.mitre_tactic || '').trim() || 'Unknown Tactic';
        const group = (byTactic[tactic] = byTactic[tactic] || {});
        const e = (group[t.code] = group[t.code] || { code: t.code, name: t.name, count: 0, tp: 0, policies: {} });
        e.count++;
        if ((it.override_verdict || it.verdict) === 'True Positive') e.tp++;
        const p = String(it.policy_name || '').trim();
        if (p) e.policies[p] = (e.policies[p] || 0) + 1;
    });
    const order = [...EXEC_MITRE_TACTICS, ...Object.keys(byTactic).filter(k => !EXEC_MITRE_TACTICS.includes(k)).sort()];
    const columns = order.map(tactic => ({
        tactic,
        techniques: Object.values(byTactic[tactic] || {}).sort((a, b) => b.count - a.count || a.code.localeCompare(b.code))
    }));
    const max = Math.max(0, ...columns.flatMap(c => c.techniques.map(x => x.count)));
    return { columns, max, unknown, total: items.length, mapped: items.length - unknown };
}

// ระดับความเข้มของสี 1-4 แบบลอการิทึม (technique ที่มีเป็นพันไม่ทำให้ช่องอื่นจางจนมองไม่เห็น)
function execMitreLevel(count, max) {
    if (!count || !max) return 0;
    if (max <= 1) return 4;
    return Math.max(1, Math.min(4, Math.ceil(4 * Math.log(count + 1) / Math.log(max + 1))));
}

// กล่อง Heatmap ในหน้า Executive (สไลด์ 4 ของโหมดพรีเซนต์)
function execMitrePanel(m, monthText) {
    const found = m.columns.filter(c => c.techniques.length);
    const missing = m.columns.filter(c => !c.techniques.length && EXEC_MITRE_TACTICS.includes(c.tactic)).map(c => c.tactic);
    const tile = x => {
        const pol = Object.entries(x.policies).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([n, c]) => `${n} (${c})`).join(' / ');
        const tip = `${x.code} ${x.name}\n${fmtNum(x.count)} Ticket${x.tp ? ` · True Positive ${fmtNum(x.tp)}` : ''}${pol ? `\n${T('เหตุการณ์', 'Events')}: ${pol}` : ''}`;
        return `<div class="mitre-tile mitre-heat-${execMitreLevel(x.count, m.max)}" title="${escapeHtml(tip)}">
            <div class="font-mono text-xs text-slate-200 font-bold">${escapeHtml(x.code)}</div>
            <div class="text-xs text-slate-300 leading-snug">${escapeHtml(x.name)}</div>
            <div class="text-xs font-mono text-slate-200 mt-1">${fmtNum(x.count)}${x.tp ? ` · <span class="mitre-tp">TP ${fmtNum(x.tp)}</span>` : ''}</div></div>`;
    };
    const cols = found.map(c => `
        <div class="min-w-0">
            <div class="text-xs font-bold text-sky-400 mb-2 flex justify-between gap-2"><span>${escapeHtml(c.tactic)}</span><span class="font-mono text-slate-400">${fmtNum(c.techniques.reduce((a, x) => a + x.count, 0))}</span></div>
            <div class="space-y-2">${c.techniques.map(tile).join('')}</div>
        </div>`).join('');
    const legend = [1, 2, 3, 4].map(l => `<span class="mitre-tile mitre-heat-${l} inline-block w-5 h-3 p-0 align-middle"></span>`).join(' ');
    const body = found.length
        ? `<div class="mitre-grid">${cols}</div>`
        : `<div class="h-[120px] flex items-center justify-center text-xs font-mono text-slate-500">${T('ไม่มี Ticket ที่มีรหัส MITRE ในเดือนนี้', 'No tickets with a MITRE technique this month')}</div>`;
    const notes = [
        missing.length ? `${T('ไม่พบเหตุการณ์ในขั้น', 'No events in stages')}: ${missing.map(escapeHtml).join(', ')}` : '',
        m.unknown ? T(`ไม่ทราบรหัส (N/A) ${fmtNum(m.unknown)} Ticket ไม่นับในตาราง`, `${fmtNum(m.unknown)} tickets with unknown technique (N/A) not shown`) : '',
        T('รหัสมาจากช่อง MITRE ของ vendor หรือตารางชื่อ policy ของระบบ (เลื่อนเมาส์บนกล่องเพื่อดูเหตุการณ์ที่อยู่เบื้องหลัง)',
          "Technique IDs come from the vendor's MITRE field or the system's policy-name table (hover a cell to see the events)")
    ].filter(Boolean);
    return `
        <section data-slide="4" class="lg:col-span-12 cyber-panel p-5 rounded-xl border border-slate-700">
            <h4 class="text-sm font-bold text-sky-400 uppercase tracking-wider flex items-center justify-between gap-2"><span><i class="ic ic-target"></i> MITRE ATT&amp;CK Heatmap</span><span class="text-[10px] text-slate-500 font-normal normal-case">Techniques by Tactic</span></h4>
            <p class="text-xs text-slate-400 mt-1 mb-3 font-mono">${escapeHtml(monthText)} · ${T('เทคนิคการโจมตีที่พบ เรียงตามขั้นของการโจมตี ตัวเลข = จำนวน Ticket (TP = ภัยคุกคามจริง) · สีเข้ม = พบมาก', 'Attack techniques observed, ordered by attack stage. Number = tickets (TP = real threat) · Darker = more frequent')} <span class="whitespace-nowrap ml-2">${T('น้อย', 'Low')} ${legend} ${T('มาก', 'High')}</span></p>
            ${body}
            <div class="mt-3 text-xs text-slate-500 font-mono space-y-0.5">${notes.map(n => `<div>${n}</div>`).join('')}</div>
        </section>`;
}

// วาดมุมมองภาพรวมผู้บริหารทั้งหมด (การ์ดตัวเลข + กราฟ)
async function execRenderChartsView(ym, items, buckets, unknownSev, detailHtml) {
    const content = document.getElementById('execContent');
    const prevYm = execShiftMonth(ym, -1);
    document.getElementById('execTitle').innerHTML = `<i class="ic ic-briefcase"></i> SOC Executive Summary · ${escapeHtml(execMonthLabel(ym))}`;
    document.getElementById('execSubtitle').textContent =
        T(`เทียบกับ ${execMonthLabel(prevYm)} · คลิกกราฟหรือกล่องตัวเลขเพื่อดู Ticket ใน Tab Incident History Logs`,
          `Compared with ${execMonthLabel(prevYm)} · Click a chart or card to view tickets in Incident History Logs`);

    // --- เตรียมข้อมูล ---
    const prevItems = execAllItems.filter(it => execMonthOf(it) === prevYm);
    const cur = execCountByBucket(items);
    const prev = execCountByBucket(prevItems);
    const severeNow = cur.critical + cur.high;
    const severePrev = prev.critical + prev.high;
    const closedNow = execClosedStats(items);
    const closedPrev = execClosedStats(prevItems);
    const needReview = items.filter(it => it.needs_review).length;
    // ตรวจแล้ว = Ticket ที่เคยติดธงแล้วถูกปลดธง (มีชื่อผู้ตรวจ reviewed_by) ตัวหาร = ยังรอตรวจ + ตรวจแล้ว ของเดือนนี้
    const reviewedDone = items.filter(it => !it.needs_review && it.reviewed_by).length;
    const reviewTotal = needReview + reviewedDone;
    const reviewedPct = reviewTotal ? Math.round(reviewedDone / reviewTotal * 100) : 0;
    const countedTotal = closedNow.counted;

    const span = parseInt((document.getElementById('execCompareSelect') || {}).value, 10) || EXEC_COMPARE_DEFAULT;   // จำนวนเดือนรวมเดือนที่เลือก (12 = ถอยไปอีก 11 เดือน)
    const back = span - 1;
    const months = [];
    for (let i = back; i >= 0; i--) months.push(execShiftMonth(ym, -i));
    const history = months.map(m => {
        const monthItems = execAllItems.filter(it => execMonthOf(it) === m);
        return { ym: m, counts: execCountByBucket(monthItems), status: execStatusCounts(monthItems.filter(it => execBucketOf(it))) };
    });
    const sumOf = h => h.counts.critical + h.counts.high + h.counts.medium + h.counts.low;
    const firstWithData = history.findIndex(h => sumOf(h) > 0);
    const startAt = Math.min(firstWithData < 0 ? history.length - 1 : firstWithData, history.length - 2);

    execChartState = {
        ym, items, buckets,
        events: execGroupBySeverity(buckets, it => String(it.policy_name || 'Unknown Policy').trim() || 'Unknown Policy'),
        systems: execGroupBySeverity(buckets, it => String(it.log_source || '').trim()),
        history: history.slice(startAt),
        mitre: execMitreStats(items)   // MITRE ATT&CK Heatmap (ใช้ซ้ำในรายงาน PDF)
    };
    const st = execChartState;

    // --- การ์ดตัวเลข ---
    const card = (onclick, title, border, value, valueCls, label, extra) => `
        <button type="button" onclick="${onclick}" title="${title}"
            class="cyber-panel rounded-xl p-4 border ${border} text-center cursor-pointer hover:bg-slate-800/60 hover:border-sky-600 transition-colors">
            <div class="text-4xl font-bold font-mono ${valueCls}">${value}</div>
            <div class="text-sm text-slate-200 mt-1">${label}</div>
            ${extra}
        </button>`;
    const pctDiff = closedPrev.counted ? closedNow.pct - closedPrev.pct : null;
    const ofTickets = (a, b) => T(`${fmtNum(a)} จาก ${fmtNum(b)} Ticket`, `${fmtNum(a)} of ${fmtNum(b)} Tickets`);
    const viewTip = (th, en) => T(`ดู Ticket ${th}ของเดือนนี้ใน Tab 3`, `View ${en} for this month in History`);
    const pctExtra = pctDiff === null
        ? `<div class="text-xs text-slate-500 mt-1">${execNoPrevText()}</div>`
        : `<div class="text-xs ${pctDiff >= 0 ? 'text-emerald-400' : 'text-red-400'} mt-1">${execPctDeltaText(pctDiff, closedPrev.text)}</div>`;
    const kpis = `
        <div class="grid grid-cols-2 lg:grid-cols-4 gap-4 font-mono">
            ${card("execGoToHistory('')", viewTip('ทั้งหมด', 'all tickets'), 'border-slate-700 acc-white', fmtNum(items.length), 'text-slate-200', T('Ticket ทั้งหมด', 'Total Tickets'), execDeltaHtml(items.length, prevItems.length, true))}
            ${card("execGoToHistory(['Critical', 'High'])", viewTip('Critical และ High ', 'Critical and High tickets'), 'border-slate-700 acc-orange', fmtNum(severeNow), 'text-orange-400', 'Critical + High',
                `<div class="text-xs text-slate-400 mt-1">Critical ${fmtNum(cur.critical)} · High ${fmtNum(cur.high)}</div>${execDeltaHtml(severeNow, severePrev, true)}`)}
            ${card("execGoToHistory('', '', 'closed')", viewTip('ที่ปิดแล้ว', 'closed tickets'), 'border-slate-700 acc-purple', `${closedNow.text}%`, 'exec-num-purple', T('ปิดงานแล้ว', 'Closed'),
                `<div class="text-xs text-slate-400 mt-1">${ofTickets(closedNow.closed, closedNow.counted)}</div>${pctExtra}`)}
            ${card('execGoToReview()', viewTip('ที่รอตรวจสอบ', 'tickets pending review'), 'border-slate-700 acc-yellow',
                fmtNum(needReview), 'text-yellow-400', T('รอ Analyst ตรวจสอบ', 'Pending Analyst Review'),
                `<div class="text-xs text-slate-400 mt-1">${T(`ตรวจแล้ว ${fmtNum(reviewedDone)} จาก ${fmtNum(reviewTotal)} Ticket ที่ติดธง (${reviewedPct}%)`, `${fmtNum(reviewedDone)} of ${fmtNum(reviewTotal)} flagged tickets reviewed (${reviewedPct}%)`)}</div>`
                + `<div class="text-xs text-slate-400 mt-1">${T('ตัวเลขอาจเปลี่ยนหลังยืนยัน', 'Figures may change after review')}</div>`)}
        </div>`;

    // สัดส่วน True Positive / False Positive ของ Ticket ทั้งเดือน (Verdict สุดท้าย = override_verdict || verdict) ไม่ขึ้นกับว่าระบุ Severity ได้หรือไม่
    const vStats = its => {
        const tp = its.filter(it => (it.override_verdict || it.verdict) === 'True Positive').length;
        const fp = its.filter(it => (it.override_verdict || it.verdict) === 'False Positive').length;
        return { tp, fp, other: its.length - tp - fp, total: its.length };
    };
    const vNow = vStats(items);
    const vPrev = vStats(prevItems);
    // ปัดเศษแบบรวมได้ 100% พอดี (TP + FP + อื่นๆ) กันตัวเลขสองการ์ดรวมกันไม่ครบ 100 (เช่น 0.9% + 99%)
    const vShare = v => {
        if (!v.total) return { tp: 0, fp: 0 };
        const parts = [v.tp, v.fp, v.other].map(n => (n * 1000) / v.total);
        const tenths = parts.map(Math.floor);
        let left = 1000 - tenths.reduce((a, b) => a + b, 0);
        parts.map((x, i) => [x - tenths[i], i]).sort((a, b) => b[0] - a[0]).forEach(([, i]) => { if (left > 0) { tenths[i]++; left--; } });
        return { tp: tenths[0] / 10, fp: tenths[1] / 10 };
    };
    const sNow = vShare(vNow);
    const sPrev = vShare(vPrev);
    const vPctExtra = (key, cls) => {
        if (!vPrev.total) return `<div class="text-xs text-slate-500 mt-1">${execNoPrevText()}</div>`;
        const d = Math.round((sNow[key] - sPrev[key]) * 10) / 10;
        return `<div class="text-xs ${cls} mt-1">${execPctDeltaText(d, sPrev[key])}</div>`;
    };
    // การ์ด Vendor SLA ต่อจาก FP: % ทัน SLA Response (เทียบเป้าหมาย EXEC_VENDOR_SLA_TARGET) + มัธยฐานเวลาแจ้ง + จำนวนที่เกิน + ความครอบคลุมข้อมูล
    const sla = execVendorSlaStats(items);
    const slaPrev = execVendorSlaStats(prevItems);
    const slaGo = sla.breached ? 'breached' : (sla.judged ? 'met' : 'nodata');
    const slaTitle = {
        breached: viewTip('ที่ vendor แจ้งเกิน SLA ', 'tickets notified over SLA'),
        met: viewTip('ที่ vendor แจ้งทัน SLA ', 'tickets notified within SLA'),
        nodata: viewTip('ที่ยังไม่มีข้อมูลเวลาแจ้ง', 'tickets without notification time')
    }[slaGo];
    const slaDelta = (sla.pct === null || slaPrev.pct === null)
        ? `<div class="text-xs text-slate-500 mt-1">${execNoPrevText()}</div>`
        : (() => {
            const d = Math.round((sla.pct - slaPrev.pct) * 10) / 10;
            return `<div class="text-xs ${d >= 0 ? 'text-sky-400' : 'text-red-400'} mt-1">${execPctDeltaText(d, slaPrev.pct)}</div>`;
        })();
    const slaExtra = sla.judged
        ? `<div class="text-xs text-slate-400 mt-1">${T('เป้าหมาย', 'Target')} ≥ ${EXEC_VENDOR_SLA_TARGET}% · ${T('เวลาแจ้งปกติ', 'Typical notify time')} ${vendorMinutesText(sla.median)}</div>`
          + `<div class="text-xs ${sla.breached ? 'text-red-400 font-bold' : 'text-slate-400'} mt-1">${T(`เกิน SLA ${fmtNum(sla.breached)} Ticket`, `${fmtNum(sla.breached)} Tickets over SLA`)}</div>`
          + `<div class="text-xs text-slate-500 mt-1">${T(`มีข้อมูล ${fmtNum(sla.withData)} จาก ${fmtNum(sla.total)} Ticket`, `Data available: ${fmtNum(sla.withData)} of ${fmtNum(sla.total)}`)}</div>${slaDelta}`
        : `<div class="text-xs text-slate-500 mt-1">${T('ยังไม่มีข้อมูลเวลาแจ้งของเดือนนี้ (วางเนื้อเมล vendor ใน Tab 1 หรือนำเข้าจาก Excel)', 'No notification time data for this month yet (paste vendor email in Tab 1 or import from Excel)')}</div>`;
    const slaCls = sla.pct === null ? 'text-slate-400' : (sla.pct >= EXEC_VENDOR_SLA_TARGET ? 'text-sky-400' : 'text-red-400');   // ฟ้า = สีเดียวกับแถบซ้ายของการ์ด (acc-sky) เจ้าของเลือก

    const verdictKpis = vNow.total ? `
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 font-mono">
            ${card("execGoToVerdict('True Positive')", viewTip('True Positive ', 'True Positive tickets'), 'border-slate-700 acc-red', `${sNow.tp}%`, 'text-red-400', T('True Positive (ภัยคุกคามจริง)', 'True Positive (Real Threat)'),
                `<div class="text-xs text-slate-400 mt-1">${ofTickets(vNow.tp, vNow.total)}</div>${vPctExtra('tp', 'text-red-400')}`)}
            ${card("execGoToVerdict('False Positive')", viewTip('False Positive ', 'False Positive tickets'), 'border-slate-700 acc-green', `${sNow.fp}%`, 'text-emerald-400', T('False Positive (แจ้งเตือนผิดพลาด)', 'False Positive (False Alarm)'),
                `<div class="text-xs text-slate-400 mt-1">${ofTickets(vNow.fp, vNow.total)}</div>${vPctExtra('fp', 'text-emerald-400')}`)}
            ${card(`execGoToVendorSla('${slaGo}')`, slaTitle, 'border-slate-700 acc-sky', sla.pct === null ? '—' : `${sla.pct}%`, slaCls, T('Vendor แจ้งทัน SLA', 'Vendor Notified within SLA'), slaExtra)}
        </div>` : '';

    const unknownNote = unknownSev > 0
        ? `<div class="text-xs font-mono text-amber-300 bg-amber-950/30 border border-amber-800/60 rounded-lg p-3"><i class="ic ic-warn"></i> ${T(`มี ${fmtNum(unknownSev)} Ticket ที่ไม่ระบุระดับความรุนแรง (ไม่นับในกราฟ)`, `${fmtNum(unknownSev)} tickets have no severity (excluded from charts)`)}</div>` : '';
    const sysNote = st.systems.missing > 0 ? ` · ${T(`ไม่ระบุระบบ ${fmtNum(st.systems.missing)} Ticket`, `${fmtNum(st.systems.missing)} tickets without system`)}` : '';

    execDestroyCharts();
    content.innerHTML = `
        <div id="execChartsView" class="space-y-6">
            <div data-slide="1" class="space-y-6">
                ${kpis}
                ${verdictKpis}
                ${unknownNote}
                <div id="execNotesBox" class="cyber-panel p-5 rounded-xl text-xs font-mono text-slate-500">${T('กำลังโหลดข้อความสรุป...', 'Loading summary...')}</div>
            </div>
            <div class="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div data-slide="2" class="contents">
                ${execSeverityPanel('lg:col-span-4', EXEC_SEVERITIES.map(s => st.buckets[s.key].length), countedTotal > 0)}
                ${execChartPanel('lg:col-span-8', '<i class="ic ic-trend"></i> Daily Trend', 'Tickets per Day', T(`จำนวน Ticket ต่อวัน ${escapeHtml(execMonthLabel(ym))} (คลิกที่วันเพื่อดู Ticket ทุกระดับของวันนั้น)`, `Tickets per day, ${escapeHtml(execMonthLabel(ym))} (click a day to view its tickets)`), 'execChartDaily', countedTotal > 0, true)}
                </div>
                <div data-slide="3" class="contents">
                ${execChartPanel('lg:col-span-6', `<i class="ic ic-target"></i> Top ${EXEC_TOP_N} Events`, 'By Severity', T('เรียงตามจำนวนที่พบ แยกสีตามระดับ (เลื่อนเมาส์ดูชื่อเต็ม)', 'Sorted by count, colored by severity (hover for full name)'), 'execChartEvents', st.events.rows.length > 0)}
                </div>
                <div data-slide="3" class="contents">
                ${execChartPanel('lg:col-span-6', `<i class="ic ic-monitor"></i> Top ${EXEC_TOP_N} Systems`, 'By Log Source', `${T('นับตามระบบต้นทางของ Log (Log Source)', 'Counted by log source system')}${sysNote}`, 'execChartSystems', st.systems.rows.length > 0)}
                ${execAssetPanel('lg:col-span-6', `<i class="ic ic-user"></i> Top ${EXEC_TOP_N} Targeted Users`, 'By Account', execGroupBySeverity(buckets, it => execAssetName(it.account_name || it.username)), 'text-sky-400', T('ไม่มีข้อมูล User', 'No user data'))}
                ${execAssetPanel('lg:col-span-6', `<i class="ic ic-monitor"></i> Top ${EXEC_TOP_N} Targeted Hosts`, 'By Hostname', execGroupBySeverity(buckets, it => execAssetName(it.hostname)), 'text-sky-400', T('ไม่มีข้อมูล Host', 'No host data'))}
                </div>
                ${execMitrePanel(st.mitre, execMonthLabel(ym))}
                <div data-slide="2" class="contents">
                ${execChartPanel('lg:col-span-6', '<i class="ic ic-chart"></i> Monthly Comparison', 'By Severity', T(`จำนวน Ticket รายเดือน แยกตามระดับ เปรียบเทียบ ${span} เดือน (คลิกที่เดือนเพื่อดู Ticket ทุกระดับของเดือนนั้น)`, `Monthly tickets by severity, ${span}-month comparison (click a month to view)`), 'execChartHistory', true)}
                ${execChartPanel('lg:col-span-6', '<i class="ic ic-checkc"></i> Ticket Status', 'Month Comparison', T(`ปิดแล้ว / กำลังดำเนินการ / รอดำเนินการ เปรียบเทียบ ${span} เดือน (สถานะปัจจุบันของ Ticket ในแต่ละเดือน · คลิกที่เดือนเพื่อดู Ticket ทุกสถานะของเดือนนั้น)`,
                  `Closed / In Progress / Pending, ${span}-month comparison (current status of each month's tickets · click a month to view)`), 'execChartStatus', countedTotal > 0)}
                ${execVendorSlaPanel(sla)}
                </div>
            </div>
            <div id="execPresentEvents" data-slide="5" class="exec-present-only space-y-6"></div>
        </div>
        ${detailHtml || ''}`;
    execDrawAllCharts();
    execRenderGlossary();
    if (typeof execPresentApply === 'function') execPresentApply();   // โหมดพรีเซนต์ (execpresent.js): ใช้สถานะสไลด์กับหน้าที่เพิ่งวาดใหม่

    // ข้อความสรุปรายเดือน (พิมพ์เอง เก็บใน DB)
    const monthNotes = await execLoadNotes(ym);
    if (document.getElementById('execMonthSelect').value !== ym) return;  // ผู้ใช้เปลี่ยนเดือนระหว่างรอ
    execNotes = monthNotes;
    execRenderNotesBox(false);
}
