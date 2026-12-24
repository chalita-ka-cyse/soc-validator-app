// =========================================================
// 📄 REPORT PDF MODULE (js/reportpdf.js) - รายงาน PDF แบบทางการ (A4 แนวตั้ง)
// ใช้กับ 2 รายงาน: Internal (ปุ่ม Download Report ใน Tab Dashboard) และ Executive (ปุ่มส่งออก PDF ใน Tab Executive)
// หน้า 1 = หน้าปก, หน้า 2 เป็นต้นไป = เนื้อหาเป็นหัวข้อมีเลขลำดับ + หัว/ท้ายกระดาษและเลขหน้า (ภาษาไทย ผ่าน @page ของ CSS)
// วิธีทำ PDF: พิมพ์ผ่านเบราว์เซอร์ (หน้าต่างพิมพ์ -> Save as PDF) เพราะเบราว์เซอร์จัดวางภาษาไทยถูกต้อง ตัดหน้าดี และตัวอักษรคัดลอกได้
//   (เดิมใช้ html2pdf ซึ่งวาดสระ/วรรณยุกต์ไทยเพี้ยน และหั่นภาพทั้งเอกสารเป็นหน้าทำให้เนื้อหาตก/ล้นขอบ จึงเลิกใช้ 3 พ.ย. 2026)
// กราฟ: สลับเป็นธีมสว่างชั่วคราว วาดกราฟเดิมใหม่ แล้วแปลงเป็นรูป (ไม่สร้างกราฟซ้ำ) จากนั้นคืนธีมเดิม
// =========================================================

// ข้อความบนหน้าปก/หัวกระดาษ (แก้ที่นี่ที่เดียว)
const RP_ORG = 'DTGO Group';
const RP_UNIT_TH = 'ศูนย์ปฏิบัติการความปลอดภัยไซเบอร์';
const RP_UNIT_EN = 'Security Operations Center (SOC)';
const RP_CLASS_TH = 'เอกสารลับ สำหรับใช้ภายในบริษัทเท่านั้น ห้ามเผยแพร่ต่อบุคคลภายนอก';
const RP_CLASS_EN = 'CONFIDENTIAL';
const RP_TH_MONTHS = ['มกราคม', 'กุมภาพันธ์', 'มีนาคม', 'เมษายน', 'พฤษภาคม', 'มิถุนายน', 'กรกฎาคม', 'สิงหาคม', 'กันยายน', 'ตุลาคม', 'พฤศจิกายน', 'ธันวาคม'];

// สีของรายงาน = สีธีม Light ของแอป (css/theme.css) เพราะพิมพ์บนกระดาษขาว ส่วนแถบหัวหน้าปกใช้กรมท่าของธีม Dark
// tone = ชื่อชุดสี ใช้ให้ตัวเลข/ข้อความเป็นสีเดียวกับในหน้าเว็บ: big = ตัวเลขใหญ่, small = ข้อความเล็ก (เหลืองเข้มขึ้นให้อ่านออกบนกระดาษ), line = เส้นขอบ
const RP_TONES = {
    neutral: { big: '#0c1d38', small: '#31466a', line: '#0c1d38' },
    red:     { big: '#dc2626', small: '#dc2626', line: '#dc2626' },
    orange:  { big: '#ea580c', small: '#ca4c0a', line: '#ea580c' },
    yellow:  { big: '#f1a805', small: '#b07a04', line: '#f1a805' },
    green:   { big: '#059669', small: '#04855d', line: '#059669' },
    sky:     { big: '#0284c7', small: '#027ab8', line: '#0284c7' },
    purple:  { big: '#7a70ba', small: '#6a5fb0', line: '#7a70ba' },
    slate:   { big: '#51637f', small: '#51637f', line: '#94a3b8' }
};
const RP_SEV_TONE = { critical: 'red', high: 'orange', medium: 'yellow', low: 'green' };   // ตรงกับสี Severity ในหน้าเว็บ
const RP_STATUS_TONE = { closed: 'green', in_progress: 'yellow', pending: 'slate' };      // ตรงกับป้ายสถานะในหน้าเว็บ

let rpBusy = false;   // กันกดปุ่มซ้ำระหว่างสร้างรายงาน

// ---------- ตัวช่วยทั่วไป ----------
// วันที่ YYYY-MM-DD (หรือ Date) เป็นแบบไทย ค.ศ. เช่น "3 พฤศจิกายน 2026" (ทั้งแอปใช้ ค.ศ.)
function rpThaiDate(v) {
    const d = v instanceof Date ? v : null;
    const m = d ? null : /^(\d{4})-(\d{2})-(\d{2})/.exec(String(v || ''));
    if (!d && !m) return String(v || '');
    const y = d ? d.getFullYear() : +m[1], mo = d ? d.getMonth() : +m[2] - 1, day = d ? d.getDate() : +m[3];
    return `${day} ${rpMonthNames()[mo]} ${y}`;
}

// เดือน YYYY-MM เป็น "ตุลาคม 2026" (ภาษาอังกฤษ = "October 2026")
function rpThaiMonth(ym) {
    const [y, m] = ym.split('-');
    return `${rpMonthNames()[parseInt(m, 10) - 1] || m} ${y}`;
}

// ชื่อเดือนตามภาษาที่เลือก (ปุ่ม TH/EN, i18n.js) EXEC_MONTHS อยู่ใน executive.js
function rpMonthNames() {
    return getLang() === 'en' ? EXEC_MONTHS : RP_TH_MONTHS;
}

// วันนี้แบบ YYYY-MM-DD (เวลาเครื่อง) ใช้ในชื่อไฟล์/เลขที่เอกสาร
function rpToday() {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

// ชื่อผู้จัดทำ (ผู้ใช้ที่ล็อกอินอยู่) ไม่ใส่ role ของระบบ (เจ้าของสั่ง)
function rpPreparedBy() {
    const u = window.AUTH_USER;
    if (!u) return '—';
    return u.display_name || u.username;
}

// เปอร์เซ็นต์ทศนิยม 1 ตำแหน่ง
function rpPct(part, total) {
    return total ? `${fmtNum(((part / total) * 100).toFixed(1))}%` : '0%';
}

// ข้อความเทียบเดือนก่อน เช่น "เดือนก่อน 120 (▲ 8%)"
function rpDelta(cur, prev) {
    if (!prev) return T('เดือนก่อนไม่มีข้อมูลเทียบ', 'No previous-month data');
    const diff = cur - prev;
    if (diff === 0) return T(`เท่าเดือนก่อน (${fmtNum(prev)})`, `Same as previous month (${fmtNum(prev)})`);
    return `${T('เดือนก่อน', 'Previous month')} ${fmtNum(prev)} (${diff > 0 ? '▲' : '▼'} ${fmtNum(Math.round((Math.abs(diff) / prev) * 100))}%)`;
}

// แปลงกราฟ Chart.js เป็นรูป (หยุดแอนิเมชันแล้ววาดสถานะสุดท้ายก่อน ไม่งั้นได้ภาพกราฟที่ยังวาดไม่เสร็จ)
// labels = ใส่ตัวเลขเพิ่มบนรูป (เฉพาะในรายงาน กราฟบนหน้าเว็บไม่เปลี่ยน): 'donut' = เส้นชี้ออกไปที่ "ชื่อ, จำนวน, %",
//   'v' = ยอดรวมบนหัวแท่งแนวตั้ง, 'h' = ตัวเลขท้ายแท่งแนวนอน; ไม่ใส่ = รูปตามเดิม (กราฟ Executive ที่มีตัวเลขจาก execValueLabelsPlugin แล้ว)
function rpChartImage(chart, labels) {
    if (!chart || !chart.canvas || !chart.canvas.width) return '';
    chart.stop();
    chart.update('none');
    if (!labels) return chart.toBase64Image('image/png', 1);

    // ผืนผ้าใบใหม่ที่มีขอบเผื่อสำหรับตัวเลข วางรูปกราฟเดิมลงไป แล้ววาดต่อด้วยพิกัดเดียวกับ Chart.js (หน่วย px ของหน้าจอ)
    const dpr = chart.currentDevicePixelRatio || 1;
    const pad = labels === 'donut' ? { l: 190, r: 190, t: 24, b: 24 } : labels === 'h' ? { l: 0, r: 56, t: 0, b: 0 } : { l: 0, r: 0, t: 26, b: 0 };
    const out = document.createElement('canvas');
    out.width = chart.canvas.width + Math.round((pad.l + pad.r) * dpr);
    out.height = chart.canvas.height + Math.round((pad.t + pad.b) * dpr);
    const ctx = out.getContext('2d');
    ctx.drawImage(chart.canvas, Math.round(pad.l * dpr), Math.round(pad.t * dpr));
    ctx.scale(dpr, dpr);
    ctx.translate(pad.l, pad.t);
    ctx.font = 'bold 15px "Sarabun", sans-serif';
    ctx.fillStyle = RP_TONES.neutral.big;
    ctx.textBaseline = 'middle';
    if (labels === 'donut') rpDrawDonutCallouts(chart, ctx);
    else rpDrawBarValues(chart, ctx, labels === 'h');
    return out.toDataURL('image/png');
}

// วงกลม: เส้นชี้จากขอบแต่ละชิ้นออกไปที่ป้าย "ชื่อ, จำนวน, %" (ชิ้นเล็กๆ ที่อยู่ติดกันถูกดันให้ป้ายไม่ทับกัน) + ยอดรวมกลางวง
function rpDrawDonutCallouts(chart, ctx) {
    const ds = chart.data.datasets[0];
    const arcs = chart.getDatasetMeta(0).data;
    const values = ds.data.map((v, i) => (chart.getDataVisibility(i) ? Number(v) || 0 : 0));
    const total = values.reduce((a, b) => a + b, 0);
    if (!total || !arcs.length) return;
    const { x: cx, y: cy, outerRadius: r } = arcs[0];
    const gap = 22;   // ระยะห่างขั้นต่ำระหว่างป้ายในแนวตั้ง
    const pctText = v => { const p = (v / total) * 100; return p >= 10 || p === 0 ? `${Math.round(p)}%` : `${p.toFixed(1)}%`; };
    const items = arcs.map((arc, i) => {
        if (values[i] <= 0) return null;
        const mid = (arc.startAngle + arc.endAngle) / 2;
        const cos = Math.cos(mid), sin = Math.sin(mid);
        return {
            right: cos >= 0, color: Array.isArray(ds.backgroundColor) ? ds.backgroundColor[i] : ds.backgroundColor,
            text: `${chart.data.labels[i]}, ${fmtNum(values[i])}, ${pctText(values[i])}`,
            ax: cx + cos * r, ay: cy + sin * r,              // จุดบนขอบชิ้น
            bx: cx + cos * (r + 14), y: cy + sin * (r + 14)  // จุดหักมุมของเส้น (y ถูกปรับไม่ให้ป้ายทับกัน)
        };
    }).filter(Boolean);
    [true, false].forEach(side => {
        const list = items.filter(it => it.right === side).sort((a, b) => a.y - b.y);
        for (let k = 1; k < list.length; k++) list[k].y = Math.max(list[k].y, list[k - 1].y + gap);
        const bottom = cy + r + 16;
        for (let k = list.length - 1; k >= 0; k--) {   // ล้นด้านล่างให้ดันขึ้น
            const limit = k === list.length - 1 ? bottom : list[k + 1].y - gap;
            list[k].y = Math.min(list[k].y, limit);
        }
    });
    items.forEach(it => {
        const edgeX = cx + (it.right ? 1 : -1) * (r + 30);
        ctx.strokeStyle = '#94a3b8';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(it.ax, it.ay);
        ctx.lineTo(it.bx, it.y);
        ctx.lineTo(edgeX, it.y);
        ctx.stroke();
        const w = ctx.measureText(it.text).width;
        const sq = 10;
        const sx = it.right ? edgeX + 5 : edgeX - 5 - w - sq - 5;   // สี่เหลี่ยมสีอยู่หน้าข้อความเสมอ
        ctx.fillStyle = it.color;
        ctx.fillRect(sx, it.y - sq / 2, sq, sq);
        ctx.fillStyle = RP_TONES.neutral.big;
        ctx.textAlign = 'left';
        ctx.fillText(it.text, sx + sq + 5, it.y);
    });
    ctx.textAlign = 'center';
    ctx.font = 'bold 26px "Sarabun", sans-serif';
    ctx.fillText(fmtNum(total), cx, cy - 8);
    ctx.font = '14px "Sarabun", sans-serif';
    ctx.fillStyle = RP_TONES.neutral.small;
    ctx.fillText('Ticket', cx, cy + 16);
}

// กราฟแท่ง: ยอดรวมของแต่ละแท่ง (รวมทุกชุดที่ซ้อนกัน ไม่นับเส้น) ที่หัวแท่ง (แนวตั้ง) หรือท้ายแท่ง (แนวนอน)
function rpDrawBarValues(chart, ctx, horizontal) {
    const metas = chart.data.datasets.map((d, i) => chart.getDatasetMeta(i))
        .filter((m, i) => m.type === 'bar' && chart.isDatasetVisible(i));
    ctx.textAlign = horizontal ? 'left' : 'center';
    ctx.textBaseline = horizontal ? 'middle' : 'bottom';
    for (let i = 0; i < chart.data.labels.length; i++) {
        let total = 0, edge = null;
        metas.forEach(m => {
            const v = Number(chart.data.datasets[m.index].data[i]) || 0;
            const el = m.data[i];
            if (!v || !el) return;
            total += v;
            if (!edge || (horizontal ? el.x > edge.x : el.y < edge.y)) edge = el;
        });
        if (!total || !edge) continue;
        if (horizontal) ctx.fillText(fmtNum(total), edge.x + 6, edge.y);
        else ctx.fillText(fmtNum(total), edge.x, edge.y - 4);
    }
}

// กราฟแท่งแนวนอน Top 10 ประเทศต้นทาง (หน้าเว็บเป็นแผนที่ รายงานใช้กราฟแท่งแทน เจ้าของเลือก 24 ธ.ค. 2026)
// สร้างชั่วคราวนอกจอตอนอยู่ในธีมสว่าง แปลงเป็นรูปพร้อมตัวเลขท้ายแท่ง แล้วลบทิ้ง
function rpCountryBarImage(countries) {
    if (!countries || !countries.length) return '';
    const holder = document.createElement('div');
    holder.style.cssText = `position:fixed;left:-10000px;top:0;width:900px;height:${90 + countries.length * 34}px`;
    const canvas = document.createElement('canvas');
    holder.appendChild(canvas);
    document.body.appendChild(holder);
    let chart = null;
    try {
        const th = chartTheme();
        const font = { family: 'JetBrains Mono', size: chartFontSize() };
        chart = new Chart(canvas, {
            type: 'bar',
            data: {
                labels: countries.map(c => c[0]),
                datasets: [{ data: countries.map(c => c[1]), backgroundColor: th.mapHeat[2], borderRadius: 4, maxBarThickness: 26 }]
            },
            options: {
                indexAxis: 'y', responsive: true, maintainAspectRatio: false, animation: false, devicePixelRatio: chartDpr(),
                plugins: { legend: { display: false }, tooltip: { enabled: false } },
                scales: {
                    x: { grid: { color: th.grid }, ticks: { color: th.tick, precision: 0, font } },
                    y: { grid: { display: false }, ticks: { color: th.label, font } }
                }
            }
        });
        return rpChartImage(chart, 'h');
    } finally {
        if (chart) chart.destroy();
        holder.remove();
    }
}

// ข้อความสีตาม tone (ใช้เป็นช่องตาราง { html } หรือแทรกใน HTML ก็ได้)
function rpTone(tone, text, bold) {
    return { html: `<span class="rp-t-${tone}"${bold ? ' style="font-weight:700"' : ''}>${escapeHtml(text)}</span>` };
}

// ชื่อระดับ Severity พร้อมจุดสีแบบเดียวกับกราฟ (key = critical / high / medium / low)
function rpSevCell(key, text) {
    return { html: `<span class="rp-dot" style="background:${EXEC_SEV_COLORS[key]}"></span>${rpTone(RP_SEV_TONE[key], text, true).html}` };
}

// ข้อความในสตริงของ CSS (content: "...") ต้องกันเครื่องหมายคำพูด/แบ็กสแลช
function rpCssStr(s) {
    return '"' + String(s || '').replace(/[\\"]/g, '\\$&').replace(/[\r\n]+/g, ' ') + '"';
}

// ---------- ชิ้นส่วนของเอกสาร ----------
// สไตล์ของเอกสาร (เขียนเองทั้งหมด ไม่พึ่งคลาส Tailwind/ธีมของแอป เพราะพิมพ์เป็นพื้นขาวเสมอ)
// @page: หน้าปก (:first) ไม่มีขอบกระดาษและหัว/ท้ายกระดาษ หน้าอื่นมีหัว/ท้ายกระดาษ + เลขหน้า (Chrome/Edge 131 ขึ้นไป)
// ขนาดตัวอักษร: เนื้อหา 12pt / ตาราง 11pt / หัวข้อ 18pt (Sarabun 12pt ดูใกล้เคียง TH Sarabun 16pt)
function rpStyle(doc) {
    const box = 'font-family: "Sarabun", sans-serif; font-size: 9pt; color: #51637f;';
    const tones = Object.entries(RP_TONES).map(([k, t]) =>
        `.rp-t-${k}, .rp-table .rp-t-${k} { color: ${t.small}; } .rp-kpi.rp-t-${k} { border-top-color: ${t.line}; } .rp-kpi.rp-t-${k} .rp-kpi-value { color: ${t.big}; }`).join('\n        ');
    return `<style>
        @page {
            size: A4 portrait; margin: 22mm 16mm 20mm 16mm;
            @top-left { content: ${rpCssStr(doc.header)}; ${box} }
            @top-right { content: ${rpCssStr(T(`ลับ · ${RP_CLASS_EN}`, RP_CLASS_EN))}; ${box} color: #b91c1c; font-weight: 700; }
            @bottom-left { content: ${rpCssStr(doc.footer)}; ${box} }
            @bottom-right { content: ${rpCssStr(T('หน้า ', 'Page '))} counter(page) " / " counter(pages); ${box} }
        }
        @page :first {
            margin: 0;
            @top-left { content: none; } @top-right { content: none; } @bottom-left { content: none; } @bottom-right { content: none; }
        }
        html, body { margin: 0; padding: 0; background: #ffffff; }
        body { font-family: 'Sarabun', sans-serif; color: #182c4d; font-size: 12pt; line-height: 1.5;
               -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        * { box-sizing: border-box; }
        .rp-cover { height: 296mm; display: flex; flex-direction: column; overflow: hidden; break-after: page; }
        .rp-cover-band { background: linear-gradient(135deg, #0f1524 0%, #172033 60%, #1d2741 100%); color: #ffffff; padding: 14mm 20mm; display: flex; justify-content: space-between; align-items: center; }
        .rp-cover-org { font-size: 18pt; font-weight: 700; }
        .rp-cover-unit { font-size: 11pt; color: #c9d3e5; }
        .rp-cover-tag { border: 1px solid #fca5a5; color: #fecaca; font-size: 10pt; font-weight: 700; padding: 1mm 3mm; border-radius: 1mm; letter-spacing: 0.08em; }
        .rp-cover-accent { height: 2mm; background: linear-gradient(90deg, #0284c7 0%, #7a70ba 100%); }
        .rp-cover-body { flex: 1; padding: 0 22mm; display: flex; flex-direction: column; justify-content: center; }
        .rp-cover-kicker { font-size: 13pt; color: #027ab8; font-weight: 600; margin-bottom: 3mm; }
        .rp-cover-title { font-size: 28pt; line-height: 1.35; font-weight: 700; color: #0c1d38; }
        .rp-cover-en { font-size: 15pt; color: #475b7d; margin-top: 2mm; }
        .rp-cover-period { margin-top: 9mm; display: inline-block; font-size: 16pt; font-weight: 600; color: #0c1d38; border-left: 1.5mm solid #0284c7; padding-left: 4mm; }
        .rp-cover-meta { margin: 0 22mm 8mm; border-collapse: collapse; width: calc(100% - 44mm); font-size: 11.5pt; }
        .rp-cover-meta td { padding: 2mm 3mm; border-bottom: 1px solid #d9e2ef; vertical-align: top; }
        .rp-cover-meta td:first-child { width: 42%; color: #51637f; }
        .rp-cover-meta td:last-child { color: #0c1d38; font-weight: 600; }
        .rp-cover-class { margin: 0 22mm 16mm; border: 1.5px solid #b91c1c; color: #b91c1c; padding: 3mm 4mm; text-align: center; font-size: 11pt; }
        .rp-cover-class b { display: block; font-size: 13pt; letter-spacing: 0.15em; }
        .rp-sec { margin-bottom: 8mm; }
        .rp-sec-head { display: flex; align-items: baseline; gap: 3mm; border-bottom: 0.6mm solid #0284c7; padding-bottom: 1.5mm; margin-bottom: 4mm; break-after: avoid; break-inside: avoid; }
        .rp-sec-no { font-size: 18pt; font-weight: 700; color: #0284c7; }
        .rp-sec-th { font-size: 18pt; font-weight: 700; color: #0c1d38; }
        .rp-sec-en { font-size: 10pt; color: #7a70ba; margin-left: auto; }
        .rp-sub { font-size: 13pt; font-weight: 700; color: #0c1d38; margin: 5mm 0 2mm; break-after: avoid; }
        .rp-muted { color: #51637f; font-size: 10pt; }
        .rp-avoid { break-inside: avoid; }
        .rp-kpis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 3mm; }
        .rp-kpi { border: 1px solid #d9e2ef; border-top: 1mm solid #0c1d38; padding: 2.5mm 3.5mm; background: #f8fafd; text-align: center; }
        .rp-kpi-label { font-size: 10.5pt; color: #31466a; }
        .rp-kpi-value { font-size: 20pt; font-weight: 700; color: #0c1d38; line-height: 1.3; }
        .rp-kpi-sub { font-size: 10pt; color: #51637f; }
        .rp-table { width: 100%; border-collapse: collapse; font-size: 11pt; table-layout: fixed; }
        .rp-table th { background: #e4ebf6; color: #31466a; text-align: left; font-weight: 700; padding: 1.5mm 2mm; border: 1px solid #c3d0e3; }
        .rp-table td { padding: 1.5mm 2mm; border: 1px solid #d9e2ef; vertical-align: top; overflow-wrap: anywhere; }
        .rp-table tr { break-inside: avoid; }
        .rp-table tbody tr:nth-child(even) td { background: #f8fafd; }
        .rp-table .rp-num { text-align: right; font-variant-numeric: tabular-nums; }
        .rp-fig { border: 1px solid #d9e2ef; padding: 3mm; margin-bottom: 4mm; break-inside: avoid; }
        .rp-fig img { width: 100%; max-height: 110mm; object-fit: contain; display: block; }
        .rp-fig img.rp-small { max-height: 80mm; }
        .rp-fig-cap { font-size: 10pt; color: #51637f; margin-top: 2mm; }
        .rp-grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 4mm; }
        .rp-summary td:first-child { width: 24%; color: #027ab8; font-weight: 700; }
        .rp-urgent { color: #b91c1c !important; }
        .rp-card { border: 1px solid #c3d0e3; background: #f8fafd; border-left: 1.5mm solid #0284c7; padding: 2.5mm 3.5mm; margin-bottom: 3mm; break-inside: avoid; }
        .rp-card-title { font-weight: 700; color: #0c1d38; margin-bottom: 1mm; }
        .rp-card-prop { margin-top: 2mm; padding-top: 2mm; border-top: 1px dashed #c3d0e3; }
        .rp-card-prop b { color: #51637f; margin-right: 2mm; }
        .rp-card .dash-em { font-weight: 700; color: #0284c7; }
        .rp-notes { margin: 0; padding-left: 6mm; }
        .rp-notes li { margin-bottom: 1.5mm; }
        .rp-dot { display: inline-block; width: 3mm; height: 3mm; border-radius: 0.6mm; margin-right: 2mm; vertical-align: -0.3mm; }
        .rp-tag { font-size: 9pt; color: #b07a04; border: 1px solid #f1a805; padding: 0 1.5mm; border-radius: 1mm; margin-left: 1mm; white-space: nowrap; }
        ${tones}
    </style>`;
}

// หน้าปก (ทุกค่าที่ส่งเข้ามาเป็นข้อความล้วน จะ escape ในนี้)
function rpCover(c) {
    const en = getLang() === 'en';   // ภาษาอังกฤษ = ไม่ต้องมีคำไทยกำกับ
    const meta = [
        [T('เลขที่เอกสาร (Document No.)', 'Document No.'), c.docNo],
        [T('ช่วงเวลาที่รายงาน (Reporting Period)', 'Reporting Period'), c.period],
        [T('ขอบเขตข้อมูล (Scope)', 'Scope'), c.scope],
        [T('จัดทำโดย (Prepared by)', 'Prepared by'), rpPreparedBy()],
        [T('วันที่ออกรายงาน (Issue Date)', 'Issue Date'), rpThaiDate(new Date())],
        [T('ระดับชั้นความลับ (Classification)', 'Classification'), T(`${RP_CLASS_EN} (ลับ)`, RP_CLASS_EN)]
    ].map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(v)}</td></tr>`).join('');
    return `
        <div class="rp-cover">
            <div class="rp-cover-band">
                <div><div class="rp-cover-org">${escapeHtml(RP_ORG)}</div><div class="rp-cover-unit">${en ? '' : `${escapeHtml(RP_UNIT_TH)} · `}${escapeHtml(RP_UNIT_EN)}</div></div>
                <div class="rp-cover-tag">${escapeHtml(RP_CLASS_EN)}</div>
            </div>
            <div class="rp-cover-accent"></div>
            <div class="rp-cover-body">
                <div class="rp-cover-kicker">${escapeHtml(c.kicker)}</div>
                <div class="rp-cover-title">${escapeHtml(en ? c.titleEn : c.titleTh)}</div>
                ${en ? '' : `<div class="rp-cover-en">${escapeHtml(c.titleEn)}</div>`}
                <div><span class="rp-cover-period">${escapeHtml(c.period)}</span></div>
            </div>
            <table class="rp-cover-meta">${meta}</table>
            <div class="rp-cover-class"><b>${escapeHtml(RP_CLASS_EN)}</b>${escapeHtml(T(RP_CLASS_TH, 'For internal company use only. Do not distribute to external parties.'))}</div>
        </div>`;
}

// หัวข้อเนื้อหา: เลขลำดับ + ชื่อไทย + ชื่ออังกฤษกำกับ (body เป็น HTML ที่ escape แล้ว) ภาษาอังกฤษ = ชื่ออังกฤษอย่างเดียว
function rpSection(no, th, en, body) {
    const isEn = getLang() === 'en';
    return `<div class="rp-sec">
        <div class="rp-sec-head"><span class="rp-sec-no">${no}.</span><span class="rp-sec-th">${escapeHtml(isEn ? en : th)}</span>${isEn ? '' : `<span class="rp-sec-en">${escapeHtml(en)}</span>`}</div>
        ${body}</div>`;
}

// กล่องตัวเลขสำคัญ items = [{ label, value, sub, tone }] tone = สีตัวเลข/ขอบบน (ชื่อใน RP_TONES ตรงกับสีการ์ดในหน้าเว็บ)
function rpKpis(items) {
    return `<div class="rp-kpis rp-avoid">${items.map(k => `
        <div class="rp-kpi rp-t-${k.tone || 'neutral'}"><div class="rp-kpi-label">${escapeHtml(k.label)}</div>
        <div class="rp-kpi-value">${escapeHtml(k.value)}</div><div class="rp-kpi-sub">${escapeHtml(k.sub || '')}</div></div>`).join('')}</div>`;
}

// ตาราง: cols = [{ th, w (เช่น '30%'), num (ชิดขวา), tone (สีทั้งคอลัมน์ เช่น คอลัมน์ Critical/High) }]
// rows = แถวของข้อความล้วน (escape ในนี้) หรือ { html } ที่ escape แล้ว
function rpTable(cols, rows, emptyText) {
    const cls = c => { const k = [c.num ? 'rp-num' : '', c.tone ? `rp-t-${c.tone}` : ''].filter(Boolean).join(' '); return k ? ` class="${k}"` : ''; };
    const cell = (v, c) => `<td${cls(c)}>${v && v.html !== undefined ? v.html : escapeHtml(v)}</td>`;
    const body = rows.length ? rows.map(r => `<tr>${r.map((v, i) => cell(v, cols[i])).join('')}</tr>`).join('')
        : `<tr><td colspan="${cols.length}" class="rp-muted" style="text-align:center">${escapeHtml(emptyText || T('ไม่มีข้อมูล', 'No data'))}</td></tr>`;
    return `<table class="rp-table">
        <colgroup>${cols.map(c => `<col style="width:${c.w}">`).join('')}</colgroup>
        <thead><tr>${cols.map(c => `<th${cls(c)}>${escapeHtml(c.th)}</th>`).join('')}</tr></thead>
        <tbody>${body}</tbody></table>`;
}

// รูปกราฟพร้อมคำบรรยาย (img = data URL จาก rpChartImage; ว่าง = ไม่มีข้อมูล)
function rpFigure(img, caption, small) {
    const pic = img ? `<img src="${img}"${small ? ' class="rp-small"' : ''}>` : '<div class="rp-muted" style="text-align:center;padding:8mm 0">' + escapeHtml(T('ไม่มีข้อมูลสำหรับแสดงกราฟ', 'No data to chart')) + '</div>';
    return `<div class="rp-fig">${pic}<div class="rp-fig-cap">${escapeHtml(caption)}</div></div>`;
}

// รายการหมายเหตุ (ข้อความล้วน)
function rpNotes(lines) {
    return `<ul class="rp-notes">${lines.map(l => `<li>${escapeHtml(l)}</li>`).join('')}</ul>`;
}

// ท้ายกระดาษ: หน่วยงาน · เลขที่เอกสาร · วันที่ออก
function rpFooter(docNo) {
    return `${RP_ORG} · ${T('เลขที่เอกสาร', 'Document No.')} ${docNo} · ${T('ออกเมื่อ', 'Issued')} ${rpThaiDate(new Date())}`;
}

// ---------- พิมพ์ ----------
// รอให้ฟอนต์ (รวมชุดตัวอักษรไทยของ Google Fonts) และรูปกราฟใน iframe โหลดเสร็จก่อนสั่งพิมพ์ ไม่งั้นอาจพิมพ์ด้วยฟอนต์สำรอง
async function rpWaitReady(fdoc) {
    const link = fdoc.querySelector('link[rel="stylesheet"]');
    if (link && !link.sheet) await new Promise(r => { link.onload = link.onerror = r; setTimeout(r, 5000); });
    const sample = 'ภาษาไทย Thai 0123';
    const loads = ['400', '600', '700'].map(w => fdoc.fonts.load(`${w} 12pt "Sarabun"`, sample).catch(() => null));
    await Promise.race([Promise.all(loads), new Promise(r => setTimeout(r, 5000))]);
    await fdoc.fonts.ready;
    await Promise.all([...fdoc.images].map(img => (img.decode ? img.decode().catch(() => null) : null)));
}

// พิมพ์เอกสารผ่านหน้าต่างพิมพ์ของเบราว์เซอร์ (ผู้ใช้เลือก "Save as PDF") ใช้ iframe ที่มองไม่เห็น ไม่กระทบหน้าเว็บ
// ใช้ฟอนต์ชุดเดียวกับหน้าเว็บ (ลิงก์ Google Fonts ใน index.html) เบราว์เซอร์จัดวางภาษาไทยเอง จึงไม่เพี้ยน
async function rpPrint(doc) {
    const fontLink = document.querySelector('link[href*="fonts.googleapis.com/css"]');
    const frame = document.createElement('iframe');
    frame.setAttribute('aria-hidden', 'true');
    frame.style.cssText = 'position: fixed; right: 0; bottom: 0; width: 0; height: 0; border: 0;';
    document.body.appendChild(frame);
    const fdoc = frame.contentDocument;
    fdoc.open();
    fdoc.write(`<!doctype html><html lang="${getLang()}"><head><meta charset="utf-8"><title>${escapeHtml(doc.title)}</title>`
        + (fontLink ? `<link rel="stylesheet" href="${escapeHtml(fontLink.href)}">` : '')
        + `${rpStyle(doc)}</head><body>${doc.html}</body></html>`);
    fdoc.close();
    await rpWaitReady(fdoc);

    const oldTitle = document.title;
    document.title = doc.title;   // ชื่อไฟล์ที่หน้าต่าง Save as PDF เสนอให้
    let cleaned = false;
    const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        document.title = oldTitle;
        frame.remove();
    };
    frame.contentWindow.addEventListener('afterprint', () => setTimeout(cleanup, 500));
    frame.contentWindow.focus();
    frame.contentWindow.print();
    setTimeout(cleanup, 60000);   // กันกรณีเบราว์เซอร์ไม่แจ้ง afterprint
}

// ครอบขั้นตอนสร้างรายงาน: กันกดซ้ำ, สลับธีมสว่างชั่วคราวระหว่างแปลงกราฟเป็นรูป แล้วคืนค่าเดิม, จากนั้นเปิดหน้าต่างพิมพ์
// redraw(printing) = วาดกราฟใหม่ (printing=true ตอนอยู่ในธีมสว่าง), build() = คืน { html, title, header, footer } หรือ { error }
async function rpRun(redraw, build) {
    if (rpBusy) return;
    rpBusy = true;
    const root = document.documentElement;
    const wasLight = root.classList.contains('light');
    let doc = null;
    try {
        root.classList.add('light');
        await redraw(true);
        doc = build();
    } catch (e) {
        console.error('Report build failed:', e);
    } finally {
        if (!wasLight) root.classList.remove('light');
        try { await redraw(false); } catch (e) { console.error(e); }   // คืนกราฟบนหน้าจอเป็นสีของธีมเดิม
    }
    try {
        if (!doc) alert(T('สร้างรายงานไม่สำเร็จ ลองโหลดหน้าใหม่แล้วกดอีกครั้ง', 'Could not build the report. Reload the page and try again.'));
        else if (doc.error) alert(doc.error);
        else await rpPrint(doc);
    } catch (e) {
        console.error('Report print failed:', e);
        alert(T('เปิดหน้าต่างพิมพ์ไม่สำเร็จ ลองโหลดหน้าใหม่แล้วกดอีกครั้ง', 'Could not open the print dialog. Reload the page and try again.'));
    } finally {
        rpBusy = false;
    }
}

// ---------- รายงาน Internal (Tab Dashboard) ----------
function rpExportInternal() {
    // เก็บข้อความ Summary/การ์ดไว้ก่อน เพราะการวาด Dashboard ใหม่ (สลับธีม) จะล้างแล้วโหลดข้อความที่บันทึกไว้ใหม่
    const snap = { notes: dashState.notes, autoSummary: dashState.autoSummary, cards: dashCardsToShow() };
    rpRun(() => loadInternalDashboardData(), () => rpBuildInternal(snap));
}

// ประกอบเนื้อหารายงาน Internal จากตัวเลข/ข้อความ/กราฟที่แสดงอยู่ใน Tab Dashboard (ภาษาตามปุ่ม TH/EN)
function rpBuildInternal(snap) {
    const d = dashReportData;
    if (!d) return { error: T('ไม่มีข้อมูล Incident ในช่วงวันที่ที่เลือก จึงยังสร้างรายงานไม่ได้', 'No incidents in the selected date range, so the report cannot be built.') };
    const period = (!d.start && !d.end) ? T('ทุกช่วงเวลา (ไม่กรองวันที่)', 'All time (no date filter)')
        : `${d.start ? rpThaiDate(d.start) : T('เริ่มต้น', 'start')} ${T('ถึง', 'to')} ${d.end ? rpThaiDate(d.end) : T('ปัจจุบัน', 'today')}`;
    const docNo = `SOC-INT-${rpToday().replace(/-/g, '')}`;
    const highRisk = d.sev.critical + d.sev.high;
    const ofAll = pct => T(`${pct} ของ Ticket ทั้งหมด`, `${pct} of all Tickets`);

    // 1. บทสรุป: ข้อความ Summary ของช่วงนี้ (ที่ Analyst แก้ หรือร่างอัตโนมัติ) แยกหัวข้อ/เนื้อหาตามบรรทัด
    const notes = snap.notes;
    const customSummary = !!(notes && notes.summary_text);
    const summaryText = customSummary ? notes.summary_text : snap.autoSummary;
    const summaryRows = String(summaryText || '').split('\n').map(l => l.trim()).filter(Boolean).map(line => {
        const m = DASH_SUMMARY_LABEL_RE.exec(line);
        if (!m) return `<tr><td></td><td>${escapeHtml(line)}</td></tr>`;
        const urgent = m[1].startsWith('⚠️');
        return `<tr><td${urgent ? ' class="rp-urgent"' : ''}>${escapeHtml(m[1].replace('⚠️ ', ''))}</td><td>${escapeHtml(line.slice(m[0].length))}</td></tr>`;
    }).join('');
    const summarySource = customSummary ? T('ข้อความที่ Analyst ตรวจทาน/แก้ไขแล้ว', 'text reviewed/edited by an Analyst')
        : T('ร่างอัตโนมัติจากกฎของระบบ (ยังไม่ได้แก้ไขโดย Analyst)', 'auto-generated from system rules (not yet edited by an Analyst)');
    const summaryHtml = (summaryRows ? `<table class="rp-table rp-summary">${summaryRows}</table>` : `<div class="rp-muted">${T('ไม่มีข้อความสรุป', 'No summary text')}</div>`)
        + `<div class="rp-muted" style="margin-top:2mm">${T('ที่มา', 'Source')}: ${summarySource}</div>`;

    // 2. ตัวชี้วัด
    const kpis = rpKpis([
        { label: T('Ticket ทั้งหมด (Total Incidents)', 'Total Incidents'), value: fmtNum(d.total), sub: T('ในช่วงเวลาที่รายงาน', 'In the reporting period'), tone: 'neutral' },
        { label: T('ภัยคุกคามจริง (True Positive)', 'True Positive'), value: fmtNum(d.tp), sub: ofAll(`${d.tpPct}%`), tone: 'red' },
        { label: T('แจ้งเตือนผิดพลาด (False Positive)', 'False Positive'), value: fmtNum(d.fp), sub: ofAll(`${d.fpPct}%`), tone: 'green' },
        { label: T('ความเสี่ยงสูง (Critical + High)', 'High Risk (Critical + High)'), value: fmtNum(highRisk), sub: `Critical ${fmtNum(d.sev.critical)} · High ${fmtNum(d.sev.high)}`, tone: 'orange' },
        { label: T('รอ Analyst ตรวจสอบ (Needs Review)', 'Needs Analyst Review'), value: fmtNum(d.needReview), sub: ofAll(rpPct(d.needReview, d.total)), tone: 'yellow' },
        { label: T('ระดับปานกลาง / ต่ำ (Medium / Low)', 'Medium / Low'), value: `${d.sev.medium} / ${d.sev.low}`, sub: T('ตาม Internal Severity', 'By Internal Severity'), tone: 'sky' }
    ]);
    const hr = T('ชม.', 'h');
    const sevRows = [['critical', 'Critical', 'วิกฤต', 4], ['high', 'High', 'ร้ายแรง', 8], ['medium', 'Medium', 'ปานกลาง', 24], ['low', 'Low', 'ต่ำ', 48]]
        .map(([key, en, th, sla]) => [rpSevCell(key, T(`${en} (${th})`, en)), rpTone(RP_SEV_TONE[key], fmtNum(d.sev[key]), true), rpPct(d.sev[key], d.total), `${sla} ${hr}`]);
    const sevTable = `<div class="rp-avoid"><div class="rp-sub">${T('สัดส่วนตามระดับความรุนแรงภายใน (Internal Severity)', 'Distribution by Internal Severity')}</div>`
        + `${rpTable([{ th: T('ระดับ', 'Severity'), w: '37%' }, { th: T('จำนวน Ticket', 'Tickets'), w: '21%', num: true }, { th: T('สัดส่วน', 'Share'), w: '18%', num: true }, { th: T('SLA ตามระเบียบ', 'Policy SLA'), w: '24%', num: true }], sevRows)}</div>`;

    // 3-4. กราฟ (ถ่ายตอนอยู่ในธีมสว่าง)
    const viewSel = document.getElementById('trendViewMode');
    const viewText = viewSel && viewSel.selectedIndex >= 0 ? viewSel.options[viewSel.selectedIndex].text : '';
    const viewPart = viewText ? T(` (มุมมอง ${viewText})`, ` (${viewText} view)`) : '';
    const charts = rpFigure(rpChartImage(trendChartInstance, 'v'), T('ภาพที่ 1 แนวโน้มภัยคุกคามจริงเทียบกับการแจ้งเตือนผิดพลาด', 'Figure 1 True Positive vs False Positive Trend') + viewPart)
        + rpFigure(rpChartImage(severityChartInstance, 'donut'), T('ภาพที่ 2 สัดส่วน Ticket ตามระดับความรุนแรงภายใน', 'Figure 2 Tickets by Internal Severity'), true);
    const mitreUnknown = d.mitreUnknown ? T(` · ไม่ทราบรหัส (N/A) ${fmtNum(d.mitreUnknown)} Ticket ไม่นับในกราฟ`, ` · Unknown code (N/A): ${fmtNum(d.mitreUnknown)} Tickets, not counted in the chart`) : '';
    const mitre = rpFigure(rpChartImage(topPoliciesChartInstance, 'h'), T('ภาพที่ 3 MITRE ATT&CK Technique ที่พบบ่อย (สูงสุด 10 อันดับ) ในวงเล็บคือ Tactic', 'Figure 3 Most Common MITRE ATT&CK Techniques (top 10), tactic in brackets') + mitreUnknown);

    // 5. เป้าหมายที่ถูกโจมตีบ่อย
    const assetCols = [{ th: T('ลำดับ', 'Rank'), w: '16%', num: true }, { th: T('ชื่อ', 'Name'), w: '60%' }, { th: 'Ticket', w: '24%', num: true }];
    const assetRows = (list, tone) => list.map(([name, n], i) => [String(i + 1), rpTone(tone, name), fmtNum(n)]);
    const assets = `<div class="rp-grid2">
        <div class="rp-avoid"><div class="rp-sub">${T('บัญชีผู้ใช้ (Top Users)', 'Top Users')}</div>${rpTable(assetCols, assetRows(d.users, 'sky'), T('ไม่มีข้อมูล User', 'No user data'))}</div>
        <div class="rp-avoid"><div class="rp-sub">${T('เครื่อง (Top Hosts)', 'Top Hosts')}</div>${rpTable(assetCols, assetRows(d.hosts, 'yellow'), T('ไม่มีข้อมูล Host', 'No host data'))}</div></div>`;
    // IP ภายนอก + ประเทศต้นทาง (นับจาก Source IP สาธารณะ ดู renderExternalSources ใน charts.js) หน้าเว็บเป็นแผนที่ รายงานใช้กราฟแท่ง (เจ้าของเลือก)
    const extIps = d.extIps || [], countries = d.countries || [];
    const ipCols = [{ th: T('ลำดับ', 'Rank'), w: '14%', num: true }, { th: 'IP', w: '38%' }, { th: T('ประเทศ', 'Country'), w: '28%' }, { th: 'Ticket', w: '20%', num: true }];
    const ipRows = extIps.map(([ip, n, c], i) => [String(i + 1), rpTone('red', ip), c || T('ไม่ทราบ', 'Unknown'), fmtNum(n)]);
    const sources = `<div class="rp-grid2">
        <div class="rp-avoid"><div class="rp-sub">${T('IP ภายนอก (Top External Source IPs)', 'Top External Source IPs')}</div>${rpTable(ipCols, ipRows, T('ไม่มีข้อมูล IP ภายนอก', 'No external IP data'))}</div>
        <div class="rp-avoid"><div class="rp-sub">${T('ประเทศต้นทาง (Top Source Countries)', 'Top Source Countries')}</div>${rpTable(assetCols, assetRows(countries, 'orange'), T('ไม่มีข้อมูลประเทศ', 'No country data'))}</div></div>`
        + (countries.length ? rpFigure(rpCountryBarImage(countries), T('ภาพที่ 4 ประเทศต้นทางของ Source IP ภายนอก (สูงสุด 10 อันดับ) นับเป็นจำนวน Ticket', 'Figure 4 Source countries of external Source IPs (top 10), by Ticket count')) : '')
        + `<div class="rp-muted">${T(`นับเฉพาะ IP สาธารณะในช่อง Source IP (${fmtNum(d.extTickets || 0)} Ticket)`, `Counts public IPs in the Source IP field only (${fmtNum(d.extTickets || 0)} Tickets)`)}`
        + (d.extNoCountry ? T(` · ไม่ทราบประเทศ ${fmtNum(d.extNoCountry)} Ticket ไม่นับในประเทศ`, ` · Unknown country: ${fmtNum(d.extNoCountry)} Tickets, not counted by country`) : '') + `</div>`;

    // 6. ข้อเสนอแนะ (การ์ดเดียวกับใน Dashboard)
    const { custom: customCards, cards } = snap.cards;
    const cardBorder = { red: '#dc2626', amber: '#f1a805', sky: '#0284c7', emerald: '#059669', white: '#0c1d38' };   // = dash-acc-* ของธีม Light
    const cardsHtml = cards.length ? cards.map((c, i) => {
        const content = c.html !== undefined ? c.html : escapeHtml(c.text);   // การ์ดอัตโนมัติมี html (escape แล้ว) การ์ดที่แก้เองเป็นข้อความล้วน
        const { finding, proposal } = dashSplitProposal(content);
        return `<div class="rp-card" style="border-left-color:${cardBorder[c.color] || cardBorder.sky}">
            <div class="rp-card-title">${i + 1}. ${escapeHtml(c.title)}</div>
            <div style="white-space:pre-wrap">${finding}</div>
            ${proposal ? `<div class="rp-card-prop" style="white-space:pre-wrap"><b>${T('ข้อเสนอ', 'Recommendation')}</b>${proposal}</div>` : ''}</div>`;
    }).join('') : `<div class="rp-muted">${T('ไม่มีข้อเสนอแนะในช่วงนี้', 'No recommendations for this period')}</div>`;
    const cardsSource = customCards ? T('การ์ดที่ Analyst แก้ไขแล้ว', 'cards edited by an Analyst')
        : T('สร้างอัตโนมัติจากกฎของระบบ เทียบกับช่วงก่อนหน้าที่ยาวเท่ากัน', 'auto-generated from system rules, compared with the previous period of equal length');
    const cardsNote = `<div class="rp-muted">${T('ที่มา', 'Source')}: ${cardsSource}</div>`;

    // 7. หมายเหตุ
    const notesHtml = rpNotes([
        T('ระดับความรุนแรงในรายงานนี้เป็น Internal Severity ตามตารางที่ 1 ของระเบียบบริษัท ซึ่งตัดสินจากผลกระทบต่อบริการ ไม่ใช่ระดับที่ vendor ประเมิน',
          'Severity in this report is the Internal Severity from Table 1 of the company policy, based on service impact, not the level assessed by the vendor'),
        T('ระดับ High / Critical นับเฉพาะ Ticket ที่ Analyst ยืนยันผลกระทบต่อบริการแล้ว ระบบเสนอได้สูงสุดระดับ Medium',
          'High / Critical counts only Tickets whose service impact an Analyst has confirmed; the system proposes Medium at most'),
        T('ผล True Positive / False Positive ตัดสินจากกฎของระบบตามชื่อเหตุการณ์ และใช้ผลที่ Analyst แก้ไข (Override) แทนเมื่อมี',
          'True Positive / False Positive is decided by system rules on the event name; an Analyst override replaces it when present'),
        T(`Ticket ที่ติดธงรอตรวจสอบ (${d.needReview} Ticket) อาจทำให้ตัวเลขเปลี่ยนแปลงหลัง Analyst ยืนยัน`,
          `Tickets flagged for review (${d.needReview}) may change these figures after Analyst confirmation`),
        T('IP ภายนอกและประเทศต้นทางนับจาก IP สาธารณะในช่อง Source IP ที่ vendor ให้มา ระบบยังยืนยันไม่ได้ว่าทุก IP เป็นผู้โจมตีจริง ประเทศมาจากผล Threat Intel ตอนวิเคราะห์ Ticket',
          'External IPs and source countries come from public IPs in the vendor-provided Source IP field; the system cannot confirm every IP is a real attacker. Countries come from the Threat Intel result at analysis time')
    ]);

    const html = rpCover({
            kicker: T('รายงานภายในฝ่ายความปลอดภัยไซเบอร์', 'Internal Cybersecurity Report'),
            titleTh: 'รายงานสรุปการตรวจสอบเหตุการณ์ความปลอดภัย',
            titleEn: 'Internal SOC Incident Validation Report',
            period, docNo, scope: T(`Incident จาก vendor ที่ผ่านการตรวจสอบทั้งหมด ${fmtNum(d.total)} Ticket`, `All validated vendor incidents: ${fmtNum(d.total)} Tickets`)
        })
        + rpSection(1, 'บทสรุป', 'Summary', summaryHtml)
        + rpSection(2, 'ตัวชี้วัดหลัก', 'Key Metrics', kpis + sevTable)
        + rpSection(3, 'แนวโน้มและสัดส่วน', 'Trend & Distribution', charts)
        + rpSection(4, 'เทคนิคการโจมตีที่พบ', 'MITRE ATT&CK', mitre)
        + rpSection(5, 'เป้าหมายและแหล่งที่มาที่พบบ่อย', 'Top Targets & Sources', assets + sources)
        + rpSection(6, 'ข้อเสนอแนะ', 'Recommendations', cardsHtml + cardsNote)
        + rpSection(7, 'หมายเหตุและขอบเขตข้อมูล', 'Notes & Scope', notesHtml);
    return {
        html, footer: rpFooter(docNo),
        title: `DTGO_SOC_Internal_Report_${d.start || 'all'}_${d.end || rpToday()}`,
        header: T(`รายงานสรุปการตรวจสอบเหตุการณ์ความปลอดภัย · ${period}`, `Internal SOC Incident Validation Report · ${period}`)
    };
}

// ---------- รายงาน Executive (Tab Executive) ----------
function rpExportExecutive() {
    rpRun((printing) => {
        execForceValues = printing;   // PDF แสดงตัวเลขบนกราฟเสมอ (บนกระดาษเลื่อนเมาส์ดูไม่ได้)
        execRedrawCharts();
    }, rpBuildExecutive);
}

// สถานะรวมของเหตุการณ์ เป็นข้อความสีแบบป้ายสถานะในหน้าเว็บ (หลักเดียวกับ execEventStatusHtml)
function rpEventStatus(g) {
    if (g.st.closed === g.count) return rpTone(RP_STATUS_TONE.closed, T('ปิดแล้ว', 'Closed'), true);
    if (g.st.pending === g.count) return rpTone(RP_STATUS_TONE.pending, T('รอดำเนินการ', 'Pending'), true);
    const done = `${fmtNum(g.st.closed)}/${fmtNum(g.count)}`;
    return rpTone(RP_STATUS_TONE.in_progress, g.st.closed > 0 ? T(`กำลังดำเนินการ (ปิดแล้ว ${done})`, `In Progress (closed ${done})`) : T('กำลังดำเนินการ', 'In Progress'), true);
}

// ข้อความ "x จาก y Ticket" ตามภาษาที่เลือก
function rpOfTickets(a, b) {
    return T(`${fmtNum(a)} จาก ${fmtNum(b)} Ticket`, `${fmtNum(a)} of ${fmtNum(b)} Tickets`);
}

// ประกอบเนื้อหารายงาน Executive ของเดือนที่แสดงอยู่ (นับตาม Vendor Severity เหมือนหน้าเว็บ)
// หัวข้อย่อยในหัวข้อ 4 ของรายงาน Executive: เทคนิคการโจมตีที่พบ (MITRE ATT&CK) เป็นตาราง (พิมพ์ภาษาไทยชัด ไม่ต้องแปลงเป็นรูป)
// m = execMitreStats (execcharts.js) แถวเรียงตามขั้นของการโจมตี ชื่อ tactic แสดงเฉพาะแถวแรกของกลุ่ม
function rpMitreSection(m) {
    const cols = [{ th: T('ขั้นของการโจมตี (Tactic)', 'Tactic'), w: '26%' }, { th: T('เทคนิค (Technique)', 'Technique'), w: '48%' },
        { th: T('จำนวน', 'Tickets'), w: '13%', num: true }, { th: 'TP', w: '13%', num: true, tone: RP_SEV_TONE.critical }];
    const rows = [];
    m.columns.filter(c => c.techniques.length).forEach(c => c.techniques.forEach((x, i) =>
        rows.push([i === 0 ? c.tactic : '', `${x.code} ${x.name}`.trim(), fmtNum(x.count), x.tp ? fmtNum(x.tp) : '—'])));
    const missing = m.columns.filter(c => !c.techniques.length && EXEC_MITRE_TACTICS.includes(c.tactic)).map(c => c.tactic).join(', ');
    const notes = [missing ? T(`ไม่พบเหตุการณ์ในขั้น: ${missing}`, `No events in: ${missing}`) : '',
        m.unknown ? T(`ไม่ทราบรหัส (N/A) ${fmtNum(m.unknown)} Ticket ไม่นับในตาราง`, `Unknown technique (N/A): ${fmtNum(m.unknown)} Tickets, not counted in the table`) : '',
        T('รหัสมาจากช่อง MITRE ของ vendor หรือตารางชื่อ policy ของระบบ · TP = True Positive (ภัยคุกคามจริง)',
          'Codes come from the vendor MITRE field or the system policy-name table · TP = True Positive (real threat)')].filter(Boolean);
    return `<div class="rp-sub">${T('เทคนิคการโจมตีที่พบ (MITRE ATT&amp;CK)', 'Attack Techniques Observed (MITRE ATT&amp;CK)')}</div>`
        + rpTable(cols, rows, T('ไม่มี Ticket ที่มีรหัส MITRE ในเดือนนี้', 'No Tickets with a MITRE code this month'))
        + `<div class="rp-muted" style="margin-top:1.5mm">${notes.map(escapeHtml).join('<br>')}</div>`;
}

function rpBuildExecutive() {
    const st = execChartState;
    if (!st || !document.getElementById('execChartsView')) return { error: T('ยังไม่มีข้อมูลของเดือนที่เลือก จึงยังสร้างรายงานไม่ได้', 'No data for the selected month yet, so the report cannot be built.') };
    const ym = st.ym;
    const prevYm = execShiftMonth(ym, -1);
    const items = st.items;
    const prevItems = execAllItems.filter(it => execMonthOf(it) === prevYm);
    const cur = execCountByBucket(items);
    const prev = execCountByBucket(prevItems);
    const closed = execClosedStats(items);
    const needReview = items.filter(it => it.needs_review).length;
    const reviewedDone = items.filter(it => !it.needs_review && it.reviewed_by).length;   // ตรงกับการ์ดใน execcharts.js
    const reviewTotal = needReview + reviewedDone;
    const verdictOf = it => it.override_verdict || it.verdict;
    const tp = items.filter(it => verdictOf(it) === 'True Positive').length;
    const fp = items.filter(it => verdictOf(it) === 'False Positive').length;
    const severe = cur.critical + cur.high;
    const unknownSev = items.length - closed.counted;
    const [y, m] = ym.split('-').map(Number);
    const monthName = rpThaiMonth(ym);
    const period = `1 - ${new Date(y, m, 0).getDate()} ${monthName}`;
    const docNo = `SOC-EXE-${ym.replace('-', '')}`;
    const sevName = s => T(`${s.label} (${s.th})`, s.label);   // ภาษาอังกฤษไม่ต้องมีคำไทยกำกับ

    // 1. บทสรุปผู้บริหาร: ประโยคสรุปอัตโนมัติ + "ผลเดือน" ที่ Analyst พิมพ์ไว้ (ภาษาอังกฤษใช้ช่อง EN ถ้ามี ไม่มี = ไทย)
    const nTotal = fmtNum(items.length), delta = rpDelta(items.length, prevItems.length), nSevere = fmtNum(severe);
    const nClosed = fmtNum(closed.closed), nCounted = fmtNum(closed.counted), nReview = fmtNum(needReview);
    const overview = T(`เดือน${monthName} มี Ticket ทั้งหมด ${nTotal} รายการ (${delta}) เป็นระดับ Critical + High ${nSevere} รายการ ปิดงานแล้ว ${closed.text}% (${nClosed} จาก ${nCounted} Ticket) และรอ Analyst ตรวจสอบ ${nReview} Ticket`,
        `In ${monthName} there were ${nTotal} Tickets (${delta}), of which ${nSevere} were Critical + High. ${closed.text}% have been closed (${nClosed} of ${nCounted} Tickets) and ${nReview} Tickets await Analyst review.`);
    const notesTxt = execNotes ? execNotesText(execNotes) : { highlights: '', keynote: '' };
    const hl = String(notesTxt.highlights || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const keynote = String(notesTxt.keynote || '').trim();
    const notesBlock = (hl.length || keynote)
        ? `<div class="rp-sub">${T('ผลการดำเนินงานประจำเดือน (Monthly Highlights)', 'Monthly Highlights')}</div>`
          + (hl.length ? rpNotes(hl) : '')
          + (keynote ? `<div class="rp-card" style="margin-top:3mm"><div class="rp-card-title">${T('ประเด็นสำคัญ (Keynote)', 'Keynote')}</div><div style="white-space:pre-wrap">${escapeHtml(keynote)}</div></div>` : '')
        : '';
    const kpis = rpKpis([
        { label: T('Ticket ทั้งหมด (Total)', 'Total Tickets'), value: fmtNum(items.length), sub: rpDelta(items.length, prevItems.length), tone: 'neutral' },
        { label: 'Critical + High', value: fmtNum(severe), sub: `Critical ${fmtNum(cur.critical)} · High ${fmtNum(cur.high)} · ${rpDelta(severe, prev.critical + prev.high)}`, tone: 'orange' },
        { label: T('ปิดงานแล้ว (Closed)', 'Closed'), value: `${closed.text}%`, sub: rpOfTickets(closed.closed, closed.counted), tone: 'purple' },
        { label: T('ภัยคุกคามจริง (True Positive)', 'True Positive'), value: rpPct(tp, items.length), sub: rpOfTickets(tp, items.length), tone: 'red' },
        { label: T('แจ้งเตือนผิดพลาด (False Positive)', 'False Positive'), value: rpPct(fp, items.length), sub: rpOfTickets(fp, items.length), tone: 'green' },
        { label: T('รอ Analyst ตรวจสอบ', 'Pending Analyst Review'), value: fmtNum(needReview), tone: 'yellow',
          sub: T(`ตรวจแล้ว ${fmtNum(reviewedDone)} จาก ${fmtNum(reviewTotal)} Ticket ที่ติดธง`, `Reviewed ${fmtNum(reviewedDone)} of ${fmtNum(reviewTotal)} flagged Tickets`) }
    ]);
    const summary = `<p style="margin:0 0 4mm">${escapeHtml(overview)}</p>${kpis}${notesBlock}`;

    // 2. ภาพรวมตามระดับความรุนแรง
    const sevRows = EXEC_SEVERITIES.map(s => {
        const n = cur[s.key], p = prev[s.key];
        const diff = n - p;
        const diffText = diff === 0 ? '0' : `${diff > 0 ? '+' : ''}${fmtNum(diff)}`;
        return [rpSevCell(s.key, sevName(s)), rpTone(RP_SEV_TONE[s.key], fmtNum(n), true), rpPct(n, closed.counted), fmtNum(p),
            diff > 0 ? rpTone('red', diffText) : (diff < 0 ? rpTone('green', diffText) : diffText)];   // เพิ่มขึ้น = แดง ลดลง = เขียว (เหมือนการ์ดเทียบเดือนก่อน)
    });
    const sevHtml = `<div class="rp-avoid">${rpTable([{ th: T('ระดับ (Vendor Severity)', 'Severity (Vendor)'), w: '32%' }, { th: T('เดือนนี้', 'This Month'), w: '15%', num: true }, { th: T('สัดส่วน', 'Share'), w: '16%', num: true },
        { th: execMonthShort(prevYm), w: '18%', num: true }, { th: T('เปลี่ยนแปลง', 'Change'), w: '19%', num: true }], sevRows)}</div>`
        + (unknownSev > 0 ? `<div class="rp-muted" style="margin-top:1mm">${escapeHtml(T(`มี ${unknownSev} Ticket ที่ไม่ระบุระดับความรุนแรง (ไม่นับในตารางและกราฟ)`, `${unknownSev} Tickets have no severity (not counted in the table or charts)`))}</div>` : '')
        + `<div style="margin-top:4mm"></div>`
        + rpFigure(rpChartImage(execChartInstances.execChartSeverity, 'donut'), T('ภาพที่ 1 สัดส่วน Ticket ตามระดับความรุนแรง', 'Figure 1 Tickets by Severity'), true)
        + rpFigure(rpChartImage(execChartInstances.execChartDaily), T(`ภาพที่ 2 จำนวน Ticket รายวัน เดือน${monthName}`, `Figure 2 Daily Tickets, ${monthName}`));

    // 3. แนวโน้มและการจัดการ
    const span = st.history.length;
    // Vendor SLA (Response) ตัวเลขชุดเดียวกับการ์ด/ตารางในหน้าเว็บ (execVendorSlaStats ใน execcharts.js)
    const sla = execVendorSlaStats(items);
    const slaPrev = execVendorSlaStats(prevItems);
    const slaTone = sla.pct === null ? 'slate' : (sla.pct >= EXEC_VENDOR_SLA_TARGET ? 'green' : 'red');
    const slaPrevText = slaPrev.pct === null ? '' : T(` · เดือนก่อน ${slaPrev.pct}%`, ` · Previous month ${slaPrev.pct}%`);
    const slaKpis = rpKpis([
        { label: T('Vendor แจ้งทัน SLA', 'Vendor Notified Within SLA'), value: sla.pct === null ? '—' : `${sla.pct}%`, tone: slaTone,
          sub: T(`เป้าหมาย ≥ ${EXEC_VENDOR_SLA_TARGET}%`, `Target ≥ ${EXEC_VENDOR_SLA_TARGET}%`) + slaPrevText },
        { label: T('เวลาแจ้งปกติ', 'Typical Notify Time'), value: sla.median === null ? '—' : vendorMinutesText(sla.median), tone: 'sky', sub: T('ตั้งแต่ vendor ตรวจพบ ถึงส่งเมล', 'From vendor detection to email') },
        { label: T('เกิน SLA', 'SLA Breached'), value: fmtNum(sla.breached), tone: sla.breached ? 'red' : 'neutral',
          sub: T(`มีข้อมูล ${fmtNum(sla.withData)} จาก ${fmtNum(sla.total)} Ticket`, `Data for ${fmtNum(sla.withData)} of ${fmtNum(sla.total)} Tickets`) }
    ]);
    const dashTxt = '—';
    const slaRows = sla.bySev.map(r => [
        rpSevCell(r.key.toLowerCase(), `${r.key} (${r.priority})`), `≤ ${vendorMinutesText(r.target)}`,
        r.n ? fmtNum(r.n) : dashTxt,
        r.pct === null ? dashTxt : rpTone(r.pct >= EXEC_VENDOR_SLA_TARGET ? 'green' : 'red', `${r.pct}%`, true),
        r.n ? (r.breached ? rpTone('red', fmtNum(r.breached), true) : '0') : dashTxt,
        r.median === null ? dashTxt : vendorMinutesText(r.median),
        r.max === null ? dashTxt : vendorMinutesText(r.max)
    ]);
    const slaHtml = `<div class="rp-avoid"><div class="rp-sub">${T('การแจ้งเตือนของ vendor เทียบ SLA ตามสัญญา (Vendor SLA · Response)', 'Vendor Notification vs Contract SLA (Response)')}</div>${slaKpis}`
        + rpTable([{ th: T('ระดับความรุนแรง', 'Severity'), w: '17%' }, { th: T('ต้องแจ้งภายใน', 'Notify Within'), w: '13%' }, { th: T('จำนวน Ticket', 'Tickets'), w: '11%', num: true }, { th: T('% แจ้งทันกำหนด', '% On Time'), w: '14%', num: true },
            { th: T('แจ้งช้าเกินกำหนด (Ticket)', 'Late (Tickets)'), w: '15%', num: true }, { th: T('เวลาแจ้งปกติ', 'Typical Notify Time'), w: '14%', num: true }, { th: T('Ticket ที่แจ้งช้าที่สุด', 'Slowest Ticket'), w: '16%', num: true }], slaRows)
        + `<div class="rp-muted">${T('เวลาแจ้งปกติ = ค่ากลาง (ครึ่งหนึ่งของ Ticket แจ้งเร็วกว่านี้) ไม่เพี้ยนเพราะ Ticket ที่ช้าผิดปกติ', 'Typical notify time = median (half of the Tickets were notified faster); not skewed by unusually slow Tickets')}</div>`
        + '</div>';
    const trendHtml = rpFigure(rpChartImage(execChartInstances.execChartHistory), T(`ภาพที่ 3 จำนวน Ticket รายเดือนแยกตามระดับ (${span} เดือน)`, `Figure 3 Monthly Tickets by Severity (${span} months)`))
        + rpFigure(rpChartImage(execChartInstances.execChartStatus), T(`ภาพที่ 4 สถานะการจัดการ Ticket รายเดือน (${span} เดือน) เป็นสถานะปัจจุบันของ Ticket ในแต่ละเดือน`, `Figure 4 Monthly Ticket Handling Status (${span} months), showing the current status of each Ticket`))
        + slaHtml;

    // 4. Top 5
    const sevCols = [{ th: T('ลำดับ', 'Rank'), w: '10%', num: true }, { th: T('ชื่อ', 'Name'), w: '42%' }, { th: T('รวม', 'Total'), w: '12%', num: true },
        { th: 'Crit.', w: '9%', num: true, tone: 'red' }, { th: 'High', w: '9%', num: true, tone: 'orange' }, { th: 'Med.', w: '9%', num: true, tone: 'yellow' }, { th: 'Low', w: '9%', num: true, tone: 'green' }];
    const sevGroupRows = g => g.rows.map((r, i) => [String(i + 1), rpTone('sky', r.name), { html: `<b>${fmtNum(r.total)}</b>` }, fmtNum(r.sev.critical), fmtNum(r.sev.high), fmtNum(r.sev.medium), fmtNum(r.sev.low)]);
    const users = execGroupBySeverity(st.buckets, it => execAssetName(it.account_name || it.username));
    const hosts = execGroupBySeverity(st.buckets, it => execAssetName(it.hostname));
    const sysMissing = st.systems.missing ? T(` · ไม่ระบุระบบ ${st.systems.missing} Ticket`, ` · No log source: ${st.systems.missing} Tickets`) : '';
    const topHtml = rpFigure(rpChartImage(execChartInstances.execChartEvents), T(`ภาพที่ 5 Top ${EXEC_TOP_N} เหตุการณ์ที่พบบ่อย แยกตามระดับ`, `Figure 5 Top ${EXEC_TOP_N} Events by Severity`))
        + rpFigure(rpChartImage(execChartInstances.execChartSystems), T(`ภาพที่ 6 Top ${EXEC_TOP_N} ระบบต้นทาง (Log Source)`, `Figure 6 Top ${EXEC_TOP_N} Log Sources`) + sysMissing)
        + `<div class="rp-avoid"><div class="rp-sub">${T(`บัญชีผู้ใช้ที่เกี่ยวข้องบ่อย (Top ${EXEC_TOP_N} Users)`, `Top ${EXEC_TOP_N} Users`)}</div>${rpTable(sevCols, sevGroupRows(users), T('ไม่มีข้อมูล User', 'No user data'))}</div>`
        + `<div class="rp-avoid"><div class="rp-sub">${T(`เครื่องที่เกี่ยวข้องบ่อย (Top ${EXEC_TOP_N} Hosts)`, `Top ${EXEC_TOP_N} Hosts`)}</div>${rpTable(sevCols, sevGroupRows(hosts), T('ไม่มีข้อมูล Host', 'No host data'))}</div>`
        + rpMitreSection(st.mitre || execMitreStats(items));

    // 5. รายละเอียดเหตุการณ์ตามระดับ (ตารางเดียวกับส่วนรายละเอียดในหน้าเว็บ)
    const evCols = [{ th: T('เหตุการณ์', 'Event'), w: '30%' }, { th: T('จำนวน', 'Tickets'), w: '10%', num: true }, { th: T('ระบบ', 'System'), w: '15%' },
        { th: T('เครื่อง', 'Host'), w: '17%' }, { th: T('ทีม', 'Team'), w: '12%' }, { th: T('สถานะ', 'Status'), w: '16%' }];
    const detailHtml = EXEC_SEVERITIES.filter(s => st.buckets[s.key].length > 0).map(s => {
        const events = execTopEvents(st.buckets[s.key]);
        const rest = events.slice(EXEC_TOP_N);
        const stc = execStatusCounts(st.buckets[s.key]);
        const rows = events.slice(0, EXEC_TOP_N).map(g => [g.name, fmtNum(g.count), execSystemText(g), execHostText(g), execTeamText(g), rpEventStatus(g)]);
        const nBucket = fmtNum(st.buckets[s.key].length);
        const restN = fmtNum(rest.length), restT = fmtNum(rest.reduce((a, g) => a + g.count, 0));
        return `<div class="rp-sub">${rpSevCell(s.key, T(`ระดับ ${s.label} (${s.th})`, s.label)).html}: ${T(`${nBucket} Ticket`, `${nBucket} Tickets`)}</div>`
            + `<div class="rp-muted" style="margin-bottom:1.5mm">${rpTone(RP_STATUS_TONE.closed, `${T('ปิดแล้ว', 'Closed')} ${fmtNum(stc.closed)}`).html} · ${rpTone(RP_STATUS_TONE.in_progress, `${T('กำลังดำเนินการ', 'In Progress')} ${fmtNum(stc.in_progress)}`).html} · ${rpTone(RP_STATUS_TONE.pending, `${T('รอดำเนินการ', 'Pending')} ${fmtNum(stc.pending)}`).html}</div>`
            + rpTable(evCols, rows)
            + (rest.length ? `<div class="rp-muted" style="margin-top:1.5mm">${T(`และอีก ${restN} เหตุการณ์ (รวม ${restT} Ticket)`, `and ${restN} more events (${restT} Tickets)`)}</div>` : '');
    }).join('') || `<div class="rp-muted">${T('ไม่มี Incident ที่ระบุระดับความรุนแรงในเดือนนี้', 'No incidents with a severity this month')}</div>`;

    // 6. คำอธิบายเหตุการณ์ (ภาษาอังกฤษใช้ description_en ถ้ามี ไม่มี = ไทย)
    let inferred = 0;
    const glossRows = execGlossaryNames.map(name => {
        const item = execPolicyDesc ? execPolicyDesc[execPolicyKey(name)] : null;
        if (item && item.source === 'inferred') inferred++;
        const tag = item && item.source === 'inferred' ? `<span class="rp-tag">${T('คาดการณ์', 'Inferred')}</span>` : '';
        return [name, { html: (item ? escapeHtml(T(item.description, item.description_en || item.description)) : `<span class="rp-muted">${T('ยังไม่มีคำอธิบาย', 'No description yet')}</span>`) + tag }];
    });
    const glossHtml = rpTable([{ th: T('เหตุการณ์', 'Event'), w: '34%' }, { th: T('คืออะไร', 'Description'), w: '66%' }], glossRows, T('ไม่มีเหตุการณ์ในเดือนนี้', 'No events this month'));

    // 7. หมายเหตุ
    const noteLines = [
        T('รายงานผู้บริหารนับตามระดับความรุนแรงที่ vendor ประเมิน (Vendor Severity)', 'This executive report counts Tickets by the severity assessed by the vendor (Vendor Severity)'),
        T('สถานะของเดือนก่อนหน้าในกราฟเปรียบเทียบเป็นสถานะปัจจุบันของ Ticket ไม่ใช่สถานะ ณ สิ้นเดือนนั้น', 'Statuses for earlier months in the comparison charts are the current status of each Ticket, not the status at that month end'),
        T(`Ticket ที่รอ Analyst ตรวจสอบ (${needReview} Ticket) อาจทำให้ตัวเลขเปลี่ยนแปลงหลังยืนยัน`, `Tickets awaiting Analyst review (${needReview}) may change these figures once confirmed`)
    ];
    if (unknownSev > 0) noteLines.push(T(`มี ${unknownSev} Ticket ที่ไม่ระบุระดับความรุนแรง จึงไม่นับในตารางและกราฟตามระดับ`, `${unknownSev} Tickets have no severity and are not counted in the severity tables and charts`));
    noteLines.push(T(`Vendor SLA คือเวลาตั้งแต่ vendor ตรวจพบถึงส่งเมลแจ้ง เทียบ Response ตามสัญญา vendor (คนละชุดกับ SLA ตามระเบียบบริษัท) คิดเฉพาะ Ticket ที่มีข้อมูลเวลาแจ้ง (${fmtNum(sla.withData)} จาก ${fmtNum(sla.total)} Ticket)`,
        `Vendor SLA is the time from vendor detection to the notification email, compared with the Response target in the vendor contract (separate from the company policy SLA). Only Tickets with a notification time are counted (${fmtNum(sla.withData)} of ${fmtNum(sla.total)} Tickets)`));
    if (inferred > 0) noteLines.push(T(`คำอธิบายที่มีป้าย "คาดการณ์" (${inferred} รายการ) ไม่มีใน Rule Set ของ vendor อธิบายจากชื่อกฎ ยังไม่ได้รับการยืนยัน`,
        `Descriptions tagged "Inferred" (${inferred}) are not in the vendor Rule Set; they are derived from the rule name and not yet confirmed`));

    const html = rpCover({
            kicker: T('รายงานประจำเดือนสำหรับผู้บริหาร', 'Monthly Report for Executives'),
            titleTh: 'รายงานสรุปสถานการณ์ความปลอดภัยไซเบอร์',
            titleEn: 'Monthly Cybersecurity Executive Report',
            period, docNo, scope: T(`Incident จาก vendor ประจำเดือน${monthName} ทั้งหมด ${fmtNum(items.length)} Ticket`, `All vendor incidents for ${monthName}: ${fmtNum(items.length)} Tickets`)
        })
        + rpSection(1, 'บทสรุปผู้บริหาร', 'Executive Summary', summary)
        + rpSection(2, 'ภาพรวมตามระดับความรุนแรง', 'Severity Overview', sevHtml)
        + rpSection(3, 'แนวโน้มและการจัดการ', 'Trends & Handling', trendHtml)
        + rpSection(4, `${EXEC_TOP_N} อันดับแรก`, `Top ${EXEC_TOP_N} Overview`, topHtml)
        + rpSection(5, 'รายละเอียดเหตุการณ์ตามระดับ', 'Severity Breakdown', detailHtml)
        + rpSection(6, 'คำอธิบายเหตุการณ์', 'Event Glossary', glossHtml)
        + rpSection(7, 'หมายเหตุและขอบเขตข้อมูล', 'Notes & Scope', rpNotes(noteLines));
    return {
        html, footer: rpFooter(docNo),
        title: `DTGO_SOC_Executive_Report_${ym}`,
        header: T(`รายงานสรุปสถานการณ์ความปลอดภัยไซเบอร์ · ${monthName}`, `Monthly Cybersecurity Executive Report · ${monthName}`)
    };
}
