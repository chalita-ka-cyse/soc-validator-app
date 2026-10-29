// =========================================================
// 🛰️ IP CHECK MODULE (js/ipcheck.js) - Tab 5
// วาง IP หรืออัปโหลดไฟล์ (CSV / JSON / TXT) แล้วตรวจ AbuseIPDB ผ่าน backend (/api/v1/ip-check)
// ย้ายมาจากสคริปต์ "check ip.py" key อยู่ฝั่งเซิร์ฟเวอร์ (.env) ไม่ส่งมาที่หน้าเว็บ
// =========================================================

let ipResults = [];       // ผลล่าสุดจาก backend
let ipMeta = null;        // ข้อมูลสรุปของครั้งล่าสุด (invalid, remaining_quota, ...)

const IP_CONFIRM_OVER = 100;   // ตรวจเกินจำนวนนี้ให้ยืนยันก่อน (เปลืองโควตา 1,000 ครั้ง/วัน)
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_RE = /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g;

// ---------- อ่าน IP จากข้อความ / ไฟล์ ----------
function ipExtractFromPlainText(text) {
    return [...(String(text).match(IPV4_RE) || []), ...(String(text).match(IPV6_RE) || [])];
}

// CSV แบบง่าย (รองรับเครื่องหมายคำพูด) คืน array ของแถว
function ipParseCsv(text) {
    const rows = [];
    let row = [], cell = '', inQuotes = false;
    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (inQuotes) {
            if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
            else if (ch === '"') inQuotes = false;
            else cell += ch;
        } else if (ch === '"') inQuotes = true;
        else if (ch === ',') { row.push(cell); cell = ''; }
        else if (ch === '\n' || ch === '\r') {
            if (ch === '\r' && text[i + 1] === '\n') i++;
            row.push(cell); cell = '';
            if (row.some(c => c !== '')) rows.push(row);
            row = [];
        } else cell += ch;
    }
    row.push(cell);
    if (row.some(c => c !== '')) rows.push(row);
    return rows;
}

// เดินในโครงสร้าง JSON เก็บค่าที่อยู่ใต้คีย์ ip_address ทั้งหมด
function ipCollectJsonIps(node, out) {
    if (Array.isArray(node)) node.forEach(n => ipCollectJsonIps(n, out));
    else if (node && typeof node === 'object') {
        Object.entries(node).forEach(([k, v]) => {
            if (/^ip_?address$/i.test(k) && typeof v === 'string') out.push(v);
            else ipCollectJsonIps(v, out);
        });
    }
}

// ถ้าไฟล์มีคอลัมน์/คีย์ ipAddress ใช้เฉพาะค่านั้น (เหมือนสคริปต์เดิม) ไม่มีก็ดึงทุก IP ที่พบในข้อความ
function ipExtractFromFile(name, text) {
    const lower = name.toLowerCase();
    if (lower.endsWith('.json')) {
        try {
            const found = [];
            ipCollectJsonIps(JSON.parse(text), found);
            if (found.length) return { ips: found, how: 'คีย์ ipAddress' };
        } catch (e) { /* ไม่ใช่ JSON ที่อ่านได้ ใช้วิธีดึงจากข้อความ */ }
    } else if (lower.endsWith('.csv')) {
        const rows = ipParseCsv(text);
        const col = rows.length ? rows[0].findIndex(h => /^ip_?address$/i.test(h.trim())) : -1;
        if (col >= 0) return { ips: rows.slice(1).map(r => (r[col] || '').trim()).filter(Boolean), how: 'คอลัมน์ ipAddress' };
    }
    return { ips: ipExtractFromPlainText(text), how: 'ค้นหารูปแบบ IP ในไฟล์' };
}

// อ่านไฟล์ที่ผู้ใช้เลือก (txt/csv/json) แล้วดึงรายการ IP ใส่ช่อง
function ipHandleFile(event) {
    const file = event.target.files && event.target.files[0];
    const msg = document.getElementById('ipFileMsg');
    if (!file) return;
    if (file.size > 20 * 1024 * 1024) { msg.textContent = 'ไฟล์ใหญ่เกิน 20 MB'; return; }
    const reader = new FileReader();
    reader.onload = () => {
        const { ips, how } = ipExtractFromFile(file.name, String(reader.result));
        const unique = [...new Set(ips)];
        const box = document.getElementById('ipInput');
        box.value = (box.value.trim() ? box.value.trim() + '\n' : '') + unique.join('\n');
        msg.textContent = `จากไฟล์ ${file.name}: พบ ${unique.length} IP (ไม่ซ้ำ) โดยใช้ ${how}`;
        ipUpdateCount();
    };
    reader.onerror = () => { msg.textContent = 'อ่านไฟล์ไม่สำเร็จ'; };
    reader.readAsText(file);
    event.target.value = '';   // เลือกไฟล์เดิมซ้ำได้
}

// แปลงข้อความหลายบรรทัดเป็นรายการ IP
function ipTextToList() {
    const text = document.getElementById('ipInput').value;
    // ข้อความที่พิมพ์เองอาจไม่ใช่รูปแบบ IP ล้วน: ดึงทุกรูปแบบ IP ที่พบ ถ้าไม่พบเลยค่อยส่งทีละบรรทัดให้ backend รายงานว่าไม่ถูกต้อง
    const found = ipExtractFromPlainText(text);
    const list = found.length ? found : text.split(/[\s,;]+/).filter(Boolean);
    return [...new Set(list)];
}

// อัปเดตตัวนับจำนวน IP ในช่องกรอก
function ipUpdateCount() {
    const el = document.getElementById('ipCountHint');
    if (el) el.textContent = `จะตรวจ ${ipTextToList().length} IP (ไม่ซ้ำ)`;
}

// ---------- เรียกตรวจ ----------
async function ipRun() {
    const msg = document.getElementById('ipCheckMsg');
    const list = ipTextToList();
    if (!list.length) { msg.className = 'text-xs font-mono text-amber-300'; msg.textContent = 'กรุณาวาง IP หรือเลือกไฟล์ก่อน'; return; }
    if (list.length > IP_CONFIRM_OVER && !confirm(`จะตรวจ ${list.length} IP (AbuseIPDB แบบฟรีตรวจได้ 1,000 ครั้ง/วัน) ยืนยัน?`)) return;

    const btn = document.getElementById('ipCheckBtn');
    btn.disabled = true;
    msg.className = 'text-xs font-mono text-slate-400';
    msg.textContent = `กำลังตรวจ ${list.length} IP ...`;
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/ip-check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ips: list, max_age_days: parseInt(document.getElementById('ipDaysSelect').value, 10) })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        ipResults = data.results || [];
        ipMeta = data;
        msg.textContent = '';
        ipRenderResults();
    } catch (e) {
        msg.className = 'text-xs font-mono text-red-400';
        msg.textContent = `ตรวจไม่สำเร็จ: ${e.message}`;
    } finally {
        btn.disabled = false;
    }
}

// ล้างช่องกรอกและผลลัพธ์
function ipClear() {
    ipResults = []; ipMeta = null;
    document.getElementById('ipInput').value = '';
    document.getElementById('ipFileMsg').textContent = '';
    document.getElementById('ipCheckMsg').textContent = '';
    document.getElementById('ipResultBox').classList.add('hidden');
    ipUpdateCount();
}

// ---------- แสดงผล ----------
function ipScoreClass(score) {
    return score >= 75 ? 'text-red-400' : score >= 25 ? 'text-amber-400' : 'text-emerald-400';
}

// แถวผลลัพธ์ที่ผ่านเกณฑ์คะแนนขั้นต่ำ เรียงคะแนนสูงไปต่ำ
function ipVisibleRows() {
    const min = parseInt(document.getElementById('ipMinScore').value, 10) || 0;
    return ipResults
        .filter(r => min <= 0 || (r.score !== null && r.score >= min))
        .sort((a, b) => (b.score ?? -1) - (a.score ?? -1));   // Score สูงอยู่บน ที่ไม่มีค่าอยู่ล่างสุด
}

// วางผลสรุปจำนวน IP ตามระดับคะแนน (สูง/กลาง/ต่ำ) แล้ววาดตาราง
function ipRenderResults() {
    document.getElementById('ipResultBox').classList.remove('hidden');
    const ok = ipResults.filter(r => r.status === 'ok');
    const high = ok.filter(r => r.score >= 75).length;
    const mid = ok.filter(r => r.score >= 25 && r.score < 75).length;
    const low = ok.filter(r => r.score < 25).length;
    const priv = ipResults.filter(r => r.status === 'private').length;
    const bad = ipResults.filter(r => r.status === 'error' || r.status === 'rate_limited').length;
    const chip = (n, label, cls) => `<div class="cyber-panel rounded-lg px-3 py-2 border border-slate-700"><span class="text-xl font-bold ${cls}">${n}</span> <span class="text-xs text-slate-300">${label}</span></div>`;

    document.getElementById('ipSummary').innerHTML =
        chip(ipResults.length, 'IP ทั้งหมด', 'text-sky-300')
        + chip(high, 'Score ≥ 75', 'text-red-400')
        + chip(mid, 'Score 25–74', 'text-amber-400')
        + chip(low, 'Score < 25', 'text-emerald-400')
        + chip(priv, 'IP ภายใน (ข้าม)', 'text-slate-300')
        + chip(bad, 'ตรวจไม่สำเร็จ', bad ? 'text-red-400' : 'text-slate-300');

    const notes = [];
    if (ipMeta && ipMeta.remaining_quota !== null && ipMeta.remaining_quota !== undefined) notes.push(`โควตา AbuseIPDB ที่เหลือวันนี้: ${ipMeta.remaining_quota} ครั้ง`);
    if (ipMeta && ipMeta.invalid && ipMeta.invalid.length) notes.push(`ข้อความที่ไม่ใช่ IP (ไม่ได้ตรวจ ${ipMeta.invalid.length}): ${ipMeta.invalid.slice(0, 5).join(', ')}${ipMeta.invalid.length > 5 ? ' ...' : ''}`);
    if (ipMeta && ipMeta.rate_limited) notes.push('โควตา/ความถี่ของ AbuseIPDB ถูกจำกัด IP ที่เหลือไม่ได้ตรวจ ลองใหม่ภายหลัง');
    document.getElementById('ipNotes').innerHTML = notes.map(n => `<div>${escapeHtml(n)}</div>`).join('');

    ipRenderTable();
}

// วาดตารางผลตรวจ IP
function ipRenderTable() {
    const rows = ipVisibleRows();
    const body = document.getElementById('ipTableBody');
    document.getElementById('ipShownCount').textContent = `แสดง ${rows.length} จาก ${ipResults.length} IP`;
    if (!rows.length) {
        body.innerHTML = '<tr><td colspan="9" class="p-4 text-center text-slate-500">ไม่มีรายการตามเงื่อนไข</td></tr>';
        return;
    }
    body.innerHTML = rows.map(r => {
        if (r.status !== 'ok') {
            const cls = r.status === 'private' ? 'text-slate-500' : 'text-red-400';
            return `<tr class="border-b border-slate-800/60"><td class="p-2.5 text-sky-300">${escapeHtml(r.ip)}</td>
                <td class="p-2.5 ${cls}" colspan="8">${escapeHtml(r.note || r.status)}</td></tr>`;
        }
        const wl = r.is_whitelisted ? ' <span class="text-[10px] text-emerald-300 border border-emerald-800/60 rounded px-1">whitelisted</span>' : '';
        return `<tr class="border-b border-slate-800/60 align-top">
            <td class="p-2.5 text-sky-300 whitespace-nowrap">${escapeHtml(r.ip)}${wl}</td>
            <td class="p-2.5 text-slate-300">${escapeHtml(r.country || r.country_code || '—')}</td>
            <td class="p-2.5 font-bold ${ipScoreClass(r.score)}">${escapeHtml(r.score)}%</td>
            <td class="p-2.5 text-slate-300">${escapeHtml(r.total_reports)}</td>
            <td class="p-2.5 text-slate-200 break-words">${escapeHtml(r.categories || '—')}</td>
            <td class="p-2.5 text-slate-300 break-words">${escapeHtml(r.isp || '—')}</td>
            <td class="p-2.5 text-slate-300 break-words">${escapeHtml(r.domain || '—')}</td>
            <td class="p-2.5 text-slate-300 break-words">${escapeHtml(r.usage_type || '—')}</td>
            <td class="p-2.5 text-slate-300 whitespace-nowrap">${escapeHtml(r.last_reported || '—')}</td>
        </tr>`;
    }).join('');
}

// ---------- ส่งออก ----------
// กัน Excel ตีความข้อมูลจากภายนอกเป็นสูตร (CSV injection): ค่าที่ขึ้นต้นด้วย = + - @ ใส่ ' นำหน้า
function ipCsvCell(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
}

// ส่งออกผลที่แสดงอยู่เป็นไฟล์ CSV (กันสูตร Excel)
function ipExportCsv() {
    const rows = ipVisibleRows();
    if (!rows.length) return;
    const header = ['IP Address', 'Country Code', 'Abuse Confidence Score (%)', 'Total Reports', 'Report Categories',
        'ISP', 'Domain', 'Usage Type', 'Is Whitelisted', 'Last Reported At (UTC+7)', 'Status', 'Note'];
    const lines = [header.map(ipCsvCell).join(',')].concat(rows.map(r => [
        r.ip, r.country_code, r.score, r.total_reports, r.categories, r.isp, r.domain, r.usage_type,
        r.is_whitelisted, r.last_reported, r.status, r.note].map(ipCsvCell).join(',')));
    const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });   // BOM ให้ Excel อ่านภาษาไทยได้
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `abuseipdb_report_${new Date().toISOString().split('T')[0]}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// คัดลอกรายการ IP ที่แสดงอยู่ลงคลิปบอร์ด
async function ipCopyList() {
    const text = ipVisibleRows().filter(r => r.status === 'ok').map(r => r.ip).join('\n');
    const msg = document.getElementById('ipCheckMsg');
    if (!text) return;
    try {
        await navigator.clipboard.writeText(text);
        msg.className = 'text-xs font-mono text-emerald-400';
        msg.textContent = `คัดลอก ${text.split('\n').length} IP แล้ว`;
    } catch (e) {
        msg.className = 'text-xs font-mono text-amber-300';
        msg.textContent = 'คัดลอกอัตโนมัติไม่ได้ (เบราว์เซอร์ไม่อนุญาต) ใช้ปุ่มส่งออก CSV แทน';
    }
}
