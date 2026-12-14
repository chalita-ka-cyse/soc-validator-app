// =========================================================
// 📥 BULK IMPORT (js/bulkimport.js) - ปุ่ม "นำเข้าหลายไฟล์" ใน Tab 1
// เลือก PDF หลายไฟล์/ทั้งโฟลเดอร์ -> สร้างงาน -> อัปโหลดทีละชุด -> สั่งเริ่ม -> ถามความคืบหน้าทุก BULK_POLL_MS
// งานทำฝั่งเซิร์ฟเวอร์ (backend/bulk_import.py) ปิดหน้าต่างแล้วเปิดใหม่จะแสดงงานล่าสุดต่อ
// =========================================================

const BULK_BATCH_FILES = 10;                    // ไฟล์ต่อคำขออัปโหลด
const BULK_BATCH_BYTES = 20 * 1024 * 1024;      // ขนาดต่อคำขอ (เซิร์ฟเวอร์รับได้ไม่เกิน 30 MB)
const BULK_MAX_FILE_BYTES = 28 * 1024 * 1024;   // ไฟล์เดียวใหญ่กว่านี้อัปโหลดไม่ได้
const BULK_MAX_FILES = 500;
const BULK_POLL_MS = 3000;

let bulkPicked = [];      // ไฟล์ PDF ที่เลือกไว้
let bulkJob = null;       // ข้อมูลงานล่าสุดจากเซิร์ฟเวอร์
let bulkPollTimer = null;
let bulkBusy = false;     // กำลังอัปโหลด

const BULK_STATUS_TH = {   // getter = อ่านตามภาษาปัจจุบัน (ปุ่ม TH/EN)
    get uploading() { return T('กำลังอัปโหลดไฟล์', 'Uploading files'); }, get running() { return T('กำลังนำเข้า', 'Importing'); },
    get done() { return T('นำเข้าเสร็จแล้ว', 'Import finished'); }, get stopped() { return T('หยุดเพราะโควตา Threat Intel หมด', 'Stopped: Threat Intel quota exhausted'); },
    get cancelled() { return T('หยุดแล้ว (ผู้ใช้กดหยุด)', 'Stopped (cancelled by user)'); }, get error() { return T('เกิดข้อผิดพลาด งานหยุด', 'Error, job stopped'); }
};
const BULK_ROW_TH = {
    get new() { return [T('ใหม่', 'New'), 'text-emerald-400']; }, get updated() { return [T('อัปเดต', 'Updated'), 'text-sky-300']; },
    get skipped() { return [T('ข้าม', 'Skipped'), 'text-slate-400']; }, get failed() { return [T('ล้มเหลว', 'Failed'), 'text-red-400']; },
    get stopped() { return [T('ยังไม่ได้นำเข้า', 'Not imported'), 'text-amber-300']; }, get superseded() { return [T('ฉบับเก่า', 'Older version'), 'text-slate-500']; }
};

function bulkEl(id) { return document.getElementById(id); }

async function bulkApi(path, options) {
    const res = await fetch(`${CONFIG.API_BASE_URL}${path}`, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
}

// เปิดหน้าต่าง: ถ้ามีงานล่าสุด (กำลังทำหรือเพิ่งจบ) แสดงความคืบหน้า ไม่มีก็แสดงหน้าเลือกไฟล์
async function openBulkImport() {
    bulkEl('bulkImportModal').classList.remove('hidden');
    try {
        const data = await bulkApi('/bulk-import/current');
        bulkJob = data.job;
    } catch (e) {
        bulkJob = null;
    }
    if (bulkJob) { bulkRender(); bulkStartPolling(); }
    else bulkShowSetup();
}

function closeBulkImport() {
    bulkEl('bulkImportModal').classList.add('hidden');
    bulkStopPolling();
}

function bulkShowSetup() {
    if (bulkJob && ['uploading', 'running'].includes(bulkJob.status)) return;
    bulkPicked = [];
    bulkEl('bulkFileInput').value = '';
    bulkEl('bulkFolderInput').value = '';
    bulkEl('bulkPassword').value = '';
    bulkEl('bulkForce').checked = false;
    bulkEl('bulkPickSummary').textContent = '';
    bulkEl('bulkSetup').classList.remove('hidden');
    bulkEl('bulkProgress').classList.add('hidden');
    bulkStopPolling();
}

function bulkFmtMb(bytes) { return (bytes / (1024 * 1024)).toFixed(1); }

// เก็บเฉพาะไฟล์ .pdf จากที่เลือก (เลือกทั้งโฟลเดอร์อาจมีไฟล์ชนิดอื่นปน)
function bulkPickFiles(input) {
    const all = Array.from(input.files || []);
    const pdfs = all.filter(f => /\.pdf$/i.test(f.name));
    const tooBig = pdfs.filter(f => f.size > BULK_MAX_FILE_BYTES);
    bulkPicked = pdfs.filter(f => f.size <= BULK_MAX_FILE_BYTES);
    const total = bulkPicked.reduce((s, f) => s + f.size, 0);
    const notes = [];
    if (all.length > pdfs.length) notes.push(T(`ข้ามไฟล์ที่ไม่ใช่ PDF ${fmtNum(all.length - pdfs.length)} ไฟล์`, `skipped ${fmtNum(all.length - pdfs.length)} non-PDF files`));
    if (tooBig.length) notes.push(T(`ข้ามไฟล์ใหญ่เกิน ${bulkFmtMb(BULK_MAX_FILE_BYTES)} MB ${fmtNum(tooBig.length)} ไฟล์`, `skipped ${fmtNum(tooBig.length)} files over ${bulkFmtMb(BULK_MAX_FILE_BYTES)} MB`));
    if (bulkPicked.length > BULK_MAX_FILES) notes.push(T(`เกิน ${fmtNum(BULK_MAX_FILES)} ไฟล์ กรุณาแบ่งเป็นหลายรอบ`, `over ${fmtNum(BULK_MAX_FILES)} files, please split into several runs`));
    bulkEl('bulkPickSummary').textContent = bulkPicked.length
        ? T(`เลือกแล้ว ${fmtNum(bulkPicked.length)} ไฟล์ PDF (${bulkFmtMb(total)} MB)`, `Selected ${fmtNum(bulkPicked.length)} PDF files (${bulkFmtMb(total)} MB)`) + (notes.length ? ' · ' + notes.join(' · ') : '')
        : T('ไม่พบไฟล์ PDF', 'No PDF files found') + (notes.length ? ' · ' + notes.join(' · ') : '');
}

// แบ่งไฟล์เป็นชุด ไม่เกิน BULK_BATCH_FILES ไฟล์ และไม่เกิน BULK_BATCH_BYTES ต่อชุด
function bulkBatches(files) {
    const out = [];
    let cur = [], size = 0;
    files.forEach(f => {
        if (cur.length && (cur.length >= BULK_BATCH_FILES || size + f.size > BULK_BATCH_BYTES)) { out.push(cur); cur = []; size = 0; }
        cur.push(f); size += f.size;
    });
    if (cur.length) out.push(cur);
    return out;
}

async function startBulkImport() {
    if (bulkBusy) return;
    if (!bulkPicked.length) { bulkEl('bulkPickSummary').textContent = T('กรุณาเลือกไฟล์ PDF ก่อน', 'Please choose PDF files first'); return; }
    if (bulkPicked.length > BULK_MAX_FILES) { bulkEl('bulkPickSummary').textContent = T(`เลือกได้ไม่เกิน ${fmtNum(BULK_MAX_FILES)} ไฟล์ต่อครั้ง`, `At most ${fmtNum(BULK_MAX_FILES)} files per run`); return; }
    const force = bulkEl('bulkForce').checked;
    if (force && !confirm(T('ติ๊ก "วิเคราะห์ซ้ำและทับ" ไว้: Ticket ที่มีอยู่แล้วจะถูกวิเคราะห์ใหม่ (เสียค่า AI และโควตา Threat Intel ซ้ำ) ต้องการทำต่อไหม?', '"Re-analyze and overwrite" is ticked: existing Tickets will be analyzed again (AI cost and Threat Intel quota are spent again). Continue?'))) return;
    bulkBusy = true;
    bulkEl('bulkStartBtn').disabled = true;
    const password = bulkEl('bulkPassword').value;
    bulkEl('bulkPassword').value = '';
    let jobId = null;
    try {
        const started = await bulkApi('/bulk-import/start', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ force, password: password || null })
        });
        bulkJob = started.job;
        jobId = bulkJob.job_id;
        bulkRender();
        const batches = bulkBatches(bulkPicked);
        let sent = 0;
        for (const batch of batches) {
            const form = new FormData();
            batch.forEach(f => form.append('files', f, f.name));
            bulkEl('bulkStatusLine').textContent = T(`กำลังอัปโหลดไฟล์ ${fmtNum(sent)}/${fmtNum(bulkPicked.length)}...`, `Uploading files ${fmtNum(sent)}/${fmtNum(bulkPicked.length)}...`);
            bulkJob = (await bulkApi(`/bulk-import/${encodeURIComponent(jobId)}/files`, { method: 'POST', body: form })).job;
            sent += batch.length;
        }
        bulkJob = (await bulkApi(`/bulk-import/${encodeURIComponent(jobId)}/run`, { method: 'POST' })).job;
        bulkRender();
        bulkStartPolling();
    } catch (e) {
        if (jobId) { try { await bulkApi(`/bulk-import/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' }); } catch (_) { /* งานอาจหายไปแล้ว */ } }
        bulkEl('bulkSetup').classList.remove('hidden');
        bulkEl('bulkProgress').classList.add('hidden');
        bulkEl('bulkPickSummary').textContent = `${T('เริ่มนำเข้าไม่สำเร็จ', 'Could not start the import')}: ${e.message}`;
        bulkJob = null;
    } finally {
        bulkBusy = false;
        bulkEl('bulkStartBtn').disabled = false;
    }
}

async function cancelBulkImport() {
    if (!bulkJob || !['uploading', 'running'].includes(bulkJob.status)) return;
    if (!confirm(T('หยุดนำเข้า? ไฟล์ที่กำลังวิเคราะห์อยู่จะทำให้จบก่อน ไฟล์ที่เหลือจะไม่ถูกนำเข้า (นำเข้าใหม่ได้ภายหลัง)', 'Stop the import? Files being analyzed will finish first; the rest will not be imported (you can import them later).'))) return;
    try {
        bulkJob = (await bulkApi(`/bulk-import/${encodeURIComponent(bulkJob.job_id)}/cancel`, { method: 'POST' })).job;
        bulkEl('bulkMsg').textContent = T('สั่งหยุดแล้ว กำลังรอไฟล์ที่ทำอยู่ให้จบ...', 'Stop requested, waiting for the current files to finish...');
        bulkRender();
    } catch (e) {
        bulkEl('bulkMsg').textContent = `${T('สั่งหยุดไม่สำเร็จ', 'Stop failed')}: ${e.message}`;
    }
}

function bulkStartPolling() {
    bulkStopPolling();
    if (!bulkJob || !['uploading', 'running'].includes(bulkJob.status)) return;
    bulkPollTimer = setInterval(async () => {
        if (bulkBusy || !bulkJob) return;
        try {
            bulkJob = (await bulkApi(`/bulk-import/${encodeURIComponent(bulkJob.job_id)}`)).job;
            bulkRender();
            if (!['uploading', 'running'].includes(bulkJob.status)) bulkStopPolling();
        } catch (e) {
            bulkEl('bulkMsg').textContent = `${T('อ่านความคืบหน้าไม่สำเร็จ', 'Could not read progress')}: ${e.message}`;
            bulkStopPolling();
        }
    }, BULK_POLL_MS);
}

function bulkStopPolling() {
    if (bulkPollTimer) clearInterval(bulkPollTimer);
    bulkPollTimer = null;
}

// วาดความคืบหน้า + ตารางผล (ข้อความทุกช่องผ่าน escapeHtml เพราะชื่อไฟล์/หมายเหตุมาจากภายนอก)
function bulkRender() {
    const j = bulkJob;
    if (!j) return;
    bulkEl('bulkSetup').classList.add('hidden');
    bulkEl('bulkProgress').classList.remove('hidden');
    const active = ['uploading', 'running'].includes(j.status);
    const c = j.counts || {};
    const doneCount = (c.new || 0) + (c.updated || 0) + (c.skipped || 0) + (c.failed || 0) + (c.stopped || 0);
    const total = j.total || j.uploaded || 0;
    const pct = total ? Math.min(100, Math.round(doneCount * 100 / total)) : 0;
    bulkEl('bulkImpBar').style.width = `${j.status === 'uploading' ? 0 : pct}%`;
    let line = `${BULK_STATUS_TH[j.status] || j.status}`;
    if (j.status !== 'uploading') line += ` · ${fmtNum(doneCount)}/${fmtNum(total)} ${T('ไฟล์', 'files')} (${pct}%)`;
    line += ` · ${T('เริ่มโดย', 'started by')} ${j.owner}${j.force ? T(' · ทับ Ticket เดิม', ' · overwriting existing Tickets') : ''}`;
    bulkEl('bulkStatusLine').textContent = line;
    bulkEl('bulkCounts').innerHTML = [['new', c.new], ['updated', c.updated], ['skipped', c.skipped], ['failed', c.failed], ['stopped', c.stopped], ['superseded', c.superseded]]
        .filter(([k, v]) => v || ['new', 'skipped', 'failed'].includes(k))
        .map(([k, v]) => `<span class="${BULK_ROW_TH[k][1]}">${BULK_ROW_TH[k][0]}: ${fmtNum(v || 0)}</span>`).join('')
        + `<span class="text-amber-300">${T('รอตรวจสอบ', 'Needs review')}: ${fmtNum(j.review || 0)}</span>`;
    bulkEl('bulkCurrent').textContent = active && j.current && j.current.length ? `${T('กำลังวิเคราะห์', 'Analyzing')}: ${j.current.join(', ')}` : '';
    const reason = bulkEl('bulkStopReason');
    reason.textContent = j.stop_reason || '';
    reason.classList.toggle('hidden', !j.stop_reason);
    const rows = (j.rows || []).slice().reverse();
    bulkEl('bulkRows').innerHTML = rows.length ? rows.map(r => {
        const [label, cls] = BULK_ROW_TH[r.status] || [r.status, 'text-slate-400'];
        const flag = r.needs_review === 1 ? ` <span class="text-amber-300">(${T('รอตรวจสอบ', 'needs review')})</span>` : '';
        return `<tr class="border-b border-slate-800">
            <td class="p-2 break-all">${escapeHtml(r.file)}</td>
            <td class="p-2 whitespace-nowrap ${cls}">${escapeHtml(label)}${flag}</td>
            <td class="p-2 whitespace-nowrap">${escapeHtml(r.incident_id || '-')}</td>
            <td class="p-2 whitespace-nowrap">${escapeHtml(r.verdict || '-')}</td>
            <td class="p-2 whitespace-nowrap">${escapeHtml(r.internal_severity || '-')}</td>
            <td class="p-2 text-slate-400">${escapeHtml(r.note || '')}</td></tr>`;
    }).join('') : `<tr><td colspan="6" class="p-3 text-center text-slate-500">${T('ยังไม่มีผล', 'No results yet')}</td></tr>`;
    bulkEl('bulkCancelBtn').classList.toggle('hidden', !active);
    bulkEl('bulkNewBtn').classList.toggle('hidden', active);
    bulkEl('bulkCsvBtn').classList.toggle('hidden', !(j.rows || []).length);
    if (!active) bulkEl('bulkMsg').textContent = j.finished_at ? T(`จบเมื่อ ${j.finished_at} · ดู Ticket ที่นำเข้าได้ใน Incident History Logs`, `Finished at ${j.finished_at} · see imported Tickets in Incident History Logs`) : '';
}

// ดาวน์โหลดผลเป็น CSV (เปิดใน Excel ได้ กันสูตรด้วย ipCsvCell จาก ipcheck.js)
function bulkExportCsv() {
    const rows = (bulkJob && bulkJob.rows) || [];
    if (!rows.length) return;
    const header = ['File', 'Result', 'Incident ID', 'Verdict', 'Internal Severity', 'Needs Review', 'Note'];
    const lines = [header.map(ipCsvCell).join(',')].concat(rows.map(r => [
        r.file, (BULK_ROW_TH[r.status] || [r.status])[0], r.incident_id, r.verdict, r.internal_severity,
        r.needs_review === 1 ? T('ใช่', 'Yes') : '', r.note
    ].map(ipCsvCell).join(',')));
    const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `bulk_import_result_${(bulkJob.created_at || '').replace(/[^0-9]/g, '').slice(0, 12) || 'latest'}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
