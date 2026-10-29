// =========================================================
// ☑️ BULK SELECTION & BULK STATUS (js/historybulk.js) แยกจาก history.js — ต้องโหลดหลัง history.js
// =========================================================

// ☑️ เลือกหลายเคสเพื่อตั้งสถานะพร้อมกัน
function updateBulkBar(pageItems) {
    const bar = document.getElementById('bulkBar');
    if (!bar) return;
    bar.classList.toggle('hidden', selectedCaseIds.size === 0);
    document.getElementById('bulkSelectedCount').textContent = selectedCaseIds.size;
    document.getElementById('bulkFilteredCount').textContent = filteredIncidentsData.length;
    const header = document.getElementById('selectAllPage');
    if (header) {
        const ids = (pageItems || []).map(x => String(x.incident_id));
        header.checked = ids.length > 0 && ids.every(id => selectedCaseIds.has(id));
    }
}

// ติ๊ก/เลิกติ๊กเลือก Ticket 1 รายการ
function toggleSelectCase(id, on) {
    if (on) selectedCaseIds.add(String(id)); else selectedCaseIds.delete(String(id));
    renderPaginatedTable();
}

// ติ๊กทั้งหน้าที่แสดงอยู่ หรือเลิกติ๊กทั้งหน้า
function togglePageSelection(on) {
    const start = (currentPage - 1) * rowsPerPage;
    filteredIncidentsData.slice(start, start + rowsPerPage).forEach(x => {
        if (on) selectedCaseIds.add(String(x.incident_id)); else selectedCaseIds.delete(String(x.incident_id));
    });
    renderPaginatedTable();
}

// เลือก Ticket ทั้งหมดที่ตรงตัวกรอง (ข้ามหลายหน้า)
function selectAllFiltered() {
    filteredIncidentsData.forEach(x => selectedCaseIds.add(String(x.incident_id)));
    renderPaginatedTable();
}

// ล้างการเลือกทั้งหมด
function clearSelection() {
    selectedCaseIds.clear();
    renderPaginatedTable();
}

// เปิดหน้าต่างตั้งสถานะให้ Ticket ที่เลือกพร้อมกัน
function openBulkStatusModal() {
    if (selectedCaseIds.size === 0) return;
    document.getElementById('bulkStatusSummary').textContent = `จะตั้งสถานะให้ ${selectedCaseIds.size} Ticket ที่เลือก`;
    document.getElementById('bulkStatusSelect').value = 'keep';
    document.getElementById('bulkTeamSelect').value = '__keep__';
    document.getElementById('bulkAckInput').value = '';
    document.getElementById('bulkResolvedInput').value = '';
    document.getElementById('bulkStatusMsg').textContent = '';
    onBulkStatusChange();
    document.getElementById('bulkStatusModal').classList.remove('hidden');
}

// ปิดหน้าต่างตั้งสถานะหลาย Ticket
function closeBulkStatusModal() {
    document.getElementById('bulkStatusModal').classList.add('hidden');
}

// เมื่อเปลี่ยนสถานะในหน้าต่าง ปรับช่องทีม/เวลาให้เหมาะกับสถานะนั้น
function onBulkStatusChange() {
    const s = document.getElementById('bulkStatusSelect').value;
    document.getElementById('bulkTimesBox').classList.toggle('hidden', s === 'pending' || s === 'keep');
    document.getElementById('bulkResolvedBox').classList.toggle('hidden', s !== 'closed');
}

// ส่งการตั้งสถานะหลาย Ticket ไปเซิร์ฟเวอร์ (ทั้งหมดหรือไม่เลย)
async function submitBulkStatus() {
    const ids = [...selectedCaseIds];
    if (ids.length === 0) return;
    const status = document.getElementById('bulkStatusSelect').value;
    const teamVal = document.getElementById('bulkTeamSelect').value;
    if (status === 'keep' && teamVal === '__keep__') {
        const m = document.getElementById('bulkStatusMsg');
        m.className = 'text-xs font-mono text-amber-400';
        m.textContent = 'ยังไม่ได้เลือกอะไรให้เปลี่ยน (สถานะและทีมเป็น "ไม่เปลี่ยน" ทั้งคู่)';
        return;
    }
    const label = status === 'keep' ? 'คงเดิม (เปลี่ยนเฉพาะทีม)' : (STATUS_LABELS[status] || STATUS_LABELS.pending).th;
    if (!confirm(`ยืนยันตั้งสถานะ "${label}" ให้ ${ids.length} Ticket?`)) return;

    const msg = document.getElementById('bulkStatusMsg');
    msg.className = 'text-xs font-mono text-slate-400';
    msg.textContent = 'กำลังบันทึก...';
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/case-status/bulk`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                incident_ids: ids,
                status: status,
                keep_team: teamVal === '__keep__',
                assigned_team: (teamVal === '__keep__' || teamVal === '') ? null : teamVal,
                acknowledged_at: document.getElementById('bulkAckInput').value || null,
                resolved_at: document.getElementById('bulkResolvedInput').value || null
            })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

        const byId = new Map(rawIncidentsData.map(x => [String(x.incident_id), x]));
        data.updated.forEach(u => { const item = byId.get(String(u.incident_id)); if (item) Object.assign(item, u); });
        selectedCaseIds.clear();
        closeBulkStatusModal();
        renderPaginatedTable();
        if (data.missing && data.missing.length) {
            alert(`ตั้งสถานะสำเร็จ ${data.updated.length} Ticket แต่ไม่พบ ${data.missing.length} Ticket ใน DB (${data.missing.slice(0, 5).join(', ')}...)`);
        }
    } catch (e) {
        msg.className = 'text-xs font-mono text-red-400';
        msg.textContent = `บันทึกไม่สำเร็จ ไม่มี Ticket ใดถูกแก้: ${e.message}`;
    }
}

// ✅ ยืนยันว่าตรวจแล้ว: ปลดธงรอตรวจสอบหลาย Ticket (เก็บเหตุผลเดิม + จดผู้ตรวจ/เวลา)
async function clearReviewSelected() {
    const byId = new Map(rawIncidentsData.map(x => [String(x.incident_id), x]));
    const ids = [...selectedCaseIds].filter(id => byId.get(id) && byId.get(id).needs_review);
    if (selectedCaseIds.size === 0) return;
    if (ids.length === 0) { alert('Ticket ที่เลือกไม่มีรายการที่ติดธงรอตรวจสอบ'); return; }
    const riskCount = ids.filter(id => reviewKindOf(byId.get(id)) === 'risk').length;
    let text = `ยืนยันว่าตรวจแล้ว และเอาธงรอตรวจสอบออกจาก ${ids.length} Ticket?`;
    if (riskCount > 0) text += `

⚠️ มี ${riskCount} Ticket เป็นประเภท "ความเสี่ยง" (IP อันตราย / Domain Controller / vendor ประเมินสูง ฯลฯ) กรุณาตรวจให้แน่ใจก่อน`;
    if (!confirm(text)) return;
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/review-clear/bulk`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_ids: ids })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        data.updated.forEach(u => { const item = byId.get(String(u.incident_id)); if (item) Object.assign(item, u); });
        selectedCaseIds.clear();
        renderPaginatedTable();
    } catch (e) {
        alert(`เอาธงออกไม่สำเร็จ ไม่มี Ticket ใดถูกแก้: ${e.message}`);
    }
}
