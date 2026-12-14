// =========================================================
// 📊 CHARTS & DASHBOARD MODULE (js/charts.js)
// =========================================================

let trendChartInstance = null;
let severityChartInstance = null;
let topPoliciesChartInstance = null;
let dashReportData = null;   // ตัวเลขของช่วงที่แสดงอยู่ ใช้ทำรายงาน PDF (reportpdf.js) null = ไม่มีข้อมูล

// โหลด Ticket ทั้งหมดมาคำนวณตัวเลขและวาดกราฟของ Tab Dashboard
async function loadInternalDashboardData() {
    try {
        const res = await fetch(`${CONFIG.API_BASE_URL}/incidents?compact=1`);
        if (!res.ok) return;
        const allItems = await res.json();

        const startDateVal = document.getElementById('dashStartDate')?.value;
        const endDateVal = document.getElementById('dashEndDate')?.value;

        // 🎯 1. Filter ข้อมูลตาม Date Range
        const items = allItems.filter(item => {
            const rawDate = item.event_timestamp || item.created_at;
            if (!rawDate) return true;

            const itemDateStr = rawDate ? rawDate.substr(0, 10) : '';

            if (startDateVal && itemDateStr < startDateVal) return false;
            if (endDateVal && itemDateStr > endDateVal) return false;
            return true;
        });

        const total = items.length;
        dashReportData = null;
        if (total === 0) {
            document.getElementById('execSummaryText').innerText = T('ไม่พบข้อมูล Incident ในช่วงเวลาที่เลือกสำหรับการวิเคราะห์ภาพรวม', 'No incidents in the selected period to summarize.');
            dashNotesReset();   // ซ่อนปุ่มแก้ไขข้อความ (ไม่มีข้อมูลในช่วงนี้)
            updateKPICards(0, 0, 0, 0, 0, 0);
            if (trendChartInstance) trendChartInstance.destroy();
            if (severityChartInstance) severityChartInstance.destroy();
            if (topPoliciesChartInstance) topPoliciesChartInstance.destroy();
            renderTopTargetedAssets([]); // 🎯 ล้างข้อมูล User/Host
            return;
        }

        const tp = items.filter(x => (x.override_verdict || x.verdict) === 'True Positive').length;
        const fp = items.filter(x => (x.override_verdict || x.verdict) === 'False Positive').length;

        const criticalCnt = items.filter(x => sevOf(x) === 'critical').length;
        const highCnt = items.filter(x => sevOf(x) === 'high').length;
        const mediumCnt = items.filter(x => sevOf(x) === 'medium').length;
        const lowCnt = items.filter(x => ['low', 'info'].includes(sevOf(x))).length;
        const highRisk = criticalCnt + highCnt;

        const tpPct = ((tp / total) * 100).toFixed(1);
        const fpPct = ((fp / total) * 100).toFixed(1);

        const totalMinsSaved = total * 15; // 15 นาทีต่อ Ticket
        const hoursSaved = (totalMinsSaved / 60).toFixed(1);
        const workDaysSaved = (hoursSaved / 8).toFixed(1); // คิดตามเวลาทำงานปกติวันละ 8 ชม.

        // 🎯 ส่งทั้ง hoursSaved และ workDaysSaved เข้าไป
        // ต้นทุน AI: นับเฉพาะ Ticket ที่มีบันทึก (ai_cost_usd ไม่ใช่ null) Ticket เก่า/นำเข้าจาก Excel ไม่มีข้อมูล
        const aiTracked = items.filter(x => x.ai_cost_usd !== null && x.ai_cost_usd !== undefined);
        const aiCostUsd = aiTracked.reduce((s, x) => s + (Number(x.ai_cost_usd) || 0), 0);

        updateKPICards(total, tp, fp, highRisk, tpPct, fpPct, hoursSaved, workDaysSaved, aiCostUsd, aiTracked.length);
        dashReportData = {
            start: startDateVal || '', end: endDateVal || '', total, tp, fp, tpPct, fpPct,
            sev: { critical: criticalCnt, high: highCnt, medium: mediumCnt, low: lowCnt },
            needReview: items.filter(x => x.needs_review).length,
            users: [], hosts: []   // เติมใน renderTopTargetedAssets
        };

        // คำนวณ % Severity
        const critPct = total > 0 ? ((criticalCnt / total) * 100).toFixed(1) : 0;
        const highPct = total > 0 ? ((highCnt / total) * 100).toFixed(1) : 0;
        const medPct = total > 0 ? ((mediumCnt / total) * 100).toFixed(1) : 0;
        const lowPct = total > 0 ? ((lowCnt / total) * 100).toFixed(1) : 0;

        if (document.getElementById('cntSevCritical')) document.getElementById('cntSevCritical').innerText = fmtNum(criticalCnt);
        if (document.getElementById('pctSevCritical')) document.getElementById('pctSevCritical').innerText = `(${critPct}%)`;

        if (document.getElementById('cntSevHigh')) document.getElementById('cntSevHigh').innerText = fmtNum(highCnt);
        if (document.getElementById('pctSevHigh')) document.getElementById('pctSevHigh').innerText = `(${highPct}%)`;

        if (document.getElementById('cntSevMedium')) document.getElementById('cntSevMedium').innerText = fmtNum(mediumCnt);
        if (document.getElementById('pctSevMedium')) document.getElementById('pctSevMedium').innerText = `(${medPct}%)`;

        if (document.getElementById('cntSevLow')) document.getElementById('cntSevLow').innerText = fmtNum(lowCnt);
        if (document.getElementById('pctSevLow')) document.getElementById('pctSevLow').innerText = `(${lowPct}%)`;

        // 🎯 ร่างอัตโนมัติ (Summary + การ์ดข้อเสนอแนะ) สร้างจากกฎใน dashinsights.js เทียบกับช่วงก่อนหน้าที่ยาวเท่ากัน
        // dashnotes.js แสดงร่างนี้ และใช้ข้อความที่ Analyst แก้ไว้ของช่วงนี้แทนถ้ามี
        const prevRange = insPreviousRange(startDateVal, endDateVal);
        const insights = buildDashboardInsights(items, insItemsInRange(allItems, prevRange), prevRange, startDateVal, endDateVal);
        applyDashboardNotes(startDateVal, endDateVal, insights.summary, insights.cards);

        // 🎯 2. สั่ง Render กราฟและข้อมูลทั้งหมด (รวมถึง Assets)
        renderBiWeeklyTrendChart(items);
        renderSeverityDoughnutChart(criticalCnt, highCnt, mediumCnt, lowCnt);
        renderTopTargetedAssets(items); // 👈 สั่งเรียกตรงนี้!

    } catch (e) {
        console.error("Failed to load Internal Dashboard Data:", e);
    }
}

// ใส่ตัวเลขลงการ์ด KPI (รวม ROI และต้นทุน AI) บน Dashboard
function updateKPICards(total, tp, fp, highRisk, tpPct, fpPct, hoursSaved, workDaysSaved, aiCostUsd, aiTrackedCnt) {
    if (document.getElementById('kpiTotal')) document.getElementById('kpiTotal').innerText = fmtNum(total);
    if (document.getElementById('kpiTP')) document.getElementById('kpiTP').innerText = fmtNum(tp);
    if (document.getElementById('kpiFP')) document.getElementById('kpiFP').innerText = fmtNum(fp);
    if (document.getElementById('kpiHighRisk')) document.getElementById('kpiHighRisk').innerText = fmtNum(highRisk);

    if (document.getElementById('kpiTPPercent')) document.getElementById('kpiTPPercent').innerText = `${tpPct}% (Threat Real)`;
    if (document.getElementById('kpiFPPercent')) document.getElementById('kpiFPPercent').innerText = `${fpPct}% (Filtered Noise)`;

    // 🎯 อัปเดตกล่องใหญ่ ROI Time Saved
    const safeHours = hoursSaved || '0.0';
    const safeDays = workDaysSaved || (hoursSaved ? (hoursSaved / 8).toFixed(1) : '0.0');

    if (document.getElementById('bigTxtTimeSaved')) {
        document.getElementById('bigTxtTimeSaved').innerText = `Saved ~${safeHours} hrs`;
    }
    if (document.getElementById('bigTxtWorkDays')) {
        document.getElementById('bigTxtWorkDays').innerText = `(${safeDays} work days saved)`;
    }
    // 💲 ต้นทุน AI (USD) พร้อมบอกว่านับจากกี่ Ticket เพื่อไม่ให้เข้าใจว่าเป็นยอดทั้งหมด
    const aiCost = Number(aiCostUsd) || 0;
    const aiCnt = Number(aiTrackedCnt) || 0;
    if (document.getElementById('bigTxtAiCost')) {
        document.getElementById('bigTxtAiCost').innerText = `$${aiCost.toFixed(4)}`;
    }
    if (document.getElementById('txtAiCostNote')) {
        document.getElementById('txtAiCostNote').innerText = aiCnt > 0
            ? T(`เฉลี่ย $${(aiCost / aiCnt).toFixed(4)} / Ticket (นับจาก ${fmtNum(aiCnt)} จาก ${fmtNum(total || 0)} Ticket ที่มีบันทึก)`,
                `Avg $${(aiCost / aiCnt).toFixed(4)} / Ticket (from ${fmtNum(aiCnt)} of ${fmtNum(total || 0)} Tickets with a record)`)
            : T('ยังไม่มีบันทึกต้นทุน AI ในช่วงนี้', 'No AI cost recorded in this period');
    }
    if (document.getElementById('txtEffRate')) {
        document.getElementById('txtEffRate').innerText = `${fpPct}%`;
    }
}

// ปุ่มลัดตั้งช่วงวันที่ของ Dashboard เป็น "ย้อนหลัง N วันถึงวันนี้"
function quickSetDashDate(days) {
    const end = new Date();
    const start = new Date();
    start.setDate(end.getDate() - days);

    document.getElementById('dashStartDate').value = start.toISOString().split('T')[0];
    document.getElementById('dashEndDate').value = end.toISOString().split('T')[0];
    loadInternalDashboardData();
}

// ล้างตัวกรองวันที่ของ Dashboard
function resetDashDateFilter() {
    if (document.getElementById('dashStartDate')) document.getElementById('dashStartDate').value = '';
    if (document.getElementById('dashEndDate')) document.getElementById('dashEndDate').value = '';
    loadInternalDashboardData();
}

// 📈 1. Threat Detection & Noise Filtering Trend (Dynamic Date with Local Normalization)
function renderBiWeeklyTrendChart(items) {
    const ctx = document.getElementById('chartTrend');
    if (!ctx) return;

    const viewMode = document.getElementById('trendViewMode')?.value || 'weekly';
    
    let labels = [];
    let ranges = [];
    
    // 🎯 1. ใช้เวลาปัจจุบันจริง (Dynamic now) และ Set เวลาให้เป็น 00:00:00 เพื่อป้องกัน Timezone/Hour Offset
    const now = new Date();
    now.setHours(0, 0, 0, 0);

    // Helper สำหรับจัดฟอร์แมต Date Object เป็น YYYY-MM-DD ใน Local Time
    const formatLocalYYYYMMDD = (d) => {
        const year = d.getFullYear();
        const month = String(d.getMonth() + 1).padStart(2, '0');
        const day = String(d.getDate()).padStart(2, '0');
        return `${year}-${month}-${day}`;
    };

    if (viewMode === 'biweekly') {
        for (let i = 5; i >= 0; i--) {
            // คำนวณวันสิ้นสุดและวันเริ่มต้นของแต่ละช่วง 14 วัน
            const endD = new Date(now);
            endD.setDate(now.getDate() - (i * 14));
            
            const startD = new Date(endD);
            startD.setDate(endD.getDate() - 13);

            const startStr = formatLocalYYYYMMDD(startD);
            const endStr = formatLocalYYYYMMDD(endD);

            const startMonth = startD.toLocaleDateString('en-GB', { month: 'short' });
            const endMonth = endD.toLocaleDateString('en-GB', { month: 'short' });

            labels.push(`${startMonth} ${startD.getDate()} - ${endMonth} ${endD.getDate()}`);
            ranges.push({ start: startStr, end: endStr });
        }
    } else if (viewMode === 'weekly') {
        for (let i = 7; i >= 0; i--) {
            const startD = new Date(now);
            startD.setDate(now.getDate() - (i * 7) - now.getDay() + 1);
            
            const endD = new Date(startD);
            endD.setDate(startD.getDate() + 6);

            const startStr = formatLocalYYYYMMDD(startD);
            const endStr = formatLocalYYYYMMDD(endD);

            const startMonth = startD.toLocaleDateString('en-GB', { month: 'short' });
            const endMonth = endD.toLocaleDateString('en-GB', { month: 'short' });

            labels.push(`${startMonth} ${startD.getDate()} - ${endMonth} ${endD.getDate()}`);
            ranges.push({ start: startStr, end: endStr });
        }
    } else {
        // Monthly View
        for (let i = 11; i >= 0; i--) {
            const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
            labels.push(d.toLocaleDateString('en-GB', { month: 'short', year: '2-digit' }));

            const lastDay = new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate();
            const startStr = formatLocalYYYYMMDD(d);
            
            const endD = new Date(d.getFullYear(), d.getMonth(), lastDay);
            const endStr = formatLocalYYYYMMDD(endD);
            
            ranges.push({ start: startStr, end: endStr });
        }
    }

    const tpCounts = Array(labels.length).fill(0);
    const fpCounts = Array(labels.length).fill(0);
    const totalCounts = Array(labels.length).fill(0);

    items.forEach(item => {
        const rawDate = item.event_timestamp || item.created_at;
        if (!rawDate) return;

        // 🎯 2. สกัดเอาเฉพาะ YYYY-MM-DD แบบตรงไปตรงมา ไม่ผ่าน Date ISO conversion
        const cleanDateStr = String(rawDate).trim().substring(0, 10);

        // 🎯 3. แมปเข้าช่วงเวลา
        for (let idx = 0; idx < ranges.length; idx++) {
            const range = ranges[idx];
            if (cleanDateStr >= range.start && cleanDateStr <= range.end) {
                const finalVerdict = item.override_verdict || item.verdict;
                if (finalVerdict === 'True Positive') tpCounts[idx]++;
                else fpCounts[idx]++;
                totalCounts[idx]++;
                break; // หยุดวนทันทีเมื่อลงแท่งถูกต้องแล้ว
            }
        }
    });

    if (trendChartInstance) trendChartInstance.destroy();

    trendChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [
                {
                    type: 'line',
                    label: 'Total Incidents Trend',
                    data: totalCounts,
                    borderColor: '#38bdf8',
                    backgroundColor: 'rgba(56, 189, 248, 0.15)',
                    borderWidth: 2,
                    pointRadius: 4,
                    pointHoverRadius: 6,
                    pointBackgroundColor: '#0284c7',
                    tension: 0.3,
                    order: 1
                },
                {
                    type: 'bar',
                    label: 'True Positives (Threats)',
                    data: tpCounts,
                    backgroundColor: 'rgba(239, 68, 68, 0.85)',
                    borderColor: '#ef4444',
                    borderWidth: 1,
                    borderRadius: 4,
                    order: 2
                },
                {
                    type: 'bar',
                    label: 'False Positives (Filtered)',
                    data: fpCounts,
                    backgroundColor: 'rgba(16, 185, 129, 0.85)',
                    borderColor: '#10b981',
                    borderWidth: 1,
                    borderRadius: 4,
                    order: 3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            devicePixelRatio: chartDpr(),   // วาดละเอียดอย่างน้อย 2 เท่า ตัวอักษรบนกราฟจะไม่เบลอ
            scales: {
                x: { 
                    stacked: true, 
                    grid: { color: chartTheme().grid }, 
                    ticks: { color: chartTheme().tick, font: { family: 'JetBrains Mono', size: chartFontSize() } } 
                },
                y: { 
                    stacked: true, 
                    grid: { color: chartTheme().grid }, 
                    ticks: { color: chartTheme().tick, precision: 0 } 
                }
            },
            plugins: { 
                legend: { 
                    labels: { 
                        color: chartTheme().label, 
                        font: { family: 'JetBrains Mono', size: chartFontSize() },
                        usePointStyle: true,
                        pointStyle: 'rect',
                        boxWidth: 10,
                        boxHeight: 10,
                        padding: 15
                    } 
                },
                tooltip: {
                    callbacks: {
                        footer: () => 'Click bar to view cases for this timeframe'
                    }
                }
            },
            // 🎯 คลิกที่แท่งกราฟเพื่อเปิด Tab 3 พร้อมใส่ Date Filter ตามช่วงเวลานั้นๆ
            onClick: (evt, activeElements) => {
                if (activeElements.length > 0) {
                    const clickedIndex = activeElements[0].index;
                    const selectedRange = ranges[clickedIndex];
                    
                    // สลับไปหน้า Tab 3
                    if (typeof switchMainTab === 'function') switchMainTab('history');
                    
                    // กำหนดค่าใน Filter ของ Tab 3
                    const startDateInput = document.getElementById('startDateFilter');
                    const endDateInput = document.getElementById('endDateFilter');
                    
                    if (startDateInput && endDateInput) {
                        startDateInput.value = selectedRange.start;
                        endDateInput.value = selectedRange.end;
                        if (typeof filterHistoryTable === 'function') filterHistoryTable();
                    }
                }
            }
        }
    });
}

// 🎯 2. Render Severity Doughnut Chart
function renderSeverityDoughnutChart(critical, high, medium, low) {
    const ctx = document.getElementById('chartSeverity');
    if (!ctx) return;

    if (severityChartInstance) severityChartInstance.destroy();

    severityChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [critical, high, medium, low],
                backgroundColor: ['#ef4444', '#f97316', '#facc15', '#10b981'],
                borderColor: chartTheme().sliceBorder,
                borderWidth: 3,
                hoverOffset: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            devicePixelRatio: chartDpr(),   // วาดละเอียดอย่างน้อย 2 เท่า ตัวอักษรบนกราฟจะไม่เบลอ
            cutout: '45%',
            plugins: { 
                legend: { display: false },
                tooltip: { 
                    callbacks: { 
                        label: (ctx) => {
                            const val = ctx.raw;
                            const totalVal = ctx.dataset.data.reduce((a, b) => a + b, 0);
                            const pct = totalVal > 0 ? ((val / totalVal) * 100).toFixed(1) : 0;
                            return ` ${ctx.label}: ${fmtNum(val)} cases (${pct}%)`;
                        } 
                    } 
                }
            },
            // 🎯 คลิกที่ส่วนของวงแหวนเพื่อเปิด Tab 3 พร้อมใส่ Severity Filter
            onClick: (evt, activeElements) => {
                if (activeElements.length > 0) {
                    const clickedIndex = activeElements[0].index;
                    const severities = ['Critical', 'High', 'Medium', 'Low'];
                    const selectedSeverity = severities[clickedIndex];
                    
                    // สลับไปหน้า Tab 3
                    if (typeof switchMainTab === 'function') switchMainTab('history');
                    
                    // เลือก Dropdown Severity Filter ใน Tab 3
                    const filterSelect = document.getElementById('severitySelectFilter');
                    if (filterSelect) {
                        filterSelect.value = selectedSeverity;
                        if (typeof filterHistoryTable === 'function') filterHistoryTable();
                    }
                }
            }
        }
    });
}

// 🎯 3. Render Top MITRE ATT&CK Tactics, Users & Hosts
function renderTopTargetedAssets(items) {
    const topUsersList = document.getElementById('topUsersList');
    const topHostsList = document.getElementById('topHostsList');

    if (!items || items.length === 0) {
        if (topUsersList) topUsersList.innerHTML = `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อมูล User', 'No user data')}</div>`;
        if (topHostsList) topHostsList.innerHTML = `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อมูล Host', 'No host data')}</div>`;
        if (topPoliciesChartInstance) topPoliciesChartInstance.destroy();
        const emptyNote = document.getElementById('mitreChartNote');
        if (emptyNote) emptyNote.textContent = '';
        return;
    }

    // --- 1. Top MITRE ATT&CK Techniques (Bar Chart) ---
    // ชื่อแท่ง = "T1110 Brute Force (Credential Access)" ให้ตรงกับ heatmap ของ Executive และหน้า Ticket (4 ธ.ค. 2026)
    // Ticket ที่ไม่มีรหัส (N/A) ไม่นับ (เดิมถูกนับเป็น "Initial Access" ทำให้ดูเหมือนถูกเจาะระบบ) แจ้งจำนวนไว้ใต้กราฟ + รายงาน PDF
    const tacticCounts = {};
    let mitreUnknown = 0;
    items.forEach(x => {
        const m = String(x.mitre_technique || '').trim().match(/^(T\d{4}(?:\.\d{3})?)\b\s*(?:[-–:]\s*(.*))?$/i);
        if (!m) { mitreUnknown++; return; }
        const tactic = String(x.mitre_tactic || '').trim();
        const labelName = `${m[1].toUpperCase()} ${(m[2] || '').trim()}`.trim() + (tactic ? ` (${tactic})` : '');
        tacticCounts[labelName] = (tacticCounts[labelName] || 0) + 1;
    });
    const mitreNote = document.getElementById('mitreChartNote');
    if (mitreNote) mitreNote.textContent = mitreUnknown ? T(`ไม่ทราบรหัส MITRE (N/A) ${fmtNum(mitreUnknown)} Ticket ไม่นับในกราฟ`, `Unknown MITRE code (N/A): ${fmtNum(mitreUnknown)} Tickets, not counted in the chart`) : '';
    if (dashReportData) dashReportData.mitreUnknown = mitreUnknown;

    const sortedTactics = Object.entries(tacticCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10);

    const tacticLabels = sortedTactics.map(x => x[0]);
    const tacticData = sortedTactics.map(x => x[1]);

    const ctxTactic = document.getElementById('chartTopPolicies');
    if (ctxTactic) {
        if (topPoliciesChartInstance) topPoliciesChartInstance.destroy();

        topPoliciesChartInstance = new Chart(ctxTactic, {
            type: 'bar',
            data: {
                labels: tacticLabels,
                datasets: [{
                    label: 'Incident Cases',
                    data: tacticData,
                    backgroundColor: chartTheme().barFill,
                    borderColor: chartTheme().bar,
                    borderWidth: 1,
                    borderRadius: 4,
                    maxBarThickness: 26  // กันแท่งอ้วนเกินไปตอนมีข้อมูลน้อย
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                devicePixelRatio: chartDpr(),   // วาดละเอียดอย่างน้อย 2 เท่า ตัวอักษรบนกราฟจะไม่เบลอ
                scales: {
                    x: {
                        grid: { color: chartTheme().grid },
                        ticks: { color: chartTheme().tick, precision: 0, font: { family: 'JetBrains Mono', size: chartFontSize() } }
                    },
                    y: {
                        grid: { display: false },
                        ticks: {
                            color: chartTheme().label,
                            font: { family: 'JetBrains Mono', size: chartFontSize() },
                            callback: function (value) {
                                const label = this.getLabelForValue(value);
                                // ตัดทอนความยาวข้อความบนแกน Y ไม่ให้ล้นกรอบ
                                return label.length > 40 ? label.substr(0, 40) + '…' : label;
                            }
                        }
                    }
                },
                plugins: {
                    legend: { display: false },
                    tooltip: { callbacks: { label: (ctx) => ` ${fmtNum(ctx.raw)} incident cases` } }
                }
            }
        });
    }

    // Helper Card Generator
    const createAssetCard = (name, count, maxCount, colorClass, bgClass) => {
        const pct = maxCount > 0 ? ((count / maxCount) * 100).toFixed(0) : 0;
        return `
            <div class="p-2 rounded bg-slate-900/60 border border-slate-800/80 hover:border-slate-700 transition-colors">
                <div class="flex justify-between items-center mb-1">
                    <span class="${colorClass} truncate max-w-[260px]" title="${escapeHtml(name)}">${escapeHtml(name)}</span>
                    <span class="text-slate-300 font-bold text-xs">${fmtNum(count)} <span class="text-[10px] font-normal text-slate-400">cases</span></span>
                </div>
                <div class="w-full bg-slate-800/80 h-1 rounded-full overflow-hidden">
                    <div class="${bgClass} h-full rounded-full transition-all duration-500" style="width: ${pct}%"></div>
                </div>
            </div>
        `;
    };

    // --- 2. Top 5 Users ---
    const userCounts = {};
    items.forEach(x => {
        // 🎯 ดึงชื่อจากทั้ง account_name และ username
        const user = String(x.account_name || x.username || '').trim().toUpperCase().replace(/^N\/A$/, '');
        if (user && user !== 'N/A' && user !== 'Unknown') {
            userCounts[user] = (userCounts[user] || 0) + 1;
        }
    });
    const sortedUsers = Object.entries(userCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);

    if (topUsersList) {
        if (sortedUsers.length === 0) {
            topUsersList.innerHTML = `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อมูล User', 'No user data')}</div>`;
        } else {
            const maxCount = sortedUsers[0][1];
            topUsersList.innerHTML = sortedUsers.map(([user, count]) =>
                createAssetCard(user, count, maxCount, 'text-sky-300', 'bg-sky-500')
            ).join('');
        }
    }

    // --- 3. Top 10 Hosts ---
    const hostCounts = {};
    items.forEach(x => {
        const host = String(x.hostname || '').trim().toUpperCase().replace(/^(UNKNOWN|N\/A)$/, '');
        if (host && host !== 'N/A' && host !== 'Unknown') {
            hostCounts[host] = (hostCounts[host] || 0) + 1;
        }
    });
    const sortedHosts = Object.entries(hostCounts).sort((a, b) => b[1] - a[1]).slice(0, 10);
    if (dashReportData) Object.assign(dashReportData, { users: sortedUsers, hosts: sortedHosts });

    if (topHostsList) {
        if (sortedHosts.length === 0) {
            topHostsList.innerHTML = `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อมูล Host', 'No host data')}</div>`;
        } else {
            const maxCount = sortedHosts[0][1];
            topHostsList.innerHTML = sortedHosts.map(([host, count]) =>
                createAssetCard(host, count, maxCount, 'text-amber-300', 'bg-amber-500')
            ).join('');
        }
    }
}