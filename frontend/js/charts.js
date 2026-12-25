// =========================================================
// 📊 CHARTS & DASHBOARD MODULE (js/charts.js)
// =========================================================

let trendChartInstance = null;
let severityChartInstance = null;
let topPoliciesChartInstance = null;
let dashReportData = null;   // ตัวเลขของช่วงที่แสดงอยู่ ใช้ทำรายงาน PDF (reportpdf.js) null = ไม่มีข้อมูล
let attackMapChartInstance = null;   // แผนที่ประเทศต้นทาง (chartjs-chart-geo)
let dashWorldGeo = null;             // รูปร่างประเทศจาก js/world-countries.json (โหลดครั้งเดียว)

// นาทีต่อ Ticket ที่ใช้คำนวณการ์ด ROI (ค่าชั่วคราว ยังไม่ได้จับเวลาจริง แก้ที่นี่ที่เดียว)
// manual = วิเคราะห์เองทั้งหมด / read = อ่านผลที่ไม่ติดธง / review = ตรวจ Ticket ที่ติดธงหรือถูก Override
const ROI_MINUTES = { manual: 15, read: 2, review: 10 };

// เวลาที่ประหยัดโดยประมาณ หักเวลาที่คนใช้แล้ว จำนวน Ticket แต่ละกลุ่มนับจากข้อมูลจริง
// AI ไม่ได้วิเคราะห์ (ai_status ไม่ใช่ ok) = ไม่นับว่าประหยัด; ปลดธงแล้วยังนับเป็นกลุ่มที่คนตรวจ (review_reasons ยังเก็บไว้)
function dashRoiStats(items) {
    const r = { read: 0, review: 0, none: 0, minutes: 0 };
    items.forEach(x => {
        if (x.ai_status !== 'ok') r.none++;
        else if (x.needs_review || x.reviewed_at || x.review_reasons || x.override_verdict || x.service_impact) r.review++;
        else r.read++;
    });
    r.minutes = r.read * (ROI_MINUTES.manual - ROI_MINUTES.read) + r.review * (ROI_MINUTES.manual - ROI_MINUTES.review);
    return r;
}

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
            renderExternalSources([]);   // ล้าง IP ภายนอก / ประเทศ / แผนที่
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

        // ต้นทุน AI: นับเฉพาะ Ticket ที่มีบันทึก (ai_cost_usd ไม่ใช่ null) Ticket เก่า/นำเข้าจาก Excel ไม่มีข้อมูล
        const aiTracked = items.filter(x => x.ai_cost_usd !== null && x.ai_cost_usd !== undefined);
        const aiCostUsd = aiTracked.reduce((s, x) => s + (Number(x.ai_cost_usd) || 0), 0);

        updateKPICards(total, tp, fp, highRisk, tpPct, fpPct, dashRoiStats(items), aiCostUsd, aiTracked.length);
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
        renderExternalSources(items);   // Top 10 IP ภายนอก + ประเทศต้นทาง + แผนที่

    } catch (e) {
        console.error("Failed to load Internal Dashboard Data:", e);
    }
}

// ใส่ตัวเลขลงการ์ด KPI (รวม ROI และต้นทุน AI) บน Dashboard
function updateKPICards(total, tp, fp, highRisk, tpPct, fpPct, roi, aiCostUsd, aiTrackedCnt) {
    if (document.getElementById('kpiTotal')) document.getElementById('kpiTotal').innerText = fmtNum(total);
    if (document.getElementById('kpiTP')) document.getElementById('kpiTP').innerText = fmtNum(tp);
    if (document.getElementById('kpiFP')) document.getElementById('kpiFP').innerText = fmtNum(fp);
    if (document.getElementById('kpiHighRisk')) document.getElementById('kpiHighRisk').innerText = fmtNum(highRisk);

    if (document.getElementById('kpiTPPercent')) document.getElementById('kpiTPPercent').innerText = `${tpPct}% (Threat Real)`;
    if (document.getElementById('kpiFPPercent')) document.getElementById('kpiFPPercent').innerText = `${fpPct}% (Filtered Noise)`;

    // 🎯 อัปเดตกล่องใหญ่ ROI Time Saved
    const roiStats = roi || dashRoiStats([]);
    const safeHours = fmtNum((roiStats.minutes / 60).toFixed(1));
    const safeDays = fmtNum((roiStats.minutes / 60 / 8).toFixed(1)); // คิดตามเวลาทำงานปกติวันละ 8 ชม.

    if (document.getElementById('bigTxtTimeSaved')) {
        document.getElementById('bigTxtTimeSaved').innerText = `Saved ~${safeHours} hrs`;
    }
    if (document.getElementById('bigTxtWorkDays')) {
        document.getElementById('bigTxtWorkDays').innerText = `(${safeDays} work days saved)`;
    }
    // ที่มาของตัวเลข: จำนวน Ticket แต่ละกลุ่ม x นาทีที่ประหยัด
    const roiM = ROI_MINUTES;
    const roiLines = {
        roiReadLine: T(`${fmtNum(roiStats.read)} Ticket × (${roiM.manual} − ${roiM.read}) นาที`, `${fmtNum(roiStats.read)} Tickets × (${roiM.manual} − ${roiM.read}) min`),
        roiReviewLine: T(`${fmtNum(roiStats.review)} Ticket × (${roiM.manual} − ${roiM.review}) นาที`, `${fmtNum(roiStats.review)} Tickets × (${roiM.manual} − ${roiM.review}) min`),
        roiNoneLine: T(`${fmtNum(roiStats.none)} Ticket × 0 นาที`, `${fmtNum(roiStats.none)} Tickets × 0 min`)
    };
    Object.keys(roiLines).forEach(id => {
        const el = document.getElementById(id);
        if (el) el.innerText = roiLines[id];
    });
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

// =========================================================
// 🌐 6. Top 10 IP ภายนอก + ประเทศต้นทาง + แผนที่ (24 ธ.ค. 2026)
// นับเฉพาะ IP สาธารณะในช่อง Source IP (เจ้าของเลือก: ระบบแยกจาก log เองไม่ได้ว่า IP เป็นผู้โจมตีหรือปลายทาง จึงใช้ช่อง Source ที่ vendor ให้มา)
// นับเป็นจำนวน Ticket (IP เดิมซ้ำใน Ticket เดียว = 1) ประเทศมาจากผล Threat Intel ที่เก็บไว้ (ip_intel_details) ไม่ยิง API ใหม่
// Ticket ก่อน 4 พ.ย. 2026 ไม่มีผลแยก IP: ใช้ src_country เฉพาะเมื่อทั้ง Ticket มี IP สาธารณะตัวเดียว (กฎเดียวกับหน้า Ticket ใน historycase.js)
// แผนที่ใช้ปลั๊กอิน chartjs-chart-geo (CDN) + รูปร่างประเทศ js/world-countries.json (Natural Earth 1:50m ผ่าน world-atlas)
//   ในไฟล์นั้นแต่ละประเทศมี soc = ชื่อแบบเดียวกับ threat_intel.get_country_name และ a2 = รหัส 2 ตัว ใช้จับคู่ชื่อประเทศ
// =========================================================

// IP สาธารณะ: IPv4 นอกช่วงภายใน/สงวน (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, 0/8, 224 ขึ้นไป) และ IPv6 นอก ::1 / fc00::/7 / fe80::/10
function dashIsPublicIp(ip) {
    const s = String(ip || '').trim();
    const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (m) {
        const p = m.slice(1).map(Number);
        if (p.some(n => n > 255)) return false;
        const [a, b] = p;
        if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
        if ((a === 169 && b === 254) || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127)) return false;
        return true;
    }
    if (s.includes(':') && /^[0-9a-f:]+$/i.test(s)) return !/^(::1?$|f[cd]|fe[89ab])/i.test(s);
    return false;
}

function dashSplitIps(v) {
    return String(v || '').split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
}

// ชื่อประเทศที่ใช้ได้ ('' = ไม่ทราบ)
function dashValidCountry(c) {
    const s = String(c || '').trim();
    return s && !['N/A', 'UNKNOWN', 'UNKNOWN COUNTRY', 'NONE', '—', '-'].includes(s.toUpperCase()) ? s : '';
}

// คืน { ips: [[ip, Ticket, ประเทศ]], countries: [[ประเทศ, Ticket]] (สูงสุด 10), tickets: Ticket ที่มี Source IP สาธารณะ, noCountry: Ticket ที่ไม่รู้ประเทศเลย }
function dashExternalSourceStats(items) {
    const ipCounts = {}, ipCountry = {}, countryCounts = {};
    let tickets = 0, noCountry = 0;
    (items || []).forEach(x => {
        const ips = [...new Set(dashSplitIps(x.source_address).filter(dashIsPublicIp))];
        if (!ips.length) return;
        tickets++;
        let details = [];
        try { details = JSON.parse(x.ip_intel_details || '[]'); } catch (e) { details = []; }
        if (!Array.isArray(details)) details = [];
        const byIp = {};
        details.forEach(d => { if (d && d.ip) byIp[String(d.ip).trim()] = d; });
        const allPublic = new Set([...ips, ...dashSplitIps(x.destination_address).filter(dashIsPublicIp)]);
        const legacy = !details.length && allPublic.size === 1 && ['ok', 'partial'].includes(x.intel_status) ? dashValidCountry(x.src_country) : '';
        const countries = new Set();
        ips.forEach(ip => {
            ipCounts[ip] = (ipCounts[ip] || 0) + 1;
            const c = dashValidCountry(byIp[ip] ? byIp[ip].country : legacy);
            if (c) { ipCountry[ip] = c; countries.add(c); }
        });
        if (!countries.size) noCountry++;
        countries.forEach(c => { countryCounts[c] = (countryCounts[c] || 0) + 1; });
    });
    const top10 = obj => Object.entries(obj).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 10);
    return { ips: top10(ipCounts).map(([ip, n]) => [ip, n, ipCountry[ip] || '']), countries: top10(countryCounts), tickets, noCountry };
}

// การ์ดอันดับแบบเดียวกับ Top Users/Hosts (sub = ข้อความเล็กต่อท้ายชื่อ เช่น ประเทศของ IP)
function dashRankCard(name, sub, count, maxCount, colorClass, bgClass) {
    const pct = maxCount > 0 ? ((count / maxCount) * 100).toFixed(0) : 0;
    return `
        <div class="p-2 rounded bg-slate-900/60 border border-slate-800/80 hover:border-slate-700 transition-colors">
            <div class="flex justify-between items-center mb-1 gap-2">
                <span class="truncate" title="${escapeHtml(name)}"><span class="${colorClass}">${escapeHtml(name)}</span>${sub ? ` <span class="text-slate-400">· ${escapeHtml(sub)}</span>` : ''}</span>
                <span class="text-slate-300 font-bold text-xs flex-shrink-0">${fmtNum(count)} <span class="text-[10px] font-normal text-slate-400">Ticket</span></span>
            </div>
            <div class="w-full bg-slate-800/80 h-1 rounded-full overflow-hidden">
                <div class="${bgClass} h-full rounded-full transition-all duration-500" style="width: ${pct}%"></div>
            </div>
        </div>
    `;
}

function renderExternalSources(items) {
    const st = dashExternalSourceStats(items);
    if (dashReportData) Object.assign(dashReportData, { extIps: st.ips, countries: st.countries, extTickets: st.tickets, extNoCountry: st.noCountry });

    const ipList = document.getElementById('topExtIpsList');
    if (ipList) {
        ipList.innerHTML = st.ips.length
            ? st.ips.map(([ip, n, c]) => dashRankCard(ip, c || T('ไม่ทราบประเทศ', 'Unknown country'), n, st.ips[0][1], 'text-red-300', 'bg-red-500')).join('')
            : `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อมูล IP ภายนอก', 'No external IP data')}</div>`;
    }
    const countryList = document.getElementById('topCountriesList');
    if (countryList) {
        countryList.innerHTML = st.countries.length
            ? st.countries.map(([c, n]) => dashRankCard(c, '', n, st.countries[0][1], 'text-orange-300', 'bg-orange-500')).join('')
            : `<div class="text-slate-500 py-4 text-center">${T('ไม่มีข้อมูลประเทศ', 'No country data')}</div>`;
    }
    dashSetExtNote(st, []);
    renderAttackMap(st);
}

// หมายเหตุใต้แผนที่: ขอบเขตการนับ + Ticket ที่ไม่รู้ประเทศ + ประเทศใน Top 10 ที่ไม่มีบนแผนที่ (offMap)
function dashSetExtNote(st, offMap) {
    const el = document.getElementById('extSourceNote');
    if (!el) return;
    // ข้อความสั้นสำหรับผู้บริหาร (เจ้าของสั่ง 24 ธ.ค. 2026 เอาประโยคเตือนเชิงเทคนิคออก ข้อจำกัดอยู่ในหัวข้อหมายเหตุของ PDF)
    const parts = [T(`นับจาก IP ภายนอกที่เป็นต้นทางของเหตุการณ์ (${fmtNum(st.tickets)} Ticket)`,
                     `Based on external IPs that were the source of events (${fmtNum(st.tickets)} Tickets)`)];
    if (st.noCountry) parts.push(T(`ระบุประเทศไม่ได้ ${fmtNum(st.noCountry)} Ticket`, `Country unknown: ${fmtNum(st.noCountry)} Tickets`));
    if (offMap.length) parts.push(T(`ไม่แสดงบนแผนที่: ${offMap.join(', ')}`, `Not shown on the map: ${offMap.join(', ')}`));
    el.textContent = parts.join(' · ');
}

// โหลดรูปร่างประเทศครั้งแรกที่ต้องใช้ (ไฟล์ราว 750 KB) แล้วเก็บไว้ ไม่มีปลั๊กอิน = null
async function dashLoadWorldGeo() {
    if (dashWorldGeo) return dashWorldGeo;
    if (typeof ChartGeo === 'undefined') return null;
    const res = await fetch('js/world-countries.json');
    if (!res.ok) throw new Error(`world-countries.json HTTP ${res.status}`);
    const topo = await res.json();
    dashWorldGeo = ChartGeo.topojson.feature(topo, topo.objects.countries).features;
    return dashWorldGeo;
}

let dashMapSeq = 0;   // กันผลของการวาดรอบเก่า (โหลดไฟล์ช้ากว่า) มาทับรอบใหม่
async function renderAttackMap(st) {
    const seq = ++dashMapSeq;
    const canvas = document.getElementById('chartAttackMap');
    if (!canvas) return;
    let features = null;
    try { features = await dashLoadWorldGeo(); } catch (e) { console.error('Load world map failed:', e); }
    if (seq !== dashMapSeq) return;
    if (attackMapChartInstance) { attackMapChartInstance.destroy(); attackMapChartInstance = null; }
    if (!features) {
        const el = document.getElementById('extSourceNote');
        if (el) el.textContent += T(' · โหลดแผนที่ไม่สำเร็จ (ต้องมีอินเทอร์เน็ต) ดูรายการประเทศด้านบนแทน', ' · Could not load the map (internet required); see the country list above');
        return;
    }

    // จับคู่ด้วยชื่อแบบ backend (soc) หรือรหัส 2 ตัว (a2) เผื่อผลที่ได้มาเป็นรหัส
    const counts = Object.fromEntries(st.countries);
    const valueOf = f => counts[f.properties.soc] || counts[f.properties.a2] || 0;
    const onMap = new Set();
    features.forEach(f => { [f.properties.soc, f.properties.a2].forEach(k => { if (k && counts[k]) onMap.add(k); }); });
    dashSetExtNote(st, st.countries.map(([c]) => c).filter(c => !onMap.has(c)));

    const th = chartTheme();
    const max = st.countries.length ? st.countries[0][1] : 0;
    const heat = v => { const r = v / max; return th.mapHeat[r > 0.75 ? 3 : r > 0.5 ? 2 : r > 0.25 ? 1 : 0]; };
    attackMapChartInstance = new Chart(canvas.getContext('2d'), {
        type: 'choropleth',
        data: {
            labels: features.map(f => f.properties.soc || f.properties.name),
            datasets: [{
                label: 'Ticket',
                outline: features,
                data: features.map(f => ({ feature: f, value: valueOf(f) })),
                backgroundColor: (ctx) => { const v = ctx.raw && ctx.raw.value; return v ? heat(v) : th.mapEmpty; },
                borderColor: th.mapBorder,
                borderWidth: 0.5,
                hoverBorderColor: th.label,
                hoverBorderWidth: 1.5
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            devicePixelRatio: chartDpr(),
            animation: false,
            showOutline: false,
            showGraticule: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    filter: item => !!(item.raw && item.raw.value > 0),   // ชี้ประเทศที่ไม่อยู่ใน Top 10 = ไม่ขึ้นกล่อง
                    titleFont: { family: 'JetBrains Mono', size: chartFontSize() },
                    bodyFont: { family: 'JetBrains Mono', size: chartFontSize() },
                    callbacks: {
                        title: items => items.length ? items[0].chart.data.labels[items[0].dataIndex] : '',
                        label: item => ` ${fmtNum(item.raw.value)} Ticket`
                    }
                }
            },
            scales: {
                projection: { axis: 'x', projection: 'equalEarth' },
                color: { axis: 'x', display: false }
            }
        }
    });
}