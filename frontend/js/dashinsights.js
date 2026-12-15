// =========================================================
// 🧠 DASHBOARD INSIGHTS MODULE (js/dashinsights.js) - Tab 2
// สร้างร่าง "Summary & Case Findings" และการ์ด "Recommended Security Tuning Actions"
// ด้วยกฎจากข้อมูลเคสในช่วงวันที่ที่เลือก (เทียบช่วงก่อนหน้าที่ยาวเท่ากัน) มุมมอง Cyber Security Manager
// ไม่ใช้ AI และไม่แตะ Verdict / Severity: ตัวเลขทุกตัวนับจากข้อมูลจริงใน DB
// ผลลัพธ์ส่งให้ dashnotes.js แสดงเป็นร่างอัตโนมัติ (Analyst แก้เองแล้วบันทึกได้)
// =========================================================

// 🎚️ เกณฑ์ของกฎทั้งหมดอยู่ที่นี่ที่เดียว ปรับตัวเลขได้เลย
const INSIGHT_RULES = {
    fpRate: 0.8,           // กฎที่ False Positive >= 80% ของ Ticket ทั้งหมดของกฎนั้น ...
    fpMinCases: 10,        // ... และมีอย่างน้อย 10 Ticket ... (และไม่มี True Positive เลยในช่วงนั้น) = เข้าข่ายควรปรับกฎ
    repeatTp: 3,           // True Positive ซ้ำที่เครื่อง/บัญชี/IP เดิมตั้งแต่ 3 Ticket = รูปแบบโจมตีซ้ำ
    reviewShare: 0.2,      // Ticket ติดธง "รอตรวจสอบ" >= 20%
    unknownHostShare: 0.2, // Ticket ที่ไม่พบชื่อเครื่อง >= 20%
    spikePct: 50,          // ปริมาณ Ticket เปลี่ยนจากช่วงก่อนหน้า >= 50% (ต้องมี Ticket ช่วงก่อนหน้าอย่างน้อย spikeMinPrev)
    spikeMinPrev: 10,
    overrideMin: 3,        // Analyst ปรับ Verdict ตั้งแต่ 3 Ticket
    topN: 3,               // แสดงรายชื่อเครื่อง/บัญชี/IP สูงสุดกี่รายการต่อการ์ด
    maxCards: 5,
    // สีการ์ดตามลำดับความสำคัญ (ใบที่ 1 = เร่งด่วนที่สุด): แดง เหลือง ฟ้า ขาว(ธีมสว่างเป็นดำ) เขียว
    cardColors: ['red', 'amber', 'sky', 'white', 'emerald']
};

// กฎกลุ่มบัญชี/สิทธิ์/การเข้าระบบ: ไม่แนะนำ Whitelist ทั้งกฎ (อาจบังตาทีม SOC เอง)
const INSIGHT_SENSITIVE_RE = /password|credential|logon|login|account|privileg|admin|domain|kerberos|ntlm|brute|lockout|group|ssh/i;

// คำค้นชื่อ policy ที่ระบบตัดสิน True Positive อัตโนมัติ ต้องตรงกับ VERDICT_POLICY_KEYWORDS ใน backend/log_parser.py (smoke test เช็กให้)
// ใช้ในการ์ด Verdict Rule Review: Ticket เก่า (ก่อนเพิ่มคำค้น) ที่ Analyst ปรับเป็น TP แต่กฎปัจจุบันตัดสิน TP ให้แล้ว ไม่ต้องทบทวนกฎซ้ำ
const INSIGHT_TP_POLICY_KEYWORDS = [
    'credential dumper', 'failed ssh', 'brute force', 'vssadmin', 'petitpotam', 'ntlm relay',
    'password spraying', 'mimikatz', 'hash passing', 'unpac-the-hash', 'cobalt strike', 'cryptocurrency mining',
    'log clearing', 'pre-authentication', 'unified messaging', 'threat detected and not remediated',
    'lsass', 'dcsync', 'ntds', 'golden ticket', 'kerberoast', 'as-rep', 'pass the hash', 'ransomware', 'web shell'
];
// ชื่อ policy ของ Ticket นี้ตรงคำค้น TP ของกฎปัจจุบันหรือไม่
function insRuleSaysTP(x) {
    const p = String(x.policy_name || '').toLowerCase();
    return INSIGHT_TP_POLICY_KEYWORDS.some(k => p.includes(k));
}

// Verdict สุดท้ายของ Ticket (Override ถ้ามี ไม่งั้นใช้ของระบบ)
function insVerdict(x) { return x.override_verdict || x.verdict; }
// Ticket นี้เป็น True Positive (หลังพิจารณา Override) หรือไม่
function insIsTP(x) { return insVerdict(x) === 'True Positive'; }
// ค่าว่าง/UNKNOWN/N/A ถือว่าข้อมูลไม่ครบ
function insBadValue(v) {
    const s = String(v || '').trim().toUpperCase();
    return !s || s === 'UNKNOWN' || s === 'N/A';
}
// คำนวณเปอร์เซ็นต์ a ต่อ b เป็นข้อความทศนิยม 1 ตำแหน่ง (b เป็น 0 ได้ 0.0)
function insPct(a, b) { return b > 0 ? fmtNum((a / b * 100).toFixed(1)) : '0.0'; }

// นับตามคีย์ (ข้ามค่าว่าง/UNKNOWN/N/A) คืน [[ชื่อ, จำนวน], ...] เรียงมากไปน้อย
function insCountBy(list, keyFn) {
    const map = {};
    list.forEach(x => {
        const keys = [].concat(keyFn(x) || []);
        new Set(keys).forEach(k => { if (!insBadValue(k)) map[k] = (map[k] || 0) + 1; });
    });
    return Object.entries(map).sort((a, b) => b[1] - a[1]);
}

// seg(...) รับข้อความธรรมดา, {b: 'ตัวเลข/จำนวน ตัวหนา'} หรือ {n: 'ชื่อเครื่อง/บัญชี/เหตุการณ์ สีเด่นไม่หนา'} คืน {html, text} (ข้อความจาก log ผ่าน escapeHtml เสมอ)
function insSeg(...parts) {
    return {
        html: parts.map(p => typeof p === 'string' ? escapeHtml(p)
            : (p.n !== undefined ? `<span class="dash-em">${escapeHtml(p.n)}</span>` : `<strong>${escapeHtml(p.b)}</strong>`)).join(''),
        text: parts.map(p => typeof p === 'string' ? p : (p.n !== undefined ? p.n : p.b)).join('')
    };
}

// รายการแบบ "A" (3 เคส), "B" (2 เคส) เป็นชิ้นส่วนให้ insSeg
function insListParts(entries, n, unit) {
    const parts = [];
    entries.slice(0, n).forEach(([name, cnt], i) => {
        if (i > 0) parts.push(', ');
        parts.push({ n: name }, ` (${fmtNum(cnt)} ${unit})`);
    });
    return parts;
}

// ช่วงก่อนหน้าที่ยาวเท่ากับช่วงที่เลือก (ต้องเลือกวันที่ทั้งสองฝั่ง) คืน null ถ้าเทียบไม่ได้
function insPreviousRange(start, end) {
    if (!start || !end) return null;
    const t = s => { const [y, m, d] = s.split('-').map(Number); return Date.UTC(y, m - 1, d); };
    const f = ms => new Date(ms).toISOString().slice(0, 10);
    const days = Math.round((t(end) - t(start)) / 86400000) + 1;
    if (!(days >= 1)) return null;
    return { start: f(t(start) - days * 86400000), end: f(t(start) - 86400000), days };
}

// คัด Ticket ที่เหตุการณ์อยู่ในช่วงวันที่ที่ให้
function insItemsInRange(allItems, range) {
    if (!range) return [];
    return allItems.filter(x => {
        const d = String(x.event_timestamp || x.created_at || '').substr(0, 10);
        return d && d >= range.start && d <= range.end;
    });
}

// ---------- ตัวสร้างหลัก ----------
// items = เคสในช่วงที่เลือก, prevItems/prevRange = ช่วงก่อนหน้า (ถ้าเทียบได้)
function buildDashboardInsights(items, prevItems, prevRange, start, end) {
    const R = INSIGHT_RULES;
    const total = items.length;
    const tpItems = items.filter(insIsTP);
    const fpItems = items.filter(x => insVerdict(x) === 'False Positive');
    const tp = tpItems.length, fp = fpItems.length;
    const sevCnt = (list, s) => list.filter(x => sevOf(x) === s).length;
    const critical = sevCnt(items, 'critical'), high = sevCnt(items, 'high');
    const highRisk = critical + high;
    const mediumTp = sevCnt(tpItems, 'medium');

    const openTp = tpItems.filter(x => (x.status || 'pending') !== 'closed');
    const openHigh = openTp.filter(x => ['critical', 'high'].includes(sevOf(x)));
    const pendingTp = openTp.filter(x => (x.status || 'pending') === 'pending').length;
    const inProgTp = openTp.length - pendingTp;
    const noTeamTp = openTp.filter(x => !String(x.assigned_team || '').trim()).length;

    const reviewCnt = items.filter(x => x.needs_review).length;
    const badHostCnt = items.filter(x => insBadValue(x.hostname)).length;
    const prevTotal = prevItems ? prevItems.length : 0;
    const changePct = prevTotal > 0 ? (total - prevTotal) / prevTotal * 100 : null;
    const hasTrend = prevRange && prevTotal >= R.spikeMinPrev && changePct !== null;

    // ============ Summary ============ (ภาษาตามปุ่ม TH/EN; ป้ายหน้าบรรทัดต้องตรง DASH_SUMMARY_LABEL_RE ใน dashnotes.js)
    const pStart = start || T('เริ่มต้น', 'start'), pEnd = end || T('ปัจจุบัน', 'today');
    const period = (start || end) ? T(`ในช่วงเวลาที่เลือก (${pStart} ถึง ${pEnd}) `, `In the selected period (${pStart} to ${pEnd}), `) : T('ในช่วงที่ผ่านมา ', 'Over the period, ');
    const lines = [];
    const nTotal = fmtNum(total), nTp = fmtNum(tp), nFp = fmtNum(fp), pTp = insPct(tp, total), pFp = insPct(fp, total);

    let l1 = T(`ภาพรวม: ${period}ระบบวิเคราะห์ Log ทั้งหมด ${nTotal} Ticket เป็นภัยคุกคามจริง (True Positive) ${nTp} Ticket (${pTp}%) และสัญญาณรบกวน (False Positive) ${nFp} Ticket (${pFp}%)`,
        `Overview: ${period}the system analyzed ${nTotal} Tickets: ${nTp} real threats (True Positive, ${pTp}%) and ${nFp} noise (False Positive, ${pFp}%).`);
    if (prevRange && prevTotal > 0) {
        const tpPrev = fmtNum(prevItems.filter(insIsTP).length);
        const up = changePct >= 0;
        const chg = fmtNum(Math.abs(changePct).toFixed(0)), nPrev = fmtNum(prevTotal), ps = prevRange.start, pe = prevRange.end;
        l1 += T(` เทียบกับช่วงก่อนหน้า (${ps} ถึง ${pe}, ${nPrev} Ticket) ปริมาณ${up ? 'เพิ่มขึ้น' : 'ลดลง'} ${chg}% และ True Positive จาก ${tpPrev} เป็น ${nTp} Ticket`,
            ` Compared with the previous period (${ps} to ${pe}, ${nPrev} Tickets), volume ${up ? 'rose' : 'fell'} ${chg}% and True Positives went from ${tpPrev} to ${nTp}.`);
    }
    lines.push(l1 + ' ');

    // ความเสี่ยง: เคสเร่งด่วนขึ้นก่อนเสมอ
    if (openHigh.length > 0) {
        const nOpen = fmtNum(openHigh.length), nC = fmtNum(sevCnt(openHigh, 'critical')), nH = fmtNum(sevCnt(openHigh, 'high'));
        lines.unshift(T(`⚠️ เร่งด่วน: มี Ticket Critical/High ที่ยืนยันแล้วและยังไม่ปิด ${nOpen} Ticket (Critical ${nC}, High ${nH}) ต้องรายงาน Technology C-Cell ภายใน 1 ชม. และปิดให้ทันตาม SLA (Critical 4 ชม. / High 8 ชม.)`,
            `⚠️ Urgent: ${nOpen} confirmed Critical/High Tickets are still open (Critical ${nC}, High ${nH}). Report to Technology C-Cell within 1 hour and close within SLA (Critical 4 h / High 8 h).`));
    } else if (highRisk > 0) {
        lines.push(T(`ความเสี่ยง: มี Ticket Critical/High ที่ยืนยันแล้ว ${fmtNum(highRisk)} Ticket และดำเนินการปิดครบแล้ว`,
            `Risk: ${fmtNum(highRisk)} confirmed Critical/High Tickets, all closed.`));
    } else if (tp > 0) {
        lines.push(T(`ความเสี่ยง: ไม่พบ Ticket ระดับ High/Critical ที่ยืนยันแล้ว ภัยจริง ${nTp} Ticket อยู่ในระดับที่ระบบเสนอ (Medium ${fmtNum(mediumTp)} Ticket) ระดับ High/Critical ต้องให้ Analyst ยืนยันผลกระทบต่อบริการก่อน`,
            `Risk: no confirmed High/Critical Tickets. The ${nTp} real threats are at the system-proposed level (Medium ${fmtNum(mediumTp)}); High/Critical requires an Analyst to confirm service impact.`));
    } else {
        lines.push(T('ความเสี่ยง: ไม่พบภัยคุกคามจริงในช่วงนี้ ผลวิเคราะห์ส่วนใหญ่เป็นสัญญาณรบกวนที่ระบบคัดกรองออกได้',
            'Risk: no real threats in this period; most results were noise filtered out by the system.'));
    }

    // สิ่งที่ต้องจับตา (จากเคสที่เป็นภัยจริงเท่านั้น)
    if (tp > 0) {
        const topTactic = insCountBy(tpItems, x => x.mitre_tactic)[0];
        const topPolicy = insCountBy(tpItems, x => x.policy_name)[0];
        const watch = [];
        if (topTactic) watch.push(T(`tactic ที่พบบ่อยที่สุดในภัยจริงคือ ${topTactic[0]} (${fmtNum(topTactic[1])} Ticket)`, `the most common tactic among real threats is ${topTactic[0]} (${fmtNum(topTactic[1])} Tickets)`));
        if (topPolicy) watch.push(T(`เหตุการณ์หลักคือ "${topPolicy[0]}" (${fmtNum(topPolicy[1])} Ticket)`, `the main event is "${topPolicy[0]}" (${fmtNum(topPolicy[1])} Tickets)`));
        if (watch.length) lines.push(T('สิ่งที่ควรจับตา: ', 'Watch: ') + watch.join(T(' และ ', ' and ')) + ' ');
        // สถานะงาน
        const nOpenTp = fmtNum(openTp.length), nPend = fmtNum(pendingTp), nProg = fmtNum(inProgTp), nNoTeam = fmtNum(noTeamTp);
        lines.push(openTp.length > 0
            ? T(`สถานะงาน: Ticket ภัยจริงที่ยังไม่ปิด ${nOpenTp} จาก ${nTp} Ticket (รอดำเนินการ ${nPend}, กำลังดำเนินการ ${nProg}, ยังไม่ระบุทีม ${nNoTeam})`,
                `Work Status: ${nOpenTp} of ${nTp} real-threat Tickets are still open (Pending ${nPend}, In Progress ${nProg}, no team ${nNoTeam}).`)
            : T(`สถานะงาน: Ticket ภัยจริงทั้ง ${nTp} Ticket ปิดครบแล้ว`, `Work Status: all ${nTp} real-threat Tickets are closed.`));
    }

    // คุณภาพข้อมูล: บอกตรงๆ ว่าตัวเลขเชื่อถือได้แค่ไหน
    const reviewText = () => T(`${fmtNum(reviewCnt)} Ticket (${insPct(reviewCnt, total)}%) ติดธงรอตรวจสอบ`, `${fmtNum(reviewCnt)} Tickets (${insPct(reviewCnt, total)}%) flagged for review`);
    const badHostText = () => T(`${fmtNum(badHostCnt)} Ticket (${insPct(badHostCnt, total)}%) ไม่พบชื่อเครื่อง`, `${fmtNum(badHostCnt)} Tickets (${insPct(badHostCnt, total)}%) have no hostname`);
    if (reviewCnt > 0 || badHostCnt > 0) {
        const dq = [];
        if (reviewCnt > 0) dq.push(reviewText());
        if (badHostCnt > 0) dq.push(badHostText());
        const dqText = dq.join(T(' และ ', ' and '));
        lines.push(T(`ข้อควรระวังข้อมูล: ${dqText} ตัวเลขรายเครื่อง/รายบัญชีอาจคลาดเคลื่อนจนกว่าจะตรวจสอบหรือนำเข้าข้อมูลใหม่`,
            `Data Caveat: ${dqText}. Per-host/per-account figures may be off until reviewed or re-imported.`));
    }
    const summary = lines.join('\n').trim();

    // ============ การ์ดข้อเสนอแนะ (เฉพาะที่เข้าเงื่อนไข เรียงตามความสำคัญ) ============
    // ส่วนข้อเสนอขึ้นต้น "ข้อเสนอ:" / "Recommendation:" (dashSplitProposal ใน dashnotes.js แยกตรงคำนี้)
    const REC = T(' ข้อเสนอ: ', ' Recommendation: ');
    const cards = [];   // {priority, title, color, html, text}
    const add = (priority, title, color, seg) => cards.push({ priority, title, color, html: seg.html, text: seg.text });

    // 1) งานค้าง / การยกระดับ
    if (openTp.length > 0) {
        const urgent = openHigh.length > 0;
        const nPend = fmtNum(pendingTp), nProg = fmtNum(inProgTp), nNoTeam = fmtNum(noTeamTp);
        const evBack = [T('ภัยจริงที่ยังไม่ปิด ', 'Open real threats: '), { b: T(`${fmtNum(openTp.length)} Ticket`, `${fmtNum(openTp.length)} Tickets`) },
            T(` (รอดำเนินการ ${nPend}, กำลังดำเนินการ ${nProg}, ยังไม่ระบุทีม ${nNoTeam})`, ` (Pending ${nPend}, In Progress ${nProg}, no team ${nNoTeam})`)];
        if (urgent) evBack.push(T(` โดยเป็น Critical/High ${fmtNum(openHigh.length)} Ticket`, `, of which ${fmtNum(openHigh.length)} are Critical/High.`));
        evBack.push(urgent
            ? T(' ควรรายงาน Technology C-Cell ภายใน 1 ชม. มอบหมายทีม Security/Infra ทันที และติดตามให้ปิดตาม SLA (Critical 4 ชม. / High 8 ชม.)',
                ' Report to Technology C-Cell within 1 hour, assign Security/Infra immediately, and track closure within SLA (Critical 4 h / High 8 h).')
            : T(' ควรมอบหมายทีมรับผิดชอบ (Security/Infra) ให้ครบ และติดตามให้ปิดตาม SLA ของระดับ Ticket (Medium 24 ชม. / Low 48 ชม.)',
                ' Assign an owning team (Security/Infra) to every Ticket and track closure within SLA (Medium 24 h / Low 48 h).'));
        add(urgent ? 1 : 3, 'Case Backlog & Escalation', urgent ? 'red' : 'amber', insSeg(...evBack));
    }

    // 2) โจมตีซ้ำที่เครื่อง/บัญชี/IP เดิม
    const ipOf = x => (String(x.source_address || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => ip !== '0.0.0.0' && ip !== '127.0.0.1');
    const repHost = insCountBy(tpItems, x => x.hostname).filter(e => e[1] >= R.repeatTp);
    const repAcct = insCountBy(tpItems, x => x.account_name).filter(e => e[1] >= R.repeatTp);
    const repIp = insCountBy(tpItems, ipOf).filter(e => e[1] >= R.repeatTp);
    if (repHost.length || repAcct.length || repIp.length) {
        const evRep = [T('ภัยจริงเกิดซ้ำที่ ', 'Real threats repeat at ')];
        const acts = [];
        const groups = [];
        if (repHost.length) { groups.push([T('เครื่อง ', 'host '), repHost]); acts.push(T('ตรวจ Process/Patch ของเครื่อง', 'check host processes/patches')); }
        if (repAcct.length) { groups.push([T('บัญชี ', 'account '), repAcct]); acts.push(T('ตรวจสอบ/รีเซ็ตรหัสผ่านและบังคับ MFA หรือ Account Lockout', 'review/reset passwords and enforce MFA or Account Lockout')); }
        if (repIp.length) { groups.push(['IP ', repIp]); acts.push(T('พิจารณาบล็อก IP ต้นทางที่ Firewall', 'consider blocking source IPs at the Firewall')); }
        groups.forEach(([label, entries], i) => {
            if (i > 0) evRep.push(' | ');
            evRep.push(label, ...insListParts(entries, R.topN, T('Ticket', 'Tickets')));
        });
        evRep.push(REC + acts.join(', '));
        add(2, 'Repeated Attack Pattern', 'red', insSeg(...evRep));
    }

    // 3) เครื่อง core ถูกโจมตีจริง
    const coreTp = tpItems.filter(x => Number(x.is_core_system) === 1);
    if (coreTp.length > 0) {
        const coreHosts = insCountBy(coreTp, x => x.hostname);
        const evCore = [T('เครื่อง core ถูกโจมตีจริง ', 'Core hosts actually attacked: '), { b: T(`${fmtNum(coreTp.length)} Ticket`, `${fmtNum(coreTp.length)} Tickets`) }];
        if (coreHosts.length) evCore.push(T(' ได้แก่ ', ', namely '), ...insListParts(coreHosts, R.topN, T('Ticket', 'Tickets')));
        evCore.push(REC + T('ตรวจ Patch, สิทธิ์ผู้ดูแลระบบ และ Process Execution ของเครื่องเหล่านี้ พร้อมทบทวนการบังคับใช้ MFA (ทีม Infra ร่วมกับ Security)',
            'check patches, admin privileges and process execution on these hosts, and review MFA enforcement (Infra with Security).'));
        add(3, 'Core Asset Hardening', 'red', insSeg(...evCore));
    }

    // 4) ปรับกฎตรวจจับที่ให้สัญญาณรบกวนสูง (เฉพาะกฎที่ไม่มี True Positive เลยในช่วงนี้)
    const byPolicy = {};
    items.forEach(x => {
        const p = String(x.policy_name || '').trim();
        if (!p) return;
        const stat = byPolicy[p] || (byPolicy[p] = { n: 0, fp: 0, tp: 0 });
        stat.n++;
        if (insVerdict(x) === 'False Positive') stat.fp++;
        if (insIsTP(x)) stat.tp++;
    });
    const noisy = Object.entries(byPolicy)
        .filter(([, s]) => s.n >= R.fpMinCases && s.fp / s.n >= R.fpRate && s.tp === 0)
        .sort((a, b) => b[1].n - a[1].n);
    if (noisy.length > 0) {
        const sensitive = INSIGHT_SENSITIVE_RE.test(noisy[0][0]);
        const evNoisy = [T('กฎที่สัญญาณรบกวนสูงและไม่พบภัยจริงเลยในช่วงนี้: ', 'High-noise rules with no real threats in this period: ')];
        noisy.slice(0, 2).forEach(([name, s], i) => {
            if (i > 0) evNoisy.push(', ');
            evNoisy.push({ n: name }, ` (FP ${fmtNum(s.fp)}/${fmtNum(s.n)} Ticket, ${insPct(s.fp, s.n)}%)`);
        });
        evNoisy.push(REC + (sensitive
            ? T('เป็นกฎกลุ่มบัญชี/สิทธิ์ จึงไม่แนะนำ Whitelist ทั้งกฎ ให้ทบทวนเงื่อนไข/Threshold และยกเว้นเฉพาะบัญชีหรือเครื่องที่ทราบที่มา (เช่น บัญชีบริการ) แล้วแจ้ง vendor โดยตรวจย้อนหลังก่อนปรับ',
                'this is an account/privilege rule, so whitelisting the whole rule is not advised. Review its conditions/threshold and exclude only known accounts or hosts (e.g. service accounts), then inform the vendor after a look-back check.')
            : T('พิจารณาปรับ Whitelist หรือยกระดับ Threshold แล้วแจ้ง vendor โดยตรวจย้อนหลังก่อนปรับ',
                'consider a whitelist or a higher threshold, then inform the vendor after a look-back check.')));
        add(4, 'Detection Tuning', 'amber', insSeg(...evNoisy));
    }

    // 5) Analyst ปรับ Verdict บ่อย = กฎตัดสินอัตโนมัติอาจคลาดเคลื่อน
    //    ไม่นับ Ticket ที่ Analyst ปรับเป็น TP และกฎปัจจุบันตัดสิน TP ให้แล้ว (Ticket เก่าก่อนเพิ่มคำค้น เช่น Password spraying)
    const overriddenAll = items.filter(x => x.override_verdict && x.override_verdict !== x.verdict);
    const ruleFixed = overriddenAll.filter(x => x.override_verdict === 'True Positive' && insRuleSaysTP(x));
    const overridden = overriddenAll.filter(x => !ruleFixed.includes(x));
    if (overridden.length >= R.overrideMin) {
        const toTp = overridden.filter(x => x.override_verdict === 'True Positive').length;
        const topOv = insCountBy(overridden, x => x.policy_name)[0];
        const nToTp = fmtNum(toTp), nToFp = fmtNum(overridden.length - toTp);
        const evOv = [T('Analyst ปรับ Verdict ', 'Analysts changed the Verdict on '), { b: T(`${fmtNum(overridden.length)} Ticket`, `${fmtNum(overridden.length)} Tickets`) },
            T(` (เป็น True Positive ${nToTp}, เป็น False Positive ${nToFp})`, ` (to True Positive ${nToTp}, to False Positive ${nToFp})`)];
        if (ruleFixed.length) evOv.push(T(` ไม่นับอีก ${fmtNum(ruleFixed.length)} Ticket ที่กฎปัจจุบันตัดสินเป็น True Positive ตรงกับ Analyst แล้ว`,
            `, excluding ${fmtNum(ruleFixed.length)} more Tickets that the current rule already marks True Positive`));
        if (topOv) evOv.push(T(' เหตุการณ์ที่ถูกปรับบ่อยสุดคือ ', '. Most changed event: '), { n: topOv[0] }, T(` (${fmtNum(topOv[1])} Ticket)`, ` (${fmtNum(topOv[1])} Tickets).`));
        evOv.push(REC + T('ทบทวนกฎตัดสิน TP/FP ของเหตุการณ์เหล่านี้เพื่อลดงานแก้ด้วยมือ', 'review the TP/FP rules for these events to reduce manual corrections.'));
        add(5, 'Verdict Rule Review', 'sky', insSeg(...evOv));
    }

    // 6) การมองเห็น/คุณภาพข้อมูล (ข้อมูลไม่ครบ หรือปริมาณเปลี่ยนผิดปกติ)
    const dqEv = [], dqAct = [];
    if (total > 0 && reviewCnt / total >= R.reviewShare) dqEv.push(reviewText());
    if (total > 0 && badHostCnt / total >= R.unknownHostShare) dqEv.push(badHostText());
    if (dqEv.length) dqAct.push(T('ประสาน vendor ตรวจรูปแบบรายงานที่ส่งมา และให้ Analyst ตรวจ Ticket ที่ติดธง', 'ask the vendor to check its report format and have Analysts review flagged Tickets'));
    if (hasTrend && Math.abs(changePct) >= R.spikePct) {
        const up = changePct > 0, chg = fmtNum(Math.abs(changePct).toFixed(0)), nPrev = fmtNum(prevTotal);
        dqEv.push(T(`ปริมาณ Ticket${up ? 'เพิ่มขึ้น' : 'ลดลง'} ${chg}% เทียบช่วงก่อนหน้า (${nPrev} → ${nTotal} Ticket)`,
            `Ticket volume ${up ? 'rose' : 'fell'} ${chg}% vs the previous period (${nPrev} → ${nTotal} Tickets)`));
        dqAct.push(up
            ? T('ตรวจหาสาเหตุปริมาณที่เพิ่ม (กฎใหม่ / เหตุการณ์จริง / ต้นทางส่ง Log ซ้ำ)', 'find the cause of the increase (new rule / real events / duplicate log delivery)')
            : T('ตรวจ Log Delivery Health ว่ามี Log ขาดหายหรือไม่ (Blind Spot)', 'check Log Delivery Health for missing logs (blind spot)'));
    }
    if (dqEv.length) {
        add(6, 'Visibility & Data Quality', 'sky', insSeg(T('พบ ', 'Found: '), { n: dqEv.join(' | ') }, REC + dqAct.join(T(' และ ', ' and '))));
    }

    cards.sort((a, b) => a.priority - b.priority);
    let finalCards = cards.slice(0, R.maxCards).map(({ title, html, text }, i) => ({ title, color: R.cardColors[i % R.cardColors.length], html, text }));
    if (!finalCards.length) {
        const emptySeg = insSeg(T('ไม่มีเงื่อนไขใดเข้าเกณฑ์เร่งด่วนในช่วงนี้ (ไม่มีภัยจริงค้าง ไม่มีรูปแบบโจมตีซ้ำ ไม่มีกฎที่สัญญาณรบกวนผิดปกติ และข้อมูลครบถ้วนพอ) ให้เฝ้าระวังตามปกติ',
            'No condition meets the urgent criteria in this period (no open real threats, no repeated attack pattern, no abnormally noisy rule, and data is complete enough). Continue normal monitoring.'));
        finalCards = [{ title: 'No Urgent Action', color: 'emerald', html: emptySeg.html, text: emptySeg.text }];
    }
    return { summary, cards: finalCards };
}
