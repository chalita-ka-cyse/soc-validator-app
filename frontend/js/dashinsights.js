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

    // ============ Summary ============
    const period = (start || end) ? `ในช่วงเวลาที่เลือก (${start || 'เริ่มต้น'} ถึง ${end || 'ปัจจุบัน'}) ` : 'ในช่วงที่ผ่านมา ';
    const lines = [];

    let l1 = `ภาพรวม: ${period}ระบบวิเคราะห์ Log ทั้งหมด ${fmtNum(total)} Ticket เป็นภัยคุกคามจริง (True Positive) ${fmtNum(tp)} Ticket (${insPct(tp, total)}%) และสัญญาณรบกวน (False Positive) ${fmtNum(fp)} Ticket (${insPct(fp, total)}%)`;
    if (prevRange && prevTotal > 0) {
        const tpPrev = prevItems.filter(insIsTP).length;
        const sign = changePct >= 0 ? 'เพิ่มขึ้น' : 'ลดลง';
        l1 += ` เทียบกับช่วงก่อนหน้า (${prevRange.start} ถึง ${prevRange.end}, ${fmtNum(prevTotal)} Ticket) ปริมาณ${sign} ${fmtNum(Math.abs(changePct).toFixed(0))}% และ True Positive จาก ${fmtNum(tpPrev)} เป็น ${fmtNum(tp)} Ticket`;
    }
    lines.push(l1 + ' ');

    // ความเสี่ยง: เคสเร่งด่วนขึ้นก่อนเสมอ
    if (openHigh.length > 0) {
        lines.unshift(`⚠️ เร่งด่วน: มี Ticket Critical/High ที่ยืนยันแล้วและยังไม่ปิด ${fmtNum(openHigh.length)} Ticket (Critical ${fmtNum(sevCnt(openHigh, 'critical'))}, High ${fmtNum(sevCnt(openHigh, 'high'))}) ต้องรายงาน Technology C-Cell ภายใน 1 ชม. และปิดให้ทันตาม SLA (Critical 4 ชม. / High 8 ชม.)`);
    } else if (highRisk > 0) {
        lines.push(`ความเสี่ยง: มี Ticket Critical/High ที่ยืนยันแล้ว ${fmtNum(highRisk)} Ticket และดำเนินการปิดครบแล้ว`);
    } else if (tp > 0) {
        lines.push(`ความเสี่ยง: ไม่พบ Ticket ระดับ High/Critical ที่ยืนยันแล้ว ภัยจริง ${fmtNum(tp)} Ticket อยู่ในระดับที่ระบบเสนอ (Medium ${fmtNum(mediumTp)} Ticket) ระดับ High/Critical ต้องให้ Analyst ยืนยันผลกระทบต่อบริการก่อน`);
    } else {
        lines.push('ความเสี่ยง: ไม่พบภัยคุกคามจริงในช่วงนี้ ผลวิเคราะห์ส่วนใหญ่เป็นสัญญาณรบกวนที่ระบบคัดกรองออกได้');
    }

    // สิ่งที่ต้องจับตา (จากเคสที่เป็นภัยจริงเท่านั้น)
    if (tp > 0) {
        const topTactic = insCountBy(tpItems, x => x.mitre_tactic)[0];
        const topPolicy = insCountBy(tpItems, x => x.policy_name)[0];
        const watch = [];
        if (topTactic) watch.push(`tactic ที่พบบ่อยที่สุดในภัยจริงคือ ${topTactic[0]} (${fmtNum(topTactic[1])} Ticket)`);
        if (topPolicy) watch.push(`เหตุการณ์หลักคือ "${topPolicy[0]}" (${fmtNum(topPolicy[1])} Ticket)`);
        if (watch.length) lines.push('สิ่งที่ควรจับตา: ' + watch.join(' และ ') + ' ');
        // สถานะงาน
        lines.push(openTp.length > 0
            ? `สถานะงาน: Ticket ภัยจริงที่ยังไม่ปิด ${fmtNum(openTp.length)} จาก ${fmtNum(tp)} Ticket (รอดำเนินการ ${fmtNum(pendingTp)}, กำลังดำเนินการ ${fmtNum(inProgTp)}, ยังไม่ระบุทีม ${fmtNum(noTeamTp)})`
            : `สถานะงาน: Ticket ภัยจริงทั้ง ${fmtNum(tp)} Ticket ปิดครบแล้ว`);
    }

    // คุณภาพข้อมูล: บอกตรงๆ ว่าตัวเลขเชื่อถือได้แค่ไหน
    if (reviewCnt > 0 || badHostCnt > 0) {
        const dq = [];
        if (reviewCnt > 0) dq.push(`${fmtNum(reviewCnt)} Ticket (${insPct(reviewCnt, total)}%) ติดธงรอตรวจสอบ`);
        if (badHostCnt > 0) dq.push(`${fmtNum(badHostCnt)} Ticket (${insPct(badHostCnt, total)}%) ไม่พบชื่อเครื่อง`);
        lines.push(`ข้อควรระวังข้อมูล: ${dq.join(' และ ')} ตัวเลขรายเครื่อง/รายบัญชีอาจคลาดเคลื่อนจนกว่าจะตรวจสอบหรือนำเข้าข้อมูลใหม่`);
    }
    const summary = lines.join('\n').trim();

    // ============ การ์ดข้อเสนอแนะ (เฉพาะที่เข้าเงื่อนไข เรียงตามความสำคัญ) ============
    const cards = [];   // {priority, title, color, html, text}
    const add = (priority, title, color, seg) => cards.push({ priority, title, color, html: seg.html, text: seg.text });

    // 1) งานค้าง / การยกระดับ
    if (openTp.length > 0) {
        const urgent = openHigh.length > 0;
        const evBack = [`ภัยจริงที่ยังไม่ปิด `, { b: `${fmtNum(openTp.length)} Ticket` },
            ` (รอดำเนินการ ${fmtNum(pendingTp)}, กำลังดำเนินการ ${fmtNum(inProgTp)}, ยังไม่ระบุทีม ${fmtNum(noTeamTp)})`];
        if (urgent) evBack.push(` โดยเป็น Critical/High ${fmtNum(openHigh.length)} Ticket`);
        evBack.push(urgent
            ? ' ควรรายงาน Technology C-Cell ภายใน 1 ชม. มอบหมายทีม Security/Infra ทันที และติดตามให้ปิดตาม SLA (Critical 4 ชม. / High 8 ชม.)'
            : ' ควรมอบหมายทีมรับผิดชอบ (Security/Infra) ให้ครบ และติดตามให้ปิดตาม SLA ของระดับ Ticket (Medium 24 ชม. / Low 48 ชม.)');
        add(urgent ? 1 : 3, 'Case Backlog & Escalation', urgent ? 'red' : 'amber', insSeg(...evBack));
    }

    // 2) โจมตีซ้ำที่เครื่อง/บัญชี/IP เดิม
    const ipOf = x => (String(x.source_address || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => ip !== '0.0.0.0' && ip !== '127.0.0.1');
    const repHost = insCountBy(tpItems, x => x.hostname).filter(e => e[1] >= R.repeatTp);
    const repAcct = insCountBy(tpItems, x => x.account_name).filter(e => e[1] >= R.repeatTp);
    const repIp = insCountBy(tpItems, ipOf).filter(e => e[1] >= R.repeatTp);
    if (repHost.length || repAcct.length || repIp.length) {
        const evRep = ['ภัยจริงเกิดซ้ำที่ '];
        const acts = [];
        const groups = [];
        if (repHost.length) { groups.push(['เครื่อง ', repHost]); acts.push('ตรวจ Process/Patch ของเครื่อง'); }
        if (repAcct.length) { groups.push(['บัญชี ', repAcct]); acts.push('ตรวจสอบ/รีเซ็ตรหัสผ่านและบังคับ MFA หรือ Account Lockout'); }
        if (repIp.length) { groups.push(['IP ', repIp]); acts.push('พิจารณาบล็อก IP ต้นทางที่ Firewall'); }
        groups.forEach(([label, entries], i) => {
            if (i > 0) evRep.push(' | ');
            evRep.push(label, ...insListParts(entries, R.topN, 'Ticket'));
        });
        evRep.push(' ข้อเสนอ: ' + acts.join(', '));
        add(2, 'Repeated Attack Pattern', 'red', insSeg(...evRep));
    }

    // 3) เครื่อง core ถูกโจมตีจริง
    const coreTp = tpItems.filter(x => Number(x.is_core_system) === 1);
    if (coreTp.length > 0) {
        const coreHosts = insCountBy(coreTp, x => x.hostname);
        const evCore = ['เครื่อง core ถูกโจมตีจริง ', { b: `${fmtNum(coreTp.length)} Ticket` }];
        if (coreHosts.length) evCore.push(' ได้แก่ ', ...insListParts(coreHosts, R.topN, 'Ticket'));
        evCore.push(' ข้อเสนอ: ตรวจ Patch, สิทธิ์ผู้ดูแลระบบ และ Process Execution ของเครื่องเหล่านี้ พร้อมทบทวนการบังคับใช้ MFA (ทีม Infra ร่วมกับ Security)');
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
        const evNoisy = ['กฎที่สัญญาณรบกวนสูงและไม่พบภัยจริงเลยในช่วงนี้: '];
        noisy.slice(0, 2).forEach(([name, s], i) => {
            if (i > 0) evNoisy.push(', ');
            evNoisy.push({ n: name }, ` (FP ${fmtNum(s.fp)}/${fmtNum(s.n)} Ticket, ${insPct(s.fp, s.n)}%)`);
        });
        evNoisy.push(sensitive
            ? ' ข้อเสนอ: เป็นกฎกลุ่มบัญชี/สิทธิ์ จึงไม่แนะนำ Whitelist ทั้งกฎ ให้ทบทวนเงื่อนไข/Threshold และยกเว้นเฉพาะบัญชีหรือเครื่องที่ทราบที่มา (เช่น บัญชีบริการ) แล้วแจ้ง vendor โดยตรวจย้อนหลังก่อนปรับ'
            : ' ข้อเสนอ: พิจารณาปรับ Whitelist หรือยกระดับ Threshold แล้วแจ้ง vendor โดยตรวจย้อนหลังก่อนปรับ');
        add(4, 'Detection Tuning', 'amber', insSeg(...evNoisy));
    }

    // 5) Analyst ปรับ Verdict บ่อย = กฎตัดสินอัตโนมัติอาจคลาดเคลื่อน
    const overridden = items.filter(x => x.override_verdict && x.override_verdict !== x.verdict);
    if (overridden.length >= R.overrideMin) {
        const toTp = overridden.filter(x => x.override_verdict === 'True Positive').length;
        const topOv = insCountBy(overridden, x => x.policy_name)[0];
        const evOv = ['Analyst ปรับ Verdict ', { b: `${fmtNum(overridden.length)} Ticket` }, ` (เป็น True Positive ${fmtNum(toTp)}, เป็น False Positive ${fmtNum(overridden.length - toTp)})`];
        if (topOv) evOv.push(' เหตุการณ์ที่ถูกปรับบ่อยสุดคือ ', { n: topOv[0] }, ` (${fmtNum(topOv[1])} Ticket)`);
        evOv.push(' ข้อเสนอ: ทบทวนกฎตัดสิน TP/FP ของเหตุการณ์เหล่านี้เพื่อลดงานแก้ด้วยมือ');
        add(5, 'Verdict Rule Review', 'sky', insSeg(...evOv));
    }

    // 6) การมองเห็น/คุณภาพข้อมูล (ข้อมูลไม่ครบ หรือปริมาณเปลี่ยนผิดปกติ)
    const dqEv = [], dqAct = [];
    if (total > 0 && reviewCnt / total >= R.reviewShare) dqEv.push(`${fmtNum(reviewCnt)} Ticket (${insPct(reviewCnt, total)}%) ติดธงรอตรวจสอบ`);
    if (total > 0 && badHostCnt / total >= R.unknownHostShare) dqEv.push(`${fmtNum(badHostCnt)} Ticket (${insPct(badHostCnt, total)}%) ไม่พบชื่อเครื่อง`);
    if (dqEv.length) dqAct.push('ประสาน vendor ตรวจรูปแบบรายงานที่ส่งมา และให้ Analyst ตรวจ Ticket ที่ติดธง');
    if (hasTrend && Math.abs(changePct) >= R.spikePct) {
        dqEv.push(`ปริมาณ Ticket${changePct > 0 ? 'เพิ่มขึ้น' : 'ลดลง'} ${fmtNum(Math.abs(changePct).toFixed(0))}% เทียบช่วงก่อนหน้า (${fmtNum(prevTotal)} → ${fmtNum(total)} Ticket)`);
        dqAct.push(changePct > 0
            ? 'ตรวจหาสาเหตุปริมาณที่เพิ่ม (กฎใหม่ / เหตุการณ์จริง / ต้นทางส่ง Log ซ้ำ)'
            : 'ตรวจ Log Delivery Health ว่ามี Log ขาดหายหรือไม่ (Blind Spot)');
    }
    if (dqEv.length) {
        add(6, 'Visibility & Data Quality', 'sky', insSeg('พบ ', { n: dqEv.join(' | ') }, ' ข้อเสนอ: ' + dqAct.join(' และ ')));
    }

    cards.sort((a, b) => a.priority - b.priority);
    let finalCards = cards.slice(0, R.maxCards).map(({ title, html, text }, i) => ({ title, color: R.cardColors[i % R.cardColors.length], html, text }));
    if (!finalCards.length) {
        const emptySeg = insSeg('ไม่มีเงื่อนไขใดเข้าเกณฑ์เร่งด่วนในช่วงนี้ (ไม่มีภัยจริงค้าง ไม่มีรูปแบบโจมตีซ้ำ ไม่มีกฎที่สัญญาณรบกวนผิดปกติ และข้อมูลครบถ้วนพอ) ให้เฝ้าระวังตามปกติ');
        finalCards = [{ title: 'No Urgent Action', color: 'emerald', html: emptySeg.html, text: emptySeg.text }];
    }
    return { summary, cards: finalCards };
}
