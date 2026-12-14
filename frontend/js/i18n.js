// 🌐 สลับภาษา TH / EN (เพิ่ม 14 ธ.ค. 2026 สำหรับผู้บริหาร C-Cell ที่ไม่อ่านภาษาไทย)
// ใช้: T('ข้อความไทย', 'English text') คืนข้อความตามภาษาที่เลือก (ทั้งสองภาษาอยู่คู่กันตรงจุดที่ใช้ แก้คำแปลที่นั่นได้เลย)
// ข้อความคงที่ใน index.html: ใส่ data-en="..." (ข้อความ) / data-en-title="..." (tooltip) / data-en-placeholder="..." ข้อความไทยเดิมถูกจำไว้ใน data-th เอง
// data-en แทนข้อความทั้งก้อน (textContent) ถ้าในธาตุมีไอคอน/ธาตุย่อยที่มี id ให้ห่อเฉพาะข้อความด้วย <span data-en>
// จำภาษาที่เลือกใน localStorage 'soc_lang' (ค่าเริ่มต้น th) ตอนนี้แปลแล้ว: หัวโปรแกรม, Tab Executive, โหมดพรีเซนต์, PDF Executive, Tab Dashboard, PDF Internal
// smoke test เช็กว่าทุก T() มีครบสองภาษา
const LANG_KEY = 'soc_lang';

// ภาษาปัจจุบัน 'th' หรือ 'en'
function getLang() {
    try { return localStorage.getItem(LANG_KEY) === 'en' ? 'en' : 'th'; } catch (e) { return 'th'; }
}

// บอก backend ว่าเลือกภาษาไหน ผ่าน cookie soc_lang (เฟส 3c: main.py แปลข้อความ error เป็นอังกฤษเมื่อเป็น en)
function syncLangCookie() {
    try {
        const secure = location.protocol === 'https:' ? '; Secure' : '';
        document.cookie = `${LANG_KEY}=${getLang()}; path=/; max-age=31536000; SameSite=Strict${secure}`;
    } catch (e) { /* ตั้ง cookie ไม่ได้ = error จาก server เป็นภาษาไทย */ }
}
syncLangCookie();

// คืนข้อความตามภาษาที่เลือก (ถ้าไม่มีคำแปลอังกฤษใช้ภาษาไทย)
function T(th, en) {
    return getLang() === 'en' && en ? en : th;
}

// ใส่ข้อความคงที่ใน HTML ตามภาษา (ธาตุที่มี data-en / data-en-title)
function applyStaticLang() {
    const en = getLang() === 'en';
    document.documentElement.lang = en ? 'en' : 'th';
    document.querySelectorAll('[data-en]').forEach(el => {
        if (el.dataset.th === undefined) el.dataset.th = el.textContent;
        el.textContent = en ? el.dataset.en : el.dataset.th;
    });
    document.querySelectorAll('[data-en-title]').forEach(el => {
        if (el.dataset.thTitle === undefined) el.dataset.thTitle = el.getAttribute('title') || '';
        el.setAttribute('title', en ? el.dataset.enTitle : el.dataset.thTitle);
    });
    document.querySelectorAll('[data-en-placeholder]').forEach(el => {
        if (el.dataset.thPlaceholder === undefined) el.dataset.thPlaceholder = el.getAttribute('placeholder') || '';
        el.setAttribute('placeholder', en ? el.dataset.enPlaceholder : el.dataset.thPlaceholder);
    });
    const th = document.getElementById('langBtnTh');
    const enBtn = document.getElementById('langBtnEn');
    if (th) th.className = en ? 'glass-seg-btn' : 'glass-seg-btn is-on';
    if (enBtn) enBtn.className = en ? 'glass-seg-btn is-on' : 'glass-seg-btn';
}

// สลับภาษาแล้วจำค่าไว้ วาดหน้า Executive / Dashboard / History / รายละเอียด Ticket ใหม่ถ้าเปิดอยู่
function setLang(lang) {
    try { localStorage.setItem(LANG_KEY, lang === 'en' ? 'en' : 'th'); } catch (e) { /* บันทึกไม่ได้ก็ใช้ได้ แต่ไม่จำค่า */ }
    syncLangCookie();
    applyStaticLang();
    const execPage = document.getElementById('mainPage-executive');
    if (execPage && !execPage.classList.contains('hidden') && typeof renderExecutiveReport === 'function') renderExecutiveReport();
    const dashPage = document.getElementById('mainPage-dashboard');
    if (dashPage && !dashPage.classList.contains('hidden') && typeof loadInternalDashboardData === 'function') loadInternalDashboardData();
    const histPage = document.getElementById('mainPage-history');
    if (histPage && !histPage.classList.contains('hidden') && typeof filterHistoryTable === 'function') filterHistoryTable();
    const ipPage = document.getElementById('mainPage-ipcheck');
    if (ipPage && !ipPage.classList.contains('hidden')) {
        if (typeof ipUpdateCount === 'function') ipUpdateCount();
        if (typeof ipRenderTable === 'function') ipRenderTable();
    }
    const adminModal = document.getElementById('adminModal');
    if (adminModal && !adminModal.classList.contains('hidden') && typeof adminLoadUsers === 'function') adminLoadUsers();
    const caseModal = document.getElementById('caseDetailModal');
    if (caseModal && !caseModal.classList.contains('hidden') && !caseModal.querySelector('[id^="cdf_"]') && typeof renderCaseDetail === 'function') renderCaseDetail(false);
}

document.addEventListener('DOMContentLoaded', applyStaticLang);
