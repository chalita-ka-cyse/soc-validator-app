// 🌐 สลับภาษา TH / EN (เพิ่ม 14 ธ.ค. 2026 สำหรับผู้บริหาร C-Cell ที่ไม่อ่านภาษาไทย)
// ใช้: T('ข้อความไทย', 'English text') คืนข้อความตามภาษาที่เลือก (ทั้งสองภาษาอยู่คู่กันตรงจุดที่ใช้ แก้คำแปลที่นั่นได้เลย)
// ข้อความคงที่ใน index.html: ใส่ data-en="..." (ข้อความ) / data-en-title="..." (tooltip) ข้อความไทยเดิมถูกจำไว้ใน data-th เอง
// จำภาษาที่เลือกใน localStorage 'soc_lang' (ค่าเริ่มต้น th) ตอนนี้แปลแล้ว: หัวโปรแกรม, Tab Executive, โหมดพรีเซนต์, PDF Executive, Tab Dashboard, PDF Internal
// smoke test เช็กว่าทุก T() มีครบสองภาษา
const LANG_KEY = 'soc_lang';

// ภาษาปัจจุบัน 'th' หรือ 'en'
function getLang() {
    try { return localStorage.getItem(LANG_KEY) === 'en' ? 'en' : 'th'; } catch (e) { return 'th'; }
}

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
    const th = document.getElementById('langBtnTh');
    const enBtn = document.getElementById('langBtnEn');
    if (th) th.className = en ? 'glass-seg-btn' : 'glass-seg-btn is-on';
    if (enBtn) enBtn.className = en ? 'glass-seg-btn is-on' : 'glass-seg-btn';
}

// สลับภาษาแล้วจำค่าไว้ วาดหน้า Executive / Dashboard ใหม่ถ้าเปิดอยู่
function setLang(lang) {
    try { localStorage.setItem(LANG_KEY, lang === 'en' ? 'en' : 'th'); } catch (e) { /* บันทึกไม่ได้ก็ใช้ได้ แต่ไม่จำค่า */ }
    applyStaticLang();
    const execPage = document.getElementById('mainPage-executive');
    if (execPage && !execPage.classList.contains('hidden') && typeof renderExecutiveReport === 'function') renderExecutiveReport();
    const dashPage = document.getElementById('mainPage-dashboard');
    if (dashPage && !dashPage.classList.contains('hidden') && typeof loadInternalDashboardData === 'function') loadInternalDashboardData();
}

document.addEventListener('DOMContentLoaded', applyStaticLang);
