// เก็บ URL ของ Backend
const CONFIG = {
    API_BASE_URL: '/api/v1'   // path สัมพัทธ์: เรียกเซิร์ฟเวอร์เดียวกับที่เปิดหน้าเว็บ (ไม่ข้ามโดเมน จึงไม่ต้องเปิด CORS)
};

window.currentTab = 'text';
window.selectedFile = null;
window.globalReportData = null;

// ป้องกัน XSS: escape ข้อความจาก log ก่อนใส่ innerHTML
function escapeHtml(v) {
    return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

// ตัวเลขใส่ตัวคั่นหลักพัน เช่น 1234 -> "1,234", "1234.5" -> "1,234.5" (คงทศนิยมเดิมไว้ทุกหลัก ใช้กับ % ได้; ค่าที่ไม่ใช่ตัวเลขคืนค่าเดิม)
function fmtNum(v) {
    const s = String(v ?? '');
    const m = /^(-?)(\d+)(\.\d+)?$/.exec(s.trim());
    return m ? m[1] + m[2].replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (m[3] || '') : s;
}

// แสดงเวลาแบบ "28 Aug 2026, 03:11:44 PM" (ค่าใน DB เป็น "YYYY-MM-DD HH:MM:SS" ไม่แปลงโซนเวลา)
// ถ้ารูปแบบไม่ตรง (เช่น ข้อความดิบที่อ่านไม่ได้) คืนค่าเดิม
function formatDateTime(v) {
    const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(String(v ?? '').trim());
    if (!m) return v;
    const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
    const mon = months[parseInt(m[2], 10) - 1];
    if (!mon) return v;
    const h = parseInt(m[4], 10);
    const h12 = String(h % 12 || 12).padStart(2, '0');
    return `${parseInt(m[3], 10)} ${mon} ${m[1]}, ${h12}:${m[5]}:${m[6]} ${h < 12 ? 'AM' : 'PM'}`;
}

// 🌗 ธีมสี Dark / Light (ค่าเริ่มต้น Dark) จำค่าที่เลือกไว้ในเบราว์เซอร์นี้ (localStorage)
// class "light" ที่ <html> ถูกใส่ตั้งแต่ก่อนหน้าแสดงผลโดยสคริปต์ใน <head> ของ index.html กันหน้ากะพริบ
const THEME_KEY = 'soc_theme';

// อ่านธีมที่เคยเลือกไว้ (Dark/Light) จาก localStorage
function getSavedTheme() {
    try { return localStorage.getItem(THEME_KEY) === 'light' ? 'light' : 'dark'; } catch (e) { return 'dark'; }
}

// ปรับหน้าตาปุ่มสลับธีมให้ตรงกับธีมปัจจุบัน
function updateThemeButtons(theme) {
    const dark = document.getElementById('themeBtnDark');
    const light = document.getElementById('themeBtnLight');
    if (dark) dark.className = theme === 'dark' ? 'glass-seg-btn is-on' : 'glass-seg-btn';
    if (light) light.className = theme === 'light' ? 'glass-seg-btn is-on' : 'glass-seg-btn';
}

// สลับธีม Dark/Light แล้วจำค่าไว้และวาดกราฟใหม่ด้วยสีของธีมนั้น
function setTheme(theme) {
    const isLight = theme === 'light';
    document.documentElement.classList.toggle('light', isLight);
    try { localStorage.setItem(THEME_KEY, isLight ? 'light' : 'dark'); } catch (e) { /* บันทึกไม่ได้ก็ใช้ได้ แต่ไม่จำค่า */ }
    updateThemeButtons(isLight ? 'light' : 'dark');

    // สีกราฟ (Chart.js) กำหนดตอนสร้างกราฟ ถ้า Dashboard เปิดอยู่ให้วาดใหม่ด้วยสีของธีมใหม่
    // (ถ้าอยู่แท็บอื่น กราฟจะถูกวาดใหม่เองตอนเปิดแท็บ Dashboard)
    const dash = document.getElementById('mainPage-dashboard');
    if (dash && !dash.classList.contains('hidden') && typeof loadInternalDashboardData === 'function') loadInternalDashboardData();
    const execPage = document.getElementById('mainPage-executive');   // กราฟของ Tab Executive ก็วาดใหม่ด้วยสีของธีมใหม่เช่นกัน
    if (execPage && !execPage.classList.contains('hidden') && typeof execRedrawCharts === 'function') execRedrawCharts();
}

// ขนาดตัวอักษรบนกราฟ (px) ให้ตรงกับสเกลใน css/typography.css: จอกว้าง (>= 1280px) = 14px ไม่งั้น 12px
// (กราฟวาดบน canvas จึงอ่านค่าจาก CSS ไม่ได้ ต้องกำหนดที่นี่) ใช้กับ ticks / legend / tooltip ทุกกราฟ
function chartFontSize() {
    return window.innerWidth >= 1280 ? 14 : 12;
}
if (window.Chart) Chart.defaults.font.size = chartFontSize();   // ข้อความที่ไม่ได้กำหนดขนาดเอง เช่น tooltip

// ความละเอียดการวาดกราฟ: อย่างน้อย 2 เท่าของพิกเซลจริง ตัวอักษรบนกราฟ (canvas) จะคมแม้ Windows ตั้งขนาดแสดงผล 125%/150% หรือซูมหน้าเว็บ
// (ถ้าใช้ค่าเดิมของหน้าจอที่เป็นเศษส่วน ภาพกราฟถูกยืดแบบไม่ลงตัวพิกเซล ตัวอักษรเล็กๆ จึงเบลอ)
function chartDpr() {
    return Math.max(window.devicePixelRatio || 1, 2);
}

// สีของกราฟ (Chart.js) ตามธีมปัจจุบัน: ตัวเลข/ชื่อบนแกน, ข้อความ legend, เส้นกริด, ขอบแบ่งช่องวงกลม
// แผนที่ประเทศต้นทาง (Dashboard): mapEmpty = ประเทศที่ไม่อยู่ใน Top 10, mapBorder = เส้นแบ่งประเทศ, mapHeat = สี 4 ระดับจากน้อยไปมาก
function chartTheme() {
    const light = document.documentElement.classList.contains('light');
    return light
        ? { tick: '#475b7d', label: '#182c4d', grid: 'rgba(90, 108, 136, 0.22)', sliceBorder: '#ffffff', bar: '#7a70ba', barFill: 'rgba(122, 112, 186, 0.9)',
            mapEmpty: '#e2e8f0', mapBorder: '#ffffff', mapHeat: ['#fdba8c', '#f97316', '#dc2626', '#991b1b'] }
        : { tick: '#aab8ce', label: '#e5ebf6', grid: 'rgba(170, 184, 206, 0.14)', sliceBorder: '#172033', bar: '#7a70ba', barFill: 'rgba(122, 112, 186, 0.9)',
            mapEmpty: '#2a3650', mapBorder: '#172033', mapHeat: ['#7c2d12', '#c2410c', '#f97316', '#ef4444'] };
}

document.addEventListener('DOMContentLoaded', () => updateThemeButtons(getSavedTheme()));

// Severity ที่ใช้รายงานผู้บริหาร = internal (ตามระเบียบบริษัท) ถ้าไม่มีค่อยใช้ของ vendor
function sevOf(x) {
    return String((x && (x.internal_severity || x.vendor_severity)) || '').toLowerCase();
}
