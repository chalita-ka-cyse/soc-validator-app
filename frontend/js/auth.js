// ==========================================
// 🔐 ล็อกอิน / session / เมนูผู้ใช้ / เปลี่ยนรหัสผ่าน (js/auth.js)
// สิทธิ์จริงตรวจที่ backend ทุก endpoint หน้าเว็บแค่ซ่อน/แสดงให้เหมาะกับ role
// ==========================================
window.AUTH_USER = null;      // ผู้ใช้ที่ล็อกอินอยู่ (null = ยังไม่ล็อกอิน)
window.cpForced = false;      // true = ถูกบังคับเปลี่ยนรหัสผ่าน (ปิดหน้าต่างไม่ได้จนกว่าจะเปลี่ยน)
window.mfaToken = null;       // โทเคนชั่วคราวหลังรหัสผ่านถูก (เก็บในหน่วยความจำเท่านั้น) ใช้ส่งพร้อมรหัส 2FA ในขั้นที่ 2 ของล็อกอิน

// ครอบ fetch: ถ้า API ตอบ 401 (ยังไม่ล็อกอิน / session หมดอายุ) ให้เด้งหน้าล็อกอินทับ โดยไม่ล้างสิ่งที่ผู้ใช้กำลังพิมพ์อยู่
(function () {
    const originalFetch = window.fetch.bind(window);
    window.fetch = async function (input, init) {
        const res = await originalFetch(input, init);
        try {
            const url = typeof input === 'string' ? input : ((input && input.url) || '');
            const api = CONFIG.API_BASE_URL;
            const isAuthProbe = url.startsWith(api + '/auth/');
            if (res.status === 401 && url.startsWith(api) && !isAuthProbe) {
                showLoginOverlay('เซสชันหมดอายุหรือยังไม่ได้เข้าสู่ระบบ กรุณาเข้าสู่ระบบอีกครั้ง');
            }
        } catch (e) { /* ไม่ให้การตรวจนี้ทำให้คำขอเดิมพัง */ }
        return res;
    };
})();

// ต่อ path เข้ากับ API_BASE_URL
function authUrl(path) {
    return `${CONFIG.API_BASE_URL}${path}`;
}

// เช็กว่าผู้ใช้ปัจจุบันมีสิทธิ์นี้ไหม (ข้อมูลจาก /auth/me)
function hasPerm(perm) {
    return !!(window.AUTH_USER && Array.isArray(window.AUTH_USER.perms) && window.AUTH_USER.perms.includes(perm));
}

// ---------- หน้าล็อกอิน ----------
function showLoginOverlay(message) {
    const overlay = document.getElementById('loginOverlay');
    const card = document.getElementById('loginCard');
    if (!overlay || !card) return;
    const alreadyShown = !overlay.classList.contains('hidden') && !card.classList.contains('hidden');
    overlay.classList.remove('hidden');
    card.classList.remove('hidden');
    const err = document.getElementById('loginError');
    if (err && message) err.textContent = message;
    if (alreadyShown) return;   // กำลังพิมพ์อยู่ ไม่ล้างช่อง ไม่แย่งโฟกัส
    loginShowStep(1);
    const pw = document.getElementById('loginPassword');
    if (pw) pw.value = '';
    const user = document.getElementById('loginUsername');
    if (user) user.focus();
}

// ขั้นของล็อกอิน: 1 = ชื่อผู้ใช้ + รหัสผ่าน, 2 = รหัส 2FA จากแอป Authenticator
function loginShowStep(step) {
    document.getElementById('loginStep1')?.classList.toggle('hidden', step !== 1);
    document.getElementById('loginStep2')?.classList.toggle('hidden', step !== 2);
    const code = document.getElementById('loginCode');
    if (code) code.value = '';
    const err = document.getElementById('loginError');
    if (err) err.textContent = '';
    if (step === 2) code?.focus();
    else window.mfaToken = null;
}

// กลับไปขั้นกรอกรหัสผ่านจากขั้นกรอกรหัส 2FA
function backToLoginStep1() {
    loginShowStep(1);
    document.getElementById('loginUsername')?.focus();
}

// ซ่อนหน้าล็อกอินเมื่อมี session แล้ว
function hideLoginOverlay() {
    document.getElementById('loginOverlay')?.classList.add('hidden');
}

// ล็อกอินขั้นแรก: ส่งชื่อผู้ใช้/รหัสผ่าน ถ้าเปิด 2FA จะไปขั้นกรอกรหัส 6 หลัก
async function submitLogin() {
    const username = document.getElementById('loginUsername')?.value.trim() || '';
    const password = document.getElementById('loginPassword')?.value || '';
    const err = document.getElementById('loginError');
    const btn = document.getElementById('loginBtn');
    if (!username || !password) {
        if (err) err.textContent = 'กรุณากรอกชื่อผู้ใช้และรหัสผ่าน';
        return;
    }
    if (btn) btn.disabled = true;
    if (err) err.textContent = '';
    try {
        const res = await fetch(authUrl('/auth/login'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        document.getElementById('loginPassword').value = '';
        if (data.mfa_required) {                 // บัญชีนี้เปิด 2FA: ไปขั้นที่ 2 กรอกรหัสจากแอป
            loginShowStep(2);
            window.mfaToken = data.mfa_token;
            return;
        }
        finishLogin(data.user);
    } catch (e) {
        if (err) err.textContent = e.message;
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ล็อกอินสำเร็จ (ทั้งแบบมี/ไม่มี 2FA)
function finishLogin(user) {
    const wasSameUser = window.AUTH_USER && window.AUTH_USER.id === user.id;
    if (user.must_change_password || user.must_setup_2fa) {
        onAuthenticated(user);                   // ต้องเปลี่ยนรหัสผ่าน / ตั้ง 2FA ก่อน (ทำเสร็จจะโหลดหน้าใหม่)
    } else if (wasSameUser) {
        onAuthenticated(user);                   // ล็อกอินใหม่หลัง session หมดอายุ: คนเดิม ไม่ต้องโหลดหน้าใหม่ (งานที่พิมพ์ค้างไม่หาย)
    } else {
        location.reload();
    }
}

// ล็อกอินขั้นที่สอง: ส่งรหัส 6 หลักหรือรหัสสำรองเพื่อรับ session
async function submitLogin2fa() {
    const code = document.getElementById('loginCode')?.value.trim() || '';
    const err = document.getElementById('loginError');
    const btn = document.getElementById('loginBtn2');
    if (!window.mfaToken) { backToLoginStep1(); return; }
    if (!code) { if (err) err.textContent = 'กรุณากรอกรหัส 6 หลักจากแอป Authenticator (หรือรหัสสำรอง)'; return; }
    if (btn) btn.disabled = true;
    if (err) err.textContent = '';
    try {
        const res = await fetch(authUrl('/auth/login/2fa'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mfa_token: window.mfaToken, code })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            // หมดเวลา / ผิดครบกำหนดจน token ถูกล้าง: กลับไปกรองรหัสผ่านใหม่ ไม่งั้นยังกรอกรหัสต่อได้
            if (res.status === 429 || /หมดเวลา/.test(data.detail || '')) {
                backToLoginStep1();
                if (err) err.textContent = data.detail || `HTTP ${res.status}`;
                return;
            }
            throw new Error(data.detail || `HTTP ${res.status}`);
        }
        window.mfaToken = null;
        finishLogin(data.user);
    } catch (e) {
        if (err) err.textContent = e.message;
        const input = document.getElementById('loginCode');
        if (input) { input.value = ''; input.focus(); }
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ออกจากระบบแล้วกลับหน้าล็อกอิน
async function doLogout() {
    try {
        await fetch(authUrl('/auth/logout'), { method: 'POST' });
    } catch (e) { /* ออกไม่สำเร็จก็โหลดหน้าใหม่ ถ้า session ยังอยู่จะกลับเข้าหน้าเดิม */ }
    location.reload();
}

// ทำหลังรู้ว่าล็อกอินแล้ว: เก็บข้อมูลผู้ใช้ ปรับเมนู และบังคับเปลี่ยนรหัส/ตั้ง 2FA ถ้าจำเป็น
function onAuthenticated(user) {
    window.AUTH_USER = user;
    hideLoginOverlay();
    renderUserMenu();
    if (user.must_change_password) openChangePassword(true);
    else if (user.must_setup_2fa) openTwofaSetup();
}

// เริ่มต้นระบบล็อกอินตอนเปิดหน้า: เช็ก session เดิมแล้วโชว์หน้าล็อกอินหรือเข้าแอป
async function initAuth() {
    try {
        const res = await fetch(authUrl('/auth/me'));
        if (res.ok) {
            const data = await res.json();
            onAuthenticated(data.user);
            return;
        }
    } catch (e) { /* เซิร์ฟเวอร์ไม่ตอบ: แสดงหน้าล็อกอินพร้อมข้อความ */ }
    let hasUsers = true;
    try {
        const s = await fetch(authUrl('/auth/status'));
        hasUsers = !!(await s.json()).has_users;
    } catch (e) { /* ใช้ค่าเริ่มต้น */ }
    showLoginOverlay(hasUsers ? '' : 'ยังไม่มีบัญชีผู้ใช้ในระบบ ให้รัน python create_admin.py บนเครื่องที่รันแอปเพื่อสร้าง Admin คนแรก');
}

// ---------- เมนูผู้ใช้ (มุมขวาบน) ----------
function renderUserMenu() {
    const u = window.AUTH_USER;
    const wrap = document.getElementById('userMenuWrap');
    if (!u || !wrap) return;
    wrap.classList.remove('hidden');
    const label = document.getElementById('userMenuLabel');
    if (label) label.textContent = u.display_name || u.username;
    const info = document.getElementById('userMenuInfo');
    if (info) info.innerHTML = `<div class="text-sm text-slate-100 font-semibold">${escapeHtml(u.display_name || u.username)}</div>`
        + `<div class="text-xs font-mono text-slate-400">${escapeHtml(u.username)} · ${escapeHtml(u.role_label || u.role)}</div>`;
    const admin = document.getElementById('userMenuAdmin');
    if (admin) admin.classList.toggle('hidden', !hasPerm('manage_users'));
}

// เปิด/ปิดเมนูผู้ใช้มุมขวาบน
function toggleUserMenu(forceClose) {
    const panel = document.getElementById('userMenuPanel');
    if (!panel) return;
    if (forceClose === true) panel.classList.add('hidden');
    else panel.classList.toggle('hidden');
}

document.addEventListener('click', (ev) => {
    const wrap = document.getElementById('userMenuWrap');
    if (wrap && !wrap.contains(ev.target)) toggleUserMenu(true);
});

// ---------- เปลี่ยนรหัสผ่าน ----------
function openChangePassword(forced) {
    window.cpForced = !!forced;
    toggleUserMenu(true);
    ['cpCurrent', 'cpNew', 'cpNew2'].forEach((id) => { const el = document.getElementById(id); if (el) el.value = ''; });
    const err = document.getElementById('cpError');
    if (err) err.textContent = '';
    document.getElementById('cpForcedHint')?.classList.toggle('hidden', !forced);
    document.getElementById('cpCloseBtn')?.classList.toggle('hidden', !!forced);
    document.getElementById('cpCancelBtn')?.classList.toggle('hidden', !!forced);
    document.getElementById('changePwModal')?.classList.remove('hidden');
    document.getElementById('cpCurrent')?.focus();
}

// ปิดหน้าต่างเปลี่ยนรหัสผ่าน
function closeChangePassword() {
    if (window.cpForced) return;   // ถูกบังคับเปลี่ยน ปิดไม่ได้
    document.getElementById('changePwModal')?.classList.add('hidden');
}

// ส่งคำขอเปลี่ยนรหัสผ่านไปเซิร์ฟเวอร์
async function submitChangePassword() {
    const current = document.getElementById('cpCurrent')?.value || '';
    const next = document.getElementById('cpNew')?.value || '';
    const again = document.getElementById('cpNew2')?.value || '';
    const err = document.getElementById('cpError');
    const btn = document.getElementById('cpSubmitBtn');
    if (err) err.textContent = '';
    if (!current || !next) { if (err) err.textContent = 'กรุณากรอกรหัสผ่านเดิมและรหัสผ่านใหม่'; return; }
    if (next !== again) { if (err) err.textContent = 'รหัสผ่านใหม่สองช่องไม่ตรงกัน'; return; }
    if (btn) btn.disabled = true;
    try {
        const res = await fetch(authUrl('/auth/change-password'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ current_password: current, new_password: next })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        const wasForced = window.cpForced;
        window.cpForced = false;
        document.getElementById('changePwModal')?.classList.add('hidden');
        if (wasForced) location.reload();          // เปลี่ยนเสร็จ โหลดหน้าใหม่เพื่อดึงข้อมูลตามปกติ
        else alert('เปลี่ยนรหัสผ่านเรียบร้อย (อุปกรณ์/เบราว์เซอร์อื่นที่ล็อกอินบัญชีนี้ไว้ถูกออกจากระบบแล้ว)');
    } catch (e) {
        if (err) err.textContent = e.message;
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ---------- ตั้งค่ายืนยันตัวตนสองชั้น (2FA) ด้วย Google Authenticator ----------
// บัญชีที่ยังไม่ตั้ง 2FA ถูกบังคับให้ทำก่อนใช้งาน (ปิดหน้าต่างไม่ได้) ขั้นตอน: สแกน QR/พิมพ์รหัสตั้งค่า -> กรอกรหัส 6 หลักยืนยัน -> บันทึกรหัสสำรอง
let twofaCodes = [];

// แสดงข้อความผิดพลาดในหน้าต่างตั้งค่า 2FA
function twofaSetErr(text) {
    const el = document.getElementById('tfError');
    if (el) el.textContent = text || '';
}

// เปิดหน้าต่างตั้งค่า 2FA: ขอ QR/รหัสตั้งค่าจากเซิร์ฟเวอร์มาแสดง
async function openTwofaSetup() {
    toggleUserMenu(true);
    document.getElementById('twofaModal')?.classList.remove('hidden');
    document.getElementById('tfSetupBox')?.classList.remove('hidden');
    document.getElementById('tfBackupBox')?.classList.add('hidden');
    const code = document.getElementById('tfCode');
    if (code) code.value = '';
    twofaSetErr('');
    const secretEl = document.getElementById('tfSecret');
    if (secretEl) secretEl.textContent = 'กำลังสร้างรหัส...';
    try {
        const res = await fetch(authUrl('/auth/2fa/setup'), { method: 'POST' });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        const img = document.getElementById('tfQr');
        if (img) {
            if (data.qr) { img.src = data.qr; img.classList.remove('hidden'); }
            else img.classList.add('hidden');
        }
        document.getElementById('tfNoQr')?.classList.toggle('hidden', !!data.qr);
        if (secretEl) secretEl.textContent = (data.secret || '').replace(/(.{4})/g, '$1 ').trim();   // แบ่งกลุ่มละ 4 ตัวให้อ่าน/พิมพ์ง่าย
        document.getElementById('tfCode')?.focus();
    } catch (e) {
        if (secretEl) secretEl.textContent = '';
        twofaSetErr(e.message);
    }
}

// ยืนยันรหัส 6 หลักจากแอป Authenticator แล้วรับรหัสสำรอง
async function submitTwofaConfirm() {
    const code = document.getElementById('tfCode')?.value.trim() || '';
    const btn = document.getElementById('tfConfirmBtn');
    twofaSetErr('');
    if (!/^\d{6}$/.test(code)) { twofaSetErr('กรุณากรอกรหัส 6 หลักที่แอปแสดงอยู่'); return; }
    if (btn) btn.disabled = true;
    try {
        const res = await fetch(authUrl('/auth/2fa/confirm'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        twofaCodes = data.backup_codes || [];
        const list = document.getElementById('tfBackupList');
        if (list) list.innerHTML = twofaCodes.map((c) => `<div class="select-all">${escapeHtml(c)}</div>`).join('');
        document.getElementById('tfSetupBox')?.classList.add('hidden');
        document.getElementById('tfBackupBox')?.classList.remove('hidden');
    } catch (e) {
        twofaSetErr(e.message);
    } finally {
        if (btn) btn.disabled = false;
    }
}

// คัดลอกรหัสสำรองลงคลิปบอร์ด
async function twofaCopyCodes() {
    try {
        await navigator.clipboard.writeText(twofaCodes.join('\n'));
        twofaSetErr('');
        const msg = document.getElementById('tfCopyMsg');
        if (msg) msg.textContent = 'คัดลอกแล้ว';
    } catch (e) {
        const msg = document.getElementById('tfCopyMsg');
        if (msg) msg.textContent = 'คัดลอกไม่ได้ ให้คลิกที่รหัสแล้วคัดลอกเอง';
    }
}

// เสร็จขั้นตั้ง 2FA: ปิดหน้าต่างและเข้าใช้งานต่อ
function twofaDone() {
    twofaCodes = [];
    document.getElementById('twofaModal')?.classList.add('hidden');
    location.reload();     // โหลดหน้าใหม่เพื่อดึงข้อมูลตามปกติ (ตอนนี้บัญชีผ่าน 2FA แล้ว)
}

document.addEventListener('DOMContentLoaded', initAuth);
