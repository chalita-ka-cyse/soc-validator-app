// ==========================================
// 🔐 ล็อกอิน / session / เมนูผู้ใช้ / เปลี่ยนรหัสผ่าน (js/auth.js)
// สิทธิ์จริงตรวจที่ backend ทุก endpoint หน้าเว็บแค่ซ่อน/แสดงให้เหมาะกับ role
// ==========================================
window.AUTH_USER = null;      // ผู้ใช้ที่ล็อกอินอยู่ (null = ยังไม่ล็อกอิน)
window.cpForced = false;      // true = ถูกบังคับเปลี่ยนรหัสผ่าน (ปิดหน้าต่างไม่ได้จนกว่าจะเปลี่ยน)
window.mfaToken = null;       // โทเคนชั่วคราวหลังรหัสผ่านถูก (เก็บในหน่วยความจำเท่านั้น) ใช้ส่งพร้อมรหัส 2FA ในขั้นที่ 2 ของล็อกอิน
window.AUTH_OPTIONS = null;   // จาก /auth/status: { has_users, sso_enabled, password_login } (null = ยังไม่รู้ ใช้แบบรหัสผ่านเดิม)

// ข้อความเมื่อล็อกอินด้วย Microsoft ไม่ผ่าน (เซิร์ฟเวอร์ส่งกลับมาเป็น ?sso_error=รหัส ตรงกับ SsoDenied ใน auth.py)
const SSO_ERROR_TH = {
    get no_account() { return T('บัญชี Microsoft นี้ยังไม่มีสิทธิ์เข้าระบบ ให้ Admin เพิ่มอีเมลของคุณในหน้าจัดการบัญชีก่อน', 'This Microsoft account has no access yet. Ask an Admin to add your email on the account management page first.'); },
    get disabled() { return T('บัญชีนี้ถูกปิดการใช้งาน กรุณาติดต่อ Admin', 'This account is disabled. Please contact an Admin.'); },
    get mismatch() { return T('อีเมลนี้ผูกกับบัญชี Microsoft อื่นอยู่แล้ว กรุณาติดต่อ Admin', 'This email is already linked to another Microsoft account. Please contact an Admin.'); },
    get external() { return T('บัญชี Microsoft นี้เป็นบัญชีผู้เยี่ยมชม (guest) หรือขององค์กรภายนอก ใช้ผูกบัญชีในระบบนี้ไม่ได้ กรุณาใช้บัญชีของบริษัท', 'This Microsoft account is a guest or external organization account and cannot be linked. Please use your company account.'); },
    get domain() { return T('อีเมลของบัญชี Microsoft นี้ไม่ใช่โดเมนที่ระบบอนุญาต กรุณาใช้บัญชีของบริษัท หรือติดต่อ Admin', 'The email domain of this Microsoft account is not allowed. Please use your company account or contact an Admin.'); },
    get expired() { return T('การเข้าสู่ระบบหมดเวลาหรือไม่สมบูรณ์ กรุณากดปุ่ม "เข้าสู่ระบบด้วย Microsoft" อีกครั้ง', 'Sign-in timed out or was incomplete. Please click "Sign in with Microsoft" again.'); },
    get ms_error() { return T('Microsoft ไม่อนุญาตให้เข้าสู่ระบบ (อาจกดยกเลิก หรือบัญชียังไม่ถูกเพิ่มในแอปบน Azure) กรุณาติดต่อ Admin', 'Microsoft did not allow the sign-in (it may have been cancelled, or the account is not assigned to the app in Azure). Please contact an Admin.'); },
    get failed() { return T('ตรวจสอบผลการเข้าสู่ระบบจาก Microsoft ไม่สำเร็จ ลองใหม่อีกครั้ง ถ้ายังไม่ได้ให้ติดต่อ Admin', 'Could not verify the Microsoft sign-in. Try again; if it still fails, contact an Admin.'); },
    get not_configured() { return T('ยังไม่ได้ตั้งค่าการเข้าสู่ระบบด้วย Microsoft', 'Microsoft sign-in is not configured.'); }
};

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
                // ข้อความขึ้นเฉพาะเมื่อเคยล็อกอินอยู่แล้ว session หมดอายุ (เปิดหน้าเว็บครั้งแรก ส่วนอื่นของหน้าก็ได้ 401 เป็นปกติ ไม่ต้องเตือน)
                showLoginOverlay(window.AUTH_USER ? T('เซสชันหมดอายุ กรุณาเข้าสู่ระบบอีกครั้ง', 'Session expired. Please sign in again.') : '');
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
    // ปรับปุ่ม Microsoft / ช่องรหัสผ่านทุกครั้ง: คำขออื่นที่ได้ 401 อาจเปิดหน้านี้ก่อน initAuth รู้ว่าเปิด SSO (เคยทำให้ปุ่มไม่ขึ้น)
    loginApplyOptions();
    if (alreadyShown) return;   // กำลังพิมพ์อยู่ ไม่ล้างช่อง ไม่แย่งโฟกัส
    loginShowStep(1);
    if (err && message) err.textContent = message;   // loginShowStep ล้างข้อความไปแล้ว ใส่กลับ
    const pw = document.getElementById('loginPassword');
    if (pw) pw.value = '';
    const user = document.getElementById('loginUsername');
    if (user && loginPasswordAllowed()) user.focus();
}

// ล็อกอินด้วยรหัสผ่านได้ไหม (เปิด SSO แล้วจะปิด เว้นตั้งทางฉุกเฉินไว้)
function loginPasswordAllowed() {
    return !window.AUTH_OPTIONS || window.AUTH_OPTIONS.password_login !== false;
}

// แสดง/ซ่อนปุ่ม Microsoft และช่องรหัสผ่านตามการตั้งค่าของเซิร์ฟเวอร์
function loginApplyOptions() {
    const ssoOn = !!(window.AUTH_OPTIONS && window.AUTH_OPTIONS.sso_enabled);
    const pwOn = loginPasswordAllowed();
    document.getElementById('loginSsoBox')?.classList.toggle('hidden', !ssoOn);
    document.getElementById('loginSsoDivider')?.classList.toggle('hidden', !(ssoOn && pwOn));
    document.getElementById('loginPwHint')?.classList.toggle('hidden', !pwOn);
    if (!pwOn) document.getElementById('loginStep1')?.classList.add('hidden');
}

// ไปหน้าล็อกอินของ Microsoft (เซิร์ฟเวอร์จะส่งกลับมาหน้าแรกเมื่อเสร็จ)
function startSsoLogin() {
    const btn = document.getElementById('loginSsoBtn');
    if (btn) btn.disabled = true;
    location.href = authUrl('/auth/sso/start');
}

// อ่าน ?sso_error=รหัส ที่เซิร์ฟเวอร์ส่งกลับมา แล้วลบออกจากแถบที่อยู่ (กดรีเฟรชแล้วไม่ขึ้นซ้ำ)
function takeSsoError() {
    const params = new URLSearchParams(location.search);
    const code = params.get('sso_error');
    if (!code) return '';
    params.delete('sso_error');
    const qs = params.toString();
    history.replaceState(null, '', location.pathname + (qs ? `?${qs}` : '') + location.hash);
    return SSO_ERROR_TH[code] || SSO_ERROR_TH.failed;
}

// ขั้นของล็อกอิน: 1 = ชื่อผู้ใช้ + รหัสผ่าน, 2 = รหัส 2FA จากแอป Authenticator
function loginShowStep(step) {
    loginApplyOptions();
    document.getElementById('loginStep1')?.classList.toggle('hidden', step !== 1 || !loginPasswordAllowed());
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
        if (err) err.textContent = T('กรุณากรอกชื่อผู้ใช้และรหัสผ่าน', 'Please enter your username and password.');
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
    if (!code) { if (err) err.textContent = T('กรุณากรอกรหัส 6 หลักจากแอป Authenticator (หรือรหัสสำรอง)', 'Please enter the 6-digit code from your Authenticator app (or a backup code).'); return; }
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
            if (res.status === 429 || /หมดเวลา|timed out/i.test(data.detail || '')) {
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
    const ssoError = takeSsoError();
    try {   // ดึงตั้งแต่แรก: ใช้ทั้งหน้าล็อกอินตอนนี้ และตอน session หมดอายุภายหลัง
        // ต่อเวลาท้าย URL + no-store: อุปกรณ์ HTTPS ตัวกลางของ IT เคยส่งคำตอบเก่า (ไม่มี sso_enabled) ทำให้ปุ่ม Microsoft ไม่ขึ้น
        const s = await fetch(authUrl(`/auth/status?_=${Date.now()}`), { cache: 'no-store' });
        if (s.ok) window.AUTH_OPTIONS = await s.json();
    } catch (e) { /* ใช้ค่าเริ่มต้น (แบบรหัสผ่านเดิม) */ }
    try {
        const res = await fetch(authUrl('/auth/me'));
        if (res.ok) {
            const data = await res.json();
            onAuthenticated(data.user);
            return;
        }
    } catch (e) { /* เซิร์ฟเวอร์ไม่ตอบ: แสดงหน้าล็อกอินพร้อมข้อความ */ }
    const hasUsers = !window.AUTH_OPTIONS || window.AUTH_OPTIONS.has_users !== false;
    showLoginOverlay(ssoError || (hasUsers ? '' : T('ยังไม่มีบัญชีผู้ใช้ในระบบ ให้รัน python create_admin.py บนเครื่องที่รันแอปเพื่อสร้าง Admin คนแรก', 'No user accounts yet. Run python create_admin.py on the app server to create the first Admin.')));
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
        + `<div class="text-xs font-mono text-slate-400">${escapeHtml(u.username)} · ${escapeHtml(u.role_label || u.role)}`
        + `${u.login_method === 'sso' ? ' · Microsoft' : ''}</div>`;
    const admin = document.getElementById('userMenuAdmin');
    if (admin) admin.classList.toggle('hidden', !hasPerm('manage_users'));
    // เข้าผ่าน Microsoft: รหัสผ่านของแอปไม่ได้ใช้ ซ่อนปุ่มเปลี่ยนรหัสผ่าน
    document.getElementById('userMenuChangePw')?.classList.toggle('hidden', u.login_method === 'sso');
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
    if (!current || !next) { if (err) err.textContent = T('กรุณากรอกรหัสผ่านเดิมและรหัสผ่านใหม่', 'Please enter your current and new password.'); return; }
    if (next !== again) { if (err) err.textContent = T('รหัสผ่านใหม่สองช่องไม่ตรงกัน', 'The two new passwords do not match.'); return; }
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
        else alert(T('เปลี่ยนรหัสผ่านเรียบร้อย (อุปกรณ์/เบราว์เซอร์อื่นที่ล็อกอินบัญชีนี้ไว้ถูกออกจากระบบแล้ว)', 'Password changed (other devices/browsers signed in to this account have been signed out).'));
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
    if (secretEl) secretEl.textContent = T('กำลังสร้างรหัส...', 'Generating key...');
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
    if (!/^\d{6}$/.test(code)) { twofaSetErr(T('กรุณากรอกรหัส 6 หลักที่แอปแสดงอยู่', 'Please enter the 6-digit code shown in the app.')); return; }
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
        if (msg) msg.textContent = T('คัดลอกแล้ว', 'Copied');
    } catch (e) {
        const msg = document.getElementById('tfCopyMsg');
        if (msg) msg.textContent = T('คัดลอกไม่ได้ ให้คลิกที่รหัสแล้วคัดลอกเอง', 'Could not copy. Click the codes and copy them manually.');
    }
}

// เสร็จขั้นตั้ง 2FA: ปิดหน้าต่างและเข้าใช้งานต่อ
function twofaDone() {
    twofaCodes = [];
    document.getElementById('twofaModal')?.classList.add('hidden');
    location.reload();     // โหลดหน้าใหม่เพื่อดึงข้อมูลตามปกติ (ตอนนี้บัญชีผ่าน 2FA แล้ว)
}

document.addEventListener('DOMContentLoaded', initAuth);
