// ==========================================
// 🔐 ล็อกอิน / session / เมนูผู้ใช้ / เปลี่ยนรหัสผ่าน (js/auth.js)
// สิทธิ์จริงตรวจที่ backend ทุก endpoint หน้าเว็บแค่ซ่อน/แสดงให้เหมาะกับ role
// ==========================================
window.AUTH_USER = null;      // ผู้ใช้ที่ล็อกอินอยู่ (null = ยังไม่ล็อกอิน)
window.cpForced = false;      // true = ถูกบังคับเปลี่ยนรหัสผ่าน (ปิดหน้าต่างไม่ได้จนกว่าจะเปลี่ยน)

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

function authUrl(path) {
    return `${CONFIG.API_BASE_URL}${path}`;
}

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
    const pw = document.getElementById('loginPassword');
    if (pw) pw.value = '';
    const user = document.getElementById('loginUsername');
    if (user) user.focus();
}

function hideLoginOverlay() {
    document.getElementById('loginOverlay')?.classList.add('hidden');
}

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
        const wasSameUser = window.AUTH_USER && window.AUTH_USER.id === data.user.id;
        document.getElementById('loginPassword').value = '';
        if (data.user.must_change_password) {
            onAuthenticated(data.user);          // ต้องเปลี่ยนรหัสผ่านก่อน (เปลี่ยนเสร็จจะโหลดหน้าใหม่)
        } else if (wasSameUser) {
            onAuthenticated(data.user);          // ล็อกอินใหม่หลัง session หมดอายุ: คนเดิม ไม่ต้องโหลดหน้าใหม่ (งานที่พิมพ์ค้างไม่หาย)
        } else {
            location.reload();
        }
    } catch (e) {
        if (err) err.textContent = e.message;
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function doLogout() {
    try {
        await fetch(authUrl('/auth/logout'), { method: 'POST' });
    } catch (e) { /* ออกไม่สำเร็จก็โหลดหน้าใหม่ ถ้า session ยังอยู่จะกลับเข้าหน้าเดิม */ }
    location.reload();
}

function onAuthenticated(user) {
    window.AUTH_USER = user;
    hideLoginOverlay();
    renderUserMenu();
    if (user.must_change_password) openChangePassword(true);
}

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

function closeChangePassword() {
    if (window.cpForced) return;   // ถูกบังคับเปลี่ยน ปิดไม่ได้
    document.getElementById('changePwModal')?.classList.add('hidden');
}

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

document.addEventListener('DOMContentLoaded', initAuth);
