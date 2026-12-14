// ==========================================
// 👥 จัดการบัญชี + Audit Log (js/admin.js) เฉพาะ Admin
// หน้าต่างเปิดจากเมนูผู้ใช้มุมขวาบน สิทธิ์จริงตรวจที่ backend
// ==========================================
const ADMIN_AUDIT_PAGE = 50;
let adminAuditOffset = 0;
let adminAuditTotal = 0;
let adminTempText = '';
let adminUsersCache = [];     // รายชื่อบัญชีล่าสุด (ใช้ดึงอีเมลเดิมตอนกดแก้อีเมล ไม่ฝังข้อความลงใน onclick)
let adminSsoEnabled = false;  // เซิร์ฟเวอร์เปิดล็อกอินด้วย Microsoft อยู่ไหม

// ชื่อเรียกการกระทำใน Audit Log (ถ้าไม่มีในรายการจะแสดงรหัสเดิม)
const AUDIT_ACTION_TH = {
    login: 'ล็อกอิน', login_failed: 'ล็อกอินไม่สำเร็จ', login_locked: 'บัญชีถูกล็อก', login_blocked: 'ถูกปฏิเสธ (บัญชีล็อกอยู่)',
    logout: 'ออกจากระบบ', password_change: 'เปลี่ยนรหัสผ่าน', password_reset: 'Admin รีเซ็ตรหัสผ่าน', password_reset_cli: 'รีเซ็ตรหัสผ่านผ่านสคริปต์',
    user_create: 'สร้างบัญชี', user_update: 'แก้บัญชี', user_unlock: 'ปลดล็อกบัญชี',
    login_password_ok: 'รหัสผ่านถูก (รอยืนยัน 2FA)', login_2fa_failed: 'รหัส 2FA ไม่ถูกต้อง', login_backup_code: 'ใช้รหัสสำรองเข้าระบบ',
    twofa_enabled: 'เปิดใช้ 2FA', twofa_reset: 'Admin รีเซ็ต 2FA', twofa_reset_cli: 'รีเซ็ต 2FA ผ่านสคริปต์',
    login_sso: 'ล็อกอินด้วย Microsoft', login_sso_failed: 'ล็อกอิน Microsoft ไม่สำเร็จ', email_set_cli: 'ตั้งอีเมล Microsoft ผ่านสคริปต์', sso_bind: 'ผูกบัญชี Microsoft ครั้งแรก',
    analyze: 'วิเคราะห์ Log', raw_evidence: 'แนบ Raw Log ภายหลัง', vendor_sla_import: 'นำเข้า Vendor SLA',override_verdict: 'เปลี่ยน Verdict', case_status: 'ตั้งสถานะ Ticket', case_status_bulk: 'ตั้งสถานะหลาย Ticket', review_clear_bulk: 'ปลดธงรอตรวจสอบหลาย Ticket',
    edit_details: 'แก้รายละเอียด Ticket', export: 'Export Excel', ip_check: 'IP Check', bulk_import: 'นำเข้า PDF หลายไฟล์',
    dashboard_notes: 'แก้ข้อความ Dashboard', executive_notes: 'แก้ข้อความ Executive', policy_description: 'แก้คำอธิบายเหตุการณ์'
};

// ชื่อ action ภาษาอังกฤษ (โหมด EN) เพิ่ม action ใหม่ให้เพิ่มทั้ง AUDIT_ACTION_TH และที่นี่
const AUDIT_ACTION_EN = {
    login: 'Sign in', login_failed: 'Sign-in failed', login_locked: 'Account locked', login_blocked: 'Rejected (account locked)',
    logout: 'Sign out', password_change: 'Change password', password_reset: 'Admin reset password', password_reset_cli: 'Reset password via script',
    user_create: 'Create account', user_update: 'Edit account', user_unlock: 'Unlock account',
    login_password_ok: 'Password OK (awaiting 2FA)', login_2fa_failed: 'Wrong 2FA code', login_backup_code: 'Signed in with backup code',
    twofa_enabled: 'Enable 2FA', twofa_reset: 'Admin reset 2FA', twofa_reset_cli: 'Reset 2FA via script',
    login_sso: 'Sign in with Microsoft', login_sso_failed: 'Microsoft sign-in failed', email_set_cli: 'Set Microsoft email via script', sso_bind: 'First Microsoft account link',
    analyze: 'Analyze log', raw_evidence: 'Attach Raw Log', vendor_sla_import: 'Import Vendor SLA', override_verdict: 'Change Verdict', case_status: 'Set Ticket status', case_status_bulk: 'Set status (multiple Tickets)', review_clear_bulk: 'Clear review flag (multiple Tickets)',
    edit_details: 'Edit Ticket details', export: 'Export Excel', ip_check: 'IP Check', bulk_import: 'Bulk PDF import',
    dashboard_notes: 'Edit Dashboard text', executive_notes: 'Edit Executive text', policy_description: 'Edit event description'
};

// แปลงชื่อ action ใน Audit Log เป็นชื่อที่อ่านง่ายตามภาษาที่เลือก
function adminActionLabel(action) {
    return (getLang() === 'en' ? AUDIT_ACTION_EN[action] : AUDIT_ACTION_TH[action]) || action;
}

// เปิดหน้าต่างจัดการบัญชี & Audit Log (เฉพาะ Admin)
function openAdminModal() {
    toggleUserMenu(true);
    if (!hasPerm('manage_users')) return;
    document.getElementById('adminModal')?.classList.remove('hidden');
    adminSwitchTab('users');
}

// ปิดหน้าต่างจัดการบัญชี
function closeAdminModal() {
    document.getElementById('adminModal')?.classList.add('hidden');
}

// สลับแท็บในหน้าต่าง Admin ระหว่างบัญชีผู้ใช้กับ Audit Log
function adminSwitchTab(name) {
    const isUsers = name !== 'audit';
    document.getElementById('adminPageUsers')?.classList.toggle('hidden', !isUsers);
    document.getElementById('adminPageAudit')?.classList.toggle('hidden', isUsers);
    const on = 'px-4 py-2 rounded-lg text-xs font-mono font-bold bg-sky-600 text-white';
    const off = 'px-4 py-2 rounded-lg text-xs font-mono bg-slate-800 text-slate-300';
    const bu = document.getElementById('adminTabUsers');
    const ba = document.getElementById('adminTabAudit');
    if (bu) bu.className = isUsers ? on : off;
    if (ba) ba.className = isUsers ? off : on;
    if (isUsers) adminLoadUsers();
    else { adminAuditOffset = 0; adminLoadAudit(); }
}

// ตัวช่วยเรียก API ของ Admin และโยน error พร้อมข้อความจากเซิร์ฟเวอร์เมื่อล้ม
async function adminRequest(path, method, body) {
    const res = await fetch(`${CONFIG.API_BASE_URL}${path}`, {
        method: method || 'GET',
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
}

// แสดงข้อความสถานะ (สำเร็จ/ผิดพลาด) ในหน้าต่าง Admin
function adminSetMsg(text, isError) {
    const el = document.getElementById('adminMsg');
    if (!el) return;
    el.textContent = text || '';
    el.className = isError ? 'text-xs font-mono text-red-400' : 'text-xs font-mono text-emerald-400';
}

// ---------- รายชื่อบัญชี ----------
async function adminLoadUsers() {
    const body = document.getElementById('adminUsersBody');
    if (!body) return;
    body.innerHTML = `<tr><td colspan="6" class="py-4 text-center text-slate-400">${T('กำลังโหลด...', 'Loading...')}</td></tr>`;
    try {
        const data = await adminRequest('/admin/users');
        adminSsoEnabled = !!data.sso_enabled;
        adminUsersCache = data.items || [];
        adminRenderUsers(adminUsersCache, data.roles || {});
    } catch (e) {
        body.innerHTML = `<tr><td colspan="6" class="py-4 text-center text-red-400">${T('โหลดไม่สำเร็จ', 'Load failed')}: ${escapeHtml(e.message)}</td></tr>`;
    }
}

// วาดตารางบัญชีผู้ใช้พร้อมปุ่มจัดการ (ปุ่มของบัญชีตัวเองจะถูกจำกัด)
function adminRenderUsers(items, roles) {
    const body = document.getElementById('adminUsersBody');
    if (!body) return;
    const me = window.AUTH_USER ? window.AUTH_USER.id : -1;
    body.innerHTML = items.map((u) => {
        const id = Number(u.id);
        const isSelf = id === me;
        const roleOpts = Object.keys(roles).map((r) =>
            `<option value="${escapeHtml(r)}"${r === u.role ? ' selected' : ''}>${escapeHtml(roles[r])}</option>`).join('');
        const roleCell = isSelf
            ? `<span class="text-sky-300">${escapeHtml(u.role_label)}</span> <span class="text-slate-400">${T('(คุณ)', '(you)')}</span>`
            : `<select onchange="adminChangeRole(${id}, this.value)" class="bg-slate-900 border border-slate-700 rounded-lg px-2 py-1 text-xs text-slate-200 focus:outline-none">${roleOpts}</select>`;
        let status = u.is_active ? `<span class="text-emerald-400">${T('ใช้งาน', 'Active')}</span>` : `<span class="text-red-400">${T('ปิดบัญชี', 'Disabled')}</span>`;
        if (u.locked) status += ` <span class="text-amber-300">· ${T('ถูกล็อก', 'Locked')}</span>`;
        if (adminSsoEnabled) {
            // เปิด SSO: สิ่งที่สำคัญคือมีอีเมล Microsoft ไหม (รหัสผ่าน/2FA ของแอปใช้เฉพาะ Admin ทางฉุกเฉิน)
            if (!u.email) status += ` <span class="text-amber-300">· ${T('ยังไม่ใส่อีเมล Microsoft (เข้าระบบไม่ได้)', 'No Microsoft email (cannot sign in)')}</span>`;
            else if (!u.sso_linked) status += ` <span class="text-slate-400">· ${T('ยังไม่เคยเข้าผ่าน Microsoft', 'Never signed in via Microsoft')}</span>`;
        } else {
            if (u.must_change_password) status += ` <span class="text-slate-400">· ${T('รอเปลี่ยนรหัส', 'Password change pending')}</span>`;
            status += u.totp_enabled ? ` <span class="text-emerald-400">· ${T('2FA เปิด', '2FA on')}</span>` : ` <span class="text-amber-300">· ${T('ยังไม่ตั้ง 2FA', '2FA not set up')}</span>`;
        }
        const emailBtn = `<button onclick="adminEditEmail(${id})" class="px-2 py-1 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">${T('อีเมล', 'Email')}</button>`;
        const actions = isSelf ? emailBtn : [
            emailBtn,
            `<button onclick="adminResetPassword(${id})" class="px-2 py-1 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">${T('รีเซ็ตรหัส', 'Reset password')}</button>`,
            u.totp_enabled ? `<button onclick="adminReset2fa(${id})" class="px-2 py-1 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">${T('รีเซ็ต 2FA', 'Reset 2FA')}</button>` : '',
            u.locked ? `<button onclick="adminUnlock(${id})" class="px-2 py-1 bg-slate-800 text-amber-300 rounded-lg text-xs font-mono">${T('ปลดล็อก', 'Unlock')}</button>` : '',
            `<button onclick="adminToggleActive(${id}, ${u.is_active ? 'false' : 'true'})" class="px-2 py-1 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">${u.is_active ? T('ปิดบัญชี', 'Disable') : T('เปิดบัญชี', 'Enable')}</button>`
        ].join(' ');
        return `<tr class="border-b border-slate-800">
            <td class="py-2 pr-2 text-slate-100">${escapeHtml(u.username)}${u.email ? `<div class="text-slate-400 break-all">${escapeHtml(u.email)}</div>` : ''}</td>
            <td class="py-2 pr-2 text-slate-200">${escapeHtml(u.display_name)}</td>
            <td class="py-2 pr-2">${roleCell}</td>
            <td class="py-2 pr-2">${status}</td>
            <td class="py-2 pr-2 text-slate-400">${escapeHtml(u.last_login_at ? formatDateTime(u.last_login_at) : '-')}</td>
            <td class="py-2 text-right whitespace-nowrap">${actions}</td>
        </tr>`;
    }).join('') || `<tr><td colspan="6" class="py-4 text-center text-slate-400">${T('ไม่มีบัญชี', 'No accounts')}</td></tr>`;
}

// สร้างบัญชีใหม่แล้วแสดงรหัสผ่านชั่วคราวครั้งเดียว
async function adminCreateUser() {
    const username = document.getElementById('adminNewUsername')?.value.trim() || '';
    const display = document.getElementById('adminNewDisplay')?.value.trim() || '';
    const email = document.getElementById('adminNewEmail')?.value.trim() || '';
    const role = document.getElementById('adminNewRole')?.value || 'viewer';
    adminSetMsg('');
    if (!username) { adminSetMsg(T('กรุณากรอกชื่อผู้ใช้', 'Please enter a username.'), true); return; }
    try {
        const data = await adminRequest('/admin/users', 'POST', { username, display_name: display, role, email });
        document.getElementById('adminNewUsername').value = '';
        document.getElementById('adminNewDisplay').value = '';
        const emailEl = document.getElementById('adminNewEmail');
        if (emailEl) emailEl.value = '';
        if (data.temp_password) adminShowTemp(T(`สร้างบัญชี ${data.user.username} แล้ว`, `Account ${data.user.username} created`), data.user.username, data.temp_password);
        else adminSetMsg(T(`สร้างบัญชี ${data.user.username} แล้ว ให้เจ้าของบัญชีกด "เข้าสู่ระบบด้วย Microsoft" ด้วยอีเมล ${data.user.email}`, `Account ${data.user.username} created. The owner should click "Sign in with Microsoft" using ${data.user.email}`));
        adminLoadUsers();
    } catch (e) {
        adminSetMsg(e.message, true);
    }
}

// เปลี่ยน role ของบัญชี
async function adminChangeRole(id, role) {
    adminSetMsg('');
    try {
        await adminRequest(`/admin/users/${id}`, 'PUT', { role });
        adminSetMsg(T('เปลี่ยน role แล้ว มีผลทันที', 'Role changed (takes effect immediately).'));
    } catch (e) {
        adminSetMsg(e.message, true);
    }
    adminLoadUsers();
}

// ใส่/เปลี่ยน/ลบอีเมล Microsoft ของบัญชี (เว้นว่าง = เลิกผูก) เปลี่ยนแล้วต้องเข้าผ่าน Microsoft ใหม่
async function adminEditEmail(id) {
    adminSetMsg('');
    const u = adminUsersCache.find((x) => Number(x.id) === Number(id));
    if (!u) return;
    const next = prompt(T(`อีเมล Microsoft ของ ${u.username} (เว้นว่าง = เลิกผูก)`, `Microsoft email for ${u.username} (blank = unlink)`), u.email || '');
    if (next === null || next.trim().toLowerCase() === (u.email || '')) return;
    try {
        await adminRequest(`/admin/users/${Number(id)}`, 'PUT', { email: next.trim() });
        adminSetMsg(next.trim() ? T('บันทึกอีเมลแล้ว (ถ้าเปลี่ยนอีเมล ผู้ใช้ถูกออกจากระบบและต้องเข้าผ่าน Microsoft ใหม่)', 'Email saved (if it changed, the user was signed out and must sign in via Microsoft again).') : T('เลิกผูกอีเมลแล้ว', 'Email unlinked.'));
    } catch (e) {
        adminSetMsg(e.message, true);
    }
    adminLoadUsers();
}

// เปิด/ปิดการใช้งานบัญชี
async function adminToggleActive(id, makeActive) {
    adminSetMsg('');
    if (!makeActive && !confirm(T('ปิดบัญชีนี้? ผู้ใช้จะถูกออกจากระบบทันทีและเข้าสู่ระบบไม่ได้ (เปิดกลับได้ภายหลัง)', 'Disable this account? The user will be signed out immediately and cannot sign in (you can re-enable it later).'))) return;
    try {
        await adminRequest(`/admin/users/${id}`, 'PUT', { is_active: makeActive });
        adminSetMsg(makeActive ? T('เปิดบัญชีแล้ว', 'Account enabled.') : T('ปิดบัญชีแล้ว', 'Account disabled.'));
    } catch (e) {
        adminSetMsg(e.message, true);
    }
    adminLoadUsers();
}

// รีเซ็ตรหัสผ่านของบัญชีและแสดงรหัสชั่วคราวใหม่
async function adminResetPassword(id) {
    adminSetMsg('');
    if (!confirm(T('รีเซ็ตรหัสผ่านบัญชีนี้? ระบบจะสร้างรหัสชั่วคราวให้ ผู้ใช้ถูกออกจากระบบทันทีและต้องตั้งรหัสใหม่ตอนเข้าครั้งแรก', 'Reset this account password? A temporary password will be generated; the user is signed out immediately and must set a new password at next sign-in.'))) return;
    try {
        const data = await adminRequest(`/admin/users/${id}/reset-password`, 'POST');
        const rows = Array.from(document.querySelectorAll('#adminUsersBody tr'));
        const row = rows.find((r) => r.querySelector(`[onclick*="adminResetPassword(${id})"]`));
        const name = row ? row.querySelector('td')?.textContent.trim() : '';
        adminShowTemp(T('รีเซ็ตรหัสผ่านแล้ว', 'Password reset'), name, data.temp_password);
    } catch (e) {
        adminSetMsg(e.message, true);
    }
    adminLoadUsers();
}

// รีเซ็ต 2FA ของบัญชี (ผู้ใช้ต้องสแกน QR ใหม่ตอนล็อกอินครั้งถัดไป)
async function adminReset2fa(id) {
    adminSetMsg('');
    if (!confirm(T('รีเซ็ต 2FA ของบัญชีนี้? ผู้ใช้จะถูกออกจากระบบทันที และต้องสแกน QR ตั้งค่า Google Authenticator ใหม่ตอนล็อกอินครั้งหน้า (รหัสสำรองเดิมใช้ไม่ได้อีก)', 'Reset 2FA for this account? The user is signed out immediately and must scan a new QR code in Google Authenticator at next sign-in (old backup codes stop working).'))) return;
    try {
        await adminRequest(`/admin/users/${id}/reset-2fa`, 'POST');
        adminSetMsg(T('รีเซ็ต 2FA แล้ว ผู้ใช้ต้องตั้งค่าใหม่ตอนล็อกอินครั้งหน้า', '2FA reset. The user must set it up again at next sign-in.'));
    } catch (e) {
        adminSetMsg(e.message, true);
    }
    adminLoadUsers();
}

// ปลดล็อกบัญชีที่ถูกล็อกจากใส่รหัสผิดหลายครั้ง
async function adminUnlock(id) {
    adminSetMsg('');
    try {
        await adminRequest(`/admin/users/${id}/unlock`, 'POST');
        adminSetMsg(T('ปลดล็อกแล้ว', 'Unlocked.'));
    } catch (e) {
        adminSetMsg(e.message, true);
    }
    adminLoadUsers();
}

// แสดงกล่องรหัสผ่านชั่วคราว (แสดงครั้งเดียว)
function adminShowTemp(title, username, password) {
    adminTempText = password || '';
    const box = document.getElementById('adminTempBox');
    if (!box) return;
    box.classList.remove('hidden');
    box.innerHTML = `<div class="text-xs font-mono text-amber-300">${escapeHtml(title)}</div>`
        + `<div class="text-xs font-mono text-slate-300 mt-1">${T('ชื่อผู้ใช้', 'Username')}: <span class="text-slate-100">${escapeHtml(username)}</span></div>`
        + `<div class="text-xs font-mono text-slate-300 mt-1">${T('รหัสผ่านชั่วคราว', 'Temporary password')}: <span class="text-sky-300 font-bold select-all">${escapeHtml(password)}</span>`
        + ` <button onclick="adminCopyTemp()" class="ml-2 px-2 py-1 bg-slate-800 text-slate-300 rounded-lg text-xs font-mono">${T('คัดลอก', 'Copy')}</button></div>`
        + `<div class="text-[11px] font-mono text-slate-400 mt-1">${T('แสดงครั้งเดียวเท่านั้น ส่งให้เจ้าของบัญชีทางช่องทางที่ปลอดภัย เขาจะถูกบังคับให้ตั้งรหัสใหม่ตอนเข้าครั้งแรก', 'Shown only once. Send it to the account owner through a secure channel; they must set a new password at first sign-in.')}</div>`;
}

// คัดลอกรหัสผ่านชั่วคราวลงคลิปบอร์ด
async function adminCopyTemp() {
    try {
        await navigator.clipboard.writeText(adminTempText);
        adminSetMsg(T('คัดลอกรหัสผ่านแล้ว', 'Password copied.'));
    } catch (e) {
        adminSetMsg(T('คัดลอกไม่ได้ ให้คลิกที่รหัสแล้วคัดลอกเอง', 'Could not copy. Click the password and copy it manually.'), true);
    }
}

// ---------- Audit Log ----------
async function adminLoadAudit() {
    const body = document.getElementById('adminAuditBody');
    if (!body) return;
    const action = document.getElementById('adminAuditAction')?.value || '';
    const user = document.getElementById('adminAuditUser')?.value.trim() || '';
    const qs = new URLSearchParams({ limit: String(ADMIN_AUDIT_PAGE), offset: String(adminAuditOffset) });
    if (action) qs.set('action', action);
    if (user) qs.set('username', user);
    body.innerHTML = `<tr><td colspan="6" class="py-4 text-center text-slate-400">${T('กำลังโหลด...', 'Loading...')}</td></tr>`;
    try {
        const data = await adminRequest(`/admin/audit-log?${qs.toString()}`);
        adminAuditTotal = data.total || 0;
        const sel = document.getElementById('adminAuditAction');
        if (sel && sel.options.length <= 1) {
            (data.actions || []).forEach((a) => {
                const opt = document.createElement('option');
                opt.value = a;
                opt.textContent = adminActionLabel(a);
                sel.appendChild(opt);
            });
        }
        body.innerHTML = (data.items || []).map((r) => `<tr class="border-b border-slate-800 align-top">
            <td class="py-2 pr-2 text-slate-400 whitespace-nowrap">${escapeHtml(formatDateTime(r.ts))}</td>
            <td class="py-2 pr-2 text-slate-100">${escapeHtml(r.username || '-')}</td>
            <td class="py-2 pr-2 text-sky-300">${escapeHtml(adminActionLabel(r.action))}</td>
            <td class="py-2 pr-2 text-slate-200 break-all">${escapeHtml(r.target || '')}</td>
            <td class="py-2 pr-2 text-slate-300 break-words">${escapeHtml(r.detail || '')}</td>
            <td class="py-2 text-slate-400">${escapeHtml(r.ip || '')}</td>
        </tr>`).join('') || `<tr><td colspan="6" class="py-4 text-center text-slate-400">${T('ไม่มีรายการ', 'No entries')}</td></tr>`;
        const from = adminAuditTotal ? adminAuditOffset + 1 : 0;
        const to = Math.min(adminAuditOffset + ADMIN_AUDIT_PAGE, adminAuditTotal);
        const info = document.getElementById('adminAuditInfo');
        if (info) info.textContent = T(`${from}-${to} จาก ${adminAuditTotal} รายการ`, `${from}-${to} of ${adminAuditTotal}`);
    } catch (e) {
        body.innerHTML = `<tr><td colspan="6" class="py-4 text-center text-red-400">${T('โหลดไม่สำเร็จ', 'Load failed')}: ${escapeHtml(e.message)}</td></tr>`;
    }
}

// เมื่อเปลี่ยนตัวกรอง Audit Log ให้กลับไปหน้าแรกแล้วโหลดใหม่
function adminAuditFilterChanged() {
    adminAuditOffset = 0;
    adminLoadAudit();
}

// โหลดและวาด Audit Log ทีละหน้า
function adminAuditPage(delta) {
    const next = adminAuditOffset + delta * ADMIN_AUDIT_PAGE;
    if (next < 0 || next >= adminAuditTotal) return;
    adminAuditOffset = next;
    adminLoadAudit();
}
