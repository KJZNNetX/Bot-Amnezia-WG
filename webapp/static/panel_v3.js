/* panel_v3.js — KJZNNETx Panel v3.0 (Multi-Node Fleet, VLESS/Xray, Container Logs, Password/2FA/Sessions) */

function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (typeof tg !== 'undefined' && tg && tg.initData && !headers['X-Telegram-Init-Data']) {
        headers['X-Telegram-Init-Data'] = tg.initData;
    }
    return fetch(url, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
}

let _loginMode = 'apikey';
let _fleetSubtab = 'nodes';
let _managedNodesCache = [];

function switchLoginMode(mode) {
    _loginMode = mode;
    const tabPass = document.getElementById('login-tab-pass');
    const tabKey = document.getElementById('login-tab-key');
    const boxPass = document.getElementById('login-box-pass');
    const boxKey = document.getElementById('login-box-key');
    if (tabPass) tabPass.classList.toggle('active', mode === 'password');
    if (tabKey) tabKey.classList.toggle('active', mode === 'apikey');
    if (boxPass) boxPass.style.display = mode === 'password' ? 'block' : 'none';
    if (boxKey) boxKey.style.display = mode === 'apikey' ? 'block' : 'none';
    const errEl = document.getElementById('auth-login-error');
    if (errEl) errEl.style.display = 'none';
}

async function submitPasswordLogin() {
    const u = (document.getElementById('auth-user-input')?.value || '').trim();
    const p = document.getElementById('auth-pass-input')?.value || '';
    const totp = (document.getElementById('auth-totp-input')?.value || '').trim();
    const btn = document.getElementById('auth-pass-btn');
    const errEl = document.getElementById('auth-login-error');
    if (!u || !p) {
        if (errEl) { errEl.textContent = 'Введите логин и пароль'; errEl.style.display = 'block'; }
        return;
    }
    if (btn) { btn.disabled = true; btn.textContent = 'Вход...'; }
    if (errEl) errEl.style.display = 'none';
    try {
        const res = await fetch('/api/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: u, password: p, totp_code: totp }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            if (data.totp_required) {
                const wrap = document.getElementById('auth-totp-wrap');
                if (wrap) wrap.style.display = 'block';
                document.getElementById('auth-totp-input')?.focus();
            }
            if (errEl) { errEl.textContent = data.detail || 'Ошибка входа'; errEl.style.display = 'block'; }
            return;
        }
        _isAuthenticated = true;
        _authType = 'session';
        const logoutBtn = document.getElementById('btn-logout-session');
        if (logoutBtn) logoutBtn.style.display = 'block';
        hideLoginModal();
        switchPage(activeTab || 'dashboard', document.querySelector('.tab-bar .tab-btn.active'));
        refreshCommsBadges();
        if (typeof startSSEStream === 'function') startSSEStream();
    } catch (_) {
        if (errEl) { errEl.textContent = 'Ошибка соединения'; errEl.style.display = 'block'; }
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Войти'; }
    }
}

/* ─── Fleet & VLESS Subtabs ────────────────────────────────────────────────── */

function switchFleetTab(tab) {
    _fleetSubtab = tab;
    document.getElementById('fleet-btn-nodes')?.classList.toggle('active', tab === 'nodes');
    document.getElementById('fleet-btn-vless')?.classList.toggle('active', tab === 'vless');
    const vn = document.getElementById('fleet-view-nodes');
    const vv = document.getElementById('fleet-view-vless');
    if (vn) vn.style.display = tab === 'nodes' ? 'block' : 'none';
    if (vv) vv.style.display = tab === 'vless' ? 'block' : 'none';
    if (tab === 'nodes') loadManagedNodes();
    if (tab === 'vless') loadXrayPanel();
}

async function loadManagedNodes() {
    const box = document.getElementById('fleet-nodes-list');
    if (!box) return;
    box.innerHTML = '<div class="card skeleton" style="height:100px;"></div>';
    try {
        const res = await apiFetch('/api/nodes');
        const data = await res.json();
        const nodes = data.nodes || [];
        _managedNodesCache = nodes;
        if (!nodes.length) {
            box.innerHTML = '<div class="empty-state">Ноды не настроены. Нажмите «➕ Добавить сервер».</div>';
            return;
        }
        box.innerHTML = nodes.map((n) => {
            const transport = n.host === 'local'
                ? '<span class="pill-badge success">Local Docker</span>'
                : (n.agent_url
                    ? '<span class="pill-badge accent">mTLS Agent</span>'
                    : '<span class="pill-badge warning">SSH Fallback</span>');
            const pkiBtn = n.host !== 'local'
                ? `<button class="btn btn-outline btn-sm" onclick="issueNodePKI('${escapeHtml(n.id)}')">🔑 mTLS PKI</button>`
                : '';
            return `<div class="card" style="margin-bottom:0;">
                <div class="card-header">
                    <span>${escapeHtml(n.alias)} <span class="mono" style="font-size:11px; color:var(--text-muted);">(${escapeHtml(n.id)})</span></span>
                    ${transport}
                </div>
                <div class="mono" style="font-size:12px; color:var(--text-muted); margin-bottom:10px; line-height:1.6;">
                    Хост: <b style="color:var(--text-main);">${escapeHtml(n.host)}</b>:${escapeHtml(n.port || '22')} · User: ${escapeHtml(n.user || 'root')}<br>
                    Контейнер: <b>${escapeHtml(n.container)}</b> (${escapeHtml(n.iface || 'awg0')}) ${n.xray_container ? '· Xray: <b>' + escapeHtml(n.xray_container) + '</b>' : ''}
                </div>
                <div style="display:flex; flex-wrap:wrap; gap:6px;">
                    <button class="btn btn-secondary btn-sm" onclick="openContainerLogs('${escapeHtml(n.id)}','${escapeHtml(n.container)}')">📜 Логи AWG</button>
                    ${n.xray_container ? `<button class="btn btn-secondary btn-sm" onclick="openContainerLogs('${escapeHtml(n.id)}','${escapeHtml(n.xray_container)}')">📜 Логи Xray</button>` : ''}
                    ${pkiBtn}
                    <button class="btn btn-outline btn-sm" onclick="openNodeEditModal('${escapeHtml(n.id)}')">✏️ Изм.</button>
                    <button class="btn btn-danger btn-sm" onclick="deleteManagedNode('${escapeHtml(n.id)}')">🗑</button>
                </div>
            </div>`;
        }).join('');
    } catch (e) {
        box.innerHTML = `<div class="empty-state">Ошибка загрузки нод: ${escapeHtml(e.message)}</div>`;
    }
}

function openNodeEditModal(nodeId = '') {
    const existing = _managedNodesCache.find((x) => x.id === nodeId);
    document.getElementById('node-modal-title').textContent = existing ? '✏️ Редактировать ноду' : '➕ Подключить сервер (ноду)';
    document.getElementById('nm-id').value = existing ? existing.id : '';
    document.getElementById('nm-id').disabled = !!existing;
    document.getElementById('nm-alias').value = existing ? existing.alias : '';
    document.getElementById('nm-host').value = existing ? existing.host : '';
    document.getElementById('nm-port').value = existing ? (existing.port || '22') : '22';
    document.getElementById('nm-user').value = existing ? (existing.user || 'root') : 'root';
    document.getElementById('nm-container').value = existing ? (existing.container || 'amnezia-awg2') : 'amnezia-awg2';
    document.getElementById('nm-iface').value = existing ? (existing.iface || 'awg0') : 'awg0';
    document.getElementById('nm-agent').value = existing ? (existing.agent_url || '') : '';
    document.getElementById('nm-xray').value = existing ? (existing.xray_container || '') : 'xray';
    document.getElementById('node-edit-modal').classList.add('active');
    document.getElementById('modal-overlay').classList.add('active');
}

async function saveManagedNode() {
    const idEl = document.getElementById('nm-id');
    const isEdit = idEl.disabled && idEl.value.trim() !== '';
    const payload = {
        id: idEl.value.trim(),
        alias: document.getElementById('nm-alias').value.trim(),
        host: document.getElementById('nm-host').value.trim(),
        port: document.getElementById('nm-port').value.trim() || '22',
        user: document.getElementById('nm-user').value.trim() || 'root',
        container: document.getElementById('nm-container').value.trim() || 'amnezia-awg2',
        iface: document.getElementById('nm-iface').value.trim() || 'awg0',
        agent_url: document.getElementById('nm-agent').value.trim(),
        xray_container: document.getElementById('nm-xray').value.trim(),
        enabled: true,
    };
    const url = isEdit ? `/api/nodes/${encodeURIComponent(payload.id)}` : '/api/nodes';
    const method = isEdit ? 'PUT' : 'POST';
    try {
        const res = await apiFetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка сохранения', 'error'); return; }
        showToast('Нода сохранена и применена без рестарта!', 'success');
        closeAllModals();
        loadManagedNodes();
    } catch (e) {
        showToast('Ошибка: ' + e.message, 'error');
    }
}

async function deleteManagedNode(id) {
    if (!confirm(`Удалить ноду ${id} из панели?`)) return;
    try {
        const res = await apiFetch(`/api/nodes/${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (res.ok) { showToast('Нода удалена', 'success'); loadManagedNodes(); }
    } catch (e) {
        showToast('Ошибка: ' + e.message, 'error');
    }
}

async function issueNodePKI(id) {
    try {
        const res = await apiFetch(`/api/nodes/${encodeURIComponent(id)}/pki`, { method: 'POST' });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка PKI', 'error'); return; }
        document.getElementById('logs-modal-title').textContent = `🔑 mTLS PKI для ${id}`;
        document.getElementById('logs-modal-body').textContent =
            `Сертификаты выпущены:\n  CA:   ${data.ca_path}\n  Cert: ${data.cert_path}\n  Key:  ${data.key_path}\n  URL:  ${data.agent_url}\n\nКоманда установки на удалённую ноду:\n${data.install_cmd}`;
        document.getElementById('logs-modal').classList.add('active');
        document.getElementById('modal-overlay').classList.add('active');
    } catch (e) {
        showToast('Ошибка PKI: ' + e.message, 'error');
    }
}

async function openContainerLogs(nodeId, container) {
    document.getElementById('logs-modal-title').textContent = `📜 Логи: ${container} (${nodeId})`;
    document.getElementById('logs-modal-body').textContent = 'Загрузка логов...';
    document.getElementById('logs-modal').classList.add('active');
    document.getElementById('modal-overlay').classList.add('active');
    try {
        const res = await apiFetch(`/api/server/${encodeURIComponent(nodeId)}/logs?container=${encodeURIComponent(container)}&lines=100`);
        const data = await res.json();
        document.getElementById('logs-modal-body').textContent = (data.logs && data.logs.trim()) ? data.logs : '(Логи пусты)';
    } catch (e) {
        document.getElementById('logs-modal-body').textContent = 'Ошибка загрузки: ' + e.message;
    }
}

/* ─── VLESS Reality / Xray Panel ───────────────────────────────────────────── */

async function loadXrayPanel() {
    const inbBox = document.getElementById('vless-inbounds-list');
    const cliBox = document.getElementById('vless-clients-list');
    if (!inbBox || !cliBox) return;
    try {
        const res = await apiFetch('/api/xray/inbounds');
        const data = await res.json();
        const inbounds = data.inbounds || [];
        const clients = data.clients || [];
        inbBox.innerHTML = inbounds.length
            ? inbounds.map((ib) => `<div class="list-item" style="cursor:default;">
                <div class="item-content">
                    <div class="item-title">⚡ ${escapeHtml(ib.protocol.toUpperCase())} :${ib.port} <span class="pill-badge accent">${escapeHtml(ib.security || 'reality')}</span></div>
                    <div class="item-sub">${escapeHtml(ib.node_alias)} · SNI: ${escapeHtml(ib.sni || '—')} · Клиентов: ${ib.clients_count}</div>
                </div>
              </div>`).join('')
            : '<div class="empty-state" style="padding:14px;">Активные локальные Xray/3X-UI инбаунды не обнаружены (вы всё равно можете создавать VLESS-ссылки вручную).</div>';

        cliBox.innerHTML = clients.length
            ? clients.map((c) => `<div class="list-item" style="cursor:default;">
                <div class="item-content">
                    <div class="item-title">🔑 ${escapeHtml(c.alias || c.email)} <span class="pill-badge success">VLESS</span></div>
                    <div class="item-sub">${escapeHtml(c.uuid)} · До: ${escapeHtml((c.paid_until || '').slice(0, 10) || '—')}</div>
                </div>
                <div style="display:flex; gap:6px; flex-shrink:0;">
                    <button class="btn btn-secondary btn-sm" onclick="copyTextValue('${escapeHtml(c.vless_uri)}')">📋</button>
                    <button class="btn btn-secondary btn-sm" onclick="showVlessQR('${escapeHtml(c.uuid)}','${escapeHtml(c.alias || c.email)}')">📲</button>
                    <button class="btn btn-danger btn-sm" onclick="deleteVlessClient('${escapeHtml(c.uuid)}')">🗑</button>
                </div>
              </div>`).join('')
            : '<div class="empty-state" style="padding:14px;">Нет созданных VLESS-клиентов. Нажмите «➕ Новый VLESS».</div>';
    } catch (e) {
        cliBox.innerHTML = `<div class="empty-state">Ошибка: ${escapeHtml(e.message)}</div>`;
    }
}

function openVlessCreateModal() {
    document.getElementById('vless-create-modal').classList.add('active');
    document.getElementById('modal-overlay').classList.add('active');
}

async function createVlessClient() {
    const payload = {
        alias: document.getElementById('vl-alias').value.trim(),
        email: document.getElementById('vl-alias').value.trim(),
        host: document.getElementById('vl-host').value.trim(),
        port: parseInt(document.getElementById('vl-port').value, 10) || 443,
        public_key: document.getElementById('vl-pbk').value.trim(),
        sni: document.getElementById('vl-sni').value.trim() || 'www.google.com',
        short_id: document.getElementById('vl-sid').value.trim(),
        days: parseInt(document.getElementById('vl-days').value, 10) || 30,
    };
    try {
        const res = await apiFetch('/api/xray/client', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка создания', 'error'); return; }
        closeAllModals();
        showToast('VLESS клиент создан!', 'success');
        loadXrayPanel();
    } catch (e) {
        showToast('Ошибка: ' + e.message, 'error');
    }
}

async function deleteVlessClient(uuid) {
    if (!confirm('Удалить VLESS клиента?')) return;
    const res = await apiFetch(`/api/xray/client/${encodeURIComponent(uuid)}`, { method: 'DELETE' });
    if (res.ok) { showToast('Удалено', 'success'); loadXrayPanel(); }
}

function showVlessQR(uuid, title) {
    document.getElementById('logs-modal-title').textContent = `📲 VLESS QR · ${title}`;
    document.getElementById('logs-modal-body').innerHTML = `<div style="text-align:center; padding:12px;"><img src="/api/xray/client/${encodeURIComponent(uuid)}/qr" style="max-width:240px; border-radius:12px; background:#fff; padding:8px;"></div>`;
    document.getElementById('logs-modal').classList.add('active');
    document.getElementById('modal-overlay').classList.add('active');
}

function copyTextValue(val) {
    if (navigator.clipboard) {
        navigator.clipboard.writeText(val).then(() => showToast('Скопировано в буфер!', 'success'));
    }
}

/* ─── Security Panel (Password, 2FA TOTP, Sessions) ────────────────────────── */

async function loadSecurityPanel() {
    try {
        const stRes = await apiFetch('/api/auth/status');
        const st = await stRes.json();
        const badge = document.getElementById('sec-2fa-status');
        const btnEn = document.getElementById('btn-2fa-start');
        const btnDis = document.getElementById('btn-2fa-disable');
        if (badge) badge.textContent = st.totp_enabled ? '🟢 2FA включена' : '⚪ 2FA выключена';
        if (btnEn) btnEn.style.display = st.totp_enabled ? 'none' : 'inline-flex';
        if (btnDis) btnDis.style.display = st.totp_enabled ? 'inline-flex' : 'none';
        if (st.username) {
            const uInp = document.getElementById('sec-admin-user');
            if (uInp && !uInp.value) uInp.value = st.username;
        }
    } catch (_) {}

    const sBox = document.getElementById('sec-sessions-list');
    if (!sBox) return;
    try {
        const res = await apiFetch('/api/auth/sessions');
        const data = await res.json();
        const list = data.sessions || [];
        const cur = data.current_session_id || '';
        if (!list.length) {
            sBox.innerHTML = '<div style="font-size:12px; color:var(--text-muted);">Нет активных веб-сессий</div>';
            return;
        }
        sBox.innerHTML = list.map((s) => `<div style="display:flex; align-items:center; justify-content:space-between; gap:8px; padding:8px 0; border-bottom:1px solid var(--border-hairline); font-size:12px;">
            <div style="min-width:0;">
                <div><b>${escapeHtml(s.username)}</b> · <span class="mono">${escapeHtml(s.ip)}</span> ${s.id === cur ? '<span class="pill-badge success" style="font-size:10px;">Текущая</span>' : ''}</div>
                <div style="color:var(--text-muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:340px;">${escapeHtml(s.user_agent || 'Browser')}</div>
            </div>
            ${s.id !== cur ? `<button class="btn btn-danger btn-sm" onclick="revokeSession('${escapeHtml(s.id)}')">Завершить</button>` : ''}
        </div>`).join('');
    } catch (_) {}
}

async function saveAdminPassword() {
    const username = (document.getElementById('sec-admin-user')?.value || '').trim();
    const password = document.getElementById('sec-admin-pass')?.value || '';
    try {
        const res = await apiFetch('/api/auth/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка сохранения', 'error'); return; }
        document.getElementById('sec-admin-pass').value = '';
        showToast(`Логин '${data.username}' и пароль сохранены!`, 'success');
        loadSecurityPanel();
    } catch (e) {
        showToast('Ошибка: ' + e.message, 'error');
    }
}

async function start2FASetup() {
    try {
        const res = await apiFetch('/api/auth/2fa/setup', { method: 'POST' });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка 2FA', 'error'); return; }
        document.getElementById('sec-2fa-setup-box').style.display = 'block';
        document.getElementById('sec-2fa-qr').src = 'data:image/png;base64,' + data.qr_b64;
        document.getElementById('sec-2fa-secret').textContent = data.secret;
    } catch (e) {
        showToast('Ошибка: ' + e.message, 'error');
    }
}

async function confirm2FAEnable() {
    const code = (document.getElementById('sec-2fa-code')?.value || '').trim();
    try {
        const res = await apiFetch('/api/auth/2fa/enable', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Неверный код', 'error'); return; }
        document.getElementById('sec-2fa-setup-box').style.display = 'none';
        document.getElementById('sec-2fa-code').value = '';
        showToast('2FA успешно активирована!', 'success');
        loadSecurityPanel();
    } catch (e) {
        showToast('Ошибка: ' + e.message, 'error');
    }
}

async function disable2FA() {
    if (!confirm('Отключить двухфакторную аутентификацию?')) return;
    const res = await apiFetch('/api/auth/2fa/disable', { method: 'POST' });
    if (res.ok) { showToast('2FA отключена', 'success'); loadSecurityPanel(); }
}

async function revokeSession(sid) {
    const res = await apiFetch(`/api/auth/sessions/${encodeURIComponent(sid)}`, { method: 'DELETE' });
    if (res.ok) { showToast('Сессия завершена', 'success'); loadSecurityPanel(); }
}

async function revokeOtherSessions() {
    const res = await apiFetch('/api/auth/sessions/revoke-all', { method: 'POST' });
    if (res.ok) { showToast('Все остальные сессии завершены', 'success'); loadSecurityPanel(); }
}
