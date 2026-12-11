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

/* ─── Native Xray-Core Panel (3X-UI / Marzban grade) ───────────────────────── */

let _nativeInboundsCache = [];

function fmtBytesCompact(b) {
    b = Number(b || 0);
    if (b < 1024) return b + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
    return (b / 1073741824).toFixed(2) + ' GB';
}

async function loadXrayPanel() {
    const box = document.getElementById('native-xray-inbounds');
    if (!box) return;
    box.innerHTML = '<div class="card skeleton" style="height:120px;"></div>';
    try {
        const res = await apiFetch('/api/xray/native/overview');
        const data = await res.json();
        const core = data.core || {};
        const badge = document.getElementById('xray-core-badge');
        const verEl = document.getElementById('xray-core-ver');
        const hostInp = document.getElementById('xray-pub-host-input');
        if (badge) {
            badge.textContent = core.running ? '🟢 Running' : ('⚪ ' + (core.status || 'stopped'));
            badge.className = 'pill-badge ' + (core.running ? 'success' : 'warning');
        }
        if (verEl) verEl.textContent = core.version || 'Контейнер kjzn-xray (работает отдельно от 3X-UI)';
        if (hostInp && !hostInp.value && data.public_host) hostInp.value = data.public_host;

        const inbounds = data.inbounds || [];
        const clients = data.clients || [];
        _nativeInboundsCache = inbounds;
        if (!inbounds.length) {
            box.innerHTML = '<div class="card"><div class="empty-state">Инбаундов пока нет. Нажмите <b>«➕ Инбаунд»</b>, чтобы создать первый VLESS Reality порт с автогенерацией X25519 ключей!</div></div>';
            return;
        }
        box.innerHTML = inbounds.map((ib) => {
            const myClients = clients.filter((c) => c.inbound_id === ib.id);
            const cliRows = myClients.length
                ? myClients.map((c) => {
                    const used = fmtBytesCompact((c.up_bytes || 0) + (c.down_bytes || 0));
                    const lim = c.limit_gb > 0 ? ` / ${c.limit_gb} GB` : ' / ∞';
                    const exp = c.paid_until ? c.paid_until.slice(0, 10) : '∞';
                    const stPill = c.active
                        ? '<span class="pill-badge success" style="font-size:10px;">Активен</span>'
                        : '<span class="pill-badge danger" style="font-size:10px;">Выкл/Истёк</span>';
                    return `<div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:10px 0; border-top:1px solid var(--border-hairline);">
                        <div style="min-width:200px;">
                            <div style="font-weight:600; font-size:13px;">👤 ${escapeHtml(c.alias || c.email)} ${stPill}</div>
                            <div class="mono" style="font-size:11px; color:var(--text-muted); margin-top:2px;">
                                ${escapeHtml(c.uuid.slice(0, 18))}… · 📊 ${used}${lim} · 📅 ${escapeHtml(exp)}
                            </div>
                        </div>
                        <div style="display:flex; flex-wrap:wrap; gap:5px;">
                            <button class="btn btn-secondary btn-sm" title="Копировать vless://" onclick="copyTextValue('${escapeHtml(c.share_uri)}')">📋 Ключ</button>
                            ${c.sub_url ? `<button class="btn btn-secondary btn-sm" title="Копировать ссылку-подписку /sub/" onclick="copyTextValue('${escapeHtml(c.sub_url)}')">🔗 Подписка</button>` : ''}
                            <button class="btn btn-outline btn-sm" title="Вкл/Выкл" onclick="toggleNativeClient('${escapeHtml(c.uuid)}')">${c.enabled ? '⏸' : '▶'}</button>
                            <button class="btn btn-outline btn-sm" title="Сбросить трафик" onclick="resetNativeClientTraffic('${escapeHtml(c.uuid)}')">↺</button>
                            <button class="btn btn-danger btn-sm" title="Удалить" onclick="deleteNativeClient('${escapeHtml(c.uuid)}')">🗑</button>
                        </div>
                    </div>`;
                }).join('')
                : '<div style="font-size:12px; color:var(--text-muted); padding:10px 0 2px; border-top:1px solid var(--border-hairline);">Клиентов в этом инбаунде пока нет.</div>';

            return `<div class="card" style="margin-bottom:14px;">
                <div class="card-header" style="flex-wrap:wrap; gap:8px;">
                    <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                        <span style="font-size:15px;">⚡ ${escapeHtml(ib.remark)}</span>
                        <span class="pill-badge accent">${escapeHtml(ib.protocol.toUpperCase())}</span>
                        <span class="pill-badge mono">:${ib.port}</span>
                        <span class="pill-badge">${escapeHtml(ib.network)} · ${escapeHtml(ib.security)}</span>
                        <span class="pill-badge ${ib.enabled ? 'success' : 'danger'}">${ib.enabled ? 'Вкл' : 'Выкл'}</span>
                    </div>
                    <div style="display:flex; gap:6px; flex-wrap:wrap;">
                        <button class="btn btn-primary btn-sm" onclick="openNativeClientModal(${ib.id})">➕ Клиент</button>
                        <button class="btn btn-secondary btn-sm" onclick="openNativeInboundModal(${ib.id})">✏️ Изм.</button>
                        <button class="btn btn-outline btn-sm" onclick="toggleNativeInbound(${ib.id})">${ib.enabled ? '⏸' : '▶'}</button>
                        <button class="btn btn-danger btn-sm" onclick="deleteNativeInbound(${ib.id})">🗑</button>
                    </div>
                </div>
                <div class="mono" style="font-size:11.5px; color:var(--text-muted); margin-bottom:10px;">
                    SNI: <b style="color:var(--text-main);">${escapeHtml(ib.sni || '—')}</b> · ShortID: <b>${escapeHtml(ib.short_ids || '—')}</b> · Flow: ${escapeHtml(ib.flow || '—')} · Клиентов: <b>${myClients.length}</b>
                </div>
                ${cliRows}
            </div>`;
        }).join('');
    } catch (e) {
        box.innerHTML = `<div class="empty-state">Ошибка загрузки Xray: ${escapeHtml(e.message)}</div>`;
    }
}

async function generateRealityKeysUI() {
    try {
        const res = await apiFetch('/api/xray/native/keygen', { method: 'POST' });
        const d = await res.json();
        if (d.ok) {
            document.getElementById('xi-priv').value = d.private_key;
            document.getElementById('xi-pub').value = d.public_key;
            document.getElementById('xi-sids').value = d.short_id;
            showToast('Пара X25519 Reality ключей сгенерирована!', 'success');
        }
    } catch (e) { showToast('Ошибка keygen: ' + e.message, 'error'); }
}

function openNativeInboundModal(id = 0) {
    const ib = _nativeInboundsCache.find((x) => x.id === id);
    document.getElementById('xi-modal-title').textContent = ib ? `✏️ Инбаунд #${ib.id}` : '⚡ Новый Xray Инбаунд';
    document.getElementById('xi-id').value = ib ? ib.id : '';
    document.getElementById('xi-remark').value = ib ? ib.remark : 'VLESS Reality';
    document.getElementById('xi-proto').value = ib ? ib.protocol : 'vless';
    document.getElementById('xi-port').value = ib ? ib.port : 8448;
    document.getElementById('xi-net').value = ib ? ib.network : 'tcp';
    document.getElementById('xi-sec').value = ib ? ib.security : 'reality';
    document.getElementById('xi-fp').value = ib ? (ib.fingerprint || 'chrome') : 'chrome';
    document.getElementById('xi-sni').value = ib ? (ib.sni || 'www.google.com') : 'www.google.com';
    document.getElementById('xi-dest').value = ib ? (ib.dest || 'www.google.com:443') : 'www.google.com:443';
    document.getElementById('xi-flow').value = ib ? (ib.flow || 'xtls-rprx-vision') : 'xtls-rprx-vision';
    document.getElementById('xi-priv').value = ib ? (ib.private_key || '') : '';
    document.getElementById('xi-pub').value = ib ? (ib.public_key || '') : '';
    document.getElementById('xi-sids').value = ib ? (ib.short_ids || '') : '';
    document.getElementById('xi-path').value = ib ? (ib.path || '/') : '/';
    document.getElementById('xray-inbound-modal').classList.add('active');
    document.getElementById('modal-overlay').classList.add('active');
}

async function saveNativeInbound() {
    const id = parseInt(document.getElementById('xi-id').value, 10) || 0;
    const payload = {
        remark: document.getElementById('xi-remark').value.trim(),
        protocol: document.getElementById('xi-proto').value,
        port: parseInt(document.getElementById('xi-port').value, 10) || 8448,
        network: document.getElementById('xi-net').value,
        security: document.getElementById('xi-sec').value,
        fingerprint: document.getElementById('xi-fp').value,
        sni: document.getElementById('xi-sni').value.trim(),
        dest: document.getElementById('xi-dest').value.trim(),
        flow: document.getElementById('xi-flow').value.trim(),
        private_key: document.getElementById('xi-priv').value.trim(),
        public_key: document.getElementById('xi-pub').value.trim(),
        short_ids: document.getElementById('xi-sids').value.trim(),
        path: document.getElementById('xi-path').value.trim() || '/',
        sniffing: true,
        enabled: true,
    };
    const url = id > 0 ? `/api/xray/native/inbounds/${id}` : '/api/xray/native/inbounds';
    const method = id > 0 ? 'PUT' : 'POST';
    try {
        const res = await apiFetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        const d = await res.json();
        if (!res.ok) { showToast(d.detail || 'Ошибка сохранения', 'error'); return; }
        closeAllModals();
        showToast(d.apply_error ? ('Сохранено, но Xray: ' + d.apply_error) : (d.apply_msg || 'Инбаунд применён!'), d.apply_error ? 'warning' : 'success');
        loadXrayPanel();
    } catch (e) { showToast('Ошибка: ' + e.message, 'error'); }
}

async function toggleNativeInbound(id) {
    const res = await apiFetch(`/api/xray/native/inbounds/${id}/toggle`, { method: 'POST' });
    if (res.ok) { showToast('Статус инбаунда обновлён', 'success'); loadXrayPanel(); }
}

async function deleteNativeInbound(id) {
    if (!confirm('Удалить инбаунд и всех его клиентов?')) return;
    const res = await apiFetch(`/api/xray/native/inbounds/${id}`, { method: 'DELETE' });
    if (res.ok) { showToast('Инбаунд удалён', 'success'); loadXrayPanel(); }
}

function openNativeClientModal(inboundId) {
    document.getElementById('xc-inb-id').value = inboundId;
    document.getElementById('xc-alias').value = '';
    document.getElementById('xc-limit').value = '0';
    document.getElementById('xc-days').value = '30';
    document.getElementById('xray-client-modal').classList.add('active');
    document.getElementById('modal-overlay').classList.add('active');
}

async function saveNativeClient() {
    const payload = {
        inbound_id: parseInt(document.getElementById('xc-inb-id').value, 10),
        alias: document.getElementById('xc-alias').value.trim(),
        limit_gb: parseInt(document.getElementById('xc-limit').value, 10) || 0,
        days: parseInt(document.getElementById('xc-days').value, 10) || 0,
    };
    try {
        const res = await apiFetch('/api/xray/native/clients', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        const d = await res.json();
        if (!res.ok) { showToast(d.detail || 'Ошибка создания клиента', 'error'); return; }
        closeAllModals();
        showToast('Клиент создан и добавлен в kjzn-xray!', 'success');
        loadXrayPanel();
    } catch (e) { showToast('Ошибка: ' + e.message, 'error'); }
}

async function toggleNativeClient(uuid) {
    const res = await apiFetch(`/api/xray/native/clients/${encodeURIComponent(uuid)}/toggle`, { method: 'POST' });
    if (res.ok) { showToast('Статус клиента обновлён', 'success'); loadXrayPanel(); }
}

async function resetNativeClientTraffic(uuid) {
    const res = await apiFetch(`/api/xray/native/clients/${encodeURIComponent(uuid)}/reset-traffic`, { method: 'POST' });
    if (res.ok) { showToast('Трафик сброшен', 'success'); loadXrayPanel(); }
}

async function deleteNativeClient(uuid) {
    if (!confirm('Удалить клиента из Xray?')) return;
    const res = await apiFetch(`/api/xray/native/clients/${encodeURIComponent(uuid)}`, { method: 'DELETE' });
    if (res.ok) { showToast('Клиент удалён', 'success'); loadXrayPanel(); }
}

async function applyNativeXrayConfig() {
    const res = await apiFetch('/api/xray/native/apply', { method: 'POST' });
    const d = await res.json();
    showToast(res.ok ? (d.msg || 'Применено!') : (d.detail || 'Ошибка'), res.ok ? 'success' : 'error');
    loadXrayPanel();
}

async function syncNativeXrayTraffic() {
    const res = await apiFetch('/api/xray/native/sync-traffic', { method: 'POST' });
    const d = await res.json();
    showToast(res.ok ? `Трафик обновлён (${d.updated || 0} кл.)` : (d.detail || 'Не удалось опросить Stats API'), res.ok ? 'success' : 'warning');
    loadXrayPanel();
}

async function saveXrayPublicHost() {
    const host = (document.getElementById('xray-pub-host-input')?.value || '').trim();
    if (!host) return;
    const res = await apiFetch('/api/xray/native/public-host', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ host }) });
    if (res.ok) { showToast('Публичный хост сохранён!', 'success'); loadXrayPanel(); }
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
