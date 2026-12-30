const state = {
  view: 'dashboard',
  profiles: [],
  nas: [],
  batches: [],
  sessions: [],
  currentPrintBatch: null,
};

const VIEW_TITLES = {
  dashboard: 'لوحة العمليات',
  batches: 'الدفعات وتوليد الكروت',
  vouchers: 'دليل الكروت',
  sessions: 'المتصلون الآن',
  profiles: 'الباقات والبروفايلات',
  nas: 'الراوترات والقطاعات',
  logs: 'سجل المصادقة',
  mikrotik: 'ربط المايكروتيك',
  settings: 'إعدادات المحرك',
};

function esc(val) {
  if (val === null || val === undefined) return '';
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtBytes(b) {
  if (b == null) return 'غير محدود';
  b = Number(b);
  if (b <= 0) return '0 B';
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}

function fmtDuration(sec) {
  if (!sec || sec <= 0) return '0ث';
  sec = Math.floor(sec);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const parts = [];
  if (d) parts.push(`${d}ي`);
  if (h) parts.push(`${h}س`);
  if (m) parts.push(`${m}د`);
  if (s && !d) parts.push(`${s}ث`);
  return parts.join(' ') || '0ث';
}

function fmtTime(ts) {
  if (!ts) return '-';
  return new Date(ts * 1000).toLocaleString('ar-EG');
}

function statusBadge(st) {
  const map = {
    unused: ['badge-unused', 'جديد'],
    active: ['badge-active', 'نشط'],
    disabled: ['badge-disabled', 'موقوف'],
    expired_validity: ['badge-expired', 'منتهي الصلاحية'],
    expired_uptime: ['badge-expired', 'منتهي الوقت'],
    expired_quota: ['badge-expired', 'منتهي الكوتا'],
  };
  const [cls, label] = map[st] || ['badge-disabled', st];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function reasonArabic(code) {
  const map = {
    not_found: 'الكرت غير موجود',
    wrong_password: 'كلمة المرور خطأ',
    batch_frozen: 'الدفعة مجمدة',
    disabled: 'الكرت موقوف',
    expired_validity: 'منتهي الصلاحية',
    expired_uptime: 'منتهي الوقت',
    expired_quota: 'منتهي البيانات',
    wrong_mac: 'مقيد بـ MAC آخر',
    shared_limit: 'تجاوز حد الأجهزة',
    brute_force_blocked: 'حظر مؤقت للتخمين',
    outside_allowed_hours: 'خارج أوقات العمل',
    time_unsynced: 'انتظار مزامنة الوقت',
  };
  return map[code] || code || '-';
}

function toast(msg, isError = false) {
  const stack = document.getElementById('toast-stack');
  const el = document.createElement('div');
  el.className = 'toast' + (isError ? ' error' : '');
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function api(url, opts = {}) {
  const init = {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  };
  const res = await fetch(url, init);
  if (res.status === 401 && url !== '/api/auth/login') {
    showLogin();
    throw new Error('انتهت الجلسة');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `خطأ (${res.status})`);
  }
  return data;
}

function showLogin() {
  document.getElementById('app-shell').style.display = 'none';
  document.getElementById('login-view').style.display = 'grid';
}

function showApp(user) {
  document.getElementById('login-view').style.display = 'none';
  document.getElementById('app-shell').style.display = 'grid';
  document.getElementById('rail-admin-info').textContent = `المشغل: ${user.username} (${user.role})`;
}

async function boot() {
  try {
    const me = await api('/api/auth/me');
    if (me.authenticated) {
      showApp(me);
      await loadAllCore();
      switchView('dashboard');
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
}

document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = document.getElementById('login-error');
  errBox.style.display = 'none';
  try {
    const username = document.getElementById('login-user').value.trim();
    const password = document.getElementById('login-pass').value;
    const res = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    showApp(res);
    await loadAllCore();
    switchView('dashboard');
  } catch (err) {
    errBox.textContent = err.message;
    errBox.style.display = 'block';
  }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
  showLogin();
});

document.getElementById('mobile-menu-btn').addEventListener('click', () => {
  document.getElementById('command-rail').classList.toggle('mobile-open');
});

document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.getElementById('command-rail').classList.remove('mobile-open');
    switchView(btn.dataset.view);
  });
});

document.getElementById('refresh-btn').addEventListener('click', () => {
  refreshCurrentView();
});

async function switchView(view) {
  state.view = view;
  document.querySelectorAll('.nav-item').forEach((b) => {
    b.classList.toggle('active', b.dataset.view === view);
  });
  document.querySelectorAll('.view-panel').forEach((p) => {
    p.classList.toggle('active', p.id === `view-${view}`);
  });
  document.getElementById('page-title').textContent = VIEW_TITLES[view] || view;
  await refreshCurrentView();
}

async function loadAllCore() {
  await Promise.all([loadProfiles(), loadNas()]);
}

async function refreshCurrentView() {
  try {
    switch (state.view) {
      case 'dashboard':
        await loadDashboard();
        break;
      case 'batches':
        await Promise.all([loadProfiles(), loadBatches()]);
        break;
      case 'vouchers':
        await loadVouchers();
        break;
      case 'sessions':
        await loadSessions();
        break;
      case 'profiles':
        await loadProfiles();
        break;
      case 'nas':
        await Promise.all([loadNas(), loadSectors()]);
        break;
      case 'logs':
        await loadAuthLogs();
        break;
      case 'mikrotik':
        await loadNas();
        await generateMikrotikScript();
        break;
      case 'settings':
        await loadSettings();
        break;
    }
  } catch (err) {
    toast(err.message, true);
  }
}

// ---- Dashboard ----
async function loadDashboard() {
  const [dash, sessions, logs] = await Promise.all([
    api('/api/dashboard'),
    api('/api/sessions'),
    api('/api/auth-logs?limit=8'),
  ]);
  state.sessions = sessions;

  document.getElementById('nav-active-count').textContent = dash.active_sessions_count;
  document.getElementById('kpi-online').textContent = dash.active_sessions_count;
  document.getElementById('kpi-today-act').textContent = dash.today_activated_count;
  document.getElementById('kpi-today-rev').textContent = Number(dash.today_revenue).toLocaleString('en-US', { maximumFractionDigits: 2 });
  document.getElementById('kpi-currency').textContent = dash.currency;
  document.getElementById('kpi-today-bytes').textContent = fmtBytes(dash.today_bytes);
  document.getElementById('kpi-infra').textContent = `${dash.nas_count} / ${dash.profiles_count}`;

  document.getElementById('st-unused').textContent = dash.unused_vouchers;
  document.getElementById('st-active').textContent = dash.active_vouchers;
  document.getElementById('st-disabled').textContent = dash.disabled_vouchers;
  document.getElementById('st-exp-val').textContent = dash.expired_validity_vouchers;
  document.getElementById('st-exp-up').textContent = dash.expired_uptime_vouchers;
  document.getElementById('st-exp-quota').textContent = dash.expired_quota_vouchers;

  const dot = document.getElementById('time-guard-dot');
  dot.className = 'dot' + (dash.time_is_sane ? '' : ' warn');
  document.getElementById('server-clock-text').textContent =
    (dash.time_is_sane ? 'الوقت متزامن: ' : 'تحذير الوقت: ') + fmtTime(dash.server_time);

  const sBody = document.getElementById('dash-sessions-body');
  if (!sessions.length) {
    sBody.innerHTML = '<tr><td colspan="5" class="empty-state">لا توجد جلسات نشطة الآن</td></tr>';
  } else {
    sBody.innerHTML = sessions.slice(0, 8).map((s) => `
      <tr>
        <td class="mono">${esc(s.username)}</td>
        <td class="mono">${esc(s.nas_ip)}</td>
        <td class="mono">${esc(s.framed_ip || '-')}</td>
        <td class="num">${fmtDuration(s.session_time_sec)}</td>
        <td class="num">${fmtBytes(Number(s.bytes_in) + Number(s.bytes_out))}</td>
      </tr>
    `).join('');
  }

  const lBody = document.getElementById('dash-logs-body');
  if (!logs.length) {
    lBody.innerHTML = '<tr><td colspan="4" class="empty-state">لا توجد محاولات مصادقة مسجلة بعد</td></tr>';
  } else {
    lBody.innerHTML = logs.map((l) => `
      <tr>
        <td class="mono">${esc(l.username)}</td>
        <td><span class="badge ${l.result === 'accept' ? 'badge-active' : 'badge-expired'}">${l.result === 'accept' ? 'قبول' : 'رفض'}</span></td>
        <td>${esc(l.result === 'accept' ? 'دخول ناجح' : reasonArabic(l.reason))}</td>
        <td class="num">${l.hit_count}</td>
      </tr>
    `).join('');
  }
}

// ---- Profiles ----
async function loadProfiles() {
  const list = await api('/api/profiles');
  state.profiles = list;

  const bSelect = document.getElementById('b-profile');
  if (bSelect) {
    if (!list.length) {
      bSelect.innerHTML = '<option value="">أضف باقة أولاً من تبويب الباقات</option>';
    } else {
      bSelect.innerHTML = list.map((p) => `<option value="${p.id}">${esc(p.name)} (${esc(p.mikrotik_group)})</option>`).join('');
    }
  }

  const body = document.getElementById('profiles-body');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="6" class="empty-state">لا توجد باقات مضافة بعد — أنشئ أول باقة بالأعلى واربطها باسم البروفايل في المايكروتيك</td></tr>';
    return;
  }
  body.innerHTML = list.map((p) => {
    const valStr = p.validity_sec > 0 ? fmtDuration(p.validity_sec) : 'مفتوحة';
    const upStr = p.uptime_limit_sec > 0 ? fmtDuration(p.uptime_limit_sec) : 'مفتوح';
    const qStr = p.quota_limit_bytes > 0 ? fmtBytes(p.quota_limit_bytes) : 'مفتوح';
    return `
      <tr>
        <td><strong>${esc(p.name)}</strong></td>
        <td class="mono">${esc(p.mikrotik_group)}</td>
        <td class="num">${p.price}</td>
        <td class="num">${valStr} / ${upStr} / ${qStr}</td>
        <td>${p.shared_users === 0 ? 'مفتوح' : p.shared_users} أجهزة ${p.kick_oldest_on_limit ? '(طرد الأقدم)' : ''} ${p.lock_mac_on_first_login ? '• قفل MAC' : ''}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="editProfile(${p.id})">تعديل</button>
          <button class="btn btn-danger btn-sm" onclick="deleteProfile(${p.id})">حذف</button>
        </td>
      </tr>
    `;
  }).join('');
}

window.editProfile = (id) => {
  const p = state.profiles.find((x) => x.id === id);
  if (!p) return;
  document.getElementById('p-id').value = p.id;
  document.getElementById('p-name').value = p.name;
  document.getElementById('p-group').value = p.mikrotik_group;
  document.getElementById('p-price').value = p.price;
  document.getElementById('p-val-hours').value = Math.round(p.validity_sec / 3600);
  document.getElementById('p-val-mode').value = p.validity_mode;
  document.getElementById('p-up-mins').value = Math.round(p.uptime_limit_sec / 60);
  document.getElementById('p-quota-mb').value = Math.round(p.quota_limit_bytes / 1048576);
  document.getElementById('p-shared').value = p.shared_users;
  document.getElementById('p-rate').value = p.custom_rate_limit || '';
  document.getElementById('p-addrlist').value = p.address_list || '';
  document.getElementById('p-kick').checked = p.kick_oldest_on_limit;
  document.getElementById('p-lockmac').checked = p.lock_mac_on_first_login;
};

document.getElementById('p-reset-btn').addEventListener('click', () => {
  document.getElementById('profile-form').reset();
  document.getElementById('p-id').value = '';
});

document.getElementById('profile-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('p-id').value;
  const payload = {
    name: document.getElementById('p-name').value.trim(),
    mikrotik_group: document.getElementById('p-group').value.trim(),
    price: Number(document.getElementById('p-price').value || 0),
    validity_sec: Math.round(Number(document.getElementById('p-val-hours').value || 0) * 3600),
    validity_mode: document.getElementById('p-val-mode').value,
    uptime_limit_sec: Math.round(Number(document.getElementById('p-up-mins').value || 0) * 60),
    quota_limit_bytes: Math.round(Number(document.getElementById('p-quota-mb').value || 0) * 1048576),
    shared_users: Number(document.getElementById('p-shared').value || 1),
    kick_oldest_on_limit: document.getElementById('p-kick').checked,
    lock_mac_on_first_login: document.getElementById('p-lockmac').checked,
    custom_rate_limit: document.getElementById('p-rate').value.trim() || null,
    address_list: document.getElementById('p-addrlist').value.trim() || null,
  };
  try {
    if (id) {
      await api(`/api/profiles/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast('تم تحديث الباقة');
    } else {
      await api('/api/profiles', { method: 'POST', body: JSON.stringify(payload) });
      toast('تمت إضافة الباقة');
    }
    document.getElementById('profile-form').reset();
    document.getElementById('p-id').value = '';
    await loadProfiles();
  } catch (err) {
    toast(err.message, true);
  }
});

window.deleteProfile = async (id) => {
  if (!confirm('حذف هذه الباقة؟')) return;
  try {
    await api(`/api/profiles/${id}`, { method: 'DELETE' });
    toast('تم حذف الباقة');
    await loadProfiles();
  } catch (err) {
    toast(err.message, true);
  }
};

// ---- Batches & Instant Client-Side Print ----
async function loadBatches() {
  const list = await api('/api/batches');
  state.batches = list;
  const body = document.getElementById('batches-body');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="6" class="empty-state">لا توجد دفعات كروت بعد — ولّد أول دفعة من النموذج أعلاه</td></tr>';
    return;
  }
  body.innerHTML = list.map((b) => `
    <tr>
      <td class="mono"><strong>${esc(b.batch_code)}</strong></td>
      <td>${esc(b.profile_name)}</td>
      <td class="num">${b.quantity}</td>
      <td class="num">${b.unused_count} / ${b.active_count} / ${b.expired_count}</td>
      <td>${b.is_frozen ? '<span class="badge badge-expired">مجمدة</span>' : '<span class="badge badge-active">مفعّلة</span>'}</td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="reprintBatch(${b.id})">إعادة طباعة</button>
        <button class="btn ${b.is_frozen ? 'btn-primary' : 'btn-danger'} btn-sm" onclick="toggleFreezeBatch(${b.id}, ${!b.is_frozen})">
          ${b.is_frozen ? 'فك التجميد' : 'تجميد الدفعة'}
        </button>
      </td>
    </tr>
  `).join('');
}

document.getElementById('batch-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const profileId = Number(document.getElementById('b-profile').value);
  if (!profileId) {
    toast('اختر باقة صالحة أولاً', true);
    return;
  }
  const printMode = document.getElementById('b-print-mode').value;
  const payload = {
    profile_id: profileId,
    quantity: Number(document.getElementById('b-qty').value),
    prefix: document.getElementById('b-prefix').value.trim() || null,
    username_len: Number(document.getElementById('b-ulen').value || 8),
    charset: document.getElementById('b-charset').value,
    password_mode: document.getElementById('b-pwmode').value,
    password_len: Number(document.getElementById('b-pwlen').value || 6),
  };

  try {
    const batchData = await api('/api/batches', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    toast(`تم توليد ${batchData.quantity} كرت بنجاح (${batchData.batch_code})`);
    await loadBatches();
    if (printMode !== 'none') {
      openPrintStudio(batchData, printMode);
    }
  } catch (err) {
    toast(err.message, true);
  }
});

window.reprintBatch = async (id) => {
  try {
    const batchData = await api(`/api/batches/${id}/print`);
    openPrintStudio(batchData, 'a4');
  } catch (err) {
    toast(err.message, true);
  }
};

window.toggleFreezeBatch = async (id, freeze) => {
  try {
    await api(`/api/batches/${id}/freeze`, {
      method: 'POST',
      body: JSON.stringify({ is_frozen: freeze }),
    });
    toast(freeze ? 'تم تجميد الدفعة' : 'تم تفعيل الدفعة');
    await loadBatches();
  } catch (err) {
    toast(err.message, true);
  }
};

function renderCardsHtml(batchData, layout) {
  const cls = layout === 'thermal' ? 'print-grid-thermal' : 'print-grid-a4';
  const cardsHtml = batchData.cards.map((c) => {
    const upStr = c.uptime_limit_sec > 0 ? fmtDuration(c.uptime_limit_sec) : 'مفتوح';
    const qStr = c.quota_limit_bytes > 0 ? fmtBytes(c.quota_limit_bytes) : 'مفتوح';
    const passRow = c.password ? `<div class="vc-pass">كلمة المرور: ${esc(c.password)}</div>` : '';
    return `
      <div class="voucher-card">
        <div class="vc-top">
          <span>${esc(c.profile_name)}</span>
          <span class="num">${c.price > 0 ? c.price : ''}</span>
        </div>
        <div class="vc-code-label">رمز الدخول</div>
        <div class="vc-code">${esc(c.username)}</div>
        ${passRow}
        <div class="vc-meta">
          <span>الوقت: ${upStr}</span>
          <span>البيانات: ${qStr}</span>
        </div>
      </div>
    `;
  }).join('');
  return `<div class="${cls}">${cardsHtml}</div>`;
}

function openPrintStudio(batchData, layout = 'a4') {
  state.currentPrintBatch = batchData;
  document.getElementById('pm-title').textContent = `طباعة الدفعة ${batchData.batch_code}`;
  document.getElementById('pm-sub').textContent = `${batchData.quantity} كرت — ${batchData.profile_name}`;
  document.getElementById('pm-layout').value = layout;
  const html = renderCardsHtml(batchData, layout);
  document.getElementById('pm-preview-body').innerHTML = html;
  document.getElementById('print-sheet-root').innerHTML = html;
  document.getElementById('print-modal').classList.add('open');
}

document.getElementById('pm-layout').addEventListener('change', (e) => {
  if (!state.currentPrintBatch) return;
  const html = renderCardsHtml(state.currentPrintBatch, e.target.value);
  document.getElementById('pm-preview-body').innerHTML = html;
  document.getElementById('print-sheet-root').innerHTML = html;
});

document.getElementById('pm-print-btn').addEventListener('click', () => {
  window.print();
});

document.getElementById('pm-close-btn').addEventListener('click', () => {
  document.getElementById('print-modal').classList.remove('open');
});

// ---- Vouchers ----
async function loadVouchers() {
  const search = document.getElementById('v-search').value.trim();
  const status = document.getElementById('v-status').value;
  const q = new URLSearchParams({ limit: '100' });
  if (search) q.set('search', search);
  if (status && status !== 'all') q.set('status', status);

  const data = await api('/api/vouchers?' + q.toString());
  const body = document.getElementById('vouchers-body');
  if (!data.items.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty-state">لا توجد كروت مطابقة للبحث</td></tr>';
    return;
  }
  body.innerHTML = data.items.map((v) => `
    <tr>
      <td class="mono"><strong>${esc(v.username)}</strong></td>
      <td>${esc(v.profile_name)}</td>
      <td class="mono">${esc(v.batch_code || '-')}</td>
      <td>${statusBadge(v.status)}</td>
      <td class="num">${fmtDuration(v.uptime_used_sec)}</td>
      <td class="num">${fmtBytes(Number(v.bytes_in) + Number(v.bytes_out))}</td>
      <td class="mono">${esc(v.locked_mac || '-')}</td>
      <td>
        ${v.status === 'disabled'
          ? `<button class="btn btn-primary btn-sm" onclick="setVoucherStatus(${v.id}, 'active')">تفعيل</button>`
          : `<button class="btn btn-danger btn-sm" onclick="setVoucherStatus(${v.id}, 'disabled')">إيقاف</button>`}
        ${v.locked_mac ? `<button class="btn btn-secondary btn-sm" onclick="unlockMac(${v.id})">فك MAC</button>` : ''}
      </td>
    </tr>
  `).join('');
}

document.getElementById('v-search-btn').addEventListener('click', loadVouchers);
document.getElementById('v-status').addEventListener('change', loadVouchers);
document.getElementById('v-search').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') loadVouchers();
});

window.setVoucherStatus = async (id, status) => {
  try {
    await api(`/api/vouchers/${id}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    });
    toast('تم تحديث حالة الكرت');
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
};

window.unlockMac = async (id) => {
  try {
    await api(`/api/vouchers/${id}/unlock-mac`, { method: 'POST' });
    toast('تم فك قفل الـ MAC');
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
};

// ---- Active Sessions ----
async function loadSessions() {
  const list = await api('/api/sessions');
  state.sessions = list;
  document.getElementById('nav-active-count').textContent = list.length;
  const body = document.getElementById('sessions-body');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty-state">لا توجد جلسات متصلة حالياً</td></tr>';
    return;
  }
  body.innerHTML = list.map((s) => `
    <tr>
      <td class="mono"><strong>${esc(s.username)}</strong></td>
      <td class="mono">${esc(s.nas_ip)}</td>
      <td class="mono">${esc(s.framed_ip || '-')}</td>
      <td class="mono">${esc(s.calling_station_id || '-')}</td>
      <td class="num">${fmtDuration(s.session_time_sec)}</td>
      <td class="num">${fmtBytes(s.bytes_out)} / ${fmtBytes(s.bytes_in)}</td>
      <td>
        <button class="btn btn-danger btn-sm" onclick="disconnectSession('${esc(s.acct_session_id)}', ${s.nas_id})">فصل فوري</button>
      </td>
    </tr>
  `).join('');
}

window.disconnectSession = async (acctSessionId, nasId) => {
  try {
    const res = await api('/api/sessions/disconnect', {
      method: 'POST',
      body: JSON.stringify({ acct_session_id: acctSessionId, nas_id: nasId }),
    });
    toast(res.message || 'تم الفصل');
    await loadSessions();
  } catch (err) {
    toast(err.message, true);
  }
};

// ---- NAS & Sectors ----
async function loadNas() {
  const list = await api('/api/nas');
  state.nas = list;

  const mkNas = document.getElementById('mk-nas');
  if (mkNas) {
    mkNas.innerHTML = '<option value="">عام (بدون راوتر محدد)</option>' +
      list.map((n) => `<option value="${n.id}">${esc(n.name)} (${esc(n.ip_address)} - ${esc(n.ros_version)})</option>`).join('');
  }

  const body = document.getElementById('nas-body');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty-state">لا توجد راوترات NAS مضافة بعد — أضف راوتر المايكروتيك لبدء استقبال المصادقة</td></tr>';
    return;
  }
  body.innerHTML = list.map((n) => `
    <tr>
      <td><strong>${esc(n.name)}</strong></td>
      <td class="mono">${esc(n.ip_address)}</td>
      <td>${esc(n.ros_version)}</td>
      <td class="num">${n.coa_port}</td>
      <td>${n.require_msg_auth ? 'إلزامي' : 'اختياري'}</td>
      <td>${n.is_active ? '<span class="badge badge-active">مفعّل</span>' : '<span class="badge badge-disabled">معطّل</span>'}</td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="editNas(${n.id})">تعديل</button>
        <button class="btn btn-danger btn-sm" onclick="deleteNas(${n.id})">حذف</button>
      </td>
    </tr>
  `).join('');
}

window.editNas = (id) => {
  const n = state.nas.find((x) => x.id === id);
  if (!n) return;
  document.getElementById('n-id').value = n.id;
  document.getElementById('n-name').value = n.name;
  document.getElementById('n-ip').value = n.ip_address;
  document.getElementById('n-secret').value = '';
  document.getElementById('n-ros').value = n.ros_version;
  document.getElementById('n-coa').value = n.coa_port;
  document.getElementById('n-ident').value = n.nas_identifier || '';
  document.getElementById('n-msgauth').checked = n.require_msg_auth;
  document.getElementById('n-active').checked = n.is_active;
};

document.getElementById('nas-reset-btn').addEventListener('click', () => {
  document.getElementById('nas-form').reset();
  document.getElementById('n-id').value = '';
  document.getElementById('n-active').checked = true;
});

document.getElementById('nas-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('n-id').value;
  const payload = {
    name: document.getElementById('n-name').value.trim(),
    ip_address: document.getElementById('n-ip').value.trim(),
    secret: document.getElementById('n-secret').value,
    ros_version: document.getElementById('n-ros').value,
    coa_port: Number(document.getElementById('n-coa').value || 3799),
    nas_identifier: document.getElementById('n-ident').value.trim() || null,
    require_msg_auth: document.getElementById('n-msgauth').checked,
    is_active: document.getElementById('n-active').checked,
  };
  try {
    if (id) {
      await api(`/api/nas/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast('تم تحديث بيانات الراوتر');
    } else {
      await api('/api/nas', { method: 'POST', body: JSON.stringify(payload) });
      toast('تمت إضافة الراوتر');
    }
    document.getElementById('nas-form').reset();
    document.getElementById('n-id').value = '';
    document.getElementById('n-active').checked = true;
    await loadNas();
  } catch (err) {
    toast(err.message, true);
  }
});

window.deleteNas = async (id) => {
  if (!confirm('حذف هذا الراوتر؟')) return;
  try {
    await api(`/api/nas/${id}`, { method: 'DELETE' });
    toast('تم حذف الراوتر');
    await loadNas();
  } catch (err) {
    toast(err.message, true);
  }
};

async function loadSectors() {
  const list = await api('/api/sectors');
  const body = document.getElementById('sectors-body');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="4" class="empty-state">لا توجد قطاعات معرّفة</td></tr>';
    return;
  }
  body.innerHTML = list.map((s) => `
    <tr>
      <td>${esc(s.name)}</td>
      <td class="mono">${esc(s.match_type)}</td>
      <td class="mono">${esc(s.match_value)}</td>
      <td><button class="btn btn-danger btn-sm" onclick="deleteSector(${s.id})">حذف</button></td>
    </tr>
  `).join('');
}

document.getElementById('sector-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/sectors', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('sec-name').value.trim(),
        match_type: document.getElementById('sec-type').value,
        match_value: document.getElementById('sec-val').value.trim(),
      }),
    });
    document.getElementById('sector-form').reset();
    toast('تمت إضافة القطاع');
    await loadSectors();
  } catch (err) {
    toast(err.message, true);
  }
});

window.deleteSector = async (id) => {
  try {
    await api(`/api/sectors/${id}`, { method: 'DELETE' });
    await loadSectors();
  } catch (err) {
    toast(err.message, true);
  }
};

// ---- Auth Logs ----
async function loadAuthLogs() {
  const list = await api('/api/auth-logs?limit=150');
  const body = document.getElementById('logs-body');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty-state">لا توجد سجلات مصادقة بعد</td></tr>';
    return;
  }
  body.innerHTML = list.map((l) => `
    <tr>
      <td class="num">${fmtTime(l.created_at)}</td>
      <td class="mono">${esc(l.username)}</td>
      <td class="mono">${esc(l.nas_ip)}</td>
      <td class="mono">${esc(l.calling_station_id || '-')}</td>
      <td><span class="badge ${l.result === 'accept' ? 'badge-active' : 'badge-expired'}">${l.result === 'accept' ? 'قبول' : 'رفض'}</span></td>
      <td>${esc(l.result === 'accept' ? 'دخول ناجح' : reasonArabic(l.reason))}</td>
      <td class="num">${l.hit_count}</td>
    </tr>
  `).join('');
}

// ---- MikroTik Script Generator ----
async function generateMikrotikScript() {
  const q = new URLSearchParams();
  const nid = document.getElementById('mk-nas').value;
  const sip = document.getElementById('mk-server-ip').value.trim();
  const ver = document.getElementById('mk-ver').value;
  if (nid) q.set('nas_id', nid);
  if (sip) q.set('server_ip', sip);
  if (ver) q.set('ros_version', ver);
  const res = await api('/api/mikrotik-script?' + q.toString());
  document.getElementById('mk-script-out').textContent = res.script;
}

document.getElementById('mk-gen-btn').addEventListener('click', generateMikrotikScript);
document.getElementById('mk-nas').addEventListener('change', generateMikrotikScript);
document.getElementById('mk-ver').addEventListener('change', generateMikrotikScript);

document.getElementById('mk-copy-btn').addEventListener('click', async () => {
  const txt = document.getElementById('mk-script-out').textContent;
  await navigator.clipboard.writeText(txt);
  toast('تم نسخ السكربت إلى الحافظة');
});

// ---- Settings ----
async function loadSettings() {
  const s = await api('/api/settings');
  document.getElementById('s-currency').value = s.default_currency;
  document.getElementById('s-tz').value = s.timezone;
  document.getElementById('s-stale').value = s.stale_session_minutes;
  document.getElementById('s-flush').value = s.flush_interval_sec;
  document.getElementById('s-bf-max').value = s.brute_force_max_attempts;
  document.getElementById('s-bf-block').value = s.brute_force_block_sec;
  document.getElementById('s-bf-en').checked = s.brute_force_enabled;
  document.getElementById('s-trim').checked = s.trim_username;
  document.getElementById('s-ci').checked = s.case_insensitive_username;
  document.getElementById('s-tguard').checked = s.time_guard_enabled;
  document.getElementById('s-sec').checked = s.sector_tracking_enabled;
}

document.getElementById('settings-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        default_currency: document.getElementById('s-currency').value.trim(),
        timezone: document.getElementById('s-tz').value.trim(),
        stale_session_minutes: Number(document.getElementById('s-stale').value),
        flush_interval_sec: Number(document.getElementById('s-flush').value),
        brute_force_max_attempts: Number(document.getElementById('s-bf-max').value),
        brute_force_block_sec: Number(document.getElementById('s-bf-block').value),
        brute_force_enabled: document.getElementById('s-bf-en').checked,
        trim_username: document.getElementById('s-trim').checked,
        case_insensitive_username: document.getElementById('s-ci').checked,
        time_guard_enabled: document.getElementById('s-tguard').checked,
        sector_tracking_enabled: document.getElementById('s-sec').checked,
      }),
    });
    toast('تم حفظ الإعدادات وتطبيقها فوراً');
  } catch (err) {
    toast(err.message, true);
  }
});

boot();
