const state = {
  view: 'dashboard',
  profiles: [],
  nas: [],
  batches: [],
  sessions: [],
  templates: [],
  vouchers: [],
  currentPrintBatch: null,
  importMode: 'um7-sqlite',
  importScripts: { v6_script: '', v7_script: '' },
  importDryRunOk: false,
  importLastPreview: null,
};

const VIEW_TITLES = {
  dashboard: 'لوحة العمليات',
  batches: 'الدفعات وتوليد الكروت',
  templates: 'مصمم قوالب الكروت',
  vouchers: 'دليل الكروت',
  importer: 'مستورد User Manager',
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
  await Promise.all([loadProfiles(), loadNas(), loadTemplates()]);
}

async function refreshCurrentView() {
  try {
    switch (state.view) {
      case 'dashboard':
        await loadDashboard();
        break;
      case 'batches':
        await Promise.all([loadProfiles(), loadTemplates(), loadBatches()]);
        break;
      case 'templates':
        await loadTemplates();
        break;
      case 'vouchers':
        await Promise.all([loadProfiles(), loadVouchers()]);
        break;
      case 'importer':
        await loadImporterView();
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
  const tplIdRaw = document.getElementById('b-template').value;
  const templateId = tplIdRaw ? Number(tplIdRaw) : null;
  const payload = {
    profile_id: profileId,
    quantity: Number(document.getElementById('b-qty').value),
    prefix: document.getElementById('b-prefix').value.trim() || null,
    username_len: Number(document.getElementById('b-ulen').value || 8),
    charset: document.getElementById('b-charset').value,
    password_mode: document.getElementById('b-pwmode').value,
    password_len: Number(document.getElementById('b-pwlen').value || 6),
    template_id: templateId,
  };

  try {
    const batchData = await api('/api/batches', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    toast(`تم توليد ${batchData.quantity} كرت بنجاح (${batchData.batch_code})`);
    await loadBatches();
    if (printMode !== 'none') {
      openPrintStudio(batchData, printMode, templateId);
    }
  } catch (err) {
    toast(err.message, true);
  }
});

window.reprintBatch = async (id) => {
  try {
    const batchData = await api(`/api/batches/${id}/print`);
    openPrintStudio(batchData, 'template', batchData.template_id);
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

function buildQrSvg(card, cfg) {
  if (!cfg.show_qr || !window.QanasQR) return '';
  const tpl = cfg.qr_url_template || 'http://hotspot.local/login?username={username}&password={password}';
  const url = tpl
    .replace(/\{username\}/g, encodeURIComponent(card.username || ''))
    .replace(/\{password\}/g, encodeURIComponent(card.password || ''));
  return window.QanasQR.toSvg(url, cfg.qr_px || 54);
}

function parseTemplateConfig(tpl) {
  try {
    return typeof tpl.config_json === 'string' ? JSON.parse(tpl.config_json) : (tpl.config_json || {});
  } catch {
    return {};
  }
}

function renderSingleOverlayFront(card, tpl, cfg) {
  const fields = cfg.fields || {};
  const w = cfg.card_width_mm || 64;
  const h = cfg.card_height_mm || 40;
  const bgStyle = tpl.front_image_path ? `background-image:url('${esc(tpl.front_image_path)}');` : '';
  const upStr = card.uptime_limit_sec > 0 ? fmtDuration(card.uptime_limit_sec) : 'مفتوح';
  const qStr = card.quota_limit_bytes > 0 ? fmtBytes(card.quota_limit_bytes) : 'مفتوح';

  const pos = (key, defX, defY, defSz, defCol) => {
    const f = fields[key] || {};
    if (f.show === false) return null;
    return {
      x: f.x ?? defX,
      y: f.y ?? defY,
      size: f.size ?? defSz,
      color: f.color ?? defCol,
    };
  };

  let inner = '';
  const fu = pos('username', 50, 46, 14, '#0F1E2E');
  if (fu) inner += `<div class="overlay-field mono" style="left:${fu.x}%;top:${fu.y}%;font-size:${fu.size}px;color:${esc(fu.color)};">${esc(card.username)}</div>`;

  const fp = pos('password', 50, 62, 11, '#334E68');
  if (fp && cfg.show_password !== false && card.password) {
    inner += `<div class="overlay-field mono" style="left:${fp.x}%;top:${fp.y}%;font-size:${fp.size}px;color:${esc(fp.color)};">${esc(card.password)}</div>`;
  }

  const fpr = pos('profile', 20, 18, 10, '#0B6E99');
  if (fpr) inner += `<div class="overlay-field" style="left:${fpr.x}%;top:${fpr.y}%;font-size:${fpr.size}px;color:${esc(fpr.color)};">${esc(card.profile_name)}</div>`;

  const fprice = pos('price', 80, 18, 10, '#0F7B55');
  if (fprice && cfg.show_price !== false && card.price > 0) {
    inner += `<div class="overlay-field num" style="left:${fprice.x}%;top:${fprice.y}%;font-size:${fprice.size}px;color:${esc(fprice.color)};">${card.price}</div>`;
  }

  const fqr = pos('qr', 16, 65, 42, '#000000');
  if (fqr && cfg.show_qr !== false && window.QanasQR) {
    const svg = buildQrSvg(card, { ...cfg, qr_px: fqr.size });
    inner += `<div class="overlay-field" style="left:${fqr.x}%;top:${fqr.y}%;line-height:0;background:#fff;padding:2px;">${svg}</div>`;
  }

  if (cfg.show_limits !== false) {
    inner += `<div class="overlay-field" style="left:55%;top:86%;font-size:9px;color:#475569;">${upStr} • ${qStr}</div>`;
  }

  return `<div class="overlay-card" style="width:${w}mm;height:${h}mm;${bgStyle}">${inner}</div>`;
}

function renderSingleOverlayBack(card, tpl, cfg) {
  const w = cfg.card_width_mm || 64;
  const h = cfg.card_height_mm || 40;
  const bgStyle = tpl.back_image_path ? `background-image:url('${esc(tpl.back_image_path)}');` : 'background:#F8FAFC;';
  return `
    <div class="overlay-card" style="width:${w}mm;height:${h}mm;${bgStyle}">
      ${!tpl.back_image_path ? `<div class="overlay-field" style="left:50%;top:50%;font-size:11px;color:#475569;">${esc(cfg.brand_title || 'شبكة القناص')}</div>` : ''}
    </div>
  `;
}

function renderSingleGridCard(card, cfg, isThermal = false) {
  const upStr = card.uptime_limit_sec > 0 ? fmtDuration(card.uptime_limit_sec) : 'مفتوح';
  const qStr = card.quota_limit_bytes > 0 ? fmtBytes(card.quota_limit_bytes) : 'مفتوح';
  const accent = esc(cfg.accent_color || '#0B6E99');
  const brand = esc(cfg.brand_title || card.profile_name);
  const priceTag = cfg.show_price !== false && card.price > 0 ? `<span class="num">${card.price}</span>` : '';
  const passRow = cfg.show_password !== false && card.password
    ? `<div class="vc-pass">كلمة المرور: ${esc(card.password)}</div>`
    : '';
  const qrHtml = cfg.show_qr !== false ? `<div class="vc-qr-wrap">${buildQrSvg(card, { ...cfg, qr_px: isThermal ? 64 : 46 })}</div>` : '';
  const limitsRow = cfg.show_limits !== false
    ? `<div class="vc-meta"><span>الوقت: ${upStr}</span><span>البيانات: ${qStr}</span></div>`
    : '';
  const footerNote = isThermal && cfg.footer_note
    ? `<div style="text-align:center;font-size:10px;color:#475569;margin-top:4px;">${esc(cfg.footer_note)}</div>`
    : '';

  return `
    <div class="voucher-card" style="border-color:${accent};">
      <div class="vc-top" style="color:${accent};">
        <span>${brand} — ${esc(card.profile_name)}</span>
        ${priceTag}
      </div>
      <div class="vc-body-row">
        <div style="flex:1;">
          <div class="vc-code-label">رمز الدخول</div>
          <div class="vc-code">${esc(card.username)}</div>
          ${passRow}
        </div>
        ${qrHtml}
      </div>
      ${limitsRow}
      ${footerNote}
    </div>
  `;
}

function renderBatchHtml(cards, tplObj) {
  const cfg = parseTemplateConfig(tplObj);
  const ttype = tplObj.template_type || 'a4_grid';

  if (ttype === 'thermal_80' || ttype === 'thermal_58') {
    const cls = ttype === 'thermal_58' ? 'print-grid-thermal-58' : 'print-grid-thermal';
    return `<div class="${cls}">${cards.map((c) => renderSingleGridCard(c, cfg, true)).join('')}</div>`;
  }

  const cols = Number(cfg.columns || (ttype === 'a4_image_overlay' ? 3 : 4));
  const perPage = cols * (ttype === 'a4_image_overlay' ? 6 : 8);
  const useDuplex = Boolean(cfg.duplex || tplObj.back_image_path);

  const renderCard = (c) => ttype === 'a4_image_overlay'
    ? renderSingleOverlayFront(c, tplObj, cfg)
    : renderSingleGridCard(c, cfg, false);

  if (!useDuplex) {
    return `<div class="print-grid-a4" style="grid-template-columns:repeat(${cols}, 1fr);">${cards.map(renderCard).join('')}</div>`;
  }

  // Duplex A4 pagination: Front sheet followed by horizontally mirrored Back sheet per page
  let pagesHtml = '';
  for (let i = 0; i < cards.length; i += perPage) {
    const chunk = cards.slice(i, i + perPage);
    const pageNum = Math.floor(i / perPage) + 1;
    pagesHtml += `<div class="duplex-page-label">صفحة ${pageNum} — الوجه الأمامي</div>`;
    pagesHtml += `<div class="print-grid-a4 duplex-page-break" style="grid-template-columns:repeat(${cols}, 1fr);">${chunk.map(renderCard).join('')}</div>`;

    // Mirror each row horizontally so front & back align when flipping along the long edge
    const mirrored = [];
    for (let r = 0; r < chunk.length; r += cols) {
      const row = chunk.slice(r, r + cols);
      while (row.length < cols) row.push(null);
      mirrored.push(...row.reverse());
    }
    pagesHtml += `<div class="duplex-page-label">صفحة ${pageNum} — الوجه الخلفي (معكوس للطباعة على الوجهين)</div>`;
    pagesHtml += `<div class="print-grid-a4 duplex-page-break" style="grid-template-columns:repeat(${cols}, 1fr);">${mirrored.map((c) => c ? renderSingleOverlayBack(c, tplObj, cfg) : '<div></div>').join('')}</div>`;
  }
  return pagesHtml;
}

function getSelectedPrintTemplate(preferredId = null) {
  if (preferredId) {
    const found = state.templates.find((t) => t.id === preferredId);
    if (found) return found;
  }
  return state.templates[0] || {
    id: 0,
    name: 'افتراضي A4',
    template_type: 'a4_grid',
    config_json: JSON.stringify({ columns: 4, show_qr: true, show_price: true, show_limits: true }),
  };
}

function renderPrintStudioContent(batchData, tplObj) {
  const previewCards = batchData.cards.slice(0, 40);
  const previewNotice = batchData.cards.length > 40
    ? `<div class="field-hint" style="margin-bottom:10px;padding:8px;background:var(--warn-bg);color:var(--warn-text);border-radius:4px;">يتم عرض أول 40 كرتاً في المعاينة للحفاظ على سرعة المتصفح؛ وعند الضغط على (طباعة / PDF) ستُطبع جميع الكروت (${batchData.cards.length} كرت).</div>`
    : '';
  document.getElementById('pm-preview-body').innerHTML = previewNotice + renderBatchHtml(previewCards, tplObj);
  document.getElementById('print-sheet-root').innerHTML = renderBatchHtml(batchData.cards, tplObj);
}

function openPrintStudio(batchData, mode = 'template', preferredTemplateId = null) {
  state.currentPrintBatch = batchData;
  document.getElementById('pm-title').textContent = `طباعة الدفعة ${batchData.batch_code}`;
  document.getElementById('pm-sub').textContent = `${batchData.quantity} كرت — ${batchData.profile_name}`;

  let tpl = getSelectedPrintTemplate(preferredTemplateId);
  if (mode === 'a4') {
    tpl = state.templates.find((t) => t.template_type === 'a4_grid') || tpl;
  } else if (mode === 'thermal') {
    tpl = state.templates.find((t) => t.template_type === 'thermal_80') || tpl;
  }

  const sel = document.getElementById('pm-template-sel');
  if (tpl && tpl.id) sel.value = String(tpl.id);
  renderPrintStudioContent(batchData, tpl);
  document.getElementById('print-modal').classList.add('open');
}

document.getElementById('pm-template-sel').addEventListener('change', (e) => {
  if (!state.currentPrintBatch) return;
  const tpl = getSelectedPrintTemplate(Number(e.target.value));
  renderPrintStudioContent(state.currentPrintBatch, tpl);
});

document.getElementById('pm-print-btn').addEventListener('click', () => {
  window.print();
});

document.getElementById('pm-close-btn').addEventListener('click', () => {
  document.getElementById('print-modal').classList.remove('open');
});

// ---- Vouchers, Single CRUD, Advanced Extend & Smart Cleanup ----
async function loadVouchers() {
  const search = document.getElementById('v-search').value.trim();
  const status = document.getElementById('v-status').value;
  const q = new URLSearchParams({ limit: '100' });
  if (search) q.set('search', search);
  if (status && status !== 'all') q.set('status', status);

  const data = await api('/api/vouchers?' + q.toString());
  state.vouchers = data.items;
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
      <td class="num">${fmtDuration(v.uptime_used_sec)}${v.uptime_limit_sec > 0 ? ' / ' + fmtDuration(v.uptime_limit_sec) : ''}</td>
      <td class="num">${fmtBytes(Number(v.bytes_in) + Number(v.bytes_out))}${v.quota_limit_bytes > 0 ? ' / ' + fmtBytes(v.quota_limit_bytes) : ''}</td>
      <td class="mono">${esc(v.locked_mac || '-')}</td>
      <td style="white-space:nowrap;">
        <button class="btn btn-primary btn-sm" onclick="openExtendModal(${v.id})">تمديد</button>
        <button class="btn btn-secondary btn-sm" onclick="openEditVoucherModal(${v.id})">تعديل</button>
        ${v.status === 'disabled'
          ? `<button class="btn btn-secondary btn-sm" onclick="setVoucherStatus(${v.id}, 'active')">تفعيل</button>`
          : `<button class="btn btn-danger btn-sm" onclick="setVoucherStatus(${v.id}, 'disabled')">إيقاف</button>`}
        ${v.locked_mac ? `<button class="btn btn-secondary btn-sm" onclick="unlockMac(${v.id})">فك MAC</button>` : ''}
        <button class="btn btn-danger btn-sm" onclick="deleteSingleVoucher(${v.id})">حذف</button>
      </td>
    </tr>
  `).join('');
}

document.getElementById('v-search-btn').addEventListener('click', loadVouchers);
document.getElementById('v-status').addEventListener('change', loadVouchers);
document.getElementById('v-search').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') loadVouchers();
});

document.getElementById('v-new-btn').addEventListener('click', () => {
  document.getElementById('sv-title').textContent = 'إنشاء كرت فردي جديد';
  document.getElementById('sv-id').value = '';
  document.getElementById('sv-username').value = '';
  document.getElementById('sv-username').disabled = false;
  document.getElementById('sv-password').value = '';
  document.getElementById('sv-lockmac').value = '';
  document.getElementById('sv-profile').innerHTML = state.profiles
    .map((p) => `<option value="${p.id}">${esc(p.name)}</option>`)
    .join('');
  document.getElementById('single-voucher-modal').classList.add('open');
});

window.openEditVoucherModal = (id) => {
  const v = state.vouchers.find((x) => x.id === id);
  if (!v) return;
  document.getElementById('sv-title').textContent = `تعديل الكرت ${v.username}`;
  document.getElementById('sv-id').value = v.id;
  document.getElementById('sv-username').value = v.username;
  document.getElementById('sv-username').disabled = true;
  document.getElementById('sv-password').value = v.password || '';
  document.getElementById('sv-lockmac').value = v.lock_mac_override == null ? '' : String(v.lock_mac_override);
  document.getElementById('sv-profile').innerHTML = state.profiles
    .map((p) => `<option value="${p.id}" ${p.id === v.profile_id ? 'selected' : ''}>${esc(p.name)}</option>`)
    .join('');
  document.getElementById('single-voucher-modal').classList.add('open');
};

document.getElementById('sv-close').addEventListener('click', () => {
  document.getElementById('single-voucher-modal').classList.remove('open');
});

document.getElementById('sv-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('sv-id').value;
  const lockVal = document.getElementById('sv-lockmac').value;
  const payload = {
    username: document.getElementById('sv-username').value.trim(),
    password: document.getElementById('sv-password').value.trim() || null,
    profile_id: Number(document.getElementById('sv-profile').value),
    lock_mac_override: lockVal === '' ? null : Number(lockVal),
  };
  try {
    if (id) {
      await api(`/api/vouchers/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast('تم تعديل بيانات الكرت');
    } else {
      await api('/api/vouchers/single', { method: 'POST', body: JSON.stringify(payload) });
      toast('تم إنشاء الكرت الفردي');
    }
    document.getElementById('single-voucher-modal').classList.remove('open');
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
});

window.deleteSingleVoucher = async (id) => {
  if (!confirm('حذف هذا الكرت نهائياً؟')) return;
  try {
    await api(`/api/vouchers/${id}`, { method: 'DELETE' });
    toast('تم حذف الكرت');
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
};

window.openExtendModal = (id) => {
  const v = state.vouchers.find((x) => x.id === id);
  if (!v) return;
  document.getElementById('ex-title').textContent = `تمديد رصيد الكرت: ${v.username}`;
  document.getElementById('ex-id').value = v.id;
  document.getElementById('ex-up-mins').value = 0;
  document.getElementById('ex-quota-mb').value = 0;
  document.getElementById('ex-val-hours').value = 0;
  document.getElementById('ex-exp-date').value = '';
  document.getElementById('ex-reactivate').checked = true;
  document.getElementById('extend-modal').classList.add('open');
};

document.getElementById('ex-close').addEventListener('click', () => {
  document.getElementById('extend-modal').classList.remove('open');
});

document.getElementById('ex-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('ex-id').value;
  const dtVal = document.getElementById('ex-exp-date').value;
  const newExp = dtVal ? Math.floor(new Date(dtVal).getTime() / 1000) : null;
  try {
    const res = await api(`/api/vouchers/${id}/extend`, {
      method: 'POST',
      body: JSON.stringify({
        add_uptime_sec: Math.round(Number(document.getElementById('ex-up-mins').value || 0) * 60),
        add_quota_bytes: Math.round(Number(document.getElementById('ex-quota-mb').value || 0) * 1048576),
        add_validity_sec: Math.round(Number(document.getElementById('ex-val-hours').value || 0) * 3600),
        new_expires_at: newExp,
        reactivate: document.getElementById('ex-reactivate').checked,
      }),
    });
    toast(`تم التمديد بنجاح — الحالة الحالية: ${res.status}`);
    document.getElementById('extend-modal').classList.remove('open');
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
});

// Smart Cleanup Modal
document.getElementById('v-cleanup-btn').addEventListener('click', () => {
  document.getElementById('cl-profile').innerHTML = '<option value="">كل الباقات</option>' +
    state.profiles.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
  document.getElementById('cl-preview-result').innerHTML = '';
  document.getElementById('cl-exec-btn').disabled = true;
  document.getElementById('cleanup-modal').classList.add('open');
});

document.getElementById('cl-close').addEventListener('click', () => {
  document.getElementById('cleanup-modal').classList.remove('open');
});

function readCleanupFilter() {
  const statuses = Array.from(document.querySelectorAll('.cl-status:checked')).map((el) => el.value);
  const pid = document.getElementById('cl-profile').value;
  return {
    statuses,
    older_than_days: Number(document.getElementById('cl-days').value || 0),
    batch_id: null,
    profile_id: pid ? Number(pid) : null,
  };
}

document.getElementById('cl-preview-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/vouchers/cleanup/preview', {
      method: 'POST',
      body: JSON.stringify(readCleanupFilter()),
    });
    document.getElementById('cl-preview-result').innerHTML = `
      <div style="padding:10px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:4px;">
        <div><strong>الكروت المطابقة القابلة للحذف:</strong> ${res.total_matching} كرت</div>
        <div><strong>كروت متصلة حالياً (سيتم تخطيها تلقائياً):</strong> ${res.skipped_online}</div>
        ${res.sample_usernames.length ? `<div class="mono" style="margin-top:6px;font-size:12px;">عينة: ${esc(res.sample_usernames.join(', '))}</div>` : ''}
      </div>
    `;
    document.getElementById('cl-exec-btn').disabled = res.total_matching === 0;
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('cl-exec-btn').addEventListener('click', async () => {
  if (!confirm('سيتم حذف الكروت المطابقة مع بقاء الإحصائيات المالية في daily_stats محفوظة. متابعة؟')) return;
  try {
    const res = await api('/api/vouchers/cleanup', {
      method: 'POST',
      body: JSON.stringify(readCleanupFilter()),
    });
    toast(`تم حذف ${res.deleted_vouchers} كرت منتهي بنجاح`);
    document.getElementById('cleanup-modal').classList.remove('open');
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('cl-logs-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/cleanup/logs', {
      method: 'POST',
      body: JSON.stringify({
        session_history_days: Number(document.getElementById('cl-hist-days').value || 0),
        auth_logs_days: Number(document.getElementById('cl-auth-days').value || 0),
      }),
    });
    toast(`تم تنظيف ${res.deleted_history} جلسة مؤرشفة و ${res.deleted_auth_logs} سجل مصادقة`);
  } catch (err) {
    toast(err.message, true);
  }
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

// ---- Card Template Designer ----
const DEFAULT_OVERLAY_FIELDS = {
  username: { x: 50, y: 46, size: 14, color: '#0F1E2E', show: true },
  password: { x: 50, y: 62, size: 11, color: '#334E68', show: true },
  profile: { x: 18, y: 18, size: 10, color: '#0B6E99', show: true },
  price: { x: 82, y: 18, size: 10, color: '#0F7B55', show: true },
  qr: { x: 16, y: 64, size: 42, color: '#000000', show: true },
};
const OVERLAY_LABELS = {
  username: 'اسم المستخدم',
  password: 'كلمة المرور',
  profile: 'الباقة',
  price: 'السعر',
  qr: 'QR Code',
};

async function loadTemplates() {
  const list = await api('/api/templates');
  state.templates = list;

  const opts = list.map((t) => `<option value="${t.id}">${esc(t.name)}</option>`).join('');
  const bTpl = document.getElementById('b-template');
  if (bTpl) bTpl.innerHTML = opts;
  const pmSel = document.getElementById('pm-template-sel');
  if (pmSel) pmSel.innerHTML = opts;

  const tplSel = document.getElementById('tpl-select');
  if (tplSel) {
    const curId = Number(document.getElementById('tpl-id').value || 0);
    tplSel.innerHTML = opts;
    const active = list.find((t) => t.id === curId) || list[0];
    if (active) {
      tplSel.value = String(active.id);
      fillTemplateEditor(active);
    }
  }
}

function fillTemplateEditor(tpl) {
  const cfg = parseTemplateConfig(tpl);
  document.getElementById('tpl-id').value = tpl.id || '';
  document.getElementById('tpl-name').value = tpl.name || '';
  document.getElementById('tpl-type').value = tpl.template_type || 'a4_grid';
  document.getElementById('tpl-cols').value = cfg.columns || 4;
  document.getElementById('tpl-brand').value = cfg.brand_title || 'شبكة القناص';
  document.getElementById('tpl-accent').value = cfg.accent_color || '#0B6E99';
  document.getElementById('tpl-qr-tpl').value = cfg.qr_url_template || 'http://hotspot.local/login?username={username}&password={password}';
  document.getElementById('tpl-show-qr').checked = cfg.show_qr !== false;
  document.getElementById('tpl-show-pw').checked = cfg.show_password !== false;
  document.getElementById('tpl-show-price').checked = cfg.show_price !== false;
  document.getElementById('tpl-show-limits').checked = cfg.show_limits !== false;
  document.getElementById('tpl-duplex').checked = Boolean(cfg.duplex);
  document.getElementById('tpl-w-mm').value = cfg.card_width_mm || 64;
  document.getElementById('tpl-h-mm').value = cfg.card_height_mm || 40;

  const fields = { ...DEFAULT_OVERLAY_FIELDS, ...(cfg.fields || {}) };
  document.getElementById('tpl-fields-body').innerHTML = Object.keys(DEFAULT_OVERLAY_FIELDS).map((k) => {
    const f = fields[k] || DEFAULT_OVERLAY_FIELDS[k];
    return `
      <tr data-field-key="${k}">
        <td>${OVERLAY_LABELS[k]}</td>
        <td><input type="checkbox" class="tf-show" ${f.show !== false ? 'checked' : ''}></td>
        <td><input type="number" class="tf-x" min="0" max="100" value="${f.x}" style="width:58px;"></td>
        <td><input type="number" class="tf-y" min="0" max="100" value="${f.y}" style="width:58px;"></td>
        <td><input type="number" class="tf-sz" min="7" max="90" value="${f.size}" style="width:58px;"></td>
        <td><input type="color" class="tf-col" value="${esc(f.color || '#0F1E2E')}" style="width:40px;height:28px;padding:1px;"></td>
      </tr>
    `;
  }).join('');

  toggleOverlaySection();
  renderTemplateLivePreview();
}

function toggleOverlaySection() {
  const isOverlay = document.getElementById('tpl-type').value === 'a4_image_overlay';
  document.getElementById('tpl-overlay-controls').style.display = isOverlay ? 'block' : 'none';
}

function readTemplateEditorDraft() {
  const id = Number(document.getElementById('tpl-id').value || 0);
  const existing = state.templates.find((t) => t.id === id) || {};
  const fields = {};
  document.querySelectorAll('#tpl-fields-body tr').forEach((tr) => {
    const k = tr.dataset.fieldKey;
    fields[k] = {
      show: tr.querySelector('.tf-show').checked,
      x: Number(tr.querySelector('.tf-x').value || 50),
      y: Number(tr.querySelector('.tf-y').value || 50),
      size: Number(tr.querySelector('.tf-sz').value || 12),
      color: tr.querySelector('.tf-col').value || '#0F1E2E',
    };
  });
  return {
    id,
    name: document.getElementById('tpl-name').value.trim(),
    template_type: document.getElementById('tpl-type').value,
    front_image_path: existing.front_image_path || null,
    back_image_path: existing.back_image_path || null,
    config_json: {
      columns: Number(document.getElementById('tpl-cols').value || 4),
      brand_title: document.getElementById('tpl-brand').value.trim(),
      accent_color: document.getElementById('tpl-accent').value,
      qr_url_template: document.getElementById('tpl-qr-tpl').value.trim(),
      show_qr: document.getElementById('tpl-show-qr').checked,
      show_password: document.getElementById('tpl-show-pw').checked,
      show_price: document.getElementById('tpl-show-price').checked,
      show_limits: document.getElementById('tpl-show-limits').checked,
      duplex: document.getElementById('tpl-duplex').checked,
      card_width_mm: Number(document.getElementById('tpl-w-mm').value || 64),
      card_height_mm: Number(document.getElementById('tpl-h-mm').value || 40),
      fields,
    },
  };
}

function renderTemplateLivePreview() {
  const draft = readTemplateEditorDraft();
  const sampleCard = {
    username: 'QN-8492K',
    password: '7319',
    profile_name: '4 ساعات',
    mikrotik_group: 'hs-4h',
    price: 500,
    validity_sec: 86400,
    uptime_limit_sec: 14400,
    quota_limit_bytes: 2 * 1024 * 1024 * 1024,
    batch_code: 'PREVIEW',
    status: 'unused',
  };
  const cfg = draft.config_json;
  const stage = document.getElementById('tpl-live-stage');
  if (!stage) return;

  if (draft.template_type === 'a4_image_overlay') {
    let html = `<div style="font-size:12px;color:var(--ink-secondary);">الوجه الأمامي</div>${renderSingleOverlayFront(sampleCard, draft, cfg)}`;
    if (cfg.duplex || draft.back_image_path) {
      html += `<div style="font-size:12px;color:var(--ink-secondary);">الوجه الخلفي</div>${renderSingleOverlayBack(sampleCard, draft, cfg)}`;
    }
    stage.innerHTML = html;
  } else {
    const isThermal = draft.template_type.startsWith('thermal_');
    const w = draft.template_type === 'thermal_58' ? '52mm' : draft.template_type === 'thermal_80' ? '74mm' : '260px';
    stage.innerHTML = `<div style="width:${w};">${renderSingleGridCard(sampleCard, cfg, isThermal)}</div>`;
  }
}

document.getElementById('tpl-select').addEventListener('change', (e) => {
  const tpl = state.templates.find((t) => t.id === Number(e.target.value));
  if (tpl) fillTemplateEditor(tpl);
});

document.getElementById('tpl-new-btn').addEventListener('click', () => {
  fillTemplateEditor({
    id: 0,
    name: 'قالب مخصص جديد',
    template_type: 'a4_grid',
    config_json: { columns: 4, brand_title: 'شبكة القناص', show_qr: true, show_price: true, show_limits: true },
  });
});

document.getElementById('tpl-type').addEventListener('change', () => {
  toggleOverlaySection();
  renderTemplateLivePreview();
});

document.getElementById('tpl-form').addEventListener('input', renderTemplateLivePreview);

document.getElementById('tpl-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const draft = readTemplateEditorDraft();
  try {
    let saved;
    if (draft.id > 0) {
      saved = await api(`/api/templates/${draft.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: draft.name,
          template_type: draft.template_type,
          config_json: draft.config_json,
        }),
      });
    } else {
      saved = await api('/api/templates', {
        method: 'POST',
        body: JSON.stringify({
          name: draft.name,
          template_type: draft.template_type,
          config_json: draft.config_json,
        }),
      });
    }
    document.getElementById('tpl-id').value = saved.id;
    toast('تم حفظ قالب الطباعة');
    await loadTemplates();
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('tpl-del-btn').addEventListener('click', async () => {
  const id = Number(document.getElementById('tpl-id').value || 0);
  if (!id || !confirm('حذف هذا القالب؟')) return;
  try {
    await api(`/api/templates/${id}`, { method: 'DELETE' });
    document.getElementById('tpl-id').value = '';
    toast('تم حذف القالب');
    await loadTemplates();
  } catch (err) {
    toast(err.message, true);
  }
});

async function uploadTemplateSideImage(side, file) {
  const id = Number(document.getElementById('tpl-id').value || 0);
  if (!id) {
    toast('احفظ القالب أولاً قبل رفع صورة الخلفية', true);
    return;
  }
  const res = await fetch(`/api/templates/${id}/image/${side}`, {
    method: 'POST',
    body: file,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    toast(data.error || 'فشل رفع الصورة', true);
    return;
  }
  toast(side === 'front' ? 'تم رفع خلفية الوجه الأمامي' : 'تم رفع خلفية الوجه الخلفي');
  await loadTemplates();
}

document.getElementById('tpl-front-file').addEventListener('change', (e) => {
  if (e.target.files[0]) uploadTemplateSideImage('front', e.target.files[0]);
});
document.getElementById('tpl-back-file').addEventListener('change', (e) => {
  if (e.target.files[0]) uploadTemplateSideImage('back', e.target.files[0]);
});

// ---- User Manager v6 & v7 Importer ----
async function loadImporterView() {
  if (!state.importScripts.v6_script) {
    state.importScripts = await api('/api/import/scripts');
  }
  updateImporterModeUI();
}

function updateImporterModeUI() {
  const isSqlite = state.importMode === 'um7-sqlite';
  document.getElementById('imp-sqlite-box').style.display = isSqlite ? 'flex' : 'none';
  document.getElementById('imp-text-box').style.display = isSqlite ? 'none' : 'block';
  document.getElementById('imp-script-box').textContent =
    state.importMode === 'um6-csv' ? state.importScripts.v6_script : state.importScripts.v7_script;
}

document.querySelectorAll('[data-imp-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('[data-imp-tab]').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.importMode = btn.dataset.impTab;
    state.importDryRunOk = false;
    document.getElementById('imp-exec-btn').disabled = true;
    document.getElementById('imp-preview-panel').style.display = 'none';
    updateImporterModeUI();
  });
});

document.getElementById('imp-file-csv').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  if (f) {
    document.getElementById('imp-text-area').value = await f.text();
  }
});

document.getElementById('imp-copy-script').addEventListener('click', async () => {
  await navigator.clipboard.writeText(document.getElementById('imp-script-box').textContent);
  toast('تم نسخ سكربت التصدير');
});

function collectProfileMappings() {
  const map = {};
  document.querySelectorAll('.imp-prof-map').forEach((sel) => {
    const val = Number(sel.value || 0);
    if (val > 0) map[sel.dataset.srcProfile] = val;
  });
  return map;
}

async function runImportRequest(dryRun) {
  const defaultProfile = document.getElementById('imp-default-prof').value.trim() || 'UM-Imported';
  const duplicatePolicy = document.getElementById('imp-dup-policy').value;
  const batchCode = document.getElementById('imp-batch-code').value.trim() || null;
  const profileMap = dryRun ? {} : collectProfileMappings();

  if (state.importMode === 'um7-sqlite') {
    const file = document.getElementById('imp-sqlite-file').files[0];
    if (!file) {
      toast('اختر ملف um5.sqlite أولاً', true);
      return;
    }
    const q = new URLSearchParams({
      dry_run: String(dryRun),
      duplicate_policy: duplicatePolicy,
      default_profile: defaultProfile,
    });
    if (batchCode) q.set('batch_code', batchCode);
    if (!dryRun && Object.keys(profileMap).length) q.set('profile_map_json', JSON.stringify(profileMap));
    const res = await fetch('/api/import/v7/sqlite?' + q.toString(), {
      method: 'POST',
      body: file,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'فشل قراءة um5.sqlite');
    return data;
  }

  const text = document.getElementById('imp-text-area').value;
  const endpoint = state.importMode === 'um6-csv' ? '/api/import/v6' : '/api/import/v7/csv';
  return api(endpoint, {
    method: 'POST',
    body: JSON.stringify({
      text,
      default_profile: defaultProfile,
      dry_run: dryRun,
      duplicate_policy: duplicatePolicy,
      profile_map: profileMap,
      batch_code: batchCode,
    }),
  });
}

document.getElementById('imp-dry-run-btn').addEventListener('click', async () => {
  try {
    const data = await runImportRequest(true);
    const p = data.preview;
    state.importLastPreview = p;
    state.importDryRunOk = true;
    document.getElementById('imp-exec-btn').disabled = p.total_found === 0;
    document.getElementById('imp-preview-panel').style.display = 'block';

    const profileRows = p.profiles_to_create.map((sp) => `
      <tr>
        <td><strong>${esc(sp.name)}</strong> (سيتم إنشاؤها تلقائياً ما لم تربطها بباقة حالية)</td>
        <td>
          <select class="imp-prof-map" data-src-profile="${esc(sp.name)}">
            <option value="0">إنشاء باقة جديدة باسم: ${esc(sp.name)}</option>
            ${state.profiles.map((ep) => `<option value="${ep.id}">ربط مع الباقة الحالية: ${esc(ep.name)}</option>`).join('')}
          </select>
        </td>
      </tr>
    `).join('');

    const warningsHtml = p.warnings.length
      ? `<div style="padding:10px;background:var(--warn-bg);color:var(--warn-text);border-radius:4px;margin-bottom:12px;">${p.warnings.map(esc).join('<br>')}</div>`
      : '';

    const sampleHtml = p.sample_rows.map((r) => `
      <tr>
        <td class="mono">${esc(r.username)}</td>
        <td>${esc(r.profile_name)}</td>
        <td>${statusBadge(r.status)}</td>
        <td class="num">${fmtDuration(r.uptime_used_sec)}</td>
        <td class="num">${fmtBytes(Number(r.bytes_in) + Number(r.bytes_out))}</td>
      </tr>
    `).join('');

    document.getElementById('imp-preview-body').innerHTML = `
      ${warningsHtml}
      <div class="telemetry-strip" style="grid-template-columns:repeat(4,1fr);margin-bottom:14px;">
        <div class="telemetry-cell"><div class="telemetry-label">الصيغة المكتشفة</div><div class="telemetry-val mono" style="font-size:15px;">${esc(p.detected_format)}</div></div>
        <div class="telemetry-cell"><div class="telemetry-label">إجمالي السجلات</div><div class="telemetry-val">${p.total_found}</div></div>
        <div class="telemetry-cell"><div class="telemetry-label">كروت جديدة</div><div class="telemetry-val" style="color:var(--ok-text);">${p.new_count}</div></div>
        <div class="telemetry-cell"><div class="telemetry-label">أسماء مكررة</div><div class="telemetry-val" style="color:var(--warn-text);">${p.duplicate_count}</div></div>
      </div>
      ${profileRows ? `<h3 style="font-size:14px;margin:10px 0 6px;">ربط الباقات المكتشفة</h3><table style="margin-bottom:14px;"><tbody>${profileRows}</tbody></table>` : ''}
      <h3 style="font-size:14px;margin:10px 0 6px;">عينة من الكروت (أول 25 كرت)</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>الكرت</th><th>الباقة</th><th>الحالة المستنتجة</th><th>الوقت المستهلك</th><th>البيانات</th></tr></thead>
          <tbody>${sampleHtml}</tbody>
        </table>
      </div>
    `;
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('imp-exec-btn').addEventListener('click', async () => {
  try {
    const data = await runImportRequest(false);
    const r = data.result;
    toast(`اكتمل الاستيراد: ${r.imported_count} جديد، ${r.updated_count} محدث، ${r.skipped_duplicates} متخطى`);
    document.getElementById('imp-exec-btn').disabled = true;
    await loadAllCore();
  } catch (err) {
    toast(err.message, true);
  }
});

boot();
