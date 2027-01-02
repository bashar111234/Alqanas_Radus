const state = {
  view: 'dashboard',
  me: { admin_id: 0, username: 'admin', role: 'owner', reseller_id: null },
  vTab: 'all',
  vPage: 1,
  vLimit: 100,
  vTotal: 0,
  selectedVouchers: new Set(),
  profiles: [],
  pos: [],
  promotions: [],
  nas: [],
  batches: [],
  printLogs: [],
  sessions: [],
  templates: [],
  vouchers: [],
  settings: { ui_theme: 'dark', ui_numerals: 'en', toast_max_items: 4, smart_snooze_minutes: 60 },
  analyticsPeriod: '30d',
  reportTab: 'sales',
  reportData: null,
  posTab: 'inventory',
  posSummaries: [],
  selectedPosId: null,
  posBreakdownGroup: 'batch',
  smartAlerts: [],
  adminUsers: [],
  currentPrintBatch: null,
  importMode: 'um7-sqlite',
  importScripts: { v6_script: '', v7_script: '' },
  importDryRunOk: false,
  importLastBatchId: null,
  flexInspect: null,
  tplSidePreview: 'front',
  studioFields: {},
  studioSelectedKey: null,
  studioZoom: 140,
  studioDirty: false,
  studioUndoStack: [],
  studioLiveCards: [],
  ctxVoucher: null,
  lastDetailVoucher: null,
  dragCtx: null,
  sessTab: 'live',
  shPage: 1,
  shTotal: 0,
  hsLastBatch: null,
  lastInstantBatch: null,
  autoRefreshEnabled: true,
  publicCheckEnabled: false,
};

function updateTopbarHeightVar() {
  const tb = document.querySelector('.topbar');
  if (tb) {
    document.documentElement.style.setProperty('--topbar-h', `${Math.ceil(tb.getBoundingClientRect().height)}px`);
  }
}
window.addEventListener('resize', updateTopbarHeightVar);

const VIEW_TITLES = {
  dashboard: 'لوحة العمليات والتحليلات',
  reports: 'التقارير الشاملة',
  batches: 'توليد الدفعات والطباعة',
  templates: 'استوديو قوالب الكروت',
  vouchers: 'إدارة الكروت والأرشيف',
  importer: 'المستورد الشامل',
  sessions: 'المتصلون الآن',
  profiles: 'الباقات والبروفايلات',
  pos: 'نقاط البيع والمالية',
  nas: 'الراوترات والقطاعات',
  logs: 'سجل المصادقة',
  mikrotik: 'ربط المايكروتيك',
  settings: 'الإعدادات والصيانة',
  users: 'المستخدمون والتدقيق',
};

const BUILTIN_SIMPLE_TEMPLATE_ID = '__simple__';
const QUICK_ELEMENT_KEYS = ['username', 'password', 'price', 'uptime', 'quota', 'validity', 'pos', 'serial', 'batch', 'qr', 'logo', 'text1'];

function getBuiltInSimpleTemplate() {
  return {
    id: BUILTIN_SIMPLE_TEMPLATE_ID,
    name: 'قالب بيانات كروت بسيط (جدول أرقام 4×20)',
    template_type: 'simple_data',
    front_image_path: null,
    back_image_path: null,
    logo_image_path: null,
    config_json: JSON.stringify({
      card_width_mm: 50,
      card_height_mm: 14.2,
      gap_x_mm: 0,
      gap_y_mm: 0,
      margin_side_mm: 5,
      margin_top_mm: 6,
      cut_marks: false,
      page_number: { show: false },
      unit_currency: state.settings?.default_currency || 'RY',
    }),
  };
}

function voucherLinkHtml(username) {
  const u = String(username || '').trim();
  if (!u) return '-';
  return `<button type="button" class="voucher-link-btn mono" onclick="openVoucherDetailByUsername(decodeURIComponent('${encodeURIComponent(u)}'))">${esc(u)}</button>`;
}

window.openVoucherDetailByUsername = async function (username) {
  const uname = String(username || '').trim();
  if (!uname) return;
  try {
    const cached = state.vouchers.find((v) => String(v.username || '').toLowerCase() === uname.toLowerCase());
    if (cached) {
      await openVoucherDetails(cached.id);
      return;
    }
    const found = await api(`/api/vouchers/quick-search?q=${encodeURIComponent(uname)}&limit=10`);
    const list = Array.isArray(found) ? found : [];
    const exact = list.find((v) => String(v.username || '').toLowerCase() === uname.toLowerCase()) || list[0];
    if (exact?.id) {
      await openVoucherDetails(exact.id);
      return;
    }
    toast(`الكرت "${uname}" غير موجود في قاعدة البيانات`, true);
  } catch (err) {
    toast(err.message || 'تعذر فتح تفاصيل الكرت', true);
  }
};

function terminateCauseArabic(cause) {
  if (cause === undefined || cause === null) return '-';
  const raw = String(cause).trim();
  if (!raw) return '-';
  const map = {
    '0': 'غير محدد',
    '1': 'خروج مستخدم',
    '2': 'انقطاع الإشارة',
    '3': 'انتهاء مهلة الخمول',
    '4': 'انتهاء الوقت',
    '5': 'انتهاء الكوتا',
    '6': 'فصل إداري',
    'User-Request': 'خروج مستخدم',
    'Lost-Carrier': 'انقطاع الإشارة',
    'Lost-Service': 'انقطاع الخدمة',
    'Idle-Timeout': 'انتهاء مهلة الخمول',
    'Session-Timeout': 'انتهاء الوقت',
    'Stale-Timeout': 'انتهاء مهلة المعلّقة',
    'Stale-Cleanup': 'تنظيف جلسة معلّقة',
    'User-Roaming': 'تجوال بين الأكسسات',
    'Admin-Reset': 'فصل إداري',
    'Admin-Reboot': 'إعادة تشغيل إداري',
    'Admin-Disconnect': 'فصل إداري',
    'Session-Limit-Kick': 'فصل تجاوز الأجهزة',
    'NAS-Reboot': 'إعادة تشغيل الراوتر',
    'NAS-Request': 'طلب من الراوتر',
    'NAS-Error': 'خطأ من الراوتر',
    'Port-Error': 'خطأ في المنفذ',
    'UM-History': 'سجل اليوزر مانجر',
    'Manual-Disconnect': 'فصل يدوي',
    'Extend-Disconnect': 'فصل لتطبيق التمديد',
    'Reset-Counters': 'تصفير العدادات',
  };
  return map[raw] || raw;
}

const busyState = { count: 0 };

function setBusyProgress(pct = null, subText = null, titleText = null) {
  const titleEl = document.getElementById('busy-title');
  const subEl = document.getElementById('busy-sub');
  const barEl = document.getElementById('busy-bar');
  const pctEl = document.getElementById('busy-pct');
  if (titleText !== null && titleEl) titleEl.textContent = titleText;
  if (subText !== null && subEl) subEl.textContent = subText;
  if (barEl) {
    if (pct === null || pct === undefined || Number.isNaN(Number(pct))) {
      barEl.classList.add('indeterminate');
      barEl.style.width = '42%';
      if (pctEl) pctEl.textContent = '';
    } else {
      const clamped = Math.max(0, Math.min(100, Number(pct)));
      barEl.classList.remove('indeterminate');
      barEl.style.width = `${clamped.toFixed(1)}%`;
      if (pctEl) pctEl.textContent = `${Math.round(clamped)}%`;
    }
  }
}

async function withBusy(title, sub, fn, btnEl = null) {
  if (!btnEl && typeof window !== 'undefined' && window.event) {
    const tgt = window.event.currentTarget || window.event.target;
    const candidate = tgt?.closest ? tgt.closest('button') : null;
    if (candidate) btnEl = candidate;
  }
  let prevDisabled = false;
  if (btnEl && 'disabled' in btnEl) {
    prevDisabled = !!btnEl.disabled;
    btnEl.disabled = true;
  }
  busyState.count += 1;
  const modal = document.getElementById('busy-modal');
  setBusyProgress(null, sub || 'يرجى الانتظار...', title || 'جاري التنفيذ...');
  modal?.classList.add('open');
  await new Promise((r) => (typeof requestAnimationFrame === 'function' ? requestAnimationFrame(() => r()) : setTimeout(r, 16)));
  try {
    return await fn({
      setProgress: (pct, nextSub, nextTitle = null) => setBusyProgress(pct, nextSub, nextTitle),
    });
  } finally {
    busyState.count = Math.max(0, busyState.count - 1);
    if (busyState.count === 0) {
      modal?.classList.remove('open');
    }
    if (btnEl && 'disabled' in btnEl) {
      btnEl.disabled = prevDisabled;
    }
  }
}

async function downloadBlobFile(url, fallbackName, opts = {}) {
  const { busyTitle, busySub, triggerBtn, ...fetchOpts } = opts || {};
  await withBusy(
    busyTitle || 'جاري تجهيز وتنزيل الملف',
    busySub || 'جاري تجهيز الملف على السيرفر...',
    async ({ setProgress }) => {
      try {
        const res = await fetch(url, fetchOpts);
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.error || `تعذر التنزيل (${res.status})`);
        }
        let filename = fallbackName;
        const disp = res.headers.get('content-disposition') || '';
        const mStar = /filename\*=(?:UTF-8''|utf-8'')([^;]+)/i.exec(disp);
        const mPlain = /filename="?([^";]+)"?/i.exec(disp);
        if (mStar && mStar[1]) {
          try { filename = decodeURIComponent(mStar[1]); } catch { filename = mStar[1]; }
        } else if (mPlain && mPlain[1]) {
          filename = mPlain[1];
        }

        const totalBytes = Number(res.headers.get('content-length') || 0);
        const ctype = res.headers.get('content-type') || 'application/octet-stream';
        const fmtMb = (b) => `${(Number(b || 0) / 1048576).toFixed(2)} MB`;

        let blob;
        if (res.body && typeof res.body.getReader === 'function') {
          const reader = res.body.getReader();
          const chunks = [];
          let received = 0;
          if (totalBytes > 0) {
            setProgress(0, `جاري التنزيل: 0.00 MB من ${fmtMb(totalBytes)}`);
          } else {
            setProgress(null, 'جاري استلام البيانات...');
          }
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
              chunks.push(value);
              received += value.byteLength;
              if (totalBytes > 0) {
                const pct = Math.min(100, (received / totalBytes) * 100);
                setProgress(pct, `جاري التنزيل: ${fmtMb(received)} من ${fmtMb(totalBytes)}`);
              } else {
                setProgress(null, `جاري التنزيل: ${fmtMb(received)}...`);
              }
            }
          }
          setProgress(100, `اكتمل تنزيل ${fmtMb(received)} — جاري الحفظ...`);
          blob = new Blob(chunks, { type: ctype });
        } else {
          blob = await res.blob();
          setProgress(100, `اكتمل تنزيل ${fmtMb(blob.size)}`);
        }

        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = objUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 2500);
        toast(`تم تنزيل ${filename}`);
      } catch (err) {
        toast(err.message || 'فشل تنزيل الملف', true);
      }
    },
    triggerBtn || null,
  );
}

window.downloadBatchPdf = function (batchId, tplId = '', batchCode = '', btnEl = null) {
  const qs = tplId ? `?template_id=${encodeURIComponent(String(tplId))}` : '';
  const name = `batch_${(batchCode || batchId).toString().replace(/[^a-zA-Z0-9_-]/g, '_')}.pdf`;
  return downloadBlobFile(`/api/batches/${batchId}/export-pdf${qs}`, name, {
    busyTitle: 'تنزيل ملف PDF جاهز (ألوان أصلية)',
    busySub: 'جاري تجهيز الملف على السيرفر...',
    triggerBtn: btnEl,
  });
};

window.downloadBatchCsv = function (batchId, batchCode = '', btnEl = null) {
  const name = `batch_${(batchCode || batchId).toString().replace(/[^a-zA-Z0-9_-]/g, '_')}.csv`;
  return downloadBlobFile(`/api/batches/${batchId}/export-csv`, name, {
    busyTitle: 'تصدير ملف Excel / CSV',
    busySub: 'جاري تجهيز الملف على السيرفر...',
    triggerBtn: btnEl,
  });
};

function resolvePrintTemplate(requestedTplId, profileId = null, liveTpl = null) {
  if (liveTpl && (!requestedTplId || String(requestedTplId) === String(liveTpl.id))) {
    return liveTpl;
  }
  const reqStr = requestedTplId == null ? '' : String(requestedTplId);
  if (reqStr === BUILTIN_SIMPLE_TEMPLATE_ID) {
    return getBuiltInSimpleTemplate();
  }
  if (reqStr && reqStr !== '__auto__' && reqStr !== '0') {
    const found = state.templates.find((t) => String(t.id) === reqStr);
    if (found) return found;
  }
  if (profileId) {
    const prof = state.profiles.find((p) => Number(p.id) === Number(profileId));
    if (prof?.default_template_id) {
      const profTpl = state.templates.find((t) => Number(t.id) === Number(prof.default_template_id));
      if (profTpl) return profTpl;
    }
  }
  return getBuiltInSimpleTemplate();
}

const STUDIO_FIELD_DEFS = [
  { key: 'username', label: 'اسم المستخدم (الكود)', group: 'card_data', sampleTag: '[اسم المستخدم]' },
  { key: 'password', label: 'كلمة المرور', group: 'card_data', sampleTag: '[كلمة المرور]' },
  { key: 'profile', label: 'الباقة', group: 'card_data', sampleTag: '[الباقة]' },
  { key: 'price', label: 'السعر', group: 'card_data', hasUnit: true, sampleTag: '[السعر]' },
  { key: 'uptime', label: 'الوقت', group: 'card_data', hasUnit: true, sampleTag: '[الوقت]' },
  { key: 'quota', label: 'كمية التحميل', group: 'card_data', hasUnit: true, sampleTag: '[التحميل]' },
  { key: 'validity', label: 'الصلاحية', group: 'card_data', hasUnit: true, sampleTag: '[الصلاحية]' },
  { key: 'pos', label: 'نقطة البيع (POS)', group: 'card_data', sampleTag: '[نقطة البيع]' },
  { key: 'serial', label: 'الرقم التسلسلي (Serial)', group: 'nums_dates', sampleTag: '[التسلسل]' },
  { key: 'batch', label: 'رقم الدفعة', group: 'nums_dates', sampleTag: '[الدفعة]' },
  { key: 'print_count', label: 'رقم الطبعة', group: 'nums_dates', sampleTag: '[رقم الطبعة]' },
  { key: 'print_date', label: 'تاريخ الطباعة', group: 'nums_dates', sampleTag: '[تاريخ الطباعة]' },
  { key: 'qr', label: 'QR Code (mm)', group: 'extras', isMedia: true },
  { key: 'logo', label: 'الشعار Logo (mm)', group: 'extras', isMedia: true },
  { key: 'text1', label: 'سطر نص 1', group: 'extras', isText: true, sampleTag: '[سطر نص 1]' },
  { key: 'text2', label: 'سطر نص 2', group: 'extras', isText: true, sampleTag: '[سطر نص 2]' },
  { key: 'text3', label: 'سطر نص 3', group: 'extras', isText: true, sampleTag: '[سطر نص 3]' },
];

const DEFAULT_TABLE_ROWS = [
  { key: 'text1', label: 'الشبكة', value: 'شبكة القناص', enabled: true, hasText: true },
  { key: 'text2', label: 'إعلان علوي', value: '', enabled: false, hasText: true },
  { key: 'username', label: 'الكود', enabled: true },
  { key: 'password', label: 'المرور', enabled: true },
  { key: 'uptime', label: 'الوقت', enabled: true },
  { key: 'validity', label: 'الصلاحية', enabled: true },
  { key: 'quota', label: 'التحميل', enabled: true },
  { key: 'price', label: 'السعر', enabled: true },
  { key: 'pos', label: 'النقطة', enabled: true },
  { key: 'serial', label: 'التسلسل', enabled: true },
  { key: 'print_date', label: 'تاريخ الطباعة', enabled: false },
  { key: 'print_count', label: 'رقم الطبعة', enabled: false },
  { key: 'text3', label: 'التواصل', value: '772432226', enabled: true, hasText: true },
  { key: 'text4', label: 'إعلان 1', value: '', enabled: false, hasText: true },
  { key: 'text5', label: 'إعلان 2', value: '', enabled: false, hasText: true },
];

// ---- Theme & Numeral Formatting ----
function applyTheme(theme) {
  const t = theme === 'light' ? 'light' : 'dark';
  if (t === 'light') document.documentElement.setAttribute('data-theme', 'light');
  else document.documentElement.removeAttribute('data-theme');
  localStorage.setItem('qanas_theme', t);
  if (state.settings) state.settings.ui_theme = t;
  const sTheme = document.getElementById('s-theme');
  if (sTheme) sTheme.value = t;
}

applyTheme(localStorage.getItem('qanas_theme') || 'dark');

function fmtNum(val, opts = {}) {
  if (val === null || val === undefined || val === '') return '-';
  const num = Number(val);
  if (Number.isNaN(num)) return String(val);
  const locale = (state.settings?.ui_numerals === 'ar') ? 'ar-EG-u-nu-arab' : 'en-US';
  return num.toLocaleString(locale, opts);
}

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
  if (b == null || b === 0) return b === 0 ? `${fmtNum(0)} B` : 'غير محدود';
  b = Number(b);
  if (b < 1024) return `${fmtNum(b)} B`;
  if (b < 1048576) return `${fmtNum((b / 1024).toFixed(1), { maximumFractionDigits: 1 })} KB`;
  if (b < 1073741824) return `${fmtNum((b / 1048576).toFixed(2), { maximumFractionDigits: 2 })} MB`;
  return `${fmtNum((b / 1073741824).toFixed(2), { maximumFractionDigits: 2 })} GB`;
}

function fmtDuration(sec) {
  if (sec === null || sec === undefined) return 'مفتوح';
  sec = Math.floor(Number(sec));
  if (sec <= 0) return `${fmtNum(0)}ث`;
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const parts = [];
  if (d) parts.push(`${fmtNum(d)}ي`);
  if (h) parts.push(`${fmtNum(h)}س`);
  if (m) parts.push(`${fmtNum(m)}د`);
  if (s && !d) parts.push(`${fmtNum(s)}ث`);
  return parts.join(' ') || `${fmtNum(0)}ث`;
}

function fmtTime(ts) {
  if (!ts) return '-';
  const locale = (state.settings?.ui_numerals === 'ar') ? 'ar-EG' : 'en-GB';
  return new Date(ts * 1000).toLocaleString(locale);
}

function statusBadge(st, isOnline = false) {
  const map = {
    unused: ['badge-unused', 'جديد'],
    active: ['badge-active', 'مُفعّل'],
    disabled: ['badge-disabled', 'موقوف'],
    expired_validity: ['badge-expired', 'منتهي الصلاحية'],
    expired_uptime: ['badge-expired', 'منتهي الوقت'],
    expired_quota: ['badge-expired', 'منتهي الكوتا'],
  };
  const [cls, label] = map[st] || ['badge-disabled', st];
  const onHtml = isOnline ? ' <span class="badge-online-now"><span class="online-dot"></span>متصل الآن</span>' : '';
  return `<span class="badge ${cls}">${esc(label)}</span>${onHtml}`;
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
  const maxItems = Math.max(1, Number(state.settings?.toast_max_items || 4));
  while (stack.children.length >= maxItems) {
    stack.removeChild(stack.firstElementChild);
  }
  const el = document.createElement('div');
  el.className = 'toast' + (isError ? ' error' : '');
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 4400);
}

async function api(url, opts = {}) {
  const headers = opts.body instanceof ArrayBuffer || opts.body instanceof Uint8Array
    ? { ...(opts.headers || {}) }
    : { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  const res = await fetch(url, { ...opts, headers });
  if (res.status === 401 && url !== '/api/auth/login') {
    showLogin();
    throw new Error('انتهت الجلسة');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `خطأ (${res.status})`);
  return data;
}

// ---- Auth & Shell & RBAC ----
function showLogin() {
  document.getElementById('app-shell').style.display = 'none';
  document.getElementById('login-view').style.display = 'grid';
  const chkLink = document.getElementById('login-check-link');
  if (chkLink) chkLink.style.display = state.publicCheckEnabled ? 'inline' : 'none';
}

const ROLE_AR = {
  owner: 'مالك النظام',
  accountant: 'محاسب',
  technician: 'فني شبكات',
  reseller: 'نقطة بيع',
};

function applyRolePermissions(user) {
  const role = user?.role || 'owner';
  document.querySelectorAll('.nav-item[data-roles]').forEach((btn) => {
    const allowed = (btn.dataset.roles || '').split(',').map((s) => s.trim());
    btn.style.display = allowed.includes(role) ? 'flex' : 'none';
  });
  const usersPanel = document.getElementById('users-manage-panel');
  if (usersPanel) usersPanel.style.display = role === 'owner' ? 'block' : 'none';
  const posManageTab = document.querySelector('.pos-tab-btn[data-postab="manage"]');
  if (posManageTab) posManageTab.style.display = (role === 'owner' || role === 'accountant') ? 'inline-block' : 'none';
  const ledgerFormCard = document.getElementById('ledger-form')?.closest('.panel');
  if (ledgerFormCard) ledgerFormCard.style.display = (role === 'owner' || role === 'accountant') ? 'block' : 'none';
  const isReseller = role === 'reseller';
  document.getElementById('smart-cfg-toggle-btn')?.style.setProperty('display', isReseller ? 'none' : 'inline-flex');
  document.getElementById('smart-scan-btn')?.style.setProperty('display', isReseller ? 'none' : 'inline-flex');
}

function showApp(user) {
  state.me = user || { username: 'admin', role: 'owner', reseller_id: null };
  document.getElementById('login-view').style.display = 'none';
  document.getElementById('app-shell').style.display = 'grid';
  document.getElementById('rail-admin-info').textContent = `المشغل: ${state.me.username} (${ROLE_AR[state.me.role] || state.me.role})`;
  applyRolePermissions(state.me);
}

async function boot() {
  try {
    const me = await api('/api/auth/me');
    state.publicCheckEnabled = !!me.public_check_enabled;
    if (me.authenticated) {
      showApp(me);
      await loadAllCore();
      updateTopbarHeightVar();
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

async function toggleThemeQuick() {
  const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  applyTheme(next);
  try {
    if (document.getElementById('app-shell').style.display !== 'none') {
      await api('/api/settings', { method: 'PUT', body: JSON.stringify({ ui_theme: next }) });
    }
  } catch {}
}

document.getElementById('theme-toggle-btn').addEventListener('click', toggleThemeQuick);
document.getElementById('login-theme-btn').addEventListener('click', toggleThemeQuick);

function setMobileDrawer(open) {
  document.getElementById('command-rail').classList.toggle('mobile-open', open);
  document.getElementById('rail-backdrop').classList.toggle('open', open);
}
document.getElementById('mobile-menu-btn').addEventListener('click', () => {
  setMobileDrawer(!document.getElementById('command-rail').classList.contains('mobile-open'));
});
document.getElementById('rail-backdrop').addEventListener('click', () => setMobileDrawer(false));

document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => {
    setMobileDrawer(false);
    switchView(btn.dataset.view);
  });
});

document.getElementById('refresh-btn').addEventListener('click', refreshCurrentView);

async function switchView(view) {
  state.view = view;
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  document.querySelectorAll('.view-panel').forEach((p) => p.classList.toggle('active', p.id === `view-${view}`));
  document.getElementById('page-title').textContent = VIEW_TITLES[view] || view;
  updateTopbarHeightVar();
  await refreshCurrentView();
}

async function loadAllCore() {
  try {
    const s = await api('/api/settings');
    state.settings = s;
    state.publicCheckEnabled = !!s.public_check_enabled;
    applyTheme(s.ui_theme || 'dark');
  } catch {}
  const role = state.me?.role || 'owner';
  const jobs = [loadProfiles(), loadPos(), loadTemplates()];
  if (role !== 'reseller') jobs.push(loadPromotions(), loadNas());
  await Promise.all(jobs.map((p) => p.catch(() => {})));
}

async function refreshCurrentView() {
  try {
    switch (state.view) {
      case 'dashboard': await loadDashboard(); break;
      case 'reports': await loadReportsView(); break;
      case 'batches': await Promise.all([loadProfiles(), loadPos(), loadPromotions(), loadTemplates(), loadBatches(), loadPrintLogs()]); renderBatchTemplatePreview(); break;
      case 'templates': await loadTemplates(); renderTemplateDesigner(); break;
      case 'vouchers': await Promise.all([loadProfiles(), loadPos(), loadBatches()]); await loadVouchersTab(); break;
      case 'importer': await loadImporterView(); break;
      case 'sessions':
        await loadSessions();
        if (state.sessTab === 'history') await loadSessionHistory();
        break;
      case 'profiles': await Promise.all([loadNas(), loadTemplates(), loadProfiles()]); break;
      case 'pos': await loadPosView(); break;
      case 'nas': await Promise.all([loadNas(), loadSectors()]); break;
      case 'logs': await Promise.all([loadSecurityBans(), loadAuthLogs()]); break;
      case 'mikrotik': await loadNas(); await generateMikrotikScript(); break;
      case 'settings': await Promise.all([loadSettings(), loadMaintenanceStatus('maint-status-box')]); break;
      case 'users': await loadUsersAndAudit(); break;
    }
  } catch (err) {
    toast(err.message, true);
  }
}

// ---- Dashboard & Stage 3 Analytics ----
async function loadDashboard() {
  const [dash, sessions, logs] = await Promise.all([
    api('/api/dashboard'),
    api('/api/sessions'),
    api('/api/auth-logs?limit=8'),
  ]);
  state.sessions = sessions;

  document.getElementById('nav-active-count').textContent = fmtNum(dash.active_sessions_count);
  document.getElementById('kpi-online').textContent = fmtNum(dash.active_sessions_count);
  document.getElementById('kpi-today-act').textContent = fmtNum(dash.today_activated_count);
  document.getElementById('kpi-today-rev').textContent = fmtNum(dash.today_revenue, { maximumFractionDigits: 2 });
  document.getElementById('kpi-currency').textContent = dash.currency;
  document.getElementById('kpi-today-bytes').textContent = fmtBytes(dash.today_bytes);
  document.getElementById('kpi-infra').textContent = `${fmtNum(dash.nas_count)} / ${fmtNum(dash.profiles_count)}`;

  document.getElementById('st-unused').textContent = fmtNum(dash.unused_vouchers);
  document.getElementById('st-active').textContent = fmtNum(dash.active_vouchers);
  document.getElementById('st-disabled').textContent = fmtNum(dash.disabled_vouchers);
  document.getElementById('st-exp-val').textContent = fmtNum(dash.expired_validity_vouchers);
  document.getElementById('st-exp-up').textContent = fmtNum(dash.expired_uptime_vouchers);
  document.getElementById('st-exp-quota').textContent = fmtNum(dash.expired_quota_vouchers);

  const dot = document.getElementById('time-guard-dot');
  dot.className = 'dot' + (dash.time_is_sane ? '' : ' warn');
  document.getElementById('server-clock-text').textContent =
    (dash.time_is_sane ? 'متزامن: ' : 'تحذير الوقت: ') + fmtTime(dash.server_time);

  const sBody = document.getElementById('dash-sessions-body');
  sBody.innerHTML = !sessions.length
    ? '<tr><td colspan="5" class="empty-state">لا توجد جلسات نشطة الآن</td></tr>'
    : sessions.slice(0, 8).map((s) => `
      <tr>
        <td data-label="الكرت">${voucherLinkHtml(s.username)}</td>
        <td data-label="الراوتر" class="mono">${esc(s.nas_ip)}</td>
        <td data-label="IP" class="mono">${esc(s.framed_ip || '-')}</td>
        <td data-label="المدة" class="num">${fmtDuration(s.session_time_sec)}</td>
        <td data-label="الاستهلاك" class="num">${fmtBytes(Number(s.bytes_in) + Number(s.bytes_out))}</td>
      </tr>
    `).join('');

  const lBody = document.getElementById('dash-logs-body');
  lBody.innerHTML = !logs.length
    ? '<tr><td colspan="4" class="empty-state">لا توجد محاولات مصادقة بعد</td></tr>'
    : logs.map((l) => `
      <tr>
        <td data-label="الكرت">${voucherLinkHtml(l.username)}</td>
        <td data-label="النتيجة">${l.result === 'accept' ? '<span class="badge badge-active">قبول</span>' : '<span class="badge badge-expired">رفض</span>'}</td>
        <td data-label="السبب">${esc(reasonArabic(l.reason))}</td>
        <td data-label="التكرار" class="num">${fmtNum(l.hit_count)}</td>
      </tr>
    `).join('');

  await loadAnalyticsDashboard();
}

// ---- Profiles (Upgraded) ----
document.querySelectorAll('#p-tw-days .day-chip').forEach((chip) => {
  chip.addEventListener('click', () => chip.classList.toggle('active'));
});

function syncProfileSpeedInputs(downKbps, upKbps) {
  if (downKbps > 0 && downKbps % 1000 === 0) {
    document.getElementById('p-down-val').value = downKbps / 1000;
    document.getElementById('p-down-unit').value = 'mbps';
  } else {
    document.getElementById('p-down-val').value = downKbps || 0;
    document.getElementById('p-down-unit').value = 'kbps';
  }
  if (upKbps > 0 && upKbps % 1000 === 0) {
    document.getElementById('p-up-val').value = upKbps / 1000;
    document.getElementById('p-up-unit').value = 'mbps';
  } else {
    document.getElementById('p-up-val').value = upKbps || 0;
    document.getElementById('p-up-unit').value = 'kbps';
  }
}

async function loadProfiles() {
  state.profiles = await api('/api/profiles');
  const opts = state.profiles.map((p) => `<option value="${p.id}">${esc(p.name)} (${fmtNum(p.printed_price || p.price)} ${esc(state.settings?.default_currency || 'YER')})</option>`).join('');
  ['b-profile', 'sv-profile', 'qp-profile-clone'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = opts || '<option value="">-- أنشئ باقة أولاً --</option>';
      if (prev && [...el.options].some((o) => o.value === prev)) el.value = prev;
    }
  });
  const filterOpts = '<option value="">كل الباقات</option>' + state.profiles.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
  ['cl-profile', 'v-filter-profile', 'rep-profile'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = filterOpts;
      if (prev) el.value = prev;
    }
  });

  // Sync batch default template when profile changes
  applyProfileDefaultTemplate();
  if (typeof populateTplProfileLink === 'function') populateTplProfileLink();

  const body = document.getElementById('profiles-body');
  if (!body) return;
  body.innerHTML = !state.profiles.length
    ? '<tr><td colspan="7" class="empty-state">لا توجد باقات معرّفة بعد</td></tr>'
    : state.profiles.map((p) => {
      const limits = [
        p.validity_sec ? `صلاحية: ${fmtDuration(p.validity_sec)}` : 'صلاحية: مفتوحة',
        p.uptime_limit_sec ? `وقت: ${fmtDuration(p.uptime_limit_sec)}` : 'وقت: مفتوح',
        p.quota_limit_bytes ? `إجمالي: ${fmtBytes(p.quota_limit_bytes)}` : 'إجمالي: مفتوح',
        p.download_limit_bytes > 0 ? `تنزيل: ${fmtBytes(p.download_limit_bytes)}` : '',
        p.upload_limit_bytes > 0 ? `رفع: ${fmtBytes(p.upload_limit_bytes)}` : '',
      ].filter(Boolean).join(' | ');
      const speed = p.custom_rate_limit || ((p.rate_down_kbps > 0 || p.rate_up_kbps > 0) ? `${p.rate_up_kbps}k/${p.rate_down_kbps}k` : 'حسب المجموعة');
      const badges = [
        p.time_window_enabled ? '<span class="badge badge-warn">فترة زمنية</span>' : '',
        p.stock_alert_enabled ? `<span class="badge badge-unused">تنبيه ${p.stock_warn_percent}%/${p.stock_critical_percent}%</span>` : '',
        p.lock_mac_on_first_login ? '<span class="badge badge-disabled">قفل MAC</span>' : '',
        p.framed_pool ? `<span class="badge badge-unused mono">Pool: ${esc(p.framed_pool)}</span>` : '',
        p.allowed_nas_id ? `<span class="badge badge-warn">NAS #${p.allowed_nas_id}</span>` : '',
      ].filter(Boolean).join(' ') || '-';
      return `
        <tr>
          <td data-label="الباقة"><strong>${esc(p.name)}</strong></td>
          <td data-label="المجموعة / السرعة"><span class="mono">${esc(p.mikrotik_group)}</span><div class="field-hint mono">${esc(speed)}</div></td>
          <td data-label="السعر" class="num">محاسبي: ${fmtNum(p.accounting_price || p.price)} / مطبوع: ${fmtNum(p.printed_price || p.price)}</td>
          <td data-label="الحدود">${esc(limits)}</td>
          <td data-label="الكروت" class="num"><strong>${fmtNum(p.voucher_count || 0)}</strong> <span class="field-hint">(جديد ${fmtNum(p.unused_count || 0)})</span></td>
          <td data-label="المزايا">${badges}</td>
          <td data-label="إجراءات">
            <button type="button" class="btn btn-secondary btn-sm" onclick="editProfile(${p.id})">تعديل</button>
            <button type="button" class="btn btn-danger btn-sm" onclick="deleteProfile(${p.id})">حذف</button>
          </td>
        </tr>
      `;
    }).join('');
}

function editProfile(id) {
  const p = state.profiles.find((x) => x.id === id);
  if (!p) return;
  document.getElementById('p-id').value = p.id;
  document.getElementById('p-name').value = p.name;
  document.getElementById('p-group').value = p.mikrotik_group;
  document.getElementById('p-acct-price').value = p.accounting_price || p.price || 0;
  document.getElementById('p-printed-price').value = p.printed_price || p.price || 0;
  document.getElementById('p-comm-val').value = p.commission_value || 0;
  document.getElementById('p-comm-mode').value = p.commission_mode || 'percent';
  document.getElementById('p-default-tpl').value = p.default_template_id || '';
  document.getElementById('p-val-hours').value = Math.round((p.validity_sec || 0) / 3600);
  document.getElementById('p-val-mode').value = p.validity_mode || 'first_auth';
  document.getElementById('p-up-mins').value = Math.round((p.uptime_limit_sec || 0) / 60);
  document.getElementById('p-quota-mb').value = Math.round((p.quota_limit_bytes || 0) / 1048576);
  document.getElementById('p-dl-mb').value = Math.round((p.download_limit_bytes || 0) / 1048576);
  document.getElementById('p-ul-mb').value = Math.round((p.upload_limit_bytes || 0) / 1048576);
  document.getElementById('p-pool').value = p.framed_pool || '';
  document.getElementById('p-interim').value = p.acct_interim_interval ?? 300;
  document.getElementById('p-allowed-nas').value = p.allowed_nas_id || '';
  document.getElementById('p-shared').value = p.shared_users || 1;
  document.getElementById('p-rate').value = p.custom_rate_limit || '';
  document.getElementById('p-addrlist').value = p.address_list || '';
  syncProfileSpeedInputs(p.rate_down_kbps || 0, p.rate_up_kbps || 0);
  document.getElementById('p-tw-enabled').checked = !!p.time_window_enabled;
  let tw = { days: ['sat', 'sun', 'mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '23:00' };
  try { if (p.allowed_hours_json) tw = { ...tw, ...JSON.parse(p.allowed_hours_json) }; } catch {}
  document.getElementById('p-tw-start').value = tw.start || '08:00';
  document.getElementById('p-tw-end').value = tw.end || '23:00';
  const daySet = new Set(Array.isArray(tw.days) ? tw.days : ['sat', 'sun', 'mon', 'tue', 'wed', 'thu', 'fri']);
  document.querySelectorAll('#p-tw-days .day-chip').forEach((ch) => {
    ch.classList.toggle('active', daySet.has(ch.dataset.day));
  });
  document.getElementById('p-stock-en').checked = !!p.stock_alert_enabled;
  document.getElementById('p-stock-warn').value = p.stock_warn_percent || 70;
  document.getElementById('p-stock-crit').value = p.stock_critical_percent || 95;
  document.getElementById('p-kick').checked = !!p.kick_oldest_on_limit;
  document.getElementById('p-lockmac').checked = !!p.lock_mac_on_first_login;
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

document.getElementById('p-reset-btn').addEventListener('click', () => {
  document.getElementById('profile-form').reset();
  document.getElementById('p-id').value = '';
  document.querySelectorAll('#p-tw-days .day-chip').forEach((ch) => ch.classList.add('active'));
});

document.getElementById('profile-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('p-id').value;
  const downVal = Number(document.getElementById('p-down-val').value || 0);
  const upVal = Number(document.getElementById('p-up-val').value || 0);
  const downKbps = document.getElementById('p-down-unit').value === 'mbps' ? Math.round(downVal * 1000) : Math.round(downVal);
  const upKbps = document.getElementById('p-up-unit').value === 'mbps' ? Math.round(upVal * 1000) : Math.round(upVal);
  const twEnabled = document.getElementById('p-tw-enabled').checked;
  const activeDays = [...document.querySelectorAll('#p-tw-days .day-chip.active')].map((c) => c.dataset.day);
  const allowedHoursJson = twEnabled
    ? JSON.stringify({
      days: activeDays,
      start: document.getElementById('p-tw-start').value || '08:00',
      end: document.getElementById('p-tw-end').value || '23:00',
    })
    : null;
  const acctPrice = Number(document.getElementById('p-acct-price').value || 0);
  const printPrice = Number(document.getElementById('p-printed-price').value || 0);

  const payload = {
    name: document.getElementById('p-name').value.trim(),
    mikrotik_group: document.getElementById('p-group').value.trim(),
    price: acctPrice,
    accounting_price: acctPrice,
    printed_price: printPrice,
    commission_value: Number(document.getElementById('p-comm-val').value || 0),
    commission_mode: document.getElementById('p-comm-mode').value,
    default_template_id: Number(document.getElementById('p-default-tpl').value || 0) || null,
    validity_sec: Math.round(Number(document.getElementById('p-val-hours').value || 0) * 3600),
    validity_mode: document.getElementById('p-val-mode').value,
    uptime_limit_sec: Math.round(Number(document.getElementById('p-up-mins').value || 0) * 60),
    quota_limit_bytes: Math.round(Number(document.getElementById('p-quota-mb').value || 0) * 1048576),
    download_limit_bytes: Math.round(Number(document.getElementById('p-dl-mb').value || 0) * 1048576),
    upload_limit_bytes: Math.round(Number(document.getElementById('p-ul-mb').value || 0) * 1048576),
    framed_pool: document.getElementById('p-pool').value.trim() || null,
    acct_interim_interval: Number(document.getElementById('p-interim').value ?? 300),
    allowed_nas_id: Number(document.getElementById('p-allowed-nas').value || 0) || null,
    shared_users: Number(document.getElementById('p-shared').value || 1),
    rate_down_kbps: downKbps,
    rate_up_kbps: upKbps,
    custom_rate_limit: document.getElementById('p-rate').value.trim() || null,
    address_list: document.getElementById('p-addrlist').value.trim() || null,
    time_window_enabled: twEnabled,
    allowed_hours_json: allowedHoursJson,
    stock_alert_enabled: document.getElementById('p-stock-en').checked,
    stock_warn_percent: Number(document.getElementById('p-stock-warn').value || 70),
    stock_critical_percent: Number(document.getElementById('p-stock-crit').value || 95),
    kick_oldest_on_limit: document.getElementById('p-kick').checked,
    lock_mac_on_first_login: document.getElementById('p-lockmac').checked,
  };
  try {
    if (id) await api(`/api/profiles/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/profiles', { method: 'POST', body: JSON.stringify(payload) });
    toast('تم حفظ الباقة بنجاح');
    document.getElementById('p-reset-btn').click();
    await loadProfiles();
  } catch (err) {
    toast(err.message, true);
  }
});

async function deleteProfile(id) {
  if (!confirm('حذف هذه الباقة؟ لن تُحذف إذا كانت مرتبطة بكروت حالية.')) return;
  try {
    await api(`/api/profiles/${id}`, { method: 'DELETE' });
    toast('تم حذف الباقة');
    await loadProfiles();
  } catch (err) {
    toast(err.message, true);
  }
}

// ---- POS Points (Resellers) ----
async function loadPos() {
  state.pos = await api('/api/pos');
  const posOptsNone = '<option value="">-- بدون نقطة بيع / مبيعات عامة --</option>' +
    state.pos.filter((p) => p.is_active).map((p) => `<option value="${p.id}">${esc(p.name)}${p.pos_code ? ` (${esc(p.pos_code)})` : ''}</option>`).join('');
  ['b-pos', 'imp-pos'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = posOptsNone;
      if (prev) el.value = prev;
    }
  });
  const filterPos = '<option value="">كل نقاط البيع</option>' + state.pos.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
  ['v-filter-pos', 'rep-pos', 'ld-filter-pos'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = filterPos;
      if (prev) el.value = prev;
    }
  });
  const ldPos = document.getElementById('ld-pos');
  if (ldPos) {
    const prev = ldPos.value;
    ldPos.innerHTML = '<option value="">-- صندوق عام / مصروف --</option>' + state.pos.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
    if (prev) ldPos.value = prev;
  }
  const uPos = document.getElementById('u-reseller');
  if (uPos) {
    const prev = uPos.value;
    uPos.innerHTML = '<option value="">-- اختر نقطة بيع --</option>' + state.pos.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
    if (prev) uPos.value = prev;
  }

  const body = document.getElementById('pos-body');
  if (!body) return;
  const typeNames = { pos: 'نقطة بيع', reseller: 'موزع', main_cash: 'الصندوق الأساسي', wallet: 'محفظة' };
  body.innerHTML = !state.pos.length
    ? '<tr><td colspan="6" class="empty-state">لا توجد نقاط بيع مسجلة</td></tr>'
    : state.pos.map((p) => `
      <tr>
        <td data-label="الرقم" class="mono">${esc(p.pos_code || `#${p.id}`)}</td>
        <td data-label="الاسم"><strong>${esc(p.name)}</strong><div class="field-hint">${esc(typeNames[p.pos_type] || p.pos_type)}</div></td>
        <td data-label="العمولة" class="num">${fmtNum(p.commission_percent)}${p.commission_mode === 'percent' ? '%' : ''}</td>
        <td data-label="بادئة / نهاية" class="mono">${esc(p.card_prefix || '-')} / ${esc(p.card_suffix || '-')}</td>
        <td data-label="الحالة">${p.is_active ? '<span class="badge badge-active">نشطة</span>' : '<span class="badge badge-disabled">معطلة</span>'}</td>
        <td data-label="إجراءات">
          <button type="button" class="btn btn-secondary btn-sm" onclick="editPos(${p.id})">تعديل</button>
          <button type="button" class="btn btn-danger btn-sm" onclick="deletePos(${p.id})">حذف</button>
        </td>
      </tr>
    `).join('');
}

function editPos(id) {
  const p = state.pos.find((x) => x.id === id);
  if (!p) return;
  document.getElementById('pos-id').value = p.id;
  document.getElementById('pos-name').value = p.name;
  document.getElementById('pos-code').value = p.pos_code || '';
  document.getElementById('pos-type').value = p.pos_type || 'pos';
  document.getElementById('pos-phone').value = p.phone || '';
  document.getElementById('pos-loc').value = p.location || '';
  document.getElementById('pos-comm').value = p.commission_percent || 0;
  document.getElementById('pos-comm-mode').value = p.commission_mode || 'percent';
  document.getElementById('pos-prefix').value = p.card_prefix || '';
  document.getElementById('pos-suffix').value = p.card_suffix || '';
  document.getElementById('pos-notes').value = p.notes || '';
  document.getElementById('pos-alerts').checked = !!p.alerts_enabled;
  document.getElementById('pos-active').checked = !!p.is_active;
}

document.getElementById('pos-reset-btn').addEventListener('click', () => {
  document.getElementById('pos-form').reset();
  document.getElementById('pos-id').value = '';
});

document.getElementById('pos-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('pos-id').value;
  const payload = {
    name: document.getElementById('pos-name').value.trim(),
    pos_code: document.getElementById('pos-code').value.trim() || null,
    pos_type: document.getElementById('pos-type').value,
    phone: document.getElementById('pos-phone').value.trim() || null,
    location: document.getElementById('pos-loc').value.trim() || null,
    commission_percent: Number(document.getElementById('pos-comm').value || 0),
    commission_mode: document.getElementById('pos-comm-mode').value,
    card_prefix: document.getElementById('pos-prefix').value.trim() || null,
    card_suffix: document.getElementById('pos-suffix').value.trim() || null,
    notes: document.getElementById('pos-notes').value.trim() || null,
    alerts_enabled: document.getElementById('pos-alerts').checked,
    is_active: document.getElementById('pos-active').checked,
  };
  try {
    if (id) await api(`/api/pos/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/pos', { method: 'POST', body: JSON.stringify(payload) });
    toast('تم حفظ نقطة البيع');
    document.getElementById('pos-reset-btn').click();
    await loadPos();
  } catch (err) {
    toast(err.message, true);
  }
});

async function deletePos(id) {
  if (!confirm('حذف نقطة البيع هذه؟')) return;
  try {
    await api(`/api/pos/${id}`, { method: 'DELETE' });
    toast('تم الحذف');
    await loadPos();
  } catch (err) {
    toast(err.message, true);
  }
}

// ---- Promotions ----
async function loadPromotions() {
  state.promotions = await api('/api/promotions');
  const bPromo = document.getElementById('b-promo');
  if (bPromo) {
    const prev = bPromo.value;
    bPromo.innerHTML = '<option value="">-- بدون عرض ترويجي --</option>' +
      state.promotions.filter((p) => p.is_active).map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
    if (prev) bPromo.value = prev;
  }
  const body = document.getElementById('prm-body');
  if (!body) return;
  const typeAr = { free_every_n: 'مجاني كل N كرت', random_free: 'عشوائي مجاني', bonus_code: 'كود مكافأة' };
  body.innerHTML = !state.promotions.length
    ? '<tr><td colspan="5" class="empty-state">لا توجد عروض مسجلة بعد</td></tr>'
    : state.promotions.map((p) => `
      <tr>
        <td data-label="الاسم"><strong>${esc(p.name)}</strong></td>
        <td data-label="النوع">${esc(typeAr[p.promo_type] || p.promo_type)}</td>
        <td data-label="العدد" class="num">${fmtNum(p.every_n)} / ${fmtNum(p.free_count)}</td>
        <td data-label="الحالة">${p.is_active ? '<span class="badge badge-active">مفعّل</span>' : '<span class="badge badge-disabled">معطل</span>'}</td>
        <td data-label="إجراء">
          <button type="button" class="btn btn-danger btn-sm" onclick="deletePromotion(${p.id})">حذف</button>
        </td>
      </tr>
    `).join('');
}

document.getElementById('b-manage-promos-btn').addEventListener('click', () => {
  loadPromotions();
  document.getElementById('promos-modal').classList.add('open');
});
document.getElementById('prm-close').addEventListener('click', () => document.getElementById('promos-modal').classList.remove('open'));
document.getElementById('prm-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const id = document.getElementById('prm-id').value;
    const payload = {
      name: document.getElementById('prm-name').value.trim(),
      promo_type: document.getElementById('prm-type').value,
      every_n: Number(document.getElementById('prm-every').value || 0),
      free_count: Number(document.getElementById('prm-free').value || 1),
      bonus_code_prefix: document.getElementById('prm-prefix').value.trim() || null,
      bonus_note: document.getElementById('prm-note').value.trim() || null,
      is_active: document.getElementById('prm-active').checked,
    };
    if (id) await api(`/api/promotions/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/promotions', { method: 'POST', body: JSON.stringify(payload) });
    document.getElementById('prm-form').reset();
    document.getElementById('prm-id').value = '';
    toast('تم حفظ العرض الترويجي');
    await loadPromotions();
  } catch (err) {
    toast(err.message, true);
  }
});

async function deletePromotion(id) {
  if (!confirm('حذف هذا العرض؟')) return;
  try {
    await api(`/api/promotions/${id}`, { method: 'DELETE' });
    toast('تم حذف العرض');
    await loadPromotions();
  } catch (err) {
    toast(err.message, true);
  }
}

// ---- Batches & Quick Modals ----
function applyProfileDefaultTemplate() {
  const pid = Number(document.getElementById('b-profile')?.value || 0);
  const prof = state.profiles.find((p) => p.id === pid);
  const bTpl = document.getElementById('b-template');
  if (!bTpl) return;
  if (prof?.default_template_id && [...bTpl.options].some((o) => Number(o.value) === prof.default_template_id)) {
    bTpl.value = String(prof.default_template_id);
  } else {
    bTpl.value = BUILTIN_SIMPLE_TEMPLATE_ID;
  }
  renderBatchTemplatePreview();
}

document.getElementById('b-profile').addEventListener('change', applyProfileDefaultTemplate);
document.getElementById('b-template').addEventListener('change', () => renderBatchTemplatePreview());
document.getElementById('b-pos').addEventListener('change', (e) => {
  const posId = Number(e.target.value || 0);
  const pos = state.pos.find((p) => p.id === posId);
  if (pos) {
    document.getElementById('b-prefix').value = pos.card_prefix || '';
    document.getElementById('b-suffix').value = pos.card_suffix || '';
  }
});
document.getElementById('b-append-mode').addEventListener('change', (e) => {
  const isAppend = e.target.value === 'append';
  document.getElementById('b-append-wrap').style.display = isAppend ? 'flex' : 'none';
  document.getElementById('b-new-code-wrap').style.display = isAppend ? 'none' : 'flex';
});

// Quick + Profile
document.getElementById('b-quick-prof-btn').addEventListener('click', () => document.getElementById('quick-profile-modal').classList.add('open'));
document.getElementById('qp-close').addEventListener('click', () => document.getElementById('quick-profile-modal').classList.remove('open'));
document.getElementById('qp-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const pr = Number(document.getElementById('qp-price').value || 0);
    const created = await api('/api/profiles', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('qp-name').value.trim(),
        mikrotik_group: document.getElementById('qp-group').value.trim(),
        price: pr, accounting_price: pr, printed_price: pr,
        validity_sec: Math.round(Number(document.getElementById('qp-val').value || 0) * 3600),
        uptime_limit_sec: Math.round(Number(document.getElementById('qp-up').value || 0) * 60),
        quota_limit_bytes: Math.round(Number(document.getElementById('qp-quota').value || 0) * 1048576),
      }),
    });
    document.getElementById('quick-profile-modal').classList.remove('open');
    document.getElementById('qp-form').reset();
    await loadProfiles();
    document.getElementById('b-profile').value = String(created.id);
    toast(`تمت إضافة الباقة ${created.name}`);
  } catch (err) {
    toast(err.message, true);
  }
});

// Quick + POS
document.getElementById('b-quick-pos-btn').addEventListener('click', () => document.getElementById('quick-pos-modal').classList.add('open'));
document.getElementById('qpos-close').addEventListener('click', () => document.getElementById('quick-pos-modal').classList.remove('open'));
document.getElementById('qpos-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const created = await api('/api/pos', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('qpos-name').value.trim(),
        card_prefix: document.getElementById('qpos-prefix').value.trim() || null,
        card_suffix: document.getElementById('qpos-suffix').value.trim() || null,
        commission_percent: Number(document.getElementById('qpos-comm').value || 0),
        phone: document.getElementById('qpos-phone').value.trim() || null,
      }),
    });
    document.getElementById('quick-pos-modal').classList.remove('open');
    document.getElementById('qpos-form').reset();
    await loadPos();
    document.getElementById('b-pos').value = String(created.id);
    document.getElementById('b-prefix').value = created.card_prefix || '';
    document.getElementById('b-suffix').value = created.card_suffix || '';
    toast(`تمت إضافة نقطة البيع ${created.name}`);
  } catch (err) {
    toast(err.message, true);
  }
});

async function loadBatches() {
  state.batches = await api('/api/batches');
  const appendOpts = state.batches.map((b) => `<option value="${b.id}">${esc(b.batch_code)} — ${esc(b.profile_name)} (${fmtNum(b.quantity)})</option>`).join('');
  ['b-append-id', 'imp-append-batch'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.innerHTML = (id === 'imp-append-batch' ? '<option value="">-- دفعة استيراد جديدة --</option>' : '') + appendOpts;
    }
  });
  const filterB = '<option value="">كل الدفعات</option>' + state.batches.map((b) => `<option value="${b.id}">${esc(b.batch_code)}</option>`).join('');
  ['v-filter-batch', 'exp-batch'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = filterB;
      if (prev) el.value = prev;
    }
  });

  const renderRows = (targetId) => {
    const body = document.getElementById(targetId);
    if (!body) return;
    body.innerHTML = !state.batches.length
      ? '<tr><td colspan="7" class="empty-state">لا توجد دفعات مولّدة بعد</td></tr>'
      : state.batches.map((b) => `
        <tr>
          <td data-label="الدفعة"><strong class="mono">${esc(b.batch_code)}</strong><div class="field-hint">${esc(b.note || '')}</div></td>
          <td data-label="الباقة / النقطة">${esc(b.profile_name)}<div class="field-hint">${esc(b.pos_name || 'عام')}</div></td>
          <td data-label="الكمية" class="num">${fmtNum(b.quantity)}</td>
          <td data-label="الحالات" class="num">${fmtNum(b.unused_count)} / ${fmtNum(b.active_count)} / ${fmtNum(b.expired_count)}</td>
          <td data-label="طبعات" class="num">${fmtNum(b.print_count || 1)}</td>
          <td data-label="الحالة">${b.is_archived ? '<span class="badge badge-warn">مؤرشفة</span>' : b.is_frozen ? '<span class="badge badge-disabled">مجمدة</span>' : '<span class="badge badge-active">نشطة</span>'}</td>
          <td data-label="إجراءات">
            <button type="button" class="btn btn-primary btn-sm" onclick="reprintBatch(${b.id}, 'template')">طباعة</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="downloadBatchPdf(${b.id}, '', '${esc(b.batch_code)}', this)" title="تنزيل PDF حقيقي بألوان أصلية">⬇ PDF</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="downloadBatchCsv(${b.id}, '${esc(b.batch_code)}', this)" title="تصدير Excel CSV">⬇ CSV</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="toggleFreeze(${b.id}, ${!b.is_frozen})">${b.is_frozen ? 'فك' : 'تجميد'}</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="toggleArchiveBatch(${b.id}, ${!b.is_archived})">${b.is_archived ? 'استعادة' : 'أرشفة'}</button>
          </td>
        </tr>
      `).join('');
  };
  renderRows('batches-body');
  renderRows('vtab-batches-body');
}

async function loadPrintLogs() {
  state.printLogs = await api('/api/batches/print-logs');
  const body = document.getElementById('print-logs-body');
  if (!body) return;
  const modeMap = { generate: 'إنشاء', append: 'إلحاق', reprint: 'إعادة طباعة', sequential: 'متسلسل', fast_chunk: 'ضخم مجزأ', single: 'كرت واحد' };
  body.innerHTML = !state.printLogs.length
    ? '<tr><td colspan="5" class="empty-state">لا توجد عمليات طباعة بعد</td></tr>'
    : state.printLogs.map((l) => `
      <tr>
        <td data-label="الدفعة" class="mono">${esc(l.batch_code)}</td>
        <td data-label="الباقة">${esc(l.profile_name)}</td>
        <td data-label="العدد" class="num">${fmtNum(l.cards_count)}</td>
        <td data-label="الوضع">${esc(modeMap[l.print_mode] || l.print_mode)}</td>
        <td data-label="التاريخ" class="num">${fmtTime(l.printed_at)}</td>
      </tr>
    `).join('');
}

document.getElementById('batch-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const submitBtn = e.submitter || e.target?.querySelector('button[type="submit"]');
  const isAppend = document.getElementById('b-append-mode').value === 'append';
  const rawSelTpl = document.getElementById('b-template').value;
  const payload = {
    profile_id: Number(document.getElementById('b-profile').value),
    reseller_id: Number(document.getElementById('b-pos').value || 0) || null,
    quantity: Number(document.getElementById('b-qty').value),
    prefix: document.getElementById('b-prefix').value.trim() || null,
    suffix: document.getElementById('b-suffix').value.trim() || null,
    note: document.getElementById('b-note').value.trim() || null,
    promo_id: Number(document.getElementById('b-promo').value || 0) || null,
    append_batch_id: isAppend ? (Number(document.getElementById('b-append-id').value || 0) || null) : null,
    username_len: Number(document.getElementById('b-ulen').value || 8),
    charset: document.getElementById('b-charset').value,
    password_mode: document.getElementById('b-pwmode').value,
    password_len: Number(document.getElementById('b-pwlen').value || 6),
    password_charset: document.getElementById('b-pwcharset').value,
    batch_code: document.getElementById('b-code').value.trim() || null,
    template_id: rawSelTpl === BUILTIN_SIMPLE_TEMPLATE_ID ? null : (Number(rawSelTpl || 0) || null),
  };
  await withBusy(
    `جاري توليد ${fmtNum(payload.quantity)} كرت...`,
    'يتم إنشاء الأكواد الفريدة وحفظ الدفعة في قاعدة البيانات...',
    async () => {
      try {
        const res = await api('/api/batches', { method: 'POST', body: JSON.stringify(payload) });
        if (rawSelTpl === BUILTIN_SIMPLE_TEMPLATE_ID) res._selectedTplId = BUILTIN_SIMPLE_TEMPLATE_ID;
        res.profile_id = payload.profile_id;
        toast(`تم توليد ${fmtNum(res.cards.length)} كرت في الدفعة ${res.batch_code}`);
        await Promise.all([loadBatches(), loadPrintLogs()]);
        const pmode = document.getElementById('b-print-mode').value;
        if (pmode !== 'none') {
          openPrintPreview(res, pmode === 'fast_chunk' ? 'template' : pmode);
        }
      } catch (err) {
        toast(err.message, true);
      }
    },
    submitBtn,
  );
});

async function toggleFreeze(id, freeze) {
  try {
    await api(`/api/batches/${id}/freeze`, { method: 'POST', body: JSON.stringify({ is_frozen: freeze }) });
    toast(freeze ? 'تم تجميد الدفعة' : 'تم فك التجميد');
    await loadBatches();
  } catch (err) {
    toast(err.message, true);
  }
}

async function toggleArchiveBatch(id, arch) {
  try {
    await api(`/api/batches/${id}/archive`, { method: 'POST', body: JSON.stringify({ is_archived: arch }) });
    toast(arch ? 'تمت أرشفة الدفعة وكروتها' : 'تمت استعادة الدفعة');
    await Promise.all([loadBatches(), loadVouchersTab()]);
  } catch (err) {
    toast(err.message, true);
  }
}

async function reprintBatch(id, mode = 'template') {
  await withBusy(
    'جاري تحميل الدفعة للطباعة...',
    'يتم جلب بيانات وكروت الدفعة للمعاينة...',
    async () => {
      try {
        const res = await api(`/api/batches/${id}/print`);
        const prof = state.profiles.find((p) => p.name === res.profile_name);
        if (prof) res.profile_id = prof.id;
        openPrintPreview(res, mode);
      } catch (err) {
        toast(err.message, true);
      }
    },
  );
}

// ---- Studio V2 Card Templates (Single-Screen Studio + Modal Picker + Interactive Rulers & Duplex Test Print) ----
const BASE_PX_PER_MM = 3.7795275591;

function parseTplConfig(tpl) {
  try { return JSON.parse(tpl?.config_json || '{}'); } catch { return {}; }
}

function normalizeTplType(rawType) {
  if (!rawType || rawType === 'a4_grid' || rawType === 'a4_image_overlay') return 'a4_scratch';
  return rawType;
}

function defaultFieldState(key) {
  const defaults = {
    text1: { show: false, side: 'front', text: 'شبكة القناص', label: '', show_label: false, show_unit: true, x: 50, y: 14, size: 11, color: '#0EA5E9', font: 'sans', bold: true, font_weight: 800, italic: false, letter_spacing: 0 },
    text2: { show: false, side: 'front', text: 'كروت إنترنت سريعة', label: '', show_label: false, show_unit: true, x: 50, y: 91, size: 8, color: '#475569', font: 'sans', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    text3: { show: false, side: 'front', text: 'للدعم الفني: 772432226', label: '', show_label: false, show_unit: true, x: 50, y: 94, size: 7, color: '#64748B', font: 'sans', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    username: { show: true, side: 'front', label: '', show_label: false, show_unit: true, x: 50, y: 50, size: 15, color: '#020617', font: 'mono', bold: true, font_weight: 800, italic: false, letter_spacing: 0.5 },
    password: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 50, y: 66, size: 10, color: '#334155', font: 'mono', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    serial: { show: false, side: 'front', label: '#', show_label: false, show_unit: true, x: 84, y: 89, size: 8, color: '#64748B', font: 'mono', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    batch: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 25, y: 89, size: 8, color: '#64748B', font: 'mono', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    print_count: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 48, y: 89, size: 8, color: '#64748B', font: 'mono', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    print_date: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 50, y: 10, size: 7, color: '#64748B', font: 'mono', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    pos: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 20, y: 89, size: 8, color: '#64748B', font: 'sans', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    profile: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 18, y: 27, size: 9, color: '#0F172A', font: 'sans', bold: true, font_weight: 700, italic: false, letter_spacing: 0 },
    price: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 84, y: 27, size: 10, color: '#047857', font: 'sans', bold: true, font_weight: 700, italic: false, letter_spacing: 0 },
    uptime: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 42, y: 79, size: 8, color: '#475569', font: 'sans', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    validity: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 70, y: 79, size: 8, color: '#475569', font: 'sans', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    quota: { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 72, y: 79, size: 8, color: '#475569', font: 'sans', bold: false, font_weight: 500, italic: false, letter_spacing: 0 },
    qr: { show: false, side: 'front', x: 18, y: 56, w_mm: 13, h_mm: 13 },
    logo: { show: false, side: 'front', x: 84, y: 14, w_mm: 10, h_mm: 10 },
  };
  return { ...(defaults[key] || { show: false, side: 'front', label: '', show_label: false, show_unit: true, x: 50, y: 50, size: 10, color: '#0F172A', font: 'sans', font_weight: 500, letter_spacing: 0 }) };
}

function hydrateStudioFields(rawFields = {}) {
  const out = {};
  for (const def of STUDIO_FIELD_DEFS) {
    const base = defaultFieldState(def.key);
    const inc = rawFields[def.key] || {};
    const merged = { ...base, ...inc };
    if (def.key === 'qr' && !inc.w_mm && inc.size) {
      const mm = Math.max(8, Math.min(30, Math.round(Number(inc.size) * 0.3)));
      merged.w_mm = mm;
      merged.h_mm = mm;
    }
    if (!merged.side) merged.side = 'front';
    if (merged.show_unit === undefined) merged.show_unit = true;
    if (merged.show_label === undefined) merged.show_label = false;
    if (merged.font_weight === undefined) merged.font_weight = merged.bold ? 800 : (base.font_weight || 500);
    merged.bold = Number(merged.font_weight) >= 700;
    if (merged.letter_spacing === undefined) merged.letter_spacing = 0;
    out[def.key] = merged;
  }
  return out;
}

function setStudioDirty(flag) {
  state.studioDirty = !!flag;
  const badge = document.getElementById('tpl-dirty-badge');
  if (badge) badge.style.display = state.studioDirty ? 'inline-flex' : 'none';
}

function pushStudioUndo() {
  const snap = JSON.stringify(state.studioFields);
  const top = state.studioUndoStack[state.studioUndoStack.length - 1];
  if (top === snap) return;
  state.studioUndoStack.push(snap);
  if (state.studioUndoStack.length > 30) state.studioUndoStack.shift();
}

function popStudioUndo() {
  if (!state.studioUndoStack.length) return;
  try {
    state.studioFields = JSON.parse(state.studioUndoStack.pop());
    if (state.studioSelectedKey && !state.studioFields[state.studioSelectedKey]?.show) {
      state.studioSelectedKey = null;
    }
    setStudioDirty(true);
    populateElementInspector();
    renderQuickElementsPanel();
    renderTemplateDesigner();
    toast('تم التراجع عن آخر تعديل');
  } catch {}
}

function clampNum(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

function roundHalfMm(mm) {
  return Math.round(mm * 2) / 2;
}

function computeA4Metrics(cfg, tplType) {
  const normType = normalizeTplType(tplType);
  const isTable = normType === 'a4_table';
  const pageW = 210, pageH = 297;
  const numOr = (v, fallback) => (v === undefined || v === null || v === '') ? fallback : Number(v);
  const marginSide = Math.max(0, numOr(cfg.margin_side_mm, 7));
  const marginTop = Math.max(0, numOr(cfg.margin_top_mm, 8));
  const gapX = Math.max(0, numOr(cfg.gap_x_mm, 3));
  const gapY = Math.max(0, numOr(cfg.gap_y_mm, 3));
  const availW = Math.max(20, pageW - marginSide * 2);
  const availH = Math.max(20, pageH - marginTop * 2);

  let cardW = numOr(cfg.card_width_mm, 64) || 64;
  let cardH = numOr(cfg.card_height_mm, 42) || 42;
  if (isTable) {
    const manualW = Number(cfg.manual_card_width_mm || 0);
    const reqCols = Math.max(1, Math.min(10, Number(cfg.columns || 4)));
    cardW = manualW > 0 ? manualW : Math.floor(((availW - gapX * (reqCols - 1)) / reqCols) * 10) / 10;
    const rowsLen = (Array.isArray(cfg.rows) ? cfg.rows : DEFAULT_TABLE_ROWS).filter((r) => r.enabled).length || 5;
    const pad = Number(cfg.center_split?.cell_padding_px ?? 3);
    const fz = Number(cfg.font_size || 10);
    const estPx = rowsLen * (fz * 1.4 + pad * 2 + 2) + 8;
    cardH = Math.max(10, Math.round(estPx * 0.264583 * 10) / 10);
  }
  const cols = isTable && !(Number(cfg.manual_card_width_mm || 0) > 0)
    ? Math.max(1, Math.min(10, Number(cfg.columns || 4)))
    : Math.max(1, Math.floor((availW + gapX + 1e-6) / (cardW + gapX)));
  const rows = Math.max(1, Math.floor((availH + gapY + 1e-6) / (cardH + gapY)));
  return { pageW, pageH, marginSide, marginTop, gapX, gapY, cardW, cardH, cols, rows, perPage: cols * rows };
}

function populateTplProfileLink() {
  const tplId = Number(document.getElementById('tpl-id')?.value || 0);
  const currentLinked = tplId ? state.profiles.find((p) => Number(p.default_template_id) === tplId) : null;
  const optsHtml = '<option value="">-- غير مرتبط بباقة --</option>'
    + state.profiles.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
  ['tpl-link-profile', 'tpl-top-profile'].forEach((sid) => {
    const sel = document.getElementById(sid);
    if (sel) {
      sel.innerHTML = optsHtml;
      sel.value = currentLinked ? String(currentLinked.id) : '';
    }
  });
}

async function loadTemplates() {
  state.templates = await api('/api/templates');
  const tplOpts = state.templates.map((t) => `<option value="${t.id}">${esc(t.name)}</option>`).join('');
  const simpleOpt = `<option value="${BUILTIN_SIMPLE_TEMPLATE_ID}">قالب بيانات كروت بسيط (بدون صور)</option>`;
  const tplSel = document.getElementById('tpl-select');
  if (tplSel) {
    const prev = tplSel.value;
    tplSel.innerHTML = tplOpts;
    if (prev && [...tplSel.options].some((o) => o.value === prev)) tplSel.value = prev;
  }
  ['b-template', 'pm-template-sel', 'hs-tpl'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = simpleOpt + tplOpts;
      if (prev && [...el.options].some((o) => o.value === prev)) el.value = prev;
    }
  });
  const instTpl = document.getElementById('inst-tpl');
  if (instTpl) {
    const prev = instTpl.value;
    instTpl.innerHTML = '<option value="__auto__">تلقائي (قالب الباقة المربوط أو البسيط بدون صور)</option>' + simpleOpt + tplOpts;
    if (prev && [...instTpl.options].some((o) => o.value === prev)) instTpl.value = prev;
  }
  const profTpl = document.getElementById('p-default-tpl');
  if (profTpl) {
    const prev = profTpl.value;
    profTpl.innerHTML = '<option value="">-- قالب بيانات بسيط افتراضياً --</option>' + tplOpts;
    if (prev) profTpl.value = prev;
  }
  const impTpl = document.getElementById('imp-tpl');
  if (impTpl) impTpl.innerHTML = '<option value="">-- قالب افتراضي --</option>' + tplOpts;

  const curId = document.getElementById('tpl-id')?.value;
  if (state.templates.length && !curId) {
    fillTemplateForm(state.templates[0]);
  } else {
    populateTplProfileLink();
  }
  applyProfileDefaultTemplate();
}

function setStudioSide(side) {
  state.tplSidePreview = side === 'back' ? 'back' : 'front';
  const fBtn = document.getElementById('st-side-front');
  const bBtn = document.getElementById('st-side-back');
  if (fBtn) fBtn.classList.toggle('active', state.tplSidePreview === 'front');
  if (bBtn) bBtn.classList.toggle('active', state.tplSidePreview === 'back');
  const mSide = document.getElementById('elm-modal-side');
  if (mSide) mSide.textContent = state.tplSidePreview === 'back' ? 'الوجه الخلفي' : 'الوجه الأمامي';

  if (state.studioSelectedKey) {
    const selF = state.studioFields[state.studioSelectedKey];
    if (!selF || !selF.show || (selF.side || 'front') !== state.tplSidePreview) {
      state.studioSelectedKey = null;
    }
  }
  populateElementInspector();
  renderQuickElementsPanel();
  renderTemplateDesigner();
}

function switchInspectorTab(tabName) {
  document.querySelectorAll('.ins-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.instab === tabName);
  });
  document.querySelectorAll('.ins-pane').forEach((pane) => {
    pane.classList.toggle('active', pane.id === `ins-pane-${tabName}`);
  });
}

function fillTemplateForm(tpl) {
  const cfg = parseTplConfig(tpl);
  const normType = normalizeTplType(tpl?.template_type);
  document.getElementById('tpl-id').value = tpl?.id || '';
  document.getElementById('tpl-name').value = tpl?.name || '';
  const topName = document.getElementById('tpl-top-name');
  if (topName) topName.value = tpl?.name || '';
  document.getElementById('tpl-type').value = normType;
  if (document.getElementById('tpl-select') && tpl?.id) {
    document.getElementById('tpl-select').value = String(tpl.id);
  }
  document.getElementById('tpl-qr-tpl').value = cfg.qr_url_template || 'http://hotspot.local/login?username={username}&password={password}';
  document.getElementById('tpl-unit-currency').value = cfg.unit_currency || 'RY';

  document.getElementById('tpl-w-mm').value = cfg.card_width_mm || 64;
  document.getElementById('tpl-h-mm').value = cfg.card_height_mm || 42;
  document.getElementById('tpl-gap-x').value = cfg.gap_x_mm ?? 3;
  document.getElementById('tpl-gap-y').value = cfg.gap_y_mm ?? 3;
  document.getElementById('tpl-margin-side').value = cfg.margin_side_mm ?? 7;
  document.getElementById('tpl-margin-top').value = cfg.margin_top_mm ?? 8;
  document.getElementById('tpl-border-w').value = cfg.border_width_px ?? 1;
  document.getElementById('tpl-border-color').value = cfg.border_color || cfg.accent_color || '#0EA5E9';
  document.getElementById('tpl-show-border').checked = cfg.show_border !== false;
  document.getElementById('tpl-cut-marks').checked = cfg.cut_marks !== false;
  document.getElementById('tpl-enable-bg').checked = cfg.enable_bg !== false || !!(tpl?.front_image_path || tpl?.back_image_path);
  document.getElementById('tpl-duplex').checked = !!cfg.duplex;
  document.getElementById('tpl-show-unit').checked = cfg.show_unit !== false;
  const gLblEl = document.getElementById('st-show-labels');
  if (gLblEl) gLblEl.checked = !!cfg.global_show_labels;

  // Table mode controls
  document.getElementById('tc-cols').value = cfg.columns || 4;
  document.getElementById('tc-manual-w').value = cfg.manual_card_width_mm || 0;
  document.getElementById('tc-font-size').value = cfg.font_size || 10;
  document.getElementById('tc-line-w').value = cfg.center_split?.line_width_px || 1;
  document.getElementById('tc-cell-pad').value = cfg.center_split?.cell_padding_px ?? 3;
  document.getElementById('tc-border-color').value = cfg.border_color || '#0EA5E9';
  document.getElementById('tc-split-en').checked = cfg.center_split?.enabled !== false;
  document.getElementById('tc-col-lines').checked = cfg.center_split?.col_lines !== false;
  document.getElementById('tc-row-lines').checked = cfg.center_split?.row_lines !== false;
  document.getElementById('tc-show-label').checked = cfg.show_label !== false;
  renderTableRowsEditor(Array.isArray(cfg.rows) ? cfg.rows : DEFAULT_TABLE_ROWS.map((r) => ({ ...r })));

  // Thermal controls
  document.getElementById('th-brand').value = cfg.brand_title || 'شبكة القناص';
  document.getElementById('th-footer').value = cfg.footer_note || 'شكراً لاستخدامكم شبكتنا';
  document.getElementById('th-show-qr').checked = cfg.show_qr !== false;
  document.getElementById('th-show-pw').checked = cfg.show_password !== false;
  document.getElementById('th-show-price').checked = cfg.show_price !== false;
  document.getElementById('th-show-limits').checked = cfg.show_limits !== false;
  document.getElementById('th-show-serial').checked = cfg.show_serial !== false;
  document.getElementById('th-show-pos').checked = cfg.show_pos !== false;

  // Page numbering & page margin note
  document.getElementById('tpl-pnum-show').checked = cfg.page_number?.show !== false;
  document.getElementById('tpl-pnum-x').value = cfg.page_number?.x ?? 50;
  document.getElementById('tpl-pnum-y').value = cfg.page_number?.y ?? 97;
  document.getElementById('tpl-pnum-size').value = cfg.page_number?.size ?? 9;
  document.getElementById('tpl-pnote-show').checked = !!cfg.page_note?.show;
  document.getElementById('tpl-pnote-mode').value = cfg.page_note?.mode || 'batch_pos_date';
  document.getElementById('tpl-pnote-text').value = cfg.page_note?.text || '';
  document.getElementById('tpl-pnote-x').value = cfg.page_note?.x ?? 18;
  document.getElementById('tpl-pnote-y').value = cfg.page_note?.y ?? 4;
  document.getElementById('tpl-pnote-size').value = cfg.page_note?.size ?? 9;

  // Always reset Studio preview side to front, hydrate elements, clear undo stack & dirty state
  state.studioFields = hydrateStudioFields(cfg.fields || {});
  state.studioSelectedKey = null;
  state.studioUndoStack = [];
  setStudioDirty(false);
  populateTplProfileLink();
  renderAssetThumbs(tpl);
  toggleStudioSections();
  renderQuickElementsPanel();
  setStudioSide('front');
}

function renderQuickElementsPanel() {
  const box = document.getElementById('studio-quick-list');
  if (!box) return;
  const curSide = state.tplSidePreview || 'front';
  const defs = QUICK_ELEMENT_KEYS
    .map((k) => STUDIO_FIELD_DEFS.find((d) => d.key === k))
    .filter(Boolean);
  box.innerHTML = defs.map((def) => {
    const f = state.studioFields[def.key] || defaultFieldState(def.key);
    const activeOnCur = !!f.show && (f.side || 'front') === curSide;
    const onOther = !!f.show && (f.side || 'front') !== curSide;
    const isSel = state.studioSelectedKey === def.key && activeOnCur;
    const sideHint = onOther ? `<span class="qe-side-tag">${curSide === 'front' ? 'خلف' : 'أمام'}</span>` : '';
    return `
      <div class="qe-item${isSel ? ' active' : ''}" data-qe-row="${def.key}">
        <label>
          <input type="checkbox" data-qe-key="${def.key}" ${activeOnCur ? 'checked' : ''}>
          <span>${esc(def.label)}</span>
        </label>
        ${sideHint}
      </div>
    `;
  }).join('');

  box.querySelectorAll('input[data-qe-key]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      const key = e.target.dataset.qeKey;
      pushStudioUndo();
      if (!state.studioFields[key]) state.studioFields[key] = defaultFieldState(key);
      if (e.target.checked) {
        state.studioFields[key].show = true;
        state.studioFields[key].side = state.tplSidePreview;
        state.studioSelectedKey = key;
        switchInspectorTab('element');
      } else {
        state.studioFields[key].show = false;
        if (state.studioSelectedKey === key) state.studioSelectedKey = null;
      }
      setStudioDirty(true);
      populateElementInspector();
      renderQuickElementsPanel();
      renderTemplateDesigner();
    });
  });

  box.querySelectorAll('.qe-item').forEach((row) => {
    row.addEventListener('click', (e) => {
      if (e.target.tagName === 'INPUT' || e.target.closest('label')) return;
      const key = row.dataset.qeRow;
      const f = state.studioFields[key];
      if (f?.show && (f.side || 'front') === curSide) {
        selectStudioElement(key, true);
      }
    });
  });
}

function renderAssetThumbs(tpl) {
  const renderOne = (elId, url, side) => {
    const el = document.getElementById(elId);
    if (!el) return;
    if (!url) {
      el.innerHTML = '<span class="field-hint">لا توجد صورة</span>';
      return;
    }
    el.innerHTML = `
      <img src="${esc(url)}" alt="${esc(side)}" class="asset-thumb">
      <button type="button" class="btn btn-danger btn-sm" onclick="removeTemplateImage('${side}')">إزالة</button>
    `;
  };
  renderOne('tpl-front-asset', tpl?.front_image_path, 'front');
  renderOne('tpl-back-asset', tpl?.back_image_path, 'back');
  renderOne('tpl-logo-asset', tpl?.logo_image_path, 'logo');
}

function renderElementsModalGrid() {
  const root = document.getElementById('studio-elements-groups');
  if (!root) return;
  const groups = [
    { id: 'card_data', title: 'بيانات الكرت' },
    { id: 'nums_dates', title: 'أرقام وتواريخ' },
    { id: 'extras', title: 'إضافات ونصوص حرة' },
  ];
  const curSide = state.tplSidePreview;
  root.innerHTML = groups.map((g) => {
    const items = STUDIO_FIELD_DEFS.filter((d) => d.group === g.id);
    return `
      <div class="elm-group">
        <div class="elm-group-title">${g.title}</div>
        <div class="elm-grid">
          ${items.map((def) => {
            const f = state.studioFields[def.key] || defaultFieldState(def.key);
            const activeOnCur = !!f.show && (f.side || 'front') === curSide;
            const otherHint = f.show && (f.side || 'front') !== curSide
              ? ` <span class="field-hint">(${curSide === 'front' ? 'على الخلف' : 'على الأمام'})</span>`
              : '';
            return `
              <label class="elm-card-chk">
                <input type="checkbox" data-elm-key="${def.key}" ${activeOnCur ? 'checked' : ''}>
                <span>${esc(def.label)}${otherHint}</span>
              </label>
            `;
          }).join('')}
        </div>
      </div>
    `;
  }).join('');

  root.querySelectorAll('input[data-elm-key]').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      const key = e.target.dataset.elmKey;
      pushStudioUndo();
      if (!state.studioFields[key]) state.studioFields[key] = defaultFieldState(key);
      if (e.target.checked) {
        state.studioFields[key].show = true;
        state.studioFields[key].side = state.tplSidePreview;
        state.studioSelectedKey = key;
        switchInspectorTab('element');
      } else {
        state.studioFields[key].show = false;
        if (state.studioSelectedKey === key) state.studioSelectedKey = null;
      }
      setStudioDirty(true);
      populateElementInspector();
      renderQuickElementsPanel();
      renderTemplateDesigner();
    });
  });
}

function populateElementInspector() {
  const emptyMsg = document.getElementById('el-empty-msg');
  const body = document.getElementById('el-props-body');
  if (!emptyMsg || !body) return;

  const key = state.studioSelectedKey;
  const f = key ? state.studioFields[key] : null;
  const def = key ? STUDIO_FIELD_DEFS.find((d) => d.key === key) : null;
  if (!key || !f || !f.show || !def) {
    emptyMsg.style.display = 'block';
    body.style.display = 'none';
    return;
  }

  emptyMsg.style.display = 'none';
  body.style.display = 'block';

  const type = document.getElementById('tpl-type').value;
  const m = computeA4Metrics(collectTemplateConfigFromForm(), type);
  document.getElementById('el-sel-badge').textContent = def.label;
  document.getElementById('el-side').value = f.side || 'front';
  document.getElementById('el-xmm').value = (Math.round(((f.x ?? 50) / 100) * m.cardW * 10) / 10);
  document.getElementById('el-ymm').value = (Math.round(((f.y ?? 50) / 100) * m.cardH * 10) / 10);

  const textGroup = document.getElementById('el-text-group');
  const mediaGroup = document.getElementById('el-media-group');
  if (def.isMedia) {
    textGroup.style.display = 'none';
    mediaGroup.style.display = 'block';
    document.getElementById('el-wmm').value = f.w_mm || 12;
    document.getElementById('el-hmm').value = f.h_mm || 12;
  } else {
    textGroup.style.display = 'block';
    mediaGroup.style.display = 'none';
    document.getElementById('el-text-lbl').textContent = def.isText ? 'النص الحر' : 'العنوان قبل القيمة';
    document.getElementById('el-text').value = def.isText ? (f.text ?? '') : (f.label ?? '');
    const showLblWrap = document.getElementById('el-show-label')?.closest('.check-row');
    if (showLblWrap) showLblWrap.style.display = def.isText ? 'none' : 'inline-flex';
    document.getElementById('el-show-label').checked = !!f.show_label;

    const unitWrap = document.getElementById('el-show-unit-link')?.closest('.check-row');
    if (unitWrap) unitWrap.style.display = def.hasUnit ? 'inline-flex' : 'none';
    document.getElementById('el-show-unit-link').checked = f.show_unit !== false;

    document.getElementById('el-font').value = f.font || 'sans';
    document.getElementById('el-size').value = f.size || 10;
    const weightVal = Number(f.font_weight || (f.bold ? 800 : 500));
    const weightEl = document.getElementById('el-weight');
    if (weightEl) weightEl.value = String(weightVal);
    const lsEl = document.getElementById('el-letter-spacing');
    if (lsEl) lsEl.value = Number(f.letter_spacing || 0);
    document.getElementById('el-color').value = f.color || '#0F172A';
    const boldChk = document.getElementById('el-bold');
    const itChk = document.getElementById('el-italic');
    boldChk.checked = weightVal >= 700 || !!f.bold;
    itChk.checked = !!f.italic;
    boldChk.closest('.day-chip')?.classList.toggle('active', boldChk.checked);
    itChk.closest('.day-chip')?.classList.toggle('active', !!f.italic);
  }
}

function selectStudioElement(key, openElementTab = true) {
  state.studioSelectedKey = key;
  populateElementInspector();
  renderQuickElementsPanel();
  if (key && openElementTab) switchInspectorTab('element');
  document.querySelectorAll('#tpl-live-stage .studio-drag-el').forEach((el) => {
    el.classList.toggle('selected', el.dataset.dragField === key);
  });
}

function renderTableRowsEditor(rows) {
  const body = document.getElementById('tc-rows-body');
  if (!body) return;
  const normRows = rows.length ? rows : DEFAULT_TABLE_ROWS;
  body.innerHTML = normRows.map((r, idx) => `
    <tr data-row-key="${esc(r.key)}">
      <td><input type="checkbox" class="tr-en" ${r.enabled ? 'checked' : ''}></td>
      <td>
        <input type="text" class="tr-label" value="${esc(r.label || '')}" style="width:100%;min-width:95px;margin-bottom:${r.key.startsWith('text') ? '4px' : '0'};">
        ${r.key.startsWith('text') ? `<input type="text" class="tr-val" value="${esc(r.value || '')}" placeholder="المحتوى" style="width:100%;min-width:95px;">` : ''}
      </td>
      <td style="white-space:nowrap;">
        <button type="button" class="btn btn-secondary btn-sm" onclick="moveTableRow(${idx}, -1)">▲</button>
        <button type="button" class="btn btn-secondary btn-sm" onclick="moveTableRow(${idx}, 1)">▼</button>
      </td>
    </tr>
  `).join('');
  body.querySelectorAll('input').forEach((el) => {
    el.addEventListener('input', () => { setStudioDirty(true); renderTemplateDesigner(); });
    el.addEventListener('change', () => { setStudioDirty(true); renderTemplateDesigner(); });
  });
}

function collectTableRowsFromEditor() {
  const rows = [];
  document.querySelectorAll('#tc-rows-body tr').forEach((tr) => {
    const key = tr.dataset.rowKey;
    rows.push({
      key,
      enabled: tr.querySelector('.tr-en').checked,
      label: tr.querySelector('.tr-label').value,
      value: tr.querySelector('.tr-val') ? tr.querySelector('.tr-val').value : '',
    });
  });
  return rows;
}

window.moveTableRow = function (idx, dir) {
  const rows = collectTableRowsFromEditor();
  const target = idx + dir;
  if (target < 0 || target >= rows.length) return;
  const tmp = rows[idx];
  rows[idx] = rows[target];
  rows[target] = tmp;
  setStudioDirty(true);
  renderTableRowsEditor(rows);
  renderTemplateDesigner();
};

function collectTemplateConfigFromForm() {
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  const fields = JSON.parse(JSON.stringify(state.studioFields || {}));
  const numVal = (id, fallback) => {
    const raw = document.getElementById(id)?.value;
    if (raw === undefined || raw === null || raw === '') return fallback;
    const n = Number(raw);
    return Number.isFinite(n) ? n : fallback;
  };
  const globalShowLabels = !!document.getElementById('st-show-labels')?.checked;

  const pageNumber = {
    show: document.getElementById('tpl-pnum-show').checked,
    x: numVal('tpl-pnum-x', 50),
    y: numVal('tpl-pnum-y', 97),
    size: numVal('tpl-pnum-size', 9),
  };
  const pageNote = {
    show: document.getElementById('tpl-pnote-show').checked,
    mode: document.getElementById('tpl-pnote-mode').value,
    text: document.getElementById('tpl-pnote-text').value,
    x: numVal('tpl-pnote-x', 18),
    y: numVal('tpl-pnote-y', 4),
    size: numVal('tpl-pnote-size', 9),
  };

  if (type === 'a4_table') {
    return {
      columns: numVal('tc-cols', 4),
      manual_card_width_mm: numVal('tc-manual-w', 0),
      font_size: numVal('tc-font-size', 10),
      show_border: document.getElementById('tpl-show-border').checked,
      border_width_px: numVal('tc-line-w', 1),
      border_color: document.getElementById('tc-border-color').value,
      center_split: {
        enabled: document.getElementById('tc-split-en').checked,
        col_lines: document.getElementById('tc-col-lines').checked,
        row_lines: document.getElementById('tc-row-lines').checked,
        line_width_px: numVal('tc-line-w', 1),
        cell_padding_px: numVal('tc-cell-pad', 3),
      },
      margin_side_mm: numVal('tpl-margin-side', 7),
      margin_top_mm: numVal('tpl-margin-top', 8),
      gap_x_mm: numVal('tpl-gap-x', 3),
      gap_y_mm: numVal('tpl-gap-y', 3),
      show_label: document.getElementById('tc-show-label').checked,
      global_show_labels: globalShowLabels,
      show_unit: document.getElementById('tpl-show-unit').checked,
      cut_marks: document.getElementById('tpl-cut-marks').checked,
      duplex: document.getElementById('tpl-duplex').checked,
      unit_currency: document.getElementById('tpl-unit-currency').value.trim() || 'RY',
      qr_url_template: document.getElementById('tpl-qr-tpl').value.trim(),
      rows: collectTableRowsFromEditor(),
      page_number: pageNumber,
      page_note: pageNote,
      fields,
    };
  }

  return {
    card_width_mm: numVal('tpl-w-mm', 64),
    card_height_mm: numVal('tpl-h-mm', 42),
    gap_x_mm: numVal('tpl-gap-x', 3),
    gap_y_mm: numVal('tpl-gap-y', 3),
    margin_side_mm: numVal('tpl-margin-side', 7),
    margin_top_mm: numVal('tpl-margin-top', 8),
    show_border: document.getElementById('tpl-show-border').checked,
    border_width_px: numVal('tpl-border-w', 1),
    border_color: document.getElementById('tpl-border-color').value,
    accent_color: document.getElementById('tpl-border-color').value,
    cut_marks: document.getElementById('tpl-cut-marks').checked,
    enable_bg: document.getElementById('tpl-enable-bg').checked,
    duplex: document.getElementById('tpl-duplex').checked,
    global_show_labels: globalShowLabels,
    show_unit: document.getElementById('tpl-show-unit').checked,
    unit_currency: document.getElementById('tpl-unit-currency').value.trim() || 'RY',
    qr_url_template: document.getElementById('tpl-qr-tpl').value.trim(),
    columns: 4,
    brand_title: document.getElementById('th-brand').value,
    footer_note: document.getElementById('th-footer').value,
    show_qr: document.getElementById('th-show-qr').checked,
    show_password: document.getElementById('th-show-pw').checked,
    show_price: document.getElementById('th-show-price').checked,
    show_limits: document.getElementById('th-show-limits').checked,
    show_serial: document.getElementById('th-show-serial').checked,
    show_pos: document.getElementById('th-show-pos').checked,
    page_number: pageNumber,
    page_note: pageNote,
    fields,
  };
}

function toggleStudioSections() {
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  const isTable = type === 'a4_table';
  const isThermal = type === 'thermal_58' || type === 'thermal_80';
  const dims = document.getElementById('st-card-dims-wrap');
  const imgs = document.getElementById('st-card-images');
  const tblOpts = document.getElementById('st-table-card-opts');
  const thOpts = document.getElementById('st-thermal-card-opts');
  if (dims) dims.style.display = (!isTable && !isThermal) ? 'grid' : 'none';
  if (imgs) imgs.style.display = (!isTable && !isThermal) ? 'block' : 'none';
  if (tblOpts) tblOpts.style.display = isTable ? 'block' : 'none';
  if (thOpts) thOpts.style.display = isThermal ? 'block' : 'none';
}

const SAMPLE_CARD = {
  serial_no: 1024,
  username: '84615523',
  password: '3829',
  profile_name: 'باقة ساعتين',
  pos_name: 'بقالة الأمل',
  price: 200,
  validity_sec: 86400,
  uptime_limit_sec: 7200,
  quota_limit_bytes: 524288000,
  batch_code: 'B-20261230',
  print_count: 1,
  created_at: Math.floor(Date.now() / 1000),
  is_free_promo: false,
  promo_code: null,
};

function makeQrUrl(cfg, card) {
  return (cfg.qr_url_template || 'http://hotspot.local/login?username={username}&password={password}')
    .replace('{username}', encodeURIComponent(card.username))
    .replace('{password}', encodeURIComponent(card.password || ''));
}

function hasSideFields(cfg, side) {
  const fields = cfg?.fields || {};
  return STUDIO_FIELD_DEFS.some((def) => {
    const f = fields[def.key];
    return f && f.show && (f.side || 'front') === side;
  });
}

function renderSimpleDataCardHtml(card, cfg, scalePxPerMm = 0) {
  const m = computeA4Metrics(cfg, 'simple_data');
  const wMm = Number(cfg.card_width_mm || m.cardW || 50);
  const hMm = Number(cfg.card_height_mm || m.cardH || 14.2);
  const mmToCss = (mm) => (scalePxPerMm > 0 ? `${(mm * scalePxPerMm).toFixed(1)}px` : `${mm}mm`);
  const ratio = scalePxPerMm > 0 ? (scalePxPerMm / BASE_PX_PER_MM) : 1;
  const pxScale = (px) => (px * ratio).toFixed(2);
  const hasPw = !!(card.password && String(card.password).trim());

  return `
    <div class="simple-data-card" style="width:${mmToCss(wMm)};height:${mmToCss(hMm)};">
      <div class="sdc-code" style="font-size:${pxScale(hasPw ? 11.5 : 13)}px;">${esc(card.username)}</div>
      ${hasPw ? `<div class="sdc-pw" style="font-size:${pxScale(8.5)}px;">${esc(card.password)}</div>` : ''}
    </div>
  `;
}

function renderCardHtml(card, tplType, cfg, tplAssets, interactiveDrag = false, scalePxPerMm = 0, opts = {}) {
  const normType = normalizeTplType(tplType);
  if (normType === 'simple_data') {
    return renderSimpleDataCardHtml(card, cfg, scalePxPerMm);
  }
  const curTplAssets = tplAssets || {};
  const side = opts.side || 'front';
  const usePlaceholders = !!opts.placeholders;
  const globalLabelsOn = !!cfg.global_show_labels;
  const globalShowUnit = cfg.show_unit !== false;
  const curr = cfg.unit_currency || 'RY';
  const qrImg = window.QanasQR ? QanasQR.toSvg(makeQrUrl(cfg, card), 64) : '';
  const mmToCss = (mm) => scalePxPerMm > 0 ? `${(mm * scalePxPerMm).toFixed(1)}px` : `${mm}mm`;

  if (normType === 'thermal_80' || normType === 'thermal_58') {
    const showPw = cfg.show_password !== false && card.password;
    return `
      <div class="voucher-card" style="width:${normType === 'thermal_58' ? '50mm' : '70mm'};border-color:${esc(cfg.border_color || '#0EA5E9')};">
        <div class="vc-top" style="color:${esc(cfg.border_color || '#0EA5E9')};">
          <span>${esc(cfg.brand_title || 'شبكة القناص')}</span>
          <span>${cfg.show_price !== false && card.price ? `${fmtNum(card.price)} ${globalShowUnit ? esc(curr) : ''}` : ''}</span>
        </div>
        <div class="vc-body-row">
          <div style="flex:1;">
            <div class="vc-code-label">${esc(card.profile_name)}</div>
            <div class="vc-code">${esc(usePlaceholders ? '[اسم المستخدم]' : card.username)}</div>
            ${showPw ? `<div class="vc-pass">${globalLabelsOn ? 'المرور: ' : ''}${esc(usePlaceholders ? '[كلمة المرور]' : card.password)}</div>` : ''}
            ${card.is_free_promo ? `<div style="text-align:center;color:#047857;font-size:10px;font-weight:700;">★ ${esc(card.promo_code || 'كرت مجاني')} ★</div>` : ''}
          </div>
          ${cfg.show_qr !== false ? `<div class="vc-qr-wrap">${qrImg}</div>` : ''}
        </div>
        <div class="vc-meta">
          <span>${cfg.show_limits !== false ? (card.uptime_limit_sec ? fmtDuration(card.uptime_limit_sec) : 'مفتوح') : ''}</span>
          <span>${cfg.show_serial !== false && card.serial_no ? `#${fmtNum(card.serial_no)}` : ''}</span>
          <span>${cfg.show_pos !== false && card.pos_name ? esc(card.pos_name) : ''}</span>
        </div>
        ${cfg.footer_note ? `<div style="text-align:center;font-size:9px;color:#475569;margin-top:3px;">${esc(cfg.footer_note)}</div>` : ''}
      </div>
    `;
  }

  if (normType === 'a4_table' && side === 'front') {
    const metrics = computeA4Metrics(cfg, normType);
    const showBorder = cfg.show_border !== false;
    const bWidth = cfg.border_width_px ?? 1;
    const bColor = cfg.border_color || '#0EA5E9';
    const split = cfg.center_split || {};
    const splitOn = split.enabled !== false;
    const lineW = split.line_width_px || 1;
    const cellPad = split.cell_padding_px ?? 3;
    const showLbl = globalLabelsOn && cfg.show_label !== false;
    const valMap = {
      username: usePlaceholders ? '[اسم المستخدم]' : card.username,
      password: usePlaceholders ? '[كلمة المرور]' : (card.password || '-'),
      uptime: usePlaceholders ? '[الوقت]' : (card.uptime_limit_sec ? (globalShowUnit ? fmtDuration(card.uptime_limit_sec) : fmtNum(Math.round(card.uptime_limit_sec / 60))) : 'مفتوح'),
      validity: usePlaceholders ? '[الصلاحية]' : (card.validity_sec ? (globalShowUnit ? fmtDuration(card.validity_sec) : fmtNum(Math.round(card.validity_sec / 3600))) : 'مفتوحة'),
      quota: usePlaceholders ? '[التحميل]' : (card.quota_limit_bytes ? (globalShowUnit ? fmtBytes(card.quota_limit_bytes) : fmtNum(Math.round(card.quota_limit_bytes / 1048576))) : 'مفتوح'),
      price: usePlaceholders ? '[السعر]' : `${fmtNum(card.price || 0)}${globalShowUnit ? ` ${curr}` : ''}`,
      pos: usePlaceholders ? '[نقطة البيع]' : (card.pos_name || '-'),
      serial: usePlaceholders ? '[التسلسل]' : `#${fmtNum(card.serial_no || 0)}`,
      print_date: usePlaceholders ? '[تاريخ الطباعة]' : new Date((card.created_at || Date.now() / 1000) * 1000).toLocaleDateString('en-CA'),
      print_count: usePlaceholders ? '[رقم الطبعة]' : fmtNum(card.print_count || 1),
    };
    const rows = (Array.isArray(cfg.rows) ? cfg.rows : DEFAULT_TABLE_ROWS).filter((r) => r.enabled);
    const fz = scalePxPerMm > 0 ? Number(((cfg.font_size || 10) * (scalePxPerMm / BASE_PX_PER_MM)).toFixed(2)) : (cfg.font_size || 10);
    const rowLineCss = splitOn && split.row_lines !== false ? `${lineW}px solid ${bColor}` : 'none';
    const colLineCss = splitOn && split.col_lines !== false ? `${lineW}px solid ${bColor}` : 'none';
    const trs = rows.map((r) => {
      if (r.key.startsWith('text')) {
        return `<tr><td colspan="2" style="padding:${cellPad}px;border-bottom:${rowLineCss};text-align:center;font-weight:700;font-size:${fz}px;">${esc(r.value || r.label)}</td></tr>`;
      }
      const val = valMap[r.key] ?? '';
      const valCls = (r.key === 'username' || r.key === 'password' || r.key === 'serial') ? 'mono' : '';
      return showLbl
        ? `<tr>
            <td class="tc-label-cell" style="padding:${cellPad}px;border-bottom:${rowLineCss};border-left:${colLineCss};font-size:${Math.max(7, fz - 1)}px;">${esc(r.label)}</td>
            <td class="tc-val-cell ${valCls}" style="padding:${cellPad}px;border-bottom:${rowLineCss};font-size:${fz}px;">${esc(val)}</td>
          </tr>`
        : `<tr><td colspan="2" class="tc-val-cell ${valCls}" style="padding:${cellPad}px;border-bottom:${rowLineCss};font-size:${fz}px;">${esc(val)}</td></tr>`;
    }).join('');
    return `
      <div class="table-card ${cfg.cut_marks ? 'cut-marks' : ''}"
           style="width:${mmToCss(metrics.cardW)};min-height:${mmToCss(metrics.cardH)};border:${showBorder ? `${bWidth}px solid ${esc(bColor)}` : '1px dashed #cbd5e1'};">
        <table class="tc-table"><tbody>${trs}</tbody></table>
      </div>
    `;
  }

  // Scratch / Overlay / Back Sheet
  const m = computeA4Metrics(cfg, normType);
  const wMm = Number(cfg.card_width_mm || m.cardW || 64);
  const hMm = Number(cfg.card_height_mm || m.cardH || 42);
  const enableBg = cfg.enable_bg !== false;
  const imgUrl = side === 'back' ? curTplAssets.back_image_path : curTplAssets.front_image_path;
  const bgImgHtml = enableBg && imgUrl ? `<img class="card-bg-img" src="${esc(imgUrl)}" alt="">` : '';
  const showBorder = cfg.show_border !== false;
  const bColor = cfg.border_color || cfg.accent_color || '#0EA5E9';
  const bW = cfg.border_width_px ?? 1;
  const fields = cfg.fields || {};

  let innerHtml = bgImgHtml;
  if (interactiveDrag && opts.showGrid) {
    const stepPx = (5 * (scalePxPerMm || BASE_PX_PER_MM)).toFixed(2);
    innerHtml += `<div class="studio-grid-overlay" style="background-size:${stepPx}px ${stepPx}px;"></div>`;
  }
  if (interactiveDrag && side === 'back' && !imgUrl) {
    innerHtml += `<div style="position:absolute;inset:0;display:grid;place-items:center;color:#64748B;font-size:12px;pointer-events:none;z-index:1;">الوجه الخلفي (ارفع صورة خلفية أو أضف عناصر للخلف)</div>`;
  }

  for (const def of STUDIO_FIELD_DEFS) {
    const f = { ...defaultFieldState(def.key), ...(fields[def.key] || {}) };
    if (!f.show || (f.side || 'front') !== side) continue;
    const isSel = interactiveDrag && state.studioSelectedKey === def.key;
    const dragCls = interactiveDrag ? `studio-drag-el${isSel ? ' selected' : ''}` : 'overlay-field';
    const dataAttr = interactiveDrag ? `data-drag-field="${def.key}"` : '';

    if (def.key === 'qr') {
      const qW = Number(f.w_mm || 13);
      const qH = Number(f.h_mm || 13);
      innerHtml += `<div ${dataAttr} class="${dragCls}" style="left:${f.x}%;top:${f.y}%;width:${mmToCss(qW)};height:${mmToCss(qH)};background:#fff;padding:1.5px;border-radius:2px;">
        ${window.QanasQR ? QanasQR.toSvg(makeQrUrl(cfg, card), 90).replace('<svg ', `<svg style="width:100%;height:100%;" `) : ''}
      </div>`;
      continue;
    }
    if (def.key === 'logo') {
      if (!curTplAssets.logo_image_path && !interactiveDrag) continue;
      const lW = Number(f.w_mm || 10);
      const lH = Number(f.h_mm || 10);
      const imgOrPlaceholder = curTplAssets.logo_image_path
        ? `<img src="${esc(curTplAssets.logo_image_path)}" style="width:100%;height:100%;object-fit:contain;pointer-events:none;">`
        : `<div style="width:100%;height:100%;border:1px dashed #64748B;display:grid;place-items:center;font-size:8px;color:#475569;">LOGO</div>`;
      innerHtml += `<div ${dataAttr} class="${dragCls}" style="left:${f.x}%;top:${f.y}%;width:${mmToCss(lW)};height:${mmToCss(lH)};">${imgOrPlaceholder}</div>`;
      continue;
    }

    const useUnit = globalShowUnit && f.show_unit !== false;
    const rawMap = {
      username: card.username || '',
      password: card.password || '',
      serial: card.serial_no != null ? String(card.serial_no) : '',
      batch: card.batch_code || '',
      print_count: String(card.print_count || 1),
      print_date: new Date((card.created_at || Date.now() / 1000) * 1000).toLocaleDateString('en-CA'),
      pos: card.pos_name || '',
      profile: card.profile_name || '',
      price: `${fmtNum(card.price || 0)}${useUnit ? ` ${curr}` : ''}`,
      uptime: card.uptime_limit_sec ? (useUnit ? fmtDuration(card.uptime_limit_sec) : fmtNum(Math.round(card.uptime_limit_sec / 60))) : 'مفتوح',
      validity: card.validity_sec ? (useUnit ? fmtDuration(card.validity_sec) : fmtNum(Math.round(card.validity_sec / 3600))) : 'مفتوحة',
      quota: card.quota_limit_bytes ? (useUnit ? fmtBytes(card.quota_limit_bytes) : fmtNum(Math.round(card.quota_limit_bytes / 1048576))) : 'مفتوح',
    };

    const allowFieldLabel = globalLabelsOn && !!f.show_label;
    const isLtrField = ['username', 'password', 'serial', 'batch', 'print_count', 'print_date'].includes(def.key);
    let innerContentHtml = '';
    if (def.isText) {
      const txt = usePlaceholders ? (f.text || def.sampleTag || def.label) : (f.text || '');
      if (!txt && !interactiveDrag) continue;
      innerContentHtml = esc(txt);
    } else if (usePlaceholders) {
      const lbl = allowFieldLabel && f.label ? (f.label === '#' ? '#' : `${f.label} `) : '';
      innerContentHtml = esc(lbl + (def.sampleTag || `[${def.label}]`));
    } else {
      const rawVal = rawMap[def.key] || '';
      if (!rawVal && !interactiveDrag) continue;
      const lblText = allowFieldLabel && f.label ? f.label : '';
      const hasArabicLbl = /[\u0600-\u06FF]/.test(lblText);
      const sep = lblText ? (lblText === '#' ? '' : ' ') : '';
      const valOut = rawVal || '-';
      if (lblText && hasArabicLbl && isLtrField) {
        innerContentHtml = `<span dir="rtl">${esc(lblText)}${sep}<span class="overlay-ltr">${esc(valOut)}</span></span>`;
      } else {
        innerContentHtml = esc(`${lblText}${sep}${valOut}`);
      }
    }
    if (!innerContentHtml && !interactiveDrag) continue;

    const fontCss = f.font === 'mono'
      ? 'var(--font-mono)'
      : f.font === 'serif'
        ? 'Georgia, "Amiri", "Traditional Arabic", serif'
        : 'var(--font-ui)';
    const weightCss = Number(f.font_weight || (f.bold ? 800 : 500));
    const styleCss = f.italic ? 'italic' : 'normal';
    const ratio = scalePxPerMm > 0 ? (scalePxPerMm / BASE_PX_PER_MM) : 1;
    const fontScale = scalePxPerMm > 0 ? ((f.size || 10) * ratio).toFixed(2) : (f.size || 10);
    const lsVal = Number(f.letter_spacing || 0);
    const lsCss = lsVal ? `letter-spacing:${(lsVal * ratio).toFixed(2)}px;` : '';
    const ltrCls = (isLtrField && !usePlaceholders && !(allowFieldLabel && /[\u0600-\u06FF]/.test(f.label || ''))) ? ' overlay-ltr' : '';
    innerHtml += `<div ${dataAttr} class="${dragCls}${ltrCls}" style="left:${f.x}%;top:${f.y}%;font-size:${fontScale}px;color:${esc(f.color || '#0F172A')};font-family:${fontCss};font-weight:${weightCss};font-style:${styleCss};${lsCss}">${innerContentHtml}</div>`;
  }

  if (side === 'front' && card.is_free_promo) {
    innerHtml += `<div style="position:absolute;top:2px;left:2px;background:#047857;color:#fff;font-size:8px;padding:1px 5px;border-radius:3px;z-index:4;">★ ${esc(card.promo_code || 'مجاني')}</div>`;
  }
  if (interactiveDrag) {
    innerHtml += `
      <span class="studio-resize-handle" data-resize="e" title="سحب لتغيير العرض (mm)"></span>
      <span class="studio-resize-handle" data-resize="w" title="سحب لتغيير العرض (mm)"></span>
      <span class="studio-resize-handle" data-resize="s" title="سحب لتغيير الطول (mm)"></span>
      <span class="studio-resize-handle" data-resize="se" title="سحب لتغيير الأبعاد (Shift للحفاظ على التناسب)"></span>
      <span class="studio-resize-handle" data-resize="sw" title="سحب لتغيير الأبعاد (Shift للحفاظ على التناسب)"></span>
    `;
  }

  return `
    <div class="scratch-card ${cfg.cut_marks ? 'cut-marks' : ''}"
         style="width:${mmToCss(wMm)};height:${mmToCss(hMm)};border:${showBorder ? `${bW}px solid ${esc(bColor)}` : '0'};">
      ${innerHtml}
    </div>
  `;
}

function renderStudioRulers(cardW, cardH, scalePxPerMm) {
  const topR = document.getElementById('studio-ruler-top');
  const sideR = document.getElementById('studio-ruler-side');
  if (!topR || !sideR) return;
  const wPx = cardW * scalePxPerMm;
  const hPx = cardH * scalePxPerMm;
  topR.style.width = `${wPx.toFixed(1)}px`;
  sideR.style.height = `${hPx.toFixed(1)}px`;

  let topHtml = '';
  for (let mm = 0; mm <= cardW; mm += 5) {
    const left = mm * scalePxPerMm;
    const isMajor = mm % 10 === 0;
    topHtml += `<div class="ruler-tick" style="left:${left.toFixed(1)}px;bottom:0;height:${isMajor ? '10px' : '5px'};border-left:1px solid ${isMajor ? 'var(--ink-secondary)' : 'var(--border-strong)'};transform:translateX(-0.5px);">`;
    if (isMajor && mm < cardW - 2) topHtml += `<span style="position:relative;top:-9px;left:2px;">${mm}</span>`;
    topHtml += '</div>';
  }
  topR.innerHTML = topHtml;

  let sideHtml = '';
  for (let mm = 0; mm <= cardH; mm += 5) {
    const top = mm * scalePxPerMm;
    const isMajor = mm % 10 === 0;
    sideHtml += `<div class="ruler-tick" style="top:${top.toFixed(1)}px;right:0;width:${isMajor ? '10px' : '5px'};border-top:1px solid ${isMajor ? 'var(--ink-secondary)' : 'var(--border-strong)'};transform:translateY(-0.5px);">`;
    if (isMajor && mm < cardH - 2) sideHtml += `<span style="position:relative;left:-8px;top:-4px;">${mm}</span>`;
    sideHtml += '</div>';
  }
  sideR.innerHTML = sideHtml;
}

function bindStudioDragEvents(stageEl, cardW, cardH, scalePxPerMm) {
  const cardEl = stageEl.querySelector('.scratch-card');
  if (!cardEl) return;
  cardEl.addEventListener('pointerdown', (e) => {
    if (e.target === cardEl || e.target.classList.contains('studio-grid-overlay')) {
      selectStudioElement(null, false);
    }
  });

  // Edge/Corner Resize Handles
  cardEl.querySelectorAll('.studio-resize-handle').forEach((handle) => {
    handle.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const dir = handle.dataset.resize;
      const startW = Number(document.getElementById('tpl-w-mm')?.value || cardW || 64);
      const startH = Number(document.getElementById('tpl-h-mm')?.value || cardH || 42);
      const aspect = startW / Math.max(1, startH);
      handle.setPointerCapture(e.pointerId);
      state.resizeCtx = {
        handle,
        dir,
        startX: e.clientX,
        startY: e.clientY,
        startW,
        startH,
        aspect,
        moved: false,
      };
    });

    handle.addEventListener('pointermove', (e) => {
      const ctx = state.resizeCtx;
      if (!ctx || ctx.handle !== handle) return;
      const pxPerMm = scalePxPerMm || BASE_PX_PER_MM;
      const dxMm = ((e.clientX - ctx.startX) / pxPerMm) * 2;
      const dyMm = ((e.clientY - ctx.startY) / pxPerMm) * 2;
      let newW = ctx.startW;
      let newH = ctx.startH;
      if (ctx.dir.includes('e')) newW = clampNum(roundHalfMm(ctx.startW + dxMm), 20, 195);
      if (ctx.dir.includes('w')) newW = clampNum(roundHalfMm(ctx.startW - dxMm), 20, 195);
      if (ctx.dir.includes('s')) newH = clampNum(roundHalfMm(ctx.startH + dyMm), 10, 140);
      if (e.shiftKey) {
        if (ctx.dir === 'e' || ctx.dir === 'w' || ctx.dir === 'se' || ctx.dir === 'sw') {
          newH = clampNum(roundHalfMm(newW / ctx.aspect), 10, 140);
        } else if (ctx.dir === 's') {
          newW = clampNum(roundHalfMm(newH * ctx.aspect), 20, 195);
        }
      }
      ctx.moved = true;
      const wIn = document.getElementById('tpl-w-mm');
      const hIn = document.getElementById('tpl-h-mm');
      if (wIn) wIn.value = newW;
      if (hIn) hIn.value = newH;
      cardEl.style.width = `${(newW * pxPerMm).toFixed(1)}px`;
      cardEl.style.height = `${(newH * pxPerMm).toFixed(1)}px`;
      renderStudioRulers(newW, newH, pxPerMm);
      const type = normalizeTplType(document.getElementById('tpl-type').value);
      const cfg = collectTemplateConfigFromForm();
      const m = computeA4Metrics(cfg, type);
      syncA4GridInputs(m, type, false);
    });

    const finishResize = () => {
      if (state.resizeCtx?.handle === handle) {
        const wasMoved = state.resizeCtx.moved;
        state.resizeCtx = null;
        if (wasMoved) {
          setStudioDirty(true);
          renderTemplateDesigner();
        }
      }
    };
    handle.addEventListener('pointerup', finishResize);
    handle.addEventListener('pointercancel', finishResize);
  });

  cardEl.querySelectorAll('.studio-drag-el').forEach((el) => {
    el.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const key = el.dataset.dragField;
      pushStudioUndo();
      selectStudioElement(key, true);
      el.setPointerCapture(e.pointerId);
      el.classList.add('dragging');
      const rect = cardEl.getBoundingClientRect();
      state.dragCtx = { el, key, rect, moved: false };
    });

    el.addEventListener('pointermove', (e) => {
      if (!state.dragCtx || state.dragCtx.el !== el) return;
      state.dragCtx.moved = true;
      const r = state.dragCtx.rect;
      const snapOn = document.getElementById('st-snap-toggle')?.checked;
      let xMm = clampNum(((e.clientX - r.left) / r.width) * cardW, 0, cardW);
      let yMm = clampNum(((e.clientY - r.top) / r.height) * cardH, 0, cardH);
      if (snapOn) {
        xMm = roundHalfMm(xMm);
        yMm = roundHalfMm(yMm);
      }
      const xPct = Math.round((xMm / cardW) * 10000) / 100;
      const yPct = Math.round((yMm / cardH) * 10000) / 100;
      el.style.left = `${xPct}%`;
      el.style.top = `${yPct}%`;

      if (state.studioFields[state.dragCtx.key]) {
        state.studioFields[state.dragCtx.key].x = xPct;
        state.studioFields[state.dragCtx.key].y = yPct;
      }
      const xmmEl = document.getElementById('el-xmm');
      const ymmEl = document.getElementById('el-ymm');
      if (xmmEl) xmmEl.value = Math.round(xMm * 10) / 10;
      if (ymmEl) ymmEl.value = Math.round(yMm * 10) / 10;
    });

    const finishDrag = () => {
      if (state.dragCtx?.el === el) {
        el.classList.remove('dragging');
        if (state.dragCtx.moved) setStudioDirty(true);
        state.dragCtx = null;
      }
    };
    el.addEventListener('pointerup', finishDrag);
    el.addEventListener('pointercancel', finishDrag);
  });
}

function getStudioSampleCard(index = 0) {
  const isLive = !!document.getElementById('st-live-toggle')?.checked;
  if (isLive && state.studioLiveCards.length) {
    const v = state.studioLiveCards[index % state.studioLiveCards.length];
    const prof = state.profiles.find((p) => p.id === v.profile_id || p.name === v.profile_name);
    return {
      serial_no: v.serial_no || (1001 + index),
      username: v.username,
      password: v.password || '',
      profile_name: v.profile_name || prof?.name || SAMPLE_CARD.profile_name,
      pos_name: v.pos_name || SAMPLE_CARD.pos_name,
      price: prof ? (prof.printed_price || prof.price) : SAMPLE_CARD.price,
      validity_sec: v.validity_sec ?? prof?.validity_sec ?? SAMPLE_CARD.validity_sec,
      uptime_limit_sec: v.uptime_limit_sec ?? prof?.uptime_limit_sec ?? SAMPLE_CARD.uptime_limit_sec,
      quota_limit_bytes: v.quota_limit_bytes ?? prof?.quota_limit_bytes ?? SAMPLE_CARD.quota_limit_bytes,
      batch_code: v.batch_code || 'LIVE',
      print_count: 1,
      created_at: v.created_at || Math.floor(Date.now() / 1000),
      is_free_promo: !!v.is_free_promo,
      promo_code: v.promo_code || null,
    };
  }
  return SAMPLE_CARD;
}

async function fetchStudioLiveCards() {
  try {
    const linkedProfId = Number(document.getElementById('tpl-link-profile')?.value || 0);
    let url = '/api/vouchers?limit=10&status=unused&tab=all';
    if (linkedProfId > 0) url += `&profile_id=${linkedProfId}`;
    let res = await api(url);
    let items = res?.items || [];
    if (!items.length && linkedProfId > 0) {
      res = await api('/api/vouchers?limit=10&status=unused&tab=all');
      items = res?.items || [];
    }
    state.studioLiveCards = items;
    if (!items.length) {
      toast('لا توجد كروت جديدة غير مستخدمة للعرض الحي حالياً — تم عرض عينة افتراضية', true);
    }
  } catch (err) {
    toast(err.message || 'تعذر جلب الأرقام الحية', true);
  }
  renderTemplateDesigner();
}

function syncA4GridInputs(m, type, skipGridInputs = false) {
  const isThermal = type.startsWith('thermal_');
  const metricsHtml = `
    <span>الأعمدة: <strong class="num">${fmtNum(m.cols)}</strong></span>
    <span>الصفوف: <strong class="num">${fmtNum(m.rows)}</strong></span>
    <span>الكروت في الصفحة (A4): <strong class="num">${fmtNum(m.perPage)}</strong></span>
    <span>مقاس الكرت: <strong class="num">${fmtNum(m.cardW)} × ${fmtNum(m.cardH)} mm</strong></span>
  `;
  const mBox1 = document.getElementById('tpl-a4-metrics');
  if (mBox1) mBox1.innerHTML = metricsHtml;

  const badge = document.getElementById('st-a4-badge');
  if (badge) {
    badge.textContent = isThermal
      ? `طباعة حرارية (${type === 'thermal_58' ? '58mm' : '80mm'})`
      : `${fmtNum(m.perPage)} كرتاً في صفحة A4 (${fmtNum(m.cols)} × ${fmtNum(m.rows)})`;
  }
  if (!skipGridInputs && !isThermal) {
    const colsEl = document.getElementById('tpl-a4-cols');
    const rowsEl = document.getElementById('tpl-a4-rows');
    if (colsEl && document.activeElement !== colsEl) colsEl.value = m.cols;
    if (rowsEl && document.activeElement !== rowsEl) rowsEl.value = m.rows;
  }

  const statSize = document.getElementById('st-stat-size');
  const statA4 = document.getElementById('st-stat-a4');
  if (statSize) statSize.textContent = `الكرت: ${m.cardW} × ${m.cardH} mm`;
  if (statA4) statA4.textContent = isThermal ? `حراري (${type === 'thermal_58' ? '58mm' : '80mm'})` : `A4: ${m.cols} × ${m.rows} = ${m.perPage} كرت`;
}

function renderTemplateDesigner(opts = {}) {
  const stage = document.getElementById('tpl-live-stage');
  if (!stage) return;
  const tplId = Number(document.getElementById('tpl-id').value || 0);
  const existing = state.templates.find((t) => t.id === tplId) || {};
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  const cfg = collectTemplateConfigFromForm();
  const m = computeA4Metrics(cfg, type);
  const zoom = clampNum(Number(state.studioZoom || 140), 50, 200);
  const scalePxPerMm = BASE_PX_PER_MM * (zoom / 100);

  const zLbl = document.getElementById('st-zoom-label');
  if (zLbl) zLbl.textContent = `${zoom}%`;
  const statZoom = document.getElementById('st-stat-zoom');
  if (statZoom) statZoom.textContent = `التكبير: ${zoom}%`;

  syncA4GridInputs(m, type, !!opts.skipGridInputs);

  const cardW = type.startsWith('thermal_') ? (type === 'thermal_58' ? 50 : 70) : m.cardW;
  const cardH = type.startsWith('thermal_') ? 34 : m.cardH;
  renderStudioRulers(cardW, cardH, scalePxPerMm);

  const showGrid = !!document.getElementById('st-grid-toggle')?.checked;
  const isSampleOn = !!document.getElementById('st-sample-toggle')?.checked;
  const isLiveOn = !!document.getElementById('st-live-toggle')?.checked;
  const usePlaceholders = !isSampleOn && !isLiveOn;
  const cardSample = getStudioSampleCard(0);
  const isScratchDrag = type !== 'a4_table' && !type.startsWith('thermal_');
  stage.innerHTML = renderCardHtml(cardSample, type, cfg, existing, isScratchDrag, scalePxPerMm, {
    side: state.tplSidePreview,
    showGrid,
    placeholders: usePlaceholders,
  });
  if (isScratchDrag) bindStudioDragEvents(stage, cardW, cardH, scalePxPerMm);
}

function renderBatchTemplatePreview() {
  const stage = document.getElementById('batch-tpl-preview');
  const metricsEl = document.getElementById('batch-preview-metrics');
  if (!stage) return;
  const rawTplVal = document.getElementById('b-template')?.value || BUILTIN_SIMPLE_TEMPLATE_ID;
  const profId = Number(document.getElementById('b-profile')?.value || 0);
  const tpl = resolvePrintTemplate(rawTplVal, profId);
  const cfg = parseTplConfig(tpl);
  const m = computeA4Metrics(cfg, tpl.template_type);
  if (metricsEl) {
    metricsEl.textContent = String(tpl.template_type || '').startsWith('thermal_')
      ? tpl.name
      : `${tpl.name} — ${m.cols}×${m.rows} (${m.perPage} كرت/صفحة A4)`;
  }

  const prof = state.profiles.find((p) => p.id === profId);
  const pos = state.pos.find((p) => p.id === Number(document.getElementById('b-pos').value || 0));
  const sample = {
    ...SAMPLE_CARD,
    username: `${document.getElementById('b-prefix')?.value || ''}SAMPLE${document.getElementById('b-suffix')?.value || ''}`,
    profile_name: prof?.name || SAMPLE_CARD.profile_name,
    price: prof ? (prof.printed_price || prof.price) : SAMPLE_CARD.price,
    uptime_limit_sec: prof?.uptime_limit_sec ?? SAMPLE_CARD.uptime_limit_sec,
    validity_sec: prof?.validity_sec ?? SAMPLE_CARD.validity_sec,
    quota_limit_bytes: prof?.quota_limit_bytes ?? SAMPLE_CARD.quota_limit_bytes,
    pos_name: pos?.name || SAMPLE_CARD.pos_name,
  };
  if (tpl.template_type === 'simple_data' || tpl.id === BUILTIN_SIMPLE_TEMPLATE_ID) {
    const cells = [1, 2, 3, 4].map((n) => renderSimpleDataCardHtml({
      ...sample,
      username: `8461552${n + 2}`,
      password: '',
    }, cfg, 3.0)).join('');
    stage.innerHTML = `<div class="simple-preview-grid">${cells}</div>`;
    return;
  }
  stage.innerHTML = renderCardHtml(sample, tpl.template_type, cfg, tpl, false, 3.8);
}

['b-prefix', 'b-suffix', 'b-pos', 'b-profile'].forEach((id) => {
  const el = document.getElementById(id);
  if (el) {
    el.addEventListener('input', renderBatchTemplatePreview);
    el.addEventListener('change', renderBatchTemplatePreview);
  }
});

// Inspector Tab Switching
document.querySelectorAll('.ins-tab').forEach((btn) => {
  btn.addEventListener('click', () => switchInspectorTab(btn.dataset.instab));
});

// Top Studio Bar Controls
document.getElementById('st-side-front')?.addEventListener('click', () => setStudioSide('front'));
document.getElementById('st-side-back')?.addEventListener('click', () => setStudioSide('back'));
document.getElementById('st-sample-toggle')?.addEventListener('change', (e) => {
  if (e.target.checked) {
    const liveChk = document.getElementById('st-live-toggle');
    if (liveChk) liveChk.checked = false;
  }
  renderTemplateDesigner();
});
document.getElementById('st-live-toggle')?.addEventListener('change', async (e) => {
  if (e.target.checked) {
    const sampChk = document.getElementById('st-sample-toggle');
    if (sampChk) sampChk.checked = false;
    await fetchStudioLiveCards();
  } else {
    renderTemplateDesigner();
  }
});
document.getElementById('st-show-labels')?.addEventListener('change', () => {
  setStudioDirty(true);
  renderTemplateDesigner();
});
document.getElementById('st-grid-toggle')?.addEventListener('change', renderTemplateDesigner);
document.getElementById('qe-more-btn')?.addEventListener('click', () => {
  renderElementsModalGrid();
  document.getElementById('studio-elements-modal')?.classList.add('open');
});

document.getElementById('st-zoom-out')?.addEventListener('click', () => {
  state.studioZoom = clampNum(state.studioZoom - 20, 50, 200);
  renderTemplateDesigner();
});
document.getElementById('st-zoom-in')?.addEventListener('click', () => {
  state.studioZoom = clampNum(state.studioZoom + 20, 50, 200);
  renderTemplateDesigner();
});

// Elements Picker Modal
document.getElementById('tpl-elements-btn')?.addEventListener('click', () => {
  renderElementsModalGrid();
  document.getElementById('studio-elements-modal')?.classList.add('open');
});
document.getElementById('elm-close-btn')?.addEventListener('click', () => {
  document.getElementById('studio-elements-modal')?.classList.remove('open');
});
document.getElementById('studio-elements-modal')?.addEventListener('click', (e) => {
  if (e.target.id === 'studio-elements-modal') e.target.classList.remove('open');
});

// Contextual Element Inspector Live Controls
function updateSelectedField(mutator, syncPosInputs = false) {
  const key = state.studioSelectedKey;
  if (!key || !state.studioFields[key]) return;
  pushStudioUndo();
  mutator(state.studioFields[key]);
  setStudioDirty(true);
  if (syncPosInputs) populateElementInspector();
  renderTemplateDesigner();
}

document.getElementById('el-side')?.addEventListener('change', (e) => {
  const targetSide = e.target.value;
  updateSelectedField((f) => { f.side = targetSide; }, true);
  setStudioSide(targetSide);
});
document.getElementById('el-xmm')?.addEventListener('input', (e) => {
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  const m = computeA4Metrics(collectTemplateConfigFromForm(), type);
  const mm = clampNum(Number(e.target.value || 0), 0, m.cardW);
  updateSelectedField((f) => { f.x = Math.round((mm / m.cardW) * 10000) / 100; });
});
document.getElementById('el-ymm')?.addEventListener('input', (e) => {
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  const m = computeA4Metrics(collectTemplateConfigFromForm(), type);
  const mm = clampNum(Number(e.target.value || 0), 0, m.cardH);
  updateSelectedField((f) => { f.y = Math.round((mm / m.cardH) * 10000) / 100; });
});
document.getElementById('el-align-r')?.addEventListener('click', () => updateSelectedField((f) => { f.x = 85; }, true));
document.getElementById('el-align-cx')?.addEventListener('click', () => updateSelectedField((f) => { f.x = 50; }, true));
document.getElementById('el-align-l')?.addEventListener('click', () => updateSelectedField((f) => { f.x = 15; }, true));
document.getElementById('el-align-cy')?.addEventListener('click', () => updateSelectedField((f) => { f.y = 50; }, true));

document.getElementById('el-text')?.addEventListener('input', (e) => {
  const def = STUDIO_FIELD_DEFS.find((d) => d.key === state.studioSelectedKey);
  updateSelectedField((f) => {
    if (def?.isText) f.text = e.target.value;
    else f.label = e.target.value;
  });
});
document.getElementById('el-show-label')?.addEventListener('change', (e) => updateSelectedField((f) => { f.show_label = e.target.checked; }));
document.getElementById('el-show-unit-link')?.addEventListener('change', (e) => updateSelectedField((f) => { f.show_unit = e.target.checked; }));
document.getElementById('el-font')?.addEventListener('change', (e) => updateSelectedField((f) => { f.font = e.target.value; }));
document.getElementById('el-size')?.addEventListener('input', (e) => updateSelectedField((f) => { f.size = clampNum(Number(e.target.value || 10), 6, 36); }));
document.getElementById('el-weight')?.addEventListener('change', (e) => {
  const w = clampNum(Number(e.target.value || 500), 300, 900);
  const boldChk = document.getElementById('el-bold');
  if (boldChk) {
    boldChk.checked = w >= 700;
    boldChk.closest('.day-chip')?.classList.toggle('active', boldChk.checked);
  }
  updateSelectedField((f) => { f.font_weight = w; f.bold = w >= 700; });
});
document.getElementById('el-letter-spacing')?.addEventListener('input', (e) => {
  const ls = clampNum(Number(e.target.value || 0), -2, 15);
  updateSelectedField((f) => { f.letter_spacing = ls; });
});
document.getElementById('el-color')?.addEventListener('input', (e) => updateSelectedField((f) => { f.color = e.target.value; }));
document.getElementById('el-bold')?.addEventListener('change', (e) => {
  e.target.closest('.day-chip')?.classList.toggle('active', e.target.checked);
  const nextWeight = e.target.checked ? 800 : 400;
  const wEl = document.getElementById('el-weight');
  if (wEl) wEl.value = String(nextWeight);
  updateSelectedField((f) => { f.bold = e.target.checked; f.font_weight = nextWeight; });
});
document.getElementById('el-italic')?.addEventListener('change', (e) => {
  e.target.closest('.day-chip')?.classList.toggle('active', e.target.checked);
  updateSelectedField((f) => { f.italic = e.target.checked; });
});
document.getElementById('el-wmm')?.addEventListener('input', (e) => updateSelectedField((f) => { f.w_mm = clampNum(Number(e.target.value || 12), 4, 80); }));
document.getElementById('el-hmm')?.addEventListener('input', (e) => updateSelectedField((f) => { f.h_mm = clampNum(Number(e.target.value || 12), 4, 80); }));

document.getElementById('el-remove-btn')?.addEventListener('click', () => {
  const key = state.studioSelectedKey;
  if (!key || !state.studioFields[key]) return;
  pushStudioUndo();
  state.studioFields[key].show = false;
  state.studioSelectedKey = null;
  setStudioDirty(true);
  populateElementInspector();
  renderQuickElementsPanel();
  renderTemplateDesigner();
});

// Keyboard Nudging (0.5mm arrows / 5mm Shift+arrows / Ctrl+Z undo / Delete remove)
document.addEventListener('keydown', (e) => {
  if (state.view !== 'templates') return;
  const tag = (document.activeElement?.tagName || '').toLowerCase();
  const inInput = tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable;
  if (e.key === 'Escape') {
    document.getElementById('studio-elements-modal')?.classList.remove('open');
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z' && !inInput) {
    e.preventDefault();
    popStudioUndo();
    return;
  }
  if (inInput) return;

  const key = state.studioSelectedKey;
  const f = key ? state.studioFields[key] : null;
  if (!key || !f || !f.show || (f.side || 'front') !== state.tplSidePreview) return;

  if (e.key === 'Delete' || e.key === 'Backspace') {
    e.preventDefault();
    pushStudioUndo();
    f.show = false;
    state.studioSelectedKey = null;
    setStudioDirty(true);
    populateElementInspector();
    renderQuickElementsPanel();
    renderTemplateDesigner();
    return;
  }

  if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
  e.preventDefault();
  pushStudioUndo();
  const stepMm = e.shiftKey ? 5 : 0.5;
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  const m = computeA4Metrics(collectTemplateConfigFromForm(), type);
  let xMm = ((f.x ?? 50) / 100) * m.cardW;
  let yMm = ((f.y ?? 50) / 100) * m.cardH;
  if (e.key === 'ArrowLeft') xMm = clampNum(xMm - stepMm, 0, m.cardW);
  if (e.key === 'ArrowRight') xMm = clampNum(xMm + stepMm, 0, m.cardW);
  if (e.key === 'ArrowUp') yMm = clampNum(yMm - stepMm, 0, m.cardH);
  if (e.key === 'ArrowDown') yMm = clampNum(yMm + stepMm, 0, m.cardH);
  f.x = Math.round((xMm / m.cardW) * 10000) / 100;
  f.y = Math.round((yMm / m.cardH) * 10000) / 100;
  setStudioDirty(true);
  populateElementInspector();
  renderQuickElementsPanel();
  renderTemplateDesigner();
});

document.getElementById('tpl-select').addEventListener('change', (e) => {
  const tpl = state.templates.find((t) => t.id === Number(e.target.value));
  if (tpl) fillTemplateForm(tpl);
});

document.getElementById('tpl-type').addEventListener('change', () => {
  setStudioDirty(true);
  toggleStudioSections();
  renderTemplateDesigner();
});

function applyA4GridDimensions(axis) {
  const type = normalizeTplType(document.getElementById('tpl-type').value);
  if (type.startsWith('thermal_')) return;
  const numVal = (id, fb) => {
    const raw = document.getElementById(id)?.value;
    return (raw === undefined || raw === null || raw === '') ? fb : Number(raw);
  };
  const marginSide = Math.max(0, numVal('tpl-margin-side', 7));
  const marginTop = Math.max(0, numVal('tpl-margin-top', 8));
  const gapX = Math.max(0, numVal('tpl-gap-x', 3));
  const gapY = Math.max(0, numVal('tpl-gap-y', 3));
  const availW = Math.max(20, 210 - marginSide * 2);
  const availH = Math.max(20, 297 - marginTop * 2);

  if (axis === 'cols') {
    const rawCols = Number(document.getElementById('tpl-a4-cols')?.value || 0);
    if (!Number.isFinite(rawCols) || rawCols < 1) return;
    const reqCols = clampNum(Math.round(rawCols), 1, 10);
    const fitW = clampNum(Math.floor(((availW - gapX * (reqCols - 1)) / reqCols) * 10) / 10, 20, 195);
    if (type === 'a4_table') {
      const tcCols = document.getElementById('tc-cols');
      const tcManW = document.getElementById('tc-manual-w');
      if (tcCols) tcCols.value = clampNum(reqCols, 1, 10);
      if (tcManW) tcManW.value = 0;
    } else {
      const wIn = document.getElementById('tpl-w-mm');
      if (wIn) wIn.value = fitW;
    }
  } else if (axis === 'rows') {
    const rawRows = Number(document.getElementById('tpl-a4-rows')?.value || 0);
    if (!Number.isFinite(rawRows) || rawRows < 1) return;
    const reqRows = clampNum(Math.round(rawRows), 1, 28);
    const fitH = clampNum(Math.floor(((availH - gapY * (reqRows - 1)) / reqRows) * 10) / 10, 10, 140);
    const hIn = document.getElementById('tpl-h-mm');
    if (hIn) hIn.value = fitH;
  }
  setStudioDirty(true);
  renderTemplateDesigner({ skipGridInputs: true });
}

document.getElementById('tpl-a4-cols')?.addEventListener('input', () => applyA4GridDimensions('cols'));
document.getElementById('tpl-a4-cols')?.addEventListener('change', () => applyA4GridDimensions('cols'));
document.getElementById('tpl-a4-rows')?.addEventListener('input', () => applyA4GridDimensions('rows'));
document.getElementById('tpl-a4-rows')?.addEventListener('change', () => applyA4GridDimensions('rows'));

['tpl-w-mm', 'tpl-h-mm', 'tpl-gap-x', 'tpl-gap-y', 'tpl-margin-side', 'tpl-margin-top', 'tpl-border-w', 'tpl-border-color', 'tpl-show-border', 'tpl-cut-marks', 'tpl-enable-bg', 'tpl-duplex', 'tpl-show-unit', 'tpl-unit-currency', 'tpl-qr-tpl', 'tpl-name', 'tpl-link-profile', 'tc-cols', 'tc-manual-w', 'tc-font-size', 'tc-line-w', 'tc-cell-pad', 'tc-border-color', 'tc-split-en', 'tc-col-lines', 'tc-row-lines', 'tc-show-label', 'th-brand', 'th-footer', 'th-show-qr', 'th-show-pw', 'th-show-price', 'th-show-limits', 'th-show-serial', 'th-show-pos', 'tpl-pnum-show', 'tpl-pnum-x', 'tpl-pnum-y', 'tpl-pnum-size', 'tpl-pnote-show', 'tpl-pnote-mode', 'tpl-pnote-text', 'tpl-pnote-x', 'tpl-pnote-y', 'tpl-pnote-size'].forEach((id) => {
  const el = document.getElementById(id);
  if (el) {
    el.addEventListener('input', () => { setStudioDirty(true); renderTemplateDesigner(); });
    el.addEventListener('change', () => { setStudioDirty(true); renderTemplateDesigner(); });
  }
});

document.getElementById('tpl-top-name')?.addEventListener('input', (e) => {
  const nEl = document.getElementById('tpl-name');
  if (nEl) nEl.value = e.target.value;
  setStudioDirty(true);
});
document.getElementById('tpl-name')?.addEventListener('input', (e) => {
  const topEl = document.getElementById('tpl-top-name');
  if (topEl) topEl.value = e.target.value;
});
document.getElementById('tpl-top-profile')?.addEventListener('change', (e) => {
  const pEl = document.getElementById('tpl-link-profile');
  if (pEl) pEl.value = e.target.value;
  setStudioDirty(true);
  renderTemplateDesigner();
});
document.getElementById('tpl-link-profile')?.addEventListener('change', (e) => {
  const topEl = document.getElementById('tpl-top-profile');
  if (topEl) topEl.value = e.target.value;
});

document.getElementById('tpl-new-btn').addEventListener('click', () => {
  fillTemplateForm({ id: '', name: 'قالب جديد', template_type: 'a4_scratch', config_json: '{}' });
  setStudioDirty(true);
  switchInspectorTab('card');
  document.getElementById('tpl-name').focus();
});

document.getElementById('tpl-dup-btn')?.addEventListener('click', async () => {
  const baseName = document.getElementById('tpl-name').value.trim() || 'قالب';
  let candidate = `نسخة من ${baseName}`;
  let idx = 2;
  while (state.templates.some((t) => t.name === candidate)) {
    candidate = `نسخة من ${baseName} (${idx++})`;
  }
  const payload = {
    name: candidate,
    template_type: document.getElementById('tpl-type').value,
    config_json: collectTemplateConfigFromForm(),
  };
  try {
    const saved = await api('/api/templates', { method: 'POST', body: JSON.stringify(payload) });
    toast(`تم نسخ القالب: ${saved.name}`);
    await loadTemplates();
    fillTemplateForm(saved);
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('tpl-del-btn').addEventListener('click', async () => {
  const id = Number(document.getElementById('tpl-id').value);
  if (!id) return;
  if (!confirm('حذف هذا القالب؟')) return;
  try {
    await api(`/api/templates/${id}`, { method: 'DELETE' });
    document.getElementById('tpl-id').value = '';
    toast('تم حذف القالب');
    await loadTemplates();
  } catch (err) {
    toast(err.message, true);
  }
});

async function syncProfileTemplateLink(savedTplId) {
  const targetProfId = Number(document.getElementById('tpl-link-profile')?.value || 0);
  const toUpdate = [];
  for (const p of state.profiles) {
    const wasLinked = Number(p.default_template_id) === Number(savedTplId);
    const shouldLink = targetProfId > 0 && p.id === targetProfId;
    if (wasLinked && !shouldLink) {
      toUpdate.push({ prof: p, newTplId: null });
    } else if (!wasLinked && shouldLink) {
      toUpdate.push({ prof: p, newTplId: savedTplId });
    }
  }
  if (!toUpdate.length) return;
  for (const item of toUpdate) {
    const p = item.prof;
    await api(`/api/profiles/${p.id}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: p.name,
        mikrotik_group: p.mikrotik_group,
        price: p.price,
        accounting_price: p.accounting_price,
        printed_price: p.printed_price,
        commission_value: p.commission_value,
        commission_mode: p.commission_mode,
        validity_sec: p.validity_sec,
        validity_mode: p.validity_mode,
        uptime_limit_sec: p.uptime_limit_sec,
        quota_limit_bytes: p.quota_limit_bytes,
        shared_users: p.shared_users,
        kick_oldest_on_limit: !!p.kick_oldest_on_limit,
        lock_mac_on_first_login: !!p.lock_mac_on_first_login,
        custom_rate_limit: p.custom_rate_limit || null,
        rate_down_kbps: p.rate_down_kbps || 0,
        rate_up_kbps: p.rate_up_kbps || 0,
        address_list: p.address_list || null,
        allowed_hours_json: p.allowed_hours_json || null,
        time_window_enabled: !!p.time_window_enabled,
        stock_alert_enabled: !!p.stock_alert_enabled,
        stock_warn_percent: p.stock_warn_percent || 70,
        stock_critical_percent: p.stock_critical_percent || 95,
        default_template_id: item.newTplId,
      }),
    });
  }
  await loadProfiles();
}

document.getElementById('tpl-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('tpl-id').value;
  const payload = {
    name: document.getElementById('tpl-name').value.trim(),
    template_type: document.getElementById('tpl-type').value,
    config_json: collectTemplateConfigFromForm(),
  };
  if (!payload.name) {
    switchInspectorTab('card');
    document.getElementById('tpl-name').focus();
    toast('أدخل اسم القالب في تبويب الكرت', true);
    return;
  }
  try {
    const saved = id
      ? await api(`/api/templates/${id}`, { method: 'PUT', body: JSON.stringify(payload) })
      : await api('/api/templates', { method: 'POST', body: JSON.stringify(payload) });
    await syncProfileTemplateLink(saved.id);
    toast('تم حفظ القالب بنجاح');
    await loadTemplates();
    fillTemplateForm(saved);
  } catch (err) {
    toast(err.message, true);
  }
});

async function uploadTemplateAsset(side, file) {
  if (!file) return;
  const id = Number(document.getElementById('tpl-id').value || 0);
  // Preserve current unsaved fields & switch card mode to scratch if background uploaded in table mode
  const curType = document.getElementById('tpl-type').value;
  if ((side === 'front' || side === 'back') && curType === 'a4_table') {
    document.getElementById('tpl-type').value = 'a4_scratch';
    toggleStudioSections();
  }
  document.getElementById('tpl-enable-bg').checked = true;
  if (side === 'logo') {
    if (!state.studioFields.logo) state.studioFields.logo = defaultFieldState('logo');
    state.studioFields.logo.show = true;
    state.studioFields.logo.side = state.tplSidePreview;
  }
  const cfgSnapshot = collectTemplateConfigFromForm();
  cfgSnapshot.enable_bg = true;
  const nameSnapshot = document.getElementById('tpl-name').value.trim() || 'قالب جديد';
  const typeSnapshot = document.getElementById('tpl-type').value;

  try {
    const buf = await file.arrayBuffer();
    const res = await fetch(`/api/templates/${id}/image/${side}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: buf,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'فشل الرفع');

    // Sync config_json with enable_bg: true immediately in DB so reload preserves the uploaded face
    const finalName = (id === 0 && nameSnapshot === 'قالب جديد') ? data.name : (nameSnapshot || data.name);
    const saved = await api(`/api/templates/${data.id}`, {
      method: 'PUT',
      body: JSON.stringify({ name: finalName, template_type: typeSnapshot, config_json: cfgSnapshot }),
    });
    toast('تم رفع الصورة وعرضها بنجاح');
    await loadTemplates();
    fillTemplateForm(saved);
    if (side === 'back') {
      document.getElementById('tpl-duplex').checked = true;
      setStudioSide('back');
    } else if (side === 'front') {
      setStudioSide('front');
    } else if (side === 'logo') {
      selectStudioElement('logo', true);
    }
  } catch (err) {
    toast(err.message, true);
  }
}

window.removeTemplateImage = async function (side) {
  const id = Number(document.getElementById('tpl-id').value || 0);
  if (!id) return;
  try {
    const res = await api(`/api/templates/${id}/image/${side}`, { method: 'DELETE' });
    toast('تم إزالة الصورة');
    await loadTemplates();
    fillTemplateForm(res);
    if (side === 'back') setStudioSide('back');
  } catch (err) {
    toast(err.message, true);
  }
};

document.getElementById('tpl-front-file').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  await uploadTemplateAsset('front', f);
  e.target.value = '';
});
document.getElementById('tpl-back-file').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  await uploadTemplateAsset('back', f);
  e.target.value = '';
});
document.getElementById('tpl-logo-file').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  await uploadTemplateAsset('logo', f);
  e.target.value = '';
});

// Custom Simulation Modal + Test A4 Preview & Direct PDF (ZERO DB Writes)
function genSimClientCode(len, charset) {
  const pools = {
    digits: '0123456789',
    upper: '23456789ABCDEFGHJKLMNPQRSTUVWXYZ',
    lower: '23456789abcdefghjkmnpqrstuvwxyz',
    mixed: '23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz',
  };
  const chars = pools[charset] || pools.digits;
  let out = '';
  for (let i = 0; i < len; i++) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function getEnabledTemplateKeys(type, cfg) {
  const norm = normalizeTplType(type);
  const enabled = new Set(['username']);
  if (norm === 'simple_data') {
    return new Set(['username', 'password']);
  }
  if (norm === 'a4_table') {
    const rows = Array.isArray(cfg.rows) ? cfg.rows : DEFAULT_TABLE_ROWS;
    rows.forEach((r) => { if (r.enabled) enabled.add(r.key); });
    return enabled;
  }
  if (norm.startsWith('thermal_')) {
    if (cfg.show_password !== false) enabled.add('password');
    if (cfg.show_price !== false) enabled.add('price');
    if (cfg.show_limits !== false) { enabled.add('uptime'); enabled.add('quota'); enabled.add('validity'); }
    if (cfg.show_serial !== false) enabled.add('serial');
    if (cfg.show_pos !== false) enabled.add('pos');
    return enabled;
  }
  for (const def of STUDIO_FIELD_DEFS) {
    const f = state.studioFields[def.key];
    if (f && f.show) enabled.add(def.key);
  }
  return enabled;
}

function openStudioSimModal() {
  const type = document.getElementById('tpl-type').value;
  const cfg = collectTemplateConfigFromForm();
  const m = computeA4Metrics(cfg, type);
  const count = type.startsWith('thermal_') ? 4 : Math.max(1, m.perPage);
  const prof = state.profiles.find((p) => p.id === Number(document.getElementById('tpl-link-profile')?.value || 0));
  const enabled = getEnabledTemplateKeys(type, cfg);

  const hintEl = document.getElementById('sim-meta-hint');
  if (hintEl) {
    hintEl.textContent = type.startsWith('thermal_')
      ? `معاينة حرارية (${count} كروت)`
      : `صفحة A4 كاملة: ${fmtNum(m.cols)} أعمدة × ${fmtNum(m.rows)} صفوف = ${fmtNum(count)} كرت (مقاس الكرت ${fmtNum(m.cardW)} × ${fmtNum(m.cardH)} mm)`;
  }

  let html = '';
  if (enabled.has('username')) {
    html += `
      <div class="field">
        <label for="sim-u-charset">نوع رمز الكرت</label>
        <select id="sim-u-charset">
          <option value="digits">أرقام فقط (digits)</option>
          <option value="upper">أرقام وحروف كبيرة (upper)</option>
          <option value="lower">أرقام وحروف صغيرة (lower)</option>
          <option value="mixed">مختلط (mixed)</option>
        </select>
      </div>
      <div class="field"><label for="sim-u-len">طول الكرت</label><input id="sim-u-len" type="number" min="4" max="20" value="8"></div>
      <div class="field"><label for="sim-u-prefix">بادئة اختيارية للرمز</label><input id="sim-u-prefix" type="text" class="mono" placeholder="اختياري"></div>
    `;
  }
  if (enabled.has('password')) {
    html += `
      <div class="field">
        <label for="sim-pw-mode">نمط كلمة المرور</label>
        <select id="sim-pw-mode">
          <option value="random">عشوائية</option>
          <option value="same">نفس اسم المستخدم</option>
          <option value="digits">أرقام فقط</option>
        </select>
      </div>
      <div class="field"><label for="sim-pw-len">طول كلمة المرور</label><input id="sim-pw-len" type="number" min="3" max="20" value="4"></div>
    `;
  }
  if (enabled.has('serial')) {
    html += `<div class="field"><label for="sim-serial-start">رقم التسلسل الابتدائي</label><input id="sim-serial-start" type="number" min="1" value="65297"></div>`;
  }
  if (enabled.has('pos')) {
    html += `<div class="field"><label for="sim-pos">نقطة البيع (للمعاينة)</label><input id="sim-pos" type="text" value="بقالة الأمل"></div>`;
  }
  if (enabled.has('profile')) {
    html += `<div class="field"><label for="sim-profile">اسم الباقة (للمعاينة)</label><input id="sim-profile" type="text" value="${esc(prof?.name || SAMPLE_CARD.profile_name)}"></div>`;
  }
  if (enabled.has('price')) {
    html += `<div class="field"><label for="sim-price">السعر المطبوع</label><input id="sim-price" type="number" step="any" value="${prof ? (prof.printed_price || prof.price) : SAMPLE_CARD.price}"></div>`;
  }
  if (enabled.has('uptime')) {
    const upMin = Math.round(((prof?.uptime_limit_sec ?? SAMPLE_CARD.uptime_limit_sec) || 7200) / 60);
    html += `<div class="field"><label for="sim-uptime-min">الوقت (بالدقائق، 0=مفتوح)</label><input id="sim-uptime-min" type="number" min="0" value="${upMin}"></div>`;
  }
  if (enabled.has('quota')) {
    const qMb = Math.round(((prof?.quota_limit_bytes ?? SAMPLE_CARD.quota_limit_bytes) || 524288000) / 1048576);
    html += `<div class="field"><label for="sim-quota-mb">التحميل (MB، 0=مفتوح)</label><input id="sim-quota-mb" type="number" min="0" value="${qMb}"></div>`;
  }
  if (enabled.has('validity')) {
    const valHr = Math.round(((prof?.validity_sec ?? SAMPLE_CARD.validity_sec) || 86400) / 3600);
    html += `<div class="field"><label for="sim-val-hr">الصلاحية (ساعات، 0=مفتوحة)</label><input id="sim-val-hr" type="number" min="0" value="${valHr}"></div>`;
  }
  if (enabled.has('batch')) {
    html += `<div class="field"><label for="sim-batch">رقم الدفعة</label><input id="sim-batch" type="text" class="mono" value="B-TEST-2027"></div>`;
  }

  document.getElementById('sim-fields-grid').innerHTML = html;
  document.getElementById('studio-sim-modal').classList.add('open');
}

function buildSimulatedPreviewPayload() {
  const id = Number(document.getElementById('tpl-id').value || 0);
  const existing = state.templates.find((t) => t.id === id) || {};
  const type = document.getElementById('tpl-type').value;
  const cfg = collectTemplateConfigFromForm();
  const m = computeA4Metrics(cfg, type);
  const count = type.startsWith('thermal_') ? 4 : Math.max(1, m.perPage);
  const useLive = !!document.getElementById('st-live-toggle')?.checked && state.studioLiveCards.length > 0;

  const uCharset = document.getElementById('sim-u-charset')?.value || 'digits';
  const uLen = clampNum(Number(document.getElementById('sim-u-len')?.value || 8), 4, 20);
  const uPrefix = document.getElementById('sim-u-prefix')?.value || '';
  const pwMode = document.getElementById('sim-pw-mode')?.value || 'random';
  const pwLen = clampNum(Number(document.getElementById('sim-pw-len')?.value || 4), 3, 20);
  const serialStart = Number(document.getElementById('sim-serial-start')?.value || 65297);
  const posVal = document.getElementById('sim-pos')?.value ?? SAMPLE_CARD.pos_name;
  const profVal = document.getElementById('sim-profile')?.value ?? SAMPLE_CARD.profile_name;
  const priceVal = Number(document.getElementById('sim-price')?.value ?? SAMPLE_CARD.price);
  const upSec = document.getElementById('sim-uptime-min') ? Number(document.getElementById('sim-uptime-min').value || 0) * 60 : SAMPLE_CARD.uptime_limit_sec;
  const quotaBytes = document.getElementById('sim-quota-mb') ? Number(document.getElementById('sim-quota-mb').value || 0) * 1048576 : SAMPLE_CARD.quota_limit_bytes;
  const valSec = document.getElementById('sim-val-hr') ? Number(document.getElementById('sim-val-hr').value || 0) * 3600 : SAMPLE_CARD.validity_sec;
  const batchVal = document.getElementById('sim-batch')?.value || 'TEST-A4';

  const cards = [];
  const nowSec = Math.floor(Date.now() / 1000);
  for (let i = 0; i < count; i++) {
    if (useLive) {
      cards.push(getStudioSampleCard(i));
      continue;
    }
    const uname = `${uPrefix}${genSimClientCode(uLen, uCharset)}`;
    const pw = pwMode === 'same'
      ? uname
      : genSimClientCode(pwLen, pwMode === 'digits' ? 'digits' : uCharset);
    cards.push({
      serial_no: serialStart + i,
      username: uname,
      password: pw,
      profile_name: profVal,
      mikrotik_group: '',
      pos_name: posVal,
      price: priceVal,
      validity_sec: valSec,
      uptime_limit_sec: upSec,
      quota_limit_bytes: quotaBytes,
      batch_code: batchVal,
      print_count: 1,
      created_at: nowSec,
      is_free_promo: false,
      promo_code: null,
      status: 'unused',
    });
  }

  const liveTpl = {
    id: id || '__studio_live__',
    name: document.getElementById('tpl-name').value.trim() || 'معاينة قالب',
    template_type: type,
    front_image_path: existing.front_image_path || null,
    back_image_path: existing.back_image_path || null,
    logo_image_path: existing.logo_image_path || null,
    config_json: JSON.stringify(cfg),
  };

  return { id, type, cfg, liveTpl, cards, batchVal, posVal };
}

document.getElementById('tpl-test-print-btn')?.addEventListener('click', openStudioSimModal);
document.getElementById('sim-close-btn')?.addEventListener('click', () => {
  document.getElementById('studio-sim-modal')?.classList.remove('open');
});
document.getElementById('studio-sim-modal')?.addEventListener('click', (e) => {
  if (e.target.id === 'studio-sim-modal') e.target.classList.remove('open');
});

document.getElementById('sim-download-pdf-btn')?.addEventListener('click', async (e) => {
  const { id, type, cfg, liveTpl, cards, batchVal, posVal } = buildSimulatedPreviewPayload();
  await downloadBlobFile('/api/templates/preview-pdf', 'preview_a4.pdf', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    busyTitle: 'توليد صفحة A4 PDF تجريبية (ألوان أصلية)',
    busySub: 'جاري تجهيز الملف على السيرفر...',
    triggerBtn: e.currentTarget,
    body: JSON.stringify({
      template_id: id > 0 ? String(id) : null,
      template_type: type,
      config_json: cfg,
      batch_code: batchVal,
      profile_name: liveTpl.name,
      pos_name: posVal,
      cards,
    }),
  });
});

document.getElementById('sim-browser-preview-btn')?.addEventListener('click', () => {
  const { liveTpl, cards, batchVal, posVal } = buildSimulatedPreviewPayload();
  document.getElementById('studio-sim-modal')?.classList.remove('open');
  openPrintPreview({
    batch_id: 0,
    batch_code: `${batchVal} (تجريبي — غير مسجل)`,
    profile_name: liveTpl.name,
    pos_name: posVal,
    print_count: 1,
    created_at: Math.floor(Date.now() / 1000),
    template_id: liveTpl.id,
    cards,
    _liveTpl: liveTpl,
  }, 'template');
});

// ---- Mathematical A4 / Duplex / Sequential / Chunked Print Renderer ----
function buildA4PagesHtml(batch, tpl, mode) {
  const cfg = parseTplConfig(tpl);
  const ttype = normalizeTplType(tpl?.template_type);
  const cards = mode === 'single' ? batch.cards.slice(0, 1) : batch.cards;

  if (mode === 'sequential') {
    return `<div class="print-sequential-list">${cards.map((c) => renderCardHtml(c, ttype, cfg, tpl, false, 0)).join('')}</div>`;
  }
  if (ttype === 'thermal_80' || ttype === 'thermal_58') {
    const cls = ttype === 'thermal_58' ? 'print-grid-thermal-58' : 'print-grid-thermal';
    return `<div class="${cls}">${cards.map((c) => renderCardHtml(c, ttype, cfg, tpl, false, 0)).join('')}</div>`;
  }

  const m = computeA4Metrics(cfg, ttype);
  const perPage = m.perPage;
  const totalPages = Math.max(1, Math.ceil(cards.length / perPage));
  const pages = [];
  const needBack = cfg.duplex && (tpl?.back_image_path || hasSideFields(cfg, 'back'));

  for (let p = 0; p < totalPages; p++) {
    const slice = cards.slice(p * perPage, (p + 1) * perPage);
    const frontCards = slice.map((c) => renderCardHtml(c, ttype, cfg, tpl, false, 0, { side: 'front' })).join('');
    const pNumHtml = cfg.page_number?.show !== false
      ? `<div class="page-overlay-num" style="left:${cfg.page_number?.x ?? 50}%;top:${cfg.page_number?.y ?? 97}%;font-size:${cfg.page_number?.size ?? 9}px;">${fmtNum(p + 1)} / ${fmtNum(totalPages)}</div>`
      : '';
    const autoNote = `${batch.batch_code}${batch.pos_name ? ` — ${batch.pos_name}` : ''} — ${new Date((batch.created_at || Date.now() / 1000) * 1000).toLocaleDateString('en-CA')}`;
    const noteText = cfg.page_note?.mode === 'custom' ? (cfg.page_note?.text || '') : autoNote;
    const pNoteHtml = cfg.page_note?.show && noteText
      ? `<div class="page-overlay-note" style="left:${cfg.page_note?.x ?? 18}%;top:${cfg.page_note?.y ?? 4}%;font-size:${cfg.page_note?.size ?? 9}px;">${esc(noteText)}</div>`
      : '';

    pages.push(`
      <div class="a4-page" style="padding:${m.marginTop}mm ${m.marginSide}mm;">
        <div class="a4-grid-wrap" style="grid-template-columns:repeat(${m.cols}, ${m.cardW}mm);gap:${m.gapY}mm ${m.gapX}mm;">
          ${frontCards}
        </div>
        ${pNumHtml}
        ${pNoteHtml}
      </div>
    `);

    if (needBack) {
      const mirrored = [];
      for (let i = 0; i < slice.length; i += m.cols) {
        const row = slice.slice(i, i + m.cols);
        while (row.length < m.cols) row.push(null);
        mirrored.push(...row.reverse());
      }
      const backCards = mirrored.map((c) => c
        ? renderCardHtml(c, ttype, cfg, tpl, false, 0, { side: 'back' })
        : `<div style="width:${m.cardW}mm;height:${m.cardH}mm;"></div>`).join('');
      pages.push(`
        <div class="a4-page" style="padding:${m.marginTop}mm ${m.marginSide}mm;">
          <div class="a4-grid-wrap" style="grid-template-columns:repeat(${m.cols}, ${m.cardW}mm);gap:${m.gapY}mm ${m.gapX}mm;">
            ${backCards}
          </div>
        </div>
      `);
    }
  }
  return pages.join('');
}

function getEffectivePrintTpl(batch) {
  const pmSel = document.getElementById('pm-template-sel');
  const selVal = pmSel ? pmSel.value : '';
  if (batch._liveTpl && (!selVal || String(selVal) === String(batch._liveTpl.id))) {
    return batch._liveTpl;
  }
  return resolvePrintTemplate(selVal || batch._selectedTplId || batch.template_id, batch.profile_id, batch._liveTpl);
}

function openPrintPreview(batch, mode = 'template') {
  state.currentPrintBatch = batch;
  document.getElementById('pm-title').textContent = `معاينة طباعة: ${batch.batch_code}`;
  document.getElementById('pm-sub').textContent = `${batch.profile_name} — ${fmtNum(batch.cards.length)} كرت${batch.batch_id ? ` (طبعة #${fmtNum(batch.print_count || 1)})` : ''}`;
  const pmSel = document.getElementById('pm-template-sel');
  if (pmSel) {
    const targetTpl = resolvePrintTemplate(batch._selectedTplId || batch.template_id, batch.profile_id, batch._liveTpl);
    const valStr = String(targetTpl?.id || BUILTIN_SIMPLE_TEMPLATE_ID);
    if ([...pmSel.options].some((o) => o.value === valStr)) {
      pmSel.value = valStr;
    } else {
      pmSel.value = BUILTIN_SIMPLE_TEMPLATE_ID;
    }
  }
  const modeSel = document.getElementById('pm-mode-sel');
  if (modeSel && ['template', 'sequential', 'single'].includes(mode)) modeSel.value = mode;
  renderPrintPreviewBody();
  document.getElementById('print-modal').classList.add('open');
}

function renderPrintPreviewBody() {
  const batch = state.currentPrintBatch;
  if (!batch) return;
  const tpl = getEffectivePrintTpl(batch);
  const mode = document.getElementById('pm-mode-sel').value;
  const bodyEl = document.getElementById('pm-preview-body');
  const fastBtn = document.getElementById('pm-fast-chunk-btn');
  const isHuge = batch.cards.length > 5000;
  if (fastBtn) {
    fastBtn.className = isHuge ? 'btn btn-primary btn-sm' : 'btn btn-secondary btn-sm';
  }
  if (isHuge) {
    const cfg = parseTplConfig(tpl);
    const ttype = normalizeTplType(tpl?.template_type);
    const m = computeA4Metrics(cfg, ttype);
    const perPage = mode === 'sequential' ? 1 : (ttype.startsWith('thermal_') ? 20 : m.perPage);
    const totalPages = Math.max(1, Math.ceil(batch.cards.length / perPage));
    const sampleBatch = { ...batch, cards: batch.cards.slice(0, perPage * 2) };
    const banner = `
      <div class="sub-card" style="margin-bottom:12px;border:1px solid rgba(14,165,233,0.45);background:rgba(14,165,233,0.10);">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">
          <div>
            <strong>دفعة ضخمة (${fmtNum(batch.cards.length)} كرت — ${fmtNum(totalPages)} صفحة A4)</strong>
            <div class="field-hint">الأسرع للدفعات الضخمة هو زر «تنزيل PDF جاهز» مباشرة من السيرفر بدون أي عبء على المتصفح.</div>
          </div>
          <div class="toolbar-group">
            <button type="button" class="btn btn-primary btn-sm" onclick="document.getElementById('pm-download-pdf-btn').click()">⬇ تنزيل PDF جاهز (ألوان أصلية) (${fmtNum(totalPages)} صفحة)</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById('pm-fast-chunk-btn').click()">نافذة الطباعة الضخمة السريعة</button>
          </div>
        </div>
      </div>
    `;
    bodyEl.innerHTML = banner + buildA4PagesHtml(sampleBatch, tpl, mode);
    return;
  }
  bodyEl.innerHTML = buildA4PagesHtml(batch, tpl, mode);
}

document.getElementById('pm-template-sel').addEventListener('change', () => {
  if (state.currentPrintBatch) state.currentPrintBatch._liveTpl = null;
  renderPrintPreviewBody();
});
document.getElementById('pm-mode-sel').addEventListener('change', renderPrintPreviewBody);
document.getElementById('pm-close-btn').addEventListener('click', () => document.getElementById('print-modal').classList.remove('open'));
document.getElementById('pm-print-btn').addEventListener('click', async () => {
  const batch = state.currentPrintBatch;
  if (!batch) return;
  const tpl = getEffectivePrintTpl(batch);
  const tplId = Number(tpl?.id || 0) || null;
  const mode = document.getElementById('pm-mode-sel').value;
  if (batch.cards.length > 5000) {
    openChunkedPrintWindow(batch, tpl, mode);
    return;
  }
  const sheet = document.getElementById('print-sheet-root');
  sheet.innerHTML = document.getElementById('pm-preview-body').innerHTML;
  if (batch.batch_id) {
    await api(`/api/batches/${batch.batch_id}/print-log`, {
      method: 'POST',
      body: JSON.stringify({ template_id: tplId, print_mode: mode, cards_count: mode === 'single' ? 1 : batch.cards.length }),
    }).catch(() => {});
  }
  window.print();
});

document.getElementById('pm-download-pdf-btn')?.addEventListener('click', async (e) => {
  const batch = state.currentPrintBatch;
  if (!batch) return;
  const tpl = getEffectivePrintTpl(batch);
  if (batch.batch_id > 0) {
    await downloadBatchPdf(batch.batch_id, String(tpl?.id || BUILTIN_SIMPLE_TEMPLATE_ID), batch.batch_code, e.currentTarget);
    return;
  }
  const cfg = parseTplConfig(tpl);
  const tidNum = Number(tpl?.id || 0);
  await downloadBlobFile('/api/templates/preview-pdf', 'cards_preview.pdf', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    busyTitle: 'تجهيز وتنزيل PDF (ألوان أصلية)',
    busySub: 'جاري تجهيز الملف على السيرفر...',
    triggerBtn: e.currentTarget,
    body: JSON.stringify({
      template_id: tidNum > 0 ? String(tidNum) : null,
      template_type: normalizeTplType(tpl?.template_type),
      config_json: cfg,
      batch_code: batch.batch_code,
      profile_name: batch.profile_name,
      pos_name: batch.pos_name,
      cards: batch.cards,
    }),
  });
});

document.getElementById('pm-download-csv-btn')?.addEventListener('click', async (e) => {
  const batch = state.currentPrintBatch;
  if (!batch) return;
  if (batch.batch_id > 0) {
    await downloadBatchCsv(batch.batch_id, batch.batch_code, e.currentTarget);
    return;
  }
  const escCsv = (s) => {
    const t = String(s ?? '');
    return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
  };
  let csv = '\uFEFFالتسلسل,اسم المستخدم,كلمة المرور,الباقة,السعر,نقطة البيع,الدفعة\r\n';
  for (const c of (batch.cards || [])) {
    csv += [c.serial_no || 0, c.username, c.password || '', c.profile_name || batch.profile_name || '', c.price || 0, c.pos_name || batch.pos_name || '', c.batch_code || batch.batch_code || ''].map(escCsv).join(',') + '\r\n';
  }
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = `cards_${(batch.batch_code || 'export').replace(/[^a-zA-Z0-9_-]/g, '_')}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objUrl), 2500);
  toast('تم تصدير ملف CSV بنجاح');
});

document.getElementById('pm-fast-chunk-btn').addEventListener('click', () => {
  const batch = state.currentPrintBatch;
  if (!batch) return;
  const tpl = getEffectivePrintTpl(batch);
  openChunkedPrintWindow(batch, tpl, document.getElementById('pm-mode-sel').value);
});

// Standalone Light Window Chunked Print Renderer for Bulk > 5,000 Cards (Zero Main DOM Freeze)
function openChunkedPrintWindow(batch, tpl, mode = 'template') {
  const win = window.open('', '_blank', 'width=980,height=760');
  if (!win) {
    toast('الرجاء السماح بالنوافذ المنبثقة لفتح الطباعة الضخمة السريعة', true);
    return;
  }
  const cfg = parseTplConfig(tpl);
  const ttype = normalizeTplType(tpl?.template_type);
  const m = computeA4Metrics(cfg, ttype);
  const perPage = mode === 'sequential' ? 1 : (ttype.startsWith('thermal_') ? 20 : m.perPage);
  const totalCards = batch.cards.length;
  const CHUNK_CARDS = 1000;
  const baseHref = `${window.location.origin}/`;

  win.document.open();
  win.document.write(`<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8">
    <base href="${esc(baseHref)}">
    <title>طباعة سريعة — ${esc(batch.batch_code)} (${totalCards} كرت)</title>
    <link rel="stylesheet" href="/styles.css?v=3.1">
    <style>
      body{background:#111827;color:#f8fafc;margin:0;padding:0;}
      .chunk-bar{position:sticky;top:0;z-index:50;background:#0f172a;padding:12px 18px;border-bottom:1px solid #334155;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;}
      @media print{.chunk-bar{display:none!important;}body{background:#fff!important;}}
    </style>
    <script src="/qrcode.js?v=3.1"><\/script>
  </head><body>
    <div class="chunk-bar">
      <div><strong>طباعة سريعة مجزأة: ${esc(batch.batch_code)}</strong> — <span id="prog">جاري التجهيز: 0 / ${totalCards}</span></div>
      <div style="display:flex;gap:8px;">
        <button id="go-print" class="btn btn-primary btn-sm" disabled onclick="window.print()">طباعة / حفظ PDF</button>
        <button class="btn btn-secondary btn-sm" onclick="window.close()">إغلاق</button>
      </div>
    </div>
    <div id="chunk-root" style="padding:14px;"></div>
  </body></html>`);
  win.document.close();

  let offset = 0;
  function renderNextChunk() {
    const doc = win.document;
    const root = doc.getElementById('chunk-root');
    const prog = doc.getElementById('prog');
    const goBtn = doc.getElementById('go-print');
    if (!root || !prog || !goBtn || win.closed) return;
    try {
      const end = Math.min(totalCards, offset + CHUNK_CARDS);
      const subBatch = { ...batch, cards: batch.cards.slice(offset, end) };
      const fragDiv = doc.createElement('div');
      fragDiv.innerHTML = buildA4PagesHtml(subBatch, tpl, mode);
      root.appendChild(fragDiv);
      offset = end;
      prog.textContent = `تم تجهيز ${offset} / ${totalCards} كرت (${perPage} بالصفحة)`;
      if (offset < totalCards) {
        setTimeout(renderNextChunk, 40);
      } else {
        goBtn.disabled = false;
        prog.textContent = `جاهز للطباعة: ${totalCards} كرت`;
      }
    } catch (err) {
      prog.textContent = `تعذر تجهيز الصفحات: ${err?.message || err}`;
      prog.style.color = '#F87171';
    }
  }
  setTimeout(renderNextChunk, 40);
}

// ---- Vouchers 5-Tabs, Pagination, Context Menu, Bulk Actions, Extend CoA, Details ----
document.querySelectorAll('[data-vtab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.vTab = btn.dataset.vtab;
    state.vPage = 1;
    state.selectedVouchers.clear();
    updateBulkBar();
    document.querySelectorAll('[data-vtab]').forEach((b) => b.classList.toggle('active', b === btn));
    loadVouchersTab();
  });
});

async function loadVouchersTab() {
  const isTable = ['all', 'archived', 'expired'].includes(state.vTab);
  document.getElementById('vtab-table-wrap').style.display = isTable ? 'block' : 'none';
  document.getElementById('vtab-batches-wrap').style.display = state.vTab === 'batches' ? 'block' : 'none';
  document.getElementById('vtab-sessions-wrap').style.display = state.vTab === 'sessions' ? 'block' : 'none';

  if (state.vTab === 'batches') {
    await loadBatches();
    return;
  }
  if (state.vTab === 'sessions') {
    await loadSessions();
    return;
  }
  const headingMap = { all: 'جميع الكروت النشطة والجديدة', archived: 'الأرشيف والكروت المعلقة', expired: 'الكروت المنتهية الصلاحية / الوقت / الكوتا' };
  document.getElementById('vtab-heading').textContent = headingMap[state.vTab] || 'الكروت';
  await loadVouchers();
}

function updateBulkBar() {
  const bar = document.getElementById('v-bulk-bar');
  const cnt = state.selectedVouchers.size;
  bar.classList.toggle('visible', cnt > 0);
  document.getElementById('v-selected-count').textContent = `${fmtNum(cnt)} كرت محدد`;
}

async function loadVouchers() {
  const limit = Number(document.getElementById('v-page-size').value || 100);
  state.vLimit = limit;
  const offset = (state.vPage - 1) * limit;
  const qs = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
    sort_by: document.getElementById('v-sort-by').value || 'id',
    sort_dir: document.getElementById('v-sort-dir').value || 'desc',
  });
  const search = document.getElementById('v-search').value.trim();
  const status = document.getElementById('v-status').value;
  const pid = document.getElementById('v-filter-profile').value;
  const bid = document.getElementById('v-filter-batch').value;
  const posId = document.getElementById('v-filter-pos').value;
  if (search) qs.set('search', search);
  if (status && status !== 'all') qs.set('status', status);
  if (pid) qs.set('profile_id', pid);
  if (bid) qs.set('batch_id', bid);
  if (posId) qs.set('reseller_id', posId);
  if (state.vTab === 'archived') qs.set('is_archived', 'true');
  else if (state.vTab === 'all') qs.set('is_archived', 'false');
  if (state.vTab === 'expired') qs.set('expired_only', 'true');

  const res = await api(`/api/vouchers?${qs.toString()}`);
  state.vouchers = res.items;
  state.vTotal = res.total;
  const totalPages = Math.max(1, Math.ceil(res.total / limit));
  if (state.vPage > totalPages) state.vPage = totalPages;

  document.getElementById('v-total-info').textContent = `الإجمالي: ${fmtNum(res.total)} كرت`;
  document.getElementById('v-pg-label').textContent = `${fmtNum(state.vPage)} / ${fmtNum(totalPages)}`;
  document.getElementById('v-pg-first').disabled = state.vPage <= 1;
  document.getElementById('v-pg-prev').disabled = state.vPage <= 1;
  document.getElementById('v-pg-next').disabled = state.vPage >= totalPages;
  document.getElementById('v-pg-last').disabled = state.vPage >= totalPages;

  const body = document.getElementById('vouchers-body');
  if (!res.items.length) {
    body.innerHTML = '<tr><td colspan="11" class="empty-state">لا توجد كروت مطابقة للبحث والفلترة</td></tr>';
    return;
  }

  body.innerHTML = res.items.map((v) => {
    const usedBytes = Number(v.bytes_in) + Number(v.bytes_out);
    const remUp = v.remaining_uptime_sec != null ? fmtDuration(v.remaining_uptime_sec) : 'مفتوح';
    const remQ = v.remaining_quota_bytes != null ? fmtBytes(v.remaining_quota_bytes) : 'مفتوح';
    const checked = state.selectedVouchers.has(v.id) ? 'checked' : '';
    const nextStatus = v.status === 'disabled' ? 'active' : 'disabled';
    return `
      <tr data-vid="${v.id}" class="${checked ? 'selected-row' : ''}">
        <td data-label="تحديد"><input type="checkbox" class="v-row-chk" data-vid="${v.id}" ${checked}></td>
        <td data-label="الحالة">${statusBadge(v.status, !!v.is_online)}${v.is_free_promo ? ' <span class="badge badge-warn">مجاني</span>' : ''}</td>
        <td data-label="الاسم" class="mono"><strong>${esc(v.username)}</strong></td>
        <td data-label="الباقة">${esc(v.profile_name)}</td>
        <td data-label="التسلسل" class="mono">#${fmtNum(v.serial_no)}</td>
        <td data-label="المرور" class="mono">${esc(v.password || 'بدون')}</td>
        <td data-label="الوقت" class="num">${fmtDuration(v.uptime_used_sec)} / ${remUp}</td>
        <td data-label="البيانات" class="num">${fmtBytes(usedBytes)} / ${remQ}</td>
        <td data-label="النقطة">${esc(v.pos_name || '-')}</td>
        <td data-label="MAC" class="mono">${esc(v.locked_mac || '-')}</td>
        <td data-label="إجراءات">
          <button type="button" class="btn btn-primary btn-sm" onclick="openExtendModal(${v.id})">تمديد</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="openVoucherDetails(${v.id})">تفاصيل</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="setVoucherStatus(${v.id}, '${nextStatus}')">${v.status === 'disabled' ? 'تفعيل' : 'إيقاف'}</button>
        </td>
      </tr>
    `;
  }).join('');

  body.querySelectorAll('.v-row-chk').forEach((chk) => {
    chk.addEventListener('change', (e) => {
      const id = Number(e.target.dataset.vid);
      if (e.target.checked) state.selectedVouchers.add(id);
      else state.selectedVouchers.delete(id);
      e.target.closest('tr').classList.toggle('selected-row', e.target.checked);
      updateBulkBar();
    });
  });

  body.querySelectorAll('tr[data-vid]').forEach((tr) => {
    tr.addEventListener('dblclick', () => openVoucherDetails(Number(tr.dataset.vid)));
    tr.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      state.ctxVoucher = state.vouchers.find((v) => v.id === Number(tr.dataset.vid));
      const menu = document.getElementById('ctx-menu');
      menu.style.left = `${Math.min(e.clientX, window.innerWidth - 210)}px`;
      menu.style.top = `${Math.min(e.clientY, window.innerHeight - 280)}px`;
      menu.classList.add('open');
    });
  });
}

document.addEventListener('click', () => document.getElementById('ctx-menu').classList.remove('open'));
document.getElementById('ctx-menu').querySelectorAll('.ctx-item').forEach((item) => {
  item.addEventListener('click', async () => {
    const v = state.ctxVoucher;
    if (!v) return;
    switch (item.dataset.ctx) {
      case 'details': await openVoucherDetails(v.id); break;
      case 'edit': openEditSingleVoucher(v); break;
      case 'extend': openExtendModal(v.id); break;
      case 'reset': await resetVoucherCounters(v.id, false); break;
      case 'print1': printSingleVoucherCard(v); break;
      case 'toggle': await setVoucherStatus(v.id, v.status === 'disabled' ? 'active' : 'disabled'); break;
      case 'unlock': await unlockMac(v.id); break;
      case 'copy': navigator.clipboard?.writeText(v.username); toast('تم نسخ الكود'); break;
      case 'archive':
        await api('/api/vouchers/bulk-archive', { method: 'POST', body: JSON.stringify({ voucher_ids: [v.id], is_archived: !v.is_archived }) });
        toast(v.is_archived ? 'تمت الاستعادة' : 'تمت الأرشفة');
        await loadVouchers();
        break;
      case 'delete': await deleteVoucher(v.id, v.username); break;
    }
  });
});

document.getElementById('v-check-all').addEventListener('change', (e) => {
  const checked = e.target.checked;
  state.vouchers.forEach((v) => checked ? state.selectedVouchers.add(v.id) : state.selectedVouchers.delete(v.id));
  document.querySelectorAll('.v-row-chk').forEach((chk) => {
    chk.checked = checked;
    chk.closest('tr')?.classList.toggle('selected-row', checked);
  });
  updateBulkBar();
});

document.getElementById('v-bulk-del').addEventListener('click', async () => {
  const ids = [...state.selectedVouchers];
  if (!ids.length || !confirm(`حذف ${ids.length} كرت محدد نهائياً؟ (الكروت المتصلة سيتم تخطيها)`)) return;
  try {
    const res = await api('/api/vouchers/bulk-delete', { method: 'POST', body: JSON.stringify({ voucher_ids: ids }) });
    toast(`تم حذف ${fmtNum(res.deleted)} كرت (متخطى متصل: ${fmtNum(res.skipped_online)})`);
    state.selectedVouchers.clear();
    updateBulkBar();
    await loadVouchers();
  } catch (err) { toast(err.message, true); }
});

async function runBulkArchive(arch) {
  const ids = [...state.selectedVouchers];
  if (!ids.length) return;
  try {
    await api('/api/vouchers/bulk-archive', { method: 'POST', body: JSON.stringify({ voucher_ids: ids, is_archived: arch }) });
    toast(arch ? 'تمت أرشفة المحدد' : 'تمت استعادة المحدد');
    state.selectedVouchers.clear();
    updateBulkBar();
    await loadVouchers();
  } catch (err) { toast(err.message, true); }
}
document.getElementById('v-bulk-arch').addEventListener('click', () => runBulkArchive(true));
document.getElementById('v-bulk-unarch').addEventListener('click', () => runBulkArchive(false));

document.getElementById('v-search-btn').addEventListener('click', () => { state.vPage = 1; loadVouchers(); });
document.getElementById('v-page-size').addEventListener('change', () => { state.vPage = 1; loadVouchers(); });
document.getElementById('v-sort-by').addEventListener('change', () => loadVouchers());
document.getElementById('v-sort-dir').addEventListener('change', () => loadVouchers());
document.getElementById('v-search').addEventListener('keydown', (e) => { if (e.key === 'Enter') { state.vPage = 1; loadVouchers(); } });
document.getElementById('v-pg-first').addEventListener('click', () => { state.vPage = 1; loadVouchers(); });
document.getElementById('v-pg-prev').addEventListener('click', () => { state.vPage = Math.max(1, state.vPage - 1); loadVouchers(); });
document.getElementById('v-pg-next').addEventListener('click', () => { state.vPage += 1; loadVouchers(); });
document.getElementById('v-pg-last').addEventListener('click', () => { state.vPage = Math.max(1, Math.ceil(state.vTotal / state.vLimit)); loadVouchers(); });

async function openVoucherDetails(id) {
  try {
    const det = await api(`/api/vouchers/${id}/details`);
    state.lastDetailVoucher = det;
    const v = det.voucher;
    document.getElementById('vd-title').textContent = `تفاصيل الكرت: ${v.username} (#${fmtNum(v.serial_no)})`;
    const histRows = !det.sessions.length
      ? '<tr><td colspan="6" class="empty-state">لا توجد جلسات منتهية مسجلة</td></tr>'
      : det.sessions.map((s) => `
        <tr>
          <td data-label="الراوتر" class="mono">${esc(s.nas_ip)}</td>
          <td data-label="الأكسس / القطاع">${esc(s.sector_name || s.nas_port_id || '-')}</td>
          <td data-label="MAC" class="mono">${esc(s.calling_station_id || '-')}</td>
          <td data-label="المدة" class="num">${fmtDuration(s.duration_sec)}</td>
          <td data-label="الاستهلاك" class="num">${fmtBytes(Number(s.bytes_in) + Number(s.bytes_out))}</td>
          <td data-label="الإنهاء">${esc(terminateCauseArabic(s.terminate_cause))}</td>
        </tr>
      `).join('');
    const dlLimitTxt = v.download_limit_bytes > 0 ? `${fmtBytes(v.bytes_out)} / ${fmtBytes(v.remaining_download_bytes ?? 0)}` : 'مفتوح';
    const ulLimitTxt = v.upload_limit_bytes > 0 ? `${fmtBytes(v.bytes_in)} / ${fmtBytes(v.remaining_upload_bytes ?? 0)}` : 'مفتوح';
    const queuedList = det.queued_profiles || [];
    const qpRows = !queuedList.length
      ? '<div class="field-hint">لا توجد باقات منتظرة في قائمة الانتظار لهذا الكرت.</div>'
      : queuedList.map((qp) => {
        const stBadge = qp.status === 'active'
          ? '<span class="badge badge-active">مفعّلة</span>'
          : qp.status === 'done'
            ? '<span class="badge badge-expired">منتهية</span>'
            : '<span class="badge badge-unused">في الانتظار</span>';
        return `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border);gap:8px;">
          <div><strong>${esc(qp.profile_name)}</strong> ${stBadge} <span class="field-hint mono">#${fmtNum(qp.sort_order)}</span></div>
          <button type="button" class="btn btn-danger btn-sm" onclick="removeQueuedProfile(${v.id}, ${qp.id})">حذف</button>
        </div>`;
      }).join('');
    const profOpts = state.profiles.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');

    document.getElementById('vd-body').innerHTML = `
      <div class="form-grid" style="grid-template-columns:repeat(3,1fr);margin-bottom:14px;">
        <div class="sub-card"><div class="field-hint">الحالة</div><strong>${statusBadge(v.status, !!v.is_online)}</strong></div>
        <div class="sub-card"><div class="field-hint">الباقة / المجموعة</div><strong>${esc(v.profile_name)}</strong> <span class="mono">(${esc(det.mikrotik_group)})</span></div>
        <div class="sub-card"><div class="field-hint">نقطة البيع / الدفعة</div><strong>${esc(v.pos_name || 'عام')}</strong> / <span class="mono">${esc(v.batch_code || '-')}</span></div>
        <div class="sub-card"><div class="field-hint">الوقت المستخدم / المتبقي</div><strong class="num">${fmtDuration(v.uptime_used_sec)} / ${v.remaining_uptime_sec != null ? fmtDuration(v.remaining_uptime_sec) : 'مفتوح'}</strong></div>
        <div class="sub-card"><div class="field-hint">الإجمالي المستخدم / المتبقي</div><strong class="num">${fmtBytes(Number(v.bytes_in) + Number(v.bytes_out))} / ${v.remaining_quota_bytes != null ? fmtBytes(v.remaining_quota_bytes) : 'مفتوح'}</strong></div>
        <div class="sub-card"><div class="field-hint">التحميل DL / الرفع UL</div><div class="num" style="font-size:12px;">DL: ${dlLimitTxt}<br>UL: ${ulLimitTxt}</div></div>
        <div class="sub-card"><div class="field-hint">IP الثابت / Pool / تقييد الراوتر</div><div class="mono" style="font-size:12px;">IP ثابت: ${esc(v.framed_ip_address || '-')}<br>Pool: ${esc(v.framed_pool || '-')}<br>NAS: ${esc(v.allowed_nas_name || 'الكل')}</div></div>
        <div class="sub-card"><div class="field-hint">أول دخول / آخر دخول / انتهاء</div><div class="num" style="font-size:12px;">${fmtTime(v.first_login_at)}<br>${fmtTime(v.last_login_at)}<br>${fmtTime(v.expires_at)}</div></div>
        <div class="sub-card"><div class="field-hint">MAC المقيد (قفل الدخول)</div><strong class="mono">${esc(v.locked_mac || 'غير مقيد')}</strong></div>
        <div class="sub-card"><div class="field-hint">آخر IP / MAC متصل (تتبع)</div><div class="mono" style="font-size:12px;">آخر IP: <strong>${esc(v.last_ip || '-')}</strong><br>آخر MAC: <strong>${esc(v.last_mac || '-')}</strong></div></div>
      </div>

      <div class="sub-card" style="margin-bottom:14px;">
        <div class="toolbar-group" style="justify-content:space-between;flex-wrap:wrap;">
          <div class="toolbar-group">
            <button type="button" class="btn btn-secondary btn-sm" onclick="editVoucherById(${v.id})">تعديل الكرت / القيود</button>
            ${v.is_online ? `<button type="button" class="btn btn-danger btn-sm" onclick="disconnectVoucherNow(${v.id})">فصل الجلسة (PoD)</button>` : ''}
            <button type="button" class="btn btn-danger btn-sm" onclick="resetVoucherCounters(${v.id}, document.getElementById('vd-clear-mac')?.checked)">تصفير العدادات (Reset)</button>
            <label class="check-row"><input id="vd-clear-mac" type="checkbox"><span>فك MAC مع التصفير</span></label>
          </div>
        </div>
      </div>

      <div class="sub-card" style="margin-bottom:14px;">
        <strong style="display:block;font-size:13px;margin-bottom:8px;">الباقات المنتظرة (Queued / Waiting Profiles)</strong>
        <div class="input-with-btn" style="margin-bottom:8px;">
          <select id="vd-qp-profile">${profOpts}</select>
          <button type="button" class="btn btn-primary btn-sm" onclick="addQueuedProfileToVoucher(${v.id})">+ إضافة للانتظار</button>
        </div>
        <div id="vd-qp-list">${qpRows}</div>
      </div>

      <div class="table-wrap"><table class="responsive-cards"><thead><tr><th>الراوتر</th><th>الأكسس / القطاع</th><th>MAC</th><th>المدة</th><th>الاستهلاك</th><th>الإنهاء</th></tr></thead><tbody>${histRows}</tbody></table></div>
    `;
    document.getElementById('voucher-detail-modal').classList.add('open');
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById('vd-close-btn').addEventListener('click', () => document.getElementById('voucher-detail-modal').classList.remove('open'));
document.getElementById('vd-print1-btn').addEventListener('click', () => {
  if (state.lastDetailVoucher?.voucher) printSingleVoucherCard(state.lastDetailVoucher.voucher);
});

function printSingleVoucherCard(v) {
  const prof = state.profiles.find((p) => p.id === v.profile_id);
  openPrintPreview({
    batch_id: v.batch_id || 0,
    batch_code: v.batch_code || 'SINGLE',
    profile_id: v.profile_id,
    profile_name: v.profile_name,
    pos_name: v.pos_name,
    template_id: prof?.default_template_id || null,
    _selectedTplId: prof?.default_template_id ? String(prof.default_template_id) : BUILTIN_SIMPLE_TEMPLATE_ID,
    created_at: v.created_at,
    print_count: 1,
    cards: [{
      serial_no: v.serial_no,
      username: v.username,
      password: v.password,
      profile_name: v.profile_name,
      mikrotik_group: prof?.mikrotik_group || '',
      price: prof ? (prof.printed_price || prof.price) : 0,
      validity_sec: v.validity_sec,
      uptime_limit_sec: v.uptime_limit_sec,
      quota_limit_bytes: v.quota_limit_bytes,
      batch_code: v.batch_code || 'SINGLE',
      pos_name: v.pos_name,
      is_free_promo: v.is_free_promo,
      promo_code: v.promo_code,
      print_count: 1,
      created_at: v.created_at,
      status: v.status,
    }],
  }, 'single');
}

// Single Voucher Create / Status / Extend (+ Real CoA Feedback!) / Cleanup
document.getElementById('v-new-btn').addEventListener('click', () => {
  document.getElementById('sv-form').reset();
  document.getElementById('sv-id').value = '';
  document.getElementById('sv-title').textContent = 'إنشاء كرت فردي';
  document.getElementById('sv-username').disabled = false;
  document.getElementById('sv-dl-mb').value = 0;
  document.getElementById('sv-ul-mb').value = 0;
  document.getElementById('sv-framed-ip').value = '';
  document.getElementById('sv-framed-pool').value = '';
  document.getElementById('sv-allowed-nas').value = '';
  document.getElementById('single-voucher-modal').classList.add('open');
});
function openEditSingleVoucher(v) {
  if (!v) return;
  document.getElementById('sv-id').value = v.id;
  document.getElementById('sv-title').textContent = `تعديل الكرت: ${v.username}`;
  document.getElementById('sv-username').value = v.username;
  document.getElementById('sv-username').disabled = true;
  document.getElementById('sv-password').value = v.password || '';
  document.getElementById('sv-profile').value = v.profile_id;
  document.getElementById('sv-lockmac').value = v.lock_mac_override == null ? '' : String(v.lock_mac_override);
  document.getElementById('sv-dl-mb').value = Math.round((v.download_limit_bytes || 0) / 1048576);
  document.getElementById('sv-ul-mb').value = Math.round((v.upload_limit_bytes || 0) / 1048576);
  document.getElementById('sv-framed-ip').value = v.framed_ip_address || '';
  document.getElementById('sv-framed-pool').value = v.framed_pool || '';
  document.getElementById('sv-allowed-nas').value = v.allowed_nas_id || '';
  document.getElementById('single-voucher-modal').classList.add('open');
}
window.editVoucherById = function (id) {
  const v = state.vouchers.find((x) => x.id === id) || (state.lastDetailVoucher?.voucher?.id === id ? state.lastDetailVoucher.voucher : null);
  if (v) openEditSingleVoucher(v);
};
window.resetVoucherCounters = async function (id, clearMac) {
  if (!confirm('تصفير كافة العدادات وفصل الجلسات النشطة لهذا الكرت؟')) return;
  try {
    const res = await api(`/api/vouchers/${id}/reset-counters`, { method: 'POST', body: JSON.stringify({ clear_mac: !!clearMac }) });
    toast(`تم تصفير عدادات الكرت ${res.username} بنجاح`);
    await Promise.all([loadVouchers(), loadSessions()]);
    if (document.getElementById('voucher-detail-modal').classList.contains('open')) {
      await openVoucherDetails(id);
    }
  } catch (err) { toast(err.message, true); }
};
window.addQueuedProfileToVoucher = async function (voucherId) {
  const profileId = Number(document.getElementById('vd-qp-profile')?.value || 0);
  if (!profileId) return;
  try {
    await api(`/api/vouchers/${voucherId}/queued-profiles`, { method: 'POST', body: JSON.stringify({ profile_id: profileId }) });
    toast('تمت إضافة الباقة إلى قائمة الانتظار');
    await openVoucherDetails(voucherId);
  } catch (err) { toast(err.message, true); }
};
window.removeQueuedProfile = async function (voucherId, itemId) {
  try {
    await api(`/api/vouchers/${voucherId}/queued-profiles/${itemId}`, { method: 'DELETE' });
    toast('تمت إزالة الباقة المنتظرة');
    await openVoucherDetails(voucherId);
  } catch (err) { toast(err.message, true); }
};
document.getElementById('sv-close').addEventListener('click', () => document.getElementById('single-voucher-modal').classList.remove('open'));
document.getElementById('sv-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('sv-id').value;
  const lmRaw = document.getElementById('sv-lockmac').value;
  const payload = {
    username: document.getElementById('sv-username').value.trim(),
    password: document.getElementById('sv-password').value.trim() || null,
    profile_id: Number(document.getElementById('sv-profile').value),
    lock_mac_override: lmRaw === '' ? null : Number(lmRaw),
    download_limit_bytes: Math.round(Number(document.getElementById('sv-dl-mb').value || 0) * 1048576),
    upload_limit_bytes: Math.round(Number(document.getElementById('sv-ul-mb').value || 0) * 1048576),
    framed_ip_address: document.getElementById('sv-framed-ip').value.trim() || null,
    framed_pool: document.getElementById('sv-framed-pool').value.trim() || null,
    allowed_nas_id: Number(document.getElementById('sv-allowed-nas').value || 0) || null,
  };
  try {
    if (id) await api(`/api/vouchers/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/vouchers/single', { method: 'POST', body: JSON.stringify(payload) });
    toast('تم حفظ الكرت بنجاح');
    document.getElementById('single-voucher-modal').classList.remove('open');
    await loadVouchers();
  } catch (err) { toast(err.message, true); }
});

function openExtendModal(id) {
  const v = state.vouchers.find((x) => x.id === id);
  document.getElementById('ex-id').value = id;
  document.getElementById('ex-title').textContent = `تمديد رصيد الكرت: ${v?.username || id}`;
  document.getElementById('ex-up-mins').value = 0;
  document.getElementById('ex-quota-mb').value = 0;
  document.getElementById('ex-val-hours').value = 0;
  document.getElementById('ex-exp-date').value = '';
  document.getElementById('ex-reactivate').checked = true;
  document.getElementById('ex-coa-feedback').style.display = 'none';
  document.getElementById('ex-disconnect-wrap').style.display = 'none';
  document.getElementById('extend-modal').classList.add('open');
}
document.getElementById('ex-close').addEventListener('click', () => document.getElementById('extend-modal').classList.remove('open'));
document.getElementById('ex-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = Number(document.getElementById('ex-id').value);
  const expStr = document.getElementById('ex-exp-date').value;
  const payload = {
    add_uptime_sec: Math.round(Number(document.getElementById('ex-up-mins').value || 0) * 60),
    add_quota_bytes: Math.round(Number(document.getElementById('ex-quota-mb').value || 0) * 1048576),
    add_validity_sec: Math.round(Number(document.getElementById('ex-val-hours').value || 0) * 3600),
    new_expires_at: expStr ? Math.floor(new Date(expStr).getTime() / 1000) : null,
    reactivate: document.getElementById('ex-reactivate').checked,
  };
  try {
    const res = await api(`/api/vouchers/${id}/extend`, { method: 'POST', body: JSON.stringify(payload) });
    const fb = document.getElementById('ex-coa-feedback');
    const dcWrap = document.getElementById('ex-disconnect-wrap');
    if (res.coa_results && res.coa_results.length > 0) {
      const hasFail = res.coa_results.some((c) => c.outcome !== 'ack');
      fb.style.display = 'block';
      fb.innerHTML = '<strong>نتائج إرسال CoA للجلسات الحية:</strong><br>' + res.coa_results.map((c) =>
        `<div style="margin-top:4px;color:${c.outcome === 'ack' ? 'var(--ok-text)' : 'var(--err-text)'};">${esc(c.nas_ip)}: ${esc(c.message)}</div>`
      ).join('');
      dcWrap.style.display = hasFail ? 'block' : 'none';
      if (!hasFail) toast('تم تطبيق التمديد وتحديث الجلسة الحية على الراوتر (CoA-ACK)');
      else toast('تم التمديد في السيرفر، لكن الراوتر رفض CoA — يمكنك فصل المشترك بالأسفل', true);
    } else {
      toast('تم تمديد الرصيد بنجاح');
      document.getElementById('extend-modal').classList.remove('open');
    }
    await loadVouchers();
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('ex-disconnect-btn').addEventListener('click', async () => {
  const id = Number(document.getElementById('ex-id').value);
  try {
    const res = await api(`/api/vouchers/${id}/disconnect`, { method: 'POST', body: '{}' });
    toast(`تم فصل ${fmtNum(res.disconnected)} جلسة لإعادة الاتصال بالرصيد الجديد`);
    document.getElementById('extend-modal').classList.remove('open');
    await Promise.all([loadVouchers(), loadSessions()]);
  } catch (err) { toast(err.message, true); }
});

async function setVoucherStatus(id, st) {
  try {
    await api(`/api/vouchers/${id}/status`, { method: 'POST', body: JSON.stringify({ status: st, disconnect_active: st === 'disabled' }) });
    toast(st === 'disabled' ? 'تم إيقاف الكرت' : 'تم تفعيل الكرت');
    await loadVouchers();
  } catch (err) { toast(err.message, true); }
}

async function unlockMac(id) {
  try {
    await api(`/api/vouchers/${id}/unlock-mac`, { method: 'POST', body: '{}' });
    toast('تم فك تقييد الماك');
    await loadVouchers();
  } catch (err) { toast(err.message, true); }
}

async function deleteVoucher(id, name) {
  if (!confirm(`حذف الكرت ${name}؟`)) return;
  try {
    await api(`/api/vouchers/${id}`, { method: 'DELETE' });
    toast('تم حذف الكرت');
    await loadVouchers();
  } catch (err) { toast(err.message, true); }
}

// ---- Maintenance, Backup & Filtered Cleanup ----
async function loadMaintenanceStatus(targetId) {
  const el = document.getElementById(targetId);
  if (!el) return;
  try {
    const st = await api('/api/maintenance/status');
    const mb = (bytes) => `${(Number(bytes) / 1048576).toFixed(2)} MB`;
    el.innerHTML = `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:12.5px;">
        <div>مسار القاعدة: <span class="mono">${esc(st.db_path)}</span></div>
        <div>الحجم: <strong class="num">${mb(st.db_size_bytes)}</strong> (WAL: ${mb(st.wal_size_bytes)})</div>
        <div>آخر نسخة احتياطية: <span class="num">${fmtTime(st.last_backup_at)}</span></div>
        <div>آخر تنظيف/VACUUM: <span class="num">${fmtTime(st.last_cleanup_at)}</span></div>
        <div>عدد الكروت: <strong class="num">${fmtNum(st.vouchers_count)}</strong></div>
        <div>الدفعات المؤرشفة: <strong class="num">${fmtNum(st.archived_batches_count)}</strong></div>
      </div>
    `;
  } catch (err) {
    el.textContent = err.message;
  }
}

document.getElementById('v-cleanup-btn').addEventListener('click', () => {
  document.getElementById('cl-preview-result').innerHTML = '';
  document.getElementById('cl-exec-btn').disabled = true;
  loadMaintenanceStatus('cl-maint-box');
  document.getElementById('cleanup-modal').classList.add('open');
});
document.getElementById('maint-cleanup-open-btn').addEventListener('click', () => document.getElementById('v-cleanup-btn').click());
document.getElementById('cl-close').addEventListener('click', () => document.getElementById('cleanup-modal').classList.remove('open'));

async function doVacuum(boxId, btnEl = null) {
  if (!confirm('تنفيذ ضغط قاعدة البيانات (VACUUM & Checkpoint)؟')) return;
  await withBusy(
    'جاري ضغط قاعدة البيانات (VACUUM)...',
    'يتم تحرير المساحة الزائدة وإعادة ترتيب الفهارس...',
    async () => {
      try {
        await api('/api/maintenance/vacuum', { method: 'POST', body: '{}' });
        toast('تم تنظيف وضغط القاعدة بنجاح');
        await loadMaintenanceStatus(boxId);
      } catch (err) { toast(err.message, true); }
    },
    btnEl,
  );
}

document.getElementById('maint-vacuum-btn').addEventListener('click', (e) => doVacuum('maint-status-box', e.currentTarget));
document.getElementById('cl-vacuum-btn').addEventListener('click', (e) => doVacuum('cl-maint-box', e.currentTarget));
document.getElementById('maint-backup-btn').addEventListener('click', async (e) => {
  const inc = document.getElementById('maint-include-assets')?.checked ? '1' : '0';
  const ext = inc === '1' ? 'tar.gz' : 'db';
  await downloadBlobFile(`/api/system/backup?include_assets=${inc}`, `qanas-radius-backup.${ext}`, {
    busyTitle: 'تجهيز وتنزيل النسخة الاحتياطية',
    busySub: 'جاري تجهيز الملف على السيرفر...',
    triggerBtn: e.currentTarget,
  });
});
document.getElementById('cl-backup-btn').addEventListener('click', async (e) => {
  await downloadBlobFile('/api/system/backup?include_assets=0', 'qanas-radius-backup.db', {
    busyTitle: 'تجهيز وتنزيل النسخة الاحتياطية',
    busySub: 'جاري تجهيز الملف على السيرفر...',
    triggerBtn: e.currentTarget,
  });
});

function getCleanupFilter() {
  const statuses = [...document.querySelectorAll('.cl-status:checked')].map((c) => c.value);
  return {
    statuses,
    older_than_days: Number(document.getElementById('cl-days').value || 0),
    batch_id: null,
    profile_id: Number(document.getElementById('cl-profile').value || 0) || null,
  };
}

document.getElementById('cl-preview-btn').addEventListener('click', async (e) => {
  await withBusy(
    'جاري معاينة التنظيف المفلتر...',
    'يتم حساب الكروت المطابقة دون حذف أي بيانات...',
    async () => {
      try {
        const res = await api('/api/vouchers/cleanup/preview', { method: 'POST', body: JSON.stringify(getCleanupFilter()) });
        document.getElementById('cl-preview-result').innerHTML = `سيتم حذف <strong>${fmtNum(res.total_matching)}</strong> كرت (متخطى متصل: ${fmtNum(res.skipped_online)})`;
        document.getElementById('cl-exec-btn').disabled = res.total_matching === 0;
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('cl-exec-btn').addEventListener('click', async (e) => {
  if (!confirm('تأكيد حذف الكروت المنتهية؟ (daily_stats محفوظة بالكامل)')) return;
  await withBusy(
    'جاري حذف الكروت المنتهية...',
    'يتم أرشفة أرقام الكروت وتنظيف القاعدة مع الحفاظ على الإحصائيات...',
    async () => {
      try {
        const res = await api('/api/vouchers/cleanup', { method: 'POST', body: JSON.stringify(getCleanupFilter()) });
        toast(`تم حذف ${fmtNum(res.deleted_vouchers)} كرت`);
        document.getElementById('cl-exec-btn').disabled = true;
        await Promise.all([loadVouchers(), loadMaintenanceStatus('cl-maint-box')]);
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('cl-logs-btn').addEventListener('click', async (e) => {
  await withBusy(
    'جاري تنظيف السجلات القديمة...',
    'يتم حذف سجلات الجلسات والمصادقة الأقدم من المدة المحددة...',
    async () => {
      try {
        const res = await api('/api/cleanup/logs', {
          method: 'POST',
          body: JSON.stringify({
            session_history_days: Number(document.getElementById('cl-hist-days').value || 0),
            auth_logs_days: Number(document.getElementById('cl-auth-days').value || 0),
          }),
        });
        toast(`تم حذف ${fmtNum(res.deleted_history)} جلسة و ${fmtNum(res.deleted_auth_logs)} سجل مصادقة`);
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

// ---- Universal Importer (UM v6/v7 + Flexible Excel/CSV/TXT) ----
async function loadImporterView() {
  if (!state.importScripts.v6_script) {
    try { state.importScripts = await api('/api/import/scripts'); } catch {}
  }
  await Promise.all([loadPos(), loadTemplates(), loadBatches()]);
  updateImporterModeUI();
}

function updateImporterModeUI() {
  const m = state.importMode;
  const isImportMode = ['um7-sqlite', 'um6-ftp', 'um6-sqldb', 'api-import', 'um7-csv', 'um6-csv', 'flexible'].includes(m);
  const needsApiCreds = ['api-import', 'hotspot-local', 'reverse-export'].includes(m);
  document.getElementById('imp-common-fields').style.display = isImportMode ? 'grid' : 'none';
  document.getElementById('imp-action-bar').style.display = isImportMode ? 'flex' : 'none';
  document.getElementById('imp-sqlite-box').style.display = m === 'um7-sqlite' ? 'flex' : 'none';
  document.getElementById('imp-ftp-box').style.display = m === 'um6-ftp' ? 'block' : 'none';
  document.getElementById('imp-sqldb-box').style.display = m === 'um6-sqldb' ? 'block' : 'none';
  document.getElementById('imp-api-box').style.display = needsApiCreds ? 'block' : 'none';
  document.getElementById('mt-api-source-wrap').style.display = m === 'api-import' ? 'flex' : 'none';
  document.getElementById('imp-text-box').style.display = (m === 'um7-csv' || m === 'um6-csv') ? 'block' : 'none';
  document.getElementById('imp-flex-box').style.display = m === 'flexible' ? 'block' : 'none';
  document.getElementById('imp-hotspot-box').style.display = m === 'hotspot-local' ? 'block' : 'none';
  document.getElementById('imp-export-box').style.display = m === 'reverse-export' ? 'block' : 'none';
  if (m === 'um7-csv') document.getElementById('imp-script-box').textContent = state.importScripts.v7_script || '';
  if (m === 'um6-csv') document.getElementById('imp-script-box').textContent = state.importScripts.v6_script || '';
}

document.querySelectorAll('[data-imp-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('[data-imp-tab]').forEach((b) => b.classList.toggle('active', b === btn));
    state.importMode = btn.dataset.impTab;
    state.importDryRunOk = false;
    document.getElementById('imp-exec-btn').disabled = true;
    document.getElementById('imp-preview-panel').style.display = 'none';
    updateImporterModeUI();
  });
});

document.getElementById('imp-copy-script').addEventListener('click', () => {
  navigator.clipboard?.writeText(document.getElementById('imp-script-box').textContent);
  toast('تم نسخ سكربت التصدير');
});

document.getElementById('imp-file-csv').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (file) document.getElementById('imp-text-area').value = await file.text();
});

async function inspectFlexibleSelectedFile() {
  const file = document.getElementById('flex-file').files[0];
  if (!file) return;
  await withBusy(
    'جاري فحص ملف الاستيراد...',
    'يتم تحليل أعمدة الملف واستخراج المعاينة...',
    async () => {
      try {
        const buf = await file.arrayBuffer();
        const qs = new URLSearchParams({ filename: file.name });
        const sh = document.getElementById('flex-sheet').value;
        const dl = document.getElementById('flex-delim').value;
        if (sh) qs.set('sheet_name', sh);
        if (dl) qs.set('delimiter', dl);
        const res = await fetch(`/api/import/flexible/inspect?${qs.toString()}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: buf,
        });
        const info = await res.json();
        if (!res.ok) throw new Error(info.error || 'فشل فحص الملف');
        state.flexInspect = info;
        if (info.sheet_names?.length) {
          document.getElementById('flex-sheet').innerHTML = info.sheet_names.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join('');
        } else {
          document.getElementById('flex-sheet').innerHTML = '<option value="">ملف نصي</option>';
        }
        document.getElementById('flex-header').checked = !!info.has_header_guess;

        const colOptsRequired = info.headers.map((h, i) => `<option value="${i}">${i + 1}: ${esc(h)}</option>`).join('');
        const colOptsOpt = '<option value="">-- غير مستخدم --</option>' + colOptsRequired;
        document.getElementById('map-user').innerHTML = colOptsRequired;
        ['map-pass', 'map-prof', 'map-up', 'map-dl', 'map-ul', 'map-mac', 'map-status', 'map-cmt'].forEach((id) => {
          document.getElementById(id).innerHTML = colOptsOpt;
        });
        if (info.headers.length >= 2) document.getElementById('map-pass').value = '1';
        if (info.headers.length >= 3) document.getElementById('map-prof').value = '2';

        const tbl = `<table><thead><tr>${info.headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead>
          <tbody>${info.preview_rows.slice(0, 6).map((r) => `<tr>${r.map((c) => `<td class="mono">${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
        document.getElementById('flex-inspect-table').innerHTML = tbl;
        document.getElementById('flex-mapping-wrap').style.display = 'block';
      } catch (err) {
        toast(err.message, true);
      }
    },
  );
}

document.getElementById('flex-file').addEventListener('change', () => {
  document.getElementById('flex-sheet').innerHTML = '';
  inspectFlexibleSelectedFile();
});
document.getElementById('flex-sheet').addEventListener('change', inspectFlexibleSelectedFile);
document.getElementById('flex-delim').addEventListener('change', inspectFlexibleSelectedFile);

function collectCommonImportOpts() {
  return {
    default_profile: document.getElementById('imp-default-prof').value.trim() || 'Imported',
    duplicate_policy: document.getElementById('imp-dup-policy').value,
    batch_code: document.getElementById('imp-batch-code').value.trim() || null,
    reseller_id: Number(document.getElementById('imp-pos').value || 0) || null,
    template_id: Number(document.getElementById('imp-tpl').value || 0) || null,
    append_batch_id: Number(document.getElementById('imp-append-batch').value || 0) || null,
    default_shared_users: Number(document.getElementById('imp-shared').value || 1),
    lock_mac_on_first_login: document.getElementById('imp-lockmac').checked,
  };
}

async function runImportRequest(dryRun) {
  const m = state.importMode;
  const common = collectCommonImportOpts();
  const profileMap = {};
  document.querySelectorAll('.imp-prof-map').forEach((sel) => {
    if (sel.value) profileMap[sel.dataset.src] = Number(sel.value);
  });

  if (m === 'flexible') {
    const file = document.getElementById('flex-file').files[0];
    if (!file) throw new Error('اختر ملف Excel أو CSV/TXT أولاً');
    const optCol = (id) => { const v = document.getElementById(id).value; return v === '' ? null : Number(v); };
    const mapping = {
      has_header: document.getElementById('flex-header').checked,
      sheet_name: document.getElementById('flex-sheet').value || null,
      delimiter: document.getElementById('flex-delim').value || null,
      username_col: Number(document.getElementById('map-user').value || 0),
      password_col: optCol('map-pass'),
      profile_col: optCol('map-prof'),
      uptime_used_col: optCol('map-up'),
      download_col: optCol('map-dl'),
      upload_col: optCol('map-ul'),
      status_col: optCol('map-status'),
      mac_col: optCol('map-mac'),
      comment_col: optCol('map-cmt'),
    };
    const qs = new URLSearchParams({
      filename: file.name,
      mapping_json: JSON.stringify(mapping),
      default_profile: common.default_profile,
      dry_run: String(dryRun),
      duplicate_policy: common.duplicate_policy,
    });
    if (common.batch_code) qs.set('batch_code', common.batch_code);
    if (common.reseller_id) qs.set('reseller_id', String(common.reseller_id));
    if (common.template_id) qs.set('template_id', String(common.template_id));
    if (common.append_batch_id) qs.set('append_batch_id', String(common.append_batch_id));
    if (common.lock_mac_on_first_login) qs.set('lock_mac_on_first_login', 'true');
    if (common.default_shared_users) qs.set('default_shared_users', String(common.default_shared_users));
    if (Object.keys(profileMap).length) qs.set('profile_map_json', JSON.stringify(profileMap));
    const res = await fetch(`/api/import/flexible?${qs.toString()}`, {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: await file.arrayBuffer(),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'فشل الاستيراد المرن');
    return data;
  }

  if (m === 'um6-ftp') {
    const host = document.getElementById('imp-ftp-host').value.trim();
    const user = document.getElementById('imp-ftp-user').value.trim();
    if (!host || !user) throw new Error('أدخل IP الراوتر واسم مستخدم FTP أولاً');
    return await api('/api/import/v6/ftp', {
      method: 'POST',
      body: JSON.stringify({
        host,
        ftp_port: Number(document.getElementById('imp-ftp-port').value || 21),
        username: user,
        password: document.getElementById('imp-ftp-pass').value,
        remote_path: document.getElementById('imp-ftp-path').value.trim() || null,
        import_sessions: document.getElementById('imp-ftp-sessions').checked,
        retire_expired: document.getElementById('imp-ftp-retire').checked,
        ...common,
        dry_run: dryRun,
        profile_map: profileMap,
      }),
    });
  }

  if (m === 'um6-sqldb') {
    const file = document.getElementById('imp-sqldb-file').files[0];
    if (!file) throw new Error('اختر ملف sqldb الخاص بـ User Manager v6 أولاً');
    const fd = new FormData();
    fd.append('file', file);
    fd.append('dry_run', String(dryRun));
    fd.append('duplicate_policy', common.duplicate_policy);
    fd.append('default_profile', common.default_profile);
    fd.append('import_sessions', document.getElementById('imp-sqldb-sessions').checked ? '1' : '0');
    fd.append('retire_expired', document.getElementById('imp-sqldb-retire')?.checked ? '1' : '0');
    if (common.batch_code) fd.append('batch_code', common.batch_code);
    if (common.reseller_id) fd.append('reseller_id', String(common.reseller_id));
    if (common.template_id) fd.append('template_id', String(common.template_id));
    if (common.append_batch_id) fd.append('append_batch_id', String(common.append_batch_id));
    if (common.lock_mac_on_first_login) fd.append('lock_mac_on_first_login', '1');
    if (common.default_shared_users) fd.append('default_shared_users', String(common.default_shared_users));
    if (Object.keys(profileMap).length) fd.append('profile_map_json', JSON.stringify(profileMap));
    const res = await fetch('/api/import/v6/sqldb', { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'فشل تحليل قاعدة sqldb');
    return data;
  }

  if (m === 'api-import') {
    const host = document.getElementById('mt-api-host').value.trim();
    const user = document.getElementById('mt-api-user').value.trim();
    if (!host || !user) throw new Error('أدخل IP الراوتر ومستخدم API');
    return await api('/api/import/mikrotik/api', {
      method: 'POST',
      body: JSON.stringify({
        host,
        port: Number(document.getElementById('mt-api-port').value || 8728),
        username: user,
        password: document.getElementById('mt-api-pass').value,
        source: document.getElementById('mt-api-source').value,
        ...common,
        dry_run: dryRun,
        profile_map: profileMap,
      }),
    });
  }

  if (m === 'um7-sqlite') {
    const file = document.getElementById('imp-sqlite-file').files[0];
    if (!file) throw new Error('اختر ملف um5.sqlite أولاً');
    const qs = new URLSearchParams({
      dry_run: String(dryRun),
      duplicate_policy: common.duplicate_policy,
      default_profile: common.default_profile,
    });
    if (common.batch_code) qs.set('batch_code', common.batch_code);
    if (common.reseller_id) qs.set('reseller_id', String(common.reseller_id));
    if (common.template_id) qs.set('template_id', String(common.template_id));
    if (common.append_batch_id) qs.set('append_batch_id', String(common.append_batch_id));
    if (common.lock_mac_on_first_login) qs.set('lock_mac_on_first_login', 'true');
    if (common.default_shared_users) qs.set('default_shared_users', String(common.default_shared_users));
    if (Object.keys(profileMap).length) qs.set('profile_map_json', JSON.stringify(profileMap));
    const res = await fetch(`/api/import/v7/sqlite?${qs.toString()}`, {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: await file.arrayBuffer(),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'فشل تحليل um5.sqlite');
    return data;
  }

  const endpoint = m === 'um6-csv' ? '/api/import/v6' : '/api/import/v7/csv';
  const text = document.getElementById('imp-text-area').value.trim();
  if (!text) throw new Error('الصق البيانات أو ارفع الملف أولاً');
  return await api(endpoint, {
    method: 'POST',
    body: JSON.stringify({ ...common, text, dry_run: dryRun, profile_map: profileMap }),
  });
}

document.getElementById('imp-dry-run-btn').addEventListener('click', async (e) => {
  await withBusy(
    'جاري معاينة الاستيراد (Dry-Run)...',
    'يتم فحص السجلات وقواعد البيانات من المصدر بدون تعديل القاعدة الحية...',
    async () => {
      try {
        const res = await runImportRequest(true);
        const p = res.preview || res;
        state.importDryRunOk = true;
        document.getElementById('imp-exec-btn').disabled = false;
        document.getElementById('imp-print-after-btn').style.display = 'none';
        const warns = Array.isArray(p.warnings) ? p.warnings : [];
        const profilesToCreate = Array.isArray(p.profiles_to_create) ? p.profiles_to_create : [];
        const sampleRows = Array.isArray(p.sample_rows) ? p.sample_rows : [];
        const warnHtml = warns.length ? `<div class="sub-card" style="margin-bottom:10px;border-color:var(--warn-text);">${warns.map((w) => `<div style="color:var(--warn-text);">${esc(w)}</div>`).join('')}</div>` : '';
        const mapRows = profilesToCreate.map((sp) => `
          <div style="display:flex;gap:10px;align-items:center;margin-bottom:6px;">
            <span style="min-width:150px;">باقة: <strong>${esc(sp.name)}</strong></span>
            <select class="imp-prof-map control-input" data-src="${esc(sp.name)}" style="max-width:260px;">
              <option value="">إنشاء باقة جديدة تلقائياً</option>
              ${state.profiles.map((ep) => `<option value="${ep.id}">ربط بالباقة: ${esc(ep.name)}</option>`).join('')}
            </select>
          </div>
        `).join('');
        const retiredCount = Number(p.retired_expired_count || 0);
        const ftpMetaHtml = p.resolved_path ? `<div class="sub-card" style="margin-bottom:10px;border-color:var(--ok-text);">المسار المكتشف عبر FTP: <strong class="mono">${esc(p.resolved_path)}</strong> — الحجم: <strong>${fmtBytes(Number(p.file_size_bytes || 0))}</strong></div>` : '';
        document.getElementById('imp-preview-body').innerHTML = `
          ${ftpMetaHtml}
          ${warnHtml}
          <div class="status-strip" style="grid-template-columns:repeat(auto-fit,minmax(130px,1fr));">
            <div class="status-box"><span>إجمالي السجلات</span><strong>${fmtNum(p.total_found || 0)}</strong></div>
            <div class="status-box"><span>جديد</span><strong style="color:var(--ok-text);">${fmtNum(p.new_count || 0)}</strong></div>
            <div class="status-box"><span>مكرر</span><strong style="color:var(--warn-text);">${fmtNum(p.duplicate_count || 0)}</strong></div>
            ${retiredCount > 0 ? `<div class="status-box"><span>منتهي محال للتقاعد</span><strong style="color:var(--text-muted);">${fmtNum(retiredCount)}</strong></div>` : ''}
            <div class="status-box"><span>الصيغة المكتشفة</span><strong class="mono" style="font-size:13px;">${esc(p.detected_format || '-')}</strong></div>
          </div>
          ${mapRows}
          <div class="table-wrap"><table class="responsive-cards"><thead><tr><th>المستخدم</th><th>المرور</th><th>الباقة</th><th>الحالة</th><th>الوقت</th><th>التحميل</th><th>MAC</th></tr></thead>
          <tbody>${sampleRows.map((r) => `<tr><td data-label="المستخدم" class="mono">${esc(r.username)}</td><td data-label="المرور" class="mono">${esc(r.password || '-')}</td><td data-label="الباقة">${esc(r.profile_name)}</td><td data-label="الحالة">${statusBadge(r.status)}</td><td data-label="الوقت" class="num">${fmtDuration(r.uptime_used_sec)}</td><td data-label="التحميل" class="num">${fmtBytes(r.bytes_in + r.bytes_out)}</td><td data-label="MAC" class="mono">${esc(r.locked_mac || '-')}</td></tr>`).join('')}</tbody></table></div>
        `;
        document.getElementById('imp-preview-panel').style.display = 'block';
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('imp-exec-btn').addEventListener('click', async (e) => {
  await withBusy(
    'جاري تنفيذ الاستيراد وحفظ الكروت...',
    'يتم استيراد الباقات والكروت وسجل الجلسات بأمان إلى قاعدة البيانات...',
    async () => {
      try {
        const res = await runImportRequest(false);
        const r = res.result || res;
        let extra = '';
        if (Number(r.retired_expired_count || 0) > 0) extra += ` / متقاعد: ${fmtNum(r.retired_expired_count)}`;
        if (Number(r.sessions_imported || 0) > 0) extra += ` / جلسات: ${fmtNum(r.sessions_imported)}`;
        if (r.resolved_path) extra += ` / FTP: ${r.resolved_path} (${fmtBytes(Number(r.file_size_bytes || 0))})`;
        toast(`تم استيراد ${fmtNum(r.imported_count || 0)} كرت (تحديث: ${fmtNum(r.updated_count || 0)} / متخطى: ${fmtNum(r.skipped_duplicates || 0)}${extra})`);
        document.getElementById('imp-exec-btn').disabled = true;
        state.importLastBatchId = r.batch_id || null;
        if (r.batch_id) document.getElementById('imp-print-after-btn').style.display = 'inline-flex';
        await loadProfiles();
        await loadBatches();
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('imp-print-after-btn').addEventListener('click', () => {
  if (state.importLastBatchId) reprintBatch(state.importLastBatchId);
});

function readMtApiConn() {
  const host = document.getElementById('mt-api-host').value.trim();
  const username = document.getElementById('mt-api-user').value.trim();
  const password = document.getElementById('mt-api-pass').value;
  const port = Number(document.getElementById('mt-api-port').value || 8728);
  if (!host || !username) throw new Error('أدخل IP الراوتر واسم مستخدم API أولاً');
  return { host, port, username, password };
}

document.getElementById('mt-api-test-btn')?.addEventListener('click', async () => {
  const out = document.getElementById('mt-api-test-res');
  try {
    const conn = readMtApiConn();
    out.textContent = 'جاري الاتصال بالراوتر عبر المنفذ ' + conn.port + '...';
    const info = await api('/api/mikrotik/api/test', { method: 'POST', body: JSON.stringify(conn) });
    out.innerHTML = `<span style="color:var(--ok-text);">متصل: <strong>${esc(info.identity)}</strong> (${esc(info.board_name)}) — RouterOS <strong>${esc(info.version)}</strong> [${info.is_v7 ? 'v7' : 'v6'}]</span>`;
  } catch (err) {
    out.innerHTML = `<span style="color:var(--err-text);">${esc(err.message)}</span>`;
    toast(err.message, true);
  }
});

document.getElementById('hs-load-prof-btn')?.addEventListener('click', async () => {
  try {
    const conn = readMtApiConn();
    const res = await api('/api/hotspot/profiles', { method: 'POST', body: JSON.stringify(conn) });
    const dl = document.getElementById('hs-profile-list');
    dl.innerHTML = (res.profiles || []).map((p) => `<option value="${esc(p)}">`).join('');
    if (res.profiles?.length && !document.getElementById('hs-profile').value) {
      document.getElementById('hs-profile').value = res.profiles[0];
    }
    toast(`تم جلب ${fmtNum((res.profiles || []).length)} بروفايل هوتسبوت`);
  } catch (err) { toast(err.message, true); }
});

document.getElementById('hs-create-btn')?.addEventListener('click', async (e) => {
  const qty = Number(document.getElementById('hs-qty').value || 50);
  await withBusy(
    `جاري توليد وحقن ${fmtNum(qty)} كرت هوتسبوت...`,
    'يتم إرسال الكروت مباشرة إلى راوتر المايكروتيك عبر API...',
    async () => {
      try {
        const conn = readMtApiConn();
        const prof = document.getElementById('hs-profile').value.trim();
        if (!prof) throw new Error('أدخل اسم بروفايل الهوتسبوت');
        const res = await api('/api/hotspot/users/batch', {
          method: 'POST',
          body: JSON.stringify({
            ...conn,
            hotspot_profile: prof,
            quantity: qty,
            prefix: document.getElementById('hs-prefix').value.trim() || null,
            suffix: document.getElementById('hs-suffix').value.trim() || null,
            username_len: Number(document.getElementById('hs-ulen').value || 6),
            username_charset: document.getElementById('hs-uchar').value,
            password_mode: document.getElementById('hs-pmode').value,
            password_len: Number(document.getElementById('hs-plen').value || 4),
            limit_uptime_sec: Math.round(Number(document.getElementById('hs-up-mins').value || 0) * 60),
            limit_bytes_total: Math.round(Number(document.getElementById('hs-mb').value || 0) * 1048576),
            price: Number(document.getElementById('hs-price').value || 0),
          }),
        });
        state.hsLastBatch = res;
        document.getElementById('hs-print-btn').style.display = res.cards?.length ? 'inline-flex' : 'none';
        toast(`تم إنشاء ${fmtNum(res.created)} كرت هوتسبوت مباشرة على الراوتر`);
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('hs-print-btn')?.addEventListener('click', () => {
  const b = state.hsLastBatch;
  if (!b?.cards?.length) return;
  const rawHsTpl = document.getElementById('hs-tpl')?.value || BUILTIN_SIMPLE_TEMPLATE_ID;
  const tplId = rawHsTpl === BUILTIN_SIMPLE_TEMPLATE_ID ? null : (Number(rawHsTpl) || null);
  openPrintPreview({
    batch_id: 0,
    batch_code: b.batch_code,
    profile_name: b.profile_name,
    pos_name: 'Hotspot Local',
    template_id: tplId,
    _selectedTplId: rawHsTpl,
    created_at: Math.floor(Date.now() / 1000),
    print_count: 1,
    cards: b.cards,
  }, 'hotspot');
});

document.getElementById('exp-rsc-btn')?.addEventListener('click', () => {
  const qs = new URLSearchParams({
    target: document.getElementById('exp-target').value,
    include_expired: String(document.getElementById('exp-inc-exp').checked),
    customer: document.getElementById('exp-customer').value.trim() || 'admin',
  });
  const bid = document.getElementById('exp-batch').value;
  if (bid) qs.set('batch_id', bid);
  window.open(`/api/export/mikrotik/rsc?${qs.toString()}`, '_blank');
});

document.getElementById('exp-push-btn')?.addEventListener('click', async (e) => {
  const out = document.getElementById('exp-push-res');
  await withBusy(
    'جاري التصدير العكسي عبر MikroTik API...',
    'يتم دفع الباقات والقيود والكروت بالرصيد المتبقي إلى الراوتر...',
    async () => {
      try {
        const conn = readMtApiConn();
        out.textContent = 'جاري دفع الباقات والكروت بالرصيد المتبقي إلى الراوتر...';
        const rep = await api('/api/export/mikrotik/push', {
          method: 'POST',
          body: JSON.stringify({
            ...conn,
            target: document.getElementById('exp-target').value,
            include_expired: document.getElementById('exp-inc-exp').checked,
            batch_id: Number(document.getElementById('exp-batch').value || 0) || null,
            customer: document.getElementById('exp-customer').value.trim() || 'admin',
          }),
        });
        out.innerHTML = `<span style="color:var(--ok-text);">تم التصدير إلى <strong>${esc(rep.target)}</strong>: باقات (${fmtNum(rep.profiles_pushed)}) / قيود (${fmtNum(rep.limitations_created)}) / كروت (${fmtNum(rep.vouchers_pushed)})${rep.errors?.length ? ` — أخطاء: ${fmtNum(rep.errors.length)}` : ''}</span>`;
        toast('اكتمل التصدير العكسي عبر RouterOS API');
      } catch (err) {
        out.innerHTML = `<span style="color:var(--err-text);">${esc(err.message)}</span>`;
        toast(err.message, true);
      }
    },
    e.currentTarget,
  );
});

// ---- Sessions & Full Session History ----
function buildSessionHistoryQuery(page) {
  const qs = new URLSearchParams({ page: String(page || 1), limit: '50' });
  const q = document.getElementById('sh-q')?.value.trim();
  const nas = document.getElementById('sh-nas')?.value.trim();
  const port = document.getElementById('sh-port')?.value.trim();
  const cause = document.getElementById('sh-cause')?.value.trim();
  const from = document.getElementById('sh-from')?.value;
  const to = document.getElementById('sh-to')?.value;
  if (q) qs.set('q', q);
  if (nas) qs.set('nas_ip', nas);
  if (port) qs.set('nas_port_id', port);
  if (cause) qs.set('terminate_cause', cause);
  if (from) qs.set('from_date', from);
  if (to) qs.set('to_date', to);
  return qs;
}

async function loadSessionHistory() {
  const qs = buildSessionHistoryQuery(state.shPage);
  const res = await api(`/api/sessions/history?${qs.toString()}`);
  state.shPage = res.page;
  state.shTotal = res.total;
  const tot = res.totals || {};
  document.getElementById('sh-totals-bar').textContent =
    `الجلسات: ${fmtNum(tot.sessions_count || 0)} | المدة: ${fmtDuration(tot.total_duration_sec || 0)} | الرفع: ${fmtBytes(tot.total_bytes_in || 0)} | التحميل: ${fmtBytes(tot.total_bytes_out || 0)}`;
  document.getElementById('sh-pg-info').textContent = `إجمالي ${fmtNum(res.total)} جلسة`;
  document.getElementById('sh-pg-label').textContent = `${fmtNum(res.page)} / ${fmtNum(res.pages)}`;
  document.getElementById('sh-pg-prev').disabled = res.page <= 1;
  document.getElementById('sh-pg-next').disabled = res.page >= res.pages;

  const body = document.getElementById('sessions-history-body');
  body.innerHTML = !res.items.length
    ? '<tr><td colspan="7" class="empty-state">لا توجد جلسات تاريخية مطابقة</td></tr>'
    : res.items.map((r) => `
      <tr>
        <td data-label="الكرت">${voucherLinkHtml(r.username)}<div class="field-hint mono">${esc(r.acct_session_id || '-')}</div></td>
        <td data-label="الراوتر / القطاع"><span class="mono">${esc(r.nas_ip)}</span><div class="field-hint">${esc(r.sector_name || r.nas_port_id || '-')}</div></td>
        <td data-label="IP / MAC" class="mono">${esc(r.framed_ip || '-')}<div class="field-hint mono">${esc(r.calling_station_id || '-')}</div></td>
        <td data-label="الوقت" class="num" style="font-size:12px;">${fmtTime(r.started_at)}<br>${fmtTime(r.stopped_at)}</td>
        <td data-label="المدة" class="num">${fmtDuration(r.duration_sec)}</td>
        <td data-label="الرفع / التحميل" class="num">${fmtBytes(r.bytes_in)} / ${fmtBytes(r.bytes_out)}</td>
        <td data-label="سبب الإنهاء">${esc(r.terminate_cause || '-')}</td>
      </tr>
    `).join('');
}

document.querySelectorAll('.sess-tab-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    document.querySelectorAll('.sess-tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
    state.sessTab = btn.dataset.sesstab;
    document.getElementById('sess-panel-live').style.display = state.sessTab === 'live' ? 'block' : 'none';
    document.getElementById('sess-panel-history').style.display = state.sessTab === 'history' ? 'block' : 'none';
    if (state.sessTab === 'history') await loadSessionHistory();
    else await loadSessions();
  });
});
document.getElementById('sh-search-btn')?.addEventListener('click', () => { state.shPage = 1; loadSessionHistory(); });
document.getElementById('sh-pg-prev')?.addEventListener('click', () => { state.shPage = Math.max(1, state.shPage - 1); loadSessionHistory(); });
document.getElementById('sh-pg-next')?.addEventListener('click', () => { state.shPage += 1; loadSessionHistory(); });
document.getElementById('sh-export-btn')?.addEventListener('click', () => {
  const qs = buildSessionHistoryQuery(1);
  window.open(`/api/sessions/history/export?${qs.toString()}`, '_blank');
});

// ---- Sessions, NAS, Sectors, Logs, MikroTik Script, Settings ----
async function loadSessions() {
  state.sessions = await api('/api/sessions');
  document.getElementById('nav-active-count').textContent = fmtNum(state.sessions.length);
  const renderSess = (targetId) => {
    const body = document.getElementById(targetId);
    if (!body) return;
    body.innerHTML = !state.sessions.length
      ? '<tr><td colspan="7" class="empty-state">لا توجد جلسات متصلة حالياً</td></tr>'
      : state.sessions.map((s) => `
        <tr>
          <td data-label="الكرت">${voucherLinkHtml(s.username)}</td>
          <td data-label="الراوتر" class="mono">${esc(s.nas_ip)}</td>
          <td data-label="IP" class="mono">${esc(s.framed_ip || '-')}</td>
          <td data-label="MAC" class="mono">${esc(s.calling_station_id || '-')}</td>
          <td data-label="المدة" class="num">${fmtDuration(s.session_time_sec)}</td>
          <td data-label="الاستهلاك" class="num">${fmtBytes(s.bytes_in)} / ${fmtBytes(s.bytes_out)}</td>
          <td data-label="إجراء"><button type="button" class="btn btn-danger btn-sm" onclick="disconnectSession('${esc(s.acct_session_id)}', ${s.nas_id})">فصل PoD</button></td>
        </tr>
      `).join('');
  };
  renderSess('sessions-body');
  renderSess('vtab-sessions-body');
}

async function disconnectSession(sid, nid) {
  try {
    const res = await api('/api/sessions/disconnect', { method: 'POST', body: JSON.stringify({ acct_session_id: sid, nas_id: nid }) });
    toast(res.message);
    await loadSessions();
  } catch (err) { toast(err.message, true); }
}

async function loadNas() {
  state.nas = await api('/api/nas');
  const mkSel = document.getElementById('mk-nas');
  if (mkSel) mkSel.innerHTML = state.nas.map((n) => `<option value="${n.id}">${esc(n.name)} (${esc(n.ip_address)})</option>`).join('') || '<option value="">لا يوجد راوتر</option>';
  const pAllowed = document.getElementById('p-allowed-nas');
  if (pAllowed) {
    const prev = pAllowed.value;
    pAllowed.innerHTML = '<option value="">كل الراوترات</option>' + state.nas.map((n) => `<option value="${n.id}">${esc(n.name)} (${esc(n.ip_address)})</option>`).join('');
    if (prev) pAllowed.value = prev;
  }
  const svAllowed = document.getElementById('sv-allowed-nas');
  if (svAllowed) {
    const prev = svAllowed.value;
    svAllowed.innerHTML = '<option value="">حسب الباقة</option>' + state.nas.map((n) => `<option value="${n.id}">${esc(n.name)} (${esc(n.ip_address)})</option>`).join('');
    if (prev) svAllowed.value = prev;
  }
  const body = document.getElementById('nas-body');
  if (!body) return;
  body.innerHTML = !state.nas.length
    ? '<tr><td colspan="7" class="empty-state">لا توجد راوترات مضافة</td></tr>'
    : state.nas.map((n) => `
      <tr>
        <td data-label="الاسم"><strong>${esc(n.name)}</strong></td>
        <td data-label="IP" class="mono">${esc(n.ip_address)}</td>
        <td data-label="RouterOS"><span class="badge badge-unused">${esc(n.ros_version)}</span></td>
        <td data-label="CoA" class="num">${fmtNum(n.coa_port)}</td>
        <td data-label="Msg-Auth">${n.require_msg_auth ? 'ملزم' : 'مرن'}</td>
        <td data-label="الحالة">${n.is_active ? '<span class="badge badge-active">مفعّل</span>' : '<span class="badge badge-disabled">معطل</span>'}</td>
        <td data-label="إجراءات">
          <button type="button" class="btn btn-secondary btn-sm" onclick="editNas(${n.id})">تعديل</button>
          <button type="button" class="btn btn-danger btn-sm" onclick="deleteNas(${n.id})">حذف</button>
        </td>
      </tr>
    `).join('');
}

function editNas(id) {
  const n = state.nas.find((x) => x.id === id);
  if (!n) return;
  document.getElementById('n-id').value = n.id;
  document.getElementById('n-name').value = n.name;
  document.getElementById('n-ip').value = n.ip_address;
  document.getElementById('n-secret').value = '';
  document.getElementById('n-ros').value = n.ros_version;
  document.getElementById('n-coa').value = n.coa_port;
  document.getElementById('n-ident').value = n.nas_identifier || '';
  document.getElementById('n-msgauth').checked = !!n.require_msg_auth;
  document.getElementById('n-active').checked = !!n.is_active;
}
document.getElementById('nas-reset-btn').addEventListener('click', () => { document.getElementById('nas-form').reset(); document.getElementById('n-id').value = ''; });
document.getElementById('nas-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('n-id').value;
  const payload = {
    name: document.getElementById('n-name').value.trim(),
    ip_address: document.getElementById('n-ip').value.trim(),
    secret: document.getElementById('n-secret').value.trim() || null,
    ros_version: document.getElementById('n-ros').value,
    coa_port: Number(document.getElementById('n-coa').value || 3799),
    nas_identifier: document.getElementById('n-ident').value.trim() || null,
    require_msg_auth: document.getElementById('n-msgauth').checked,
    is_active: document.getElementById('n-active').checked,
  };
  try {
    if (id) await api(`/api/nas/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/nas', { method: 'POST', body: JSON.stringify(payload) });
    toast('تم حفظ الراوتر');
    document.getElementById('nas-reset-btn').click();
    await loadNas();
  } catch (err) { toast(err.message, true); }
});
async function deleteNas(id) {
  if (!confirm('حذف هذا الراوتر؟')) return;
  try { await api(`/api/nas/${id}`, { method: 'DELETE' }); toast('تم الحذف'); await loadNas(); } catch (err) { toast(err.message, true); }
}

async function loadSectors() {
  const sectors = await api('/api/sectors');
  window._cachedSectors = sectors;
  const body = document.getElementById('sectors-body');
  body.innerHTML = !sectors.length
    ? '<tr><td colspan="6" class="empty-state">لا توجد قطاعات أو أكسسات مسجلة بعد</td></tr>'
    : sectors.map((s) => `
      <tr>
        <td data-label="القطاع / الأكسس"><strong>${esc(s.name)}</strong>${s.notes ? `<div class="field-hint">${esc(s.notes)}</div>` : ''}</td>
        <td data-label="النوع والمطابقة"><span class="mono">${esc(s.match_type)}: ${esc(s.match_value)}</span></td>
        <td data-label="المصدر">${s.auto_discovered ? '<span class="badge badge-active">اكتشاف تلقائي</span>' : '<span class="badge badge-unused">يدوي</span>'}</td>
        <td data-label="آخر ظهور" class="num">${s.last_seen_at ? fmtTime(s.last_seen_at) : '-'}</td>
        <td data-label="الاستهلاك" class="num">${fmtBytes(s.total_bytes || 0)} <span class="field-hint">(${fmtNum(s.sessions_count || 0)} جلسة)</span></td>
        <td data-label="إجراءات">
          <button type="button" class="btn btn-secondary btn-sm" onclick="openRenameSector(${s.id})">تعديل الاسم</button>
          <button type="button" class="btn btn-danger btn-sm" onclick="deleteSector(${s.id})">حذف</button>
        </td>
      </tr>
    `).join('');
}
window.openRenameSector = function (id) {
  const s = (window._cachedSectors || []).find((x) => x.id === id);
  if (!s) return;
  document.getElementById('sr-id').value = s.id;
  document.getElementById('sr-match-ro').value = `${s.match_type}: ${s.match_value}`;
  document.getElementById('sr-name').value = s.name;
  document.getElementById('sr-notes').value = s.notes || '';
  document.getElementById('sector-rename-modal').classList.add('open');
};
document.getElementById('sr-close')?.addEventListener('click', () => document.getElementById('sector-rename-modal').classList.remove('open'));
document.getElementById('sr-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = Number(document.getElementById('sr-id').value);
  try {
    await api(`/api/sectors/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: document.getElementById('sr-name').value.trim(),
        notes: document.getElementById('sr-notes').value.trim() || null,
      }),
    });
    document.getElementById('sector-rename-modal').classList.remove('open');
    toast('تم تحديث اسم الأكسس مع الحفاظ على التجميع التلقائي');
    await loadSectors();
  } catch (err) { toast(err.message, true); }
});
document.getElementById('sector-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/sectors', { method: 'POST', body: JSON.stringify({ name: document.getElementById('sec-name').value.trim(), match_type: document.getElementById('sec-type').value, match_value: document.getElementById('sec-val').value.trim() }) });
    document.getElementById('sector-form').reset();
    toast('تمت إضافة القطاع');
    await loadSectors();
  } catch (err) { toast(err.message, true); }
});
async function deleteSector(id) {
  try { await api(`/api/sectors/${id}`, { method: 'DELETE' }); await loadSectors(); } catch (err) { toast(err.message, true); }
}

async function loadAuthLogs() {
  const logs = await api('/api/auth-logs?limit=120');
  document.getElementById('logs-body').innerHTML = !logs.length
    ? '<tr><td colspan="7" class="empty-state">لا توجد سجلات</td></tr>'
    : logs.map((l) => `
      <tr>
        <td data-label="الوقت" class="num">${fmtTime(l.created_at)}</td>
        <td data-label="الكرت">${voucherLinkHtml(l.username)}</td>
        <td data-label="الراوتر" class="mono">${esc(l.nas_ip)}</td>
        <td data-label="MAC" class="mono">${esc(l.calling_station_id || '-')}</td>
        <td data-label="النتيجة">${l.result === 'accept' ? '<span class="badge badge-active">قبول</span>' : '<span class="badge badge-expired">رفض</span>'}</td>
        <td data-label="السبب">${esc(reasonArabic(l.reason))}</td>
        <td data-label="التكرار" class="num">${fmtNum(l.hit_count)}</td>
      </tr>
    `).join('');
}

async function generateMikrotikScript() {
  const qs = new URLSearchParams();
  const nid = document.getElementById('mk-nas').value;
  if (nid) qs.set('nas_id', nid);
  qs.set('server_ip', document.getElementById('mk-server-ip').value.trim() || window.location.hostname);
  qs.set('ros_version', document.getElementById('mk-ver').value);
  const res = await api(`/api/mikrotik-script?${qs.toString()}`);
  document.getElementById('mk-script-out').textContent = res.script;
}
document.getElementById('mk-gen-btn').addEventListener('click', () => generateMikrotikScript().catch((e) => toast(e.message, true)));
document.getElementById('mk-copy-btn').addEventListener('click', () => { navigator.clipboard?.writeText(document.getElementById('mk-script-out').textContent); toast('تم نسخ السكربت'); });

async function loadSettings() {
  const s = await api('/api/settings');
  state.settings = s;
  applyTheme(s.ui_theme || 'dark');
  document.getElementById('s-currency').value = s.default_currency;
  document.getElementById('s-tz').value = s.timezone;
  document.getElementById('s-stale').value = s.stale_session_minutes;
  document.getElementById('s-flush').value = s.flush_interval_sec;
  const sInterim = document.getElementById('s-interim');
  if (sInterim) sInterim.value = s.acct_interim_interval ?? 300;
  document.getElementById('s-bf-max').value = s.brute_force_max_attempts;
  if (document.getElementById('s-bf-window')) document.getElementById('s-bf-window').value = s.brute_force_window_sec ?? 60;
  document.getElementById('s-bf-block').value = s.brute_force_block_sec;
  document.getElementById('s-theme').value = s.ui_theme || 'dark';
  document.getElementById('s-numerals').value = s.ui_numerals || 'en';
  document.getElementById('s-bf-en').checked = s.brute_force_enabled;
  if (document.getElementById('s-public-check')) document.getElementById('s-public-check').checked = !!s.public_check_enabled;
  if (document.getElementById('s-auto-maint')) document.getElementById('s-auto-maint').checked = !!s.auto_maintenance_enabled;
  if (document.getElementById('s-auto-maint-hour')) document.getElementById('s-auto-maint-hour').value = s.auto_maintenance_hour || '03:30';
  if (document.getElementById('s-purge-exp-days')) document.getElementById('s-purge-exp-days').value = s.auto_purge_expired_days ?? 30;
  if (document.getElementById('s-purge-logs-days')) document.getElementById('s-purge-logs-days').value = s.auto_purge_logs_days ?? 30;
  document.getElementById('s-trim').checked = s.trim_username;
  document.getElementById('s-ci').checked = s.case_insensitive_username;
  document.getElementById('s-tguard').checked = s.time_guard_enabled;
  document.getElementById('s-sec').checked = s.sector_tracking_enabled;
  document.getElementById('s-auto-archive').checked = !!s.auto_archive_consumed_batches;

  // Smart monitoring inputs
  const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
  const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = !!v; };
  setVal('sc-drop', s.smart_drop_percent ?? 50);
  setVal('sc-growth', s.smart_growth_percent ?? 50);
  setVal('sc-limit', s.smart_top_devices_limit ?? 10);
  setVal('sc-days', s.smart_compare_days ?? 30);
  setVal('sc-type', s.smart_notify_type || 'both');
  setVal('sc-snooze', s.smart_snooze_minutes ?? 60);
  setVal('sc-toast-max', s.toast_max_items ?? 4);
  setChk('sc-enabled', s.smart_alerts_enabled);
  setChk('sc-persistent', s.smart_alert_persistent);

  // Telegram settings inputs
  setChk('s-tg-enabled', s.telegram_enabled);
  setChk('s-tg-backup-daily', s.telegram_backup_daily);
  setChk('s-tg-backup-assets', s.telegram_backup_include_assets);
  setChk('s-tg-daily-report', s.telegram_daily_report_enabled);
  setChk('s-tg-report-all-sectors', s.telegram_report_all_sectors);
  setChk('s-tg-report-include-pos', s.telegram_report_include_pos);
  setVal('s-tg-daily-time', s.telegram_daily_report_time || '23:55');
  setChk('s-tg-outage', s.telegram_outage_alert);
  setChk('s-tg-smart', s.telegram_smart_alert);
  setVal('s-tg-chat-id', s.telegram_chat_id || '');
  setVal('s-mass-outage', s.mass_outage_min_sessions ?? 5);
  const tgTokenEl = document.getElementById('s-tg-token');
  const tgHintEl = document.getElementById('s-tg-token-hint');
  if (tgTokenEl) tgTokenEl.value = '';
  if (tgHintEl) {
    tgHintEl.textContent = s.telegram_has_token
      ? `التوكن محفوظ (${s.telegram_bot_token_masked || '****'}) — اترك الحقل فارغاً للإبقاء عليه`
      : 'لم يتم إدخال توكن البوت بعد';
  }
  const tgLastEl = document.getElementById('s-tg-last-backup');
  if (tgLastEl) {
    tgLastEl.textContent = s.telegram_last_backup_date ? `آخر إرسال: ${s.telegram_last_backup_date}` : 'لم يُرسل بعد';
  }
}

document.getElementById('settings-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const updated = await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        default_currency: document.getElementById('s-currency').value.trim(),
        timezone: document.getElementById('s-tz').value.trim(),
        stale_session_minutes: Number(document.getElementById('s-stale').value),
        flush_interval_sec: Number(document.getElementById('s-flush').value),
        acct_interim_interval: Number(document.getElementById('s-interim')?.value ?? 300),
        brute_force_max_attempts: Number(document.getElementById('s-bf-max').value),
        brute_force_window_sec: Number(document.getElementById('s-bf-window')?.value ?? 60),
        brute_force_block_sec: Number(document.getElementById('s-bf-block').value),
        ui_theme: document.getElementById('s-theme').value,
        ui_numerals: document.getElementById('s-numerals').value,
        brute_force_enabled: document.getElementById('s-bf-en').checked,
        public_check_enabled: !!document.getElementById('s-public-check')?.checked,
        auto_maintenance_enabled: !!document.getElementById('s-auto-maint')?.checked,
        auto_maintenance_hour: document.getElementById('s-auto-maint-hour')?.value || '03:30',
        auto_purge_expired_days: Number(document.getElementById('s-purge-exp-days')?.value ?? 30),
        auto_purge_logs_days: Number(document.getElementById('s-purge-logs-days')?.value ?? 30),
        trim_username: document.getElementById('s-trim').checked,
        case_insensitive_username: document.getElementById('s-ci').checked,
        time_guard_enabled: document.getElementById('s-tguard').checked,
        sector_tracking_enabled: document.getElementById('s-sec').checked,
        auto_archive_consumed_batches: document.getElementById('s-auto-archive').checked,
      }),
    });
    state.settings = updated;
    state.publicCheckEnabled = !!updated.public_check_enabled;
    applyTheme(updated.ui_theme);
    toast('تم حفظ الإعدادات وتطبيقها فوراً');
  } catch (err) { toast(err.message, true); }
});

// ---- Stage 3: Offline SVG Charts, Smart Alerts Engine & Settings ----
const CHART_COLORS = ['#0EA5E9', '#22C55E', '#F59E0B', '#A855F7', '#EC4899', '#14B8A6', '#6366F1', '#EF4444'];

function renderDonutChart(el, slices, currency) {
  if (!el) return;
  if (!slices || !slices.length) {
    el.innerHTML = '<div class="empty-state" style="width:100%;">لا توجد مبيعات في هذه الفترة</div>';
    return;
  }
  const totalRev = slices.reduce((s, x) => s + Number(x.revenue || 0), 0);
  const totalCnt = slices.reduce((s, x) => s + Number(x.count || 0), 0);
  const r = 62;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const arcs = slices.map((item, idx) => {
    const share = totalRev > 0 ? (item.revenue / totalRev) : (totalCnt > 0 ? (item.count / totalCnt) : 0);
    const len = share * circ;
    const color = CHART_COLORS[idx % CHART_COLORS.length];
    const seg = `<circle cx="90" cy="90" r="${r}" fill="transparent" stroke="${color}" stroke-width="24"
      stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}"
      stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 90 90)"/>`;
    offset += len;
    return seg;
  }).join('');

  const legend = slices.map((item, idx) => {
    const color = CHART_COLORS[idx % CHART_COLORS.length];
    return `
      <div class="donut-item">
        <div style="display:flex;align-items:center;gap:7px;">
          <span class="donut-dot" style="background:${color};"></span>
          <strong>${esc(item.label)}</strong>
        </div>
        <div class="num" style="color:var(--ink-secondary);">
          ${fmtNum(item.revenue, { maximumFractionDigits: 1 })} ${esc(currency)}
          <span class="field-hint">(${fmtNum(item.percent, { maximumFractionDigits: 1 })}%)</span>
        </div>
      </div>
    `;
  }).join('');

  el.innerHTML = `
    <svg class="donut-svg" viewBox="0 0 180 180" aria-label="توزيع مبيعات الباقات">
      <circle cx="90" cy="90" r="${r}" fill="transparent" stroke="var(--border)" stroke-width="24"/>
      ${arcs}
      <text x="90" y="85" text-anchor="middle" fill="var(--ink-primary)" font-size="14" font-weight="700">${fmtNum(totalCnt)}</text>
      <text x="90" y="103" text-anchor="middle" fill="var(--ink-muted)" font-size="10">كرت مفعّل</text>
    </svg>
    <div class="donut-legend">${legend}</div>
  `;
}

function renderBarChart(el, slices, currency) {
  if (!el) return;
  if (!slices || !slices.length) {
    el.innerHTML = '<div class="empty-state">لا توجد بيانات أجهزة أو قطاعات في هذه الفترة</div>';
    return;
  }
  const maxVal = Math.max(...slices.map((s) => Number(s.revenue || s.count || 0)), 1);
  el.innerHTML = slices.map((item) => {
    const v = Number(item.revenue || 0);
    const pctW = Math.max(4, Math.round(((v || item.count) / maxVal) * 100));
    return `
      <div class="bar-row">
        <div class="bar-meta">
          <strong>${esc(item.label)}</strong>
          <span class="num">${fmtNum(v, { maximumFractionDigits: 1 })} ${esc(currency)} · ${fmtNum(item.count)} كرت (${fmtNum(item.percent, { maximumFractionDigits: 1 })}%)</span>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width:${pctW}%;"></div></div>
      </div>
    `;
  }).join('');
}

function renderSmartAlerts(alerts) {
  state.smartAlerts = alerts || [];
  const nowSec = Math.floor(Date.now() / 1000);
  const visible = state.smartAlerts.filter((a) => !a.is_read && Number(a.snoozed_until || 0) <= nowSec);
  const badge = document.getElementById('alerts-unread-badge');
  const cntBadge = document.getElementById('smart-alerts-count');
  if (badge) {
    badge.style.display = visible.length ? 'inline-flex' : 'none';
    badge.textContent = fmtNum(visible.length);
  }
  if (cntBadge) {
    cntBadge.textContent = `${fmtNum(visible.length)} تنبيه نشط`;
    cntBadge.className = 'badge ' + (visible.some((x) => x.severity === 'critical') ? 'badge-expired' : visible.length ? 'badge-warn' : 'badge-active');
  }

  const listEl = document.getElementById('smart-alerts-list');
  if (!listEl) return;
  if (!visible.length) {
    listEl.innerHTML = '<div class="empty-state" style="padding:14px;">لا توجد تنبيهات نشطة حالياً — كل المؤشرات والمخزون ضمن الحدود الطبيعية</div>';
    return;
  }
  listEl.innerHTML = visible.map((a) => `
    <div class="alert-card ${esc(a.severity || 'warn')}">
      <div>
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
          <span class="badge ${a.severity === 'critical' ? 'badge-expired' : a.severity === 'info' ? 'badge-unused' : 'badge-warn'}">${a.severity === 'critical' ? 'حرج' : a.severity === 'info' ? 'نمو / معلومة' : 'تنبيه'}</span>
          <strong>${esc(a.title)}</strong>
          <span class="field-hint num">${fmtTime(a.updated_at)}</span>
        </div>
        <div style="font-size:13px;color:var(--ink-secondary);">${esc(a.message)}</div>
      </div>
      <div class="alert-actions">
        <button type="button" class="btn btn-secondary btn-sm" onclick="snoozeSmartAlert(${a.id})">تجاهل مؤقت</button>
        <button type="button" class="btn btn-primary btn-sm" onclick="ackSmartAlert(${a.id})">تمت المراجعة</button>
      </div>
    </div>
  `).join('');
}

async function loadAnalyticsDashboard() {
  const qs = new URLSearchParams({ period: state.analyticsPeriod || '30d' });
  if (state.analyticsPeriod === 'custom') {
    const f = document.getElementById('an-from')?.value;
    const t = document.getElementById('an-to')?.value;
    if (f) qs.set('from_date', f);
    if (t) qs.set('to_date', t);
  }
  const d = await api(`/api/analytics/dashboard?${qs.toString()}`);
  const curr = d.currency || 'YER';
  document.getElementById('an-net-rev').textContent = `${fmtNum(d.net_revenue, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('an-cash-bal').textContent = `${fmtNum(d.finance_cash_balance, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('an-recv').textContent = `${fmtNum(d.outstanding_receivables, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('an-prof-total').textContent = `${fmtNum(d.gross_revenue, { maximumFractionDigits: 1 })} ${curr}`;
  document.getElementById('an-dev-total').textContent = `${fmtNum(d.activated_count)} كرت`;

  renderDonutChart(document.getElementById('dash-donut-wrap'), d.top_profiles, curr);
  renderBarChart(document.getElementById('dash-bars-wrap'), d.top_devices, curr);
  renderSmartAlerts(d.active_alerts);
}

document.querySelectorAll('.an-period-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    state.analyticsPeriod = btn.dataset.period;
    document.querySelectorAll('.an-period-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.getElementById('an-custom-dates').style.display = state.analyticsPeriod === 'custom' ? 'flex' : 'none';
    if (state.analyticsPeriod !== 'custom') await loadAnalyticsDashboard();
  });
});
document.getElementById('an-apply-btn')?.addEventListener('click', loadAnalyticsDashboard);

document.getElementById('alerts-bell-btn')?.addEventListener('click', async () => {
  if (state.view !== 'dashboard') await switchView('dashboard');
  document.getElementById('smart-alerts-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
});

document.getElementById('smart-cfg-toggle-btn')?.addEventListener('click', async () => {
  const box = document.getElementById('smart-cfg-box');
  if (!box) return;
  const open = box.style.display === 'none';
  box.style.display = open ? 'block' : 'none';
  if (open) await loadSettings().catch(() => {});
});

document.getElementById('smart-scan-btn')?.addEventListener('click', async () => {
  try {
    const alerts = await api('/api/analytics/scan-now', { method: 'POST' });
    renderSmartAlerts(alerts);
    toast('اكتمل فحص المراقبة الذكية والمخزون');
  } catch (err) { toast(err.message, true); }
});

document.getElementById('smart-cfg-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const updated = await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        smart_alerts_enabled: document.getElementById('sc-enabled').checked,
        smart_drop_percent: Number(document.getElementById('sc-drop').value || 50),
        smart_growth_percent: Number(document.getElementById('sc-growth').value || 50),
        smart_top_devices_limit: Number(document.getElementById('sc-limit').value || 10),
        smart_compare_days: Number(document.getElementById('sc-days').value || 30),
        smart_notify_type: document.getElementById('sc-type').value,
        smart_alert_persistent: document.getElementById('sc-persistent').checked,
        smart_snooze_minutes: Number(document.getElementById('sc-snooze').value || 60),
        toast_max_items: Number(document.getElementById('sc-toast-max').value || 4),
      }),
    });
    state.settings = updated;
    const alerts = await api('/api/analytics/scan-now', { method: 'POST' });
    renderSmartAlerts(alerts);
    toast('تم حفظ قواعد المراقبة وتشغيل الفحص');
  } catch (err) { toast(err.message, true); }
});

window.ackSmartAlert = async function (id) {
  try {
    await api(`/api/analytics/alerts/${id}/ack`, { method: 'POST' });
    renderSmartAlerts(state.smartAlerts.filter((a) => a.id !== id));
    toast('تمت مراجعة التنبيه');
  } catch (err) { toast(err.message, true); }
};

window.snoozeSmartAlert = async function (id) {
  try {
    const res = await api(`/api/analytics/alerts/${id}/snooze`, { method: 'POST', body: JSON.stringify({}) });
    const until = res.snoozed_until || 0;
    state.smartAlerts = state.smartAlerts.map((a) => (a.id === id ? { ...a, snoozed_until: until } : a));
    renderSmartAlerts(state.smartAlerts);
    toast('تم تأجيل التنبيه مؤقتاً');
  } catch (err) { toast(err.message, true); }
};

// ---- Stage 3: POS Inventory, Settlement, Ledger & A4 Account Statement ----
async function loadPosView() {
  await loadPos();
  if (state.posTab === 'inventory') await loadPosInventory();
  else if (state.posTab === 'ledger') await loadFinanceLedgerTab();
}

document.querySelectorAll('.pos-tab-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    state.posTab = btn.dataset.postab;
    document.querySelectorAll('.pos-tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.pos-subpane').forEach((p) => { p.style.display = p.id === `pos-pane-${state.posTab}` ? 'block' : 'none'; });
    await loadPosView();
  });
});

document.getElementById('pos-ignore-arch')?.addEventListener('change', loadPosInventory);
document.getElementById('pos-refresh-inv-btn')?.addEventListener('click', loadPosInventory);
document.getElementById('pos-bd-apply-btn')?.addEventListener('click', () => { if (state.selectedPosId) loadPosBreakdown(state.selectedPosId); });
document.getElementById('pos-bd-group-batch')?.addEventListener('click', () => {
  state.posBreakdownGroup = 'batch';
  document.getElementById('pos-bd-group-batch').classList.add('active');
  document.getElementById('pos-bd-group-prof').classList.remove('active');
  if (state.selectedPosId) loadPosBreakdown(state.selectedPosId);
});
document.getElementById('pos-bd-group-prof')?.addEventListener('click', () => {
  state.posBreakdownGroup = 'profile';
  document.getElementById('pos-bd-group-prof').classList.add('active');
  document.getElementById('pos-bd-group-batch').classList.remove('active');
  if (state.selectedPosId) loadPosBreakdown(state.selectedPosId);
});

async function loadPosInventory() {
  const ignoreArch = !!document.getElementById('pos-ignore-arch')?.checked;
  const rows = await api(`/api/pos/summary?ignore_archived=${ignoreArch}`);
  state.posSummaries = rows;
  const curr = state.settings?.default_currency || 'YER';
  const body = document.getElementById('pos-inv-body');
  if (!body) return;
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="9" class="empty-state">لا توجد نقاط بيع بعد</td></tr>';
    document.getElementById('pos-bd-body').innerHTML = '';
    return;
  }
  if (!state.selectedPosId || !rows.some((r) => r.pos_id === state.selectedPosId)) {
    state.selectedPosId = rows[0].pos_id;
  }
  const canSettle = state.me?.role === 'owner' || state.me?.role === 'accountant';
  body.innerHTML = rows.map((r) => `
    <tr class="${r.pos_id === state.selectedPosId ? 'pos-row-selected' : ''}" style="cursor:pointer;" onclick="selectPosInventoryRow(${r.pos_id})">
      <td data-label="النقطة"><strong>${esc(r.name)}</strong><div class="field-hint">${esc(r.pos_code || `#${r.pos_id}`)}</div></td>
      <td data-label="الإجمالي" class="num">${fmtNum(r.total_vouchers)}</td>
      <td data-label="المباع" class="num" style="color:var(--ok-text);">${fmtNum(r.sold_vouchers)}</td>
      <td data-label="المتبقي" class="num" style="color:var(--accent);">${fmtNum(r.remaining_vouchers)}</td>
      <td data-label="غير المصفّى" class="num">${fmtNum(r.unsettled_count)} (${fmtNum(r.unsettled_net, { maximumFractionDigits: 1 })} ${esc(curr)})</td>
      <td data-label="دفعات / طبعات" class="num">${fmtNum(r.batches_count)} / ${fmtNum(r.prints_count)}</td>
      <td data-label="المدفوع" class="num">${fmtNum(r.total_payments, { maximumFractionDigits: 1 })}</td>
      <td data-label="المستحق" class="num"><strong>${fmtNum(r.balance_due, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></td>
      <td data-label="إجراءات" onclick="event.stopPropagation()">
        ${canSettle && r.unsettled_count > 0 ? `<button type="button" class="btn btn-primary btn-sm" onclick="openSettlementModal(${r.pos_id})">تسوية</button>` : ''}
        <button type="button" class="btn btn-secondary btn-sm" onclick="printPosStatement(${r.pos_id})">كشف A4</button>
      </td>
    </tr>
  `).join('');
  await loadPosBreakdown(state.selectedPosId);
}

window.selectPosInventoryRow = async function (posId) {
  state.selectedPosId = posId;
  document.querySelectorAll('#pos-inv-body tr').forEach((tr) => tr.classList.remove('pos-row-selected'));
  await loadPosInventory();
};

async function loadPosBreakdown(posId) {
  const ignoreArch = !!document.getElementById('pos-ignore-arch')?.checked;
  const qs = new URLSearchParams({
    group_by: state.posBreakdownGroup || 'batch',
    ignore_archived: String(ignoreArch),
  });
  const fromD = document.getElementById('pos-bd-from')?.value;
  const toD = document.getElementById('pos-bd-to')?.value;
  if (fromD) qs.set('from_date', fromD);
  if (toD) qs.set('to_date', toD);

  const bd = await api(`/api/pos/${posId}/breakdown?${qs.toString()}`);
  const curr = state.settings?.default_currency || 'YER';
  document.getElementById('pos-bd-title').textContent = `تفصيل: ${bd.pos_name}`;
  const canSettle = state.me?.role === 'owner' || state.me?.role === 'accountant';
  const settleBtn = document.getElementById('pos-settle-selected-btn');
  const stmtBtn = document.getElementById('pos-stmt-selected-btn');
  if (settleBtn) {
    settleBtn.style.display = canSettle ? 'inline-flex' : 'none';
    settleBtn.onclick = () => openSettlementModal(posId);
  }
  if (stmtBtn) {
    stmtBtn.style.display = 'inline-flex';
    stmtBtn.onclick = () => printPosStatement(posId);
  }

  const avgBox = document.getElementById('pos-bd-avg');
  if (avgBox) {
    avgBox.style.display = 'flex';
    avgBox.innerHTML = `
      <span>الطلبات/الدفعات بالفترة: <strong class="num">${fmtNum(bd.total_requests)}</strong></span>
      <span>إجمالي الكروت: <strong class="num">${fmtNum(bd.total_cards)}</strong></span>
      <span>متوسط الطلب الواحد: <strong class="num">${fmtNum(bd.avg_cards_per_request, { maximumFractionDigits: 1 })} كرت</strong></span>
      <span>متوسط الطلب اليومي: <strong class="num">${fmtNum(bd.avg_cards_per_day, { maximumFractionDigits: 1 })} كرت/يوم</strong></span>
    `;
  }

  const body = document.getElementById('pos-bd-body');
  if (!body) return;
  body.innerHTML = !bd.rows.length
    ? '<tr><td colspan="9" class="empty-state">لا توجد دفعات لهذه النقطة في الفترة المحددة</td></tr>'
    : bd.rows.map((r) => `
      <tr>
        <td data-label="المرجع"><strong>${esc(r.label)}</strong><div class="field-hint num">${fmtTime(r.last_date)}</div></td>
        <td data-label="الباقة">${esc(r.profile_name)}</td>
        <td data-label="طبعات/دفعات" class="num">${fmtNum(r.batches_or_prints)}</td>
        <td data-label="الإجمالي" class="num">${fmtNum(r.total_cards)}</td>
        <td data-label="المباع" class="num">${fmtNum(r.sold_cards)}</td>
        <td data-label="المتبقي" class="num">${fmtNum(r.remaining_cards)}</td>
        <td data-label="الإيراد" class="num">${fmtNum(r.gross_sales, { maximumFractionDigits: 2 })} ${esc(curr)}</td>
        <td data-label="العمولة" class="num">${fmtNum(r.commission_amount, { maximumFractionDigits: 2 })}</td>
        <td data-label="الصافي" class="num"><strong>${fmtNum(r.net_sales, { maximumFractionDigits: 2 })}</strong></td>
      </tr>
    `).join('');
}

window.openSettlementModal = async function (posId) {
  try {
    const prev = await api(`/api/pos/${posId}/settlement/preview`);
    const curr = state.settings?.default_currency || 'YER';
    document.getElementById('settle-pos-id').value = posId;
    document.getElementById('settle-pos-name').textContent = prev.pos_name;
    document.getElementById('settle-note').value = '';
    document.getElementById('settle-preview-summary').innerHTML = `
      <div class="result-row" style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);"><span>الكروت المفعّلة غير المصفّاة</span><strong class="num">${fmtNum(prev.unsettled_vouchers)} كرت</strong></div>
      <div class="result-row" style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);"><span>إجمالي المبيعات</span><strong class="num">${fmtNum(prev.gross_amount, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></div>
      <div class="result-row" style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);"><span>العمولة (${fmtNum(prev.commission_percent)}${prev.commission_mode === 'percent' ? '%' : ` ${esc(curr)}`})</span><strong class="num">${fmtNum(prev.commission_amount, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></div>
      <div class="result-row" style="display:flex;justify-content:space-between;padding:8px 0;"><span>الصافي المطلوب تسويته</span><strong class="num" style="color:var(--accent);font-size:15px;">${fmtNum(prev.net_amount, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></div>
    `;
    document.getElementById('settle-confirm-btn').disabled = prev.unsettled_vouchers === 0;
    document.getElementById('settlement-modal').classList.add('open');
  } catch (err) { toast(err.message, true); }
};

document.getElementById('settle-close-btn')?.addEventListener('click', () => document.getElementById('settlement-modal').classList.remove('open'));
document.getElementById('settle-confirm-btn')?.addEventListener('click', async () => {
  const posId = Number(document.getElementById('settle-pos-id').value);
  if (!posId) return;
  try {
    const res = await api(`/api/pos/${posId}/settle`, {
      method: 'POST',
      body: JSON.stringify({ note: document.getElementById('settle-note').value.trim() || null }),
    });
    document.getElementById('settlement-modal').classList.remove('open');
    toast(`تمت تسوية ${fmtNum(res.settled_vouchers)} كرت بنجاح (سند #${res.ledger_id})`);
    await loadPosInventory();
  } catch (err) { toast(err.message, true); }
});

window.printPosStatement = async function (posId) {
  try {
    const st = await api(`/api/pos/${posId}/statement`);
    const s = st.summary;
    const curr = st.currency || 'YER';
    const sheet = document.getElementById('print-sheet-root');
    const typeAr = { reseller_settlement: 'تسوية جرد', reseller_payment: 'تحصيل نقدي', expense: 'مصروف', adjustment: 'تعديل', reversal: 'قيد عكسي', reseller_issue: 'إصدار' };
    sheet.innerHTML = `
      <div class="a4-doc">
        <div class="a4-doc-head">
          <div>
            <h2>كشف حساب نقطة بيع — القناص RADIUS</h2>
            <div>النقطة: <strong>${esc(s.name)}</strong> ${s.pos_code ? `(${esc(s.pos_code)})` : ''}</div>
          </div>
          <div style="text-align:left;font-size:11px;">
            <div>تاريخ الكشف: <strong class="num">${fmtTime(st.generated_at)}</strong></div>
            <div>العمولة: <strong>${fmtNum(s.commission_percent)}${s.commission_mode === 'percent' ? '%' : ` ${esc(curr)}`}</strong></div>
          </div>
        </div>
        <div class="a4-doc-kpis">
          <div class="a4-doc-kpi">إجمالي الكروت<strong>${fmtNum(s.total_vouchers)} (متبقي ${fmtNum(s.remaining_vouchers)})</strong></div>
          <div class="a4-doc-kpi">صافي المصفّى<strong>${fmtNum(s.total_settled_net, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></div>
          <div class="a4-doc-kpi">إجمالي المدفوعات<strong>${fmtNum(s.total_payments, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></div>
          <div class="a4-doc-kpi">الرصيد المتبقي المستحق<strong>${fmtNum(s.balance_due, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></div>
        </div>
        <h3>ملخص الدفعات</h3>
        <table>
          <thead><tr><th>الدفعة</th><th>الباقة</th><th>الكروت</th><th>المباع</th><th>المتبقي</th><th>الإيراد</th><th>الصافي</th></tr></thead>
          <tbody>${st.batches.map((b) => `<tr><td>${esc(b.label)}</td><td>${esc(b.profile_name)}</td><td>${fmtNum(b.total_cards)}</td><td>${fmtNum(b.sold_cards)}</td><td>${fmtNum(b.remaining_cards)}</td><td>${fmtNum(b.gross_sales, { maximumFractionDigits: 2 })}</td><td>${fmtNum(b.net_sales, { maximumFractionDigits: 2 })}</td></tr>`).join('') || '<tr><td colspan="7">لا توجد دفعات</td></tr>'}</tbody>
        </table>
        <h3>حركة الدفتر المالي للنقطة</h3>
        <table>
          <thead><tr><th>#</th><th>التاريخ</th><th>النوع</th><th>المبلغ</th><th>البيان</th><th>الحالة</th></tr></thead>
          <tbody>${st.ledger.map((l) => `<tr><td>#${l.id}</td><td>${fmtTime(l.created_at)}</td><td>${esc(typeAr[l.entry_type] || l.entry_type)}</td><td>${fmtNum(l.amount, { maximumFractionDigits: 2 })} ${esc(curr)}</td><td>${esc(l.note || '-')}</td><td>${l.is_reversed ? 'معكوس' : 'ساري'}</td></tr>`).join('') || '<tr><td colspan="6">لا توجد قيود</td></tr>'}</tbody>
        </table>
        <div style="display:flex;justify-content:space-between;margin-top:26px;font-size:12px;">
          <div>توقيع المحاسب / الإدارة: _____________________</div>
          <div>توقيع صاحب النقطة (${esc(s.name)}): _____________________</div>
        </div>
      </div>
    `;
    window.print();
  } catch (err) { toast(err.message, true); }
};

async function loadFinanceLedgerTab() {
  const qs = new URLSearchParams({ limit: '200' });
  const et = document.getElementById('ld-filter-type')?.value;
  const rid = document.getElementById('ld-filter-pos')?.value;
  if (et) qs.set('entry_type', et);
  if (rid) qs.set('reseller_id', rid);
  const [summary, entries] = await Promise.all([
    api('/api/finance/summary'),
    api(`/api/finance/ledger?${qs.toString()}`),
  ]);
  const curr = state.settings?.default_currency || 'YER';
  document.getElementById('fin-settled-gross').textContent = `${fmtNum(summary.total_settled_gross, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('fin-commissions').textContent = `${fmtNum(summary.total_commissions, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('fin-payments').textContent = `${fmtNum(summary.total_payments_received, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('fin-expenses').textContent = `${fmtNum(summary.total_expenses, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('fin-cash-balance').textContent = `${fmtNum(summary.cash_balance, { maximumFractionDigits: 2 })} ${curr}`;
  document.getElementById('fin-receivables').textContent = `${fmtNum(summary.outstanding_receivables, { maximumFractionDigits: 2 })} ${curr}`;

  const typeAr = { reseller_settlement: 'تسوية جرد', reseller_payment: 'تحصيل نقدي', expense: 'مصروف', adjustment: 'تعديل', reversal: 'قيد عكسي', reseller_issue: 'إصدار' };
  const canReverse = state.me?.role === 'owner' || state.me?.role === 'accountant';
  document.getElementById('ledger-body').innerHTML = !entries.length
    ? '<tr><td colspan="8" class="empty-state">لا توجد قيود مالية بعد</td></tr>'
    : entries.map((e) => `
      <tr>
        <td data-label="#" class="mono">#${e.id}</td>
        <td data-label="التاريخ" class="num">${fmtTime(e.created_at)}</td>
        <td data-label="النوع"><span class="badge ${e.entry_type === 'reversal' ? 'badge-warn' : e.entry_type === 'expense' ? 'badge-expired' : 'badge-active'}">${esc(typeAr[e.entry_type] || e.entry_type)}</span></td>
        <td data-label="النقطة">${esc(e.pos_name || 'الصندوق العام')}</td>
        <td data-label="المبلغ" class="num"><strong>${fmtNum(e.amount, { maximumFractionDigits: 2 })}</strong></td>
        <td data-label="البيان">${esc(e.note || e.category || '-')}</td>
        <td data-label="الحالة">${e.is_reversed ? '<span class="badge badge-disabled">معكوس</span>' : e.reversed_entry_id ? `<span class="badge badge-warn">عكس #${e.reversed_entry_id}</span>` : '<span class="badge badge-active">ساري</span>'}</td>
        <td data-label="إجراء">
          ${canReverse && !e.is_reversed && e.entry_type !== 'reversal' ? `<button type="button" class="btn btn-secondary btn-sm" onclick="reverseLedgerEntry(${e.id})">قيد عكسي</button>` : '-'}
        </td>
      </tr>
    `).join('');
}

document.getElementById('ld-filter-type')?.addEventListener('change', loadFinanceLedgerTab);
document.getElementById('ld-filter-pos')?.addEventListener('change', loadFinanceLedgerTab);

document.getElementById('ledger-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/finance/ledger', {
      method: 'POST',
      body: JSON.stringify({
        entry_type: document.getElementById('ld-type').value,
        reseller_id: Number(document.getElementById('ld-pos').value || 0) || null,
        amount: Number(document.getElementById('ld-amount').value),
        category: document.getElementById('ld-cat').value.trim() || null,
        note: document.getElementById('ld-note').value.trim() || null,
      }),
    });
    document.getElementById('ledger-form').reset();
    toast('تم ترحيل القيد المالي للدفتر');
    await loadFinanceLedgerTab();
  } catch (err) { toast(err.message, true); }
});

window.reverseLedgerEntry = async function (id) {
  const note = prompt(`سبب القيد العكسي للسند #${id}؟`);
  if (note === null) return;
  try {
    await api(`/api/finance/ledger/${id}/reverse`, { method: 'POST', body: JSON.stringify({ note }) });
    toast('تم إنشاء القيد العكسي بنجاح');
    await loadFinanceLedgerTab();
  } catch (err) { toast(err.message, true); }
};

// ---- Stage 3: 6-Tab Comprehensive Reports + CSV + A4 Print ----
function ensureReportDefaultDates() {
  const fromEl = document.getElementById('rep-from');
  const toEl = document.getElementById('rep-to');
  if (!fromEl || !toEl) return;
  if (!toEl.value) toEl.value = new Date().toLocaleDateString('en-CA');
  if (!fromEl.value) {
    const d = new Date(Date.now() - 29 * 86_400_000);
    fromEl.value = d.toLocaleDateString('en-CA');
  }
}

document.querySelectorAll('.rep-tab-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    state.reportTab = btn.dataset.rtab;
    document.querySelectorAll('.rep-tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
    await loadReportsView();
  });
});
document.getElementById('rep-refresh-btn')?.addEventListener('click', loadReportsView);
document.getElementById('rep-group')?.addEventListener('change', loadReportsView);
document.getElementById('rep-inc-usage')?.addEventListener('change', loadReportsView);
document.getElementById('rep-deduct-comm')?.addEventListener('change', loadReportsView);

async function loadReportsView() {
  ensureReportDefaultDates();
  const tab = state.reportTab || 'sales';
  document.getElementById('rep-sales-opts').style.display = tab === 'sales' ? 'flex' : 'none';
  const incUsage = !!document.getElementById('rep-inc-usage')?.checked;
  const deductComm = !!document.getElementById('rep-deduct-comm')?.checked;
  const qs = new URLSearchParams({
    from_date: document.getElementById('rep-from')?.value || '',
    to_date: document.getElementById('rep-to')?.value || '',
    group_by: document.getElementById('rep-group')?.value || 'detail',
    include_usage: String(incUsage),
    deduct_commission: String(deductComm),
  });
  const pid = document.getElementById('rep-profile')?.value;
  const rid = document.getElementById('rep-pos')?.value;
  if (pid) qs.set('profile_id', pid);
  if (rid) qs.set('reseller_id', rid);

  const data = await api(`/api/reports/${tab}?${qs.toString()}`);
  state.reportData = data;
  const head = document.getElementById('rep-table-head');
  const body = document.getElementById('rep-table-body');
  const totalsEl = document.getElementById('rep-totals-strip');
  totalsEl.style.display = 'none';
  const curr = data.currency || state.settings?.default_currency || 'YER';

  if (tab === 'sales') {
    head.innerHTML = `<tr>
      <th>البيان</th><th>نقطة البيع / النطاق</th><th>الكروت</th><th>المجاني</th>
      <th>الإجمالي</th>${deductComm ? '<th>العمولة</th><th>الصافي</th>' : ''}
      ${incUsage ? '<th>مجموع الوقت</th><th>مجموع البيانات</th>' : ''}
    </tr>`;
    const rows = data.rows || [];
    body.innerHTML = !rows.length
      ? `<tr><td colspan="9" class="empty-state">لا توجد مبيعات في الفترة المحددة</td></tr>`
      : rows.map((r) => `
        <tr>
          <td data-label="البيان"><strong>${esc(r.label)}</strong></td>
          <td data-label="النطاق">${esc(r.sub_label)}</td>
          <td data-label="الكروت" class="num">${fmtNum(r.cards_count)}</td>
          <td data-label="المجاني" class="num">${fmtNum(r.free_cards_count)}</td>
          <td data-label="الإجمالي" class="num">${fmtNum(r.gross_revenue, { maximumFractionDigits: 2 })} ${esc(curr)}</td>
          ${deductComm ? `<td data-label="العمولة" class="num">${fmtNum(r.commission_amount, { maximumFractionDigits: 2 })}</td><td data-label="الصافي" class="num"><strong>${fmtNum(r.net_revenue, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></td>` : ''}
          ${incUsage ? `<td data-label="الوقت" class="num">${fmtDuration(r.uptime_used_sec)}</td><td data-label="البيانات" class="num">${fmtBytes(r.bytes_used)}</td>` : ''}
        </tr>
      `).join('');
    totalsEl.style.display = 'flex';
    totalsEl.innerHTML = `
      <span>إجمالي الكروت: <strong class="num">${fmtNum(data.total_cards)}</strong> (مجاني ${fmtNum(data.total_free_cards)})</span>
      <span>الإجمالي المالي: <strong class="num">${fmtNum(data.total_gross, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></span>
      ${deductComm ? `<span>العمولات: <strong class="num">${fmtNum(data.total_commission, { maximumFractionDigits: 2 })}</strong> · الصافي: <strong class="num">${fmtNum(data.total_net, { maximumFractionDigits: 2 })} ${esc(curr)}</strong></span>` : ''}
      <span>مجموع الوقت: <strong class="num">${fmtDuration(data.total_uptime_sec)}</strong></span>
      <span>مجموع الاستهلاك: <strong class="num">${fmtBytes(data.total_bytes)}</strong></span>
    `;
  } else if (tab === 'usage') {
    head.innerHTML = '<tr><th>البيان / الفترة</th><th>الجلسات</th><th>إجمالي الوقت</th><th>الرفع (Upload)</th><th>التحميل (Download)</th><th>الإجمالي الكلي</th></tr>';
    const rows = data.rows || [];
    body.innerHTML = !rows.length ? '<tr><td colspan="6" class="empty-state">لا توجد بيانات استهلاك</td></tr>' : rows.map((r) => `
      <tr>
        <td data-label="البيان"><strong>${esc(r.label)}</strong></td>
        <td data-label="الجلسات" class="num">${fmtNum(r.sessions_count)}</td>
        <td data-label="الوقت" class="num">${fmtDuration(r.duration_sec)}</td>
        <td data-label="الرفع" class="num">${fmtBytes(r.bytes_in)}</td>
        <td data-label="التحميل" class="num">${fmtBytes(r.bytes_out)}</td>
        <td data-label="الإجمالي" class="num"><strong>${fmtBytes(r.total_bytes)}</strong></td>
      </tr>
    `).join('');
  } else if (tab === 'batches') {
    head.innerHTML = '<tr><th>الدفعة</th><th>الباقة</th><th>النقطة</th><th>الكمية</th><th>المباع</th><th>المتبقي</th><th>النسبة %</th><th>الإيراد</th><th>التاريخ</th></tr>';
    const rows = data.rows || [];
    body.innerHTML = !rows.length ? '<tr><td colspan="9" class="empty-state">لا توجد دفعات</td></tr>' : rows.map((r) => `
      <tr>
        <td data-label="الدفعة" class="mono"><strong>${esc(r.batch_code)}</strong></td>
        <td data-label="الباقة">${esc(r.profile_name)}</td>
        <td data-label="النقطة">${esc(r.pos_name || '-')}</td>
        <td data-label="الكمية" class="num">${fmtNum(r.quantity)}</td>
        <td data-label="المباع" class="num">${fmtNum(r.sold_count)}</td>
        <td data-label="المتبقي" class="num">${fmtNum(r.remaining_count)}</td>
        <td data-label="النسبة %" class="num">${fmtNum(r.usage_percent, { maximumFractionDigits: 1 })}%</td>
        <td data-label="الإيراد" class="num">${fmtNum(r.gross_revenue, { maximumFractionDigits: 2 })} ${esc(curr)}</td>
        <td data-label="التاريخ" class="num">${fmtTime(r.created_at)}</td>
      </tr>
    `).join('');
  } else if (tab === 'printing') {
    head.innerHTML = '<tr><th>التاريخ</th><th>الدفعة</th><th>الباقة</th><th>القالب</th><th>النمط</th><th>العدد</th><th>المنفّذ</th></tr>';
    const rows = data.rows || [];
    body.innerHTML = !rows.length ? '<tr><td colspan="7" class="empty-state">لا توجد عمليات طباعة</td></tr>' : rows.map((r) => `
      <tr>
        <td data-label="التاريخ" class="num">${fmtTime(r.printed_at)}</td>
        <td data-label="الدفعة" class="mono">${esc(r.batch_code)}</td>
        <td data-label="الباقة">${esc(r.profile_name)}</td>
        <td data-label="القالب">${esc(r.template_name || '-')}</td>
        <td data-label="النمط">${esc(r.print_mode)}</td>
        <td data-label="العدد" class="num">${fmtNum(r.cards_count)}</td>
        <td data-label="المنفّذ">${esc(r.printed_by_name || '-')}</td>
      </tr>
    `).join('');
  } else if (tab === 'ports') {
    head.innerHTML = '<tr><th>الجهاز / القطاع / المنفذ</th><th>الراوتر</th><th>التفعيلات</th><th>الجلسات</th><th>متصل الآن</th><th>المبيعات</th><th>الوقت</th><th>البيانات</th></tr>';
    const rows = data.rows || [];
    body.innerHTML = !rows.length ? '<tr><td colspan="8" class="empty-state">لا توجد بيانات قطاعات أو منافذ</td></tr>' : rows.map((r) => `
      <tr>
        <td data-label="الجهاز / المنفذ"><strong>${esc(r.label)}</strong><div class="field-hint mono">${esc(r.device_key)}</div></td>
        <td data-label="الراوتر">${esc(r.nas_name || '-')}</td>
        <td data-label="التفعيلات" class="num">${fmtNum(r.activations_count)}</td>
        <td data-label="الجلسات" class="num">${fmtNum(r.sessions_count)}</td>
        <td data-label="متصل الآن" class="num"><span class="badge badge-active">${fmtNum(r.active_now_count)}</span></td>
        <td data-label="المبيعات" class="num">${fmtNum(r.revenue, { maximumFractionDigits: 2 })} ${esc(curr)}</td>
        <td data-label="الوقت" class="num">${fmtDuration(r.duration_sec)}</td>
        <td data-label="البيانات" class="num">${fmtBytes(r.total_bytes)}</td>
      </tr>
    `).join('');
  } else if (tab === 'clients') {
    head.innerHTML = '<tr><th>MAC / الجهاز</th><th>الكروت المستخدمة</th><th>آخر كرت</th><th>آخر IP / منفذ</th><th>الجلسات</th><th>الوقت</th><th>الرفع</th><th>التحميل</th><th>الإجمالي</th></tr>';
    const rows = data.rows || [];
    body.innerHTML = !rows.length ? '<tr><td colspan="9" class="empty-state">لا توجد بيانات أجهزة عملاء</td></tr>' : rows.map((r) => `
      <tr>
        <td data-label="MAC" class="mono"><strong>${esc(r.calling_station_id)}</strong></td>
        <td data-label="الكروت" class="num">${fmtNum(r.distinct_vouchers)}</td>
        <td data-label="آخر كرت" class="mono">${esc(r.last_username)}</td>
        <td data-label="IP / منفذ" class="mono">${esc(r.last_framed_ip || '-')} / ${esc(r.last_port || '-')}</td>
        <td data-label="الجلسات" class="num">${fmtNum(r.sessions_count)}</td>
        <td data-label="الوقت" class="num">${fmtDuration(r.duration_sec)}</td>
        <td data-label="الرفع" class="num">${fmtBytes(r.bytes_in)}</td>
        <td data-label="التحميل" class="num">${fmtBytes(r.bytes_out)}</td>
        <td data-label="الإجمالي" class="num"><strong>${fmtBytes(r.total_bytes)}</strong></td>
      </tr>
    `).join('');
  }
}

document.getElementById('rep-csv-btn')?.addEventListener('click', () => {
  const ths = [...document.querySelectorAll('#rep-table-head th')].map((th) => `"${th.textContent.replace(/"/g, '""')}"`);
  const trs = [...document.querySelectorAll('#rep-table-body tr')].map((tr) =>
    [...tr.querySelectorAll('td')].map((td) => `"${td.textContent.trim().replace(/"/g, '""')}"`).join(',')
  );
  if (!trs.length) return toast('لا توجد صفوف للتصدير', true);
  const csv = '\uFEFF' + [ths.join(','), ...trs].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `qanas-report-${state.reportTab}-${new Date().toLocaleDateString('en-CA')}.csv`;
  a.click();
});

document.getElementById('rep-print-btn')?.addEventListener('click', () => {
  const titleMap = { sales: 'تقرير المبيعات', usage: 'تقرير الاستهلاك والوقت', batches: 'تقرير دفعات الكروت', printing: 'تقرير الطباعة', ports: 'تقرير المنافذ والأجهزة', clients: 'تقرير أجهزة العملاء' };
  const sheet = document.getElementById('print-sheet-root');
  const totalsHtml = document.getElementById('rep-totals-strip').style.display !== 'none'
    ? `<div style="margin-top:8px;padding:8px;border:1px solid #CBD5E1;background:#F8FAFC;font-size:11.5px;">${document.getElementById('rep-totals-strip').innerHTML}</div>`
    : '';
  sheet.innerHTML = `
    <div class="a4-doc">
      <div class="a4-doc-head">
        <div>
          <h2>${esc(titleMap[state.reportTab] || 'تقرير')} — القناص RADIUS</h2>
          <div>الفترة: ${esc(document.getElementById('rep-from').value)} إلى ${esc(document.getElementById('rep-to').value)}</div>
        </div>
        <div style="font-size:11px;">تاريخ الطباعة: ${new Date().toLocaleDateString('en-CA')}</div>
      </div>
      <table>
        <thead>${document.getElementById('rep-table-head').innerHTML}</thead>
        <tbody>${document.getElementById('rep-table-body').innerHTML}</tbody>
      </table>
      ${totalsHtml}
    </div>
  `;
  window.print();
});

// ---- Stage 3: RBAC Users, Audit Logs & Telegram UI ----
async function loadUsersAndAudit() {
  if (state.me?.role === 'owner') {
    await loadPos();
    const users = await api('/api/users');
    state.adminUsers = users;
    document.getElementById('users-body').innerHTML = users.map((u) => `
      <tr>
        <td data-label="المستخدم"><strong>${esc(u.username)}</strong></td>
        <td data-label="الدور">${esc(ROLE_AR[u.role] || u.role)}</td>
        <td data-label="النقطة">${esc(u.pos_name || '-')}</td>
        <td data-label="الحالة">${u.is_active ? '<span class="badge badge-active">نشط</span>' : '<span class="badge badge-disabled">معطل</span>'}</td>
        <td data-label="تعديل"><button type="button" class="btn btn-secondary btn-sm" onclick="editAdminUser(${u.id})">تعديل</button></td>
      </tr>
    `).join('');
  }
  await loadAuditLogs();
}

async function loadAuditLogs() {
  const act = document.getElementById('audit-action-filter')?.value?.trim() || '';
  const logs = await api(`/api/audit-logs?limit=150${act ? `&action=${encodeURIComponent(act)}` : ''}`);
  document.getElementById('audit-body').innerHTML = !logs.length
    ? '<tr><td colspan="5" class="empty-state">لا توجد سجلات تدقيق</td></tr>'
    : logs.map((a) => `
      <tr>
        <td data-label="الوقت" class="num">${fmtTime(a.created_at)}</td>
        <td data-label="المنفذ"><strong>${esc(a.admin_username || 'النظام')}</strong></td>
        <td data-label="الإجراء" class="mono">${esc(a.action)}</td>
        <td data-label="الهدف" class="mono">${esc(a.target || '-')}</td>
        <td data-label="التفاصيل" style="max-width:240px;overflow:hidden;text-overflow:ellipsis;">${esc(a.details_json || '-')}</td>
      </tr>
    `).join('');
}

document.getElementById('audit-refresh-btn')?.addEventListener('click', loadAuditLogs);
document.getElementById('u-role')?.addEventListener('change', (e) => {
  document.getElementById('u-pos-wrap').style.display = e.target.value === 'reseller' ? 'block' : 'none';
});
document.getElementById('u-reset-btn')?.addEventListener('click', () => {
  document.getElementById('user-form').reset();
  document.getElementById('u-id').value = '';
  document.getElementById('u-username').disabled = false;
  document.getElementById('u-pos-wrap').style.display = 'none';
});

window.editAdminUser = function (id) {
  const u = state.adminUsers.find((x) => x.id === id);
  if (!u) return;
  document.getElementById('u-id').value = u.id;
  document.getElementById('u-username').value = u.username;
  document.getElementById('u-username').disabled = true;
  document.getElementById('u-password').value = '';
  document.getElementById('u-role').value = u.role;
  document.getElementById('u-reseller').value = u.reseller_id || '';
  document.getElementById('u-pos-wrap').style.display = u.role === 'reseller' ? 'block' : 'none';
  document.getElementById('u-active').checked = !!u.is_active;
};

document.getElementById('user-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('u-id').value;
  const role = document.getElementById('u-role').value;
  const payload = {
    username: document.getElementById('u-username').value.trim(),
    password: document.getElementById('u-password').value || undefined,
    role,
    reseller_id: role === 'reseller' ? (Number(document.getElementById('u-reseller').value || 0) || null) : null,
    is_active: document.getElementById('u-active').checked,
  };
  try {
    if (id) await api(`/api/users/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/users', { method: 'POST', body: JSON.stringify(payload) });
    toast('تم حفظ المستخدم بنجاح');
    document.getElementById('u-reset-btn').click();
    await loadUsersAndAudit();
  } catch (err) { toast(err.message, true); }
});

// Telegram settings & actions
document.getElementById('tg-clear-token-btn')?.addEventListener('click', async () => {
  if (!confirm('مسح Bot Token المحفوظ؟')) return;
  try {
    await api('/api/settings', { method: 'PUT', body: JSON.stringify({ telegram_bot_token: '__CLEAR__' }) });
    toast('تم مسح التوكن');
    await loadSettings();
  } catch (err) { toast(err.message, true); }
});

document.getElementById('tg-save-btn')?.addEventListener('click', async () => {
  const payload = {
    telegram_enabled: document.getElementById('s-tg-enabled').checked,
    telegram_chat_id: document.getElementById('s-tg-chat-id').value.trim(),
    telegram_backup_daily: document.getElementById('s-tg-backup-daily').checked,
    telegram_backup_include_assets: !!document.getElementById('s-tg-backup-assets')?.checked,
    telegram_daily_report_enabled: !!document.getElementById('s-tg-daily-report')?.checked,
    telegram_report_all_sectors: !!document.getElementById('s-tg-report-all-sectors')?.checked,
    telegram_report_include_pos: !!document.getElementById('s-tg-report-include-pos')?.checked,
    telegram_daily_report_time: document.getElementById('s-tg-daily-time')?.value || '23:55',
    telegram_outage_alert: document.getElementById('s-tg-outage').checked,
    telegram_smart_alert: document.getElementById('s-tg-smart').checked,
    mass_outage_min_sessions: Number(document.getElementById('s-mass-outage').value || 5),
  };
  const tok = document.getElementById('s-tg-token').value.trim();
  if (tok) payload.telegram_bot_token = tok;
  try {
    await api('/api/settings', { method: 'PUT', body: JSON.stringify(payload) });
    toast('تم حفظ إعدادات Telegram');
    await loadSettings();
  } catch (err) { toast(err.message, true); }
});

document.getElementById('tg-test-btn')?.addEventListener('click', async (e) => {
  await withBusy(
    'جاري إرسال رسالة اختبار إلى Telegram...',
    'يتم التواصل مع خادم Telegram وتجربة الصلاحيات...',
    async () => {
      try {
        await api('/api/telegram/test', { method: 'POST' });
        toast('تم إرسال رسالة الاختبار إلى Telegram بنجاح');
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('tg-backup-btn')?.addEventListener('click', async (e) => {
  await withBusy(
    'جاري ضغط وإرسال النسخة إلى Telegram...',
    'يتم أخذ نسخة احتياطية متسقة وإرسالها لبوت Telegram...',
    async () => {
      try {
        const res = await api('/api/telegram/send-backup', { method: 'POST' });
        toast(res.message || 'تم إرسال النسخة الاحتياطية المضغوطة بنجاح');
        await loadSettings();
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

document.getElementById('tg-daily-report-btn')?.addEventListener('click', async (e) => {
  await withBusy(
    'جاري إرسال التقرير اليومي إلى Telegram...',
    'يتم تجميع إحصائيات اليوم والأكسسات ونقاط البيع...',
    async () => {
      try {
        const res = await api('/api/telegram/send-daily-report', { method: 'POST' });
        toast(res.message || 'تم إرسال التقرير اليومي إلى Telegram');
      } catch (err) { toast(err.message, true); }
    },
    e.currentTarget,
  );
});

// ---- Commercial Polish Pack: Auto-Refresh, Global Quick Search, Instant Vouchers, Stale Cleanup, Maintenance & Restore, Security Bans ----
(function initAutoRefresh() {
  try {
    const saved = localStorage.getItem('qanas_auto_refresh');
    if (saved === '0') state.autoRefreshEnabled = false;
  } catch {}
  const btn = document.getElementById('auto-refresh-toggle');
  const lbl = document.getElementById('auto-refresh-label');
  const syncUi = () => {
    if (btn) btn.classList.toggle('active', !!state.autoRefreshEnabled);
    if (lbl) lbl.textContent = state.autoRefreshEnabled ? 'تلقائي: 10ث' : 'تلقائي: متوقف';
  };
  syncUi();
  btn?.addEventListener('click', () => {
    state.autoRefreshEnabled = !state.autoRefreshEnabled;
    try { localStorage.setItem('qanas_auto_refresh', state.autoRefreshEnabled ? '1' : '0'); } catch {}
    syncUi();
  });
  setInterval(async () => {
    if (!state.autoRefreshEnabled || document.hidden) return;
    if (document.getElementById('app-shell')?.style.display === 'none') return;
    if (document.querySelector('.modal-backdrop.open')) return;
    try {
      if (state.view === 'dashboard') {
        await loadDashboard();
      } else if (state.view === 'sessions' && state.sessTab === 'live') {
        await loadSessions();
      } else if (state.view === 'logs') {
        await Promise.all([loadSecurityBans(), loadAuthLogs()]);
      }
    } catch {}
  }, 10000);
})();

window.disconnectVoucherNow = async function (id) {
  try {
    await api(`/api/vouchers/${id}/disconnect`, { method: 'POST', body: '{}' });
    toast('تم إرسال أمر فصل الجلسة للراوتر');
    await openVoucherDetails(id);
  } catch (err) { toast(err.message, true); }
};

document.getElementById('sess-cleanup-stale-btn')?.addEventListener('click', async () => {
  const forceAll = !!document.getElementById('sess-cleanup-force-all')?.checked;
  if (forceAll && !confirm('سيتم إغلاق ونقل جميع الجلسات النشطة الحالية إلى السجل؛ هل أنت متأكد؟')) return;
  try {
    const res = await api('/api/sessions/cleanup-stale', {
      method: 'POST',
      body: JSON.stringify({ force_all: forceAll }),
    });
    toast(`تم تنظيف ${fmtNum(res.cleaned || 0)} جلسة معلّقة`);
    await loadSessions();
  } catch (err) { toast(err.message, true); }
});

async function loadSecurityBans() {
  const body = document.getElementById('bans-body');
  if (!body) return;
  try {
    const bans = await api('/api/security/bans');
    body.innerHTML = !bans.length
      ? '<tr><td colspan="4" class="empty-state">لا توجد أجهزة محظورة حالياً</td></tr>'
      : bans.map((b) => `
        <tr>
          <td data-label="MAC" class="mono"><strong>${esc(b.calling_station_id)}</strong></td>
          <td data-label="المحاولات الفاشلة" class="num">${fmtNum(b.attempts)}</td>
          <td data-label="المتبقي لفك الحظر" class="num">${fmtDuration(b.remaining_sec)}</td>
          <td data-label="إجراء"><button type="button" class="btn btn-secondary btn-sm" onclick="unbanSecurityMac('${encodeURIComponent(b.calling_station_id)}')">فك الحظر</button></td>
        </tr>
      `).join('');
  } catch {
    body.innerHTML = '<tr><td colspan="4" class="empty-state">تعذر جلب المحظورين</td></tr>';
  }
}
window.unbanSecurityMac = async function (encodedMac) {
  try {
    await api(`/api/security/bans/${encodedMac}`, { method: 'DELETE' });
    toast('تم فك الحظر عن الجهاز فوراً');
    await loadSecurityBans();
  } catch (err) { toast(err.message, true); }
};
document.getElementById('bans-refresh-btn')?.addEventListener('click', () => loadSecurityBans());

(function initGlobalQuickSearch() {
  const inp = document.getElementById('global-qsearch-input');
  const drop = document.getElementById('global-qsearch-results');
  if (!inp || !drop) return;
  let timer = null;
  let lastItems = [];
  const closeDrop = () => drop.classList.remove('open');

  const runSearch = async () => {
    const q = inp.value.trim();
    if (!q) { closeDrop(); return; }
    try {
      const items = await api(`/api/vouchers/quick-search?q=${encodeURIComponent(q)}&limit=10`);
      lastItems = items || [];
      drop.innerHTML = !lastItems.length
        ? '<div class="qsearch-item"><span class="field-hint">لا توجد نتائج مطابقة</span></div>'
        : lastItems.map((v) => `
          <div class="qsearch-item" data-qsid="${v.id}">
            <div>
              <strong class="mono">${esc(v.username)}</strong>
              <span class="field-hint mono">#${fmtNum(v.serial_no)}</span>
              <div class="field-hint">${esc(v.profile_name)}${v.last_ip ? ` · ${esc(v.last_ip)}` : ''}</div>
            </div>
            <div>${statusBadge(v.status, !!v.is_online)}</div>
          </div>
        `).join('');
      drop.classList.add('open');
      drop.querySelectorAll('[data-qsid]').forEach((el) => {
        el.addEventListener('click', () => {
          closeDrop();
          openVoucherDetails(Number(el.dataset.qsid));
        });
      });
    } catch {}
  };

  inp.addEventListener('input', () => {
    clearTimeout(timer);
    if (!inp.value.trim()) { closeDrop(); return; }
    timer = setTimeout(runSearch, 240);
  });
  inp.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { closeDrop(); inp.blur(); }
    if (e.key === 'Enter') {
      e.preventDefault();
      if (lastItems.length === 1 && inp.value.trim()) {
        closeDrop();
        openVoucherDetails(lastItems[0].id);
      } else {
        runSearch();
      }
    }
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('#global-quick-search-wrap')) closeDrop();
  });
})();

function getInstantDefaults() {
  let local = {};
  try {
    local = JSON.parse(localStorage.getItem('qanas_instant_defaults') || '{}') || {};
  } catch {}
  const s = state.settings || {};
  return {
    charset: s.instant_default_charset || local.charset || 'digits',
    username_len: clampNum(Number(s.instant_default_len || local.username_len || 8), 4, 20),
    password_mode: s.instant_default_pw_mode || local.password_mode || 'none',
    password_len: clampNum(Number(s.instant_default_pw_len || local.password_len || 6), 4, 20),
    template_id: (s.instant_default_template !== undefined && s.instant_default_template !== '')
      ? String(s.instant_default_template)
      : (local.template_id || '__auto__'),
  };
}

function syncInstantPasswordFieldState() {
  const pwMode = document.getElementById('inst-pwmode')?.value || 'none';
  const pwLen = document.getElementById('inst-pwlen');
  if (pwLen) pwLen.disabled = pwMode !== 'random';
}
document.getElementById('inst-pwmode')?.addEventListener('change', syncInstantPasswordFieldState);

function openInstantVoucherModal() {
  const sel = document.getElementById('inst-profile');
  const rsel = document.getElementById('inst-reseller');
  const tsel = document.getElementById('inst-tpl');
  if (sel) sel.innerHTML = state.profiles.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
  if (rsel) {
    rsel.innerHTML = '<option value="">بدون نقطة بيع</option>' +
      state.pos.filter((r) => r.is_active).map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join('');
  }
  if (tsel) {
    const simpleOpt = `<option value="${BUILTIN_SIMPLE_TEMPLATE_ID}">قالب بيانات كروت بسيط (بدون صور)</option>`;
    const tplOpts = state.templates.map((t) => `<option value="${t.id}">${esc(t.name)}</option>`).join('');
    tsel.innerHTML = '<option value="__auto__">تلقائي (قالب الباقة المربوط أو البسيط بدون صور)</option>' + simpleOpt + tplOpts;
  }
  const defs = getInstantDefaults();
  if (document.getElementById('inst-charset')) document.getElementById('inst-charset').value = defs.charset;
  if (document.getElementById('inst-ulen')) document.getElementById('inst-ulen').value = defs.username_len;
  if (document.getElementById('inst-pwmode')) document.getElementById('inst-pwmode').value = defs.password_mode;
  if (document.getElementById('inst-pwlen')) document.getElementById('inst-pwlen').value = defs.password_len;
  if (tsel) {
    tsel.value = [...tsel.options].some((o) => o.value === defs.template_id) ? defs.template_id : '__auto__';
  }
  syncInstantPasswordFieldState();
  document.getElementById('inst-result-wrap').style.display = 'none';
  document.getElementById('instant-voucher-modal').classList.add('open');
}
document.getElementById('dash-instant-btn')?.addEventListener('click', openInstantVoucherModal);
document.getElementById('v-instant-btn')?.addEventListener('click', openInstantVoucherModal);
document.getElementById('inst-close')?.addEventListener('click', () => document.getElementById('instant-voucher-modal').classList.remove('open'));

document.getElementById('inst-save-defaults-btn')?.addEventListener('click', async () => {
  const defs = {
    charset: document.getElementById('inst-charset')?.value || 'digits',
    username_len: clampNum(Number(document.getElementById('inst-ulen')?.value || 8), 4, 20),
    password_mode: document.getElementById('inst-pwmode')?.value || 'none',
    password_len: clampNum(Number(document.getElementById('inst-pwlen')?.value || 6), 4, 20),
    template_id: document.getElementById('inst-tpl')?.value || '__auto__',
  };
  try {
    localStorage.setItem('qanas_instant_defaults', JSON.stringify(defs));
  } catch {}
  try {
    const updated = await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        instant_default_charset: defs.charset,
        instant_default_len: defs.username_len,
        instant_default_pw_mode: defs.password_mode,
        instant_default_pw_len: defs.password_len,
        instant_default_template: defs.template_id,
      }),
    });
    state.settings = updated;
    toast('تم حفظ إعدادات الطباعة الفورية الافتراضية');
  } catch (err) { toast(err.message, true); }
});

document.getElementById('inst-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const submitBtn = e.submitter || e.target?.querySelector('button[type="submit"]');
  const profileId = Number(document.getElementById('inst-profile').value);
  const qty = Number(document.getElementById('inst-qty').value || 1);
  const rawTplChoice = document.getElementById('inst-tpl')?.value || '__auto__';
  await withBusy(
    `جاري إصدار ${fmtNum(qty)} كرت...`,
    'يتم توليد الكروت الفورية وحفظ الدفعة...',
    async () => {
      try {
        const res = await api('/api/vouchers/instant', {
          method: 'POST',
          body: JSON.stringify({
            profile_id: profileId,
            quantity: qty,
            reseller_id: Number(document.getElementById('inst-reseller').value || 0) || null,
            prefix: document.getElementById('inst-prefix').value.trim() || null,
            note: document.getElementById('inst-note').value.trim() || null,
            charset: document.getElementById('inst-charset')?.value || 'digits',
            username_len: clampNum(Number(document.getElementById('inst-ulen')?.value || 8), 4, 20),
            password_mode: document.getElementById('inst-pwmode')?.value || 'none',
            password_len: clampNum(Number(document.getElementById('inst-pwlen')?.value || 6), 4, 20),
          }),
        });
        res.profile_id = profileId;
        const resolvedTpl = resolvePrintTemplate(rawTplChoice, profileId);
        res._selectedTplId = String(resolvedTpl.id);
        res.template_id = resolvedTpl.id === BUILTIN_SIMPLE_TEMPLATE_ID ? null : Number(resolvedTpl.id);
        state.lastInstantBatch = res;
        document.getElementById('inst-result-title').textContent = `تم إصدار ${fmtNum(res.cards.length)} كرت فوري (${res.batch_code})`;
        document.getElementById('inst-cards-list').innerHTML = res.cards.map((c) => `
          <div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border);gap:8px;">
            <div>
              <strong class="mono" style="font-size:14px;">${esc(c.username)}</strong>
              ${c.password ? `<span class="field-hint mono">/ ${esc(c.password)}</span>` : ''}
              <span class="field-hint mono">#${fmtNum(c.serial_no)}</span>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" onclick="navigator.clipboard?.writeText('${esc(c.username)}');toast('تم نسخ الكود');">نسخ</button>
          </div>
        `).join('');
        document.getElementById('inst-result-wrap').style.display = 'block';
        toast('تم إصدار الكروت الفورية بنجاح');
        if (state.view === 'vouchers') await loadVouchers();
      } catch (err) { toast(err.message, true); }
    },
    submitBtn,
  );
});

document.getElementById('inst-copy-wa-btn')?.addEventListener('click', () => {
  const b = state.lastInstantBatch;
  if (!b || !b.cards?.length) return;
  const lines = [`*كرت شبكة القناص — ${b.profile_name}*`];
  for (const c of b.cards) {
    lines.push(`• الكود: \`${c.username}\`${c.password ? ` | المرور: \`${c.password}\`` : ''} (#${c.serial_no})`);
  }
  if (b.uptime_limit_sec > 0) lines.push(`الوقت: ${fmtDuration(b.uptime_limit_sec)}`);
  if (b.quota_limit_bytes > 0) lines.push(`البيانات: ${fmtBytes(b.quota_limit_bytes)}`);
  navigator.clipboard?.writeText(lines.join('\n'));
  toast('تم نسخ الكروت بصيغة الواتساب');
});

document.getElementById('inst-download-pdf-btn')?.addEventListener('click', async (e) => {
  const b = state.lastInstantBatch;
  if (!b?.batch_id) return;
  const rawTplChoice = document.getElementById('inst-tpl')?.value || '__auto__';
  const resolvedTpl = resolvePrintTemplate(rawTplChoice, b.profile_id);
  await downloadBatchPdf(b.batch_id, String(resolvedTpl?.id || BUILTIN_SIMPLE_TEMPLATE_ID), b.batch_code, e.currentTarget);
});

document.getElementById('inst-download-csv-btn')?.addEventListener('click', async (e) => {
  const b = state.lastInstantBatch;
  if (!b?.batch_id) return;
  await downloadBatchCsv(b.batch_id, b.batch_code, e.currentTarget);
});

document.getElementById('inst-print-btn')?.addEventListener('click', () => {
  const b = state.lastInstantBatch;
  if (!b?.cards?.length) return;
  const rawTplChoice = document.getElementById('inst-tpl')?.value || '__auto__';
  const resolvedTpl = resolvePrintTemplate(rawTplChoice, b.profile_id);
  b._selectedTplId = String(resolvedTpl.id);
  b.template_id = resolvedTpl.id === BUILTIN_SIMPLE_TEMPLATE_ID ? null : Number(resolvedTpl.id);
  document.getElementById('instant-voucher-modal')?.classList.remove('open');
  openPrintPreview(b, 'template');
});

document.getElementById('maint-run-now-btn')?.addEventListener('click', async (e) => {
  const box = document.getElementById('maint-run-result');
  await withBusy(
    'جاري تشغيل الصيانة والفحص...',
    'يتم فحص سلامة القاعدة (quick_check) وتنظيف المنتهي وضغط القاعدة...',
    async () => {
      try {
        if (box) { box.style.display = 'block'; box.textContent = 'جاري الفحص والترحيل والصيانة...'; }
        const rep = await api('/api/system/maintenance/run', { method: 'POST', body: '{}' });
        const mb = (n) => `${(Number(n) / 1048576).toFixed(2)} MB`;
        if (box) {
          box.innerHTML = `
            <strong>${rep.quick_check_ok ? '✅ فحص السلامة: سليم (OK)' : '⚠️ تنبيه الفحص: ' + esc(rep.quick_check_detail)}</strong>
            <div class="field-hint" style="margin-top:6px;">
              كروت منتهية محذوفة: <strong class="num">${fmtNum(rep.purged_vouchers)}</strong> |
              سجلات جلسات محذوفة: <strong class="num">${fmtNum(rep.purged_history)}</strong> |
              سجلات مصادقة محذوفة: <strong class="num">${fmtNum(rep.purged_auth_logs)}</strong><br>
              الحجم قبل: <strong class="num">${mb(rep.db_size_before)}</strong> → بعد VACUUM: <strong class="num">${mb(rep.db_size_after)}</strong> (جميع التقارير التاريخية محفوظة 100%)
            </div>
          `;
        }
        toast('اكتملت الصيانة والفحص والضغط بنجاح');
        await loadMaintenanceStatus('maint-status-box');
      } catch (err) {
        if (box) box.textContent = err.message;
        toast(err.message, true);
      }
    },
    e.currentTarget,
  );
});

document.getElementById('restore-exec-btn')?.addEventListener('click', async (e) => {
  const fileEl = document.getElementById('restore-file-input');
  const resBox = document.getElementById('restore-result-box');
  const file = fileEl?.files?.[0];
  if (!file) { toast('اختر ملف نسخة احتياطية (.db أو .tar.gz) أولاً', true); return; }
  if (!confirm(`استعادة النسخة الاحتياطية "${file.name}"؟ سيتم حفظ نسخة أمان تلقائية للبيانات الحالية أولاً.`)) return;
  await withBusy(
    'جاري استعادة النسخة الاحتياطية...',
    'يتم رفع النسخة والتحقق من سلامتها (integrity_check) وتطبيقها بأمان...',
    async () => {
      try {
        if (resBox) resBox.textContent = 'جاري التحقق من سلامة القاعدة (integrity_check) وتطبيق الاستعادة...';
        const fd = new FormData();
        fd.append('file', file);
        const resp = await fetch('/api/system/restore-backup', { method: 'POST', body: fd });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.error || `خطأ (${resp.status})`);
        if (resBox) {
          resBox.textContent = `✅ تمت الاستعادة (${data.format}) | صور قوالب: ${fmtNum(data.assets_count || 0)} | إجمالي الكروت: ${fmtNum(data.total_vouchers || 0)} | نسخة الأمان: ${data.safety_backup}`;
        }
        fileEl.value = '';
        toast(data.message || 'تمت استعادة النسخة بنجاح');
        await loadAllCore();
        await Promise.all([loadSettings(), loadMaintenanceStatus('maint-status-box')]);
      } catch (err) {
        if (resBox) resBox.textContent = err.message;
        toast(err.message, true);
      }
    },
    e.currentTarget,
  );
});

boot();
