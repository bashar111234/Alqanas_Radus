-- 1. إعدادات النظام العامة
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO system_settings (key, value) VALUES
    ('brute_force_enabled', '1'),
    ('brute_force_max_attempts', '10'),
    ('brute_force_window_sec', '300'),
    ('brute_force_block_sec', '300'),
    ('stale_session_minutes', '15'),
    ('auto_cleanup_enabled', '0'),
    ('sector_tracking_enabled', '1'),
    ('default_currency', 'YER'),
    ('timezone', 'Asia/Aden'),
    ('trim_username', '1'),
    ('case_insensitive_username', '0'),
    ('time_guard_enabled', '1'),
    ('flush_interval_sec', '30'),
    ('last_known_time', '0');

-- 2. راوترات المايكروتيك (Multi-NAS v6 & v7)
CREATE TABLE IF NOT EXISTS nas_clients (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    ip_address TEXT NOT NULL UNIQUE,
    nas_identifier TEXT,
    secret TEXT NOT NULL,
    ros_version TEXT NOT NULL DEFAULT 'v7',
    coa_port INTEGER NOT NULL DEFAULT 3799,
    require_msg_auth INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

-- 3. خريطة القطاعات / الأكسسات (اختيارية من حزم RADIUS فقط)
CREATE TABLE IF NOT EXISTS sectors (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    match_type TEXT NOT NULL,
    match_value TEXT NOT NULL,
    nas_id INTEGER REFERENCES nas_clients(id) ON DELETE SET NULL,
    notes TEXT
);

-- 4. البروفايلات
CREATE TABLE IF NOT EXISTS profiles (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    mikrotik_group TEXT NOT NULL,
    price REAL NOT NULL DEFAULT 0,
    validity_sec INTEGER NOT NULL DEFAULT 0,
    validity_mode TEXT NOT NULL DEFAULT 'first_auth',
    uptime_limit_sec INTEGER NOT NULL DEFAULT 0,
    quota_limit_bytes INTEGER NOT NULL DEFAULT 0,
    shared_users INTEGER NOT NULL DEFAULT 1,
    kick_oldest_on_limit INTEGER NOT NULL DEFAULT 0,
    lock_mac_on_first_login INTEGER NOT NULL DEFAULT 0,
    custom_rate_limit TEXT,
    address_list TEXT,
    allowed_hours_json TEXT,
    created_at INTEGER NOT NULL
);

-- 5. الموزعون ونقاط البيع (البقالات)
CREATE TABLE IF NOT EXISTS resellers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    phone TEXT,
    location TEXT,
    commission_percent REAL NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    created_at INTEGER NOT NULL
);

-- 6. قوالب طباعة الكروت
CREATE TABLE IF NOT EXISTS card_templates (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    template_type TEXT NOT NULL,
    config_json TEXT NOT NULL,
    front_image_path TEXT,
    back_image_path TEXT,
    updated_at INTEGER NOT NULL
);

-- 7. المستخدمون والصلاحيات
CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    reseller_id INTEGER REFERENCES resellers(id) ON DELETE SET NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

-- 8. دفعات الكروت
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY,
    batch_code TEXT NOT NULL UNIQUE,
    profile_id INTEGER NOT NULL REFERENCES profiles(id),
    reseller_id INTEGER REFERENCES resellers(id),
    prefix TEXT,
    quantity INTEGER NOT NULL,
    unit_price REAL NOT NULL,
    is_frozen INTEGER NOT NULL DEFAULT 0,
    template_id INTEGER REFERENCES card_templates(id),
    created_at INTEGER NOT NULL
);

-- 9. الدفتر المالي غير القابل للحذف
CREATE TABLE IF NOT EXISTS financial_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_type TEXT NOT NULL,
    reseller_id INTEGER REFERENCES resellers(id),
    batch_id INTEGER REFERENCES batches(id),
    amount REAL NOT NULL,
    category TEXT,
    note TEXT,
    reversed_entry_id INTEGER REFERENCES financial_ledger(id),
    created_by INTEGER REFERENCES admin_users(id),
    created_at INTEGER NOT NULL
);

-- 10. جدول الكروت (6 حالات + settlement_id للجرد الدقيق + username_norm للبحث)
CREATE TABLE IF NOT EXISTS vouchers (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    username_norm TEXT NOT NULL,
    password TEXT,
    profile_id INTEGER NOT NULL REFERENCES profiles(id),
    batch_id INTEGER REFERENCES batches(id),
    reseller_id INTEGER REFERENCES resellers(id),
    status TEXT NOT NULL DEFAULT 'unused',
    uptime_used_sec INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    extra_uptime_sec INTEGER NOT NULL DEFAULT 0,
    extra_quota_bytes INTEGER NOT NULL DEFAULT 0,
    lock_mac_override INTEGER,
    locked_mac TEXT,
    created_at INTEGER NOT NULL,
    first_login_at INTEGER,
    expires_at INTEGER,
    expired_at INTEGER,
    activation_sector_id INTEGER REFERENCES sectors(id),
    settlement_id INTEGER REFERENCES financial_ledger(id),
    settled_at INTEGER,
    source TEXT NOT NULL DEFAULT 'local'
);

-- 11. الجلسات النشطة حالياً (مرآة للرام)
CREATE TABLE IF NOT EXISTS active_sessions (
    acct_session_id TEXT NOT NULL,
    nas_id INTEGER NOT NULL REFERENCES nas_clients(id) ON DELETE CASCADE,
    nas_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    voucher_id INTEGER NOT NULL REFERENCES vouchers(id) ON DELETE CASCADE,
    framed_ip TEXT,
    calling_station_id TEXT,
    called_station_id TEXT,
    nas_port_id TEXT,
    sector_id INTEGER REFERENCES sectors(id),
    started_at INTEGER NOT NULL,
    last_interim_at INTEGER NOT NULL,
    session_time_sec INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (acct_session_id, nas_id)
);

-- 12. أرشيف الجلسات المنتهية
CREATE TABLE IF NOT EXISTS session_history (
    id INTEGER PRIMARY KEY,
    acct_session_id TEXT,
    nas_id INTEGER,
    username TEXT NOT NULL,
    voucher_id INTEGER,
    nas_ip TEXT NOT NULL,
    sector_id INTEGER REFERENCES sectors(id),
    framed_ip TEXT,
    calling_station_id TEXT,
    started_at INTEGER NOT NULL,
    stopped_at INTEGER NOT NULL,
    duration_sec INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    terminate_cause TEXT
);

-- 13. سجل المصادقة والرفض
CREATE TABLE IF NOT EXISTS auth_logs (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    nas_ip TEXT NOT NULL,
    calling_station_id TEXT,
    result TEXT NOT NULL,
    reason TEXT,
    hit_count INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

-- 14. الملخص اليومي الدائم
CREATE TABLE IF NOT EXISTS daily_stats (
    stat_date TEXT NOT NULL,
    profile_id INTEGER NOT NULL,
    reseller_id INTEGER NOT NULL DEFAULT 0,
    sector_id INTEGER NOT NULL DEFAULT 0,
    activated_count INTEGER NOT NULL DEFAULT 0,
    activated_revenue REAL NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (stat_date, profile_id, reseller_id, sector_id)
);

-- 15. سجل التدقيق
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER REFERENCES admin_users(id),
    action TEXT NOT NULL,
    target TEXT,
    details_json TEXT,
    created_at INTEGER NOT NULL
);

-- فهارس الأداء العالي
CREATE INDEX IF NOT EXISTS idx_vouchers_username_norm ON vouchers(username_norm);
CREATE INDEX IF NOT EXISTS idx_vouchers_status_expired ON vouchers(status, expired_at);
CREATE INDEX IF NOT EXISTS idx_vouchers_batch ON vouchers(batch_id);
CREATE INDEX IF NOT EXISTS idx_vouchers_reseller ON vouchers(reseller_id, status);
CREATE INDEX IF NOT EXISTS idx_vouchers_settlement ON vouchers(reseller_id, settlement_id, first_login_at);
CREATE INDEX IF NOT EXISTS idx_active_voucher ON active_sessions(voucher_id);
CREATE INDEX IF NOT EXISTS idx_history_stopped ON session_history(stopped_at);
CREATE INDEX IF NOT EXISTS idx_history_sector ON session_history(sector_id, stopped_at);
CREATE INDEX IF NOT EXISTS idx_history_dedup ON session_history(acct_session_id, nas_id, stopped_at);
CREATE INDEX IF NOT EXISTS idx_auth_logs_time ON auth_logs(created_at);
