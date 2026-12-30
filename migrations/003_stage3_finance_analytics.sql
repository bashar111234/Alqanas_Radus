-- المرحلة 3: المالية ونقاط البيع والتقارير الشاملة والتحليلات الذكية وتليجرام

-- 1. توسيع أرشيف الجلسات ليشمل المنفذ واسم الخدمة (VLAN / NAS-Port-Id / Called-Station-Id)
ALTER TABLE session_history ADD COLUMN called_station_id TEXT;
ALTER TABLE session_history ADD COLUMN nas_port_id TEXT;

-- 2. إعدادات المراقبة الذكية والتنبيهات وبوت Telegram
INSERT OR IGNORE INTO system_settings (key, value) VALUES
    ('smart_alerts_enabled', '1'),
    ('smart_drop_percent', '50'),
    ('smart_growth_percent', '50'),
    ('smart_top_devices_limit', '10'),
    ('smart_compare_days', '30'),
    ('smart_notify_type', 'both'),
    ('smart_alert_persistent', '1'),
    ('smart_snooze_minutes', '60'),
    ('toast_max_items', '4'),
    ('telegram_enabled', '0'),
    ('telegram_bot_token', ''),
    ('telegram_chat_id', ''),
    ('telegram_backup_daily', '0'),
    ('telegram_outage_alert', '1'),
    ('telegram_smart_alert', '1'),
    ('telegram_last_backup_date', ''),
    ('telegram_api_base', 'https://api.telegram.org'),
    ('mass_outage_min_sessions', '5');

-- 3. جدول التنبيهات الذكية الدائمة والمؤقتة
CREATE TABLE IF NOT EXISTS smart_alerts (
    id INTEGER PRIMARY KEY,
    alert_key TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,                 -- 'stock' | 'sales_drop' | 'sales_growth' | 'nas_outage' | 'pos_drop' | 'system'
    severity TEXT NOT NULL DEFAULT 'warn',  -- 'info' | 'warn' | 'critical'
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    target_type TEXT,                       -- 'profile' | 'sector' | 'port' | 'nas' | 'reseller'
    target_id TEXT,
    metric_value REAL NOT NULL DEFAULT 0,
    prev_value REAL NOT NULL DEFAULT 0,
    change_percent REAL NOT NULL DEFAULT 0,
    is_persistent INTEGER NOT NULL DEFAULT 1,
    is_read INTEGER NOT NULL DEFAULT 0,
    snoozed_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_smart_alerts_active ON smart_alerts(is_read, snoozed_until, updated_at DESC);

-- 4. فهارس عالية الكفاءة لتقارير المرحلة 3 والجرد المالي والتدقيق
CREATE INDEX IF NOT EXISTS idx_vouchers_first_login ON vouchers(first_login_at, profile_id, reseller_id);
CREATE INDEX IF NOT EXISTS idx_vouchers_sector_login ON vouchers(activation_sector_id, first_login_at);
CREATE INDEX IF NOT EXISTS idx_ledger_reseller ON financial_ledger(reseller_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_type ON financial_ledger(entry_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_history_calling_station ON session_history(calling_station_id, stopped_at);
CREATE INDEX IF NOT EXISTS idx_history_port_id ON session_history(nas_port_id, stopped_at);
