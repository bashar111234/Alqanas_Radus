-- 1. إعدادات النظام الإضافية للواجهة والتسلسل والصيانة
INSERT OR IGNORE INTO system_settings (key, value) VALUES
    ('ui_theme', 'dark'),
    ('ui_numerals', 'en'),
    ('auto_archive_consumed_batches', '0'),
    ('last_backup_at', '0'),
    ('last_cleanup_at', '0');

INSERT OR IGNORE INTO system_settings (key, value)
SELECT 'next_voucher_serial', CAST(COALESCE(MAX(id), 0) + 1 AS TEXT) FROM vouchers;

-- 2. ترقية الباقات (profiles)
ALTER TABLE profiles ADD COLUMN accounting_price REAL NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN printed_price REAL NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN commission_value REAL NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN commission_mode TEXT NOT NULL DEFAULT 'percent';
ALTER TABLE profiles ADD COLUMN rate_down_kbps INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN rate_up_kbps INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN time_window_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN stock_alert_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN stock_warn_percent INTEGER NOT NULL DEFAULT 70;
ALTER TABLE profiles ADD COLUMN stock_critical_percent INTEGER NOT NULL DEFAULT 95;
ALTER TABLE profiles ADD COLUMN default_template_id INTEGER REFERENCES card_templates(id) ON DELETE SET NULL;

UPDATE profiles SET accounting_price = price WHERE accounting_price = 0 AND price != 0;
UPDATE profiles SET printed_price = price WHERE printed_price = 0 AND price != 0;
UPDATE profiles SET time_window_enabled = 1 WHERE allowed_hours_json IS NOT NULL AND TRIM(allowed_hours_json) != '';

-- 3. تجهيز جدول الموزعين ونقاط البيع (resellers) المشترك للمرحلة 2 و 3
ALTER TABLE resellers ADD COLUMN pos_code TEXT;
ALTER TABLE resellers ADD COLUMN pos_type TEXT NOT NULL DEFAULT 'pos';
ALTER TABLE resellers ADD COLUMN commission_mode TEXT NOT NULL DEFAULT 'percent';
ALTER TABLE resellers ADD COLUMN alerts_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE resellers ADD COLUMN card_prefix TEXT;
ALTER TABLE resellers ADD COLUMN card_suffix TEXT;

-- 4. جدول العروض الترويجية (promotions)
CREATE TABLE IF NOT EXISTS promotions (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    promo_type TEXT NOT NULL,
    every_n INTEGER NOT NULL DEFAULT 0,
    free_count INTEGER NOT NULL DEFAULT 0,
    bonus_code_prefix TEXT,
    bonus_note TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

-- 5. ترقية الدفعات وسجل الطباعة
ALTER TABLE batches ADD COLUMN suffix TEXT;
ALTER TABLE batches ADD COLUMN note TEXT;
ALTER TABLE batches ADD COLUMN promo_id INTEGER REFERENCES promotions(id) ON DELETE SET NULL;
ALTER TABLE batches ADD COLUMN is_archived INTEGER NOT NULL DEFAULT 0;
ALTER TABLE batches ADD COLUMN print_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE batches ADD COLUMN last_printed_at INTEGER;

UPDATE batches SET last_printed_at = created_at WHERE last_printed_at IS NULL;

CREATE TABLE IF NOT EXISTS batch_print_logs (
    id INTEGER PRIMARY KEY,
    batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    template_id INTEGER REFERENCES card_templates(id) ON DELETE SET NULL,
    print_mode TEXT NOT NULL,
    cards_count INTEGER NOT NULL,
    printed_by INTEGER REFERENCES admin_users(id) ON DELETE SET NULL,
    printed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_batch_print_logs_time ON batch_print_logs(printed_at DESC);

-- 6. ترقية جدول الكروت (vouchers)
ALTER TABLE vouchers ADD COLUMN serial_no INTEGER;
ALTER TABLE vouchers ADD COLUMN is_free_promo INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vouchers ADD COLUMN promo_code TEXT;
ALTER TABLE vouchers ADD COLUMN is_archived INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vouchers ADD COLUMN last_login_at INTEGER;
ALTER TABLE vouchers ADD COLUMN note TEXT;

UPDATE vouchers SET serial_no = id WHERE serial_no IS NULL;
UPDATE vouchers SET last_login_at = first_login_at WHERE last_login_at IS NULL AND first_login_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_vouchers_serial ON vouchers(serial_no);
CREATE INDEX IF NOT EXISTS idx_vouchers_archived ON vouchers(is_archived, status);
CREATE INDEX IF NOT EXISTS idx_vouchers_last_login ON vouchers(last_login_at);

-- 7. ترقية قوالب الطباعة (الشعار المنفصل)
ALTER TABLE card_templates ADD COLUMN logo_image_path TEXT;
