-- حزمة التلميع التجاري الشامل (Commercial Polish Pack - Migration 006)

-- 1. توسيع جدول القطاعات / الأكسسات لدعم الاكتشاف التلقائي من NAS-Port-Id ومنع تكرار المطابقة
ALTER TABLE sectors ADD COLUMN auto_discovered INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sectors ADD COLUMN last_seen_at INTEGER;

DELETE FROM sectors
WHERE id NOT IN (
    SELECT MIN(id) FROM sectors GROUP BY match_type, match_value
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sectors_match ON sectors(match_type, match_value);
CREATE INDEX IF NOT EXISTS idx_sectors_last_seen ON sectors(last_seen_at);

-- 2. جدول الإحصائيات اليومية الدائمة لكل أكسس / قطاع (لا يتأثر بحذف سجل الجلسات)
CREATE TABLE IF NOT EXISTS daily_sector_stats (
    stat_date TEXT NOT NULL,
    sector_id INTEGER NOT NULL,
    sessions_count INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    uptime_sec INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (stat_date, sector_id)
);

-- توسيع daily_stats بأعمدة ترحيل صافية لحفظ التقارير المالية والكمية بعد التنظيف
ALTER TABLE daily_stats ADD COLUMN free_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE daily_stats ADD COLUMN commission_amount REAL NOT NULL DEFAULT 0;
ALTER TABLE daily_stats ADD COLUMN uptime_sec INTEGER NOT NULL DEFAULT 0;

-- أعلام منع الترحيل المزدوج عند تشغيل الصيانة أو التنظيف
ALTER TABLE session_history ADD COLUMN stats_rolled_up INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vouchers ADD COLUMN stats_rolled_up INTEGER NOT NULL DEFAULT 0;

-- الكروت المحلية المفعلة قبل الترقية مرحّلة مسبقاً في daily_stats عند التفعيل
UPDATE vouchers
SET stats_rolled_up = 1
WHERE first_login_at IS NOT NULL
  AND (source = 'local' OR source IS NULL OR first_login_at > created_at);

-- 3. إعدادات التلميع التجاري + تحديث القيم الافتراضية الآمنة
INSERT OR IGNORE INTO system_settings (key, value) VALUES
    ('auto_maintenance_enabled', '0'),
    ('auto_maintenance_hour', '03:30'),
    ('auto_purge_expired_days', '30'),
    ('auto_purge_logs_days', '30'),
    ('public_check_enabled', '0'),
    ('telegram_daily_report_enabled', '0'),
    ('telegram_daily_report_time', '23:55'),
    ('telegram_backup_include_assets', '0'),
    ('telegram_last_daily_report_date', ''),
    ('last_auto_maintenance_date', '');

-- ضبط الافتراضيات الواقعية إذا لم تُعدّل يدوياً بعد
UPDATE system_settings SET value = '5' WHERE key = 'stale_session_minutes' AND value = '15';
UPDATE system_settings SET value = '20' WHERE key = 'brute_force_max_attempts' AND value = '10';
UPDATE system_settings SET value = '60' WHERE key = 'brute_force_window_sec' AND value = '300';
UPDATE system_settings SET value = '600' WHERE key = 'brute_force_block_sec' AND value = '300';
