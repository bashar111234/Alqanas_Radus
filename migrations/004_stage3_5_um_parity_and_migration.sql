-- ترقية Pre-Stage 4: منع تكرار الكروت للأبد + استكمال ميزات User Manager الـ 6 + تحصين financial_ledger

-- 1. جدول منع تكرار أرقام الكروت المحذوفة/المنظّفة للأبد
CREATE TABLE IF NOT EXISTS retired_voucher_codes (
    code TEXT PRIMARY KEY,
    retired_at INTEGER NOT NULL,
    source TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_vouchers_retire_on_delete
BEFORE DELETE ON vouchers
BEGIN
    INSERT OR IGNORE INTO retired_voucher_codes (code, retired_at, source)
    VALUES (LOWER(TRIM(OLD.username)), COALESCE(strftime('%s', 'now'), 0), COALESCE(OLD.source, 'deleted'));
END;

-- 2. استكمال أعمدة الباقات والكروت لميزات User Manager الـ 6
ALTER TABLE profiles ADD COLUMN download_limit_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN upload_limit_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE profiles ADD COLUMN framed_pool TEXT;
ALTER TABLE profiles ADD COLUMN acct_interim_interval INTEGER NOT NULL DEFAULT 300;
ALTER TABLE profiles ADD COLUMN allowed_nas_id INTEGER REFERENCES nas_clients(id) ON DELETE SET NULL;

ALTER TABLE vouchers ADD COLUMN download_limit_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vouchers ADD COLUMN upload_limit_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vouchers ADD COLUMN framed_ip_address TEXT;
ALTER TABLE vouchers ADD COLUMN framed_pool TEXT;
ALTER TABLE vouchers ADD COLUMN allowed_nas_id INTEGER REFERENCES nas_clients(id) ON DELETE SET NULL;

-- الإعداد العام الافتراضي لـ Acct-Interim-Interval
INSERT OR IGNORE INTO system_settings (key, value) VALUES
    ('acct_interim_interval', '300');

-- 3. جدول الباقات المنتظرة (Queued / Waiting Profiles)
CREATE TABLE IF NOT EXISTS voucher_queued_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    voucher_id INTEGER NOT NULL REFERENCES vouchers(id) ON DELETE CASCADE,
    profile_id INTEGER NOT NULL REFERENCES profiles(id),
    sort_order INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'waiting', -- 'waiting' | 'active' | 'done' | 'cancelled'
    created_at INTEGER NOT NULL,
    activated_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_vqp_voucher_wait ON voucher_queued_profiles(voucher_id, status, sort_order, id);

-- 4. تحصين الدفتر المالي ضد التعديل أو الحذف نهائياً على مستوى SQLite
CREATE TRIGGER IF NOT EXISTS trg_ledger_immutable_update
BEFORE UPDATE ON financial_ledger
BEGIN
    SELECT RAISE(ABORT, 'financial_ledger is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_immutable_delete
BEFORE DELETE ON financial_ledger
BEGIN
    SELECT RAISE(ABORT, 'financial_ledger is immutable');
END;
