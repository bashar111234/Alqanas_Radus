-- 005: تتبع آخر IP و آخر MAC منفصلين عن القفل والثابت + منع تكرار سجل الجلسات عند إعادة الاستيراد

ALTER TABLE vouchers ADD COLUMN last_ip TEXT;
ALTER TABLE vouchers ADD COLUMN last_mac TEXT;

CREATE INDEX IF NOT EXISTS idx_vouchers_last_ip_mac ON vouchers(last_ip, last_mac);

-- إزالة أي جلسات مكررة موجودة مسبقاً قبل فرض الفهرس الفريد
DELETE FROM session_history
WHERE acct_session_id IS NOT NULL
  AND id NOT IN (
      SELECT MIN(id)
      FROM session_history
      WHERE acct_session_id IS NOT NULL
      GROUP BY acct_session_id, username, started_at
  );

CREATE UNIQUE INDEX IF NOT EXISTS idx_session_history_dedup
    ON session_history(acct_session_id, username, started_at);
