-- ترقية مرونة تقرير تيليجرام وإعدادات الطباعة الفورية الافتراضية

INSERT OR IGNORE INTO system_settings (key, value) VALUES
    ('telegram_report_all_sectors', '0'),
    ('telegram_report_include_pos', '0'),
    ('instant_default_charset', 'digits'),
    ('instant_default_len', '8'),
    ('instant_default_pw_mode', 'none'),
    ('instant_default_pw_len', '6'),
    ('instant_default_template', '');
