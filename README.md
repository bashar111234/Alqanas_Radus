# القناص RADIUS (`qanas-radius`)

خادم RADIUS متكامل + لوحة تحكم ويب في ملف تنفيذي واحد بلغة Rust خالصة (بدون FreeRADIUS)، مصمم ليكون بديلاً سريعاً لـ MikroTik User Manager ومتوافقاً مع **RouterOS v6 و v7** وبيئة **KT-9200 / OpenWrt**.

## المزايا المنفّذة (المرحلة 1 — النواة)
- **محرك RADIUS عالي الأداء (`UDP 1812 / 1813`):**
  - دعم **PAP** و**HTTP CHAP** (بما فيها كروت بدون كلمة مرور `password IS NULL`).
  - دعم `Message-Authenticator` الاختياري/الإلزامي لكل راوتر (`require_msg_auth`) لتوافق **RouterOS v7.15+** و**RouterOS v6**.
  - حساب استهلاك البيانات بـ **64-bit** (`Mikrotik-Total-Limit` + `Mikrotik-Total-Limit-Gigawords` و`Acct-Input/Output-Gigawords`).
  - دعم **CoA / PoD (`UDP 3799`)** للفصل اللحظي وطرد الجلسة الأقدم (`kick_oldest_on_limit`) أو الفصل التلقائي عند نفاد الرصيد في `Interim-Update`.
  - معالجة `Accounting-On/Off` وتحصين `Accounting-Stop` ضد التكرار (`Idempotent`) وحارس منطقية الوقت (`Time Sanity Guard`).
- **حماية القرص والرام (`SQLite WAL` + `DashMap`):**
  - كاتب وحيد عبر قناة `mpsc` + بركة قراءة Read-Only WAL (4 اتصالات) + ترحيل مجمّع (`Batch Flusher`) كل 30 ثانية.
  - أقفال ذرية في الرام لكل اسم مستخدم وفهرس `voucher_sessions` بزمن $O(1)$، مع تجميع محاولات الرفض لمدة 60 ثانية وحماية التخمين.
- **لوحة تحكم ويب RTL أوفلاين 100% + الطباعة الفورية:**
  - طباعة فورية عند توليد الدفعة بدون استعلام ثانٍ (`Zero-DB-Impact`) بصيغة A4 أو حراري 80mm.
  - صفحة استعلام عامة سريعة للزبائن والبقالات على المسار `/check`.
  - مولّد سكربت المايكروتيك (v6/v7 + إعداد NTP السلكي لـ KT-9200).

## التشغيل السريع
```bash
cargo build --release
./target/release/qanas-radius
```
- لوحة التحكم: `http://172.16.255.10:8096`
- صفحة الاستعلام العامة: `http://172.16.255.10:8096/check`
- بيانات الدخول الافتراضية (تُنشأ تلقائياً عند فراغ الجدول): `admin` / `admin123` (يُرجى تغييرها بعد الدخول).
