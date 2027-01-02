use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Exact 6 lifecycle statuses for a voucher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoucherStatus {
    Unused,
    Active,
    Disabled,
    ExpiredValidity,
    ExpiredUptime,
    ExpiredQuota,
}

impl VoucherStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unused => "unused",
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::ExpiredValidity => "expired_validity",
            Self::ExpiredUptime => "expired_uptime",
            Self::ExpiredQuota => "expired_quota",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "unused" => Self::Unused,
            "active" => Self::Active,
            "disabled" => Self::Disabled,
            "expired_validity" => Self::ExpiredValidity,
            "expired_uptime" => Self::ExpiredUptime,
            "expired_quota" => Self::ExpiredQuota,
            _ => Self::Disabled,
        }
    }

    pub fn arabic_reason(&self) -> &'static str {
        match self {
            Self::Unused => "كرت جديد غير مفعّل",
            Self::Active => "نشط",
            Self::Disabled => "هذا الكرت موقوف حالياً",
            Self::ExpiredValidity => "انتهت الصلاحية الزمنية لهذا الكرت",
            Self::ExpiredUptime => "انتهى رصيد الوقت لهذا الكرت",
            Self::ExpiredQuota => "انتهى رصيد البيانات لهذا الكرت",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NasClient {
    pub id: i64,
    pub name: String,
    pub ip_address: String,
    pub nas_identifier: Option<String>,
    #[serde(skip_serializing)]
    pub secret: String,
    pub ros_version: String,
    pub coa_port: u16,
    pub require_msg_auth: bool,
    pub is_active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NasClientView {
    pub id: i64,
    pub name: String,
    pub ip_address: String,
    pub nas_identifier: Option<String>,
    pub secret_masked: String,
    pub ros_version: String,
    pub coa_port: u16,
    pub require_msg_auth: bool,
    pub is_active: bool,
    pub created_at: i64,
}

impl From<&NasClient> for NasClientView {
    fn from(n: &NasClient) -> Self {
        let len = n.secret.chars().count();
        let masked = if len <= 2 {
            "**".to_string()
        } else {
            let prefix: String = n.secret.chars().take(2).collect();
            format!("{prefix}{}", "*".repeat((len - 2).min(8)))
        };
        Self {
            id: n.id,
            name: n.name.clone(),
            ip_address: n.ip_address.clone(),
            nas_identifier: n.nas_identifier.clone(),
            secret_masked: masked,
            ros_version: n.ros_version.clone(),
            coa_port: n.coa_port,
            require_msg_auth: n.require_msg_auth,
            is_active: n.is_active,
            created_at: n.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sector {
    pub id: i64,
    pub name: String,
    pub match_type: String,
    pub match_value: String,
    pub nas_id: Option<i64>,
    pub notes: Option<String>,
    #[serde(default)]
    pub auto_discovered: bool,
    #[serde(default)]
    pub last_seen_at: Option<i64>,
    #[serde(default)]
    pub sessions_count: i64,
    #[serde(default)]
    pub total_bytes: i64,
    #[serde(default)]
    pub uptime_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: i64,
    pub name: String,
    pub mikrotik_group: String,
    pub price: f64,
    #[serde(default)]
    pub accounting_price: f64,
    #[serde(default)]
    pub printed_price: f64,
    #[serde(default)]
    pub commission_value: f64,
    #[serde(default = "default_comm_mode")]
    pub commission_mode: String,
    pub validity_sec: i64,
    pub validity_mode: String,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub shared_users: i64,
    pub kick_oldest_on_limit: bool,
    pub lock_mac_on_first_login: bool,
    pub custom_rate_limit: Option<String>,
    #[serde(default)]
    pub rate_down_kbps: i64,
    #[serde(default)]
    pub rate_up_kbps: i64,
    pub address_list: Option<String>,
    pub allowed_hours_json: Option<String>,
    #[serde(default)]
    pub time_window_enabled: bool,
    #[serde(default)]
    pub stock_alert_enabled: bool,
    #[serde(default = "default_warn_pct")]
    pub stock_warn_percent: i64,
    #[serde(default = "default_crit_pct")]
    pub stock_critical_percent: i64,
    pub default_template_id: Option<i64>,
    #[serde(default)]
    pub download_limit_bytes: i64,
    #[serde(default)]
    pub upload_limit_bytes: i64,
    #[serde(default)]
    pub framed_pool: Option<String>,
    #[serde(default = "default_interim_interval")]
    pub acct_interim_interval: i64,
    #[serde(default)]
    pub allowed_nas_id: Option<i64>,
    pub created_at: i64,
}

fn default_comm_mode() -> String {
    "percent".to_string()
}
fn default_warn_pct() -> i64 {
    70
}
fn default_crit_pct() -> i64 {
    95
}
fn default_interim_interval() -> i64 {
    300
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileView {
    #[serde(flatten)]
    pub profile: Profile,
    pub voucher_count: i64,
    pub unused_count: i64,
    pub active_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosPoint {
    pub id: i64,
    pub name: String,
    pub pos_code: Option<String>,
    pub pos_type: String,
    pub phone: Option<String>,
    pub location: Option<String>,
    pub commission_percent: f64,
    pub commission_mode: String,
    pub alerts_enabled: bool,
    pub card_prefix: Option<String>,
    pub card_suffix: Option<String>,
    pub is_active: bool,
    pub notes: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Promotion {
    pub id: i64,
    pub name: String,
    pub promo_type: String,
    pub every_n: i64,
    pub free_count: i64,
    pub bonus_code_prefix: Option<String>,
    pub bonus_note: Option<String>,
    pub is_active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoucherLookupRow {
    pub id: i64,
    pub username: String,
    pub username_norm: String,
    pub password: Option<String>,
    pub profile_id: i64,
    pub batch_id: Option<i64>,
    pub reseller_id: Option<i64>,
    pub status: String,
    pub uptime_used_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub extra_uptime_sec: i64,
    pub extra_quota_bytes: i64,
    pub lock_mac_override: Option<i64>,
    pub locked_mac: Option<String>,
    pub created_at: i64,
    pub first_login_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub expired_at: Option<i64>,
    pub activation_sector_id: Option<i64>,
    pub batch_is_frozen: bool,
    #[serde(default)]
    pub download_limit_bytes: i64,
    #[serde(default)]
    pub upload_limit_bytes: i64,
    #[serde(default)]
    pub framed_ip_address: Option<String>,
    #[serde(default)]
    pub framed_pool: Option<String>,
    #[serde(default)]
    pub allowed_nas_id: Option<i64>,
    pub profile: Profile,
}

impl VoucherLookupRow {
    pub fn effective_download_limit(&self) -> i64 {
        if self.download_limit_bytes > 0 {
            self.download_limit_bytes
        } else {
            self.profile.download_limit_bytes
        }
    }

    pub fn effective_upload_limit(&self) -> i64 {
        if self.upload_limit_bytes > 0 {
            self.upload_limit_bytes
        } else {
            self.profile.upload_limit_bytes
        }
    }

    pub fn effective_framed_pool(&self) -> Option<&str> {
        self.framed_pool
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.profile.framed_pool.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    }

    pub fn effective_allowed_nas_id(&self) -> Option<i64> {
        self.allowed_nas_id.or(self.profile.allowed_nas_id)
    }

    pub fn effective_interim_interval(&self, global_default: i64) -> i64 {
        if self.profile.acct_interim_interval != 300 {
            self.profile.acct_interim_interval.max(0)
        } else if global_default >= 0 {
            global_default
        } else {
            self.profile.acct_interim_interval.max(0)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoucherListItem {
    pub id: i64,
    pub serial_no: i64,
    pub username: String,
    pub password: Option<String>,
    pub profile_id: i64,
    pub profile_name: String,
    pub batch_id: Option<i64>,
    pub batch_code: Option<String>,
    pub reseller_id: Option<i64>,
    pub pos_name: Option<String>,
    pub status: String,
    pub uptime_used_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub extra_uptime_sec: i64,
    pub extra_quota_bytes: i64,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub remaining_uptime_sec: Option<i64>,
    pub remaining_quota_bytes: Option<i64>,
    #[serde(default)]
    pub download_limit_bytes: i64,
    #[serde(default)]
    pub upload_limit_bytes: i64,
    #[serde(default)]
    pub remaining_download_bytes: Option<i64>,
    #[serde(default)]
    pub remaining_upload_bytes: Option<i64>,
    pub validity_sec: i64,
    pub lock_mac_override: Option<i64>,
    pub locked_mac: Option<String>,
    #[serde(default)]
    pub last_ip: Option<String>,
    #[serde(default)]
    pub last_mac: Option<String>,
    #[serde(default)]
    pub framed_ip_address: Option<String>,
    #[serde(default)]
    pub framed_pool: Option<String>,
    #[serde(default)]
    pub allowed_nas_id: Option<i64>,
    #[serde(default)]
    pub allowed_nas_name: Option<String>,
    pub is_free_promo: bool,
    pub promo_code: Option<String>,
    pub is_archived: bool,
    pub note: Option<String>,
    pub created_at: i64,
    pub first_login_at: Option<i64>,
    pub last_login_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub expired_at: Option<i64>,
    #[serde(default)]
    pub is_online: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoucherSessionHistoryItem {
    pub acct_session_id: Option<String>,
    pub nas_ip: String,
    pub sector_name: Option<String>,
    pub nas_port_id: Option<String>,
    pub framed_ip: Option<String>,
    pub calling_station_id: Option<String>,
    pub started_at: i64,
    pub stopped_at: i64,
    pub duration_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub terminate_cause: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoucherDetailResponse {
    pub voucher: VoucherListItem,
    pub mikrotik_group: String,
    pub source: String,
    pub sessions: Vec<VoucherSessionHistoryItem>,
    pub queued_profiles: Vec<QueuedProfileItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewVoucherInsert {
    pub username: String,
    pub username_norm: String,
    pub password: Option<String>,
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub is_free_promo: bool,
    #[serde(default)]
    pub promo_code: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchSummary {
    pub id: i64,
    pub batch_code: String,
    pub profile_id: i64,
    pub profile_name: String,
    pub reseller_id: Option<i64>,
    pub pos_name: Option<String>,
    pub prefix: Option<String>,
    pub suffix: Option<String>,
    pub note: Option<String>,
    pub promo_id: Option<i64>,
    pub quantity: i64,
    pub unit_price: f64,
    pub is_frozen: bool,
    pub is_archived: bool,
    pub print_count: i64,
    pub last_printed_at: Option<i64>,
    pub template_id: Option<i64>,
    pub created_at: i64,
    pub unused_count: i64,
    pub active_count: i64,
    pub expired_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchPrintLogItem {
    pub id: i64,
    pub batch_id: i64,
    pub batch_code: String,
    pub profile_name: String,
    pub template_id: Option<i64>,
    pub print_mode: String,
    pub cards_count: i64,
    pub printed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrintVoucherCard {
    #[serde(default)]
    pub serial_no: i64,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub profile_name: String,
    #[serde(default)]
    pub mikrotik_group: String,
    #[serde(default)]
    pub price: f64,
    #[serde(default)]
    pub validity_sec: i64,
    #[serde(default)]
    pub uptime_limit_sec: i64,
    #[serde(default)]
    pub quota_limit_bytes: i64,
    #[serde(default)]
    pub batch_code: String,
    #[serde(default)]
    pub pos_name: Option<String>,
    #[serde(default)]
    pub is_free_promo: bool,
    #[serde(default)]
    pub promo_code: Option<String>,
    #[serde(default = "default_print_one")]
    pub print_count: i64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub status: String,
}

fn default_print_one() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchPrintResponse {
    pub batch_id: i64,
    pub batch_code: String,
    pub profile_name: String,
    pub pos_name: Option<String>,
    pub note: Option<String>,
    pub unit_price: f64,
    pub quantity: i64,
    pub print_count: i64,
    pub template_id: Option<i64>,
    pub created_at: i64,
    pub cards: Vec<PrintVoucherCard>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardTemplate {
    pub id: i64,
    pub name: String,
    pub template_type: String,
    pub config_json: String,
    pub front_image_path: Option<String>,
    pub back_image_path: Option<String>,
    pub logo_image_path: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoaResultItem {
    pub acct_session_id: String,
    pub nas_ip: String,
    pub outcome: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtendedVoucherInfo {
    pub voucher_id: i64,
    #[serde(default)]
    pub username: String,
    pub status: String,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub remaining_uptime_sec: Option<i64>,
    #[serde(default)]
    pub remaining_quota_bytes: Option<i64>,
    #[serde(default)]
    pub coa_results: Vec<CoaResultItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportOptions {
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub lock_mac_override: Option<i64>,
    pub default_shared_users: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupFilter {
    pub statuses: Vec<String>,
    pub older_than_days: i64,
    pub batch_id: Option<i64>,
    pub profile_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupPreviewResponse {
    pub total_matching: i64,
    pub skipped_online: i64,
    pub sample_usernames: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupResultResponse {
    pub deleted_vouchers: usize,
    pub deleted_history: usize,
    pub deleted_auth_logs: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActiveSession {
    pub acct_session_id: String,
    pub nas_id: i64,
    pub nas_ip: String,
    pub username: String,
    pub voucher_id: i64,
    pub profile_id: i64,
    pub reseller_id: Option<i64>,
    pub framed_ip: Option<String>,
    pub calling_station_id: Option<String>,
    pub called_station_id: Option<String>,
    pub nas_port_id: Option<String>,
    pub sector_id: Option<i64>,
    pub started_at: i64,
    pub last_interim_at: i64,
    pub session_time_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    /// Snapshot of persisted counters + limits at session load/start for fast O(1) Interim limit checks
    #[serde(default)]
    pub base_uptime_used_sec: i64,
    #[serde(default)]
    pub base_bytes_used: i64,
    /// Persisted upload (Acct-Input-Octets) at session start/load
    #[serde(default)]
    pub base_bytes_in: i64,
    /// Persisted download (Acct-Output-Octets) at session start/load
    #[serde(default)]
    pub base_bytes_out: i64,
    #[serde(default)]
    pub uptime_limit_sec: i64,
    #[serde(default)]
    pub quota_limit_bytes: i64,
    /// Separate download (Xmit / bytes_out) limit in bytes (0 = unlimited)
    #[serde(default)]
    pub download_limit_bytes: i64,
    /// Separate upload (Recv / bytes_in) limit in bytes (0 = unlimited)
    #[serde(default)]
    pub upload_limit_bytes: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthLogFlushItem {
    pub username: String,
    pub nas_ip: String,
    pub calling_station_id: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub hit_count: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthLogView {
    pub id: i64,
    pub username: String,
    pub nas_ip: String,
    pub calling_station_id: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub hit_count: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub reseller_id: Option<i64>,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminUserView {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub reseller_id: Option<i64>,
    pub pos_name: Option<String>,
    pub is_active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSettings {
    pub brute_force_enabled: bool,
    pub brute_force_max_attempts: u32,
    pub brute_force_window_sec: i64,
    pub brute_force_block_sec: i64,
    pub stale_session_minutes: i64,
    pub auto_cleanup_enabled: bool,
    pub sector_tracking_enabled: bool,
    pub default_currency: String,
    pub timezone: String,
    pub trim_username: bool,
    pub case_insensitive_username: bool,
    pub time_guard_enabled: bool,
    pub flush_interval_sec: u64,
    pub last_known_time: i64,
    pub ui_theme: String,
    pub ui_numerals: String,
    pub auto_archive_consumed_batches: bool,
    pub last_backup_at: i64,
    pub last_cleanup_at: i64,
    // Stage 3: Smart Analytics & Alerts + Toast + Telegram
    pub smart_alerts_enabled: bool,
    pub smart_drop_percent: i64,
    pub smart_growth_percent: i64,
    pub smart_top_devices_limit: i64,
    pub smart_compare_days: i64,
    pub smart_notify_type: String,
    pub smart_alert_persistent: bool,
    pub smart_snooze_minutes: i64,
    pub toast_max_items: i64,
    pub telegram_enabled: bool,
    #[serde(skip_serializing)]
    pub telegram_bot_token: String,
    pub telegram_chat_id: String,
    pub telegram_backup_daily: bool,
    pub telegram_outage_alert: bool,
    pub telegram_smart_alert: bool,
    pub telegram_last_backup_date: String,
    pub telegram_api_base: String,
    pub mass_outage_min_sessions: i64,
    pub acct_interim_interval: i64,
    // Commercial Polish Pack settings
    pub auto_maintenance_enabled: bool,
    pub auto_maintenance_hour: String,
    pub auto_purge_expired_days: i64,
    pub auto_purge_logs_days: i64,
    pub public_check_enabled: bool,
    pub telegram_daily_report_enabled: bool,
    pub telegram_daily_report_time: String,
    pub telegram_backup_include_assets: bool,
    pub telegram_last_daily_report_date: String,
    pub last_auto_maintenance_date: String,
    pub telegram_report_all_sectors: bool,
    pub telegram_report_include_pos: bool,
    pub instant_default_charset: String,
    pub instant_default_len: i64,
    pub instant_default_pw_mode: String,
    pub instant_default_pw_len: i64,
    pub instant_default_template: String,
}

impl Default for SystemSettings {
    fn default() -> Self {
        Self {
            brute_force_enabled: true,
            brute_force_max_attempts: 20,
            brute_force_window_sec: 60,
            brute_force_block_sec: 600,
            stale_session_minutes: 5,
            auto_cleanup_enabled: false,
            sector_tracking_enabled: true,
            default_currency: "YER".to_string(),
            timezone: "Asia/Aden".to_string(),
            trim_username: true,
            case_insensitive_username: false,
            time_guard_enabled: true,
            flush_interval_sec: 30,
            last_known_time: 0,
            ui_theme: "dark".to_string(),
            ui_numerals: "en".to_string(),
            auto_archive_consumed_batches: false,
            last_backup_at: 0,
            last_cleanup_at: 0,
            smart_alerts_enabled: true,
            smart_drop_percent: 50,
            smart_growth_percent: 50,
            smart_top_devices_limit: 10,
            smart_compare_days: 30,
            smart_notify_type: "both".to_string(),
            smart_alert_persistent: true,
            smart_snooze_minutes: 60,
            toast_max_items: 4,
            telegram_enabled: false,
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            telegram_backup_daily: false,
            telegram_outage_alert: true,
            telegram_smart_alert: true,
            telegram_last_backup_date: String::new(),
            telegram_api_base: "https://api.telegram.org".to_string(),
            mass_outage_min_sessions: 5,
            acct_interim_interval: 300,
            auto_maintenance_enabled: false,
            auto_maintenance_hour: "03:30".to_string(),
            auto_purge_expired_days: 30,
            auto_purge_logs_days: 30,
            public_check_enabled: false,
            telegram_daily_report_enabled: false,
            telegram_daily_report_time: "23:55".to_string(),
            telegram_backup_include_assets: false,
            telegram_last_daily_report_date: String::new(),
            last_auto_maintenance_date: String::new(),
            telegram_report_all_sectors: false,
            telegram_report_include_pos: false,
            instant_default_charset: "digits".to_string(),
            instant_default_len: 8,
            instant_default_pw_mode: "none".to_string(),
            instant_default_pw_len: 6,
            instant_default_template: String::new(),
        }
    }
}

impl SystemSettings {
    pub fn from_map(map: &HashMap<String, String>) -> Self {
        let mut s = Self::default();
        let b = |k: &str, def: bool| -> bool {
            map.get(k).map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(def)
        };
        let i = |k: &str, def: i64| -> i64 {
            map.get(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(def)
        };
        s.brute_force_enabled = b("brute_force_enabled", s.brute_force_enabled);
        s.brute_force_max_attempts = i("brute_force_max_attempts", s.brute_force_max_attempts as i64).max(1) as u32;
        s.brute_force_window_sec = i("brute_force_window_sec", s.brute_force_window_sec).max(10);
        s.brute_force_block_sec = i("brute_force_block_sec", s.brute_force_block_sec).max(10);
        s.stale_session_minutes = i("stale_session_minutes", s.stale_session_minutes).max(1);
        s.auto_cleanup_enabled = b("auto_cleanup_enabled", s.auto_cleanup_enabled);
        s.sector_tracking_enabled = b("sector_tracking_enabled", s.sector_tracking_enabled);
        if let Some(v) = map.get("default_currency") {
            if !v.trim().is_empty() {
                s.default_currency = v.trim().to_string();
            }
        }
        if let Some(v) = map.get("timezone") {
            if !v.trim().is_empty() {
                s.timezone = v.trim().to_string();
            }
        }
        s.trim_username = b("trim_username", s.trim_username);
        s.case_insensitive_username = b("case_insensitive_username", s.case_insensitive_username);
        s.time_guard_enabled = b("time_guard_enabled", s.time_guard_enabled);
        s.flush_interval_sec = i("flush_interval_sec", s.flush_interval_sec as i64).max(5) as u64;
        s.last_known_time = i("last_known_time", s.last_known_time).max(0);
        if let Some(v) = map.get("ui_theme") {
            if v == "light" || v == "dark" {
                s.ui_theme = v.clone();
            }
        }
        if let Some(v) = map.get("ui_numerals") {
            if v == "ar" || v == "en" {
                s.ui_numerals = v.clone();
            }
        }
        s.auto_archive_consumed_batches = b("auto_archive_consumed_batches", s.auto_archive_consumed_batches);
        s.last_backup_at = i("last_backup_at", s.last_backup_at).max(0);
        s.last_cleanup_at = i("last_cleanup_at", s.last_cleanup_at).max(0);

        s.smart_alerts_enabled = b("smart_alerts_enabled", s.smart_alerts_enabled);
        s.smart_drop_percent = i("smart_drop_percent", s.smart_drop_percent).clamp(5, 100);
        s.smart_growth_percent = i("smart_growth_percent", s.smart_growth_percent).clamp(5, 100);
        s.smart_top_devices_limit = i("smart_top_devices_limit", s.smart_top_devices_limit).clamp(1, 100);
        s.smart_compare_days = i("smart_compare_days", s.smart_compare_days).clamp(7, 365);
        if let Some(v) = map.get("smart_notify_type") {
            if matches!(v.as_str(), "drop" | "growth" | "both") {
                s.smart_notify_type = v.clone();
            }
        }
        s.smart_alert_persistent = b("smart_alert_persistent", s.smart_alert_persistent);
        s.smart_snooze_minutes = i("smart_snooze_minutes", s.smart_snooze_minutes).clamp(5, 10080);
        s.toast_max_items = i("toast_max_items", s.toast_max_items).clamp(1, 12);

        s.telegram_enabled = b("telegram_enabled", s.telegram_enabled);
        if let Some(v) = map.get("telegram_bot_token") {
            s.telegram_bot_token = v.trim().to_string();
        }
        if let Some(v) = map.get("telegram_chat_id") {
            s.telegram_chat_id = v.trim().to_string();
        }
        s.telegram_backup_daily = b("telegram_backup_daily", s.telegram_backup_daily);
        s.telegram_outage_alert = b("telegram_outage_alert", s.telegram_outage_alert);
        s.telegram_smart_alert = b("telegram_smart_alert", s.telegram_smart_alert);
        if let Some(v) = map.get("telegram_last_backup_date") {
            s.telegram_last_backup_date = v.trim().to_string();
        }
        if let Some(v) = map.get("telegram_api_base") {
            if !v.trim().is_empty() {
                s.telegram_api_base = v.trim().trim_end_matches('/').to_string();
            }
        }
        s.mass_outage_min_sessions = i("mass_outage_min_sessions", s.mass_outage_min_sessions).clamp(2, 500);
        s.acct_interim_interval = i("acct_interim_interval", s.acct_interim_interval).clamp(0, 86400);

        s.auto_maintenance_enabled = b("auto_maintenance_enabled", s.auto_maintenance_enabled);
        if let Some(v) = map.get("auto_maintenance_hour") {
            let trimmed = v.trim();
            if trimmed.len() == 5 && trimmed.as_bytes()[2] == b':' {
                s.auto_maintenance_hour = trimmed.to_string();
            }
        }
        s.auto_purge_expired_days = i("auto_purge_expired_days", s.auto_purge_expired_days).clamp(0, 3650);
        s.auto_purge_logs_days = i("auto_purge_logs_days", s.auto_purge_logs_days).clamp(0, 3650);
        s.public_check_enabled = b("public_check_enabled", s.public_check_enabled);
        s.telegram_daily_report_enabled = b("telegram_daily_report_enabled", s.telegram_daily_report_enabled);
        if let Some(v) = map.get("telegram_daily_report_time") {
            let trimmed = v.trim();
            if trimmed.len() == 5 && trimmed.as_bytes()[2] == b':' {
                s.telegram_daily_report_time = trimmed.to_string();
            }
        }
        s.telegram_backup_include_assets = b("telegram_backup_include_assets", s.telegram_backup_include_assets);
        if let Some(v) = map.get("telegram_last_daily_report_date") {
            s.telegram_last_daily_report_date = v.trim().to_string();
        }
        if let Some(v) = map.get("last_auto_maintenance_date") {
            s.last_auto_maintenance_date = v.trim().to_string();
        }
        s.telegram_report_all_sectors = b("telegram_report_all_sectors", s.telegram_report_all_sectors);
        s.telegram_report_include_pos = b("telegram_report_include_pos", s.telegram_report_include_pos);
        if let Some(v) = map.get("instant_default_charset") {
            if matches!(v.trim(), "digits" | "upper" | "lower" | "mixed") {
                s.instant_default_charset = v.trim().to_string();
            }
        }
        s.instant_default_len = i("instant_default_len", s.instant_default_len).clamp(4, 20);
        if let Some(v) = map.get("instant_default_pw_mode") {
            if matches!(v.trim(), "none" | "same" | "random") {
                s.instant_default_pw_mode = v.trim().to_string();
            }
        }
        s.instant_default_pw_len = i("instant_default_pw_len", s.instant_default_pw_len).clamp(4, 20);
        if let Some(v) = map.get("instant_default_template") {
            s.instant_default_template = v.trim().to_string();
        }
        s
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceStatus {
    pub db_path: String,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub last_backup_at: i64,
    pub last_cleanup_at: i64,
    pub vouchers_count: i64,
    pub history_count: i64,
    pub auth_logs_count: i64,
    pub archived_batches_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardStats {
    pub active_sessions_count: usize,
    pub total_vouchers: i64,
    pub unused_vouchers: i64,
    pub active_vouchers: i64,
    pub disabled_vouchers: i64,
    pub expired_validity_vouchers: i64,
    pub expired_uptime_vouchers: i64,
    pub expired_quota_vouchers: i64,
    pub today_activated_count: i64,
    pub today_revenue: f64,
    pub today_bytes: i64,
    pub nas_count: usize,
    pub profiles_count: usize,
    pub server_time: i64,
    pub time_is_sane: bool,
    pub currency: String,
    pub timezone: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicCheckResponse {
    pub found: bool,
    pub username: String,
    pub status: String,
    pub status_ar: String,
    pub profile_name: Option<String>,
    pub remaining_uptime_sec: Option<i64>,
    pub remaining_quota_bytes: Option<i64>,
    pub uptime_limit_sec: Option<i64>,
    pub quota_limit_bytes: Option<i64>,
    pub uptime_used_sec: Option<i64>,
    pub bytes_used: Option<i64>,
    pub expires_at: Option<i64>,
    pub active_devices: usize,
    pub message: String,
}

// ---- Stage 3: Finance, POS Inventory & Settlement, Reports, Smart Analytics & Audit ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosInventorySummary {
    pub pos_id: i64,
    pub pos_code: Option<String>,
    pub name: String,
    pub pos_type: String,
    pub commission_percent: f64,
    pub commission_mode: String,
    pub is_active: bool,
    pub alerts_enabled: bool,
    pub total_vouchers: i64,
    pub sold_vouchers: i64,
    pub remaining_vouchers: i64,
    pub batches_count: i64,
    pub prints_count: i64,
    pub unsettled_count: i64,
    pub unsettled_gross: f64,
    pub unsettled_commission: f64,
    pub unsettled_net: f64,
    pub total_settled_net: f64,
    pub total_payments: f64,
    pub balance_due: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosBatchBreakdownItem {
    pub group_key: String,
    pub label: String,
    pub profile_name: String,
    pub batches_or_prints: i64,
    pub total_cards: i64,
    pub sold_cards: i64,
    pub remaining_cards: i64,
    pub gross_sales: f64,
    pub commission_amount: f64,
    pub net_sales: f64,
    pub last_date: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosDetailBreakdown {
    pub pos_id: i64,
    pub pos_name: String,
    pub group_by: String,
    pub avg_cards_per_request: f64,
    pub avg_cards_per_day: f64,
    pub total_requests: i64,
    pub total_cards: i64,
    pub rows: Vec<PosBatchBreakdownItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementPreview {
    pub pos_id: i64,
    pub pos_name: String,
    pub commission_percent: f64,
    pub commission_mode: String,
    pub unsettled_vouchers: i64,
    pub gross_amount: f64,
    pub commission_amount: f64,
    pub net_amount: f64,
    pub from_first_login_at: Option<i64>,
    pub to_first_login_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementResult {
    pub ledger_id: i64,
    pub pos_id: i64,
    pub settled_vouchers: usize,
    pub gross_amount: f64,
    pub commission_amount: f64,
    pub net_amount: f64,
    pub settled_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialLedgerEntry {
    pub id: i64,
    pub entry_type: String,
    pub reseller_id: Option<i64>,
    pub pos_name: Option<String>,
    pub batch_id: Option<i64>,
    pub amount: f64,
    pub category: Option<String>,
    pub note: Option<String>,
    pub reversed_entry_id: Option<i64>,
    pub is_reversed: bool,
    pub created_by: Option<i64>,
    pub created_by_name: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinanceSummary {
    pub total_settled_gross: f64,
    pub total_commissions: f64,
    pub total_payments_received: f64,
    pub total_expenses: f64,
    pub total_adjustments: f64,
    pub cash_balance: f64,
    pub outstanding_receivables: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PosStatementResponse {
    pub summary: PosInventorySummary,
    pub settlement_preview: SettlementPreview,
    pub batches: Vec<PosBatchBreakdownItem>,
    pub ledger: Vec<FinancialLedgerEntry>,
    pub generated_at: i64,
    pub currency: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ReportFilter {
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub group_by: Option<String>,
    pub include_usage: Option<bool>,
    pub deduct_commission: Option<bool>,
    pub profile_id: Option<i64>,
    pub reseller_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SalesReportRow {
    pub label: String,
    pub sub_label: String,
    pub cards_count: i64,
    pub free_cards_count: i64,
    pub gross_revenue: f64,
    pub commission_amount: f64,
    pub net_revenue: f64,
    pub uptime_used_sec: i64,
    pub bytes_used: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SalesReportResponse {
    pub rows: Vec<SalesReportRow>,
    pub total_cards: i64,
    pub total_free_cards: i64,
    pub total_gross: f64,
    pub total_commission: f64,
    pub total_net: f64,
    pub total_uptime_sec: i64,
    pub total_bytes: i64,
    pub currency: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageReportRow {
    pub label: String,
    pub sessions_count: i64,
    pub duration_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchesReportRow {
    pub batch_id: i64,
    pub batch_code: String,
    pub profile_name: String,
    pub pos_name: Option<String>,
    pub quantity: i64,
    pub sold_count: i64,
    pub remaining_count: i64,
    pub usage_percent: f64,
    pub gross_revenue: f64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrintingReportRow {
    pub id: i64,
    pub batch_id: i64,
    pub batch_code: String,
    pub profile_name: String,
    pub template_name: Option<String>,
    pub print_mode: String,
    pub cards_count: i64,
    pub printed_by_name: Option<String>,
    pub printed_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortsReportRow {
    pub device_key: String,
    pub label: String,
    pub nas_name: Option<String>,
    pub activations_count: i64,
    pub sessions_count: i64,
    pub active_now_count: i64,
    pub revenue: f64,
    pub duration_sec: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientsReportRow {
    pub calling_station_id: String,
    pub distinct_vouchers: i64,
    pub last_username: String,
    pub last_framed_ip: Option<String>,
    pub last_port: Option<String>,
    pub sessions_count: i64,
    pub duration_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub total_bytes: i64,
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartAlertItem {
    pub id: i64,
    pub alert_key: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub metric_value: f64,
    pub prev_value: f64,
    pub change_percent: f64,
    pub is_persistent: bool,
    pub is_read: bool,
    pub snoozed_until: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChartSlice {
    pub label: String,
    pub count: i64,
    pub revenue: f64,
    pub percent: f64,
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsDashboard {
    pub period: String,
    pub from_ts: i64,
    pub to_ts: i64,
    pub activated_count: i64,
    pub gross_revenue: f64,
    pub net_revenue: f64,
    pub total_bytes: i64,
    pub total_duration_sec: i64,
    pub active_sessions_count: usize,
    pub finance_cash_balance: f64,
    pub outstanding_receivables: f64,
    pub top_profiles: Vec<ChartSlice>,
    pub top_devices: Vec<ChartSlice>,
    pub active_alerts: Vec<SmartAlertItem>,
    pub unread_alerts_count: usize,
    pub currency: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogItem {
    pub id: i64,
    pub admin_id: Option<i64>,
    pub admin_username: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub details_json: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedProfileItem {
    pub id: i64,
    pub voucher_id: i64,
    pub profile_id: i64,
    pub profile_name: String,
    pub sort_order: i64,
    pub status: String,
    pub created_at: i64,
    pub activated_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetVoucherResponse {
    pub voucher_id: i64,
    pub username: String,
    pub status: String,
    pub coa_results: Vec<CoaResultItem>,
}

#[derive(Debug, Clone, Default)]
pub struct SessionHistoryFilter {
    pub q: Option<String>,
    pub nas_ip: Option<String>,
    pub nas_port_id: Option<String>,
    pub terminate_cause: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub page: i64,
    pub limit: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionHistoryRow {
    pub id: i64,
    pub acct_session_id: Option<String>,
    pub nas_id: Option<i64>,
    pub nas_ip: String,
    pub username: String,
    pub voucher_id: Option<i64>,
    pub sector_id: Option<i64>,
    pub sector_name: Option<String>,
    pub framed_ip: Option<String>,
    pub calling_station_id: Option<String>,
    pub called_station_id: Option<String>,
    pub nas_port_id: Option<String>,
    pub started_at: i64,
    pub stopped_at: i64,
    pub duration_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub terminate_cause: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionHistoryTotals {
    pub sessions_count: i64,
    pub total_duration_sec: i64,
    pub total_bytes_in: i64,
    pub total_bytes_out: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionHistoryResponse {
    pub items: Vec<SessionHistoryRow>,
    pub total: i64,
    pub page: i64,
    pub limit: i64,
    pub pages: i64,
    pub totals: SessionHistoryTotals,
}

#[derive(Debug, Clone, Default)]
pub struct ProfileUmExtras {
    pub download_limit_bytes: i64,
    pub upload_limit_bytes: i64,
    pub rate_limit: Option<String>,
    pub framed_pool: Option<String>,
    pub address_list: Option<String>,
    pub time_window_enabled: bool,
    pub allowed_hours_json: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct VoucherUmExtras {
    pub download_limit_bytes: i64,
    pub upload_limit_bytes: i64,
    pub framed_ip_address: Option<String>,
    pub framed_pool: Option<String>,
    pub first_login_at: Option<i64>,
    pub last_login_at: Option<i64>,
    pub last_ip: Option<String>,
    pub last_mac: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct HistoricalSessionInsert {
    pub acct_session_id: Option<String>,
    pub username_norm: String,
    pub nas_ip: String,
    pub nas_port_id: Option<String>,
    pub framed_ip: Option<String>,
    pub calling_station_id: Option<String>,
    pub started_at: i64,
    pub stopped_at: i64,
    pub duration_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub terminate_cause: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportVoucherSpec {
    pub id: i64,
    pub username: String,
    pub password: Option<String>,
    pub status: String,
    pub profile_id: i64,
    pub profile_name: String,
    pub mikrotik_group: String,
    pub price: f64,
    pub validity_sec: i64,
    pub shared_users: i64,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub download_limit_bytes: i64,
    pub upload_limit_bytes: i64,
    pub remaining_uptime_sec: Option<i64>,
    pub remaining_transfer_bytes: Option<i64>,
    pub remaining_download_bytes: Option<i64>,
    pub remaining_upload_bytes: Option<i64>,
    pub remaining_validity_sec: Option<i64>,
    pub expires_at: Option<i64>,
    pub locked_mac: Option<String>,
    pub rate_limit: Option<String>,
    pub framed_pool: Option<String>,
    pub address_list: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceRunReport {
    pub quick_check_ok: bool,
    pub quick_check_detail: String,
    pub rolled_up_vouchers: usize,
    pub rolled_up_sessions: usize,
    pub purged_vouchers: usize,
    pub purged_history: usize,
    pub purged_auth_logs: usize,
    pub db_size_before: u64,
    pub db_size_after: u64,
    pub wal_size_after: u64,
    pub ran_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BruteForceBanItem {
    pub mac_key: String,
    pub calling_station_id: String,
    pub attempts: u32,
    pub blocked_until: i64,
    pub remaining_sec: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyProfileSummaryRow {
    pub profile_name: String,
    pub cards_count: i64,
    pub free_cards_count: i64,
    pub revenue: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailySectorSummaryRow {
    pub sector_name: String,
    pub sessions_count: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyPosSummaryRow {
    pub pos_name: String,
    pub active_today: i64,
    pub remaining_unused: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyTelegramSummary {
    pub stat_date: String,
    pub currency: String,
    pub total_activations: i64,
    pub total_revenue: f64,
    pub total_sector_bytes: i64,
    pub show_all_sectors: bool,
    pub profile_breakdown: Vec<DailyProfileSummaryRow>,
    pub top_sectors: Vec<DailySectorSummaryRow>,
    pub pos_breakdown: Vec<DailyPosSummaryRow>,
}
