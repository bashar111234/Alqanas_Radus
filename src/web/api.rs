use crate::db::{DbWriteCmd, NasInput, PosInput, ProfileInput, PromotionInput, SectorInput, StopSessionCmd, VoucherFilterParams};
use crate::importer::{flexible, um_v6, um_v6_sqldb, um_v7, ImportExecuteResponse, ImportPreviewResponse};
use crate::mikrotik_api::{
    self, build_hotspot_print_cards, generate_reverse_export_rsc, HotspotCardCreateSpec,
    ReverseExportTarget, RouterOsApiClient,
};
use crate::models::{
    ActiveSession, CardTemplate, CleanupFilter, CleanupPreviewResponse, CoaResultItem,
    ImportOptions, NasClientView, NewVoucherInsert, PosPoint, ProfileView, Promotion,
    PublicCheckResponse, QueuedProfileItem, ResetVoucherResponse, SessionHistoryFilter,
    SessionHistoryResponse,
};
use crate::radius::coa::{self, CoaOutcome};
use crate::security::{self, CodeCharset, SessionClaims};
use crate::state::AppState;
use crate::time_guard::{date_str_in_tz, is_time_sane};
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const SESSION_COOKIE: &str = "qanas_session";
const SESSION_TTL_SEC: i64 = 86_400;

pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
        }
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

pub struct AuthAdmin(pub SessionClaims);

impl FromRequestParts<Arc<AppState>> for AuthAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_cookie(&parts.headers, SESSION_COOKIE)
            .ok_or_else(|| ApiError::unauthorized("يجب تسجيل الدخول أولاً"))?;
        let now = chrono::Utc::now().timestamp();
        let claims = security::verify_session_token(&state.session_secret, &token, now)
            .ok_or_else(|| ApiError::unauthorized("انتهت صلاحية الجلسة، أعد تسجيل الدخول"))?;
        Ok(AuthAdmin(claims))
    }
}

pub fn require_roles(admin: &AuthAdmin, allowed: &[&str]) -> Result<(), ApiError> {
    if !security::role_allowed(&admin.0.role, allowed) {
        return Err(ApiError::forbidden("صلاحياتك لا تسمح بهذه العملية"));
    }
    Ok(())
}

pub fn reseller_scope(admin: &AuthAdmin) -> Result<Option<i64>, ApiError> {
    if admin.0.role == "reseller" {
        match admin.0.reseller_id {
            Some(rid) if rid > 0 => Ok(Some(rid)),
            _ => Err(ApiError::unauthorized("حساب الموزع غير مربوط بنقطة بيع")),
        }
    } else {
        Ok(None)
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_hdr = headers.get(COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

// ---- Auth Endpoints ----

#[derive(Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiError> {
    let uname = req.username.trim().to_string();
    let admin = state
        .db
        .find_admin_by_username(uname)
        .await?
        .ok_or_else(|| ApiError::unauthorized("اسم المستخدم أو كلمة المرور غير صحيحة"))?;

    if !admin.is_active || !security::verify_password(&req.password, &admin.password_hash) {
        return Err(ApiError::unauthorized("اسم المستخدم أو كلمة المرور غير صحيحة"));
    }

    let now = chrono::Utc::now().timestamp();
    let token = security::sign_session_token(
        &state.session_secret,
        admin.id,
        &admin.username,
        &admin.role,
        admin.reseller_id,
        now,
        SESSION_TTL_SEC,
    );

    let cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SEC}"
    );
    let mut resp = Json(serde_json::json!({
        "ok": true,
        "username": admin.username,
        "role": admin.role,
        "reseller_id": admin.reseller_id
    }))
    .into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    Ok(resp)
}

pub async fn logout() -> Response {
    let cookie = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    resp
}

pub fn has_valid_admin_session(state: &AppState, headers: &HeaderMap) -> bool {
    let now = chrono::Utc::now().timestamp();
    extract_cookie(headers, SESSION_COOKIE)
        .and_then(|tok| security::verify_session_token(&state.session_secret, &tok, now))
        .is_some()
}

pub async fn me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    if let Some(tok) = extract_cookie(&headers, SESSION_COOKIE) {
        if let Some(claims) = security::verify_session_token(&state.session_secret, &tok, now) {
            return Json(serde_json::json!({
                "authenticated": true,
                "admin_id": claims.admin_id,
                "username": claims.username,
                "role": claims.role,
                "reseller_id": claims.reseller_id,
                "public_check_enabled": cfg.public_check_enabled
            }));
        }
    }
    Json(serde_json::json!({
        "authenticated": false,
        "public_check_enabled": cfg.public_check_enabled
    }))
}

// ---- Public /check API ----

#[derive(Deserialize)]
pub struct PublicCheckQuery {
    pub username: String,
}

pub async fn public_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<PublicCheckQuery>,
) -> Result<Json<PublicCheckResponse>, ApiError> {
    let cfg = state.settings_snapshot();
    if !cfg.public_check_enabled && !has_valid_admin_session(&state, &headers) {
        return Err(ApiError::forbidden("صفحة الاستعلام العامة مغلقة من قبل الإدارة"));
    }
    let raw = q.username;
    let uname = if cfg.trim_username {
        raw.trim().to_string()
    } else {
        raw
    };
    if uname.is_empty() {
        return Err(ApiError::bad_request("أدخل رمز الكرت أولاً"));
    }
    let uname_norm = uname.trim().to_lowercase();

    let Some(v) = state
        .db
        .lookup_voucher_for_auth(uname.clone(), uname_norm, cfg.case_insensitive_username)
        .await?
    else {
        return Ok(Json(PublicCheckResponse {
            found: false,
            username: uname,
            status: "not_found".to_string(),
            status_ar: "غير موجود".to_string(),
            profile_name: None,
            remaining_uptime_sec: None,
            remaining_quota_bytes: None,
            uptime_limit_sec: None,
            quota_limit_bytes: None,
            uptime_used_sec: None,
            bytes_used: None,
            expires_at: None,
            active_devices: 0,
            message: "لم يتم العثور على هذا الكرت في النظام".to_string(),
        }));
    };

    let live = state.get_voucher_live_sessions(v.id);
    let live_time: i64 = live.iter().map(|s| s.session_time_sec).sum();
    let live_bytes: i64 = live
        .iter()
        .map(|s| s.bytes_in.saturating_add(s.bytes_out))
        .sum();

    let total_uptime_used = v.uptime_used_sec.saturating_add(live_time);
    let total_bytes_used = v
        .bytes_in
        .saturating_add(v.bytes_out)
        .saturating_add(live_bytes);

    let uptime_limit = if v.profile.uptime_limit_sec > 0 {
        Some(v.profile.uptime_limit_sec.saturating_add(v.extra_uptime_sec))
    } else {
        None
    };
    let quota_limit = if v.profile.quota_limit_bytes > 0 {
        Some(v.profile.quota_limit_bytes.saturating_add(v.extra_quota_bytes))
    } else {
        None
    };

    let rem_uptime = uptime_limit.map(|l| (l - total_uptime_used).max(0));
    let rem_quota = quota_limit.map(|l| (l - total_bytes_used).max(0));

    let effective_status = if v.batch_is_frozen {
        "disabled".to_string()
    } else {
        v.status.clone()
    };

    let status_ar = match effective_status.as_str() {
        "unused" => "جديد (لم يُستخدم بعد)",
        "active" => "نشط وشغّال",
        "disabled" => "موقوف / مجمّد",
        "expired_validity" => "منتهي الصلاحية الزمنية",
        "expired_uptime" => "منتهي رصيد الوقت",
        "expired_quota" => "منتهي رصيد البيانات",
        _ => "غير معروف",
    }
    .to_string();

    Ok(Json(PublicCheckResponse {
        found: true,
        username: v.username,
        status: effective_status,
        status_ar: status_ar.clone(),
        profile_name: Some(v.profile.name),
        remaining_uptime_sec: rem_uptime,
        remaining_quota_bytes: rem_quota,
        uptime_limit_sec: uptime_limit,
        quota_limit_bytes: quota_limit,
        uptime_used_sec: Some(total_uptime_used),
        bytes_used: Some(total_bytes_used),
        expires_at: v.expires_at,
        active_devices: live.len(),
        message: status_ar,
    }))
}

// ---- Dashboard ----

pub async fn dashboard(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::models::DashboardStats>, ApiError> {
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let today = date_str_in_tz(now, &cfg.timezone);
    let mut stats = state.db.get_dashboard_counts(today).await?;
    stats.active_sessions_count = state.active_sessions.len();
    stats.nas_count = state.nas_by_id.len();
    stats.profiles_count = state.profiles_by_id.len();
    stats.server_time = now;
    stats.time_is_sane = is_time_sane(now, cfg.last_known_time, cfg.time_guard_enabled);
    stats.currency = cfg.default_currency;
    stats.timezone = cfg.timezone;
    Ok(Json(stats))
}

// ---- NAS Endpoints ----

#[derive(Deserialize)]
pub struct NasReq {
    pub name: String,
    pub ip_address: String,
    pub nas_identifier: Option<String>,
    pub secret: Option<String>,
    pub ros_version: Option<String>,
    pub coa_port: Option<u16>,
    pub require_msg_auth: Option<bool>,
    pub is_active: Option<bool>,
}

pub async fn list_nas(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<NasClientView>>, ApiError> {
    let items = state.db.list_nas().await?;
    Ok(Json(items.iter().map(NasClientView::from).collect()))
}

pub async fn create_nas(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<NasReq>,
) -> Result<Json<NasClientView>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    let ip = req.ip_address.trim().to_string();
    let secret = req.secret.unwrap_or_default();
    if name.is_empty() || ip.is_empty() || secret.trim().is_empty() {
        return Err(ApiError::bad_request("الاسم وعنوان IP والمفتاح السري مطلوبة"));
    }
    ip.parse::<std::net::IpAddr>()
        .map_err(|_| ApiError::bad_request("عنوان IP غير صالح"))?;

    let ros_version = req.ros_version.unwrap_or_else(|| "v7".to_string());
    let now = chrono::Utc::now().timestamp();
    let created = state
        .db
        .send_write(|reply| DbWriteCmd::CreateNas {
            input: NasInput {
                name,
                ip_address: ip,
                nas_identifier: req.nas_identifier.filter(|s| !s.trim().is_empty()),
                secret,
                ros_version,
                coa_port: req.coa_port.unwrap_or(3799),
                require_msg_auth: req.require_msg_auth.unwrap_or(false),
                is_active: req.is_active.unwrap_or(true),
            },
            now,
            reply,
        })
        .await?;

    state
        .nas_by_ip
        .insert(created.ip_address.clone(), created.clone());
    state.nas_by_id.insert(created.id, created.clone());
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "create_nas",
            Some(&created.ip_address),
            None,
        )
        .await;
    Ok(Json(NasClientView::from(&created)))
}

pub async fn update_nas(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<NasReq>,
) -> Result<Json<NasClientView>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    let ip = req.ip_address.trim().to_string();
    if name.is_empty() || ip.is_empty() {
        return Err(ApiError::bad_request("الاسم وعنوان IP مطلوبان"));
    }
    ip.parse::<std::net::IpAddr>()
        .map_err(|_| ApiError::bad_request("عنوان IP غير صالح"))?;

    let old_ip = state.nas_by_id.get(&id).map(|r| r.ip_address.clone());
    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateNas {
            id,
            input: NasInput {
                name,
                ip_address: ip,
                nas_identifier: req.nas_identifier.filter(|s| !s.trim().is_empty()),
                secret: req.secret.unwrap_or_default(),
                ros_version: req.ros_version.unwrap_or_else(|| "v7".to_string()),
                coa_port: req.coa_port.unwrap_or(3799),
                require_msg_auth: req.require_msg_auth.unwrap_or(false),
                is_active: req.is_active.unwrap_or(true),
            },
            reply,
        })
        .await?;

    if let Some(oip) = old_ip {
        if oip != updated.ip_address {
            state.nas_by_ip.remove(&oip);
        }
    }
    state
        .nas_by_ip
        .insert(updated.ip_address.clone(), updated.clone());
    state.nas_by_id.insert(updated.id, updated.clone());
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "update_nas",
            Some(&updated.ip_address),
            None,
        )
        .await;
    Ok(Json(NasClientView::from(&updated)))
}

pub async fn delete_nas(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let deleted = state
        .db
        .send_write(|reply| DbWriteCmd::DeleteNas { id, reply })
        .await?;
    if !deleted {
        return Err(ApiError::not_found("الراوتر غير موجود"));
    }
    if let Some((_, old)) = state.nas_by_id.remove(&id) {
        state.nas_by_ip.remove(&old.ip_address);
    }
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "delete_nas",
            Some(&id.to_string()),
            None,
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---- Profiles Endpoints ----

#[derive(Deserialize)]
pub struct ProfileReq {
    pub name: String,
    pub mikrotik_group: String,
    pub price: Option<f64>,
    pub accounting_price: Option<f64>,
    pub printed_price: Option<f64>,
    pub commission_value: Option<f64>,
    pub commission_mode: Option<String>,
    pub validity_sec: Option<i64>,
    pub validity_mode: Option<String>,
    pub uptime_limit_sec: Option<i64>,
    pub quota_limit_bytes: Option<i64>,
    pub shared_users: Option<i64>,
    pub kick_oldest_on_limit: Option<bool>,
    pub lock_mac_on_first_login: Option<bool>,
    pub custom_rate_limit: Option<String>,
    pub rate_down_kbps: Option<i64>,
    pub rate_up_kbps: Option<i64>,
    pub address_list: Option<String>,
    pub allowed_hours_json: Option<String>,
    pub time_window_enabled: Option<bool>,
    pub stock_alert_enabled: Option<bool>,
    pub stock_warn_percent: Option<i64>,
    pub stock_critical_percent: Option<i64>,
    pub default_template_id: Option<i64>,
    pub download_limit_bytes: Option<i64>,
    pub upload_limit_bytes: Option<i64>,
    pub framed_pool: Option<String>,
    pub acct_interim_interval: Option<i64>,
    pub allowed_nas_id: Option<i64>,
}

pub async fn list_profiles(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ProfileView>>, ApiError> {
    Ok(Json(state.db.list_profiles_view().await?))
}

fn build_profile_input(name: String, mikrotik_group: String, req: ProfileReq) -> ProfileInput {
    let accounting_price = req.accounting_price.or(req.price).unwrap_or(0.0).max(0.0);
    let printed_price = req.printed_price.or(req.price).unwrap_or(accounting_price).max(0.0);
    let price = req.price.unwrap_or(accounting_price).max(0.0);
    ProfileInput {
        name,
        mikrotik_group,
        price,
        accounting_price,
        printed_price,
        commission_value: req.commission_value.unwrap_or(0.0).max(0.0),
        commission_mode: req.commission_mode.unwrap_or_else(|| "percent".to_string()),
        validity_sec: req.validity_sec.unwrap_or(0).max(0),
        validity_mode: req.validity_mode.unwrap_or_else(|| "first_auth".to_string()),
        uptime_limit_sec: req.uptime_limit_sec.unwrap_or(0).max(0),
        quota_limit_bytes: req.quota_limit_bytes.unwrap_or(0).max(0),
        shared_users: req.shared_users.unwrap_or(1).max(1),
        kick_oldest_on_limit: req.kick_oldest_on_limit.unwrap_or(false),
        lock_mac_on_first_login: req.lock_mac_on_first_login.unwrap_or(false),
        custom_rate_limit: req.custom_rate_limit.filter(|s| !s.trim().is_empty()),
        rate_down_kbps: req.rate_down_kbps.unwrap_or(0).max(0),
        rate_up_kbps: req.rate_up_kbps.unwrap_or(0).max(0),
        address_list: req.address_list.filter(|s| !s.trim().is_empty()),
        allowed_hours_json: req.allowed_hours_json.filter(|s| !s.trim().is_empty()),
        time_window_enabled: req.time_window_enabled.unwrap_or(false),
        stock_alert_enabled: req.stock_alert_enabled.unwrap_or(false),
        stock_warn_percent: req.stock_warn_percent.unwrap_or(70).clamp(1, 100),
        stock_critical_percent: req.stock_critical_percent.unwrap_or(95).clamp(1, 100),
        default_template_id: req.default_template_id.filter(|&v| v > 0),
        download_limit_bytes: req.download_limit_bytes.unwrap_or(0).max(0),
        upload_limit_bytes: req.upload_limit_bytes.unwrap_or(0).max(0),
        framed_pool: req.framed_pool.filter(|s| !s.trim().is_empty()),
        acct_interim_interval: req.acct_interim_interval.map(|v| v.clamp(0, 86400)),
        allowed_nas_id: req.allowed_nas_id.filter(|&v| v > 0),
    }
}

pub async fn create_profile(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProfileReq>,
) -> Result<Json<crate::models::Profile>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    let mikrotik_group = req.mikrotik_group.trim().to_string();
    if name.is_empty() || mikrotik_group.is_empty() {
        return Err(ApiError::bad_request("اسم الباقة واسم البروفايل في المايكروتيك مطلوبان"));
    }
    if let Some(ref ah) = req.allowed_hours_json {
        if !ah.trim().is_empty() && serde_json::from_str::<serde_json::Value>(ah).is_err() {
            return Err(ApiError::bad_request("صيغة JSON لأوقات العمل غير صحيحة"));
        }
    }

    let now = chrono::Utc::now().timestamp();
    let input = build_profile_input(name, mikrotik_group, req);
    let created = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile { input, now, reply })
        .await?;

    state.profiles_by_id.insert(created.id, created.clone());
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "create_profile",
            Some(&created.name),
            None,
        )
        .await;
    Ok(Json(created))
}

pub async fn update_profile(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<ProfileReq>,
) -> Result<Json<crate::models::Profile>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    let mikrotik_group = req.mikrotik_group.trim().to_string();
    if name.is_empty() || mikrotik_group.is_empty() {
        return Err(ApiError::bad_request("اسم الباقة واسم البروفايل في المايكروتيك مطلوبان"));
    }
    if let Some(ref ah) = req.allowed_hours_json {
        if !ah.trim().is_empty() && serde_json::from_str::<serde_json::Value>(ah).is_err() {
            return Err(ApiError::bad_request("صيغة JSON لأوقات العمل غير صحيحة"));
        }
    }

    let input = build_profile_input(name, mikrotik_group, req);
    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateProfile { id, input, reply })
        .await?;

    state.profiles_by_id.insert(updated.id, updated.clone());
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "update_profile",
            Some(&updated.name),
            None,
        )
        .await;
    Ok(Json(updated))
}

pub async fn delete_profile(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let deleted = state
        .db
        .send_write(|reply| DbWriteCmd::DeleteProfile { id, reply })
        .await
        .map_err(|_| ApiError::bad_request("لا يمكن حذف الباقة لأنها مرتبطة بكروت أو دفعات"))?;
    if !deleted {
        return Err(ApiError::not_found("الباقة غير موجودة"));
    }
    state.profiles_by_id.remove(&id);
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "delete_profile",
            Some(&id.to_string()),
            None,
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---- Sectors Endpoints ----

#[derive(Deserialize)]
pub struct SectorReq {
    pub name: String,
    pub match_type: String,
    pub match_value: String,
    pub nas_id: Option<i64>,
    pub notes: Option<String>,
}

pub async fn list_sectors(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::Sector>>, ApiError> {
    Ok(Json(state.db.list_sectors().await?))
}

pub async fn create_sector(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SectorReq>,
) -> Result<Json<crate::models::Sector>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if req.name.trim().is_empty() || req.match_value.trim().is_empty() {
        return Err(ApiError::bad_request("اسم القطاع وقيمة المطابقة مطلوبان"));
    }
    if req.match_type == "ip_cidr" && req.match_value.trim().parse::<ipnet::IpNet>().is_err() {
        return Err(ApiError::bad_request("صيغة IP CIDR غير صالحة (مثال: 10.10.5.0/24)"));
    }

    let created = state
        .db
        .send_write(|reply| DbWriteCmd::CreateSector {
            input: SectorInput {
                name: req.name.trim().to_string(),
                match_type: req.match_type,
                match_value: req.match_value.trim().to_string(),
                nas_id: req.nas_id,
                notes: req.notes,
            },
            reply,
        })
        .await?;

    let all = state.db.list_sectors().await?;
    *state.sectors.write().unwrap() = all;
    Ok(Json(created))
}

#[derive(Deserialize)]
pub struct UpdateSectorReq {
    pub name: String,
    pub notes: Option<String>,
}

pub async fn update_sector(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateSectorReq>,
) -> Result<Json<crate::models::Sector>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم الأكسس / القطاع مطلوب"));
    }
    let notes = req
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateSectorNameNotes {
            id,
            name,
            notes,
            reply,
        })
        .await?
        .ok_or_else(|| ApiError::not_found("القطاع / الأكسس غير موجود"))?;

    let all = state.db.list_sectors().await?;
    *state.sectors.write().unwrap() = all;
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "update_sector",
            Some(&updated.match_value),
            Some(serde_json::json!({ "name": updated.name }).to_string()),
        )
        .await;
    Ok(Json(updated))
}

pub async fn delete_sector(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let deleted = state
        .db
        .send_write(|reply| DbWriteCmd::DeleteSector { id, reply })
        .await?;
    if !deleted {
        return Err(ApiError::not_found("القطاع غير موجود"));
    }
    let all = state.db.list_sectors().await?;
    *state.sectors.write().unwrap() = all;
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---- Batches & Zero-DB-Impact Printing ----

#[derive(Deserialize)]
pub struct CreateBatchReq {
    pub profile_id: i64,
    pub quantity: usize,
    pub prefix: Option<String>,
    pub suffix: Option<String>,
    pub note: Option<String>,
    pub promo_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub username_len: Option<usize>,
    pub password_mode: Option<String>,
    pub password_len: Option<usize>,
    pub charset: Option<String>,
    pub password_charset: Option<String>,
    pub reseller_id: Option<i64>,
    pub batch_code: Option<String>,
    pub template_id: Option<i64>,
}

pub async fn list_batches(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::BatchSummary>>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let mut items = state.db.list_batches().await?;
    if let Some(rid) = scope {
        items.retain(|b| b.reseller_id == Some(rid));
    }
    Ok(Json(items))
}

pub async fn create_batch(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateBatchReq>,
) -> Result<Json<crate::models::BatchPrintResponse>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    if req.quantity == 0 || req.quantity > 50_000 {
        return Err(ApiError::bad_request("الكمية يجب أن تكون بين 1 و 50,000 كرت"));
    }
    let profile = state
        .profiles_by_id
        .get(&req.profile_id)
        .map(|r| r.value().clone())
        .ok_or_else(|| ApiError::not_found("الباقة المحددة غير موجودة"))?;

    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let prefix = req
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let suffix = req
        .suffix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let uname_len = req.username_len.unwrap_or(8).clamp(4, 24);
    let charset = CodeCharset::from_str(req.charset.as_deref().unwrap_or("upper"));
    let pw_charset = CodeCharset::from_str(
        req.password_charset
            .as_deref()
            .or(req.charset.as_deref())
            .unwrap_or("upper"),
    );
    let pw_mode = req.password_mode.as_deref().unwrap_or("none");
    let pw_len = req.password_len.unwrap_or(6).clamp(4, 24);

    let promo = match req.promo_id.filter(|&v| v > 0) {
        Some(pid) => state.db.get_promotion(pid).await?.filter(|p| p.is_active),
        None => None,
    };

    let extra_free_total = match &promo {
        Some(pr) if pr.promo_type == "free_every_n" && pr.every_n > 0 => {
            (req.quantity / pr.every_n as usize) * (pr.free_count.max(1) as usize)
        }
        _ => 0,
    };
    let total_cards = req.quantity.saturating_add(extra_free_total);
    if total_cards > 50_000 {
        return Err(ApiError::bad_request("إجمالي الكروت مع العرض يتجاوز 50,000 كرت"));
    }

    let batch_code = req
        .batch_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let d = date_str_in_tz(now, &cfg.timezone).replace('-', "");
            let suf = security::generate_code(4, CodeCharset::UpperAlnum);
            format!("B-{d}-{suf}")
        });

    let fixed_expires_at = if profile.validity_mode == "created" && profile.validity_sec > 0 {
        Some(now + profile.validity_sec)
    } else {
        None
    };

    let mut seen = state.db.load_taken_voucher_codes().await?;
    seen.reserve(total_cards);
    const MAX_GEN_ATTEMPTS: usize = 20_000;

    let make_voucher = |seen: &mut HashSet<String>, is_free: bool, promo_code: Option<String>, v_note: Option<String>| -> Result<NewVoucherInsert, ApiError> {
        for _ in 0..MAX_GEN_ATTEMPTS {
            let core = security::generate_code(uname_len, charset);
            let username = format!(
                "{}{}{}",
                prefix.as_deref().unwrap_or(""),
                core,
                suffix.as_deref().unwrap_or("")
            );
            let username_norm = username.to_lowercase();
            if !seen.insert(username_norm.clone()) {
                continue;
            }
            let password = match pw_mode {
                "same" => Some(username.clone()),
                "random" => Some(security::generate_code(pw_len, pw_charset)),
                _ => None,
            };
            return Ok(NewVoucherInsert {
                username,
                username_norm,
                password,
                expires_at: fixed_expires_at,
                is_free_promo: is_free,
                promo_code,
                note: v_note,
            });
        }
        Err(ApiError::bad_request("تم استنفاد مساحة أرقام الكروت المتاحة دون تكرار؛ يرجى زيادة طول الكود أو تغيير البادئة/النهاية"))
    };

    let mut vouchers = Vec::with_capacity(total_cards);

    match &promo {
        Some(pr) if pr.promo_type == "free_every_n" && pr.every_n > 0 => {
            let every_n = pr.every_n as usize;
            let free_each = pr.free_count.max(1) as usize;
            for i in 1..=req.quantity {
                vouchers.push(make_voucher(&mut seen, false, None, note.clone())?);
                if i % every_n == 0 {
                    for _ in 0..free_each {
                        let pcode = Some(format!(
                            "{}{}",
                            pr.bonus_code_prefix.as_deref().unwrap_or("FREE-"),
                            security::generate_code(4, CodeCharset::UpperAlnum)
                        ));
                        let vnote = pr.bonus_note.clone().or_else(|| Some("كرت مجاني (عرض)".to_string()));
                        vouchers.push(make_voucher(&mut seen, true, pcode, vnote)?);
                    }
                }
            }
        }
        Some(pr) if pr.promo_type == "random_free" && pr.free_count > 0 => {
            for _ in 0..req.quantity {
                vouchers.push(make_voucher(&mut seen, false, None, note.clone())?);
            }
            let sample_n = (pr.free_count as usize).min(vouchers.len());
            if sample_n > 0 {
                let mut rng = rand::thread_rng();
                let picked = rand::seq::index::sample(&mut rng, vouchers.len(), sample_n);
                for idx in picked {
                    vouchers[idx].is_free_promo = true;
                    vouchers[idx].promo_code = Some(format!(
                        "{}{}",
                        pr.bonus_code_prefix.as_deref().unwrap_or("WIN-"),
                        security::generate_code(4, CodeCharset::UpperAlnum)
                    ));
                    vouchers[idx].note = pr.bonus_note.clone().or_else(|| Some("فائز مجاني عشوائي".to_string()));
                }
            }
        }
        Some(pr) if pr.promo_type == "bonus_code" => {
            let every_n = if pr.every_n > 0 { pr.every_n as usize } else { 1 };
            for i in 1..=req.quantity {
                let code = if i % every_n == 0 {
                    Some(format!(
                        "{}{}",
                        pr.bonus_code_prefix.as_deref().unwrap_or("BONUS-"),
                        security::generate_code(6, CodeCharset::UpperAlnum)
                    ))
                } else {
                    None
                };
                vouchers.push(make_voucher(&mut seen, false, code, note.clone())?);
            }
        }
        _ => {
            for _ in 0..req.quantity {
                vouchers.push(make_voucher(&mut seen, false, None, note.clone())?);
            }
        }
    }

    let unit_price = if profile.accounting_price > 0.0 {
        profile.accounting_price
    } else {
        profile.price
    };
    let effective_tpl = req.template_id.filter(|&v| v > 0).or(profile.default_template_id);
    let profile_id = profile.id;
    let res = state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: batch_code.clone(),
            profile_id,
            reseller_id: req.reseller_id.filter(|&v| v > 0),
            prefix,
            suffix,
            note,
            promo_id: promo.as_ref().map(|p| p.id),
            append_batch_id: req.append_batch_id.filter(|&v| v > 0),
            unit_price,
            template_id: effective_tpl,
            printed_by: Some(admin.0.admin_id),
            vouchers,
            now,
            reply,
        })
        .await?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "create_batch",
            Some(&res.batch_code),
            Some(serde_json::json!({ "quantity": res.quantity, "profile_id": profile_id }).to_string()),
        )
        .await;

    Ok(Json(res))
}

#[derive(Deserialize)]
pub struct InstantVouchersReq {
    pub profile_id: i64,
    pub quantity: Option<usize>,
    pub reseller_id: Option<i64>,
    pub prefix: Option<String>,
    pub note: Option<String>,
    pub template_id: Option<i64>,
    pub username_len: Option<usize>,
    pub charset: Option<String>,
    pub password_mode: Option<String>,
    pub password_len: Option<usize>,
    pub password_charset: Option<String>,
}

pub async fn create_instant_vouchers(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<InstantVouchersReq>,
) -> Result<Json<crate::models::BatchPrintResponse>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let scope = reseller_scope(&admin)?;
    let qty = req.quantity.unwrap_or(1);
    if qty == 0 || qty > 50 {
        return Err(ApiError::bad_request("عدد الكروت الفورية يجب أن يكون بين 1 و 50"));
    }
    let profile = state
        .profiles_by_id
        .get(&req.profile_id)
        .map(|r| r.value().clone())
        .ok_or_else(|| ApiError::not_found("الباقة المحددة غير موجودة"))?;

    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let prefix = req
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| Some("إصدار فوري".to_string()));
    let uname_len = req.username_len.unwrap_or(8).clamp(4, 20);
    let raw_charset = req.charset.as_deref().unwrap_or("digits");
    let charset = CodeCharset::from_str(raw_charset);
    let pw_mode = req.password_mode.as_deref().unwrap_or("none");
    let pw_len = req.password_len.unwrap_or(6).clamp(4, 20);
    let pw_charset = CodeCharset::from_str(req.password_charset.as_deref().unwrap_or(raw_charset));

    let date_tag = date_str_in_tz(now, &cfg.timezone).replace('-', "");
    let suf = security::generate_code(4, CodeCharset::UpperAlnum);
    let batch_code = format!("INST-{date_tag}-{suf}");

    let fixed_expires_at = if profile.validity_mode == "created" && profile.validity_sec > 0 {
        Some(now + profile.validity_sec)
    } else {
        None
    };

    let mut seen = state.db.load_taken_voucher_codes().await?;
    let mut vouchers = Vec::with_capacity(qty);
    for _ in 0..qty {
        let mut created = None;
        for _ in 0..20_000 {
            let core = security::generate_code(uname_len, charset);
            let username = format!("{}{core}", prefix.as_deref().unwrap_or(""));
            let username_norm = username.to_lowercase();
            if !seen.insert(username_norm.clone()) {
                continue;
            }
            let password = match pw_mode {
                "same" => Some(username.clone()),
                "random" => Some(security::generate_code(pw_len, pw_charset)),
                _ => None,
            };
            created = Some(NewVoucherInsert {
                username,
                username_norm,
                password,
                expires_at: fixed_expires_at,
                is_free_promo: false,
                promo_code: None,
                note: note.clone(),
            });
            break;
        }
        vouchers.push(created.ok_or_else(|| {
            ApiError::bad_request("تم استنفاد مساحة أرقام الكروت المتاحة دون تكرار")
        })?);
    }

    let unit_price = if profile.accounting_price > 0.0 {
        profile.accounting_price
    } else {
        profile.price
    };
    let effective_tpl = req
        .template_id
        .filter(|&v| v > 0)
        .or(profile.default_template_id);
    let eff_reseller = scope.or_else(|| req.reseller_id.filter(|&v| v > 0));
    let profile_id = profile.id;
    let res = state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: batch_code.clone(),
            profile_id,
            reseller_id: eff_reseller,
            prefix,
            suffix: None,
            note,
            promo_id: None,
            append_batch_id: None,
            unit_price,
            template_id: effective_tpl,
            printed_by: Some(admin.0.admin_id),
            vouchers,
            now,
            reply,
        })
        .await?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "create_instant_vouchers",
            Some(&res.batch_code),
            Some(serde_json::json!({ "quantity": qty, "profile_id": profile_id }).to_string()),
        )
        .await;

    Ok(Json(res))
}

#[derive(Deserialize)]
pub struct FreezeReq {
    pub is_frozen: bool,
}

pub async fn freeze_batch(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<FreezeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::SetBatchFrozen {
            batch_id: id,
            is_frozen: req.is_frozen,
            reply,
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("الدفعة غير موجودة"));
    }
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            if req.is_frozen { "freeze_batch" } else { "unfreeze_batch" },
            Some(&id.to_string()),
            None,
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "is_frozen": req.is_frozen })))
}

#[derive(Deserialize)]
pub struct RecordPrintReq {
    pub template_id: Option<i64>,
    pub print_mode: Option<String>,
    pub cards_count: Option<i64>,
}

pub async fn record_batch_print(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<RecordPrintReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let now = chrono::Utc::now().timestamp();
    let mode = req.print_mode.unwrap_or_else(|| "reprint".to_string());
    let cnt = state
        .db
        .send_write(|reply| DbWriteCmd::RecordBatchPrint {
            batch_id: id,
            template_id: req.template_id,
            print_mode: mode,
            cards_count: req.cards_count.unwrap_or(0),
            printed_by: Some(admin.0.admin_id),
            now,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({ "ok": true, "print_count": cnt })))
}

pub async fn list_print_logs(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::BatchPrintLogItem>>, ApiError> {
    Ok(Json(state.db.list_batch_print_logs(50).await?))
}

#[derive(Deserialize)]
pub struct ArchiveBatchReq {
    pub is_archived: bool,
}

pub async fn archive_batch(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<ArchiveBatchReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::SetBatchArchived {
            batch_id: id,
            is_archived: req.is_archived,
            reply,
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("الدفعة غير موجودة"));
    }
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            if req.is_archived { "archive_batch" } else { "unarchive_batch" },
            Some(&id.to_string()),
            None,
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "is_archived": req.is_archived })))
}

pub async fn print_batch(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<crate::models::BatchPrintResponse>, ApiError> {
    if let Some(rid) = reseller_scope(&admin)? {
        let batches = state.db.list_batches().await?;
        let owns = batches.iter().any(|b| b.id == id && b.reseller_id == Some(rid));
        if !owns {
            return Err(ApiError::forbidden("صلاحياتك لا تسمح بطباعة هذه الدفعة"));
        }
    }
    let res = state
        .db
        .get_batch_for_print(id)
        .await?
        .ok_or_else(|| ApiError::not_found("الدفعة غير موجودة"))?;
    Ok(Json(res))
}

// ---- Vouchers Endpoints ----

#[derive(Deserialize)]
pub struct VoucherQuery {
    pub search: Option<String>,
    pub status: Option<String>,
    pub profile_id: Option<i64>,
    pub batch_id: Option<i64>,
    pub reseller_id: Option<i64>,
    pub is_archived: Option<bool>,
    pub expired_only: Option<bool>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_vouchers(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<VoucherQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let filter = VoucherFilterParams {
        search: q.search,
        status: q.status,
        profile_id: q.profile_id.filter(|&v| v > 0),
        batch_id: q.batch_id.filter(|&v| v > 0),
        reseller_id: scope.or_else(|| q.reseller_id.filter(|&v| v > 0)),
        is_archived: q.is_archived,
        expired_only: q.expired_only.unwrap_or(false),
        sort_by: q.sort_by,
        sort_dir: q.sort_dir,
        limit: q.limit.unwrap_or(100),
        offset: q.offset.unwrap_or(0),
    };
    let (mut items, total) = state.db.list_vouchers_filtered(filter).await?;
    for it in &mut items {
        it.is_online = state.voucher_sessions.contains_key(&it.id);
    }
    Ok(Json(serde_json::json!({ "items": items, "total": total })))
}

#[derive(Deserialize)]
pub struct QuickSearchQuery {
    pub q: String,
    pub limit: Option<i64>,
}

pub async fn quick_search_vouchers(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<QuickSearchQuery>,
) -> Result<Json<Vec<crate::models::VoucherListItem>>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let trimmed = q.q.trim().to_string();
    if trimmed.is_empty() {
        return Ok(Json(Vec::new()));
    }
    let mut items = state
        .db
        .quick_search_vouchers(trimmed, q.limit.unwrap_or(12))
        .await?;
    if let Some(rid) = scope {
        items.retain(|v| v.reseller_id == Some(rid));
    }
    for it in &mut items {
        it.is_online = state.voucher_sessions.contains_key(&it.id);
    }
    Ok(Json(items))
}

pub async fn get_voucher_details(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<crate::models::VoucherDetailResponse>, ApiError> {
    let mut detail = state
        .db
        .get_voucher_details(id)
        .await?
        .ok_or_else(|| ApiError::not_found("الكرت غير موجود"))?;
    detail.voucher.is_online = state.voucher_sessions.contains_key(&detail.voucher.id);
    Ok(Json(detail))
}

#[derive(Deserialize)]
pub struct BulkVouchersReq {
    pub voucher_ids: Vec<i64>,
    pub is_archived: Option<bool>,
}

pub async fn bulk_delete_vouchers(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<BulkVouchersReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if req.voucher_ids.is_empty() {
        return Err(ApiError::bad_request("اختر كرتاً واحداً على الأقل"));
    }
    let count = req.voucher_ids.len();
    let (deleted, skipped_online) = state
        .db
        .send_write(|reply| DbWriteCmd::BulkDeleteVouchers {
            voucher_ids: req.voucher_ids,
            reply,
        })
        .await?;
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "bulk_delete_vouchers",
            Some(&count.to_string()),
            Some(serde_json::json!({ "deleted": deleted, "skipped_online": skipped_online }).to_string()),
        )
        .await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "deleted": deleted,
        "skipped_online": skipped_online
    })))
}

pub async fn bulk_archive_vouchers(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<BulkVouchersReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    if req.voucher_ids.is_empty() {
        return Err(ApiError::bad_request("اختر كرتاً واحداً على الأقل"));
    }
    let arch = req.is_archived.unwrap_or(true);
    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::SetVouchersArchived {
            voucher_ids: req.voucher_ids,
            is_archived: arch,
            reply,
        })
        .await?;
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            if arch { "bulk_archive_vouchers" } else { "bulk_unarchive_vouchers" },
            Some(&updated.to_string()),
            None,
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "updated": updated })))
}

#[derive(Deserialize)]
pub struct VoucherStatusReq {
    pub status: String,
    pub disconnect_active: Option<bool>,
}

pub async fn set_voucher_status(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<VoucherStatusReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !matches!(req.status.as_str(), "active" | "disabled" | "unused") {
        return Err(ApiError::bad_request("حالة غير مسموحة"));
    }
    require_roles(&admin, &["admin", "operator"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::SetVoucherStatus {
            voucher_id: id,
            status: req.status.clone(),
            reply,
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("الكرت غير موجود"));
    }

    if req.status == "disabled" && req.disconnect_active.unwrap_or(true) {
        let now = chrono::Utc::now().timestamp();
        let cfg = state.settings_snapshot();
        let stat_date = date_str_in_tz(now, &cfg.timezone);
        let sessions = state.get_voucher_live_sessions(id);
        for s in sessions {
            if let Some(nas) = state.nas_by_id.get(&s.nas_id).map(|r| r.value().clone()) {
                let _ = coa::send_disconnect(
                    &nas,
                    &s.username,
                    &s.acct_session_id,
                    s.framed_ip.as_deref(),
                    s.calling_station_id.as_deref(),
                )
                .await;
            }
            state.remove_active_session(&s.acct_session_id, s.nas_id);
            state
                .recently_stopped
                .insert((s.acct_session_id.clone(), s.nas_id), now);
            let _ = state
                .db
                .send_write(|reply| DbWriteCmd::StopSession {
                    cmd: StopSessionCmd {
                        acct_session_id: s.acct_session_id,
                        nas_id: s.nas_id,
                        nas_ip: s.nas_ip,
                        username: s.username,
                        voucher_id: s.voucher_id,
                        sector_id: s.sector_id,
                        framed_ip: s.framed_ip,
                        calling_station_id: s.calling_station_id,
                        called_station_id: s.called_station_id,
                        nas_port_id: s.nas_port_id,
                        started_at: s.started_at,
                        stopped_at: now,
                        duration_sec: s.session_time_sec,
                        bytes_in: s.bytes_in,
                        bytes_out: s.bytes_out,
                        terminate_cause: "Admin-Reset".to_string(),
                        stat_date: stat_date.clone(),
                    },
                    reply,
                })
                .await;
        }
    }

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "set_voucher_status",
            Some(&id.to_string()),
            Some(serde_json::json!({ "status": req.status }).to_string()),
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn unlock_voucher_mac(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::UnlockVoucherMac {
            voucher_id: id,
            reply,
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("الكرت غير موجود"));
    }
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "unlock_voucher_mac",
            Some(&id.to_string()),
            None,
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---- Live Sessions & CoA/PoD ----

pub async fn list_active_sessions(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ActiveSession>>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let mut sessions: Vec<ActiveSession> = state
        .active_sessions
        .iter()
        .filter(|e| scope.is_none() || e.value().reseller_id == scope)
        .map(|e| e.value().clone())
        .collect();
    sessions.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    Ok(Json(sessions))
}

#[derive(Deserialize)]
pub struct CleanupStaleReq {
    pub older_than_minutes: Option<i64>,
    pub nas_ip: Option<String>,
    pub force_all: Option<bool>,
}

pub async fn cleanup_stale_sessions_api(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CleanupStaleReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let force_all = req.force_all.unwrap_or(false);
    let threshold_sec = req
        .older_than_minutes
        .unwrap_or(cfg.stale_session_minutes)
        .max(1)
        * 60;
    let nas_filter = req
        .nas_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let target_keys: Vec<(String, i64)> = state
        .active_sessions
        .iter()
        .filter(|e| {
            let s = e.value();
            if let Some(ref nf) = nas_filter {
                if s.nas_ip != *nf {
                    return false;
                }
            }
            force_all || now - s.last_interim_at >= threshold_sec
        })
        .map(|e| e.key().clone())
        .collect();

    if target_keys.is_empty() {
        return Ok(Json(serde_json::json!({ "ok": true, "cleaned": 0 })));
    }

    let mut to_close = Vec::with_capacity(target_keys.len());
    for (sid, nid) in target_keys {
        if let Some(s) = state.remove_active_session(&sid, nid) {
            state.recently_stopped.insert((sid, nid), now);
            to_close.push(s);
        }
    }

    let stat_date = date_str_in_tz(now, &cfg.timezone);
    let cleaned = state
        .db
        .send_write(move |reply| DbWriteCmd::CleanupCustomStaleSessions {
            sessions: to_close,
            now,
            stat_date,
            reply,
        })
        .await?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "cleanup_stale_sessions",
            None,
            Some(
                serde_json::json!({
                    "cleaned": cleaned,
                    "force_all": force_all,
                    "nas_ip": nas_filter
                })
                .to_string(),
            ),
        )
        .await;

    Ok(Json(serde_json::json!({ "ok": true, "cleaned": cleaned })))
}

#[derive(Deserialize)]
pub struct DisconnectSessionReq {
    pub acct_session_id: String,
    pub nas_id: i64,
}

pub async fn disconnect_session(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<DisconnectSessionReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let sess = state
        .active_sessions
        .get(&(req.acct_session_id.clone(), req.nas_id))
        .map(|r| r.value().clone())
        .ok_or_else(|| ApiError::not_found("الجلسة غير موجودة في الذاكرة الحية"))?;

    let nas = state
        .nas_by_id
        .get(&req.nas_id)
        .map(|r| r.value().clone())
        .ok_or_else(|| ApiError::not_found("الراوتر غير موجود"))?;

    let outcome = coa::send_disconnect(
        &nas,
        &sess.username,
        &sess.acct_session_id,
        sess.framed_ip.as_deref(),
        sess.calling_station_id.as_deref(),
    )
    .await?;

    let (coa_status, coa_msg) = match &outcome {
        CoaOutcome::Ack => ("ack", "تم فصل المشترك بنجاح (Disconnect-ACK)".to_string()),
        CoaOutcome::Nak(m) => (
            "nak",
            format!("رفض الراوتر أمر الفصل (Disconnect-NAK): {}", m.as_deref().unwrap_or("")),
        ),
        CoaOutcome::Timeout => (
            "timeout",
            "لم يرد الراوتر على منفذ CoA 3799؛ تم إغلاق الجلسة محلياً".to_string(),
        ),
    };

    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    state.remove_active_session(&sess.acct_session_id, sess.nas_id);
    state
        .recently_stopped
        .insert((sess.acct_session_id.clone(), sess.nas_id), now);

    let _ = state
        .db
        .send_write(|reply| DbWriteCmd::StopSession {
            cmd: StopSessionCmd {
                acct_session_id: sess.acct_session_id,
                nas_id: sess.nas_id,
                nas_ip: sess.nas_ip,
                username: sess.username.clone(),
                voucher_id: sess.voucher_id,
                sector_id: sess.sector_id,
                framed_ip: sess.framed_ip,
                calling_station_id: sess.calling_station_id,
                called_station_id: sess.called_station_id,
                nas_port_id: sess.nas_port_id,
                started_at: sess.started_at,
                stopped_at: now,
                duration_sec: sess.session_time_sec,
                bytes_in: sess.bytes_in,
                bytes_out: sess.bytes_out,
                terminate_cause: "Admin-Reset".to_string(),
                stat_date: date_str_in_tz(now, &cfg.timezone),
            },
            reply,
        })
        .await;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "disconnect_session",
            Some(&sess.username),
            Some(serde_json::json!({ "coa_status": coa_status }).to_string()),
        )
        .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "coa_status": coa_status,
        "message": coa_msg
    })))
}

// ---- Auth Logs & Settings & MikroTik Script ----

#[derive(Deserialize)]
pub struct AuthLogQuery {
    pub limit: Option<i64>,
}

pub async fn list_auth_logs(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuthLogQuery>,
) -> Result<Json<Vec<crate::models::AuthLogView>>, ApiError> {
    Ok(Json(state.db.list_auth_logs(q.limit.unwrap_or(100)).await?))
}

pub async fn get_settings(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let s = state.settings_snapshot();
    let mut val = serde_json::to_value(&s).map_err(|e| ApiError::internal(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("telegram_has_token".to_string(), serde_json::json!(!s.telegram_bot_token.is_empty()));
        let masked = if s.telegram_bot_token.chars().count() > 8 {
            let tail: String = s.telegram_bot_token.chars().rev().take(4).collect::<String>().chars().rev().collect();
            format!("****{tail}")
        } else if !s.telegram_bot_token.is_empty() {
            "****".to_string()
        } else {
            String::new()
        };
        obj.insert("telegram_bot_token_masked".to_string(), serde_json::json!(masked));
    }
    Ok(Json(val))
}

pub async fn update_settings(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(payload): Json<HashMap<String, serde_json::Value>>,
) -> Result<Json<crate::models::SystemSettings>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let allowed_keys = [
        "brute_force_enabled",
        "brute_force_max_attempts",
        "brute_force_window_sec",
        "brute_force_block_sec",
        "stale_session_minutes",
        "auto_cleanup_enabled",
        "sector_tracking_enabled",
        "default_currency",
        "timezone",
        "trim_username",
        "case_insensitive_username",
        "time_guard_enabled",
        "flush_interval_sec",
        "ui_theme",
        "ui_numerals",
        "auto_archive_consumed_batches",
        "smart_alerts_enabled",
        "smart_drop_percent",
        "smart_growth_percent",
        "smart_top_devices_limit",
        "smart_compare_days",
        "smart_notify_type",
        "smart_alert_persistent",
        "smart_snooze_minutes",
        "toast_max_items",
        "telegram_enabled",
        "telegram_bot_token",
        "telegram_chat_id",
        "telegram_backup_daily",
        "telegram_outage_alert",
        "telegram_smart_alert",
        "telegram_api_base",
        "mass_outage_min_sessions",
        "acct_interim_interval",
        "auto_maintenance_enabled",
        "auto_maintenance_hour",
        "auto_purge_expired_days",
        "auto_purge_logs_days",
        "public_check_enabled",
        "telegram_daily_report_enabled",
        "telegram_daily_report_time",
        "telegram_backup_include_assets",
        "telegram_report_all_sectors",
        "telegram_report_include_pos",
        "instant_default_charset",
        "instant_default_len",
        "instant_default_pw_mode",
        "instant_default_pw_len",
        "instant_default_template",
    ];

    let mut pairs = Vec::new();
    for (k, v) in payload {
        if !allowed_keys.contains(&k.as_str()) {
            continue;
        }
        if k == "telegram_bot_token" {
            if let serde_json::Value::String(s) = v {
                let trimmed = s.trim();
                if trimmed == "__CLEAR__" {
                    pairs.push((k, String::new()));
                } else if !trimmed.is_empty() && !trimmed.starts_with("****") {
                    pairs.push((k, trimmed.to_string()));
                }
            }
            continue;
        }
        let val_str = match v {
            serde_json::Value::Bool(b) => if b { "1" } else { "0" }.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s.trim().to_string(),
            _ => continue,
        };
        pairs.push((k, val_str));
    }

    state
        .db
        .send_write(|reply| DbWriteCmd::UpdateSettings {
            settings: pairs.clone(),
            reply,
        })
        .await?;

    let boot = state.db.load_boot_data().await?;
    *state.settings.write().unwrap() = boot.settings.clone();

    state
        .db
        .audit(Some(admin.0.admin_id), "update_settings", None, None)
        .await;
    Ok(Json(boot.settings))
}

#[derive(Deserialize)]
pub struct ScriptQuery {
    pub nas_id: Option<i64>,
    pub server_ip: Option<String>,
    pub ros_version: Option<String>,
}

#[derive(Serialize)]
pub struct MikrotikScriptResponse {
    pub ros_version: String,
    pub script: String,
}

pub async fn mikrotik_script(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<ScriptQuery>,
) -> Result<Json<MikrotikScriptResponse>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let nas = q
        .nas_id
        .and_then(|id| state.nas_by_id.get(&id).map(|r| r.value().clone()));
    let secret = nas
        .as_ref()
        .map(|n| n.secret.clone())
        .unwrap_or_else(|| "CHANGE_ME_SECRET".to_string());
    let coa_port = nas.as_ref().map(|n| n.coa_port).unwrap_or(3799);
    let ros = q
        .ros_version
        .or_else(|| nas.as_ref().map(|n| n.ros_version.clone()))
        .unwrap_or_else(|| "v7".to_string());
    let req_msg_auth = nas.as_ref().map(|n| n.require_msg_auth).unwrap_or(ros == "v7");
    let server_ip = q
        .server_ip
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "172.16.255.10".to_string());

    let auth_port = state
        .config
        .radius_auth_listen
        .rsplit(':')
        .next()
        .unwrap_or("1812");
    let acct_port = state
        .config
        .radius_acct_listen
        .rsplit(':')
        .next()
        .unwrap_or("1813");

    let script = if ros.starts_with("v6") {
        format!(
            "# === القناص RADIUS — إعداد RouterOS v6 ===\n\
/radius add service=hotspot address={server_ip} secret=\"{secret}\" authentication-port={auth_port} accounting-port={acct_port} timeout=1500ms comment=\"qanas-radius\"\n\
/radius incoming set accept=yes port={coa_port}\n\
/ip hotspot profile set [find] use-radius=yes accounting=yes interim-update=00:02:00 radius-default-domain=\"\"\n\
# مهم جداً: اجعل shared-users غير مقيد في المايكروتيك ليتولى الراديوس التحكم بالعدد وطرد الأقدم بدقة\n\
/ip hotspot user profile set [find] shared-users=unlimited\n\
# تفعيل خادم الوقت NTP السلكي لربط جهاز KT-9200 لاحقاً عبر الكيبل:\n\
/system ntp server set enabled=yes manycast=no broadcast=no multicast=no\n"
        )
    } else {
        let msg_auth_flag = if req_msg_auth {
            " require-message-auth=yes"
        } else {
            ""
        };
        format!(
            "# === القناص RADIUS — إعداد RouterOS v7 ===\n\
/radius add service=hotspot address={server_ip} secret=\"{secret}\" authentication-port={auth_port} accounting-port={acct_port} timeout=1500ms{msg_auth_flag} comment=\"qanas-radius\"\n\
/radius incoming set accept=yes port={coa_port}\n\
/ip hotspot profile set [find] use-radius=yes accounting=yes interim-update=00:02:00\n\
# مهم جداً: اجعل shared-users غير مقيد في المايكروتيك ليتولى الراديوس التحكم بالعدد وطرد الأقدم بدقة\n\
/ip hotspot user profile set [find] shared-users=unlimited\n\
# تفعيل خادم الوقت NTP السلكي لربط جهاز KT-9200 لاحقاً عبر الكيبل:\n\
/system ntp server set enabled=yes manycast=no\n"
        )
    };

    Ok(Json(MikrotikScriptResponse {
        ros_version: ros,
        script,
    }))
}

// ---- Stage 2: Single Voucher CRUD & Advanced Extension ----

#[derive(Deserialize)]
pub struct CreateSingleVoucherReq {
    pub username: String,
    pub password: Option<String>,
    pub profile_id: i64,
    pub lock_mac_override: Option<i64>,
    pub expires_at: Option<i64>,
    pub download_limit_bytes: Option<i64>,
    pub upload_limit_bytes: Option<i64>,
    pub framed_ip_address: Option<String>,
    pub framed_pool: Option<String>,
    pub allowed_nas_id: Option<i64>,
}

pub async fn create_single_voucher(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSingleVoucherReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let username = req.username.trim().to_string();
    if username.is_empty() || username.len() > 64 {
        return Err(ApiError::bad_request("اسم الكرت مطلوب (بحد أقصى 64 حرفاً)"));
    }
    let profile = state
        .profiles_by_id
        .get(&req.profile_id)
        .map(|r| r.value().clone())
        .ok_or_else(|| ApiError::not_found("الباقة غير موجودة"))?;

    let now = chrono::Utc::now().timestamp();
    let expires_at = req.expires_at.or_else(|| {
        if profile.validity_mode == "created" && profile.validity_sec > 0 {
            Some(now + profile.validity_sec)
        } else {
            None
        }
    });
    let password = req.password.filter(|s| !s.trim().is_empty());
    let username_norm = username.to_lowercase();
    let framed_ip = req.framed_ip_address.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(ref ip) = framed_ip {
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(ApiError::bad_request("عنوان Framed-IP-Address غير صالح (IPv4 مطلوب)"));
        }
    }

    let id = state
        .db
        .send_write(|reply| DbWriteCmd::CreateSingleVoucher {
            username: username.clone(),
            username_norm,
            password,
            profile_id: req.profile_id,
            lock_mac_override: req.lock_mac_override,
            expires_at,
            download_limit_bytes: req.download_limit_bytes.unwrap_or(0).max(0),
            upload_limit_bytes: req.upload_limit_bytes.unwrap_or(0).max(0),
            framed_ip_address: framed_ip,
            framed_pool: req.framed_pool.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            allowed_nas_id: req.allowed_nas_id.filter(|&v| v > 0),
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر إنشاء الكرت (قد يكون الاسم مكرراً أو محذوفاً مسبقاً): {e}")))?;

    state
        .db
        .audit(Some(admin.0.admin_id), "create_single_voucher", Some(&username), None)
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "id": id, "username": username })))
}

#[derive(Deserialize)]
pub struct UpdateVoucherReq {
    pub password: Option<String>,
    pub profile_id: i64,
    pub lock_mac_override: Option<i64>,
    pub download_limit_bytes: Option<i64>,
    pub upload_limit_bytes: Option<i64>,
    pub framed_ip_address: Option<String>,
    pub framed_pool: Option<String>,
    pub allowed_nas_id: Option<i64>,
}

pub async fn update_voucher(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateVoucherReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    if !state.profiles_by_id.contains_key(&req.profile_id) {
        return Err(ApiError::not_found("الباقة غير موجودة"));
    }
    let framed_ip = req.framed_ip_address.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(ref ip) = framed_ip {
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(ApiError::bad_request("عنوان Framed-IP-Address غير صالح (IPv4 مطلوب)"));
        }
    }
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateVoucherDetails {
            voucher_id: id,
            password: req.password.filter(|s| !s.trim().is_empty()),
            profile_id: req.profile_id,
            lock_mac_override: req.lock_mac_override,
            download_limit_bytes: req.download_limit_bytes.unwrap_or(0).max(0),
            upload_limit_bytes: req.upload_limit_bytes.unwrap_or(0).max(0),
            framed_ip_address: framed_ip,
            framed_pool: req.framed_pool.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            allowed_nas_id: req.allowed_nas_id.filter(|&v| v > 0),
            reply,
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("الكرت غير موجود"));
    }
    state
        .db
        .audit(Some(admin.0.admin_id), "update_voucher", Some(&id.to_string()), None)
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
pub struct ResetVoucherReq {
    #[serde(default)]
    pub clear_mac: bool,
}

pub async fn reset_voucher_counters(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    body: Option<Json<ResetVoucherReq>>,
) -> Result<Json<ResetVoucherResponse>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let clear_mac = body.map(|b| b.clear_mac).unwrap_or(false);
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let stat_date = date_str_in_tz(now, &cfg.timezone);

    let live_sessions = state.get_voucher_live_sessions(id);
    let mut coa_results = Vec::new();
    for s in live_sessions {
        if let Some(nas) = state.nas_by_id.get(&s.nas_id).map(|r| r.value().clone()) {
            match coa::send_disconnect(
                &nas,
                &s.username,
                &s.acct_session_id,
                s.framed_ip.as_deref(),
                s.calling_station_id.as_deref(),
            )
            .await
            {
                Ok(CoaOutcome::Ack) => coa_results.push(CoaResultItem {
                    acct_session_id: s.acct_session_id.clone(),
                    nas_ip: nas.ip_address.clone(),
                    outcome: "ack".to_string(),
                    message: "تم فصل الجلسة الحية لتصفير العدادات (Disconnect-ACK)".to_string(),
                }),
                Ok(CoaOutcome::Nak(m)) => coa_results.push(CoaResultItem {
                    acct_session_id: s.acct_session_id.clone(),
                    nas_ip: nas.ip_address.clone(),
                    outcome: "nak".to_string(),
                    message: format!("Disconnect-NAK: {}", m.unwrap_or_default()),
                }),
                Ok(CoaOutcome::Timeout) => coa_results.push(CoaResultItem {
                    acct_session_id: s.acct_session_id.clone(),
                    nas_ip: nas.ip_address.clone(),
                    outcome: "timeout".to_string(),
                    message: "مهلة انتظار CoA انتهت؛ تم التصفير محلياً".to_string(),
                }),
                Err(e) => coa_results.push(CoaResultItem {
                    acct_session_id: s.acct_session_id.clone(),
                    nas_ip: nas.ip_address.clone(),
                    outcome: "error".to_string(),
                    message: e.to_string(),
                }),
            }
        }
        state.remove_active_session(&s.acct_session_id, s.nas_id);
        state
            .recently_stopped
            .insert((s.acct_session_id.clone(), s.nas_id), now);
        let _ = state
            .db
            .send_write(|reply| DbWriteCmd::StopSession {
                cmd: StopSessionCmd {
                    acct_session_id: s.acct_session_id,
                    nas_id: s.nas_id,
                    nas_ip: s.nas_ip,
                    username: s.username,
                    voucher_id: s.voucher_id,
                    sector_id: s.sector_id,
                    framed_ip: s.framed_ip,
                    calling_station_id: s.calling_station_id,
                    called_station_id: s.called_station_id,
                    nas_port_id: s.nas_port_id,
                    started_at: s.started_at,
                    stopped_at: now,
                    duration_sec: s.session_time_sec,
                    bytes_in: s.bytes_in,
                    bytes_out: s.bytes_out,
                    terminate_cause: "Admin-Reset".to_string(),
                    stat_date: stat_date.clone(),
                },
                reply,
            })
            .await;
    }

    let (username, status) = state
        .db
        .send_write(|reply| DbWriteCmd::ResetVoucherCounters {
            voucher_id: id,
            clear_mac,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "reset_voucher_counters",
            Some(&username),
            Some(serde_json::json!({ "voucher_id": id, "clear_mac": clear_mac }).to_string()),
        )
        .await;

    Ok(Json(ResetVoucherResponse {
        voucher_id: id,
        username,
        status,
        coa_results,
    }))
}

pub async fn list_queued_profiles(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<Vec<QueuedProfileItem>>, ApiError> {
    let _ = admin;
    Ok(Json(state.db.list_queued_profiles(id).await?))
}

#[derive(Deserialize)]
pub struct AddQueuedProfileReq {
    pub profile_id: i64,
    pub sort_order: Option<i64>,
}

pub async fn add_queued_profile(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<AddQueuedProfileReq>,
) -> Result<Json<QueuedProfileItem>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let now = chrono::Utc::now().timestamp();
    let item = state
        .db
        .send_write(|reply| DbWriteCmd::AddQueuedProfile {
            voucher_id: id,
            profile_id: req.profile_id,
            sort_order: req.sort_order,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "add_queued_profile",
            Some(&id.to_string()),
            Some(serde_json::json!({ "profile_id": req.profile_id }).to_string()),
        )
        .await;
    Ok(Json(item))
}

pub async fn delete_queued_profile(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::DeleteQueuedProfile {
            voucher_id: id,
            item_id,
            reply,
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("الباقة المنتظرة غير موجودة"));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn delete_voucher(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if !state.get_voucher_live_sessions(id).is_empty() {
        return Err(ApiError::bad_request("لا يمكن حذف كرت متصل حالياً؛ افصل الجلسة أولاً"));
    }
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::DeleteSingleVoucher { voucher_id: id, reply })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !ok {
        return Err(ApiError::not_found("الكرت غير موجود"));
    }
    state
        .db
        .audit(Some(admin.0.admin_id), "delete_voucher", Some(&id.to_string()), None)
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct ExtendVoucherReq {
    pub add_uptime_sec: Option<i64>,
    pub add_quota_bytes: Option<i64>,
    pub add_validity_sec: Option<i64>,
    pub new_expires_at: Option<i64>,
    pub reactivate: Option<bool>,
}

pub async fn extend_voucher(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<ExtendVoucherReq>,
) -> Result<Json<crate::models::ExtendedVoucherInfo>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let add_uptime = req.add_uptime_sec.unwrap_or(0).max(0);
    let add_quota = req.add_quota_bytes.unwrap_or(0).max(0);
    let add_validity = req.add_validity_sec.unwrap_or(0).max(0);
    let reactivate = req.reactivate.unwrap_or(true);
    let now = chrono::Utc::now().timestamp();

    let mut info = state
        .db
        .send_write(|reply| DbWriteCmd::ExtendVoucher {
            voucher_id: id,
            add_uptime_sec: add_uptime,
            add_quota_bytes: add_quota,
            add_validity_sec: add_validity,
            new_expires_at: req.new_expires_at,
            reactivate,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    // Propagate updated limits to any live active sessions in DashMap & compute live usage sum
    let mut live_sessions: Vec<ActiveSession> = Vec::new();
    let mut live_uptime_sum = 0i64;
    let mut live_bytes_sum = 0i64;
    if let Some(keys) = state.voucher_sessions.get(&id).map(|v| v.clone()) {
        for key in keys {
            if let Some(mut sess) = state.active_sessions.get_mut(&key) {
                sess.uptime_limit_sec = info.uptime_limit_sec;
                sess.quota_limit_bytes = info.quota_limit_bytes;
                sess.expires_at = info.expires_at;
                live_uptime_sum = live_uptime_sum.saturating_add(sess.session_time_sec.max(0));
                live_bytes_sum = live_bytes_sum.saturating_add(sess.bytes_in.max(0)).saturating_add(sess.bytes_out.max(0));
                live_sessions.push(sess.clone());
            }
        }
    }

    if let Some(rem) = info.remaining_uptime_sec {
        info.remaining_uptime_sec = Some((rem - live_uptime_sum).max(0));
    }
    if let Some(rem_q) = info.remaining_quota_bytes {
        info.remaining_quota_bytes = Some((rem_q - live_bytes_sum).max(0));
    }

    // Compute accurate CoA Session-Timeout & Mikrotik-Total-Limit for active sessions
    let rem_validity = info.expires_at.map(|e| (e - now).max(1));
    let mut coa_timeout = match (info.remaining_uptime_sec, rem_validity) {
        (Some(u), Some(v)) => Some(u.max(1).min(v)),
        (Some(u), None) => Some(u.max(1)),
        (None, Some(v)) => Some(v),
        (None, None) => None,
    };
    if let Some(first_sess) = live_sessions.first() {
        if let Some(prof) = state.profiles_by_id.get(&first_sess.profile_id) {
            let cfg = state.settings_snapshot();
            if let Some(w_rem) = crate::time_guard::remaining_window_sec(
                prof.allowed_hours_json.as_deref(),
                prof.time_window_enabled,
                now,
                &cfg.timezone,
            ) {
                if w_rem > 0 {
                    coa_timeout = Some(coa_timeout.map_or(w_rem, |t| t.min(w_rem)));
                }
            }
        }
    }
    let coa_timeout_u32 = coa_timeout.map(|v| v.max(1).min(u32::MAX as i64) as u32);
    let coa_quota_u64 = info.remaining_quota_bytes.map(|b| b.max(1) as u64);

    // Dispatch actual CoA-Request (Code 43) to each MikroTik NAS holding an active session
    for sess in &live_sessions {
        let Some(nas) = state.nas_by_id.get(&sess.nas_id).map(|n| n.value().clone()) else {
            info.coa_results.push(CoaResultItem {
                acct_session_id: sess.acct_session_id.clone(),
                nas_ip: sess.nas_ip.clone(),
                outcome: "error".to_string(),
                message: "تعذر العثور على إعدادات الراوتر (NAS) لإرسال CoA".to_string(),
            });
            continue;
        };

        let rem_dl = if sess.download_limit_bytes > 0 {
            Some(
                (sess.download_limit_bytes - sess.base_bytes_out.saturating_add(sess.bytes_out))
                    .max(1) as u64,
            )
        } else {
            None
        };
        let rem_ul = if sess.upload_limit_bytes > 0 {
            Some(
                (sess.upload_limit_bytes - sess.base_bytes_in.saturating_add(sess.bytes_in))
                    .max(1) as u64,
            )
        } else {
            None
        };

        match coa::send_coa_update_limits(
            &nas,
            &sess.username,
            &sess.acct_session_id,
            sess.framed_ip.as_deref(),
            coa_timeout_u32,
            coa_quota_u64,
            rem_dl,
            rem_ul,
        )
        .await
        {
            Ok(CoaOutcome::Ack) => info.coa_results.push(CoaResultItem {
                acct_session_id: sess.acct_session_id.clone(),
                nas_ip: nas.ip_address.clone(),
                outcome: "ack".to_string(),
                message: format!("تم تحديث الجلسة الحية على {} بنجاح (CoA-ACK)", nas.name),
            }),
            Ok(CoaOutcome::Nak(msg)) => info.coa_results.push(CoaResultItem {
                acct_session_id: sess.acct_session_id.clone(),
                nas_ip: nas.ip_address.clone(),
                outcome: "nak".to_string(),
                message: format!(
                    "رفض الراوتر تحديث CoA (CoA-NAK){}",
                    msg.map(|m| format!(": {m}")).unwrap_or_default()
                ),
            }),
            Ok(CoaOutcome::Timeout) => info.coa_results.push(CoaResultItem {
                acct_session_id: sess.acct_session_id.clone(),
                nas_ip: nas.ip_address.clone(),
                outcome: "timeout".to_string(),
                message: format!("لم يرد الراوتر {} على منفذ CoA ({})", nas.ip_address, nas.coa_port),
            }),
            Err(e) => info.coa_results.push(CoaResultItem {
                acct_session_id: sess.acct_session_id.clone(),
                nas_ip: nas.ip_address.clone(),
                outcome: "error".to_string(),
                message: format!("خطأ إرسال CoA: {e}"),
            }),
        }
    }

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "extend_voucher",
            Some(&id.to_string()),
            Some(
                serde_json::json!({
                    "add_uptime_sec": add_uptime,
                    "add_quota_bytes": add_quota,
                    "add_validity_sec": add_validity,
                    "status": info.status,
                    "coa_count": info.coa_results.len()
                })
                .to_string(),
            ),
        )
        .await;

    Ok(Json(info))
}

pub async fn disconnect_voucher_sessions(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let keys = state
        .voucher_sessions
        .get(&id)
        .map(|v| v.clone())
        .unwrap_or_default();
    if keys.is_empty() {
        return Ok(Json(serde_json::json!({
            "ok": true,
            "disconnected": 0,
            "message": "لا توجد جلسات متصلة حالياً لهذا الكرت"
        })));
    }

    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let mut disconnected = 0usize;
    let mut results = Vec::new();

    for (sid, nid) in keys {
        let Some(sess) = state.remove_active_session(&sid, nid) else { continue };
        state.recently_stopped.insert((sid.clone(), nid), now);

        let coa_status = if let Some(nas) = state.nas_by_id.get(&nid).map(|n| n.value().clone()) {
            match coa::send_disconnect(
                &nas,
                &sess.username,
                &sess.acct_session_id,
                sess.framed_ip.as_deref(),
                sess.calling_station_id.as_deref(),
            )
            .await
            {
                Ok(CoaOutcome::Ack) => "ack".to_string(),
                Ok(CoaOutcome::Nak(_)) => "nak".to_string(),
                _ => "timeout".to_string(),
            }
        } else {
            "local_only".to_string()
        };

        let _ = state
            .db
            .send_write(|reply| DbWriteCmd::StopSession {
                cmd: StopSessionCmd {
                    acct_session_id: sess.acct_session_id.clone(),
                    nas_id: sess.nas_id,
                    nas_ip: sess.nas_ip.clone(),
                    username: sess.username.clone(),
                    voucher_id: sess.voucher_id,
                    sector_id: sess.sector_id,
                    framed_ip: sess.framed_ip.clone(),
                    calling_station_id: sess.calling_station_id.clone(),
                    called_station_id: sess.called_station_id.clone(),
                    nas_port_id: sess.nas_port_id.clone(),
                    started_at: sess.started_at,
                    stopped_at: now,
                    duration_sec: sess.session_time_sec,
                    bytes_in: sess.bytes_in,
                    bytes_out: sess.bytes_out,
                    terminate_cause: "Admin-Reset".to_string(),
                    stat_date: date_str_in_tz(now, &cfg.timezone),
                },
                reply,
            })
            .await;

        disconnected += 1;
        results.push(serde_json::json!({
            "acct_session_id": sid,
            "nas_ip": sess.nas_ip,
            "coa_status": coa_status
        }));
    }

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "disconnect_voucher_sessions",
            Some(&id.to_string()),
            Some(serde_json::json!({ "disconnected": disconnected }).to_string()),
        )
        .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "disconnected": disconnected,
        "results": results
    })))
}

// ---- Stage 2: Card Templates & Assets ----

#[derive(Deserialize)]
pub struct TemplateReq {
    pub name: String,
    pub template_type: String,
    pub config_json: serde_json::Value,
}

pub async fn list_templates(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<CardTemplate>>, ApiError> {
    Ok(Json(state.db.list_templates().await?))
}

pub async fn create_template(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<TemplateReq>,
) -> Result<Json<CardTemplate>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم القالب مطلوب"));
    }
    if !matches!(
        req.template_type.as_str(),
        "a4_scratch" | "a4_table" | "a4_grid" | "a4_image_overlay" | "thermal_58" | "thermal_80"
    ) {
        return Err(ApiError::bad_request("نوع القالب غير صالح"));
    }
    let now = chrono::Utc::now().timestamp();
    let cfg_str = serde_json::to_string(&req.config_json).unwrap_or_else(|_| "{}".to_string());

    let tpl = state
        .db
        .send_write(|reply| DbWriteCmd::CreateTemplate {
            name: name.clone(),
            template_type: req.template_type,
            config_json: cfg_str,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر حفظ القالب: {e}")))?;

    state
        .db
        .audit(Some(admin.0.admin_id), "create_template", Some(&tpl.name), None)
        .await;
    Ok(Json(tpl))
}

pub async fn update_template(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<TemplateReq>,
) -> Result<Json<CardTemplate>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم القالب مطلوب"));
    }
    let now = chrono::Utc::now().timestamp();
    let cfg_str = serde_json::to_string(&req.config_json).unwrap_or_else(|_| "{}".to_string());
    let tpl = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateTemplate {
            id,
            name,
            template_type: req.template_type,
            config_json: cfg_str,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر تحديث القالب: {e}")))?;

    state
        .db
        .audit(Some(admin.0.admin_id), "update_template", Some(&tpl.name), None)
        .await;
    Ok(Json(tpl))
}

pub async fn delete_template(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::DeleteTemplate { id, reply })
        .await?;
    if !ok {
        return Err(ApiError::not_found("القالب غير موجود"));
    }
    state
        .db
        .audit(Some(admin.0.admin_id), "delete_template", Some(&id.to_string()), None)
        .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn upload_template_image(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path((mut id, side)): Path<(i64, String)>,
    body: Bytes,
) -> Result<Json<CardTemplate>, ApiError> {
    if side != "front" && side != "back" && side != "logo" {
        return Err(ApiError::bad_request("الجهة يجب أن تكون front أو back أو logo"));
    }
    require_roles(&admin, &["admin"])?;
    if body.is_empty() || body.len() > 8 * 1024 * 1024 {
        return Err(ApiError::bad_request("حجم الصورة يجب أن يكون أقل من 8 ميجابايت"));
    }

    let ext = detect_image_ext(&body)
        .ok_or_else(|| ApiError::bad_request("صيغة الصورة غير مدعومة (استخدم PNG أو JPEG أو WEBP)"))?;

    let now = chrono::Utc::now().timestamp();
    if id <= 0 {
        let draft_name = format!("قالب مخصص {}", security::generate_code(4, CodeCharset::UpperAlnum));
        let draft_cfg = serde_json::json!({
            "card_width_mm": 64,
            "card_height_mm": 40,
            "gap_x_mm": 3,
            "gap_y_mm": 3,
            "margin_top_mm": 8,
            "margin_side_mm": 7,
            "show_border": true,
            "border_width_px": 1,
            "border_color": "#0EA5E9",
            "enable_bg": true,
            "duplex": side == "back",
            "cut_marks": true,
            "show_unit": true,
            "unit_currency": "RY",
            "fields": {
                "username": { "show": true, "x": 54, "y": 46, "size": 14, "color": "#0F1E2E", "font": "mono", "bold": true },
                "password": { "show": true, "x": 54, "y": 64, "size": 10, "color": "#334E68", "font": "mono" },
                "qr": { "show": true, "x": 16, "y": 60, "w_mm": 12, "h_mm": 12 },
                "logo": { "show": side == "logo", "x": 84, "y": 16, "w_mm": 10, "h_mm": 10 }
            }
        })
        .to_string();
        let created = state
            .db
            .send_write(|reply| DbWriteCmd::CreateTemplate {
                name: draft_name,
                template_type: "a4_scratch".to_string(),
                config_json: draft_cfg,
                now,
                reply,
            })
            .await
            .map_err(|e| ApiError::bad_request(format!("تعذر إنشاء مسودة قالب: {e}")))?;
        id = created.id;
    }

    let assets_dir = state.config.data_dir.join("template_assets");
    tokio::fs::create_dir_all(&assets_dir)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let filename = format!("tpl_{id}_{side}_{now}.{ext}");
    let full_path = assets_dir.join(&filename);
    tokio::fs::write(&full_path, &body)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let public_url = format!("/api/templates/assets/{filename}");
    let tpl = state
        .db
        .send_write(|reply| DbWriteCmd::SetTemplateImage {
            id,
            side,
            image_path: Some(public_url),
            now,
            reply,
        })
        .await?;

    state
        .db
        .audit(Some(admin.0.admin_id), "upload_template_image", Some(&filename), None)
        .await;
    Ok(Json(tpl))
}

pub async fn delete_template_image(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path((id, side)): Path<(i64, String)>,
) -> Result<Json<CardTemplate>, ApiError> {
    if side != "front" && side != "back" && side != "logo" {
        return Err(ApiError::bad_request("الجهة يجب أن تكون front أو back أو logo"));
    }
    require_roles(&admin, &["admin"])?;
    let existing = state
        .db
        .get_template(id)
        .await?
        .ok_or_else(|| ApiError::not_found("القالب غير موجود"))?;
    let old_path = match side.as_str() {
        "back" => existing.back_image_path,
        "logo" => existing.logo_image_path,
        _ => existing.front_image_path,
    };
    if let Some(url) = old_path {
        if let Some(fname) = url.strip_prefix("/api/templates/assets/") {
            if !fname.contains("..") && !fname.contains('/') {
                let _ = tokio::fs::remove_file(state.config.data_dir.join("template_assets").join(fname)).await;
            }
        }
    }
    let now = chrono::Utc::now().timestamp();
    let tpl = state
        .db
        .send_write(|reply| DbWriteCmd::SetTemplateImage {
            id,
            side,
            image_path: None,
            now,
            reply,
        })
        .await?;
    state
        .db
        .audit(Some(admin.0.admin_id), "delete_template_image", Some(&id.to_string()), None)
        .await;
    Ok(Json(tpl))
}

pub async fn serve_template_asset(
    State(state): State<Arc<AppState>>,
    Path(filename): Path<String>,
) -> Result<Response, ApiError> {
    if filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
        || !filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ApiError::bad_request("اسم ملف غير صالح"));
    }

    let full_path = state.config.data_dir.join("template_assets").join(&filename);
    let bytes = tokio::fs::read(&full_path)
        .await
        .map_err(|_| ApiError::not_found("الصورة غير موجودة"))?;

    let ctype = if filename.ends_with(".png") {
        "image/png"
    } else if filename.ends_with(".webp") {
        "image/webp"
    } else {
        "image/jpeg"
    };

    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(ctype),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000"),
    );
    Ok(resp)
}

fn detect_image_ext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("jpg")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("webp")
    } else {
        None
    }
}

// ---- Stage 2: Smart Filtered Cleanup ----

pub async fn preview_cleanup(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(filter): Json<CleanupFilter>,
) -> Result<Json<CleanupPreviewResponse>, ApiError> {
    let now = chrono::Utc::now().timestamp();
    let preview = state
        .db
        .preview_voucher_cleanup(filter, now)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(preview))
}

pub async fn execute_cleanup(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(filter): Json<CleanupFilter>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let now = chrono::Utc::now().timestamp();
    let deleted = state
        .db
        .send_write(|reply| DbWriteCmd::CleanupVouchers {
            filter: filter.clone(),
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "cleanup_vouchers",
            Some(&deleted.to_string()),
            Some(serde_json::to_string(&filter).unwrap_or_default()),
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "deleted_vouchers": deleted })))
}

#[derive(Deserialize)]
pub struct CleanupLogsReq {
    pub session_history_days: Option<i64>,
    pub auth_logs_days: Option<i64>,
}

pub async fn cleanup_logs(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CleanupLogsReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let now = chrono::Utc::now().timestamp();
    let hist_days = req.session_history_days.unwrap_or(0).max(0);
    let auth_days = req.auth_logs_days.unwrap_or(0).max(0);
    let (deleted_history, deleted_auth_logs) = state
        .db
        .send_write(|reply| DbWriteCmd::CleanupOldLogs {
            session_history_days: hist_days,
            auth_logs_days: auth_days,
            now,
            reply,
        })
        .await?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "cleanup_logs",
            None,
            Some(
                serde_json::json!({
                    "deleted_history": deleted_history,
                    "deleted_auth_logs": deleted_auth_logs
                })
                .to_string(),
            ),
        )
        .await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "deleted_history": deleted_history,
        "deleted_auth_logs": deleted_auth_logs
    })))
}

// ---- Stage 2: User Manager v6 & v7 Importer (with Dry-Run) ----

pub async fn import_export_scripts(_admin: AuthAdmin) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "v6_script": um_v6::ROUTEROS_V6_EXPORT_SCRIPT,
        "v7_script": um_v7::ROUTEROS_V7_EXPORT_SCRIPT,
    }))
}

#[derive(Deserialize)]
pub struct TextImportReq {
    pub text: String,
    pub default_profile: Option<String>,
    pub dry_run: Option<bool>,
    pub duplicate_policy: Option<String>,
    pub profile_map: Option<HashMap<String, i64>>,
    pub batch_code: Option<String>,
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub lock_mac_on_first_login: Option<bool>,
    pub default_shared_users: Option<i64>,
}

fn build_import_opts(
    reseller_id: Option<i64>,
    template_id: Option<i64>,
    append_batch_id: Option<i64>,
    lock_mac_on_first_login: Option<bool>,
    default_shared_users: Option<i64>,
) -> ImportOptions {
    ImportOptions {
        reseller_id: reseller_id.filter(|&v| v > 0),
        template_id: template_id.filter(|&v| v > 0),
        append_batch_id: append_batch_id.filter(|&v| v > 0),
        lock_mac_override: lock_mac_on_first_login.map(|b| if b { 1 } else { 0 }),
        default_shared_users: default_shared_users.filter(|&v| v > 0),
    }
}

pub async fn import_um_v6(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<TextImportReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let def_prof = req
        .default_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UM6-Imported");

    let bundle = um_v6::parse_um_v6_text_in_tz(&req.text, def_prof, now, &cfg.timezone)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let opts = build_import_opts(
        req.reseller_id,
        req.template_id,
        req.append_batch_id,
        req.lock_mac_on_first_login,
        req.default_shared_users,
    );

    run_import_flow(
        &state,
        admin.0.admin_id,
        "import_um6",
        bundle,
        req.dry_run.unwrap_or(true),
        req.duplicate_policy.as_deref().unwrap_or("skip"),
        req.profile_map.unwrap_or_default(),
        req.batch_code,
        opts,
        now,
    )
    .await
}

pub async fn import_um_v7_csv(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<TextImportReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let now = chrono::Utc::now().timestamp();
    let def_prof = req
        .default_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UM7-Imported");

    let bundle = um_v7::parse_um_v7_csv(&req.text, def_prof, now)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let opts = build_import_opts(
        req.reseller_id,
        req.template_id,
        req.append_batch_id,
        req.lock_mac_on_first_login,
        req.default_shared_users,
    );

    run_import_flow(
        &state,
        admin.0.admin_id,
        "import_um7",
        bundle,
        req.dry_run.unwrap_or(true),
        req.duplicate_policy.as_deref().unwrap_or("skip"),
        req.profile_map.unwrap_or_default(),
        req.batch_code,
        opts,
        now,
    )
    .await
}

#[derive(Deserialize)]
pub struct SqliteImportQuery {
    pub dry_run: Option<bool>,
    pub duplicate_policy: Option<String>,
    pub default_profile: Option<String>,
    pub batch_code: Option<String>,
    pub profile_map_json: Option<String>,
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub lock_mac_on_first_login: Option<bool>,
    pub default_shared_users: Option<i64>,
}

pub async fn import_um_v7_sqlite(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<SqliteImportQuery>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if body.len() < 16 || !body.starts_with(b"SQLite format 3\0") {
        return Err(ApiError::bad_request("الملف المرفوع ليس قاعدة بيانات SQLite 3 صالحة"));
    }

    struct TempFileGuard(std::path::PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let tmp_name = format!(
        ".tmp_um5_{}_{}.sqlite",
        chrono::Utc::now().timestamp(),
        rand::random::<u32>()
    );
    let tmp_path = state.config.data_dir.join(tmp_name);
    tokio::fs::write(&tmp_path, &body)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _guard = TempFileGuard(tmp_path.clone());

    let now = chrono::Utc::now().timestamp();
    let def_prof = q
        .default_profile
        .unwrap_or_else(|| "UM7-Imported".to_string());

    let parse_path = tmp_path.clone();
    let bundle = tokio::task::spawn_blocking(move || um_v7::parse_um_v7_sqlite(&parse_path, &def_prof, now))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let profile_map: HashMap<String, i64> = q
        .profile_map_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let opts = build_import_opts(
        q.reseller_id,
        q.template_id,
        q.append_batch_id,
        q.lock_mac_on_first_login,
        q.default_shared_users,
    );

    run_import_flow(
        &state,
        admin.0.admin_id,
        "import_um7",
        bundle,
        q.dry_run.unwrap_or(true),
        q.duplicate_policy.as_deref().unwrap_or("skip"),
        profile_map,
        q.batch_code,
        opts,
        now,
    )
    .await
}

#[derive(Deserialize)]
pub struct FlexibleInspectQuery {
    pub filename: Option<String>,
    pub sheet_name: Option<String>,
    pub delimiter: Option<String>,
}

pub async fn inspect_flexible_import(
    admin: AuthAdmin,
    Query(q): Query<FlexibleInspectQuery>,
    body: Bytes,
) -> Result<Json<flexible::FlexibleFileInspect>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if body.is_empty() || body.len() > 32 * 1024 * 1024 {
        return Err(ApiError::bad_request("حجم الملف يجب أن يكون بين 1 بايت و 32 ميجابايت"));
    }
    let fname = q.filename.unwrap_or_else(|| "cards.csv".to_string());
    let sheet = q.sheet_name;
    let delim = q.delimiter;
    let raw = body.to_vec();
    let inspect = tokio::task::spawn_blocking(move || {
        flexible::inspect_flexible_file(&raw, &fname, sheet.as_deref(), delim.as_deref())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(inspect))
}

#[derive(Deserialize)]
pub struct FlexibleExecuteQuery {
    pub filename: Option<String>,
    pub mapping_json: String,
    pub default_profile: Option<String>,
    pub dry_run: Option<bool>,
    pub duplicate_policy: Option<String>,
    pub batch_code: Option<String>,
    pub profile_map_json: Option<String>,
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub lock_mac_on_first_login: Option<bool>,
    pub default_shared_users: Option<i64>,
}

pub async fn execute_flexible_import(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<FlexibleExecuteQuery>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if body.is_empty() || body.len() > 32 * 1024 * 1024 {
        return Err(ApiError::bad_request("حجم الملف غير صالح"));
    }
    let mapping: flexible::FlexibleMappingSpec = serde_json::from_str(&q.mapping_json)
        .map_err(|_| ApiError::bad_request("إعدادات ترتيب الأعمدة غير صالحة"))?;
    let fname = q.filename.unwrap_or_else(|| "cards.csv".to_string());
    let def_prof = q
        .default_profile
        .unwrap_or_else(|| "Imported-Excel".to_string());
    let now = chrono::Utc::now().timestamp();
    let raw = body.to_vec();

    let bundle = tokio::task::spawn_blocking(move || {
        flexible::parse_flexible_with_mapping(&raw, &fname, &mapping, &def_prof, now)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let profile_map: HashMap<String, i64> = q
        .profile_map_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let opts = build_import_opts(
        q.reseller_id,
        q.template_id,
        q.append_batch_id,
        q.lock_mac_on_first_login,
        q.default_shared_users,
    );

    run_import_flow(
        &state,
        admin.0.admin_id,
        "import_flexible",
        bundle,
        q.dry_run.unwrap_or(true),
        q.duplicate_policy.as_deref().unwrap_or("skip"),
        profile_map,
        q.batch_code,
        opts,
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_import_flow(
    state: &Arc<AppState>,
    admin_id: i64,
    source: &str,
    bundle: crate::importer::um_v6::ParsedImportBundle,
    dry_run: bool,
    duplicate_policy: &str,
    profile_map: HashMap<String, i64>,
    batch_code_opt: Option<String>,
    options: ImportOptions,
    now: i64,
) -> Result<Json<serde_json::Value>, ApiError> {
    if dry_run {
        let preview: ImportPreviewResponse = state
            .db
            .preview_import(source.to_string(), bundle)
            .await?;
        return Ok(Json(serde_json::json!({ "dry_run": true, "preview": preview })));
    }

    let cfg = state.settings_snapshot();
    let batch_code = batch_code_opt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let d = date_str_in_tz(now, &cfg.timezone).replace('-', "");
            let suf = security::generate_code(4, CodeCharset::UpperAlnum);
            format!("IMP-{d}-{suf}")
        });

    let dup_policy = if duplicate_policy == "update" {
        "update".to_string()
    } else {
        "skip".to_string()
    };

    let (exec_res, created_profiles): (ImportExecuteResponse, Vec<crate::models::Profile>) = state
        .db
        .send_write(|reply| DbWriteCmd::ExecuteImport {
            source: source.to_string(),
            bundle,
            duplicate_policy: dup_policy,
            profile_map,
            batch_code,
            options,
            now,
            reply,
        })
        .await?;

    for p in created_profiles {
        state.profiles_by_id.insert(p.id, p);
    }

    state
        .db
        .audit(
            Some(admin_id),
            "import_vouchers",
            exec_res.batch_code.as_deref(),
            Some(serde_json::to_string(&exec_res).unwrap_or_default()),
        )
        .await;

    Ok(Json(serde_json::json!({ "dry_run": false, "result": exec_res })))
}

// ---- Stage 2 Upgrade: POS (Resellers), Promotions, Maintenance & Backup ----

#[derive(Deserialize)]
pub struct PosReq {
    pub name: String,
    pub pos_code: Option<String>,
    pub pos_type: Option<String>,
    pub phone: Option<String>,
    pub location: Option<String>,
    pub commission_percent: Option<f64>,
    pub commission_mode: Option<String>,
    pub alerts_enabled: Option<bool>,
    pub card_prefix: Option<String>,
    pub card_suffix: Option<String>,
    pub is_active: Option<bool>,
    pub notes: Option<String>,
}

pub async fn list_pos(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PosPoint>>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let mut items = state.db.list_pos().await?;
    if let Some(rid) = scope {
        items.retain(|p| p.id == rid);
    }
    Ok(Json(items))
}

fn build_pos_input(name: String, req: PosReq) -> PosInput {
    PosInput {
        name,
        pos_code: req.pos_code.filter(|s| !s.trim().is_empty()),
        pos_type: req.pos_type.unwrap_or_else(|| "pos".to_string()),
        phone: req.phone.filter(|s| !s.trim().is_empty()),
        location: req.location.filter(|s| !s.trim().is_empty()),
        commission_percent: req.commission_percent.unwrap_or(0.0).max(0.0),
        commission_mode: req.commission_mode.unwrap_or_else(|| "percent".to_string()),
        alerts_enabled: req.alerts_enabled.unwrap_or(true),
        card_prefix: req.card_prefix.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        card_suffix: req.card_suffix.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        is_active: req.is_active.unwrap_or(true),
        notes: req.notes.filter(|s| !s.trim().is_empty()),
    }
}

pub async fn create_pos(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PosReq>,
) -> Result<Json<PosPoint>, ApiError> {
    require_roles(&admin, &["admin", "operator", "accountant"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم نقطة البيع مطلوب"));
    }
    let now = chrono::Utc::now().timestamp();
    let input = build_pos_input(name, req);
    let created = state
        .db
        .send_write(|reply| DbWriteCmd::CreatePos { input, now, reply })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر حفظ نقطة البيع: {e}")))?;
    state.db.audit(Some(admin.0.admin_id), "create_pos", Some(&created.name), None).await;
    Ok(Json(created))
}

pub async fn update_pos(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<PosReq>,
) -> Result<Json<PosPoint>, ApiError> {
    require_roles(&admin, &["admin", "operator", "accountant"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم نقطة البيع مطلوب"));
    }
    let input = build_pos_input(name, req);
    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::UpdatePos { id, input, reply })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر تحديث نقطة البيع: {e}")))?;
    state.db.audit(Some(admin.0.admin_id), "update_pos", Some(&updated.name), None).await;
    Ok(Json(updated))
}

pub async fn delete_pos(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator", "accountant"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::DeletePos { id, reply })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !ok {
        return Err(ApiError::not_found("نقطة البيع غير موجودة"));
    }
    state.db.audit(Some(admin.0.admin_id), "delete_pos", Some(&id.to_string()), None).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct PromotionReq {
    pub name: String,
    pub promo_type: String,
    pub every_n: Option<i64>,
    pub free_count: Option<i64>,
    pub bonus_code_prefix: Option<String>,
    pub bonus_note: Option<String>,
    pub is_active: Option<bool>,
}

pub async fn list_promotions(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<Promotion>>, ApiError> {
    Ok(Json(state.db.list_promotions().await?))
}

pub async fn create_promotion(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PromotionReq>,
) -> Result<Json<Promotion>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم العرض الترويجي مطلوب"));
    }
    if !matches!(req.promo_type.as_str(), "free_every_n" | "random_free" | "bonus_code") {
        return Err(ApiError::bad_request("نوع العرض الترويجي غير صالح"));
    }
    let now = chrono::Utc::now().timestamp();
    let created = state
        .db
        .send_write(|reply| DbWriteCmd::CreatePromotion {
            input: PromotionInput {
                name,
                promo_type: req.promo_type,
                every_n: req.every_n.unwrap_or(0).max(0),
                free_count: req.free_count.unwrap_or(1).max(0),
                bonus_code_prefix: req.bonus_code_prefix.filter(|s| !s.trim().is_empty()),
                bonus_note: req.bonus_note.filter(|s| !s.trim().is_empty()),
                is_active: req.is_active.unwrap_or(true),
            },
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر حفظ العرض: {e}")))?;
    state.db.audit(Some(admin.0.admin_id), "create_promotion", Some(&created.name), None).await;
    Ok(Json(created))
}

pub async fn update_promotion(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<PromotionReq>,
) -> Result<Json<Promotion>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("اسم العرض الترويجي مطلوب"));
    }
    if !matches!(req.promo_type.as_str(), "free_every_n" | "random_free" | "bonus_code") {
        return Err(ApiError::bad_request("نوع العرض الترويجي غير صالح"));
    }
    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::UpdatePromotion {
            id,
            input: PromotionInput {
                name,
                promo_type: req.promo_type,
                every_n: req.every_n.unwrap_or(0).max(0),
                free_count: req.free_count.unwrap_or(1).max(0),
                bonus_code_prefix: req.bonus_code_prefix.filter(|s| !s.trim().is_empty()),
                bonus_note: req.bonus_note.filter(|s| !s.trim().is_empty()),
                is_active: req.is_active.unwrap_or(true),
            },
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر تحديث العرض: {e}")))?;
    state.db.audit(Some(admin.0.admin_id), "update_promotion", Some(&updated.name), None).await;
    Ok(Json(updated))
}

pub async fn delete_promotion(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::DeletePromotion { id, reply })
        .await?;
    if !ok {
        return Err(ApiError::not_found("العرض غير موجود"));
    }
    state.db.audit(Some(admin.0.admin_id), "delete_promotion", Some(&id.to_string()), None).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn maintenance_status(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::models::MaintenanceStatus>, ApiError> {
    let st = state.db.get_maintenance_status(state.config.db_path()).await?;
    Ok(Json(st))
}

pub async fn run_vacuum(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["owner"])?;
    let now = chrono::Utc::now().timestamp();
    state
        .db
        .send_write(|reply| DbWriteCmd::RunVacuum { now, reply })
        .await?;
    {
        let mut w = state.settings.write().unwrap();
        w.last_cleanup_at = now;
    }
    let st = state.db.get_maintenance_status(state.config.db_path()).await?;
    state.db.audit(Some(admin.0.admin_id), "run_vacuum", None, None).await;
    Ok(Json(serde_json::json!({ "ok": true, "status": st })))
}

#[derive(Deserialize, Default)]
pub struct BackupQuery {
    pub include_assets: Option<String>,
}

pub async fn download_backup(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<BackupQuery>,
) -> Result<Response, ApiError> {
    require_roles(&admin, &["admin"])?;
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let date_tag = date_str_in_tz(now, &cfg.timezone).replace('-', "");
    let include_assets = q
        .include_assets
        .as_deref()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let tmp_path = state
        .config
        .data_dir
        .join(format!(".tmp_backup_{now}_{}.db", rand::random::<u32>()));

    let dest = tmp_path.clone();
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBackup {
            dest_path: dest,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::internal(format!("تعذر إنشاء النسخة الاحتياطية: {e}")))?;

    let (bytes, ctype, filename): (Vec<u8>, &'static str, String) = if include_assets {
        let tar_tmp = state
            .config
            .data_dir
            .join(format!(".tmp_backup_{now}_{}.tar.gz", rand::random::<u32>()));
        let assets_dir = state.config.data_dir.join("template_assets");
        let src_db = tmp_path.clone();
        let out_tar = tar_tmp.clone();
        tokio::task::spawn_blocking(move || {
            crate::backup::build_tar_gz_backup(&src_db, &assets_dir, true, &out_tar)
        })
        .await
        .map_err(|e| ApiError::internal(format!("فشل بناء أرشيف النسخة: {e}")))?
        .map_err(|e| ApiError::internal(format!("فشل إنشاء الأرشيف المضغوط: {e}")))?;
        let _ = tokio::fs::remove_file(&tmp_path).await;
        let data = tokio::fs::read(&tar_tmp)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = tokio::fs::remove_file(&tar_tmp).await;
        (
            data,
            "application/gzip",
            format!("qanas-radius-backup-{date_tag}.tar.gz"),
        )
    } else {
        let data = tokio::fs::read(&tmp_path)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = tokio::fs::remove_file(&tmp_path).await;
        (
            data,
            "application/octet-stream",
            format!("qanas-radius-backup-{date_tag}.db"),
        )
    };

    {
        let mut w = state.settings.write().unwrap();
        w.last_backup_at = now;
    }
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "download_backup",
            Some(&filename),
            Some(serde_json::json!({ "include_assets": include_assets }).to_string()),
        )
        .await;

    let byte_len = bytes.len();
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(ctype),
    );
    if let Ok(cl) = HeaderValue::from_str(&byte_len.to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_LENGTH, cl);
    }
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_DISPOSITION, disp);
    }
    Ok(resp)
}

pub async fn run_system_maintenance(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::models::MaintenanceRunReport>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let tz_name = cfg.timezone.clone();
    let exp_days = cfg.auto_purge_expired_days;
    let logs_days = cfg.auto_purge_logs_days;
    let report = state
        .db
        .send_write(|reply| DbWriteCmd::RunMaintenance {
            tz_name,
            purge_expired_days: exp_days,
            purge_logs_days: logs_days,
            now,
            reply,
        })
        .await?;
    {
        let mut w = state.settings.write().unwrap();
        w.last_cleanup_at = report.ran_at;
    }
    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "run_system_maintenance",
            None,
            Some(serde_json::to_string(&report).unwrap_or_default()),
        )
        .await;
    Ok(Json(report))
}

pub async fn list_security_bans(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::BruteForceBanItem>>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let now = chrono::Utc::now().timestamp();
    Ok(Json(state.list_brute_force_bans(now)))
}

pub async fn unban_security_mac(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(mac): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let removed = state.unban_brute_force_mac(&mac);
    state
        .db
        .audit(Some(admin.0.admin_id), "unban_security_mac", Some(&mac), None)
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

pub async fn restore_backup(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    if body.is_empty() {
        return Err(ApiError::bad_request("لم يتم استلام أي ملف للاستعادة"));
    }
    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_bytes = if ct.to_ascii_lowercase().contains("multipart/form-data") {
        let parsed = parse_multipart_payload(ct, &body)
            .ok_or_else(|| ApiError::bad_request("صيغة رفع multipart غير صالحة"))?;
        parsed
            .file_bytes
            .ok_or_else(|| ApiError::bad_request("لم يتم العثور على ملف النسخة الاحتياطية في الطلب"))?
    } else {
        body.to_vec()
    };

    let now = chrono::Utc::now().timestamp();
    let stage_dir = std::env::temp_dir().join(format!(
        "qanas_restore_stage_{now}_{}",
        rand::random::<u32>()
    ));
    let stage_clone = stage_dir.clone();
    let extracted = tokio::task::spawn_blocking(move || {
        crate::backup::extract_and_validate_backup(&raw_bytes, &stage_clone)
    })
    .await
    .map_err(|e| ApiError::internal(format!("فشل معالجة النسخة: {e}")))?
    .map_err(|e| {
        let _ = std::fs::remove_dir_all(&stage_dir);
        ApiError::bad_request(e.to_string())
    })?;

    let safety_filename = format!("pre_restore_{now}.db");
    let safety_path = state.config.data_dir.join("backups").join(&safety_filename);
    let assets_dir = state.config.data_dir.join("template_assets");

    let boot_res = state
        .db
        .hot_restore_database(
            extracted.staged_db_path,
            extracted.staged_assets_dir,
            assets_dir,
            safety_path,
        )
        .await;
    let _ = tokio::fs::remove_dir_all(&stage_dir).await;
    let boot = boot_res.map_err(|e| ApiError::internal(format!("فشلت عملية الاستعادة: {e}")))?;

    // Refresh ALL RAM caches atomically from restored BootData
    state.nas_by_ip.clear();
    state.nas_by_id.clear();
    for nas in boot.nas_clients {
        state.nas_by_ip.insert(nas.ip_address.clone(), nas.clone());
        state.nas_by_id.insert(nas.id, nas);
    }
    state.profiles_by_id.clear();
    for prof in boot.profiles {
        state.profiles_by_id.insert(prof.id, prof);
    }
    *state.sectors.write().unwrap() = boot.sectors;
    *state.settings.write().unwrap() = boot.settings;
    state.active_sessions.clear();
    state.voucher_sessions.clear();
    for sess in boot.active_sessions {
        state.upsert_active_session(sess);
    }
    state.brute_force.clear();
    state.sector_last_touch.clear();

    let cfg = state.settings_snapshot();
    let today = date_str_in_tz(now, &cfg.timezone);
    let counts = state.db.get_dashboard_counts(today).await.ok();
    state
        .db
        .audit(
            None,
            "restore_backup",
            Some(&safety_filename),
            Some(
                serde_json::json!({
                    "format": extracted.format,
                    "assets_count": extracted.assets_count,
                    "by_username": admin.0.username
                })
                .to_string(),
            ),
        )
        .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "format": extracted.format,
        "assets_count": extracted.assets_count,
        "safety_backup": format!("data/backups/{safety_filename}"),
        "total_vouchers": counts.as_ref().map(|c| c.total_vouchers).unwrap_or(0),
        "message": "تمت استعادة النسخة الاحتياطية بنجاح وتحديث الذاكرة فوراً"
    })))
}

// ---- Stage 3: POS Inventory & Settlement, Finance Ledger, 6 Reports, Analytics, RBAC Users, Audit Logs & Telegram ----

#[derive(Deserialize)]
pub struct PosSummaryQuery {
    pub ignore_archived: Option<bool>,
}

pub async fn pos_inventory_summary(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<PosSummaryQuery>,
) -> Result<Json<Vec<crate::models::PosInventorySummary>>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let list = crate::finance::get_pos_inventory_summary(
        state.db.read_pool(),
        scope,
        q.ignore_archived.unwrap_or(false),
    )
    .await?;
    Ok(Json(list))
}

#[derive(Deserialize)]
pub struct PosBreakdownQuery {
    pub group_by: Option<String>,
    pub ignore_archived: Option<bool>,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
}

pub async fn pos_detail_breakdown(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Query(q): Query<PosBreakdownQuery>,
) -> Result<Json<crate::models::PosDetailBreakdown>, ApiError> {
    if let Some(rid) = reseller_scope(&admin)? {
        if rid != id {
            return Err(ApiError::forbidden("صلاحياتك لا تسمح بعرض تفاصيل نقطة أخرى"));
        }
    }
    let cfg = state.settings_snapshot();
    let now = chrono::Utc::now().timestamp();
    let (from_ts, to_ts) = if q.from_date.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
        || q.to_date.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
    {
        let (f, t) = crate::finance::parse_date_bounds(
            q.from_date.as_deref(),
            q.to_date.as_deref(),
            &cfg.timezone,
            now,
            30,
        );
        (Some(f), Some(t))
    } else {
        (None, None)
    };
    let out = crate::finance::get_pos_breakdown(
        state.db.read_pool(),
        id,
        q.group_by.as_deref().unwrap_or("batch"),
        q.ignore_archived.unwrap_or(false),
        from_ts,
        to_ts,
    )
    .await?
    .ok_or_else(|| ApiError::not_found("نقطة البيع غير موجودة"))?;
    Ok(Json(out))
}

pub async fn pos_settlement_preview(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<crate::models::SettlementPreview>, ApiError> {
    if let Some(rid) = reseller_scope(&admin)? {
        if rid != id {
            return Err(ApiError::forbidden("صلاحياتك لا تسمح بعرض تسوية نقطة أخرى"));
        }
    }
    let prev = crate::finance::preview_pos_settlement(state.db.read_pool(), id)
        .await?
        .ok_or_else(|| ApiError::not_found("نقطة البيع غير موجودة"))?;
    Ok(Json(prev))
}

#[derive(Deserialize)]
pub struct SettleReq {
    pub note: Option<String>,
}

pub async fn pos_execute_settlement(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<SettleReq>,
) -> Result<Json<crate::models::SettlementResult>, ApiError> {
    require_roles(&admin, &["owner", "accountant"])?;
    let now = chrono::Utc::now().timestamp();
    let res = state
        .db
        .send_write(|reply| DbWriteCmd::ExecuteSettlement {
            pos_id: id,
            admin_id: admin.0.admin_id,
            note: req.note,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "pos_settlement",
            Some(&id.to_string()),
            Some(serde_json::to_string(&res).unwrap_or_default()),
        )
        .await;
    Ok(Json(res))
}

pub async fn pos_statement(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<crate::models::PosStatementResponse>, ApiError> {
    if let Some(rid) = reseller_scope(&admin)? {
        if rid != id {
            return Err(ApiError::forbidden("صلاحياتك لا تسمح بطباعة كشف نقطة أخرى"));
        }
    }
    let cfg = state.settings_snapshot();
    let now = chrono::Utc::now().timestamp();
    let stmt = crate::finance::build_pos_statement(state.db.read_pool(), id, cfg.default_currency, now)
        .await?
        .ok_or_else(|| ApiError::not_found("نقطة البيع غير موجودة"))?;
    Ok(Json(stmt))
}

#[derive(Deserialize)]
pub struct LedgerQuery {
    pub reseller_id: Option<i64>,
    pub entry_type: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_finance_ledger(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<LedgerQuery>,
) -> Result<Json<Vec<crate::models::FinancialLedgerEntry>>, ApiError> {
    require_roles(&admin, &["owner", "accountant", "reseller"])?;
    let scope = reseller_scope(&admin)?;
    let eff_reseller = scope.or_else(|| q.reseller_id.filter(|&v| v > 0));
    let list = crate::finance::list_ledger_entries(
        state.db.read_pool(),
        eff_reseller,
        q.entry_type,
        q.limit.unwrap_or(150),
    )
    .await?;
    Ok(Json(list))
}

#[derive(Deserialize)]
pub struct CreateLedgerReq {
    pub entry_type: String,
    pub reseller_id: Option<i64>,
    pub batch_id: Option<i64>,
    pub amount: f64,
    pub category: Option<String>,
    pub note: Option<String>,
}

pub async fn create_finance_ledger(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateLedgerReq>,
) -> Result<Json<crate::models::FinancialLedgerEntry>, ApiError> {
    require_roles(&admin, &["owner", "accountant"])?;
    let now = chrono::Utc::now().timestamp();
    let entry = state
        .db
        .send_write(|reply| DbWriteCmd::CreateLedgerEntry {
            entry_type: req.entry_type.trim().to_string(),
            reseller_id: req.reseller_id.filter(|&v| v > 0),
            batch_id: req.batch_id.filter(|&v| v > 0),
            amount: req.amount,
            category: req.category.filter(|s| !s.trim().is_empty()),
            note: req.note.filter(|s| !s.trim().is_empty()),
            admin_id: admin.0.admin_id,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "create_ledger_entry",
            Some(&entry.id.to_string()),
            Some(serde_json::to_string(&entry).unwrap_or_default()),
        )
        .await;
    Ok(Json(entry))
}

#[derive(Deserialize)]
pub struct ReverseLedgerReq {
    pub note: Option<String>,
}

pub async fn reverse_finance_ledger(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<ReverseLedgerReq>,
) -> Result<Json<crate::models::FinancialLedgerEntry>, ApiError> {
    require_roles(&admin, &["owner", "accountant"])?;
    let now = chrono::Utc::now().timestamp();
    let rev = state
        .db
        .send_write(|reply| DbWriteCmd::ReverseLedgerEntry {
            entry_id: id,
            note: req.note,
            admin_id: admin.0.admin_id,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "reverse_ledger_entry",
            Some(&id.to_string()),
            Some(serde_json::to_string(&rev).unwrap_or_default()),
        )
        .await;
    Ok(Json(rev))
}

pub async fn finance_summary(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::models::FinanceSummary>, ApiError> {
    require_roles(&admin, &["owner", "accountant", "reseller"])?;
    let scope = reseller_scope(&admin)?;
    Ok(Json(crate::finance::get_finance_summary(state.db.read_pool(), scope).await?))
}

pub async fn get_report_tab(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(tab): Path<String>,
    Query(mut filter): Query<crate::models::ReportFilter>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["owner", "accountant", "technician", "reseller"])?;
    if let Some(rid) = reseller_scope(&admin)? {
        filter.reseller_id = Some(rid);
    } else {
        filter.reseller_id = filter.reseller_id.filter(|&v| v > 0);
    }
    filter.profile_id = filter.profile_id.filter(|&v| v > 0);

    let cfg = state.settings_snapshot();
    let now = chrono::Utc::now().timestamp();
    let pool = state.db.read_pool();
    match tab.as_str() {
        "sales" => {
            let res = crate::finance::reports::sales_report(pool, &filter, &cfg.timezone, cfg.default_currency, now).await?;
            Ok(Json(serde_json::json!(res)))
        }
        "usage" => {
            let res = crate::finance::reports::usage_report(pool, &filter, &cfg.timezone, now).await?;
            Ok(Json(serde_json::json!({ "rows": res })))
        }
        "batches" => {
            let res = crate::finance::reports::batches_report(pool, &filter, &cfg.timezone, now).await?;
            Ok(Json(serde_json::json!({ "rows": res, "currency": cfg.default_currency })))
        }
        "printing" => {
            let res = crate::finance::reports::printing_report(pool, &filter, &cfg.timezone, now).await?;
            Ok(Json(serde_json::json!({ "rows": res })))
        }
        "ports" => {
            let active_list: Vec<ActiveSession> = state.active_sessions.iter().map(|e| e.value().clone()).collect();
            let res = crate::finance::reports::ports_report(pool, &filter, &cfg.timezone, now, &active_list).await?;
            Ok(Json(serde_json::json!({ "rows": res, "currency": cfg.default_currency })))
        }
        "clients" => {
            let res = crate::finance::reports::clients_report(pool, &filter, &cfg.timezone, now).await?;
            Ok(Json(serde_json::json!({ "rows": res })))
        }
        _ => Err(ApiError::bad_request("تبويب التقرير غير معروف")),
    }
}

#[derive(Deserialize)]
pub struct AnalyticsDashQuery {
    pub period: Option<String>,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
}

pub async fn analytics_dashboard(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AnalyticsDashQuery>,
) -> Result<Json<crate::models::AnalyticsDashboard>, ApiError> {
    let scope = reseller_scope(&admin)?;
    let now = chrono::Utc::now().timestamp();
    let dash = crate::finance::analytics::build_analytics_dashboard(
        &state,
        q.period.as_deref().unwrap_or("30d"),
        q.from_date.as_deref(),
        q.to_date.as_deref(),
        scope,
        now,
    )
    .await?;
    Ok(Json(dash))
}

pub async fn list_analytics_alerts(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::SmartAlertItem>>, ApiError> {
    Ok(Json(crate::finance::analytics::list_smart_alerts(state.db.read_pool(), false).await?))
}

pub async fn scan_analytics_now(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::SmartAlertItem>>, ApiError> {
    require_roles(&admin, &["owner", "accountant", "technician"])?;
    let now = chrono::Utc::now().timestamp();
    let alerts = crate::finance::analytics::scan_smart_alerts(&state, now, true).await?;
    state.db.audit(Some(admin.0.admin_id), "scan_smart_alerts", None, None).await;
    Ok(Json(alerts))
}

pub async fn ack_analytics_alert(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["owner", "accountant", "technician"])?;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::AckSmartAlert { id, is_read: true, reply })
        .await?;
    Ok(Json(serde_json::json!({ "ok": ok })))
}

#[derive(Deserialize)]
pub struct SnoozeAlertReq {
    pub minutes: Option<i64>,
}

pub async fn snooze_analytics_alert(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<SnoozeAlertReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["owner", "accountant", "technician"])?;
    let cfg = state.settings_snapshot();
    let mins = req.minutes.unwrap_or(cfg.smart_snooze_minutes).clamp(5, 10080);
    let until = chrono::Utc::now().timestamp() + mins * 60;
    let ok = state
        .db
        .send_write(|reply| DbWriteCmd::SnoozeSmartAlert {
            id,
            snoozed_until: until,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({ "ok": ok, "snoozed_until": until })))
}

// ---- RBAC Users & Audit Logs ----

pub async fn list_users(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::models::AdminUserView>>, ApiError> {
    require_roles(&admin, &["owner"])?;
    Ok(Json(state.db.list_admin_users().await?))
}

#[derive(Deserialize)]
pub struct CreateUserReq {
    pub username: String,
    pub password: String,
    pub role: String,
    pub reseller_id: Option<i64>,
    pub is_active: Option<bool>,
}

pub async fn create_user(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUserReq>,
) -> Result<Json<crate::models::AdminUserView>, ApiError> {
    require_roles(&admin, &["owner"])?;
    let username = req.username.trim().to_string();
    if username.len() < 3 || req.password.len() < 6 {
        return Err(ApiError::bad_request("اسم المستخدم (3+ أحرف) وكلمة المرور (6+ أحرف) مطلوبة"));
    }
    if !matches!(req.role.as_str(), "owner" | "admin" | "operator" | "accountant" | "technician" | "reseller" | "viewer") {
        return Err(ApiError::bad_request("الدور غير صالح"));
    }
    let reseller_id = req.reseller_id.filter(|&v| v > 0);
    if req.role == "reseller" && reseller_id.is_none() {
        return Err(ApiError::bad_request("حساب البقالة/الموزع يجب ربطه بنقطة بيع"));
    }
    let hash = security::hash_password(&req.password).map_err(|e| ApiError::internal(e.to_string()))?;
    let now = chrono::Utc::now().timestamp();
    let created = state
        .db
        .send_write(|reply| DbWriteCmd::CreateAdminUser {
            username,
            password_hash: hash,
            role: req.role,
            reseller_id,
            is_active: req.is_active.unwrap_or(true),
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(format!("تعذر إنشاء المستخدم: {e}")))?;

    state
        .db
        .audit(Some(admin.0.admin_id), "create_user", Some(&created.username), None)
        .await;
    Ok(Json(created))
}

#[derive(Deserialize)]
pub struct UpdateUserReq {
    pub role: String,
    pub reseller_id: Option<i64>,
    pub is_active: Option<bool>,
    pub password: Option<String>,
}

pub async fn update_user(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateUserReq>,
) -> Result<Json<crate::models::AdminUserView>, ApiError> {
    require_roles(&admin, &["owner"])?;
    if !matches!(req.role.as_str(), "owner" | "admin" | "operator" | "accountant" | "technician" | "reseller" | "viewer") {
        return Err(ApiError::bad_request("الدور غير صالح"));
    }
    if id == admin.0.admin_id && req.is_active == Some(false) {
        return Err(ApiError::bad_request("لا يمكنك تعطيل حسابك الحالي"));
    }
    let reseller_id = req.reseller_id.filter(|&v| v > 0);
    if req.role == "reseller" && reseller_id.is_none() {
        return Err(ApiError::bad_request("حساب البقالة/الموزع يجب ربطه بنقطة بيع"));
    }
    let new_hash = match req.password {
        Some(ref pw) if !pw.trim().is_empty() => {
            if pw.len() < 6 {
                return Err(ApiError::bad_request("كلمة المرور يجب أن تكون 6 أحرف على الأقل"));
            }
            Some(security::hash_password(pw).map_err(|e| ApiError::internal(e.to_string()))?)
        }
        _ => None,
    };
    let updated = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateAdminUser {
            id,
            role: req.role,
            reseller_id,
            is_active: req.is_active.unwrap_or(true),
            new_password_hash: new_hash,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(Some(admin.0.admin_id), "update_user", Some(&updated.username), None)
        .await;
    Ok(Json(updated))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub action: Option<String>,
}

pub async fn list_audit_logs_api(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<crate::models::AuditLogItem>>, ApiError> {
    require_roles(&admin, &["owner", "accountant"])?;
    Ok(Json(state.db.list_audit_logs(q.limit.unwrap_or(150), q.action).await?))
}

// ---- Telegram Endpoints ----

pub async fn telegram_test_message(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["owner", "technician"])?;
    let cfg = state.settings_snapshot();
    crate::finance::telegram::send_message(
        &cfg,
        "✅ رسالة اختبار من نظام القناص RADIUS: البوت متصل ويعمل بنجاح.",
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    state.db.audit(Some(admin.0.admin_id), "telegram_test", None, None).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn telegram_send_backup_now(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let msg = crate::finance::telegram::send_compressed_backup(&state, "نسخة احتياطية فورية من القناص RADIUS")
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    state.db.audit(Some(admin.0.admin_id), "telegram_backup", None, None).await;
    Ok(Json(serde_json::json!({ "ok": true, "message": msg })))
}

pub async fn telegram_send_daily_report_now(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let text = crate::finance::telegram::send_daily_report(&state)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    state
        .db
        .audit(Some(admin.0.admin_id), "telegram_daily_report", None, None)
        .await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "message": "تم إرسال التقرير اليومي إلى Telegram بنجاح",
        "report_text": text
    })))
}

// ---- Stage 3.5: UM v6 sqldb Importer, RouterOS API, Bi-Directional Export, Hotspot Local & Session History ----

struct ParsedMultipart {
    fields: HashMap<String, String>,
    file_bytes: Option<Vec<u8>>,
}

fn find_bytes(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() || haystack.len() - start < needle.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| start + p)
}

fn parse_multipart_payload(content_type: &str, body: &[u8]) -> Option<ParsedMultipart> {
    let boundary_raw = content_type
        .split(';')
        .find_map(|part| {
            let trimmed = part.trim();
            trimmed
                .strip_prefix("boundary=")
                .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        })?
        .trim_matches('"')
        .trim();
    if boundary_raw.is_empty() {
        return None;
    }
    let delim = format!("--{boundary_raw}").into_bytes();
    let mut fields = HashMap::new();
    let mut file_bytes = None;

    let mut pos = find_bytes(body, &delim, 0)?;
    while let Some(part_start_marker) = find_bytes(body, &delim, pos) {
        let after_delim = part_start_marker + delim.len();
        if body[after_delim..].starts_with(b"--") {
            break;
        }
        let header_start = if body[after_delim..].starts_with(b"\r\n") {
            after_delim + 2
        } else if body[after_delim..].starts_with(b"\n") {
            after_delim + 1
        } else {
            after_delim
        };

        let (hdr_end, body_start) = if let Some(off) = find_bytes(body, b"\r\n\r\n", header_start) {
            (off, off + 4)
        } else if let Some(off) = find_bytes(body, b"\n\n", header_start) {
            (off, off + 2)
        } else {
            break;
        };

        let next_delim = find_bytes(body, &delim, body_start).unwrap_or(body.len());
        let mut data_end = next_delim;
        if data_end >= 2 && &body[data_end - 2..data_end] == b"\r\n" {
            data_end -= 2;
        } else if data_end >= 1 && body[data_end - 1] == b'\n' {
            data_end -= 1;
        }

        let headers_str = String::from_utf8_lossy(&body[header_start..hdr_end]);
        let payload = &body[body_start..data_end];
        let mut name = String::new();
        let mut has_filename = false;
        for line in headers_str.lines() {
            if let Some((_, disp)) = line.split_once(':') {
                for seg in disp.split(';') {
                    let st = seg.trim();
                    if let Some(n) = st.strip_prefix("name=") {
                        name = n.trim_matches('"').to_string();
                    } else if st.starts_with("filename=") {
                        has_filename = true;
                    }
                }
            }
        }

        if has_filename
            || name == "file"
            || name == "backup"
            || payload.starts_with(b"SQLite format 3\0")
            || (payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b)
        {
            if file_bytes.is_none()
                || payload.starts_with(b"SQLite format 3\0")
                || (payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b)
            {
                file_bytes = Some(payload.to_vec());
            }
        } else if !name.is_empty() {
            fields.insert(name, String::from_utf8_lossy(payload).trim().to_string());
        }

        pos = next_delim;
        if pos >= body.len() {
            break;
        }
    }

    Some(ParsedMultipart { fields, file_bytes })
}

#[derive(Deserialize, Default)]
pub struct SqldbImportQuery {
    pub dry_run: Option<bool>,
    pub duplicate_policy: Option<String>,
    pub default_profile: Option<String>,
    pub batch_code: Option<String>,
    pub profile_map_json: Option<String>,
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub lock_mac_on_first_login: Option<bool>,
    pub default_shared_users: Option<i64>,
    pub import_sessions: Option<bool>,
}

fn bool_field(map: &HashMap<String, String>, key: &str) -> Option<bool> {
    map.get(key).map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

pub async fn import_um_v6_sqldb(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SqldbImportQuery>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;

    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let (sqlite_bytes, mp_fields) = if ct.to_ascii_lowercase().contains("multipart/form-data") {
        let parsed = parse_multipart_payload(ct, &body)
            .ok_or_else(|| ApiError::bad_request("صيغة رفع multipart غير صالحة"))?;
        let fb = parsed
            .file_bytes
            .ok_or_else(|| ApiError::bad_request("لم يتم العثور على ملف sqldb داخل الطلب"))?;
        (fb, parsed.fields)
    } else {
        (body.to_vec(), HashMap::new())
    };

    if sqlite_bytes.len() < 16 || !sqlite_bytes.starts_with(b"SQLite format 3\0") {
        return Err(ApiError::bad_request("الملف المرفوع ليس قاعدة بيانات SQLite 3 (sqldb) صالحة"));
    }

    struct TempFileGuard(std::path::PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let now = chrono::Utc::now().timestamp();
    let tmp_path = std::env::temp_dir().join(format!(
        "qanas_um6_sqldb_{now}_{}.sqlite",
        rand::random::<u32>()
    ));
    tokio::fs::write(&tmp_path, &sqlite_bytes)
        .await
        .map_err(|e| ApiError::internal(format!("تعذر حفظ الملف المؤقت: {e}")))?;
    let _guard = TempFileGuard(tmp_path.clone());

    let dry_run = bool_field(&mp_fields, "dry_run").or(q.dry_run).unwrap_or(true);
    let import_sessions = bool_field(&mp_fields, "import_sessions")
        .or(q.import_sessions)
        .unwrap_or(false);
    let retire_expired = bool_field(&mp_fields, "retire_expired").unwrap_or(false);
    let duplicate_policy = mp_fields
        .get("duplicate_policy")
        .cloned()
        .or(q.duplicate_policy)
        .unwrap_or_else(|| "skip".to_string());
    let def_prof = mp_fields
        .get("default_profile")
        .cloned()
        .or(q.default_profile)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "UM6-Sqldb".to_string());
    let batch_code_opt = mp_fields
        .get("batch_code")
        .cloned()
        .or(q.batch_code)
        .filter(|s| !s.trim().is_empty());
    let reseller_id = mp_fields
        .get("reseller_id")
        .and_then(|s| s.parse::<i64>().ok())
        .or(q.reseller_id);
    let template_id = mp_fields
        .get("template_id")
        .and_then(|s| s.parse::<i64>().ok())
        .or(q.template_id);
    let append_batch_id = mp_fields
        .get("append_batch_id")
        .and_then(|s| s.parse::<i64>().ok())
        .or(q.append_batch_id);
    let lock_mac = bool_field(&mp_fields, "lock_mac_on_first_login").or(q.lock_mac_on_first_login);
    let default_shared = mp_fields
        .get("default_shared_users")
        .and_then(|s| s.parse::<i64>().ok())
        .or(q.default_shared_users);
    let profile_map: HashMap<String, i64> = mp_fields
        .get("profile_map_json")
        .or(q.profile_map_json.as_ref())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let parse_path = tmp_path.clone();
    let parsed = tokio::task::spawn_blocking(move || {
        um_v6_sqldb::parse_um_v6_sqldb_with_options(&parse_path, &def_prof, import_sessions, retire_expired, now)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let opts = build_import_opts(reseller_id, template_id, append_batch_id, lock_mac, default_shared);
    run_sqldb_import_flow(
        &state,
        admin.0.admin_id,
        "import_um6_sqldb",
        parsed,
        dry_run,
        &duplicate_policy,
        profile_map,
        batch_code_opt,
        opts,
        now,
    )
    .await
}

async fn run_sqldb_import_flow(
    state: &Arc<AppState>,
    admin_id: i64,
    source: &str,
    parsed: um_v6_sqldb::ParsedSqldbBundle,
    dry_run: bool,
    duplicate_policy: &str,
    profile_map: HashMap<String, i64>,
    batch_code_opt: Option<String>,
    opts: ImportOptions,
    now: i64,
) -> Result<Json<serde_json::Value>, ApiError> {
    if dry_run {
        let mut pv = state
            .db
            .preview_import(source.to_string(), parsed.bundle)
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        pv.retired_expired_count = parsed.retired_codes.len();
        if !parsed.retired_codes.is_empty() {
            pv.warnings.push(format!(
                "تم رصد {} كرت منتهي بدون باقة؛ سيتم حفظ أرقامها في سجل الأكواد المحظورة دون إنشاء باقة وهمية.",
                parsed.retired_codes.len()
            ));
        }
        if !parsed.sessions.is_empty() {
            pv.warnings.push(format!(
                "تم رصد {} سجل جلسة تاريخية جاهز للاستيراد عند التنفيذ الفعلي.",
                parsed.sessions.len()
            ));
        }
        let mut val = serde_json::to_value(&pv).map_err(|e| ApiError::internal(e.to_string()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "historical_sessions_count".to_string(),
                serde_json::json!(parsed.sessions.len()),
            );
        }
        return Ok(Json(val));
    }

    let cfg = state.settings_snapshot();
    let d = date_str_in_tz(now, &cfg.timezone).replace('-', "");
    let batch_code = batch_code_opt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("IMP-{d}-{}", security::generate_code(4, CodeCharset::UpperAlnum)));

    let (exec_res, created_profiles, sessions_imported) = state
        .db
        .send_write(|reply| DbWriteCmd::ExecuteSqldbImport {
            source: source.to_string(),
            bundle: parsed.bundle,
            duplicate_policy: duplicate_policy.to_string(),
            profile_map,
            batch_code,
            options: opts,
            profile_extras: parsed.profile_extras,
            voucher_extras: parsed.voucher_extras,
            historical_sessions: parsed.sessions,
            retired_codes: parsed.retired_codes,
            now,
            reply,
        })
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    for p in created_profiles {
        state.profiles_by_id.insert(p.id, p);
    }

    state
        .db
        .audit(
            Some(admin_id),
            "import_sqldb",
            Some(source),
            Some(
                serde_json::json!({
                    "imported_count": exec_res.imported_count,
                    "updated_count": exec_res.updated_count,
                    "skipped_duplicates": exec_res.skipped_duplicates,
                    "sessions_imported": sessions_imported,
                    "batch_code": exec_res.batch_code,
                })
                .to_string(),
            ),
        )
        .await;

    let mut val = serde_json::to_value(&exec_res).map_err(|e| ApiError::internal(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("sessions_imported".to_string(), serde_json::json!(sessions_imported));
    }
    Ok(Json(val))
}

#[derive(Deserialize)]
pub struct FtpSqldbImportReq {
    pub host: String,
    pub ftp_port: Option<u16>,
    pub username: String,
    pub password: String,
    pub remote_path: Option<String>,
    pub dry_run: Option<bool>,
    pub import_sessions: Option<bool>,
    pub retire_expired: Option<bool>,
    pub duplicate_policy: Option<String>,
    pub default_profile: Option<String>,
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub batch_code: Option<String>,
    pub lock_mac_on_first_login: Option<bool>,
    pub default_shared_users: Option<i64>,
    pub profile_map: Option<HashMap<String, i64>>,
}

pub async fn import_um_v6_ftp(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<FtpSqldbImportReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let dl = crate::importer::ftp_pull::pull_sqldb_over_ftp(
        &req.host,
        req.ftp_port.unwrap_or(21),
        &req.username,
        &req.password,
        req.remote_path.as_deref(),
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let resolved_path = dl.resolved_path.clone();
    let file_size_bytes = dl.file_size_bytes;
    let now = chrono::Utc::now().timestamp();
    let def_prof = req
        .default_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UM6-Sqldb")
        .to_string();
    let import_sessions = req.import_sessions.unwrap_or(false);
    let retire_expired = req.retire_expired.unwrap_or(true);
    let parse_path = dl.path.clone();

    let parsed = tokio::task::spawn_blocking(move || {
        um_v6_sqldb::parse_um_v6_sqldb_with_options(
            &parse_path,
            &def_prof,
            import_sessions,
            retire_expired,
            now,
        )
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    drop(dl);

    let opts = build_import_opts(
        req.reseller_id,
        req.template_id,
        req.append_batch_id,
        req.lock_mac_on_first_login,
        req.default_shared_users,
    );
    let Json(mut val) = run_sqldb_import_flow(
        &state,
        admin.0.admin_id,
        "import_um6_ftp",
        parsed,
        req.dry_run.unwrap_or(true),
        req.duplicate_policy.as_deref().unwrap_or("skip"),
        req.profile_map.unwrap_or_default(),
        req.batch_code,
        opts,
        now,
    )
    .await?;

    if let Some(obj) = val.as_object_mut() {
        obj.insert("resolved_path".to_string(), serde_json::json!(resolved_path));
        obj.insert("file_size_bytes".to_string(), serde_json::json!(file_size_bytes));
    }
    Ok(Json(val))
}

#[derive(Deserialize)]
pub struct RouterApiConnReq {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub password: String,
}

pub async fn test_mikrotik_api(
    admin: AuthAdmin,
    Json(req): Json<RouterApiConnReq>,
) -> Result<Json<mikrotik_api::RouterOsSystemInfo>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let mut client = RouterOsApiClient::connect_and_login(
        &req.host,
        req.port.unwrap_or(8728),
        &req.username,
        &req.password,
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let info = client
        .detect_system()
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(info))
}

#[derive(Deserialize)]
pub struct RouterApiImportReq {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub password: String,
    pub source: Option<String>, // "auto" | "um_v6" | "um_v7" | "hotspot"
    pub default_profile: Option<String>,
    pub dry_run: Option<bool>,
    pub duplicate_policy: Option<String>,
    pub batch_code: Option<String>,
    pub profile_map: Option<HashMap<String, i64>>,
    pub reseller_id: Option<i64>,
    pub template_id: Option<i64>,
    pub append_batch_id: Option<i64>,
    pub lock_mac_on_first_login: Option<bool>,
    pub default_shared_users: Option<i64>,
}

pub async fn import_mikrotik_api(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RouterApiImportReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let mut client = RouterOsApiClient::connect_and_login(
        &req.host,
        req.port.unwrap_or(8728),
        &req.username,
        &req.password,
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let cfg = state.settings_snapshot();
    let now = chrono::Utc::now().timestamp();
    let def_prof = req
        .default_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MikroTik-Imported");

    let mode = req.source.as_deref().unwrap_or("auto");
    let effective_mode = if mode == "auto" {
        let sys = client
            .detect_system()
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        if sys.is_v7 { "um_v7" } else { "um_v6" }
    } else {
        mode
    };

    let parsed = match effective_mode {
        "hotspot" => client
            .pull_hotspot(def_prof, now)
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?,
        "um_v7" => client
            .pull_um_v7(def_prof, &cfg.timezone, now)
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?,
        _ => client
            .pull_um_v6(def_prof, &cfg.timezone, now)
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?,
    };

    let src_tag = format!("api_{effective_mode}");
    let opts = build_import_opts(
        req.reseller_id,
        req.template_id,
        req.append_batch_id,
        req.lock_mac_on_first_login,
        req.default_shared_users,
    );

    run_sqldb_import_flow(
        &state,
        admin.0.admin_id,
        &src_tag,
        parsed,
        req.dry_run.unwrap_or(true),
        req.duplicate_policy.as_deref().unwrap_or("skip"),
        req.profile_map.unwrap_or_default(),
        req.batch_code,
        opts,
        now,
    )
    .await
}

pub async fn list_hotspot_profiles_api(
    admin: AuthAdmin,
    Json(req): Json<RouterApiConnReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let mut client = RouterOsApiClient::connect_and_login(
        &req.host,
        req.port.unwrap_or(8728),
        &req.username,
        &req.password,
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let profiles = client
        .list_hotspot_profiles()
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(serde_json::json!({ "profiles": profiles })))
}

#[derive(Deserialize)]
pub struct CreateHotspotBatchReq {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub password: String,
    pub hotspot_profile: String,
    pub quantity: usize,
    pub prefix: Option<String>,
    pub suffix: Option<String>,
    pub username_len: Option<usize>,
    pub username_charset: Option<String>,
    pub password_mode: Option<String>, // "empty" | "same" | "random"
    pub password_len: Option<usize>,
    pub password_charset: Option<String>,
    pub limit_uptime_sec: Option<i64>,
    pub limit_bytes_total: Option<i64>,
    pub price: Option<f64>,
    pub comment: Option<String>,
}

pub async fn create_hotspot_batch(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateHotspotBatchReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    if req.quantity == 0 || req.quantity > 2000 {
        return Err(ApiError::bad_request("عدد كروت الهوتسبوت المحلية يجب أن يكون بين 1 و 2000"));
    }
    let hs_prof = req.hotspot_profile.trim().to_string();
    if hs_prof.is_empty() {
        return Err(ApiError::bad_request("اسم بروفايل الهوتسبوت مطلوب"));
    }

    let uname_len = req.username_len.unwrap_or(6).clamp(4, 24);
    let pw_len = req.password_len.unwrap_or(4).clamp(4, 24);
    let ucharset = CodeCharset::from_str(req.username_charset.as_deref().unwrap_or("digits"));
    let pcharset = CodeCharset::from_str(req.password_charset.as_deref().unwrap_or("digits"));
    let pw_mode = req.password_mode.as_deref().unwrap_or("empty");
    let prefix = req.prefix.as_deref().unwrap_or("");
    let suffix = req.suffix.as_deref().unwrap_or("");
    let limit_up = req.limit_uptime_sec.unwrap_or(0).max(0);
    let limit_bytes = req.limit_bytes_total.unwrap_or(0).max(0);

    let mut seen = HashSet::new();
    let mut specs = Vec::with_capacity(req.quantity);
    for _ in 0..req.quantity {
        for _ in 0..5000 {
            let core = security::generate_code(uname_len, ucharset);
            let u = format!("{prefix}{core}{suffix}");
            if seen.insert(u.to_lowercase()) {
                let pw = match pw_mode {
                    "same" => Some(u.clone()),
                    "random" => Some(security::generate_code(pw_len, pcharset)),
                    _ => None,
                };
                specs.push(HotspotCardCreateSpec {
                    username: u,
                    password: pw,
                    profile: hs_prof.clone(),
                    limit_uptime_sec: limit_up,
                    limit_bytes_total: limit_bytes,
                    comment: req.comment.clone().filter(|s| !s.trim().is_empty()),
                });
                break;
            }
        }
    }

    let mut client = RouterOsApiClient::connect_and_login(
        &req.host,
        req.port.unwrap_or(8728),
        &req.username,
        &req.password,
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let (created, errors) = client
        .push_hotspot_users(&specs)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let d = date_str_in_tz(now, &cfg.timezone).replace('-', "");
    let batch_code = format!("HS-{d}-{}", security::generate_code(4, CodeCharset::UpperAlnum));
    let cards = build_hotspot_print_cards(&specs, &hs_prof, req.price.unwrap_or(0.0), &batch_code, now);

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "hotspot_create_batch",
            Some(&hs_prof),
            Some(serde_json::json!({ "host": req.host, "created": created, "errors": errors.len() }).to_string()),
        )
        .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "created": created,
        "errors": errors,
        "batch_code": batch_code,
        "profile_name": hs_prof,
        "quantity": created,
        "cards": cards,
    })))
}

#[derive(Deserialize)]
pub struct ReverseExportPushReq {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub password: String,
    pub target: String, // "um_v6" | "um_v7" | "hotspot"
    pub include_expired: Option<bool>,
    pub batch_id: Option<i64>,
    pub customer: Option<String>,
}

pub async fn export_mikrotik_push(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ReverseExportPushReq>,
) -> Result<Json<mikrotik_api::ReversePushReport>, ApiError> {
    require_roles(&admin, &["admin"])?;
    let target = ReverseExportTarget::from_str(&req.target)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let now = chrono::Utc::now().timestamp();
    let (profiles, vouchers) = state
        .db
        .list_vouchers_for_export(req.include_expired.unwrap_or(false), req.batch_id, now)
        .await?;

    let mut client = RouterOsApiClient::connect_and_login(
        &req.host,
        req.port.unwrap_or(8728),
        &req.username,
        &req.password,
    )
    .await
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let customer = req
        .customer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin");

    let report = client
        .push_reverse_export(target, &profiles, &vouchers, customer)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    state
        .db
        .audit(
            Some(admin.0.admin_id),
            "reverse_export_push",
            Some(target.as_str()),
            Some(serde_json::json!({ "host": req.host, "vouchers_pushed": report.vouchers_pushed }).to_string()),
        )
        .await;

    Ok(Json(report))
}

#[derive(Deserialize)]
pub struct ReverseExportRscQuery {
    pub target: Option<String>,
    pub include_expired: Option<bool>,
    pub batch_id: Option<i64>,
    pub customer: Option<String>,
}

pub async fn export_mikrotik_rsc(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<ReverseExportRscQuery>,
) -> Result<Response, ApiError> {
    require_roles(&admin, &["admin"])?;
    let target = ReverseExportTarget::from_str(q.target.as_deref().unwrap_or("um_v6"))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let now = chrono::Utc::now().timestamp();
    let (profiles, vouchers) = state
        .db
        .list_vouchers_for_export(q.include_expired.unwrap_or(false), q.batch_id, now)
        .await?;
    let customer = q
        .customer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin");

    let script = generate_reverse_export_rsc(target, &profiles, &vouchers, customer);
    let fname = format!("qanas-reverse-export-{}.rsc", target.as_str());
    let mut resp = (StatusCode::OK, script).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")).unwrap(),
    );
    Ok(resp)
}

// ---- Full Session History Screen & CSV Export ----

#[derive(Deserialize, Default)]
pub struct SessionHistoryQuery {
    pub q: Option<String>,
    pub nas_ip: Option<String>,
    pub nas_port_id: Option<String>,
    pub terminate_cause: Option<String>,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub page: Option<i64>,
    pub limit: Option<i64>,
}

fn parse_date_bound(raw: Option<&str>, end_of_day: bool, tz_name: &str) -> Option<i64> {
    use chrono::{NaiveDate, TimeZone};
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ts) = s.parse::<i64>() {
        return Some(ts);
    }
    let nd = NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    let ndt = if end_of_day {
        nd.and_hms_opt(23, 59, 59)?
    } else {
        nd.and_hms_opt(0, 0, 0)?
    };
    let tz = crate::time_guard::parse_tz(tz_name);
    tz.from_local_datetime(&ndt).earliest().map(|dt| dt.timestamp())
}

pub async fn list_session_history_api(
    _admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<SessionHistoryQuery>,
) -> Result<Json<SessionHistoryResponse>, ApiError> {
    let cfg = state.settings_snapshot();
    let filter = SessionHistoryFilter {
        q: q.q,
        nas_ip: q.nas_ip,
        nas_port_id: q.nas_port_id,
        terminate_cause: q.terminate_cause,
        from_ts: parse_date_bound(q.from_date.as_deref(), false, &cfg.timezone),
        to_ts: parse_date_bound(q.to_date.as_deref(), true, &cfg.timezone),
        page: q.page.unwrap_or(1).max(1),
        limit: q.limit.unwrap_or(50).clamp(1, 200),
    };
    Ok(Json(state.db.list_session_history(filter).await?))
}

pub async fn export_session_history_csv(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<SessionHistoryQuery>,
) -> Result<Response, ApiError> {
    require_roles(&admin, &["admin", "operator", "accountant"])?;
    let cfg = state.settings_snapshot();
    let from_ts = parse_date_bound(q.from_date.as_deref(), false, &cfg.timezone);
    let to_ts = parse_date_bound(q.to_date.as_deref(), true, &cfg.timezone);

    let mut all_rows = Vec::new();
    let mut page = 1i64;
    loop {
        let res = state
            .db
            .list_session_history(SessionHistoryFilter {
                q: q.q.clone(),
                nas_ip: q.nas_ip.clone(),
                nas_port_id: q.nas_port_id.clone(),
                terminate_cause: q.terminate_cause.clone(),
                from_ts,
                to_ts,
                page,
                limit: 200,
            })
            .await?;
        let has_more = page < res.pages && all_rows.len() < 50_000;
        all_rows.extend(res.items);
        if !has_more {
            break;
        }
        page += 1;
    }

    let mut csv = String::from("\u{FEFF}username,acct_session_id,nas_ip,nas_port_id,sector_name,framed_ip,calling_station_id,started_at,stopped_at,duration_sec,upload_bytes_in,download_bytes_out,terminate_cause\n");
    for r in all_rows {
        let esc = |v: &str| format!("\"{}\"", v.replace('"', "\"\""));
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            esc(&r.username),
            esc(r.acct_session_id.as_deref().unwrap_or("")),
            esc(&r.nas_ip),
            esc(r.nas_port_id.as_deref().unwrap_or("")),
            esc(r.sector_name.as_deref().unwrap_or("")),
            esc(r.framed_ip.as_deref().unwrap_or("")),
            esc(r.calling_station_id.as_deref().unwrap_or("")),
            r.started_at,
            r.stopped_at,
            r.duration_sec,
            r.bytes_in,
            r.bytes_out,
            esc(r.terminate_cause.as_deref().unwrap_or("")),
        ));
    }

    let mut resp = (StatusCode::OK, csv).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    resp.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"session_history.csv\""),
    );
    Ok(resp)
}

// ---- Server-Side Pure Rust PDF 1.4 & UTF-8 BOM CSV Exports ----

#[derive(Deserialize)]
pub struct ExportBatchPdfQuery {
    pub template_id: Option<String>,
}

#[derive(Deserialize)]
pub struct PreviewPdfReq {
    pub template_id: Option<String>,
    pub template_type: Option<String>,
    pub config_json: Option<serde_json::Value>,
    pub batch_code: Option<String>,
    pub profile_name: Option<String>,
    pub pos_name: Option<String>,
    pub cards: Vec<crate::models::PrintVoucherCard>,
}

async fn load_template_asset_bytes(
    data_dir: &std::path::Path,
    url_opt: Option<&str>,
) -> Option<Vec<u8>> {
    let url = url_opt?;
    let fname = url.strip_prefix("/api/templates/assets/")?;
    if fname.is_empty() || fname.contains("..") || fname.contains('/') || fname.contains('\\') {
        return None;
    }
    let path = data_dir.join("template_assets").join(fname);
    tokio::fs::read(path).await.ok()
}

fn sanitize_ascii_filename(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "export".to_string()
    } else {
        out
    }
}

pub async fn export_batch_pdf(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Query(q): Query<ExportBatchPdfQuery>,
) -> Result<Response, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let batch = state
        .db
        .get_batch_for_print(id)
        .await?
        .ok_or_else(|| ApiError::not_found("الدفعة غير موجودة"))?;

    let req_tpl_str = q.template_id.as_deref().map(str::trim).unwrap_or("");
    let saved_tpl: Option<CardTemplate> = if req_tpl_str == "__simple__" {
        None
    } else if let Ok(tid) = req_tpl_str.parse::<i64>() {
        if tid > 0 {
            Some(
                state
                    .db
                    .get_template(tid)
                    .await?
                    .ok_or_else(|| ApiError::not_found("القالب المحدد غير موجود"))?,
            )
        } else {
            None
        }
    } else if let Some(btid) = batch.template_id {
        state.db.get_template(btid).await?
    } else {
        let prof_tpl_id = state
            .profiles_by_id
            .iter()
            .find(|p| p.name == batch.profile_name)
            .and_then(|p| p.default_template_id);
        match prof_tpl_id {
            Some(tid) => state.db.get_template(tid).await?,
            None => None,
        }
    };

    let cfg_settings = state.settings_snapshot();
    let pdf_tpl = if let Some(tpl) = saved_tpl {
        let cfg_val: serde_json::Value =
            serde_json::from_str(&tpl.config_json).unwrap_or_else(|_| serde_json::json!({}));
        let front_bytes =
            load_template_asset_bytes(&state.config.data_dir, tpl.front_image_path.as_deref())
                .await;
        let back_bytes =
            load_template_asset_bytes(&state.config.data_dir, tpl.back_image_path.as_deref()).await;
        let logo_bytes =
            load_template_asset_bytes(&state.config.data_dir, tpl.logo_image_path.as_deref()).await;
        crate::pdf_export::PdfTemplateInput {
            template_type: tpl.template_type,
            config_json: cfg_val,
            front_image_bytes: front_bytes,
            back_image_bytes: back_bytes,
            logo_image_bytes: logo_bytes,
            currency: cfg_settings.default_currency,
            data_dir: state.config.data_dir.clone(),
        }
    } else {
        crate::pdf_export::PdfTemplateInput {
            template_type: "simple_data".to_string(),
            config_json: serde_json::json!({
                "card_width_mm": 50,
                "card_height_mm": 14.2,
                "margin_side_mm": 5,
                "margin_top_mm": 6,
                "gap_x_mm": 0,
                "gap_y_mm": 0
            }),
            front_image_bytes: None,
            back_image_bytes: None,
            logo_image_bytes: None,
            currency: cfg_settings.default_currency,
            data_dir: state.config.data_dir.clone(),
        }
    };

    let safe_code = sanitize_ascii_filename(&batch.batch_code);
    let pdf_bytes = tokio::task::spawn_blocking(move || {
        crate::pdf_export::generate_batch_pdf(&batch, &pdf_tpl)
    })
    .await
    .map_err(|e| ApiError::internal(format!("تعذر تشغيل مولد PDF: {e}")))?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let byte_len = pdf_bytes.len();
    let mut resp = (StatusCode::OK, pdf_bytes).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    if let Ok(cl) = HeaderValue::from_str(&byte_len.to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_LENGTH, cl);
    }
    if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"batch_{safe_code}.pdf\"")) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_DISPOSITION, hv);
    }
    Ok(resp)
}

pub async fn export_batch_csv(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    let batch = state
        .db
        .get_batch_for_print(id)
        .await?
        .ok_or_else(|| ApiError::not_found("الدفعة غير موجودة"))?;

    let safe_code = sanitize_ascii_filename(&batch.batch_code);
    let csv_bytes = crate::pdf_export::generate_batch_csv(&batch);

    let byte_len = csv_bytes.len();
    let mut resp = (StatusCode::OK, csv_bytes).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(cl) = HeaderValue::from_str(&byte_len.to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_LENGTH, cl);
    }
    if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"batch_{safe_code}.csv\"")) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_DISPOSITION, hv);
    }
    Ok(resp)
}

pub async fn preview_template_pdf(
    admin: AuthAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PreviewPdfReq>,
) -> Result<Response, ApiError> {
    require_roles(&admin, &["admin", "operator"])?;
    if req.cards.is_empty() || req.cards.len() > 5000 {
        return Err(ApiError::bad_request("عدد كروت المعاينة يجب أن يكون بين 1 و 5000"));
    }

    let req_tpl_str = req.template_id.as_deref().map(str::trim).unwrap_or("");
    let saved_assets = if let Ok(tid) = req_tpl_str.parse::<i64>() {
        if tid > 0 {
            state.db.get_template(tid).await?
        } else {
            None
        }
    } else {
        None
    };

    let (front_bytes, back_bytes, logo_bytes) = if let Some(ref tpl) = saved_assets {
        (
            load_template_asset_bytes(&state.config.data_dir, tpl.front_image_path.as_deref())
                .await,
            load_template_asset_bytes(&state.config.data_dir, tpl.back_image_path.as_deref())
                .await,
            load_template_asset_bytes(&state.config.data_dir, tpl.logo_image_path.as_deref())
                .await,
        )
    } else {
        (None, None, None)
    };

    let cfg_settings = state.settings_snapshot();
    let ttype = req
        .template_type
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| saved_assets.as_ref().map(|t| t.template_type.clone()))
        .unwrap_or_else(|| "a4_scratch".to_string());
    let cfg_json = req.config_json.unwrap_or_else(|| serde_json::json!({}));

    let pdf_tpl = crate::pdf_export::PdfTemplateInput {
        template_type: ttype,
        config_json: cfg_json,
        front_image_bytes: front_bytes,
        back_image_bytes: back_bytes,
        logo_image_bytes: logo_bytes,
        currency: cfg_settings.default_currency,
        data_dir: state.config.data_dir.clone(),
    };

    let now = chrono::Utc::now().timestamp();
    let batch = crate::models::BatchPrintResponse {
        batch_id: 0,
        batch_code: req.batch_code.unwrap_or_else(|| "TEST-A4".to_string()),
        profile_name: req.profile_name.unwrap_or_else(|| "معاينة قالب".to_string()),
        pos_name: req.pos_name,
        note: None,
        unit_price: 0.0,
        quantity: req.cards.len() as i64,
        print_count: 1,
        template_id: None,
        created_at: now,
        cards: req.cards,
    };

    let pdf_bytes = tokio::task::spawn_blocking(move || {
        crate::pdf_export::generate_batch_pdf(&batch, &pdf_tpl)
    })
    .await
    .map_err(|e| ApiError::internal(format!("تعذر تشغيل مولد PDF: {e}")))?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let byte_len = pdf_bytes.len();
    let mut resp = (StatusCode::OK, pdf_bytes).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    if let Ok(cl) = HeaderValue::from_str(&byte_len.to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_LENGTH, cl);
    }
    resp.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"preview_a4.pdf\""),
    );
    Ok(resp)
}
