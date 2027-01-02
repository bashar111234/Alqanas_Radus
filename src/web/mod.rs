pub mod api;

use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use std::sync::Arc;
use tower_http::compression::predicate::{DefaultPredicate, Predicate};
use tower_http::compression::CompressionLayer;

#[derive(Clone, Default)]
struct DownloadAwareCompressPredicate(DefaultPredicate);

impl Predicate for DownloadAwareCompressPredicate {
    fn should_compress<B: axum::body::HttpBody>(&self, response: &axum::http::Response<B>) -> bool {
        let headers = response.headers();
        if let Some(cd) = headers.get(axum::http::header::CONTENT_DISPOSITION).and_then(|v| v.to_str().ok()) {
            if cd.to_ascii_lowercase().starts_with("attachment") {
                return false;
            }
        }
        if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
            let ct_low = ct.to_ascii_lowercase();
            if ct_low.starts_with("application/pdf")
                || ct_low.starts_with("text/csv")
                || ct_low.starts_with("application/gzip")
                || ct_low.starts_with("application/octet-stream")
            {
                return false;
            }
        }
        self.0.should_compress(response)
    }
}

const EMBED_INDEX: &str = include_str!("../../web/index.html");
const EMBED_CHECK: &str = include_str!("../../web/check.html");
const EMBED_STYLES: &str = include_str!("../../web/styles.css");
const EMBED_APP_JS: &str = include_str!("../../web/app.js");
const EMBED_QRCODE_JS: &str = include_str!("../../web/qrcode.js");

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Static pages (WEB_DIR first, compiled include_str! fallback)
        .route("/", get(serve_index))
        .route("/check", get(serve_check))
        .route("/styles.css", get(serve_styles))
        .route("/app.js", get(serve_app_js))
        .route("/qrcode.js", get(serve_qrcode_js))
        // Auth & public voucher check
        .route("/api/auth/login", post(api::login))
        .route("/api/auth/logout", post(api::logout))
        .route("/api/auth/me", get(api::me))
        .route("/api/public/check", get(api::public_check))
        // Protected admin APIs
        .route("/api/dashboard", get(api::dashboard))
        .route("/api/nas", get(api::list_nas).post(api::create_nas))
        .route(
            "/api/nas/{id}",
            put(api::update_nas).delete(api::delete_nas),
        )
        .route("/api/sectors", get(api::list_sectors).post(api::create_sector))
        .route(
            "/api/sectors/{id}",
            put(api::update_sector).delete(api::delete_sector),
        )
        .route("/api/profiles", get(api::list_profiles).post(api::create_profile))
        .route(
            "/api/profiles/{id}",
            put(api::update_profile).delete(api::delete_profile),
        )
        .route("/api/batches", get(api::list_batches).post(api::create_batch))
        .route("/api/batches/print-logs", get(api::list_print_logs))
        .route("/api/batches/{id}/freeze", post(api::freeze_batch))
        .route("/api/batches/{id}/archive", post(api::archive_batch))
        .route("/api/batches/{id}/print", get(api::print_batch))
        .route("/api/batches/{id}/export-pdf", get(api::export_batch_pdf))
        .route("/api/batches/{id}/export-csv", get(api::export_batch_csv))
        .route("/api/batches/{id}/print-log", post(api::record_batch_print))
        .route("/api/pos", get(api::list_pos).post(api::create_pos))
        .route("/api/pos/summary", get(api::pos_inventory_summary))
        .route("/api/pos/{id}/breakdown", get(api::pos_detail_breakdown))
        .route("/api/pos/{id}/settlement/preview", get(api::pos_settlement_preview))
        .route("/api/pos/{id}/settle", post(api::pos_execute_settlement))
        .route("/api/pos/{id}/statement", get(api::pos_statement))
        .route(
            "/api/pos/{id}",
            put(api::update_pos).delete(api::delete_pos),
        )
        .route("/api/finance/summary", get(api::finance_summary))
        .route(
            "/api/finance/ledger",
            get(api::list_finance_ledger).post(api::create_finance_ledger),
        )
        .route("/api/finance/ledger/{id}/reverse", post(api::reverse_finance_ledger))
        .route("/api/reports/{tab}", get(api::get_report_tab))
        .route("/api/analytics/dashboard", get(api::analytics_dashboard))
        .route("/api/analytics/alerts", get(api::list_analytics_alerts))
        .route("/api/analytics/scan-now", post(api::scan_analytics_now))
        .route("/api/analytics/alerts/{id}/ack", post(api::ack_analytics_alert))
        .route("/api/analytics/alerts/{id}/snooze", post(api::snooze_analytics_alert))
        .route("/api/users", get(api::list_users).post(api::create_user))
        .route("/api/users/{id}", put(api::update_user))
        .route("/api/audit-logs", get(api::list_audit_logs_api))
        .route("/api/telegram/test", post(api::telegram_test_message))
        .route("/api/telegram/send-backup", post(api::telegram_send_backup_now))
        .route("/api/telegram/send-daily-report", post(api::telegram_send_daily_report_now))
        .route("/api/promotions", get(api::list_promotions).post(api::create_promotion))
        .route(
            "/api/promotions/{id}",
            put(api::update_promotion).delete(api::delete_promotion),
        )
        .route("/api/vouchers", get(api::list_vouchers))
        .route("/api/vouchers/quick-search", get(api::quick_search_vouchers))
        .route("/api/vouchers/instant", post(api::create_instant_vouchers))
        .route("/api/vouchers/single", post(api::create_single_voucher))
        .route("/api/vouchers/bulk-delete", post(api::bulk_delete_vouchers))
        .route("/api/vouchers/bulk-archive", post(api::bulk_archive_vouchers))
        .route("/api/vouchers/cleanup/preview", post(api::preview_cleanup))
        .route("/api/vouchers/cleanup", post(api::execute_cleanup))
        .route(
            "/api/vouchers/{id}",
            put(api::update_voucher).delete(api::delete_voucher),
        )
        .route("/api/vouchers/{id}/details", get(api::get_voucher_details))
        .route("/api/vouchers/{id}/extend", post(api::extend_voucher))
        .route("/api/vouchers/{id}/reset-counters", post(api::reset_voucher_counters))
        .route(
            "/api/vouchers/{id}/queued-profiles",
            get(api::list_queued_profiles).post(api::add_queued_profile),
        )
        .route(
            "/api/vouchers/{id}/queued-profiles/{item_id}",
            axum::routing::delete(api::delete_queued_profile),
        )
        .route("/api/vouchers/{id}/disconnect", post(api::disconnect_voucher_sessions))
        .route("/api/vouchers/{id}/status", post(api::set_voucher_status))
        .route("/api/vouchers/{id}/unlock-mac", post(api::unlock_voucher_mac))
        .route("/api/templates", get(api::list_templates).post(api::create_template))
        .route("/api/templates/preview-pdf", post(api::preview_template_pdf))
        .route(
            "/api/templates/{id}",
            put(api::update_template).delete(api::delete_template),
        )
        .route(
            "/api/templates/{id}/image/{side}",
            post(api::upload_template_image)
                .delete(api::delete_template_image)
                .layer(DefaultBodyLimit::max(10 * 1024 * 1024)),
        )
        .route("/api/templates/assets/{filename}", get(api::serve_template_asset))
        .route("/api/cleanup/logs", post(api::cleanup_logs))
        .route("/api/maintenance/status", get(api::maintenance_status))
        .route("/api/maintenance/vacuum", post(api::run_vacuum))
        .route("/api/maintenance/backup", get(api::download_backup))
        .route("/api/system/maintenance/run", post(api::run_system_maintenance))
        .route("/api/system/backup", get(api::download_backup))
        .route(
            "/api/system/restore-backup",
            post(api::restore_backup).layer(DefaultBodyLimit::max(100 * 1024 * 1024)),
        )
        .route("/api/security/bans", get(api::list_security_bans))
        .route(
            "/api/security/bans/{mac}",
            axum::routing::delete(api::unban_security_mac),
        )
        .route("/api/import/scripts", get(api::import_export_scripts))
        .route(
            "/api/import/v6",
            post(api::import_um_v6).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/import/v6/sqldb",
            post(api::import_um_v6_sqldb).layer(DefaultBodyLimit::max(256 * 1024 * 1024)),
        )
        .route("/api/import/v6/ftp", post(api::import_um_v6_ftp))
        .route(
            "/api/import/v7/csv",
            post(api::import_um_v7_csv).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/import/v7/sqlite",
            post(api::import_um_v7_sqlite).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/api/mikrotik/api/test", post(api::test_mikrotik_api))
        .route("/api/import/mikrotik/api", post(api::import_mikrotik_api))
        .route("/api/hotspot/profiles", post(api::list_hotspot_profiles_api))
        .route("/api/hotspot/users/batch", post(api::create_hotspot_batch))
        .route("/api/export/mikrotik/push", post(api::export_mikrotik_push))
        .route("/api/export/mikrotik/rsc", get(api::export_mikrotik_rsc))
        .route(
            "/api/import/flexible/inspect",
            post(api::inspect_flexible_import).layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route(
            "/api/import/flexible",
            post(api::execute_flexible_import).layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/api/sessions", get(api::list_active_sessions))
        .route("/api/sessions/cleanup-stale", post(api::cleanup_stale_sessions_api))
        .route("/api/sessions/history", get(api::list_session_history_api))
        .route("/api/sessions/history/export", get(api::export_session_history_csv))
        .route("/api/sessions/disconnect", post(api::disconnect_session))
        .route("/api/auth-logs", get(api::list_auth_logs))
        .route("/api/mikrotik-script", get(api::mikrotik_script))
        .route("/api/settings", get(api::get_settings).put(api::update_settings))
        .layer(CompressionLayer::new().compress_when(DownloadAwareCompressPredicate::default()))
        .with_state(state)
}

async fn serve_asset(
    state: &AppState,
    filename: &str,
    content_type: &'static str,
    fallback: &'static str,
) -> Response {
    let path = state.config.web_dir.join(filename);
    let body = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(_) => fallback.as_bytes().to_vec(),
    };
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

async fn serve_index(State(state): State<Arc<AppState>>) -> Response {
    serve_asset(&state, "index.html", "text/html; charset=utf-8", EMBED_INDEX).await
}

async fn serve_check(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Response {
    let cfg = state.settings_snapshot();
    if !cfg.public_check_enabled && !api::has_valid_admin_session(&state, &headers) {
        let html = r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>صفحة الاستعلام مغلقة</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0f1c;color:#e6eefc;font-family:system-ui,Tahoma,sans-serif;padding:20px}.box{max-width:420px;background:rgba(20,30,48,.9);border:1px solid rgba(255,255,255,.12);border-radius:16px;padding:28px;text-align:center}a{display:inline-block;margin-top:14px;padding:10px 20px;border-radius:10px;background:#0ea5e9;color:#fff;text-decoration:none;font-weight:700}</style></head><body><div class="box"><h2>صفحة الاستعلام العامة مغلقة</h2><p>قامت إدارة الشبكة بتعطيل الاستعلام العام حالياً. يمكن للمشرفين استخدام هذه الصفحة بعد تسجيل الدخول.</p><a href="/">تسجيل الدخول للوحة</a></div></body></html>"#;
        let mut resp = (StatusCode::FORBIDDEN, html).into_response();
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        return resp;
    }
    serve_asset(&state, "check.html", "text/html; charset=utf-8", EMBED_CHECK).await
}

async fn serve_styles(State(state): State<Arc<AppState>>) -> Response {
    serve_asset(&state, "styles.css", "text/css; charset=utf-8", EMBED_STYLES).await
}

async fn serve_app_js(State(state): State<Arc<AppState>>) -> Response {
    serve_asset(
        &state,
        "app.js",
        "application/javascript; charset=utf-8",
        EMBED_APP_JS,
    )
    .await
}

async fn serve_qrcode_js(State(state): State<Arc<AppState>>) -> Response {
    serve_asset(
        &state,
        "qrcode.js",
        "application/javascript; charset=utf-8",
        EMBED_QRCODE_JS,
    )
    .await
}
