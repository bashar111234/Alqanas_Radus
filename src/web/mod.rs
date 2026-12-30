pub mod api;

use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;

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
        .route("/api/sectors/{id}", axum::routing::delete(api::delete_sector))
        .route("/api/profiles", get(api::list_profiles).post(api::create_profile))
        .route(
            "/api/profiles/{id}",
            put(api::update_profile).delete(api::delete_profile),
        )
        .route("/api/batches", get(api::list_batches).post(api::create_batch))
        .route("/api/batches/{id}/freeze", post(api::freeze_batch))
        .route("/api/batches/{id}/print", get(api::print_batch))
        .route("/api/vouchers", get(api::list_vouchers))
        .route("/api/vouchers/single", post(api::create_single_voucher))
        .route("/api/vouchers/cleanup/preview", post(api::preview_cleanup))
        .route("/api/vouchers/cleanup", post(api::execute_cleanup))
        .route(
            "/api/vouchers/{id}",
            put(api::update_voucher).delete(api::delete_voucher),
        )
        .route("/api/vouchers/{id}/extend", post(api::extend_voucher))
        .route("/api/vouchers/{id}/status", post(api::set_voucher_status))
        .route("/api/vouchers/{id}/unlock-mac", post(api::unlock_voucher_mac))
        .route("/api/templates", get(api::list_templates).post(api::create_template))
        .route(
            "/api/templates/{id}",
            put(api::update_template).delete(api::delete_template),
        )
        .route(
            "/api/templates/{id}/image/{side}",
            post(api::upload_template_image).layer(DefaultBodyLimit::max(10 * 1024 * 1024)),
        )
        .route("/api/templates/assets/{filename}", get(api::serve_template_asset))
        .route("/api/cleanup/logs", post(api::cleanup_logs))
        .route("/api/import/scripts", get(api::import_export_scripts))
        .route("/api/import/v6", post(api::import_um_v6))
        .route("/api/import/v7/csv", post(api::import_um_v7_csv))
        .route(
            "/api/import/v7/sqlite",
            post(api::import_um_v7_sqlite).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/api/sessions", get(api::list_active_sessions))
        .route("/api/sessions/disconnect", post(api::disconnect_session))
        .route("/api/auth-logs", get(api::list_auth_logs))
        .route("/api/mikrotik-script", get(api::mikrotik_script))
        .route("/api/settings", get(api::get_settings).put(api::update_settings))
        .layer(CompressionLayer::new())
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
    resp
}

async fn serve_index(State(state): State<Arc<AppState>>) -> Response {
    serve_asset(&state, "index.html", "text/html; charset=utf-8", EMBED_INDEX).await
}

async fn serve_check(State(state): State<Arc<AppState>>) -> Response {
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
