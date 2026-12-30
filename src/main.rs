use anyhow::{Context, Result};
use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd};
use qanas_radius::radius;
use qanas_radius::security;
use qanas_radius::state::AppState;
use qanas_radius::web;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = AppConfig::load()?;
    let session_secret =
        security::load_or_create_session_secret(&cfg.data_dir, cfg.session_secret.as_deref())?;

    let db = DbHandle::open(cfg.db_path(), cfg.read_pool_size).await?;

    // Seed initial owner account only if admin_users table is empty
    let now = chrono::Utc::now().timestamp();
    let admin_hash = security::hash_password(&cfg.default_admin_password)?;
    let admin_user = cfg.default_admin_user.clone();
    db.send_write(|reply| DbWriteCmd::SeedAdminIfEmpty {
        username: admin_user,
        password_hash: admin_hash,
        now,
        reply,
    })
    .await?;

    db.send_write(|reply| DbWriteCmd::SeedDefaultTemplatesIfEmpty { now, reply })
        .await?;

    let boot = db.load_boot_data().await?;
    let active_restored = boot.active_sessions.len();
    let state = AppState::new(cfg.clone(), db, session_secret, boot);
    info!(
        nas_count = state.nas_by_id.len(),
        profiles_count = state.profiles_by_id.len(),
        active_restored,
        "Loaded runtime state into memory"
    );

    let (auth_sock, acct_sock) =
        radius::bind_radius_sockets(&cfg.radius_auth_listen, &cfg.radius_acct_listen).await?;
    let http_listener = TcpListener::bind(&cfg.http_listen)
        .await
        .with_context(|| format!("Failed to bind HTTP dashboard at {}", cfg.http_listen))?;
    info!(http = %cfg.http_listen, "Web dashboard listening");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let watchdog_handle = tokio::spawn(radius::watchdog::run_watchdog(
        state.clone(),
        shutdown_rx.clone(),
    ));
    let radius_handle = tokio::spawn(radius::serve_radius(
        state.clone(),
        auth_sock,
        acct_sock,
        shutdown_rx.clone(),
    ));

    let router = web::build_router(state.clone());
    let server = axum::serve(http_listener, router).with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    if let Err(e) = server.await {
        warn!(error = %e, "HTTP server exited with error");
    }

    let _ = tokio::join!(watchdog_handle, radius_handle);
    state.db.shutdown().await?;
    info!("qanas-radius shut down cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("Shutdown signal received");
}
