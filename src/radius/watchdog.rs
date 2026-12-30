use crate::db::DbWriteCmd;
use crate::models::ActiveSession;
use crate::state::AppState;
use crate::time_guard::{date_str_in_tz, is_time_sane};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

/// Run periodic Batch Flusher, Stale Session Watchdog, and optional auto-cleanup.
pub async fn run_watchdog(state: Arc<AppState>, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
    let mut last_flush = chrono::Utc::now().timestamp();
    let mut last_stale_check = last_flush;
    let mut last_auto_cleanup = last_flush;
    let mut last_auto_archive = last_flush;

    loop {
        let interval = Duration::from_secs(5);
        tokio::select! {
            _ = tokio::time::sleep(interval) => {},
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Watchdog received shutdown signal; flushing state");
                    flush_all_on_shutdown(&state).await;
                    break;
                }
            }
        }

        let now = chrono::Utc::now().timestamp();
        let cfg = state.settings_snapshot();
        let flush_sec = cfg.flush_interval_sec.max(5) as i64;

        if now - last_flush >= flush_sec {
            last_flush = now;
            if let Err(e) = flush_batch(&state, now, 60).await {
                warn!(error = %e, "Periodic batch flush error");
            }
            state.housekeep(now);
        }

        if now - last_stale_check >= 60 {
            last_stale_check = now;
            if let Err(e) = cleanup_stale_sessions(&state, now).await {
                warn!(error = %e, "Stale session cleanup error");
            }
        }

        if cfg.auto_cleanup_enabled && now - last_auto_cleanup >= 21_600 {
            last_auto_cleanup = now;
            let _ = state
                .db
                .send_write(|reply| DbWriteCmd::CleanupOldLogs {
                    session_history_days: 90,
                    auth_logs_days: 30,
                    now,
                    reply,
                })
                .await;
        }

        if cfg.auto_archive_consumed_batches && now - last_auto_archive >= 300 {
            last_auto_archive = now;
            let _ = state
                .db
                .send_write(|reply| DbWriteCmd::AutoArchiveConsumedBatches { reply })
                .await;
        }
    }
}

pub async fn flush_batch(state: &Arc<AppState>, now: i64, auth_min_age_sec: i64) -> anyhow::Result<()> {
    let cfg = state.settings_snapshot();
    let sane_time = if is_time_sane(now, cfg.last_known_time, cfg.time_guard_enabled) {
        now
    } else {
        0
    };

    let sessions: Vec<ActiveSession> = state
        .active_sessions
        .iter()
        .map(|e| e.value().clone())
        .collect();
    let auth_logs = state.drain_auth_logs(now, auth_min_age_sec);

    if sessions.is_empty() && auth_logs.is_empty() && sane_time == 0 {
        return Ok(());
    }

    state
        .db
        .send_write(move |reply| DbWriteCmd::BatchFlush {
            active_sessions: sessions,
            auth_logs,
            last_known_time: sane_time,
            expired_vouchers: Vec::new(),
            reply,
        })
        .await?;

    if sane_time > 0 {
        let mut w = state.settings.write().unwrap();
        if sane_time > w.last_known_time {
            w.last_known_time = sane_time;
        }
    }
    Ok(())
}

/// Migrate stale sessions whose NAS stopped sending Interim-Update beyond `stale_session_minutes`.
pub async fn cleanup_stale_sessions(state: &Arc<AppState>, now: i64) -> anyhow::Result<usize> {
    let cfg = state.settings_snapshot();
    let stale_sec = cfg.stale_session_minutes.max(1) * 60;

    let stale_keys: Vec<(String, i64)> = state
        .active_sessions
        .iter()
        .filter(|e| now - e.value().last_interim_at > stale_sec)
        .map(|e| e.key().clone())
        .collect();

    if stale_keys.is_empty() {
        return Ok(0);
    }

    let mut stale_sessions = Vec::with_capacity(stale_keys.len());
    for (sid, nid) in stale_keys {
        if let Some(s) = state.remove_active_session(&sid, nid) {
            state.recently_stopped.insert((sid, nid), now);
            stale_sessions.push(s);
        }
    }

    if stale_sessions.is_empty() {
        return Ok(0);
    }

    let stat_date = date_str_in_tz(now, &cfg.timezone);
    let count = state
        .db
        .send_write(move |reply| DbWriteCmd::ExpireStaleSessions {
            sessions: stale_sessions,
            now,
            stat_date,
            reply,
        })
        .await?;

    if count > 0 {
        debug!(count, "Migrated and cleaned stale active sessions");
    }
    Ok(count)
}

pub async fn flush_all_on_shutdown(state: &Arc<AppState>) {
    let now = chrono::Utc::now().timestamp();
    if let Err(e) = flush_batch(state, now, 0).await {
        warn!(error = %e, "Failed final shutdown flush");
    }
}
