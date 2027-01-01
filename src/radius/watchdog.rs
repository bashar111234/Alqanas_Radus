use crate::db::DbWriteCmd;
use crate::models::ActiveSession;
use crate::state::AppState;
use crate::time_guard::{date_str_in_tz, hm_str_in_tz, is_time_sane};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

/// Run periodic Batch Flusher, Stale Session Watchdog, Smart Analytics, Mass Outage & Telegram Backup.
pub async fn run_watchdog(state: Arc<AppState>, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
    let mut last_flush = chrono::Utc::now().timestamp();
    let mut last_stale_check = last_flush;
    let mut last_auto_cleanup = last_flush;
    let mut last_auto_archive = last_flush;
    let mut last_smart_scan = last_flush - 3570; // first scan ~30s after boot, then hourly
    let mut last_tg_backup_check = last_flush - 270;
    let mut last_daily_tasks_check = last_flush - 45;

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
            crate::finance::analytics::check_mass_outage_and_notify(&state, now).await;
        }

        if now - last_smart_scan >= 3600 && is_time_sane(now, cfg.last_known_time, cfg.time_guard_enabled) {
            last_smart_scan = now;
            if let Err(e) = crate::finance::analytics::scan_smart_alerts(&state, now, true).await {
                warn!(error = %e, "Periodic smart analytics scan error");
            }
        }

        if cfg.telegram_enabled
            && cfg.telegram_backup_daily
            && now - last_tg_backup_check >= 300
            && is_time_sane(now, cfg.last_known_time, cfg.time_guard_enabled)
        {
            last_tg_backup_check = now;
            let today = date_str_in_tz(now, &cfg.timezone);
            if cfg.telegram_last_backup_date != today {
                if let Err(e) = crate::finance::telegram::send_compressed_backup(&state, "نسخة احتياطية يومية آلية").await {
                    warn!(error = %e, "Daily Telegram backup error");
                }
            }
        }

        if now - last_daily_tasks_check >= 60
            && is_time_sane(now, cfg.last_known_time, cfg.time_guard_enabled)
        {
            last_daily_tasks_check = now;
            let today = date_str_in_tz(now, &cfg.timezone);
            let hm = hm_str_in_tz(now, &cfg.timezone);

            if cfg.telegram_enabled
                && cfg.telegram_daily_report_enabled
                && cfg.telegram_last_daily_report_date != today
                && hm >= cfg.telegram_daily_report_time
            {
                if let Err(e) = crate::finance::telegram::send_daily_report(&state).await {
                    warn!(error = %e, "Scheduled daily Telegram report error");
                }
            }

            if cfg.auto_maintenance_enabled
                && cfg.last_auto_maintenance_date != today
                && hm >= cfg.auto_maintenance_hour
            {
                let tz_name = cfg.timezone.clone();
                let exp_days = cfg.auto_purge_expired_days;
                let logs_days = cfg.auto_purge_logs_days;
                match state
                    .db
                    .send_write(|reply| DbWriteCmd::RunMaintenance {
                        tz_name,
                        purge_expired_days: exp_days,
                        purge_logs_days: logs_days,
                        now,
                        reply,
                    })
                    .await
                {
                    Ok(report) => {
                        let _ = state
                            .db
                            .send_write(|reply| DbWriteCmd::UpdateSettings {
                                settings: vec![("last_auto_maintenance_date".to_string(), today.clone())],
                                reply,
                            })
                            .await;
                        {
                            let mut w = state.settings.write().unwrap();
                            w.last_auto_maintenance_date = today.clone();
                            w.last_cleanup_at = report.ran_at;
                        }
                        info!(
                            purged_vouchers = report.purged_vouchers,
                            purged_history = report.purged_history,
                            purged_auth_logs = report.purged_auth_logs,
                            "Scheduled daily maintenance finished"
                        );
                    }
                    Err(e) => warn!(error = %e, "Scheduled daily maintenance error"),
                }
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
