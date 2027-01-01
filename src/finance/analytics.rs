use crate::db::{compute_card_commission, DbWriteCmd, ReadPool};
use crate::finance::{get_finance_summary, parse_date_bounds, telegram};
use crate::models::{AnalyticsDashboard, ChartSlice, SmartAlertItem};
use crate::state::AppState;
use crate::time_guard::date_str_in_tz;
use anyhow::Result;
use rusqlite::params;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;

fn resolve_period_bounds(
    period: &str,
    from_date: Option<&str>,
    to_date: Option<&str>,
    tz_name: &str,
    now: i64,
) -> (String, i64, i64) {
    let today = date_str_in_tz(now, tz_name);
    match period {
        "today" => {
            let (f, t) = parse_date_bounds(Some(&today), Some(&today), tz_name, now, 1);
            ("today".to_string(), f, t)
        }
        "7d" => {
            let (f, t) = parse_date_bounds(None, Some(&today), tz_name, now, 7);
            ("7d".to_string(), f, t)
        }
        "custom" => {
            let (f, t) = parse_date_bounds(from_date, to_date, tz_name, now, 30);
            ("custom".to_string(), f, t)
        }
        _ => {
            let (f, t) = parse_date_bounds(None, Some(&today), tz_name, now, 30);
            ("30d".to_string(), f, t)
        }
    }
}

/// Build analytics dashboard data including Top Profiles (Donut), Top Devices/Sectors (Bar), KPIs, and Alerts.
pub async fn build_analytics_dashboard(
    state: &AppState,
    period: &str,
    from_date: Option<&str>,
    to_date: Option<&str>,
    scope_reseller_id: Option<i64>,
    now: i64,
) -> Result<AnalyticsDashboard> {
    let cfg = state.settings_snapshot();
    let (norm_period, from_ts, to_ts) =
        resolve_period_bounds(period, from_date, to_date, &cfg.timezone, now);
    let active_sessions_count = if let Some(rid) = scope_reseller_id {
        state
            .active_sessions
            .iter()
            .filter(|e| e.value().reseller_id == Some(rid))
            .count()
    } else {
        state.active_sessions.len()
    };

    let fin = get_finance_summary(state.db.read_pool(), scope_reseller_id).await?;
    let active_alerts = list_smart_alerts(state.db.read_pool(), false).await?;
    let unread_alerts_count = active_alerts
        .iter()
        .filter(|a| !a.is_read && a.snoozed_until <= now)
        .count();

    state
        .db
        .read_pool()
        .run(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT v.profile_id, p.name, v.activation_sector_id, s.name,
                        v.is_free_promo,
                        CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                        COALESCE(r.commission_percent, 0), COALESCE(r.commission_mode, 'percent'),
                        p.commission_value, p.commission_mode,
                        v.uptime_used_sec, (v.bytes_in + v.bytes_out)
                 FROM vouchers v
                 JOIN profiles p ON p.id = v.profile_id
                 LEFT JOIN sectors s ON s.id = v.activation_sector_id
                 LEFT JOIN resellers r ON r.id = v.reseller_id
                 WHERE v.first_login_at IS NOT NULL
                   AND v.first_login_at >= ?1
                   AND v.first_login_at <= ?2
                   AND (?3 IS NULL OR v.reseller_id = ?3)
                   AND ((v.source NOT LIKE 'api_%' AND v.source NOT LIKE 'um_%' AND v.source NOT LIKE 'import_%') OR v.first_login_at > v.created_at)",
            )?;

            let rows = stmt.query_map(params![from_ts, to_ts, scope_reseller_id], |r| {
                Ok((
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, f64>(5)?,
                    r.get::<_, f64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, f64>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                ))
            })?;

            let mut activated_count = 0i64;
            let mut gross_revenue = 0.0;
            let mut net_revenue = 0.0;
            let mut total_bytes = 0i64;
            let mut total_duration_sec = 0i64;
            let mut prof_map: HashMap<String, (i64, f64, i64)> = HashMap::new();
            let mut dev_map: HashMap<String, (i64, f64, i64)> = HashMap::new();

            for row in rows {
                let (pname, sname, is_free, price, r_cv, r_cm, p_cv, p_cm, up, bytes) = row?;
                activated_count += 1;
                let rev = if is_free { 0.0 } else { price };
                let comm = if is_free {
                    0.0
                } else {
                    compute_card_commission(price, r_cv, &r_cm, p_cv, &p_cm)
                };
                gross_revenue += rev;
                net_revenue += (rev - comm).max(0.0);
                total_duration_sec += up;
                total_bytes += bytes;

                let pe = prof_map.entry(pname).or_insert((0, 0.0, 0));
                pe.0 += 1;
                pe.1 += rev;
                pe.2 += bytes;

                let dkey = sname.unwrap_or_else(|| "القطاع العام / بدون مطابقة".to_string());
                let de = dev_map.entry(dkey).or_insert((0, 0.0, 0));
                de.0 += 1;
                de.1 += rev;
                de.2 += bytes;
            }

            let mut top_profiles: Vec<ChartSlice> = prof_map
                .into_iter()
                .map(|(label, (count, revenue, bytes))| ChartSlice {
                    label,
                    count,
                    revenue,
                    percent: if gross_revenue > 0.0 {
                        (revenue / gross_revenue) * 100.0
                    } else if activated_count > 0 {
                        (count as f64 / activated_count as f64) * 100.0
                    } else {
                        0.0
                    },
                    bytes,
                })
                .collect();
            top_profiles.sort_by(|a, b| {
                b.revenue
                    .partial_cmp(&a.revenue)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.count.cmp(&a.count))
            });
            top_profiles.truncate(8);

            let mut top_devices: Vec<ChartSlice> = dev_map
                .into_iter()
                .map(|(label, (count, revenue, bytes))| ChartSlice {
                    label,
                    count,
                    revenue,
                    percent: if gross_revenue > 0.0 {
                        (revenue / gross_revenue) * 100.0
                    } else if activated_count > 0 {
                        (count as f64 / activated_count as f64) * 100.0
                    } else {
                        0.0
                    },
                    bytes,
                })
                .collect();
            top_devices.sort_by(|a, b| {
                b.revenue
                    .partial_cmp(&a.revenue)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.count.cmp(&a.count))
            });
            top_devices.truncate(8);

            Ok(AnalyticsDashboard {
                period: norm_period,
                from_ts,
                to_ts,
                activated_count,
                gross_revenue,
                net_revenue,
                total_bytes,
                total_duration_sec,
                active_sessions_count,
                finance_cash_balance: fin.cash_balance,
                outstanding_receivables: fin.outstanding_receivables,
                top_profiles,
                top_devices,
                active_alerts,
                unread_alerts_count,
                currency: cfg.default_currency,
            })
        })
        .await
}

pub async fn list_smart_alerts(
    pool: &Arc<ReadPool>,
    only_unacked: bool,
) -> Result<Vec<SmartAlertItem>> {
    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, alert_key, category, severity, title, message, target_type, target_id,
                    metric_value, prev_value, change_percent, is_persistent, is_read, snoozed_until,
                    created_at, updated_at
             FROM smart_alerts
             WHERE (?1 = 0 OR is_read = 0)
             ORDER BY is_read ASC, updated_at DESC
             LIMIT 100",
        )?;
        let rows = stmt
            .query_map(params![if only_unacked { 1 } else { 0 }], |r| {
                Ok(SmartAlertItem {
                    id: r.get(0)?,
                    alert_key: r.get(1)?,
                    category: r.get(2)?,
                    severity: r.get(3)?,
                    title: r.get(4)?,
                    message: r.get(5)?,
                    target_type: r.get(6)?,
                    target_id: r.get(7)?,
                    metric_value: r.get(8)?,
                    prev_value: r.get(9)?,
                    change_percent: r.get(10)?,
                    is_persistent: r.get::<_, i64>(11)? != 0,
                    is_read: r.get::<_, i64>(12)? != 0,
                    snoozed_until: r.get(13)?,
                    created_at: r.get(14)?,
                    updated_at: r.get(15)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .await
}

/// Evaluate Profile Stock Warnings (70%/95%) + Sector/Device/POS Drop & Growth Comparisons.
pub async fn scan_smart_alerts(
    state: &AppState,
    now: i64,
    notify_telegram: bool,
) -> Result<Vec<SmartAlertItem>> {
    let cfg = state.settings_snapshot();
    let compare_sec = cfg.smart_compare_days.clamp(7, 365) * 86_400;
    let cur_start = now - compare_sec;
    let prev_start = cur_start - compare_sec;
    let top_limit = cfg.smart_top_devices_limit.clamp(1, 100) as usize;
    let drop_thresh = cfg.smart_drop_percent.clamp(5, 100) as f64;
    let growth_thresh = cfg.smart_growth_percent.clamp(5, 100) as f64;
    let persistent = cfg.smart_alert_persistent;
    let notify_type = cfg.smart_notify_type.clone();
    let alerts_enabled = cfg.smart_alerts_enabled;

    let (candidates, active_stock_keys) = state
        .db
        .read_pool()
        .run(move |conn| {
            let mut alerts: Vec<SmartAlertItem> = Vec::new();
            let mut stock_keys: Vec<String> = Vec::new();

            // 1. Profile inventory exhaustion alerts (70% warn, 95% critical)
            let mut p_stmt = conn.prepare(
                "SELECT p.id, p.name, p.stock_warn_percent, p.stock_critical_percent,
                        COUNT(v.id),
                        COALESCE(SUM(CASE WHEN v.status = 'unused' THEN 1 ELSE 0 END), 0)
                 FROM profiles p
                 LEFT JOIN vouchers v ON v.profile_id = p.id
                 WHERE p.stock_alert_enabled = 1
                 GROUP BY p.id",
            )?;
            let p_rows = p_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            for row in p_rows.flatten() {
                let (pid, name, warn_pct, crit_pct, total, unused) = row;
                if total <= 0 {
                    continue;
                }
                let used = (total - unused).max(0);
                let pct = (used as f64 / total as f64) * 100.0;
                if pct >= warn_pct as f64 {
                    let key = format!("stock:prof:{pid}");
                    stock_keys.push(key.clone());
                    let is_crit = pct >= crit_pct as f64;
                    alerts.push(SmartAlertItem {
                        id: 0,
                        alert_key: key,
                        category: "stock".to_string(),
                        severity: if is_crit { "critical" } else { "warn" }.to_string(),
                        title: if is_crit {
                            format!("نفاد وشيك لمخزون باقة ({name})")
                        } else {
                            format!("انخفاض مخزون باقة ({name})")
                        },
                        message: format!(
                            "تم استهلاك {:.1}% من مخزون الباقة — المتبقي {unused} كرت من أصل {total}",
                            pct
                        ),
                        target_type: Some("profile".to_string()),
                        target_id: Some(pid.to_string()),
                        metric_value: unused as f64,
                        prev_value: total as f64,
                        change_percent: -pct,
                        is_persistent: persistent,
                        is_read: false,
                        snoozed_until: 0,
                        created_at: now,
                        updated_at: now,
                    });
                }
            }

            if !alerts_enabled {
                return Ok((alerts, stock_keys));
            }

            // 2. Sector / Device sales drop or growth detection
            let mut s_stmt = conn.prepare(
                "SELECT s.id, s.name,
                        COALESCE(SUM(CASE WHEN v.first_login_at >= ?1 AND v.first_login_at <= ?2 AND v.is_free_promo = 0
                            THEN (CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END) ELSE 0 END), 0) AS cur_rev,
                        COALESCE(SUM(CASE WHEN v.first_login_at >= ?3 AND v.first_login_at < ?1 AND v.is_free_promo = 0
                            THEN (CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END) ELSE 0 END), 0) AS prev_rev
                 FROM sectors s
                 LEFT JOIN vouchers v ON v.activation_sector_id = s.id
                    AND v.first_login_at >= ?3
                    AND ((v.source NOT LIKE 'api_%' AND v.source NOT LIKE 'um_%' AND v.source NOT LIKE 'import_%') OR v.first_login_at > v.created_at)
                 LEFT JOIN profiles p ON p.id = v.profile_id
                 GROUP BY s.id",
            )?;
            let mut sector_stats: Vec<(i64, String, f64, f64)> = s_stmt
                .query_map(params![cur_start, now, prev_start], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, f64>(2)?,
                        r.get::<_, f64>(3)?,
                    ))
                })?
                .filter_map(|r| r.ok())
                .filter(|x| x.2 > 0.0 || x.3 > 0.0)
                .collect();
            sector_stats.sort_by(|a, b| {
                b.3.max(b.2)
                    .partial_cmp(&a.3.max(a.2))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            sector_stats.truncate(top_limit);

            for (sid, sname, cur_rev, prev_rev) in sector_stats {
                if prev_rev <= 0.0 {
                    continue;
                }
                let chg = ((cur_rev - prev_rev) / prev_rev) * 100.0;
                if chg <= -drop_thresh && (notify_type == "drop" || notify_type == "both") {
                    alerts.push(SmartAlertItem {
                        id: 0,
                        alert_key: format!("sales_drop:sector:{sid}"),
                        category: "sales_drop".to_string(),
                        severity: if chg <= -75.0 { "critical" } else { "warn" }.to_string(),
                        title: format!("هبوط مبيعات جهاز/قطاع ({sname})"),
                        message: format!(
                            "انخفضت المبيعات بنسبة {:.1}% خلال آخر {} يوم ({:.0} مقارنة بـ {:.0})",
                            chg.abs(),
                            cfg.smart_compare_days,
                            cur_rev,
                            prev_rev
                        ),
                        target_type: Some("sector".to_string()),
                        target_id: Some(sid.to_string()),
                        metric_value: cur_rev,
                        prev_value: prev_rev,
                        change_percent: chg,
                        is_persistent: persistent,
                        is_read: false,
                        snoozed_until: 0,
                        created_at: now,
                        updated_at: now,
                    });
                } else if chg >= growth_thresh && (notify_type == "growth" || notify_type == "both") {
                    alerts.push(SmartAlertItem {
                        id: 0,
                        alert_key: format!("sales_growth:sector:{sid}"),
                        category: "sales_growth".to_string(),
                        severity: "info".to_string(),
                        title: format!("نمو مبيعات جهاز/قطاع ({sname})"),
                        message: format!(
                            "ارتفعت المبيعات بنسبة {:.1}% خلال آخر {} يوم ({:.0} مقارنة بـ {:.0})",
                            chg,
                            cfg.smart_compare_days,
                            cur_rev,
                            prev_rev
                        ),
                        target_type: Some("sector".to_string()),
                        target_id: Some(sid.to_string()),
                        metric_value: cur_rev,
                        prev_value: prev_rev,
                        change_percent: chg,
                        is_persistent: persistent,
                        is_read: false,
                        snoozed_until: 0,
                        created_at: now,
                        updated_at: now,
                    });
                }
            }

            // 3. POS Resellers sales drop/growth (where alerts_enabled = 1)
            let mut r_stmt = conn.prepare(
                "SELECT r.id, r.name,
                        COALESCE(SUM(CASE WHEN v.first_login_at >= ?1 AND v.first_login_at <= ?2 AND v.is_free_promo = 0
                            THEN (CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END) ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN v.first_login_at >= ?3 AND v.first_login_at < ?1 AND v.is_free_promo = 0
                            THEN (CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END) ELSE 0 END), 0)
                 FROM resellers r
                 LEFT JOIN vouchers v ON v.reseller_id = r.id
                    AND v.first_login_at >= ?3
                    AND ((v.source NOT LIKE 'api_%' AND v.source NOT LIKE 'um_%' AND v.source NOT LIKE 'import_%') OR v.first_login_at > v.created_at)
                 LEFT JOIN profiles p ON p.id = v.profile_id
                 WHERE r.alerts_enabled = 1 AND r.is_active = 1
                 GROUP BY r.id",
            )?;
            let r_rows = r_stmt.query_map(params![cur_start, now, prev_start], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, f64>(3)?,
                ))
            })?;
            for row in r_rows.flatten() {
                let (rid, rname, cur_rev, prev_rev) = row;
                if prev_rev <= 0.0 {
                    continue;
                }
                let chg = ((cur_rev - prev_rev) / prev_rev) * 100.0;
                if chg <= -drop_thresh && (notify_type == "drop" || notify_type == "both") {
                    alerts.push(SmartAlertItem {
                        id: 0,
                        alert_key: format!("pos_drop:reseller:{rid}"),
                        category: "pos_drop".to_string(),
                        severity: "warn".to_string(),
                        title: format!("انخفاض مبيعات نقطة البيع ({rname})"),
                        message: format!(
                            "تراجعت مبيعات النقطة بنسبة {:.1}% مقارنة بالفترة السابقة ({:.0} مقابل {:.0})",
                            chg.abs(),
                            cur_rev,
                            prev_rev
                        ),
                        target_type: Some("reseller".to_string()),
                        target_id: Some(rid.to_string()),
                        metric_value: cur_rev,
                        prev_value: prev_rev,
                        change_percent: chg,
                        is_persistent: persistent,
                        is_read: false,
                        snoozed_until: 0,
                        created_at: now,
                        updated_at: now,
                    });
                } else if chg >= growth_thresh && (notify_type == "growth" || notify_type == "both") {
                    alerts.push(SmartAlertItem {
                        id: 0,
                        alert_key: format!("sales_growth:reseller:{rid}"),
                        category: "sales_growth".to_string(),
                        severity: "info".to_string(),
                        title: format!("نمو مبيعات نقطة البيع ({rname})"),
                        message: format!(
                            "زادت مبيعات النقطة بنسبة {:.1}% مقارنة بالفترة السابقة ({:.0} مقابل {:.0})",
                            chg,
                            cur_rev,
                            prev_rev
                        ),
                        target_type: Some("reseller".to_string()),
                        target_id: Some(rid.to_string()),
                        metric_value: cur_rev,
                        prev_value: prev_rev,
                        change_percent: chg,
                        is_persistent: persistent,
                        is_read: false,
                        snoozed_until: 0,
                        created_at: now,
                        updated_at: now,
                    });
                }
            }

            Ok((alerts, stock_keys))
        })
        .await?;

    let newly_created = state
        .db
        .send_write(move |reply| DbWriteCmd::UpsertSmartAlerts {
            alerts: candidates,
            clear_missing_stock: true,
            active_stock_keys,
            reply,
        })
        .await?;

    if notify_telegram && !newly_created.is_empty() && cfg.telegram_enabled && cfg.telegram_smart_alert {
        let mut msg = String::from("🔔 تنبيهات القناص RADIUS الذكية:\n");
        for a in newly_created.iter().take(8) {
            msg.push_str(&format!("\n• {}: {}", a.title, a.message));
        }
        if let Err(e) = telegram::send_message(&cfg, &msg).await {
            warn!(error = %e, "Failed sending smart alerts to Telegram");
        }
    }

    list_smart_alerts(state.db.read_pool(), false).await
}

/// Detect sudden NAS mass outage transitions (e.g., >= N live sessions suddenly dropping to 0).
pub async fn check_mass_outage_and_notify(state: &AppState, now: i64) {
    let cfg = state.settings_snapshot();
    let min_sess = cfg.mass_outage_min_sessions.max(2) as usize;

    let mut cur_counts: HashMap<i64, usize> = HashMap::new();
    for entry in state.active_sessions.iter() {
        *cur_counts.entry(entry.value().nas_id).or_insert(0) += 1;
    }

    let nas_ids: Vec<(i64, String, String)> = state
        .nas_by_id
        .iter()
        .map(|e| (e.key().clone(), e.value().name.clone(), e.value().ip_address.clone()))
        .collect();

    let mut outage_alerts: Vec<SmartAlertItem> = Vec::new();
    for (nid, nname, nip) in nas_ids {
        let cur = cur_counts.get(&nid).copied().unwrap_or(0);
        let prev = state.prev_nas_sessions.get(&nid).map(|v| *v).unwrap_or(0);
        state.prev_nas_sessions.insert(nid, cur);

        if prev >= min_sess && cur == 0 {
            outage_alerts.push(SmartAlertItem {
                id: 0,
                alert_key: format!("nas_outage:{nid}:{now}"),
                category: "nas_outage".to_string(),
                severity: "critical".to_string(),
                title: format!("سقوط جماعي في راوتر ({nname})"),
                message: format!(
                    "انخفض عدد المتصلين فجأة من {prev} إلى 0 على الراوتر {nip}"
                ),
                target_type: Some("nas".to_string()),
                target_id: Some(nid.to_string()),
                metric_value: 0.0,
                prev_value: prev as f64,
                change_percent: -100.0,
                is_persistent: true,
                is_read: false,
                snoozed_until: 0,
                created_at: now,
                updated_at: now,
            });
        }
    }

    if !outage_alerts.is_empty() {
        let tg_msgs: Vec<String> = outage_alerts
            .iter()
            .map(|a| format!("🚨 {}: {}", a.title, a.message))
            .collect();
        let _ = state
            .db
            .send_write(move |reply| DbWriteCmd::UpsertSmartAlerts {
                alerts: outage_alerts,
                clear_missing_stock: false,
                active_stock_keys: Vec::new(),
                reply,
            })
            .await;

        if cfg.telegram_enabled && cfg.telegram_outage_alert {
            let text = tg_msgs.join("\n");
            if let Err(e) = telegram::send_message(&cfg, &text).await {
                warn!(error = %e, "Failed sending mass outage alert to Telegram");
            }
        }
    }
}
