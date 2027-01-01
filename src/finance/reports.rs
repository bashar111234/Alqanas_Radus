use crate::db::{compute_card_commission, ReadPool};
use crate::finance::{format_bucket_in_tz, parse_date_bounds};
use crate::models::{
    BatchesReportRow, ClientsReportRow, PortsReportRow, PrintingReportRow, ReportFilter,
    SalesReportResponse, SalesReportRow, UsageReportRow,
};
use anyhow::Result;
use rusqlite::params;
use std::collections::HashMap;
use std::sync::Arc;

/// Tab 1: Sales Report with optional usage columns, commission deduction & bottom totals bar.
pub async fn sales_report(
    pool: &Arc<ReadPool>,
    filter: &ReportFilter,
    tz_name: &str,
    currency: String,
    now: i64,
) -> Result<SalesReportResponse> {
    let (from_ts, to_ts) = parse_date_bounds(
        filter.from_date.as_deref(),
        filter.to_date.as_deref(),
        tz_name,
        now,
        30,
    );
    let group_by = filter.group_by.as_deref().unwrap_or("detail").to_string();
    let deduct_comm = filter.deduct_commission.unwrap_or(false);
    let profile_id = filter.profile_id;
    let reseller_id = filter.reseller_id;
    let tz_owned = tz_name.to_string();
    let from_date_str = format_bucket_in_tz(from_ts, tz_name, false);
    let to_date_str = format_bucket_in_tz(to_ts, tz_name, false);

    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT d.stat_date,
                    p.name,
                    COALESCE(r.name, 'مباشر بدون نقطة'),
                    d.activated_count,
                    d.free_count,
                    d.activated_revenue,
                    d.commission_amount,
                    COALESCE(r.commission_percent, 0),
                    COALESCE(r.commission_mode, 'percent'),
                    p.commission_value,
                    p.commission_mode,
                    d.uptime_sec,
                    d.total_bytes
             FROM daily_stats d
             JOIN profiles p ON p.id = d.profile_id
             LEFT JOIN resellers r ON r.id = d.reseller_id
             WHERE d.stat_date >= ?1
               AND d.stat_date <= ?2
               AND (?3 IS NULL OR d.profile_id = ?3)
               AND (?4 IS NULL OR d.reseller_id = ?4)",
        )?;

        struct Accum {
            label: String,
            sub_label: String,
            cards_count: i64,
            free_cards_count: i64,
            gross: f64,
            comm: f64,
            uptime: i64,
            bytes: i64,
        }

        let mut map: HashMap<String, Accum> = HashMap::new();
        let _ = &tz_owned;
        let rows_iter = stmt.query_map(params![from_date_str, to_date_str, profile_id, reseller_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, f64>(6)?,
                r.get::<_, f64>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, f64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
            ))
        })?;

        for row in rows_iter {
            let (s_date, prof_name, pos_name, act_cnt, free_cnt, rev, stored_comm, pos_cv, pos_cm, prof_cv, prof_cm, up, bytes) = row?;
            let (key, label, sub_label) = match group_by.as_str() {
                "daily" => (s_date.clone(), s_date, "إجمالي يومي".to_string()),
                "monthly" => {
                    let m = s_date.get(..7).unwrap_or(&s_date).to_string();
                    (m.clone(), m, "إجمالي شهري".to_string())
                }
                _ => {
                    let k = format!("{prof_name}||{pos_name}");
                    (k, prof_name, pos_name)
                }
            };
            let entry = map.entry(key).or_insert_with(|| Accum {
                label,
                sub_label,
                cards_count: 0,
                free_cards_count: 0,
                gross: 0.0,
                comm: 0.0,
                uptime: 0,
                bytes: 0,
            });
            entry.cards_count += act_cnt;
            entry.free_cards_count += free_cnt;
            entry.gross += rev;
            let paid_cnt = (act_cnt - free_cnt).max(0);
            let comm = if stored_comm > 0.0 || paid_cnt <= 0 || rev <= 0.0 {
                stored_comm
            } else {
                paid_cnt as f64 * compute_card_commission(rev / paid_cnt as f64, pos_cv, &pos_cm, prof_cv, &prof_cm)
            };
            entry.comm += comm;
            entry.uptime += up;
            entry.bytes += bytes;
        }

        let mut rows: Vec<SalesReportRow> = map
            .into_values()
            .map(|a| {
                let net = if deduct_comm {
                    (a.gross - a.comm).max(0.0)
                } else {
                    a.gross - a.comm
                };
                SalesReportRow {
                    label: a.label,
                    sub_label: a.sub_label,
                    cards_count: a.cards_count,
                    free_cards_count: a.free_cards_count,
                    gross_revenue: a.gross,
                    commission_amount: a.comm,
                    net_revenue: net.max(0.0),
                    uptime_used_sec: a.uptime,
                    bytes_used: a.bytes,
                }
            })
            .collect();

        if group_by == "daily" || group_by == "monthly" {
            rows.sort_by(|a, b| b.label.cmp(&a.label));
        } else {
            rows.sort_by(|a, b| b.gross_revenue.partial_cmp(&a.gross_revenue).unwrap_or(std::cmp::Ordering::Equal));
        }

        let total_cards: i64 = rows.iter().map(|r| r.cards_count).sum();
        let total_free_cards: i64 = rows.iter().map(|r| r.free_cards_count).sum();
        let total_gross: f64 = rows.iter().map(|r| r.gross_revenue).sum();
        let total_commission: f64 = rows.iter().map(|r| r.commission_amount).sum();
        let total_net: f64 = rows.iter().map(|r| r.net_revenue).sum();
        let total_uptime_sec: i64 = rows.iter().map(|r| r.uptime_used_sec).sum();
        let total_bytes: i64 = rows.iter().map(|r| r.bytes_used).sum();

        Ok(SalesReportResponse {
            rows,
            total_cards,
            total_free_cards,
            total_gross,
            total_commission,
            total_net,
            total_uptime_sec,
            total_bytes,
            currency,
        })
    })
    .await
}

/// Tab 2: Usage & Uptime Report across historical + live sessions.
pub async fn usage_report(
    pool: &Arc<ReadPool>,
    filter: &ReportFilter,
    tz_name: &str,
    now: i64,
) -> Result<Vec<UsageReportRow>> {
    let (from_ts, to_ts) = parse_date_bounds(
        filter.from_date.as_deref(),
        filter.to_date.as_deref(),
        tz_name,
        now,
        30,
    );
    let group_by = filter.group_by.as_deref().unwrap_or("detail").to_string();
    let profile_id = filter.profile_id;
    let reseller_id = filter.reseller_id;
    let tz_owned = tz_name.to_string();

    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT h.stopped_at, p.name, h.duration_sec, h.bytes_in, h.bytes_out
             FROM session_history h
             LEFT JOIN vouchers v ON v.id = h.voucher_id
             LEFT JOIN profiles p ON p.id = v.profile_id
             WHERE h.stopped_at >= ?1
               AND h.stopped_at <= ?2
               AND (?3 IS NULL OR v.profile_id = ?3)
               AND (?4 IS NULL OR v.reseller_id = ?4)",
        )?;
        let mut map: HashMap<String, UsageReportRow> = HashMap::new();
        let rows_iter = stmt.query_map(params![from_ts, to_ts, profile_id, reseller_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows_iter {
            let (ts, pname, dur, bin, bout) = row?;
            let key = match group_by.as_str() {
                "daily" => format_bucket_in_tz(ts, &tz_owned, false),
                "monthly" => format_bucket_in_tz(ts, &tz_owned, true),
                _ => pname.unwrap_or_else(|| "غير محدد".to_string()),
            };
            let entry = map.entry(key.clone()).or_insert_with(|| UsageReportRow {
                label: key,
                sessions_count: 0,
                duration_sec: 0,
                bytes_in: 0,
                bytes_out: 0,
                total_bytes: 0,
            });
            entry.sessions_count += 1;
            entry.duration_sec += dur.max(0);
            entry.bytes_in += bin.max(0);
            entry.bytes_out += bout.max(0);
            entry.total_bytes += bin.max(0).saturating_add(bout.max(0));
        }
        let mut out: Vec<UsageReportRow> = map.into_values().collect();
        if group_by == "daily" || group_by == "monthly" {
            out.sort_by(|a, b| b.label.cmp(&a.label));
        } else {
            out.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
        }
        Ok(out)
    })
    .await
}

/// Tab 3: Batches Report.
pub async fn batches_report(
    pool: &Arc<ReadPool>,
    filter: &ReportFilter,
    tz_name: &str,
    now: i64,
) -> Result<Vec<BatchesReportRow>> {
    let (from_ts, to_ts) = parse_date_bounds(
        filter.from_date.as_deref(),
        filter.to_date.as_deref(),
        tz_name,
        now,
        30,
    );
    let profile_id = filter.profile_id;
    let reseller_id = filter.reseller_id;

    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT b.id, b.batch_code, p.name, r.name, b.created_at,
                    CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                    COUNT(v.id),
                    COALESCE(SUM(CASE WHEN v.first_login_at IS NOT NULL OR v.status != 'unused' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN v.status = 'unused' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN (v.first_login_at IS NOT NULL OR v.status != 'unused') AND v.is_free_promo = 0 THEN 1 ELSE 0 END), 0)
             FROM batches b
             JOIN profiles p ON p.id = b.profile_id
             LEFT JOIN resellers r ON r.id = b.reseller_id
             LEFT JOIN vouchers v ON v.batch_id = b.id
             WHERE b.created_at >= ?1
               AND b.created_at <= ?2
               AND (?3 IS NULL OR b.profile_id = ?3)
               AND (?4 IS NULL OR b.reseller_id = ?4)
             GROUP BY b.id
             ORDER BY b.created_at DESC",
        )?;
        let out = stmt
            .query_map(params![from_ts, to_ts, profile_id, reseller_id], |r| {
                let qty: i64 = r.get(6)?;
                let sold: i64 = r.get(7)?;
                let rem: i64 = r.get(8)?;
                let paid_sold: i64 = r.get(9)?;
                let price: f64 = r.get(5)?;
                let pct = if qty > 0 {
                    (sold as f64 / qty as f64) * 100.0
                } else {
                    0.0
                };
                Ok(BatchesReportRow {
                    batch_id: r.get(0)?,
                    batch_code: r.get(1)?,
                    profile_name: r.get(2)?,
                    pos_name: r.get(3)?,
                    created_at: r.get(4)?,
                    quantity: qty,
                    sold_count: sold,
                    remaining_count: rem,
                    usage_percent: pct,
                    gross_revenue: price * paid_sold as f64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    })
    .await
}

/// Tab 4: Printing Logs Report.
pub async fn printing_report(
    pool: &Arc<ReadPool>,
    filter: &ReportFilter,
    tz_name: &str,
    now: i64,
) -> Result<Vec<PrintingReportRow>> {
    let (from_ts, to_ts) = parse_date_bounds(
        filter.from_date.as_deref(),
        filter.to_date.as_deref(),
        tz_name,
        now,
        30,
    );
    let profile_id = filter.profile_id;
    let reseller_id = filter.reseller_id;

    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT l.id, l.batch_id, b.batch_code, p.name, ct.name, l.print_mode,
                    l.cards_count, u.username, l.printed_at
             FROM batch_print_logs l
             JOIN batches b ON b.id = l.batch_id
             JOIN profiles p ON p.id = b.profile_id
             LEFT JOIN card_templates ct ON ct.id = l.template_id
             LEFT JOIN admin_users u ON u.id = l.printed_by
             WHERE l.printed_at >= ?1
               AND l.printed_at <= ?2
               AND (?3 IS NULL OR b.profile_id = ?3)
               AND (?4 IS NULL OR b.reseller_id = ?4)
             ORDER BY l.printed_at DESC
             LIMIT 300",
        )?;
        let out = stmt
            .query_map(params![from_ts, to_ts, profile_id, reseller_id], |r| {
                Ok(PrintingReportRow {
                    id: r.get(0)?,
                    batch_id: r.get(1)?,
                    batch_code: r.get(2)?,
                    profile_name: r.get(3)?,
                    template_name: r.get(4)?,
                    print_mode: r.get(5)?,
                    cards_count: r.get(6)?,
                    printed_by_name: r.get(7)?,
                    printed_at: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    })
    .await
}

/// Tab 5: Ports / VLANs / Access Points / Sectors Report (pure RADIUS data, zero RouterOS API).
pub async fn ports_report(
    pool: &Arc<ReadPool>,
    filter: &ReportFilter,
    tz_name: &str,
    now: i64,
    active_sessions: &[crate::models::ActiveSession],
) -> Result<Vec<PortsReportRow>> {
    let (from_ts, to_ts) = parse_date_bounds(
        filter.from_date.as_deref(),
        filter.to_date.as_deref(),
        tz_name,
        now,
        30,
    );
    let reseller_id = filter.reseller_id;
    let from_date_str = format_bucket_in_tz(from_ts, tz_name, false);
    let to_date_str = format_bucket_in_tz(to_ts, tz_name, false);
    let active_snap: Vec<(Option<i64>, Option<String>, Option<String>, String)> = active_sessions
        .iter()
        .filter(|s| reseller_id.is_none() || s.reseller_id == reseller_id)
        .map(|s| {
            (
                s.sector_id,
                s.nas_port_id.clone(),
                s.called_station_id.clone(),
                s.nas_ip.clone(),
            )
        })
        .collect();

    pool.run(move |conn| {
        let mut sectors_by_id: HashMap<i64, String> = HashMap::new();
        {
            let mut st = conn.prepare("SELECT id, name FROM sectors")?;
            for r in st.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))?.flatten() {
                sectors_by_id.insert(r.0, r.1);
            }
        }
        let mut nas_by_id: HashMap<i64, String> = HashMap::new();
        {
            let mut st = conn.prepare("SELECT id, name FROM nas_clients")?;
            for r in st.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))?.flatten() {
                nas_by_id.insert(r.0, r.1);
            }
        }

        let make_key = |sec_id: Option<i64>, port: Option<&str>, called: Option<&str>, nas_ip: &str| -> (String, String) {
            if let Some(sid) = sec_id {
                if let Some(name) = sectors_by_id.get(&sid) {
                    return (format!("sec:{sid}"), name.clone());
                }
            }
            if let Some(p) = port.filter(|s| !s.trim().is_empty()) {
                return (format!("port:{p}"), format!("منفذ: {p}"));
            }
            if let Some(c) = called.filter(|s| !s.trim().is_empty()) {
                return (format!("called:{c}"), format!("أكسس/خادم: {c}"));
            }
            (format!("nas:{nas_ip}"), format!("راوتر: {nas_ip}"))
        };

        let mut map: HashMap<String, PortsReportRow> = HashMap::new();

        // Persistent sector stats (never erased on log/voucher purge)
        let include_all_hist_flag: i64 = if reseller_id.is_some() { 1 } else { 0 };
        if reseller_id.is_none() {
            let mut ds_stmt = conn.prepare(
                "SELECT sector_id,
                        COALESCE(SUM(sessions_count), 0),
                        COALESCE(SUM(uptime_sec), 0),
                        COALESCE(SUM(bytes_in), 0),
                        COALESCE(SUM(bytes_out), 0)
                 FROM daily_sector_stats
                 WHERE stat_date >= ?1 AND stat_date <= ?2
                 GROUP BY sector_id",
            )?;
            let ds_rows = ds_stmt.query_map(params![from_date_str, to_date_str], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            for row in ds_rows.flatten() {
                let (sid, scnt, dur, bin, bout) = row;
                let (key, label) = make_key(Some(sid), None, None, "");
                let entry = map.entry(key.clone()).or_insert_with(|| PortsReportRow {
                    device_key: key,
                    label,
                    nas_name: None,
                    activations_count: 0,
                    sessions_count: 0,
                    active_now_count: 0,
                    revenue: 0.0,
                    duration_sec: 0,
                    total_bytes: 0,
                });
                entry.sessions_count += scnt.max(0);
                entry.duration_sec += dur.max(0);
                entry.total_bytes += bin.max(0).saturating_add(bout.max(0));
            }
        }

        // Unrolled historical sessions or reseller-scoped query
        let mut h_stmt = conn.prepare(
            "SELECT h.sector_id, h.nas_port_id, h.called_station_id, h.nas_ip, h.nas_id,
                    h.duration_sec, h.bytes_in, h.bytes_out
             FROM session_history h
             LEFT JOIN vouchers v ON v.id = h.voucher_id
             WHERE h.stopped_at >= ?1
               AND h.stopped_at <= ?2
               AND (?3 IS NULL OR v.reseller_id = ?3)
               AND (?4 = 1 OR COALESCE(h.stats_rolled_up, 0) = 0 OR h.sector_id IS NULL)",
        )?;
        let h_rows = h_stmt.query_map(params![from_ts, to_ts, reseller_id, include_all_hist_flag], |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        for row in h_rows.flatten() {
            let (sec_id, port, called, nas_ip, nas_id, dur, bin, bout) = row;
            let (key, label) = make_key(sec_id, port.as_deref(), called.as_deref(), &nas_ip);
            let nas_name = nas_id.and_then(|nid| nas_by_id.get(&nid).cloned());
            let entry = map.entry(key.clone()).or_insert_with(|| PortsReportRow {
                device_key: key,
                label,
                nas_name,
                activations_count: 0,
                sessions_count: 0,
                active_now_count: 0,
                revenue: 0.0,
                duration_sec: 0,
                total_bytes: 0,
            });
            entry.sessions_count += 1;
            entry.duration_sec += dur.max(0);
            entry.total_bytes += bin.max(0).saturating_add(bout.max(0));
        }

        // Activations & revenue permanently from daily_stats
        let mut a_stmt = conn.prepare(
            "SELECT sector_id,
                    COALESCE(SUM(activated_count), 0),
                    COALESCE(SUM(activated_revenue), 0)
             FROM daily_stats
             WHERE stat_date >= ?1
               AND stat_date <= ?2
               AND (?3 IS NULL OR reseller_id = ?3)
             GROUP BY sector_id
             HAVING COALESCE(SUM(activated_count), 0) > 0",
        )?;
        let a_rows = a_stmt.query_map(params![from_date_str, to_date_str, reseller_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, f64>(2)?))
        })?;
        for row in a_rows.flatten() {
            let (sec_raw, cnt, rev) = row;
            let sec_id = if sec_raw > 0 { Some(sec_raw) } else { None };
            let (key, label) = if let Some(sid) = sec_id {
                let lbl = sectors_by_id
                    .get(&sid)
                    .cloned()
                    .unwrap_or_else(|| format!("قطاع #{sid}"));
                (format!("sec:{sid}"), lbl)
            } else {
                ("unclassified".to_string(), "بدون قطاع محدد".to_string())
            };
            let entry = map.entry(key.clone()).or_insert_with(|| PortsReportRow {
                device_key: key,
                label,
                nas_name: None,
                activations_count: 0,
                sessions_count: 0,
                active_now_count: 0,
                revenue: 0.0,
                duration_sec: 0,
                total_bytes: 0,
            });
            entry.activations_count += cnt;
            entry.revenue += rev;
        }

        // Overlay current active sessions count
        for (sec_id, port, called, nas_ip) in active_snap {
            let (key, label) = make_key(sec_id, port.as_deref(), called.as_deref(), &nas_ip);
            let entry = map.entry(key.clone()).or_insert_with(|| PortsReportRow {
                device_key: key,
                label,
                nas_name: None,
                activations_count: 0,
                sessions_count: 0,
                active_now_count: 0,
                revenue: 0.0,
                duration_sec: 0,
                total_bytes: 0,
            });
            entry.active_now_count += 1;
        }

        let mut out: Vec<PortsReportRow> = map.into_values().collect();
        out.sort_by(|a, b| {
            b.revenue
                .partial_cmp(&a.revenue)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
        });
        Ok(out)
    })
    .await
}

/// Tab 6: Client Devices / Top Consumers Report (`calling_station_id` MAC).
pub async fn clients_report(
    pool: &Arc<ReadPool>,
    filter: &ReportFilter,
    tz_name: &str,
    now: i64,
) -> Result<Vec<ClientsReportRow>> {
    let (from_ts, to_ts) = parse_date_bounds(
        filter.from_date.as_deref(),
        filter.to_date.as_deref(),
        tz_name,
        now,
        30,
    );
    let reseller_id = filter.reseller_id;

    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT COALESCE(NULLIF(TRIM(h.calling_station_id), ''), h.username),
                    COUNT(DISTINCT h.voucher_id),
                    MAX(h.username),
                    MAX(h.framed_ip),
                    MAX(COALESCE(h.nas_port_id, h.called_station_id, h.nas_ip)),
                    COUNT(*),
                    COALESCE(SUM(h.duration_sec), 0),
                    COALESCE(SUM(h.bytes_in), 0),
                    COALESCE(SUM(h.bytes_out), 0),
                    MAX(h.stopped_at)
             FROM session_history h
             LEFT JOIN vouchers v ON v.id = h.voucher_id
             WHERE h.stopped_at >= ?1
               AND h.stopped_at <= ?2
               AND (?3 IS NULL OR v.reseller_id = ?3)
             GROUP BY COALESCE(NULLIF(TRIM(h.calling_station_id), ''), h.username)
             ORDER BY (COALESCE(SUM(h.bytes_in), 0) + COALESCE(SUM(h.bytes_out), 0)) DESC
             LIMIT 100",
        )?;
        let out = stmt
            .query_map(params![from_ts, to_ts, reseller_id], |r| {
                let bin: i64 = r.get(7)?;
                let bout: i64 = r.get(8)?;
                Ok(ClientsReportRow {
                    calling_station_id: r.get(0)?,
                    distinct_vouchers: r.get(1)?,
                    last_username: r.get(2)?,
                    last_framed_ip: r.get(3)?,
                    last_port: r.get(4)?,
                    sessions_count: r.get(5)?,
                    duration_sec: r.get(6)?,
                    bytes_in: bin,
                    bytes_out: bout,
                    total_bytes: bin.saturating_add(bout),
                    last_seen_at: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    })
    .await
}
