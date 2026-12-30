pub mod analytics;
pub mod reports;
pub mod telegram;

use crate::db::{compute_card_commission, ReadPool};
use crate::models::{
    FinanceSummary, FinancialLedgerEntry, PosBatchBreakdownItem, PosDetailBreakdown,
    PosInventorySummary, PosStatementResponse, SettlementPreview,
};
use crate::time_guard::{date_str_in_tz, parse_tz};
use anyhow::Result;
use chrono::{NaiveDate, TimeZone, Utc};
use rusqlite::{params, OptionalExtension};
use std::collections::HashMap;
use std::sync::Arc;

/// Convert optional `YYYY-MM-DD` date strings in configured timezone to `(from_ts, to_ts)` UTC epoch bounds.
/// Defaults to last 30 days through end of today if omitted.
pub fn parse_date_bounds(
    from_date: Option<&str>,
    to_date: Option<&str>,
    tz_name: &str,
    now: i64,
    default_days: i64,
) -> (i64, i64) {
    let tz = parse_tz(tz_name);
    let to_str = to_date
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| date_str_in_tz(now, tz_name));

    let default_from_ts = now - (default_days.max(1) - 1) * 86_400;
    let from_str = from_date
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| date_str_in_tz(default_from_ts, tz_name));

    let from_ts = NaiveDate::parse_from_str(&from_str, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .and_then(|ndt| tz.from_local_datetime(&ndt).earliest())
        .map(|dt| dt.with_timezone(&Utc).timestamp())
        .unwrap_or(default_from_ts);

    let to_ts = NaiveDate::parse_from_str(&to_str, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(23, 59, 59))
        .and_then(|ndt| tz.from_local_datetime(&ndt).latest())
        .map(|dt| dt.with_timezone(&Utc).timestamp())
        .unwrap_or(now);

    if to_ts < from_ts {
        (to_ts, from_ts)
    } else {
        (from_ts, to_ts)
    }
}

/// Format an epoch timestamp cleanly into `YYYY-MM-DD` or `YYYY-MM` according to timezone & grouping.
pub fn format_bucket_in_tz(ts: i64, tz_name: &str, monthly: bool) -> String {
    let tz = parse_tz(tz_name);
    let dt = Utc
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&tz);
    if monthly {
        dt.format("%Y-%m").to_string()
    } else {
        dt.format("%Y-%m-%d").to_string()
    }
}

/// Compute POS inventory summary table + unsettled balances + payments + due balance.
pub async fn get_pos_inventory_summary(
    pool: &Arc<ReadPool>,
    scope_reseller_id: Option<i64>,
    ignore_archived: bool,
) -> Result<Vec<PosInventorySummary>> {
    pool.run(move |conn| {
        let mut res_stmt = conn.prepare(
            "SELECT id, pos_code, name, pos_type, commission_percent, commission_mode,
                    is_active, alerts_enabled
             FROM resellers
             WHERE (?1 IS NULL OR id = ?1)
             ORDER BY id ASC",
        )?;
        let resellers: Vec<PosInventorySummary> = res_stmt
            .query_map(params![scope_reseller_id], |r| {
                Ok(PosInventorySummary {
                    pos_id: r.get(0)?,
                    pos_code: r.get(1)?,
                    name: r.get(2)?,
                    pos_type: r.get(3)?,
                    commission_percent: r.get(4)?,
                    commission_mode: r.get(5)?,
                    is_active: r.get::<_, i64>(6)? != 0,
                    alerts_enabled: r.get::<_, i64>(7)? != 0,
                    total_vouchers: 0,
                    sold_vouchers: 0,
                    remaining_vouchers: 0,
                    batches_count: 0,
                    prints_count: 0,
                    unsettled_count: 0,
                    unsettled_gross: 0.0,
                    unsettled_commission: 0.0,
                    unsettled_net: 0.0,
                    total_settled_net: 0.0,
                    total_payments: 0.0,
                    balance_due: 0.0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut map: HashMap<i64, PosInventorySummary> =
            resellers.into_iter().map(|s| (s.pos_id, s)).collect();

        // Batches & print counts
        let mut b_stmt = conn.prepare(
            "SELECT reseller_id, COUNT(*), COALESCE(SUM(print_count), 0)
             FROM batches
             WHERE reseller_id IS NOT NULL
               AND (?1 = 0 OR is_archived = 0)
             GROUP BY reseller_id",
        )?;
        let b_rows = b_stmt.query_map(params![if ignore_archived { 1 } else { 0 }], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in b_rows.flatten() {
            if let Some(entry) = map.get_mut(&row.0) {
                entry.batches_count = row.1;
                entry.prints_count = row.2;
            }
        }

        // Voucher inventory counts
        let mut v_stmt = conn.prepare(
            "SELECT reseller_id,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN first_login_at IS NOT NULL OR status != 'unused' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'unused' THEN 1 ELSE 0 END), 0)
             FROM vouchers
             WHERE reseller_id IS NOT NULL
               AND (?1 = 0 OR is_archived = 0)
             GROUP BY reseller_id",
        )?;
        let v_rows = v_stmt.query_map(params![if ignore_archived { 1 } else { 0 }], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        for row in v_rows.flatten() {
            if let Some(entry) = map.get_mut(&row.0) {
                entry.total_vouchers = row.1;
                entry.sold_vouchers = row.2;
                entry.remaining_vouchers = row.3;
            }
        }

        // Unsettled sold paid vouchers grouped per reseller + profile for exact commission math
        let mut u_stmt = conn.prepare(
            "SELECT v.reseller_id,
                    COUNT(*),
                    CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                    p.commission_value,
                    p.commission_mode
             FROM vouchers v
             JOIN profiles p ON p.id = v.profile_id
             WHERE v.reseller_id IS NOT NULL
               AND v.settlement_id IS NULL
               AND v.first_login_at IS NOT NULL
               AND v.is_free_promo = 0
             GROUP BY v.reseller_id, p.id",
        )?;
        let u_rows = u_stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        for row in u_rows.flatten() {
            if let Some(entry) = map.get_mut(&row.0) {
                let cnt = row.1;
                let price = row.2;
                let comm_each = compute_card_commission(
                    price,
                    entry.commission_percent,
                    &entry.commission_mode,
                    row.3,
                    &row.4,
                );
                let gross = price * cnt as f64;
                let comm = comm_each * cnt as f64;
                entry.unsettled_count += cnt;
                entry.unsettled_gross += gross;
                entry.unsettled_commission += comm;
                entry.unsettled_net += (gross - comm).max(0.0);
            }
        }

        // Financial ledger settled net + payments + adjustments per reseller (respecting reversals)
        let mut f_stmt = conn.prepare(
            "SELECT reseller_id,
                    COALESCE(SUM(CASE WHEN entry_type = 'reseller_settlement' OR (entry_type = 'reversal' AND category = 'reseller_settlement') THEN amount ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN entry_type = 'reseller_payment' OR (entry_type = 'reversal' AND category = 'reseller_payment') THEN amount ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN entry_type = 'adjustment' OR (entry_type = 'reversal' AND category = 'adjustment') THEN amount ELSE 0 END), 0)
             FROM financial_ledger
             WHERE reseller_id IS NOT NULL
             GROUP BY reseller_id",
        )?;
        let mut adj_map: HashMap<i64, f64> = HashMap::new();
        let f_rows = f_stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
            ))
        })?;
        for row in f_rows.flatten() {
            if let Some(entry) = map.get_mut(&row.0) {
                entry.total_settled_net = row.1;
                entry.total_payments = row.2;
                adj_map.insert(row.0, row.3);
            }
        }

        let mut list: Vec<PosInventorySummary> = map.into_values().collect();
        for item in &mut list {
            let adj = adj_map.get(&item.pos_id).copied().unwrap_or(0.0);
            item.balance_due = item.total_settled_net + item.unsettled_net - item.total_payments + adj;
        }
        list.sort_by_key(|x| x.pos_id);
        Ok(list)
    })
    .await
}

/// Detailed POS batch/profile breakdown + average card request calculations.
pub async fn get_pos_breakdown(
    pool: &Arc<ReadPool>,
    pos_id: i64,
    group_by: &str,
    ignore_archived: bool,
    from_ts: Option<i64>,
    to_ts: Option<i64>,
) -> Result<Option<PosDetailBreakdown>> {
    let mode = if group_by == "profile" {
        "profile".to_string()
    } else {
        "batch".to_string()
    };
    pool.run(move |conn| {
        let pos_opt = conn
            .query_row(
                "SELECT name, commission_percent, commission_mode FROM resellers WHERE id = ?1",
                params![pos_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?;
        let Some((pos_name, pos_cv, pos_cm)) = pos_opt else {
            return Ok(None);
        };

        let mut b_stmt = conn.prepare(
            "SELECT b.id, b.batch_code, p.name, b.print_count, b.created_at,
                    CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                    p.commission_value, p.commission_mode,
                    COUNT(v.id),
                    COALESCE(SUM(CASE WHEN v.first_login_at IS NOT NULL OR v.status != 'unused' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN v.status = 'unused' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN (v.first_login_at IS NOT NULL OR v.status != 'unused') AND v.is_free_promo = 0 THEN 1 ELSE 0 END), 0)
             FROM batches b
             JOIN profiles p ON p.id = b.profile_id
             LEFT JOIN vouchers v ON v.batch_id = b.id
             WHERE b.reseller_id = ?1
               AND (?2 = 0 OR b.is_archived = 0)
               AND (?3 IS NULL OR b.created_at >= ?3)
               AND (?4 IS NULL OR b.created_at <= ?4)
             GROUP BY b.id
             ORDER BY b.created_at DESC",
        )?;

        struct BatchStat {
            batch_id: i64,
            batch_code: String,
            profile_name: String,
            print_count: i64,
            created_at: i64,
            total_cards: i64,
            sold_cards: i64,
            remaining_cards: i64,
            gross: f64,
            comm: f64,
        }

        let arch_flag = if ignore_archived { 1 } else { 0 };
        let b_rows = b_stmt
            .query_map(params![pos_id, arch_flag, from_ts, to_ts], |r| {
                let price: f64 = r.get(5)?;
                let prof_cv: f64 = r.get(6)?;
                let prof_cm: String = r.get(7)?;
                let paid_sold: i64 = r.get(11)?;
                let comm_each = compute_card_commission(price, pos_cv, &pos_cm, prof_cv, &prof_cm);
                Ok(BatchStat {
                    batch_id: r.get(0)?,
                    batch_code: r.get(1)?,
                    profile_name: r.get(2)?,
                    print_count: r.get(3)?,
                    created_at: r.get(4)?,
                    total_cards: r.get(8)?,
                    sold_cards: r.get(9)?,
                    remaining_cards: r.get(10)?,
                    gross: price * paid_sold as f64,
                    comm: comm_each * paid_sold as f64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let total_requests = b_rows.len() as i64;
        let total_cards: i64 = b_rows.iter().map(|b| b.total_cards).sum();
        let avg_cards_per_request = if total_requests > 0 {
            total_cards as f64 / total_requests as f64
        } else {
            0.0
        };

        let span_days = match (from_ts, to_ts) {
            (Some(f), Some(t)) if t >= f => ((t - f) as f64 / 86_400.0).ceil().max(1.0),
            _ => {
                if b_rows.is_empty() {
                    1.0
                } else {
                    let min_t = b_rows.iter().map(|b| b.created_at).min().unwrap_or(0);
                    let max_t = b_rows.iter().map(|b| b.created_at).max().unwrap_or(min_t);
                    ((max_t - min_t) as f64 / 86_400.0).ceil().max(1.0)
                }
            }
        };
        let avg_cards_per_day = total_cards as f64 / span_days;

        let rows = if mode == "profile" {
            let mut pmap: HashMap<String, PosBatchBreakdownItem> = HashMap::new();
            for b in b_rows {
                let e = pmap
                    .entry(b.profile_name.clone())
                    .or_insert_with(|| PosBatchBreakdownItem {
                        group_key: b.profile_name.clone(),
                        label: b.profile_name.clone(),
                        profile_name: b.profile_name.clone(),
                        batches_or_prints: 0,
                        total_cards: 0,
                        sold_cards: 0,
                        remaining_cards: 0,
                        gross_sales: 0.0,
                        commission_amount: 0.0,
                        net_sales: 0.0,
                        last_date: b.created_at,
                    });
                e.batches_or_prints += 1;
                e.total_cards += b.total_cards;
                e.sold_cards += b.sold_cards;
                e.remaining_cards += b.remaining_cards;
                e.gross_sales += b.gross;
                e.commission_amount += b.comm;
                e.net_sales = (e.gross_sales - e.commission_amount).max(0.0);
                if b.created_at > e.last_date {
                    e.last_date = b.created_at;
                }
            }
            let mut out: Vec<PosBatchBreakdownItem> = pmap.into_values().collect();
            out.sort_by(|a, b| b.total_cards.cmp(&a.total_cards));
            out
        } else {
            b_rows
                .into_iter()
                .map(|b| PosBatchBreakdownItem {
                    group_key: b.batch_id.to_string(),
                    label: b.batch_code,
                    profile_name: b.profile_name,
                    batches_or_prints: b.print_count,
                    total_cards: b.total_cards,
                    sold_cards: b.sold_cards,
                    remaining_cards: b.remaining_cards,
                    gross_sales: b.gross,
                    commission_amount: b.comm,
                    net_sales: (b.gross - b.comm).max(0.0),
                    last_date: b.created_at,
                })
                .collect()
        };

        Ok(Some(PosDetailBreakdown {
            pos_id,
            pos_name,
            group_by: mode,
            avg_cards_per_request,
            avg_cards_per_day,
            total_requests,
            total_cards,
            rows,
        }))
    })
    .await
}

pub async fn preview_pos_settlement(
    pool: &Arc<ReadPool>,
    pos_id: i64,
) -> Result<Option<SettlementPreview>> {
    pool.run(move |conn| {
        let pos_opt = conn
            .query_row(
                "SELECT name, commission_percent, commission_mode FROM resellers WHERE id = ?1",
                params![pos_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?;
        let Some((pos_name, pos_cv, pos_cm)) = pos_opt else {
            return Ok(None);
        };

        let mut stmt = conn.prepare(
            "SELECT CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                    p.commission_value, p.commission_mode, v.first_login_at
             FROM vouchers v
             JOIN profiles p ON p.id = v.profile_id
             WHERE v.reseller_id = ?1
               AND v.settlement_id IS NULL
               AND v.first_login_at IS NOT NULL
               AND v.is_free_promo = 0",
        )?;
        let rows = stmt.query_map(params![pos_id], |r| {
            Ok((
                r.get::<_, f64>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        })?;

        let mut count = 0i64;
        let mut gross = 0.0;
        let mut comm = 0.0;
        let mut min_t: Option<i64> = None;
        let mut max_t: Option<i64> = None;
        for row in rows {
            let (price, p_cv, p_cm, ts_opt) = row?;
            count += 1;
            gross += price;
            comm += compute_card_commission(price, pos_cv, &pos_cm, p_cv, &p_cm);
            if let Some(ts) = ts_opt {
                min_t = Some(min_t.map_or(ts, |m| m.min(ts)));
                max_t = Some(max_t.map_or(ts, |m| m.max(ts)));
            }
        }
        Ok(Some(SettlementPreview {
            pos_id,
            pos_name,
            commission_percent: pos_cv,
            commission_mode: pos_cm,
            unsettled_vouchers: count,
            gross_amount: gross,
            commission_amount: comm,
            net_amount: (gross - comm).max(0.0),
            from_first_login_at: min_t,
            to_first_login_at: max_t,
        }))
    })
    .await
}

pub async fn list_ledger_entries(
    pool: &Arc<ReadPool>,
    reseller_id: Option<i64>,
    entry_type: Option<String>,
    limit: i64,
) -> Result<Vec<FinancialLedgerEntry>> {
    let lim = limit.clamp(10, 500);
    pool.run(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT f.id, f.entry_type, f.reseller_id, r.name, f.batch_id, f.amount,
                    f.category, f.note, f.reversed_entry_id,
                    EXISTS(SELECT 1 FROM financial_ledger rev WHERE rev.reversed_entry_id = f.id),
                    f.created_by, u.username, f.created_at
             FROM financial_ledger f
             LEFT JOIN resellers r ON r.id = f.reseller_id
             LEFT JOIN admin_users u ON u.id = f.created_by
             WHERE (?1 IS NULL OR f.reseller_id = ?1)
               AND (?2 IS NULL OR TRIM(?2) = '' OR f.entry_type = ?2)
             ORDER BY f.id DESC
             LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![reseller_id, entry_type, lim], |r| {
                Ok(FinancialLedgerEntry {
                    id: r.get(0)?,
                    entry_type: r.get(1)?,
                    reseller_id: r.get(2)?,
                    pos_name: r.get(3)?,
                    batch_id: r.get(4)?,
                    amount: r.get(5)?,
                    category: r.get(6)?,
                    note: r.get(7)?,
                    reversed_entry_id: r.get(8)?,
                    is_reversed: r.get::<_, i64>(9)? != 0,
                    created_by: r.get(10)?,
                    created_by_name: r.get(11)?,
                    created_at: r.get(12)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .await
}

pub async fn get_finance_summary(
    pool: &Arc<ReadPool>,
    scope_reseller_id: Option<i64>,
) -> Result<FinanceSummary> {
    let summaries = get_pos_inventory_summary(pool, scope_reseller_id, false).await?;
    let outstanding_receivables: f64 = summaries.iter().map(|s| s.balance_due.max(0.0)).sum();

    pool.run(move |conn| {
        let (payments, expenses, adjustments): (f64, f64, f64) = conn.query_row(
            "SELECT COALESCE(SUM(CASE WHEN entry_type = 'reseller_payment' OR (entry_type = 'reversal' AND category = 'reseller_payment') THEN amount ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN entry_type = 'expense' OR (entry_type = 'reversal' AND category = 'expense') THEN amount ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN entry_type = 'adjustment' OR (entry_type = 'reversal' AND category = 'adjustment') THEN amount ELSE 0 END), 0)
             FROM financial_ledger
             WHERE (?1 IS NULL OR reseller_id = ?1)",
            params![scope_reseller_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;

        let mut stmt = conn.prepare(
            "SELECT COALESCE(r.commission_percent, 0), COALESCE(r.commission_mode, 'percent'),
                    CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                    p.commission_value, p.commission_mode, COUNT(*)
             FROM vouchers v
             JOIN profiles p ON p.id = v.profile_id
             LEFT JOIN resellers r ON r.id = v.reseller_id
             WHERE v.settlement_id IS NOT NULL
               AND v.is_free_promo = 0
               AND (?1 IS NULL OR v.reseller_id = ?1)
             GROUP BY v.reseller_id, p.id",
        )?;
        let rows = stmt.query_map(params![scope_reseller_id], |r| {
            Ok((
                r.get::<_, f64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut total_settled_gross = 0.0;
        let mut total_commissions = 0.0;
        for row in rows.flatten() {
            let cnt = row.5 as f64;
            let price = row.2;
            let comm = compute_card_commission(price, row.0, &row.1, row.3, &row.4);
            total_settled_gross += price * cnt;
            total_commissions += comm * cnt;
        }

        let cash_balance = payments - expenses + adjustments;
        Ok(FinanceSummary {
            total_settled_gross,
            total_commissions,
            total_payments_received: payments,
            total_expenses: expenses,
            total_adjustments: adjustments,
            cash_balance,
            outstanding_receivables,
        })
    })
    .await
}

pub async fn build_pos_statement(
    pool: &Arc<ReadPool>,
    pos_id: i64,
    currency: String,
    now: i64,
) -> Result<Option<PosStatementResponse>> {
    let mut list = get_pos_inventory_summary(pool, Some(pos_id), false).await?;
    let Some(summary) = list.pop() else {
        return Ok(None);
    };
    let preview = preview_pos_settlement(pool, pos_id)
        .await?
        .unwrap_or(SettlementPreview {
            pos_id,
            pos_name: summary.name.clone(),
            commission_percent: summary.commission_percent,
            commission_mode: summary.commission_mode.clone(),
            unsettled_vouchers: 0,
            gross_amount: 0.0,
            commission_amount: 0.0,
            net_amount: 0.0,
            from_first_login_at: None,
            to_first_login_at: None,
        });
    let breakdown = get_pos_breakdown(pool, pos_id, "batch", false, None, None).await?;
    let ledger = list_ledger_entries(pool, Some(pos_id), None, 200).await?;
    Ok(Some(PosStatementResponse {
        summary,
        settlement_preview: preview,
        batches: breakdown.map(|b| b.rows).unwrap_or_default(),
        ledger,
        generated_at: now,
        currency,
    }))
}
