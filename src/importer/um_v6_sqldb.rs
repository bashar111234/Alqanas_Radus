//! Direct SQLite (`sqldb`) importer for MikroTik User Manager v6 (e.g. RouterOS 6.49.x).
//! Handles real `sqldb` quirks: text stored as BLOBs, prices scaled x100, expired users with
//! `actualProfileId = -1` resolved through `userprofile`, 4-byte binary IPv4 BLOBs,
//! `pparts` + `limitation` joins, and optional historical `session` -> `session_history`.

use crate::importer::um_v6::ParsedImportBundle;
use crate::importer::{
    infer_voucher_status, parse_ros_bytes, parse_ros_duration_sec, ImportedProfileSpec,
    ImportedVoucherRecord,
};
use crate::models::{HistoricalSessionInsert, ProfileUmExtras, VoucherUmExtras};
use anyhow::{bail, Context, Result};
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;

pub struct ParsedSqldbBundle {
    pub bundle: ParsedImportBundle,
    pub profile_extras: HashMap<String, ProfileUmExtras>,
    pub voucher_extras: HashMap<String, VoucherUmExtras>,
    pub sessions: Vec<HistoricalSessionInsert>,
    pub retired_codes: Vec<String>,
}

/// Safely extract a UTF-8 string whether SQLite stores it as `Text`, `Blob`, `Integer`, `Real`, or `Null`.
pub fn get_text_or_blob(row: &rusqlite::Row<'_>, idx: usize) -> String {
    match row.get_ref(idx) {
        Ok(ValueRef::Blob(b)) => String::from_utf8_lossy(b).trim_matches('\0').trim().to_string(),
        Ok(ValueRef::Text(t)) => String::from_utf8_lossy(t).trim_matches('\0').trim().to_string(),
        Ok(ValueRef::Integer(n)) => n.to_string(),
        Ok(ValueRef::Real(f)) => f.to_string(),
        _ => String::new(),
    }
}

pub fn get_opt_text_or_blob(row: &rusqlite::Row<'_>, idx: usize) -> Option<String> {
    let s = get_text_or_blob(row, idx);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn get_i64_flex(row: &rusqlite::Row<'_>, idx: usize) -> i64 {
    match row.get_ref(idx) {
        Ok(ValueRef::Integer(n)) => n,
        Ok(ValueRef::Real(f)) => f.round() as i64,
        Ok(ValueRef::Blob(b)) => {
            let s = String::from_utf8_lossy(b);
            let t = s.trim_matches('\0').trim();
            t.parse::<i64>().unwrap_or_else(|_| parse_ros_bytes(t))
        }
        Ok(ValueRef::Text(t)) => {
            let s = String::from_utf8_lossy(t);
            let tr = s.trim_matches('\0').trim();
            tr.parse::<i64>().unwrap_or_else(|_| parse_ros_bytes(tr))
        }
        _ => 0,
    }
}

fn get_duration_flex(row: &rusqlite::Row<'_>, idx: usize) -> i64 {
    match row.get_ref(idx) {
        Ok(ValueRef::Integer(n)) => n.max(0),
        Ok(ValueRef::Real(f)) => (f.round() as i64).max(0),
        Ok(ValueRef::Blob(b)) => {
            let s = String::from_utf8_lossy(b);
            let t = s.trim_matches('\0').trim();
            t.parse::<i64>().unwrap_or_else(|_| parse_ros_duration_sec(t)).max(0)
        }
        Ok(ValueRef::Text(t)) => {
            let s = String::from_utf8_lossy(t);
            let tr = s.trim_matches('\0').trim();
            tr.parse::<i64>().unwrap_or_else(|_| parse_ros_duration_sec(tr)).max(0)
        }
        _ => 0,
    }
}

/// Decode 4-byte binary IPv4 BLOB (e.g. `ac 10 00 bd` -> `"172.16.0.189"`) or fallback ASCII IP text.
pub fn decode_ipv4_blob(row: &rusqlite::Row<'_>, idx: usize) -> Option<String> {
    match row.get_ref(idx) {
        Ok(ValueRef::Blob(b)) if b.len() == 4 => {
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            if ip.is_unspecified() {
                None
            } else {
                Some(ip.to_string())
            }
        }
        Ok(ValueRef::Blob(b)) => {
            let s = String::from_utf8_lossy(b).trim_matches('\0').trim().to_string();
            s.parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| ip.to_string())
        }
        Ok(ValueRef::Text(t)) => {
            let s = String::from_utf8_lossy(t).trim_matches('\0').trim().to_string();
            s.parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| ip.to_string())
        }
        Ok(ValueRef::Integer(n)) if n > 0 && n <= u32::MAX as i64 => {
            let ip = Ipv4Addr::from(n as u32);
            if ip.is_unspecified() {
                None
            } else {
                Some(ip.to_string())
            }
        }
        _ => None,
    }
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND LOWER(name)=LOWER(?1))",
        [name],
        |r| r.get::<_, bool>(0),
    )
    .unwrap_or(false)
}

fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info(\"{table}\")")) else {
        return set;
    };
    if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) {
        for c in rows.flatten() {
            set.insert(c.to_lowercase());
        }
    }
    set
}

fn pick_col(cols: &HashSet<String>, candidates: &[&str], fallback_sql: &str) -> String {
    for &c in candidates {
        if cols.contains(&c.to_lowercase()) {
            return format!("\"{c}\"");
        }
    }
    fallback_sql.to_string()
}

#[derive(Debug, Default, Clone)]
struct LimitationSpec {
    download_limit_bytes: i64,
    upload_limit_bytes: i64,
    transfer_limit_bytes: i64,
    uptime_limit_sec: i64,
    rate_limit: Option<String>,
    group_name: Option<String>,
    ip_pool: Option<String>,
    addr_list: Option<String>,
}

#[derive(Debug, Clone)]
struct LatestUserProfile {
    profile_id: i64,
    activated: Option<i64>,
    end_time: Option<i64>,
    state: i64,
    price_scaled: i64,
}

/// Decode optional MAC address from UTF-8 text/BLOB or 6-byte raw BLOB, ignoring zero MACs.
fn decode_mac_flex(row: &rusqlite::Row<'_>, idx: usize) -> Option<String> {
    if let Ok(ValueRef::Blob(b)) = row.get_ref(idx) {
        if b.len() == 6 {
            if b.iter().all(|&x| x == 0) {
                return None;
            }
            return Some(format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                b[0], b[1], b[2], b[3], b[4], b[5]
            ));
        }
    }
    get_opt_text_or_blob(row, idx).filter(|m| m != "00:00:00:00:00:00" && !m.is_empty())
}

/// Parse RouterOS v6 User Manager `sqldb` SQLite file cleanly.
pub fn parse_um_v6_sqldb(
    sqlite_path: &Path,
    default_profile: &str,
    import_sessions: bool,
    now: i64,
) -> Result<ParsedSqldbBundle> {
    parse_um_v6_sqldb_with_options(sqlite_path, default_profile, import_sessions, false, now)
}

/// Parse RouterOS v6 User Manager `sqldb` SQLite file with explicit `retire_expired` toggle.
pub fn parse_um_v6_sqldb_with_options(
    sqlite_path: &Path,
    default_profile: &str,
    import_sessions: bool,
    retire_expired: bool,
    now: i64,
) -> Result<ParsedSqldbBundle> {
    let conn = Connection::open_with_flags(sqlite_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("تعذر فتح قاعدة بيانات sqldb: {}", sqlite_path.display()))?;

    if !table_exists(&conn, "user") {
        bail!("قاعدة البيانات المرفوعة لا تحتوي على جدول user الخاص بـ User Manager v6");
    }

    let mut warnings = Vec::new();

    // 1. Read limitations table
    let mut limits_by_id: HashMap<i64, LimitationSpec> = HashMap::new();
    if table_exists(&conn, "limitation") {
        let cols = table_columns(&conn, "limitation");
        let sql = format!(
            "SELECT {id}, {dl}, {ul}, {tr}, {up}, {rl}, {grp}, {pool}, {al} FROM limitation",
            id = pick_col(&cols, &["id"], "rowid"),
            dl = pick_col(&cols, &["downloadLimit", "download_limit"], "0"),
            ul = pick_col(&cols, &["uploadLimit", "upload_limit"], "0"),
            tr = pick_col(&cols, &["transferLimit", "transfer_limit"], "0"),
            up = pick_col(&cols, &["uptimeLimit", "uptime_limit"], "0"),
            rl = pick_col(&cols, &["rateLimit", "rate_limit"], "NULL"),
            grp = pick_col(&cols, &["groupName", "group_name"], "NULL"),
            pool = pick_col(&cols, &["ipPool", "ip_pool"], "NULL"),
            al = pick_col(&cols, &["addrList", "addr_list"], "NULL"),
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let id = get_i64_flex(r, 0);
                let rate_raw = get_opt_text_or_blob(r, 5).filter(|s| s != "0");
                let spec = LimitationSpec {
                    download_limit_bytes: get_i64_flex(r, 1).max(0),
                    upload_limit_bytes: get_i64_flex(r, 2).max(0),
                    transfer_limit_bytes: get_i64_flex(r, 3).max(0),
                    uptime_limit_sec: get_duration_flex(r, 4),
                    rate_limit: rate_raw,
                    group_name: get_opt_text_or_blob(r, 6),
                    ip_pool: get_opt_text_or_blob(r, 7),
                    addr_list: get_opt_text_or_blob(r, 8),
                };
                Ok((id, spec))
            }) {
                for (id, spec) in rows.flatten() {
                    limits_by_id.insert(id, spec);
                }
            }
        }
    }

    // 2. Read pparts (profileId -> limitations + time window)
    struct PPartRow {
        limit_id: i64,
        from_time: i64,
        till_time: i64,
        weekdays: i64,
    }
    let mut pparts_by_profile: HashMap<i64, Vec<PPartRow>> = HashMap::new();
    if table_exists(&conn, "pparts") {
        let cols = table_columns(&conn, "pparts");
        let sql = format!(
            "SELECT {pid}, {lid}, {ft}, {tt}, {wd} FROM pparts",
            pid = pick_col(&cols, &["profileId", "profile_id"], "0"),
            lid = pick_col(&cols, &["limitId", "limit_id"], "0"),
            ft = pick_col(&cols, &["fromTime", "from_time"], "0"),
            tt = pick_col(&cols, &["tillTime", "till_time"], "86400"),
            wd = pick_col(&cols, &["weekdays"], "127"),
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    get_i64_flex(r, 0),
                    PPartRow {
                        limit_id: get_i64_flex(r, 1),
                        from_time: get_i64_flex(r, 2),
                        till_time: get_i64_flex(r, 3),
                        weekdays: get_i64_flex(r, 4),
                    },
                ))
            }) {
                for (pid, part) in rows.flatten() {
                    pparts_by_profile.entry(pid).or_default().push(part);
                }
            }
        }
    }

    // 3. Read profile table
    let mut profiles_by_id: HashMap<i64, ImportedProfileSpec> = HashMap::new();
    let mut profiles_by_name_lower: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut profile_extras: HashMap<String, ProfileUmExtras> = HashMap::new();

    if table_exists(&conn, "profile") {
        let cols = table_columns(&conn, "profile");
        let sql = format!(
            "SELECT {id}, {name}, {val}, {starts}, {price}, {nfu}, {sh} FROM profile",
            id = pick_col(&cols, &["id"], "rowid"),
            name = pick_col(&cols, &["name"], "''"),
            val = pick_col(&cols, &["validity"], "0"),
            starts = pick_col(&cols, &["startsAt", "starts_at"], "'logon'"),
            price = pick_col(&cols, &["price"], "0"),
            nfu = pick_col(&cols, &["nameForUser", "name_for_user"], "''"),
            sh = pick_col(&cols, &["sharedUsers", "shared_users"], "1"),
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            let pid = get_i64_flex(r, 0);
            let pname = get_text_or_blob(r, 1);
            let validity_sec = get_duration_flex(r, 2);
            let _starts_at = get_text_or_blob(r, 3);
            let price_raw = get_i64_flex(r, 4);
            let price = (price_raw as f64) / 100.0;
            let _name_for_user = get_text_or_blob(r, 5);
            let shared_users = get_i64_flex(r, 6).max(1);
            Ok((pid, pname, validity_sec, price, shared_users))
        })?;

        for row in rows.flatten() {
            let (pid, pname, validity_sec, price, shared_users) = row;
            if pname.is_empty() {
                continue;
            }
            let mut dl_lim = 0i64;
            let mut ul_lim = 0i64;
            let mut tr_lim = 0i64;
            let mut up_lim = 0i64;
            let mut group_name: Option<String> = None;
            let mut rate_limit: Option<String> = None;
            let mut framed_pool: Option<String> = None;
            let mut address_list: Option<String> = None;
            let mut tw_enabled = false;
            let mut tw_json: Option<String> = None;

            if let Some(parts) = pparts_by_profile.get(&pid) {
                for p in parts {
                    if let Some(lim) = limits_by_id.get(&p.limit_id) {
                        dl_lim = dl_lim.max(lim.download_limit_bytes);
                        ul_lim = ul_lim.max(lim.upload_limit_bytes);
                        tr_lim = tr_lim.max(lim.transfer_limit_bytes);
                        up_lim = up_lim.max(lim.uptime_limit_sec);
                        if group_name.is_none() {
                            group_name = lim.group_name.clone();
                        }
                        if rate_limit.is_none() {
                            rate_limit = lim.rate_limit.clone();
                        }
                        if framed_pool.is_none() {
                            framed_pool = lim.ip_pool.clone();
                        }
                        if address_list.is_none() {
                            address_list = lim.addr_list.clone();
                        }
                    }
                    if p.from_time > 0 || (p.till_time > 0 && p.till_time < 86399) {
                        tw_enabled = true;
                        let sh = p.from_time / 3600;
                        let sm = (p.from_time % 3600) / 60;
                        let eh = (p.till_time / 3600).min(23);
                        let em = ((p.till_time % 3600) / 60).min(59);
                        let _ = p.weekdays;
                        tw_json = Some(
                            serde_json::json!({
                                "start": format!("{sh:02}:{sm:02}"),
                                "end": format!("{eh:02}:{em:02}"),
                            })
                            .to_string(),
                        );
                    }
                }
            }

            let mk_group = group_name.unwrap_or_else(|| pname.clone());
            let spec = ImportedProfileSpec {
                name: pname.clone(),
                mikrotik_group: mk_group,
                price,
                validity_sec,
                uptime_limit_sec: up_lim,
                quota_limit_bytes: tr_lim,
                shared_users,
            };
            profiles_by_id.insert(pid, spec.clone());
            profiles_by_name_lower.insert(pname.to_lowercase(), spec);
            profile_extras.insert(
                pname.to_lowercase(),
                ProfileUmExtras {
                    download_limit_bytes: dl_lim,
                    upload_limit_bytes: ul_lim,
                    rate_limit,
                    framed_pool,
                    address_list,
                    time_window_enabled: tw_enabled,
                    allowed_hours_json: tw_json,
                },
            );
        }
    }

    // 4. Read userprofile table (authoritative fallback for expired users with actualProfileId = -1)
    let mut latest_up_by_user: HashMap<i64, LatestUserProfile> = HashMap::new();
    if table_exists(&conn, "userprofile") {
        let cols = table_columns(&conn, "userprofile");
        let sql = format!(
            "SELECT {id}, {uid}, {pid}, {act}, {end_t}, {st}, {pr} FROM userprofile ORDER BY {id} ASC",
            id = pick_col(&cols, &["id"], "rowid"),
            uid = pick_col(&cols, &["userId", "user_id"], "0"),
            pid = pick_col(&cols, &["profileId", "profile_id"], "-1"),
            act = pick_col(&cols, &["activated"], "0"),
            end_t = pick_col(&cols, &["endTime", "end_time"], "0"),
            st = pick_col(&cols, &["state"], "0"),
            pr = pick_col(&cols, &["price"], "0"),
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let uid = get_i64_flex(r, 1);
                let act = get_i64_flex(r, 3);
                let end_t = get_i64_flex(r, 4);
                Ok((
                    uid,
                    LatestUserProfile {
                        profile_id: get_i64_flex(r, 2),
                        activated: if act > 0 { Some(act) } else { None },
                        end_time: if end_t > 0 { Some(end_t) } else { None },
                        state: get_i64_flex(r, 5),
                        price_scaled: get_i64_flex(r, 6),
                    },
                ))
            }) {
                for (uid, up) in rows.flatten() {
                    latest_up_by_user.insert(uid, up);
                }
            }
        }
    }

    // 5. Read user table
    let ucols = table_columns(&conn, "user");
    let u_sql = format!(
        "SELECT {id}, {uname}, {pw}, {apid}, {apname}, {up}, {dl}, {ul}, {dis}, {mac}, {cmt}, {lip}, {et}, {pt}, {lsa}, {lmac} FROM \"user\"",
        id = pick_col(&ucols, &["id"], "rowid"),
        uname = pick_col(&ucols, &["username", "name"], "''"),
        pw = pick_col(&ucols, &["password"], "NULL"),
        apid = pick_col(&ucols, &["actualProfileId", "actual_profile_id"], "-1"),
        apname = pick_col(&ucols, &["actualProfileName", "actual_profile_name"], "''"),
        up = pick_col(&ucols, &["uptimeUsed", "uptime_used"], "0"),
        dl = pick_col(&ucols, &["downloadUsed", "download_used"], "0"),
        ul = pick_col(&ucols, &["uploadUsed", "upload_used"], "0"),
        dis = pick_col(&ucols, &["disabled"], "0"),
        mac = pick_col(&ucols, &["callerId", "caller_id", "callingStationId"], "NULL"),
        cmt = pick_col(&ucols, &["comment"], "NULL"),
        lip = pick_col(&ucols, &["lastIp", "last_ip"], "NULL"),
        et = pick_col(&ucols, &["endTime", "end_time"], "0"),
        pt = pick_col(&ucols, &["profileTillTime", "profile_till_time", "tillTime"], "0"),
        lsa = pick_col(&ucols, &["lastSeenAt", "last_seen_at", "lastSeen"], "0"),
        lmac = pick_col(&ucols, &["lastMAC", "last_mac", "lastMac"], "NULL"),
    );

    let mut u_stmt = conn.prepare(&u_sql)?;
    let mut vouchers = Vec::new();
    let mut retired_codes = Vec::new();
    let mut voucher_extras: HashMap<String, VoucherUmExtras> = HashMap::new();
    let mut users_by_id: HashMap<i64, String> = HashMap::new();
    let mut fallback_profile_count = 0usize;

    let u_rows = u_stmt.query_map([], |r| {
        let uid = get_i64_flex(r, 0);
        let username = get_text_or_blob(r, 1);
        let password = get_opt_text_or_blob(r, 2);
        let actual_pid = get_i64_flex(r, 3);
        let actual_pname = get_text_or_blob(r, 4);
        let uptime_used_sec = get_duration_flex(r, 5);
        // Accounting byte direction: downloadUsed -> bytes_out (Xmit), uploadUsed -> bytes_in (Recv)
        let bytes_out = get_i64_flex(r, 6).max(0);
        let bytes_in = get_i64_flex(r, 7).max(0);
        let dis_txt = get_text_or_blob(r, 8).to_ascii_lowercase();
        let disabled = get_i64_flex(r, 8) != 0 || matches!(dis_txt.as_str(), "yes" | "true");
        let locked_mac = get_opt_text_or_blob(r, 9).filter(|m| m != "00:00:00:00:00:00");
        let comment = get_opt_text_or_blob(r, 10);
        let last_ip = decode_ipv4_blob(r, 11);
        let u_end_time = get_i64_flex(r, 12);
        let u_profile_till = get_i64_flex(r, 13);
        let u_last_seen = get_i64_flex(r, 14);
        let last_mac = decode_mac_flex(r, 15);
        Ok((
            uid,
            username,
            password,
            actual_pid,
            actual_pname,
            uptime_used_sec,
            bytes_in,
            bytes_out,
            disabled,
            locked_mac,
            comment,
            last_ip,
            u_end_time,
            u_profile_till,
            u_last_seen,
            last_mac,
        ))
    })?;

    for row in u_rows.flatten() {
        let (
            uid,
            username,
            password,
            actual_pid,
            actual_pname,
            uptime_used_sec,
            bytes_in,
            bytes_out,
            disabled,
            locked_mac,
            comment,
            last_ip,
            u_end_time,
            u_profile_till,
            u_last_seen,
            last_mac,
        ) = row;
        let username = username.trim().to_string();
        if username.is_empty() {
            continue;
        }
        let username_norm = username.to_lowercase();
        users_by_id.insert(uid, username_norm.clone());

        let up_row = latest_up_by_user.get(&uid);
        let raw_profile_name = if !actual_pname.is_empty() {
            Some(actual_pname)
        } else if actual_pid > 0 {
            profiles_by_id.get(&actual_pid).map(|p| p.name.clone())
        } else if let Some(up) = up_row {
            profiles_by_id.get(&up.profile_id).map(|p| p.name.clone())
        } else {
            None
        };

        let expires_at = up_row
            .and_then(|u| u.end_time)
            .or_else(|| if u_profile_till > 0 { Some(u_profile_till) } else { None })
            .or_else(|| if u_end_time > 0 { Some(u_end_time) } else { None });
        let first_login_at = up_row.and_then(|u| u.activated);
        let last_login_at = if u_last_seen > 0 { Some(u_last_seen) } else { None };

        let resolved_spec = raw_profile_name
            .as_deref()
            .and_then(|n| profiles_by_name_lower.get(&n.to_lowercase()));

        let status = if disabled {
            "disabled".to_string()
        } else if up_row.map(|u| u.state == 3).unwrap_or(false) {
            let total_b = bytes_in.saturating_add(bytes_out);
            if resolved_spec.map(|p| p.uptime_limit_sec > 0 && uptime_used_sec >= p.uptime_limit_sec).unwrap_or(false) {
                "expired_uptime".to_string()
            } else if resolved_spec.map(|p| p.quota_limit_bytes > 0 && total_b >= p.quota_limit_bytes).unwrap_or(false) {
                "expired_quota".to_string()
            } else {
                "expired_validity".to_string()
            }
        } else {
            infer_voucher_status(
                false,
                uptime_used_sec,
                bytes_in.saturating_add(bytes_out),
                expires_at,
                resolved_spec,
                now,
            )
        };

        if retire_expired && status.starts_with("expired_") {
            retired_codes.push(username);
            continue;
        }

        let profile_name = raw_profile_name.unwrap_or_else(|| {
            fallback_profile_count += 1;
            default_profile.to_string()
        });

        profiles_by_name_lower
            .entry(profile_name.to_lowercase())
            .or_insert_with(|| ImportedProfileSpec {
                name: profile_name.clone(),
                mikrotik_group: profile_name.clone(),
                price: up_row.map(|u| (u.price_scaled as f64) / 100.0).unwrap_or(0.0),
                validity_sec: 0,
                uptime_limit_sec: 0,
                quota_limit_bytes: 0,
                shared_users: 1,
            });

        let extra_p = profile_extras.get(&profile_name.to_lowercase());
        if first_login_at.is_some()
            || last_login_at.is_some()
            || last_ip.is_some()
            || last_mac.is_some()
            || extra_p.map(|e| e.download_limit_bytes > 0 || e.upload_limit_bytes > 0).unwrap_or(false)
        {
            voucher_extras.insert(
                username_norm.clone(),
                VoucherUmExtras {
                    download_limit_bytes: 0,
                    upload_limit_bytes: 0,
                    framed_ip_address: None,
                    framed_pool: extra_p.and_then(|e| e.framed_pool.clone()),
                    first_login_at,
                    last_login_at,
                    last_ip,
                    last_mac,
                },
            );
        }

        vouchers.push(ImportedVoucherRecord {
            username,
            password,
            profile_name,
            status,
            uptime_used_sec,
            bytes_in,
            bytes_out,
            locked_mac,
            expires_at,
            comment,
        });
    }

    if vouchers.is_empty() && retired_codes.is_empty() {
        bail!("لم يتم العثور على أي كروت داخل جدول user في قاعدة بيانات sqldb");
    }

    // 6. Optional historical session import from `session` table
    let mut sessions = Vec::new();
    if import_sessions && table_exists(&conn, "session") {
        let scols = table_columns(&conn, "session");
        let s_sql = format!(
            "SELECT {uid}, {nport}, {csid}, {ipu}, {ipr}, {asid}, {tc}, {ft}, {tt}, {ut}, {bd}, {bu} FROM session",
            uid = pick_col(&scols, &["userId", "user_id"], "0"),
            nport = pick_col(&scols, &["nasPortId", "nas_port_id"], "NULL"),
            csid = pick_col(&scols, &["callingStationId", "calling_station_id"], "NULL"),
            ipu = pick_col(&scols, &["ipUser", "ip_user"], "NULL"),
            ipr = pick_col(&scols, &["ipRouter", "ip_router"], "NULL"),
            asid = pick_col(&scols, &["acctSessionId", "acct_session_id"], "NULL"),
            tc = pick_col(&scols, &["terminCause", "terminateCause", "termin_cause"], "NULL"),
            ft = pick_col(&scols, &["fromTime", "from_time"], "0"),
            tt = pick_col(&scols, &["tillTime", "till_time"], "0"),
            ut = pick_col(&scols, &["upTime", "up_time"], "0"),
            bd = pick_col(&scols, &["bytesDownload", "bytes_download"], "0"),
            bu = pick_col(&scols, &["bytesUpload", "bytes_upload"], "0"),
        );
        if let Ok(mut stmt) = conn.prepare(&s_sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let uid = get_i64_flex(r, 0);
                let nas_port_id = get_opt_text_or_blob(r, 1);
                let calling_station_id = get_opt_text_or_blob(r, 2);
                let framed_ip = decode_ipv4_blob(r, 3);
                let nas_ip = decode_ipv4_blob(r, 4).unwrap_or_else(|| "0.0.0.0".to_string());
                let acct_session_id = get_opt_text_or_blob(r, 5);
                let terminate_cause = get_opt_text_or_blob(r, 6);
                let started_at = get_i64_flex(r, 7);
                let stopped_at = get_i64_flex(r, 8).max(started_at);
                let duration_sec = get_duration_flex(r, 9);
                let bytes_out = get_i64_flex(r, 10).max(0);
                let bytes_in = get_i64_flex(r, 11).max(0);
                Ok((
                    uid,
                    HistoricalSessionInsert {
                        acct_session_id,
                        username_norm: String::new(),
                        nas_ip,
                        nas_port_id,
                        framed_ip,
                        calling_station_id,
                        started_at,
                        stopped_at,
                        duration_sec,
                        bytes_in,
                        bytes_out,
                        terminate_cause,
                    },
                ))
            }) {
                for (uid, mut s) in rows.flatten() {
                    if let Some(un) = users_by_id.get(&uid) {
                        s.username_norm = un.clone();
                        sessions.push(s);
                    }
                }
            }
        }
    }

    if fallback_profile_count > 0 {
        warnings.push(format!(
            "تم ربط {fallback_profile_count} كرتاً غير مرتبط بباقة داخل sqldb بالباقة الافتراضية."
        ));
    }

    let mut all_profiles: Vec<ImportedProfileSpec> = Vec::with_capacity(profiles_by_name_lower.len());
    let mut seen_names = HashSet::new();
    for p in profiles_by_id.into_values() {
        if seen_names.insert(p.name.to_lowercase()) {
            all_profiles.push(p);
        }
    }
    for (k, p) in profiles_by_name_lower {
        if seen_names.insert(k) {
            all_profiles.push(p);
        }
    }

    Ok(ParsedSqldbBundle {
        bundle: ParsedImportBundle {
            detected_format: "um6_sqldb".to_string(),
            profiles: all_profiles,
            vouchers,
            warnings,
        },
        profile_extras,
        voucher_extras,
        sessions,
        retired_codes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn um6_sqldb_parses_blobs_scaled_prices_expired_userprofile_and_binary_ipv4() {
        let dir = std::env::temp_dir().join(format!("qanas_sqldb_u_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("sqldb");
        let conn = Connection::open(&db_file).unwrap();
        conn.execute_batch(
            "CREATE TABLE limitation (id INTEGER PRIMARY KEY, downloadLimit INTEGER, uploadLimit INTEGER, transferLimit INTEGER, rateLimit BLOB, uptimeLimit INTEGER, groupName BLOB, ipPool BLOB, addrList BLOB);
             CREATE TABLE profile (id INTEGER PRIMARY KEY, name BLOB, validity INTEGER, startsAt BLOB, price INTEGER, nameForUser BLOB, sharedUsers INTEGER);
             CREATE TABLE pparts (id INTEGER PRIMARY KEY, profileId INTEGER, limitId INTEGER, fromTime INTEGER, tillTime INTEGER, weekdays INTEGER);
             CREATE TABLE \"user\" (id INTEGER PRIMARY KEY, username BLOB, password BLOB, actualProfileId INTEGER, actualProfileName BLOB, uptimeUsed INTEGER, downloadUsed INTEGER, uploadUsed INTEGER, disabled INTEGER, callerId BLOB, comment BLOB, lastIp BLOB);
             CREATE TABLE userprofile (id INTEGER PRIMARY KEY, userId INTEGER, profileId INTEGER, activated INTEGER, endTime INTEGER, state INTEGER, price INTEGER);
             CREATE TABLE session (id INTEGER PRIMARY KEY, userId INTEGER, nasPortId BLOB, callingStationId BLOB, ipUser BLOB, ipRouter BLOB, acctSessionId BLOB, terminCause BLOB, fromTime INTEGER, tillTime INTEGER, upTime INTEGER, bytesDownload INTEGER, bytesUpload INTEGER);",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO limitation VALUES (1, 1073741824, 536870912, 0, X'3531326B2F324D', 7200, X'68732D326D', X'706F6F6C2D6D61696E', X'616C6C6F772D616C6C')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profile VALUES (10, X'476F6C642D323030', 2592000, X'6C6F676F6E', 21500, X'476F6C64', 2)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO pparts VALUES (1, 10, 1, 0, 86400, 127)", [])
            .unwrap();
        // Expired card with actualProfileId = -1, resolved via userprofile state=3
        conn.execute(
            "INSERT INTO \"user\" VALUES (101, X'4B415254313031', X'707731', -1, NULL, 3600, 2048, 1024, 0, X'41413A42423A43433A44443A45453A4646', X'74657374', X'AC1000BD')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO userprofile VALUES (501, 101, 10, 1700000000, 1702592000, 3, 21500)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session VALUES (1, 101, X'41502028343029', X'41413A42423A43433A44443A45453A4646', X'AC1000BD', X'C0A85801', X'736573732D31', X'557365722D52657175657374', 1700000100, 1700003700, 3600, 2048, 1024)",
            [],
        )
        .unwrap();
        drop(conn);

        let parsed = parse_um_v6_sqldb(&db_file, "Def", true, 1750000000).unwrap();
        assert_eq!(parsed.bundle.profiles[0].name, "Gold-200");
        assert!((parsed.bundle.profiles[0].price - 215.0).abs() < 0.001);
        assert_eq!(parsed.bundle.profiles[0].mikrotik_group, "hs-2m");
        let ex = parsed.profile_extras.get("gold-200").unwrap();
        assert_eq!(ex.download_limit_bytes, 1_073_741_824);
        assert_eq!(ex.upload_limit_bytes, 536_870_912);
        assert_eq!(ex.framed_pool.as_deref(), Some("pool-main"));

        let v = &parsed.bundle.vouchers[0];
        assert_eq!(v.username, "KART101");
        assert_eq!(v.profile_name, "Gold-200");
        assert_eq!(v.status, "expired_validity");
        assert_eq!(v.bytes_out, 2048); // download
        assert_eq!(v.bytes_in, 1024); // upload
        assert_eq!(v.expires_at, Some(1702592000));

        assert_eq!(parsed.sessions.len(), 1);
        let s = &parsed.sessions[0];
        assert_eq!(s.nas_port_id.as_deref(), Some("AP (40)"));
        assert_eq!(s.framed_ip.as_deref(), Some("172.16.0.189"));
        assert_eq!(s.nas_ip, "192.168.88.1");
        assert_eq!(s.bytes_out, 2048);
        assert_eq!(s.bytes_in, 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
