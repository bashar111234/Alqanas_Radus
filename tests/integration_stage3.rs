use axum::body::Bytes;
use axum::extract::State as AxState;
use axum::routing::post;
use axum::{Json, Router};
use flate2::read::GzDecoder;
use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd, PosInput, ProfileInput, SectorInput, StopSessionCmd};
use qanas_radius::finance::analytics::check_mass_outage_and_notify;
use qanas_radius::models::{ActiveSession, NewVoucherInsert};
use qanas_radius::security;
use qanas_radius::state::AppState;
use qanas_radius::time_guard::date_str_in_tz;
use qanas_radius::web;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qanas_s3_{}_{}_{}",
        name,
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&[u8]>,
    content_type: Option<&str>,
) -> (u16, String, Vec<String>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or(&[]);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));

    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let headers: Vec<String> = head.lines().skip(1).map(|s| s.to_string()).collect();
    (status, resp_body.to_string(), headers)
}

async fn spawn_test_server(name: &str) -> (SocketAddr, Arc<AppState>, String, std::path::PathBuf) {
    let data_dir = temp_dir(name);
    let mut cfg = AppConfig::default();
    cfg.data_dir = data_dir.clone();
    cfg.web_dir = std::path::PathBuf::from("./web");

    let secret = security::load_or_create_session_secret(&cfg.data_dir, None).unwrap();
    let db = DbHandle::open(cfg.db_path(), 4).await.unwrap();
    let now = chrono::Utc::now().timestamp();

    let hash = security::hash_password("admin123").unwrap();
    db.send_write(|reply| DbWriteCmd::SeedAdminIfEmpty {
        username: "admin".to_string(),
        password_hash: hash,
        now,
        reply,
    })
    .await
    .unwrap();
    db.send_write(|reply| DbWriteCmd::SeedDefaultTemplatesIfEmpty { now, reply })
        .await
        .unwrap();

    let boot = db.load_boot_data().await.unwrap();
    let state = AppState::new(cfg, db, secret, boot);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = web::build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (st, _, hdrs) = http_req(
        addr,
        "POST",
        "/api/auth/login",
        None,
        Some(br#"{"username":"admin","password":"admin123"}"#),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, 200);
    let cookie = hdrs
        .iter()
        .find(|h| h.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|h| h.split(':').nth(1))
        .and_then(|v| v.split(';').next())
        .map(|s| s.trim().to_string())
        .unwrap();

    (addr, state, cookie, data_dir)
}

async fn login_cookie(addr: SocketAddr, username: &str, password: &str) -> String {
    let body = serde_json::json!({ "username": username, "password": password }).to_string();
    let (st, _, hdrs) = http_req(
        addr,
        "POST",
        "/api/auth/login",
        None,
        Some(body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, 200, "login failed for {username}");
    hdrs.iter()
        .find(|h| h.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|h| h.split(':').nth(1))
        .and_then(|v| v.split(';').next())
        .map(|s| s.trim().to_string())
        .unwrap()
}

#[tokio::test]
async fn pos_settlement_is_idempotent_and_ledger_is_immutable() {
    let (addr, state, cookie, dir) = spawn_test_server("pos_settle").await;
    let now = chrono::Utc::now().timestamp();

    let profile = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "500YER".to_string(),
                mikrotik_group: "g500".to_string(),
                price: 500.0,
                accounting_price: 500.0,
                printed_price: 500.0,
                commission_value: 0.0,
                commission_mode: "percent".to_string(),
                validity_sec: 86400,
                validity_mode: "first_auth".to_string(),
                uptime_limit_sec: 7200,
                quota_limit_bytes: 0,
                shared_users: 1,
                kick_oldest_on_limit: false,
                lock_mac_on_first_login: false,
                custom_rate_limit: None,
                rate_down_kbps: 0,
                rate_up_kbps: 0,
                address_list: None,
                allowed_hours_json: None,
                time_window_enabled: false,
                stock_alert_enabled: false,
                stock_warn_percent: 70,
                stock_critical_percent: 95,
                default_template_id: None,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(profile.id, profile.clone());

    let pos = state
        .db
        .send_write(|reply| DbWriteCmd::CreatePos {
            input: PosInput {
                name: "بقالة الخير".to_string(),
                pos_code: Some("POS-01".to_string()),
                pos_type: "pos".to_string(),
                phone: None,
                location: None,
                commission_percent: 10.0,
                commission_mode: "percent".to_string(),
                alerts_enabled: true,
                card_prefix: Some("K-".to_string()),
                card_suffix: None,
                is_active: true,
                notes: None,
            },
            now,
            reply,
        })
        .await
        .unwrap();

    // 3 paid + 1 free promo + 1 unused = 5 cards in batch
    let batch = state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "B-POS1".to_string(),
            profile_id: profile.id,
            reseller_id: Some(pos.id),
            prefix: Some("K-".to_string()),
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 500.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: vec![
                NewVoucherInsert { username: "K-101".into(), username_norm: "k-101".into(), ..Default::default() },
                NewVoucherInsert { username: "K-102".into(), username_norm: "k-102".into(), ..Default::default() },
                NewVoucherInsert { username: "K-103".into(), username_norm: "k-103".into(), ..Default::default() },
                NewVoucherInsert { username: "K-104".into(), username_norm: "k-104".into(), is_free_promo: true, promo_code: Some("FREE1".into()), ..Default::default() },
                NewVoucherInsert { username: "K-105".into(), username_norm: "k-105".into(), ..Default::default() },
            ],
            now,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(batch.cards.len(), 5);

    // Activate 3 paid + 1 free promo
    let stat_date = date_str_in_tz(now, "Asia/Aden");
    for uname in ["K-101", "K-102", "K-103", "K-104"] {
        let v = state.db.lookup_voucher_for_auth(uname.into(), uname.to_lowercase(), true).await.unwrap().unwrap();
        state.db.send_write(|reply| DbWriteCmd::ActivateVoucher {
            voucher_id: v.id,
            first_login_at: now - 120,
            expires_at: Some(now + 86400),
            locked_mac: None,
            activation_sector_id: None,
            stat_date: stat_date.clone(),
            profile_id: profile.id,
            reseller_id: Some(pos.id),
            unit_price: 500.0,
            reply,
        }).await.unwrap();
    }

    let (st, body, _) = http_req(addr, "GET", "/api/pos/summary", Some(&cookie), None, None).await;
    assert_eq!(st, 200);
    let summary: serde_json::Value = serde_json::from_str(&body).unwrap();
    let row = &summary[0];
    assert_eq!(row["total_vouchers"].as_i64(), Some(5));
    assert_eq!(row["sold_vouchers"].as_i64(), Some(4));
    assert_eq!(row["remaining_vouchers"].as_i64(), Some(1));
    assert_eq!(row["unsettled_count"].as_i64(), Some(3));
    assert!((row["unsettled_gross"].as_f64().unwrap() - 1500.0).abs() < 0.01);
    assert!((row["unsettled_commission"].as_f64().unwrap() - 150.0).abs() < 0.01);
    assert!((row["unsettled_net"].as_f64().unwrap() - 1350.0).abs() < 0.01);

    // Breakdown & averages
    let (st_bd, body_bd, _) = http_req(addr, "GET", &format!("/api/pos/{}/breakdown?group_by=batch", pos.id), Some(&cookie), None, None).await;
    assert_eq!(st_bd, 200);
    let bd: serde_json::Value = serde_json::from_str(&body_bd).unwrap();
    assert_eq!(bd["total_requests"].as_i64(), Some(1));
    assert_eq!(bd["total_cards"].as_i64(), Some(5));
    assert!((bd["avg_cards_per_request"].as_f64().unwrap() - 5.0).abs() < 0.01);

    // Execute Settlement
    let (st_s1, body_s1, _) = http_req(
        addr,
        "POST",
        &format!("/api/pos/{}/settle", pos.id),
        Some(&cookie),
        Some(r#"{"note":"تسوية أولى"}"#.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_s1, 200);
    let sres: serde_json::Value = serde_json::from_str(&body_s1).unwrap();
    let settlement_ledger_id = sres["ledger_id"].as_i64().unwrap();
    assert_eq!(sres["settled_vouchers"].as_i64(), Some(3));
    assert!((sres["net_amount"].as_f64().unwrap() - 1350.0).abs() < 0.01);

    // Second settlement must reject cleanly (0 unsettled vouchers left)
    let (st_s2, _, _) = http_req(
        addr,
        "POST",
        &format!("/api/pos/{}/settle", pos.id),
        Some(&cookie),
        Some(br#"{}"#),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_s2, 400);

    // Payment (1000) & Expense (200)
    let pay_body = serde_json::json!({ "entry_type": "reseller_payment", "reseller_id": pos.id, "amount": 1000.0, "note": "سند قبض 1" }).to_string();
    let (st_p, _, _) = http_req(addr, "POST", "/api/finance/ledger", Some(&cookie), Some(pay_body.as_bytes()), Some("application/json")).await;
    assert_eq!(st_p, 200);

    let exp_body = serde_json::json!({ "entry_type": "expense", "amount": 200.0, "category": "صيانة", "note": "صيانة برج" }).to_string();
    let (st_e, body_e, _) = http_req(addr, "POST", "/api/finance/ledger", Some(&cookie), Some(exp_body.as_bytes()), Some("application/json")).await;
    assert_eq!(st_e, 200);
    let exp_entry: serde_json::Value = serde_json::from_str(&body_e).unwrap();
    let exp_id = exp_entry["id"].as_i64().unwrap();

    let (st_fs, body_fs, _) = http_req(addr, "GET", "/api/finance/summary", Some(&cookie), None, None).await;
    assert_eq!(st_fs, 200);
    let fs: serde_json::Value = serde_json::from_str(&body_fs).unwrap();
    assert!((fs["cash_balance"].as_f64().unwrap() - 800.0).abs() < 0.01);
    assert!((fs["outstanding_receivables"].as_f64().unwrap() - 350.0).abs() < 0.01);

    // Reverse expense (immutable ledger)
    let (st_r1, _, _) = http_req(addr, "POST", &format!("/api/finance/ledger/{exp_id}/reverse"), Some(&cookie), Some(r#"{"note":"خطأ إدخال"}"#.as_bytes()), Some("application/json")).await;
    assert_eq!(st_r1, 200);
    // Double reverse blocked
    let (st_r2, _, _) = http_req(addr, "POST", &format!("/api/finance/ledger/{exp_id}/reverse"), Some(&cookie), Some(br#"{}"#), Some("application/json")).await;
    assert_eq!(st_r2, 400);

    let (_, body_fs2, _) = http_req(addr, "GET", "/api/finance/summary", Some(&cookie), None, None).await;
    let fs2: serde_json::Value = serde_json::from_str(&body_fs2).unwrap();
    assert!((fs2["cash_balance"].as_f64().unwrap() - 1000.0).abs() < 0.01);

    // Reverse settlement -> vouchers become unsettled again cleanly!
    let (st_rs, _, _) = http_req(addr, "POST", &format!("/api/finance/ledger/{settlement_ledger_id}/reverse"), Some(&cookie), Some(r#"{"note":"إلغاء تسوية"}"#.as_bytes()), Some("application/json")).await;
    assert_eq!(st_rs, 200);
    let (_, prev_body, _) = http_req(addr, "GET", &format!("/api/pos/{}/settlement/preview", pos.id), Some(&cookie), None, None).await;
    let prev_json: serde_json::Value = serde_json::from_str(&prev_body).unwrap();
    assert_eq!(prev_json["unsettled_vouchers"].as_i64(), Some(3));

    // Printable A4 statement
    let (st_stmt, body_stmt, _) = http_req(addr, "GET", &format!("/api/pos/{}/statement", pos.id), Some(&cookie), None, None).await;
    assert_eq!(st_stmt, 200);
    let stmt: serde_json::Value = serde_json::from_str(&body_stmt).unwrap();
    assert_eq!(stmt["summary"]["name"].as_str(), Some("بقالة الخير"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reports_all_six_tabs_and_filters_work() {
    let (addr, state, cookie, dir) = spawn_test_server("reports_6tabs").await;
    let now = chrono::Utc::now().timestamp();
    let today = date_str_in_tz(now, "Asia/Aden");

    let profile = state.db.send_write(|reply| DbWriteCmd::CreateProfile {
        input: ProfileInput {
            name: "Pro1GB".into(), mikrotik_group: "g1gb".into(), price: 300.0,
            accounting_price: 300.0, printed_price: 300.0, commission_value: 10.0, commission_mode: "percent".into(),
            validity_sec: 86400, validity_mode: "first_auth".into(), uptime_limit_sec: 3600, quota_limit_bytes: 1_073_741_824,
            shared_users: 1, kick_oldest_on_limit: false, lock_mac_on_first_login: false,
            custom_rate_limit: None, rate_down_kbps: 0, rate_up_kbps: 0, address_list: None, allowed_hours_json: None,
            time_window_enabled: false, stock_alert_enabled: false, stock_warn_percent: 70, stock_critical_percent: 95,
            default_template_id: None, ..Default::default()
        }, now, reply,
    }).await.unwrap();

    let nas = state.db.send_write(|reply| DbWriteCmd::CreateNas {
        input: qanas_radius::db::NasInput {
            name: "MainTik".into(), ip_address: "10.0.0.1".into(), nas_identifier: None, secret: "sec1".into(),
            ros_version: "v7".into(), coa_port: 3799, require_msg_auth: false, is_active: true,
        }, now, reply,
    }).await.unwrap();

    let sector = state.db.send_write(|reply| DbWriteCmd::CreateSector {
        input: SectorInput { name: "Sector-VLAN10".into(), match_type: "nas_port".into(), match_value: "vlan10".into(), nas_id: Some(nas.id), notes: None },
        reply,
    }).await.unwrap();

    state.db.send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
        batch_code: "B-REP".into(), profile_id: profile.id, reseller_id: None, prefix: None, suffix: None,
        note: None, promo_id: None, append_batch_id: None, unit_price: 300.0, template_id: None, printed_by: Some(1),
        vouchers: vec![
            NewVoucherInsert { username: "R101".into(), username_norm: "r101".into(), ..Default::default() },
            NewVoucherInsert { username: "R102".into(), username_norm: "r102".into(), ..Default::default() },
        ], now, reply,
    }).await.unwrap();

    let v1 = state.db.lookup_voucher_for_auth("R101".into(), "r101".into(), true).await.unwrap().unwrap();
    state.db.send_write(|reply| DbWriteCmd::ActivateVoucher {
        voucher_id: v1.id, first_login_at: now - 300, expires_at: Some(now + 86400),
        locked_mac: None, activation_sector_id: Some(sector.id), stat_date: today.clone(),
        profile_id: profile.id, reseller_id: None, unit_price: 300.0, reply,
    }).await.unwrap();

    state.db.send_write(|reply| DbWriteCmd::StopSession {
        cmd: StopSessionCmd {
            acct_session_id: "s-rep-1".into(), nas_id: nas.id, nas_ip: "10.0.0.1".into(),
            username: "R101".into(), voucher_id: v1.id, sector_id: Some(sector.id),
            framed_ip: Some("10.10.10.55".into()), calling_station_id: Some("AA:BB:CC:DD:EE:FF".into()),
            called_station_id: Some("hs1".into()), nas_port_id: Some("vlan10".into()),
            started_at: now - 250, stopped_at: now - 10, duration_sec: 240,
            bytes_in: 100_000, bytes_out: 400_000, terminate_cause: "User-Request".into(),
            stat_date: today.clone(),
        }, reply,
    }).await.unwrap();

    for (tab, qs) in [
        ("sales", format!("from_date={today}&to_date={today}&group_by=detail&include_usage=true&deduct_commission=true")),
        ("usage", format!("from_date={today}&to_date={today}&group_by=daily")),
        ("batches", format!("from_date={today}&to_date={today}")),
        ("printing", format!("from_date={today}&to_date={today}")),
        ("ports", format!("from_date={today}&to_date={today}")),
        ("clients", format!("from_date={today}&to_date={today}")),
    ] {
        let (st, body, _) = http_req(addr, "GET", &format!("/api/reports/{tab}?{qs}"), Some(&cookie), None, None).await;
        assert_eq!(st, 200, "report tab {tab} failed");
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = val["rows"].as_array().unwrap();
        assert!(!rows.is_empty(), "report tab {tab} returned empty rows");
        if tab == "sales" {
            assert_eq!(val["total_cards"].as_i64(), Some(1));
            assert!((val["total_gross"].as_f64().unwrap() - 300.0).abs() < 0.01);
            assert!((val["total_net"].as_f64().unwrap() - 270.0).abs() < 0.01);
            assert_eq!(val["total_bytes"].as_i64(), Some(500_000));
        } else if tab == "ports" {
            assert_eq!(rows[0]["label"].as_str(), Some("Sector-VLAN10"));
            assert_eq!(rows[0]["activations_count"].as_i64(), Some(1));
        } else if tab == "clients" {
            assert_eq!(rows[0]["calling_station_id"].as_str(), Some("AA:BB:CC:DD:EE:FF"));
            assert_eq!(rows[0]["total_bytes"].as_i64(), Some(500_000));
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn smart_analytics_detects_drop_growth_and_stock_alerts() {
    let (addr, state, cookie, dir) = spawn_test_server("smart_alerts").await;
    let now = chrono::Utc::now().timestamp();
    let today = date_str_in_tz(now, "Asia/Aden");

    let profile = state.db.send_write(|reply| DbWriteCmd::CreateProfile {
        input: ProfileInput {
            name: "Stocked".into(), mikrotik_group: "g_st".into(), price: 100.0,
            accounting_price: 100.0, printed_price: 100.0, commission_value: 0.0, commission_mode: "percent".into(),
            validity_sec: 86400, validity_mode: "first_auth".into(), uptime_limit_sec: 3600, quota_limit_bytes: 0,
            shared_users: 1, kick_oldest_on_limit: false, lock_mac_on_first_login: false,
            custom_rate_limit: None, rate_down_kbps: 0, rate_up_kbps: 0, address_list: None, allowed_hours_json: None,
            time_window_enabled: false, stock_alert_enabled: true, stock_warn_percent: 70, stock_critical_percent: 95,
            default_template_id: None, ..Default::default()
        }, now, reply,
    }).await.unwrap();

    let north = state.db.send_write(|reply| DbWriteCmd::CreateSector {
        input: SectorInput { name: "NorthAP".into(), match_type: "nas_port".into(), match_value: "n1".into(), nas_id: None, notes: None }, reply,
    }).await.unwrap();
    let south = state.db.send_write(|reply| DbWriteCmd::CreateSector {
        input: SectorInput { name: "SouthAP".into(), match_type: "nas_port".into(), match_value: "s1".into(), nas_id: None, notes: None }, reply,
    }).await.unwrap();

    let vouchers: Vec<NewVoucherInsert> = (1..=10)
        .map(|i| NewVoucherInsert { username: format!("SA{i}"), username_norm: format!("sa{i}"), ..Default::default() })
        .collect();
    state.db.send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
        batch_code: "B-SA".into(), profile_id: profile.id, reseller_id: None, prefix: None, suffix: None,
        note: None, promo_id: None, append_batch_id: None, unit_price: 100.0, template_id: None, printed_by: Some(1),
        vouchers, now: now - 50 * 86_400, reply,
    }).await.unwrap();

    // Seed activations cleanly:
    // SouthAP: 5 cards in prev window (-40d) vs 1 card in current window (-5d) -> -80% DROP!
    // NorthAP: 1 card in prev window (-40d) vs 3 cards in current window (-5d) -> +200% GROWTH!
    // Total 10/10 used -> 100% consumed -> CRITICAL STOCK alert!
    let assignments = [
        ("SA1", south.id, now - 40 * 86_400),
        ("SA2", south.id, now - 40 * 86_400),
        ("SA3", south.id, now - 40 * 86_400),
        ("SA4", south.id, now - 40 * 86_400),
        ("SA5", south.id, now - 40 * 86_400),
        ("SA6", south.id, now - 5 * 86_400),
        ("SA7", north.id, now - 40 * 86_400),
        ("SA8", north.id, now - 5 * 86_400),
        ("SA9", north.id, now - 5 * 86_400),
        ("SA10", north.id, now - 5 * 86_400),
    ];
    for (uname, sec_id, ts) in assignments {
        let v = state.db.lookup_voucher_for_auth(uname.into(), uname.to_lowercase(), true).await.unwrap().unwrap();
        state.db.send_write(|reply| DbWriteCmd::ActivateVoucher {
            voucher_id: v.id, first_login_at: ts, expires_at: Some(ts + 86400),
            locked_mac: None, activation_sector_id: Some(sec_id), stat_date: today.clone(),
            profile_id: profile.id, reseller_id: None, unit_price: 100.0, reply,
        }).await.unwrap();
    }

    let (st, body, _) = http_req(addr, "POST", "/api/analytics/scan-now", Some(&cookie), None, None).await;
    assert_eq!(st, 200);
    let alerts: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(alerts.iter().any(|a| a["category"] == "stock" && a["severity"] == "critical"), "missing stock critical alert: {alerts:?}");
    assert!(alerts.iter().any(|a| a["category"] == "sales_drop" && a["target_id"] == south.id.to_string()), "missing drop alert: {alerts:?}");
    assert!(alerts.iter().any(|a| a["category"] == "sales_growth" && a["target_id"] == north.id.to_string()), "missing growth alert: {alerts:?}");

    // Dashboard charts verify Donut + Bar slices populated
    let (st_d, body_d, _) = http_req(addr, "GET", "/api/analytics/dashboard?period=30d", Some(&cookie), None, None).await;
    assert_eq!(st_d, 200);
    let dash: serde_json::Value = serde_json::from_str(&body_d).unwrap();
    assert!(!dash["top_profiles"].as_array().unwrap().is_empty());
    assert!(!dash["top_devices"].as_array().unwrap().is_empty());

    // Snooze & Ack first alert
    let aid = alerts[0]["id"].as_i64().unwrap();
    let (st_sn, _, _) = http_req(addr, "POST", &format!("/api/analytics/alerts/{aid}/snooze"), Some(&cookie), Some(br#"{"minutes":30}"#), Some("application/json")).await;
    assert_eq!(st_sn, 200);
    let (st_ac, _, _) = http_req(addr, "POST", &format!("/api/analytics/alerts/{aid}/ack"), Some(&cookie), None, None).await;
    assert_eq!(st_ac, 200);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rbac_permissions_enforce_role_and_reseller_isolation() {
    let (addr, state, owner_cookie, dir) = spawn_test_server("rbac").await;
    let now = chrono::Utc::now().timestamp();

    let pos_a = state.db.send_write(|reply| DbWriteCmd::CreatePos {
        input: PosInput { name: "POS-A".into(), pos_code: None, pos_type: "pos".into(), phone: None, location: None, commission_percent: 0.0, commission_mode: "percent".into(), alerts_enabled: true, card_prefix: None, card_suffix: None, is_active: true, notes: None },
        now, reply,
    }).await.unwrap();
    let pos_b = state.db.send_write(|reply| DbWriteCmd::CreatePos {
        input: PosInput { name: "POS-B".into(), pos_code: None, pos_type: "pos".into(), phone: None, location: None, commission_percent: 0.0, commission_mode: "percent".into(), alerts_enabled: true, card_prefix: None, card_suffix: None, is_active: true, notes: None },
        now, reply,
    }).await.unwrap();

    for (uname, role, rid) in [
        ("acc1", "accountant", None),
        ("tech1", "technician", None),
        ("shop_a", "reseller", Some(pos_a.id)),
    ] {
        let req = serde_json::json!({ "username": uname, "password": "secret123", "role": role, "reseller_id": rid }).to_string();
        let (st, _, _) = http_req(addr, "POST", "/api/users", Some(&owner_cookie), Some(req.as_bytes()), Some("application/json")).await;
        assert_eq!(st, 200, "failed creating user {uname}");
    }

    let shop_cookie = login_cookie(addr, "shop_a", "secret123").await;
    let tech_cookie = login_cookie(addr, "tech1", "secret123").await;
    let acc_cookie = login_cookie(addr, "acc1", "secret123").await;

    // Reseller sees ONLY POS-A, cannot access POS-B statement, users, settings update, or vacuum
    let (st_list, body_list, _) = http_req(addr, "GET", "/api/pos", Some(&shop_cookie), None, None).await;
    assert_eq!(st_list, 200);
    let list: Vec<serde_json::Value> = serde_json::from_str(&body_list).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"].as_i64(), Some(pos_a.id));

    let (st_b, _, _) = http_req(addr, "GET", &format!("/api/pos/{}/statement", pos_b.id), Some(&shop_cookie), None, None).await;
    assert_eq!(st_b, 403);
    let (st_u, _, _) = http_req(addr, "GET", "/api/users", Some(&shop_cookie), None, None).await;
    assert_eq!(st_u, 403);
    let (st_set, _, _) = http_req(addr, "PUT", "/api/settings", Some(&shop_cookie), Some(br#"{"default_currency":"USD"}"#), Some("application/json")).await;
    assert_eq!(st_set, 403);

    // Technician blocked from ledger & users, allowed NAS & scan
    let (st_t_ld, _, _) = http_req(addr, "POST", "/api/finance/ledger", Some(&tech_cookie), Some(br#"{"entry_type":"expense","amount":10}"#), Some("application/json")).await;
    assert_eq!(st_t_ld, 403);
    let (st_t_u, _, _) = http_req(addr, "GET", "/api/users", Some(&tech_cookie), None, None).await;
    assert_eq!(st_t_u, 403);

    // Accountant allowed audit-logs & ledger, blocked from users & vacuum
    let (st_a_aud, _, _) = http_req(addr, "GET", "/api/audit-logs", Some(&acc_cookie), None, None).await;
    assert_eq!(st_a_aud, 200);
    let (st_a_vac, _, _) = http_req(addr, "POST", "/api/maintenance/vacuum", Some(&acc_cookie), None, None).await;
    assert_eq!(st_a_vac, 403);
    let (st_a_u, _, _) = http_req(addr, "GET", "/api/users", Some(&acc_cookie), None, None).await;
    assert_eq!(st_a_u, 403);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn telegram_alerts_and_gzip_backup_send_to_mock_server() {
    #[derive(Default)]
    struct Captured {
        messages: Vec<String>,
        doc_bytes: Vec<u8>,
    }
    let captured = Arc::new(Mutex::new(Captured::default()));

    async fn mock_send_msg(
        AxState(cap): AxState<Arc<Mutex<Captured>>>,
        body: Bytes,
    ) -> Json<serde_json::Value> {
        cap.lock().unwrap().messages.push(String::from_utf8_lossy(&body).into_owned());
        Json(serde_json::json!({ "ok": true }))
    }
    async fn mock_send_doc(
        AxState(cap): AxState<Arc<Mutex<Captured>>>,
        body: Bytes,
    ) -> Json<serde_json::Value> {
        cap.lock().unwrap().doc_bytes = body.to_vec();
        Json(serde_json::json!({ "ok": true }))
    }

    let mock_router = Router::new()
        .route("/botTESTTOK/sendMessage", post(mock_send_msg))
        .route("/botTESTTOK/sendDocument", post(mock_send_doc))
        .with_state(captured.clone());
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    let (addr, state, cookie, dir) = spawn_test_server("telegram_mock").await;
    let now = chrono::Utc::now().timestamp();

    let cfg_body = serde_json::json!({
        "telegram_enabled": true,
        "telegram_bot_token": "TESTTOK",
        "telegram_chat_id": "998877",
        "telegram_api_base": format!("http://{mock_addr}"),
        "telegram_outage_alert": true,
        "mass_outage_min_sessions": 3
    })
    .to_string();
    let (st_cfg, _, _) = http_req(addr, "PUT", "/api/settings", Some(&cookie), Some(cfg_body.as_bytes()), Some("application/json")).await;
    assert_eq!(st_cfg, 200);

    // 1. Test message API
    let (st_t, _, _) = http_req(addr, "POST", "/api/telegram/test", Some(&cookie), None, None).await;
    assert_eq!(st_t, 200);

    // 2. Test compressed .db.gz backup API
    let (st_b, _, _) = http_req(addr, "POST", "/api/telegram/send-backup", Some(&cookie), None, None).await;
    assert_eq!(st_b, 200);

    // 3. Mass outage transition: seed NAS, 4 active sessions -> check -> clear -> check -> triggers outage Telegram alert!
    let nas = state.db.send_write(|reply| DbWriteCmd::CreateNas {
        input: qanas_radius::db::NasInput {
            name: "EdgeTower".into(), ip_address: "10.9.0.1".into(), nas_identifier: None, secret: "s".into(),
            ros_version: "v7".into(), coa_port: 3799, require_msg_auth: false, is_active: true,
        }, now, reply,
    }).await.unwrap();
    state.nas_by_id.insert(nas.id, nas.clone());

    for i in 1..=4 {
        state.upsert_active_session(ActiveSession {
            acct_session_id: format!("mo-{i}"),
            nas_id: nas.id,
            nas_ip: nas.ip_address.clone(),
            username: format!("u{i}"),
            voucher_id: i,
            profile_id: 1,
            reseller_id: None,
            framed_ip: None,
            calling_station_id: None,
            called_station_id: None,
            nas_port_id: None,
            sector_id: None,
            started_at: now - 30,
            last_interim_at: now,
            session_time_sec: 30,
            bytes_in: 100,
            bytes_out: 200,
            base_uptime_used_sec: 0,
            base_bytes_used: 0,
            uptime_limit_sec: 0,
            quota_limit_bytes: 0,
            expires_at: None,
            ..Default::default()
        });
    }
    check_mass_outage_and_notify(&state, now).await;
    state.remove_nas_sessions(nas.id);
    check_mass_outage_and_notify(&state, now + 60).await;

    let snap = captured.lock().unwrap();
    assert!(snap.messages.iter().any(|m| m.contains("998877") && m.contains("رسالة اختبار")), "test msg missing: {:?}", snap.messages);
    assert!(snap.messages.iter().any(|m| m.contains("EdgeTower") && m.contains("سقوط جماعي")), "outage msg missing: {:?}", snap.messages);

    // Extract gzip magic bytes (0x1f, 0x8b, 0x08) from multipart upload body and verify SQLite header!
    let pos_gz = snap.doc_bytes.windows(3).position(|w| w == [0x1f, 0x8b, 0x08]).expect("gzip magic bytes missing in multipart document");
    let mut decoder = GzDecoder::new(&snap.doc_bytes[pos_gz..]);
    let mut hdr16 = [0u8; 16];
    let n = decoder.read(&mut hdr16).unwrap_or(0);
    assert!(n >= 15 && &hdr16[..15] == b"SQLite format 3", "decompressed backup did not start with SQLite header");

    let _ = std::fs::remove_dir_all(&dir);
}
