use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd, ProfileInput};
use qanas_radius::importer::{parse_ros_bytes, parse_ros_duration_sec, um_v6, um_v7};
use qanas_radius::models::{ActiveSession, CleanupFilter, NewVoucherInsert};
use qanas_radius::security;
use qanas_radius::state::AppState;
use qanas_radius::web;
use rusqlite::Connection;
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qanas_s2_{}_{}_{}",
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

#[test]
fn ros_duration_and_bytes_parsers_work() {
    assert_eq!(parse_ros_duration_sec("01:30:15"), 5415);
    assert_eq!(parse_ros_duration_sec("1d02:00:00"), 86400 + 7200);
    assert_eq!(parse_ros_duration_sec("2w3d 00:01:00"), 17 * 86400 + 60);
    assert_eq!(parse_ros_bytes("500M"), 500 * 1024 * 1024);
    assert_eq!(parse_ros_bytes("2G"), 2 * 1024 * 1024 * 1024);
}

#[tokio::test]
async fn stage2_importer_templates_extend_and_cleanup_e2e() {
    let data_dir = temp_dir("e2e");
    let mut cfg = AppConfig::default();
    cfg.data_dir = data_dir.clone();
    cfg.web_dir = std::path::PathBuf::from("./web");

    let secret = security::load_or_create_session_secret(&cfg.data_dir, None).unwrap();
    let db = DbHandle::open(cfg.db_path(), 4).await.unwrap();
    let now = chrono::Utc::now().timestamp();

    let hash = security::hash_password("admin123").unwrap();
    db.send_write(|reply| DbWriteCmd::SeedAdminIfEmpty {
        username: "admin".into(),
        password_hash: hash,
        now,
        reply,
    })
    .await
    .unwrap();
    db.send_write(|reply| DbWriteCmd::SeedDefaultTemplatesIfEmpty { now, reply })
        .await
        .unwrap();

    // Seed an initial profile + 3 vouchers: 1 expired (old), 1 expired (online!), 1 unused
    let prof = db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "Base-2H".into(),
                mikrotik_group: "hs-2h".into(),
                price: 250.0,
                validity_sec: 86400,
                validity_mode: "first_auth".into(),
                uptime_limit_sec: 7200,
                quota_limit_bytes: 100 * 1024 * 1024,
                shared_users: 1,
                kick_oldest_on_limit: false,
                lock_mac_on_first_login: false,
                custom_rate_limit: None,
                address_list: None,
                allowed_hours_json: None,
            },
            now,
            reply,
        })
        .await
        .unwrap();

    let batch = db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "S2-B1".into(),
            profile_id: prof.id,
            reseller_id: None,
            prefix: None,
            unit_price: prof.price,
            template_id: Some(1),
            vouchers: vec![
                NewVoucherInsert {
                    username: "OLD_EXP".into(),
                    username_norm: "old_exp".into(),
                    password: None,
                    expires_at: None,
                },
                NewVoucherInsert {
                    username: "EXTEND_ME".into(),
                    username_norm: "extend_me".into(),
                    password: Some("1234".into()),
                    expires_at: None,
                },
            ],
            now,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(batch.template_id, Some(1));

    let v_old = db
        .lookup_voucher_for_auth("OLD_EXP".into(), "old_exp".into(), false)
        .await
        .unwrap()
        .unwrap();
    let v_ext = db
        .lookup_voucher_for_auth("EXTEND_ME".into(), "extend_me".into(), false)
        .await
        .unwrap()
        .unwrap();

    // Activate both so daily_stats gets 500 revenue, then mark OLD_EXP expired 30 days ago
    db.send_write(|reply| DbWriteCmd::ActivateVoucher {
        voucher_id: v_old.id,
        first_login_at: now - 31 * 86400,
        expires_at: Some(now - 30 * 86400),
        locked_mac: None,
        activation_sector_id: None,
        stat_date: "2026-12-30".into(),
        profile_id: prof.id,
        reseller_id: None,
        unit_price: prof.price,
        reply,
    })
    .await
    .unwrap();
    db.send_write(|reply| DbWriteCmd::MarkVoucherStatus {
        voucher_id: v_old.id,
        status: "expired_validity".into(),
        expired_at: now - 30 * 86400,
        reply,
    })
    .await
    .unwrap();

    db.send_write(|reply| DbWriteCmd::ActivateVoucher {
        voucher_id: v_ext.id,
        first_login_at: now - 3600,
        expires_at: Some(now + 3600),
        locked_mac: None,
        activation_sector_id: None,
        stat_date: "2026-12-30".into(),
        profile_id: prof.id,
        reseller_id: None,
        unit_price: prof.price,
        reply,
    })
    .await
    .unwrap();
    db.send_write(|reply| DbWriteCmd::MarkVoucherStatus {
        voucher_id: v_ext.id,
        status: "expired_quota".into(),
        expired_at: now - 10,
        reply,
    })
    .await
    .unwrap();

    let boot = db.load_boot_data().await.unwrap();
    let state = AppState::new(cfg, db, secret, boot);

    // Put EXTEND_ME into live active_sessions in RAM to test live limit propagation on Extend!
    state.upsert_active_session(ActiveSession {
        acct_session_id: "sess-ext".into(),
        nas_id: 1,
        nas_ip: "127.0.0.1".into(),
        username: "EXTEND_ME".into(),
        voucher_id: v_ext.id,
        profile_id: prof.id,
        reseller_id: None,
        framed_ip: None,
        calling_station_id: None,
        called_station_id: None,
        nas_port_id: None,
        sector_id: None,
        started_at: now - 60,
        last_interim_at: now,
        session_time_sec: 60,
        bytes_in: 0,
        bytes_out: 0,
        base_uptime_used_sec: 0,
        base_bytes_used: 0,
        uptime_limit_sec: 7200,
        quota_limit_bytes: 100 * 1024 * 1024,
        expires_at: Some(now + 3600),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sd_tx, mut sd_rx) = watch::channel(false);
    let router = web::build_router(state.clone());
    let server_task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = sd_rx.changed().await;
            })
            .await
            .unwrap();
    });

    // Login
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
        .unwrap()
        .trim()
        .to_string();

    // 1. Test offline qrcode.js static serving
    let (qr_st, qr_body, _) = http_req(addr, "GET", "/qrcode.js", None, None, None).await;
    assert_eq!(qr_st, 200);
    assert!(qr_body.contains("QanasQR"));

    // 2. Test Default Templates + Create Custom Template
    let (tpl_st, tpl_body, _) = http_req(addr, "GET", "/api/templates", Some(&cookie), None, None).await;
    assert_eq!(tpl_st, 200);
    assert!(tpl_body.contains("a4_image_overlay"));

    let new_tpl_json = br#"{"name":"Custom-Duplex","template_type":"a4_image_overlay","config_json":{"columns":3,"duplex":true}}"#;
    let (ct_st, ct_body, _) = http_req(
        addr,
        "POST",
        "/api/templates",
        Some(&cookie),
        Some(new_tpl_json),
        Some("application/json"),
    )
    .await;
    assert_eq!(ct_st, 200);
    assert!(ct_body.contains("Custom-Duplex"));

    // 3. Test Advanced Extend Voucher -> reactivates AND updates DashMap live session!
    let ext_req = br#"{"add_uptime_sec":3600,"add_quota_bytes":52428800,"add_validity_sec":7200,"reactivate":true}"#;
    let (ex_st, ex_body, _) = http_req(
        addr,
        "POST",
        &format!("/api/vouchers/{}/extend", v_ext.id),
        Some(&cookie),
        Some(ext_req),
        Some("application/json"),
    )
    .await;
    assert_eq!(ex_st, 200);
    assert!(ex_body.contains("\"status\":\"active\""));
    let live_sess = state.active_sessions.get(&("sess-ext".into(), 1)).unwrap();
    assert_eq!(live_sess.uptime_limit_sec, 7200 + 3600);
    assert_eq!(live_sess.quota_limit_bytes, 100 * 1024 * 1024 + 52428800);
    drop(live_sess);

    // 4. Test UM v6 CSV Dry-Run + Execute Import
    let v6_csv = "username,password,profile,uptime_used,download_used,upload_used,disabled,caller_id,comment\n\
                  OLD_EXP,x,Base-2H,00:05:00,1000,500,no,,dup\n\
                  UM6_NEW1,p1,UM6-Gold,01:00:00,10M,5M,no,AA:BB:CC:00:11:22,vip\n\
                  UM6_DIS,p2,UM6-Gold,00:00:00,0,0,yes,,frozen\n";
    let dry_body = serde_json::json!({
        "text": v6_csv,
        "dry_run": true,
        "duplicate_policy": "skip"
    })
    .to_string();
    let (d6_st, d6_resp, _) = http_req(
        addr,
        "POST",
        "/api/import/v6",
        Some(&cookie),
        Some(dry_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(d6_st, 200);
    assert!(d6_resp.contains("\"total_found\":3"));
    assert!(d6_resp.contains("\"duplicate_count\":1"));
    assert!(d6_resp.contains("\"new_count\":2"));

    let exec_body = serde_json::json!({
        "text": v6_csv,
        "dry_run": false,
        "duplicate_policy": "skip"
    })
    .to_string();
    let (e6_st, e6_resp, _) = http_req(
        addr,
        "POST",
        "/api/import/v6",
        Some(&cookie),
        Some(exec_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(e6_st, 200);
    assert!(e6_resp.contains("\"imported_count\":2"));
    assert!(e6_resp.contains("\"skipped_duplicates\":1"));
    assert!(e6_resp.contains("\"profiles_created\":1"));

    let um6_v = state
        .db
        .lookup_voucher_for_auth("UM6_NEW1".into(), "um6_new1".into(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(um6_v.uptime_used_sec, 3600);
    assert_eq!(um6_v.bytes_in, 10 * 1024 * 1024);
    assert_eq!(um6_v.bytes_out, 5 * 1024 * 1024);
    assert_eq!(um6_v.status, "active");

    // 5. Test UM v7 um5.sqlite upload (both relational & M2/NvMessage BLOB tests!)
    let um5_path = data_dir.join("test_um5.sqlite");
    {
        let c = Connection::open(&um5_path).unwrap();
        c.execute_batch(
            "CREATE TABLE profile (id INTEGER PRIMARY KEY, name TEXT, price REAL, validity TEXT, uptime_limit TEXT, transfer_limit TEXT, shared_users INTEGER);
             INSERT INTO profile VALUES (1, 'UM7-Pro', 300.0, '1d00:00:00', '05:00:00', '2G', 2);
             CREATE TABLE user (id INTEGER PRIMARY KEY, username TEXT, password TEXT, profile_id INTEGER, uptime_used TEXT, download_used TEXT, upload_used TEXT, disabled INTEGER);
             INSERT INTO user VALUES (1, 'UM7_CARD1', 'pw7', 1, '00:30:00', '100M', '50M', 0);"
        ).unwrap();
    }
    let um5_bytes = std::fs::read(&um5_path).unwrap();
    let (u7_st, u7_resp, _) = http_req(
        addr,
        "POST",
        "/api/import/v7/sqlite?dry_run=false&duplicate_policy=skip",
        Some(&cookie),
        Some(&um5_bytes),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(u7_st, 200);
    assert!(u7_resp.contains("\"imported_count\":1"));
    let um7_v = state
        .db
        .lookup_voucher_for_auth("UM7_CARD1".into(), "um7_card1".into(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(um7_v.profile.quota_limit_bytes, 2 * 1024 * 1024 * 1024);

    // Also test native M2/NvMessage BLOB + `session` hex table parser directly
    let um5_blob_path = data_dir.join("test_um5_blob.sqlite");
    {
        let c = Connection::open(&um5_blob_path).unwrap();
        c.execute_batch(
            "CREATE TABLE user (id INTEGER PRIMARY KEY, msg BLOB);
             CREATE TABLE session (id INTEGER PRIMARY KEY, \"20000007\" TEXT, \"8000009\" INTEGER, \"800000b\" INTEGER, \"800000c\" INTEGER);
             INSERT INTO session VALUES (1, 'BLOB_USER1', 900, 4096, 2048);"
        ).unwrap();
        // Construct minimal M2 NvMessage BLOB with 0x20 string field "BLOB_USER1"
        let mut blob = b"M2".to_vec();
        blob.extend_from_slice(&0x2000_0001_u32.to_le_bytes());
        blob.extend_from_slice(&(10_u16).to_le_bytes());
        blob.extend_from_slice(b"BLOB_USER1");
        c.execute("INSERT INTO user (id, msg) VALUES (1, ?1)", [blob]).unwrap();
    }
    let blob_bundle = um_v7::parse_um_v7_sqlite(&um5_blob_path, "UM7-Blob", now).unwrap();
    assert_eq!(blob_bundle.vouchers.len(), 1);
    assert_eq!(blob_bundle.vouchers[0].username, "BLOB_USER1");
    assert_eq!(blob_bundle.vouchers[0].uptime_used_sec, 900);
    assert_eq!(blob_bundle.vouchers[0].bytes_in, 4096);

    // 6. Test Smart Filtered Cleanup (Preview + Execute) preserves daily_stats!
    let cleanup_req = serde_json::json!({
        "statuses": ["expired_validity", "expired_uptime", "expired_quota"],
        "older_than_days": 7,
        "batch_id": null,
        "profile_id": null
    })
    .to_string();
    let (cp_st, cp_resp, _) = http_req(
        addr,
        "POST",
        "/api/vouchers/cleanup/preview",
        Some(&cookie),
        Some(cleanup_req.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(cp_st, 200);
    assert!(cp_resp.contains("\"total_matching\":1"));
    assert!(cp_resp.contains("OLD_EXP"));

    let (ce_st, ce_resp, _) = http_req(
        addr,
        "POST",
        "/api/vouchers/cleanup",
        Some(&cookie),
        Some(cleanup_req.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(ce_st, 200);
    assert!(ce_resp.contains("\"deleted_vouchers\":1"));

    // Confirm daily_stats historical revenue (500.0) remained completely intact after deleting OLD_EXP!
    let counts = state.db.get_dashboard_counts("2026-12-30".into()).await.unwrap();
    assert!((counts.today_revenue - 500.0).abs() < 0.01);

    let _ = sd_tx.send(true);
    let _ = server_task.await;
    state.db.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
    let _ = um_v6::ROUTEROS_V6_EXPORT_SCRIPT;
    let _ = HashMap::<String, i64>::new();
    let _ = CleanupFilter {
        statuses: vec![],
        older_than_days: 0,
        batch_id: None,
        profile_id: None,
    };
}
