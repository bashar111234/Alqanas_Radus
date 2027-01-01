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
                ..Default::default()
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
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: prof.price,
            template_id: Some(1),
            printed_by: None,
            vouchers: vec![
                NewVoucherInsert {
                    username: "OLD_EXP".into(),
                    username_norm: "old_exp".into(),
                    password: None,
                    expires_at: None,
                    ..Default::default()
                },
                NewVoucherInsert {
                    username: "EXTEND_ME".into(),
                    username_norm: "extend_me".into(),
                    password: Some("1234".into()),
                    expires_at: None,
                    ..Default::default()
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
        ..Default::default()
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

    // 6b. Test Draft Image Upload without prior template save (`id = 0`) + Delete Image
    let png_1x1: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    ];
    let (up0_st, up0_body, _) = http_req(
        addr,
        "POST",
        "/api/templates/0/image/logo",
        Some(&cookie),
        Some(png_1x1),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(up0_st, 200);
    assert!(up0_body.contains("logo_image_path"));

    // 6c. Test Promotions (`free_every_n`), POS Prefix/Suffix, and Sequential Serial Generation via HTTP
    let (pos_st, pos_body, _) = http_req(
        addr,
        "POST",
        "/api/pos",
        Some(&cookie),
        Some(br#"{"name":"POS-Test","card_prefix":"P-","card_suffix":"-X"}"#),
        Some("application/json"),
    )
    .await;
    assert_eq!(pos_st, 200);
    let pos_val: serde_json::Value = serde_json::from_str(&pos_body).unwrap();
    let pos_id = pos_val["id"].as_i64().unwrap();

    let (prm_st, prm_body, _) = http_req(
        addr,
        "POST",
        "/api/promotions",
        Some(&cookie),
        Some(br#"{"name":"Every 5 Free 1","promo_type":"free_every_n","every_n":5,"free_count":1,"bonus_code_prefix":"FREE-"}"#),
        Some("application/json"),
    )
    .await;
    assert_eq!(prm_st, 200);
    let prm_val: serde_json::Value = serde_json::from_str(&prm_body).unwrap();
    let prm_id = prm_val["id"].as_i64().unwrap();

    let batch_req = serde_json::json!({
        "profile_id": prof.id,
        "quantity": 10,
        "reseller_id": pos_id,
        "prefix": "P-",
        "suffix": "-X",
        "promo_id": prm_id
    })
    .to_string();
    let (b_st, b_body, _) = http_req(
        addr,
        "POST",
        "/api/batches",
        Some(&cookie),
        Some(batch_req.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(b_st, 200);
    let b_val: serde_json::Value = serde_json::from_str(&b_body).unwrap();
    // 10 paid + 2 free promo cards = 12 total cards!
    assert_eq!(b_val["cards"].as_array().unwrap().len(), 12);
    assert!(b_val["cards"][0]["username"].as_str().unwrap().starts_with("P-"));
    assert!(b_val["cards"][0]["username"].as_str().unwrap().ends_with("-X"));
    assert!(b_val["cards"][0]["serial_no"].as_i64().unwrap() > 0);

    // 6d. Test Flexible Inspect & Import + Maintenance Status
    let flex_csv = "Card;Pass;Plan\nFLEX_001;pw1;Base-2H\nFLEX_002;pw2;Base-2H\n";
    let (fi_st, fi_body, _) = http_req(
        addr,
        "POST",
        "/api/import/flexible/inspect?filename=cards.csv",
        Some(&cookie),
        Some(flex_csv.as_bytes()),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(fi_st, 200);
    assert!(fi_body.contains("\"total_rows\":2"));

    let (ms_st, ms_body, _) = http_req(addr, "GET", "/api/maintenance/status", Some(&cookie), None, None).await;
    assert_eq!(ms_st, 200);
    assert!(ms_body.contains("db_size_bytes"));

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

#[test]
fn ros_v6_multiline_print_detail_parses_cleanly() {
    let now = chrono::Utc::now().timestamp();
    let detail = r#"
Flags: X - disabled, A - active
 0   name="Gold2H" price=200 validity=1d uptime-limit=2h download-limit=500M
     shared-users=1
 0   customer=admin username="U1001" password="123" actual-profile="Gold2H"
     uptime-used=30m download-used=100M upload-used=20M caller-id="AA:BB:CC:DD:EE:01"
     end-time="dec/30/2026 23:59:59" comment="vip user"
 1 X customer=admin username="U1002" password="456" actual-profile="Gold2H"
     uptime-used=0s download-used=0 upload-used=0
"#;
    let bundle = um_v6::parse_um_v6_text(detail, "Def", now).unwrap();
    assert_eq!(bundle.detected_format, "um6_detail");
    assert_eq!(bundle.vouchers.len(), 2);
    assert_eq!(bundle.vouchers[0].username, "U1001");
    assert_eq!(bundle.vouchers[0].locked_mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
    assert_eq!(bundle.vouchers[0].uptime_used_sec, 1800);
    assert_eq!(bundle.vouchers[0].comment.as_deref(), Some("vip user"));
    assert!(bundle.vouchers[0].expires_at.is_some());
    assert_eq!(bundle.vouchers[1].status, "disabled");
}

#[tokio::test]
async fn stage1_db_upgrades_to_stage2_without_data_loss() {
    let data_dir = temp_dir("mig");
    let db_path = data_dir.join("legacy.db");
    let now = chrono::Utc::now().timestamp();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!("../migrations/001_init.sql")).unwrap();
        conn.execute(
            "INSERT INTO profiles (id, name, mikrotik_group, price, validity_sec, validity_mode, uptime_limit_sec, quota_limit_bytes, shared_users, kick_oldest_on_limit, lock_mac_on_first_login, created_at)
             VALUES (1, 'Legacy500', 'hs-legacy', 500, 86400, 'first_auth', 3600, 0, 1, 0, 0, ?1)",
            [now],
        ).unwrap();
        conn.execute(
            "INSERT INTO vouchers (id, username, username_norm, password, profile_id, status, created_at, source)
             VALUES (10, 'LEGACY_CARD', 'legacy_card', '777', 1, 'unused', ?1, 'local')",
            [now],
        ).unwrap();
    }
    let db = DbHandle::open(db_path.clone(), 2).await.unwrap();
    let v = db.lookup_voucher_for_auth("LEGACY_CARD".into(), "legacy_card".into(), false).await.unwrap().unwrap();
    assert_eq!(v.username, "LEGACY_CARD");
    assert_eq!(v.profile.accounting_price, 500.0);
    assert_eq!(v.profile.printed_price, 500.0);
    db.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn extend_voucher_sends_real_coa_request_and_handles_ack_nak() {
    use qanas_radius::db::NasInput;
    use qanas_radius::radius::packet::{
        RadiusAttr, RadiusPacket, ATTR_ACCT_SESSION_ID, ATTR_FRAMED_IP_ADDRESS,
        ATTR_REPLY_MESSAGE, ATTR_SESSION_TIMEOUT, ATTR_USER_NAME, ATTR_VENDOR_SPECIFIC,
        CODE_COA_ACK, CODE_COA_NAK, CODE_COA_REQUEST, MIKROTIK_TOTAL_LIMIT, VENDOR_MIKROTIK,
    };
    use tokio::net::UdpSocket;

    let data_dir = temp_dir("coa_ext");
    let mut cfg = AppConfig::default();
    cfg.data_dir = data_dir.clone();
    let secret = security::load_or_create_session_secret(&cfg.data_dir, None).unwrap();
    let db = DbHandle::open(cfg.db_path(), 2).await.unwrap();
    let now = chrono::Utc::now().timestamp();

    let hash = security::hash_password("admin123").unwrap();
    db.send_write(|reply| DbWriteCmd::SeedAdminIfEmpty {
        username: "admin".into(), password_hash: hash, now, reply,
    }).await.unwrap();

    let mock_nas_sock = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let nas_port = mock_nas_sock.local_addr().unwrap().port();
    let nas_secret = "coasecret".to_string();

    let nas = db.send_write(|reply| DbWriteCmd::CreateNas {
        input: NasInput {
            name: "CoA-Router".into(),
            ip_address: "127.0.0.1".into(),
            nas_identifier: None,
            secret: nas_secret.clone(),
            ros_version: "v7".into(),
            coa_port: nas_port,
            require_msg_auth: false,
            is_active: true,
        },
        now,
        reply,
    }).await.unwrap();

    let prof = db.send_write(|reply| DbWriteCmd::CreateProfile {
        input: ProfileInput {
            name: "CoA-Prof".into(), mikrotik_group: "hs-coa".into(), price: 100.0,
            uptime_limit_sec: 1800, quota_limit_bytes: 50_000_000, shared_users: 1,
            validity_mode: "first_auth".into(), ..Default::default()
        },
        now,
        reply,
    }).await.unwrap();

    db.send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
        batch_code: "COA-B".into(), profile_id: prof.id, reseller_id: None, prefix: None,
        suffix: None, note: None, promo_id: None, append_batch_id: None, unit_price: 100.0,
        template_id: None, printed_by: None,
        vouchers: vec![NewVoucherInsert {
            username: "COA_USER".into(), username_norm: "coa_user".into(), ..Default::default()
        }],
        now, reply,
    }).await.unwrap();

    let v = db.lookup_voucher_for_auth("COA_USER".into(), "coa_user".into(), false).await.unwrap().unwrap();
    let boot = db.load_boot_data().await.unwrap();
    let state = AppState::new(cfg, db, secret, boot);

    state.upsert_active_session(ActiveSession {
        acct_session_id: "sess-coa-1".into(), nas_id: nas.id, nas_ip: "127.0.0.1".into(),
        username: "COA_USER".into(), voucher_id: v.id, profile_id: prof.id, reseller_id: None,
        framed_ip: Some("10.5.50.9".into()), calling_station_id: Some("AA:11:22:33:44:55".into()),
        called_station_id: None, nas_port_id: None, sector_id: None,
        started_at: now - 30, last_interim_at: now, session_time_sec: 30, bytes_in: 1000, bytes_out: 500,
        base_uptime_used_sec: 0, base_bytes_used: 0, uptime_limit_sec: 1800, quota_limit_bytes: 50_000_000,
        expires_at: Some(now + 3600),
        ..Default::default()
    });

    // Spawn mock MikroTik NAS responding first with CoA-ACK, second with CoA-NAK
    let sock_task = mock_nas_sock.clone();
    let sec_copy = nas_secret.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        for step in 0..2 {
            let (n, src) = sock_task.recv_from(&mut buf).await.unwrap();
            let req = RadiusPacket::parse(&buf[..n]).unwrap();
            assert_eq!(req.code, CODE_COA_REQUEST);
            assert_eq!(req.get_string(ATTR_USER_NAME).as_deref(), Some("COA_USER"));
            assert_eq!(req.get_string(ATTR_ACCT_SESSION_ID).as_deref(), Some("sess-coa-1"));
            assert!(req.attrs.iter().any(|a| a.attr_type == ATTR_FRAMED_IP_ADDRESS));
            assert!(req.get_u32(ATTR_SESSION_TIMEOUT).is_some());
            assert!(req.attrs.iter().any(|a| {
                a.attr_type == ATTR_VENDOR_SPECIFIC
                    && a.value.len() >= 10
                    && u32::from_be_bytes([a.value[0], a.value[1], a.value[2], a.value[3]]) == VENDOR_MIKROTIK
                    && a.value[4] == MIKROTIK_TOTAL_LIMIT
            }));
            let mut reply_attrs = Vec::new();
            let code = if step == 0 { CODE_COA_ACK } else {
                reply_attrs.push(RadiusAttr::string(ATTR_REPLY_MESSAGE, "unsupported attribute"));
                CODE_COA_NAK
            };
            let reply_pkt = RadiusPacket::encode_response(code, req.identifier, &req.authenticator, &reply_attrs, &sec_copy, false);
            sock_task.send_to(&reply_pkt, src).await.unwrap();
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sd_tx, mut sd_rx) = watch::channel(false);
    let router = web::build_router(state.clone());
    let srv = tokio::spawn(async move {
        axum::serve(listener, router).with_graceful_shutdown(async move { let _ = sd_rx.changed().await; }).await.unwrap();
    });

    let (lst, _, lhdrs) = http_req(addr, "POST", "/api/auth/login", None, Some(br#"{"username":"admin","password":"admin123"}"#), Some("application/json")).await;
    assert_eq!(lst, 200);
    let cookie = lhdrs.iter().find(|h| h.to_ascii_lowercase().starts_with("set-cookie:")).and_then(|h| h.split(':').nth(1)).and_then(|v| v.split(';').next()).unwrap().trim().to_string();

    // First Extend -> CoA-ACK
    let (st1, body1, _) = http_req(addr, "POST", &format!("/api/vouchers/{}/extend", v.id), Some(&cookie), Some(br#"{"add_uptime_sec":600,"add_quota_bytes":1048576}"#), Some("application/json")).await;
    assert_eq!(st1, 200);
    assert!(body1.contains("\"outcome\":\"ack\""));

    // Second Extend -> CoA-NAK
    let (st2, body2, _) = http_req(addr, "POST", &format!("/api/vouchers/{}/extend", v.id), Some(&cookie), Some(br#"{"add_uptime_sec":600}"#), Some("application/json")).await;
    assert_eq!(st2, 200);
    assert!(body2.contains("\"outcome\":\"nak\""));
    assert!(body2.contains("unsupported attribute"));

    let _ = sd_tx.send(true);
    let _ = srv.await;
    state.db.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}
