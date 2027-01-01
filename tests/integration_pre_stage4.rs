use md5::{Digest, Md5};
use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd, NasInput, PosInput, ProfileInput};
use qanas_radius::models::NewVoucherInsert;
use qanas_radius::radius::mschapv2::{
    challenge_hash, challenge_response, nt_password_hash, MS_CHAP2_RESPONSE, MS_CHAP2_SUCCESS,
    MS_CHAP_CHALLENGE, MS_MPPE_RECV_KEY, MS_MPPE_SEND_KEY, VENDOR_MICROSOFT,
};
use qanas_radius::radius::packet::{
    RadiusAttr, RadiusPacket, ACCT_STATUS_INTERIM_UPDATE, ACCT_STATUS_START, ACCT_STATUS_STOP, ATTR_ACCT_INPUT_GIGAWORDS,
    ATTR_ACCT_INPUT_OCTETS, ATTR_ACCT_INTERIM_INTERVAL, ATTR_ACCT_OUTPUT_GIGAWORDS,
    ATTR_ACCT_OUTPUT_OCTETS, ATTR_ACCT_SESSION_ID, ATTR_ACCT_SESSION_TIME, ATTR_ACCT_STATUS_TYPE,
    ATTR_FRAMED_IP_ADDRESS, ATTR_FRAMED_POOL, ATTR_USER_NAME, ATTR_USER_PASSWORD,
    CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT, CODE_ACCESS_REQUEST, CODE_ACCOUNTING_REQUEST,
    CODE_ACCOUNTING_RESPONSE, MIKROTIK_GROUP, MIKROTIK_RECV_LIMIT, MIKROTIK_RECV_LIMIT_GIGAWORDS,
    MIKROTIK_XMIT_LIMIT, MIKROTIK_XMIT_LIMIT_GIGAWORDS, VENDOR_MIKROTIK,
};
use qanas_radius::radius;
use qanas_radius::security;
use qanas_radius::state::AppState;
use qanas_radius::web;
use rusqlite::Connection;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qanas_s4_{}_{}_{}",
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

async fn login_cookie(addr: SocketAddr, user: &str, pass: &str) -> String {
    let payload = serde_json::json!({ "username": user, "password": pass }).to_string();
    let (st, _, hdrs) = http_req(
        addr,
        "POST",
        "/api/auth/login",
        None,
        Some(payload.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, 200, "login failed for {user}");
    for h in hdrs {
        let lower = h.to_ascii_lowercase();
        if lower.starts_with("set-cookie:") {
            let val = h.split_once(':').unwrap().1.trim();
            return val.split(';').next().unwrap().to_string();
        }
    }
    panic!("missing set-cookie header");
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
    let cookie = login_cookie(addr, "admin", "admin123").await;
    (addr, state, cookie, data_dir)
}

fn encode_radius_client_pkt(
    code: u8,
    ident: u8,
    req_auth: [u8; 16],
    attrs: &[RadiusAttr],
    secret: &str,
) -> Vec<u8> {
    let mut attr_bytes = Vec::new();
    for a in attrs {
        attr_bytes.push(a.attr_type);
        attr_bytes.push((2 + a.value.len()) as u8);
        attr_bytes.extend_from_slice(&a.value);
    }
    let total_len = (20 + attr_bytes.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(code);
    pkt.push(ident);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&req_auth);
    pkt.extend_from_slice(&attr_bytes);
    if code == CODE_ACCOUNTING_REQUEST {
        let mut h = Md5::new();
        h.update(&pkt);
        h.update(secret.as_bytes());
        let sum = h.finalize();
        pkt[4..20].copy_from_slice(&sum);
    }
    pkt
}

#[tokio::test]
async fn retired_voucher_codes_never_reused_after_delete() {
    let (addr, state, cookie, dir) = spawn_test_server("retired").await;
    let now = chrono::Utc::now().timestamp();
    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "P-Ret".into(),
                mikrotik_group: "g-ret".into(),
                price: 50.0,
                validity_sec: 3600,
                validity_mode: "first_auth".into(),
                shared_users: 1,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    // Create single voucher, delete it, assert retired_voucher_codes blocks re-creation & batch collision
    let (st_c, body_c, _) = http_req(
        addr,
        "POST",
        "/api/vouchers/single",
        Some(&cookie),
        Some(serde_json::json!({ "username": "RET9901", "profile_id": prof.id }).to_string().as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_c, 200);
    let vid = serde_json::from_str::<serde_json::Value>(&body_c).unwrap()["id"]
        .as_i64()
        .unwrap();

    let (st_d, _, _) = http_req(addr, "DELETE", &format!("/api/vouchers/{vid}"), Some(&cookie), None, None).await;
    assert_eq!(st_d, 200);

    // Trigger must have stored lowercased code in retired_voucher_codes
    let taken = state.db.load_taken_voucher_codes().await.unwrap();
    assert!(taken.contains("ret9901"), "deleted code must live in retired_voucher_codes");

    // Attempting to recreate same code must fail with 400 Bad Request
    let (st_dup, _, _) = http_req(
        addr,
        "POST",
        "/api/vouchers/single",
        Some(&cookie),
        Some(serde_json::json!({ "username": "RET9901", "profile_id": prof.id }).to_string().as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_dup, 400);

    // Generate a batch and verify zero codes match any retired code
    let batch_req = serde_json::json!({
        "profile_id": prof.id,
        "quantity": 100,
        "username_len": 4,
        "username_charset": "digits",
        "prefix": "RET"
    })
    .to_string();
    let (st_b, body_b, _) = http_req(
        addr,
        "POST",
        "/api/batches",
        Some(&cookie),
        Some(batch_req.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_b, 200);
    let bjson: serde_json::Value = serde_json::from_str(&body_b).unwrap();
    let cards = bjson["cards"].as_array().unwrap();
    assert_eq!(cards.len(), 100);
    assert!(!cards.iter().any(|c| c["username"].as_str().unwrap().eq_ignore_ascii_case("RET9901")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn financial_ledger_triggers_block_update_and_delete() {
    let (_addr, state, _cookie, dir) = spawn_test_server("ledger_trig").await;
    let now = chrono::Utc::now().timestamp();
    let entry = state
        .db
        .send_write(|reply| DbWriteCmd::CreateLedgerEntry {
            entry_type: "expense".into(),
            reseller_id: None,
            batch_id: None,
            amount: 120.0,
            category: Some("internet".into()),
            note: Some("immutable test".into()),
            admin_id: 1,
            now,
            reply,
        })
        .await
        .unwrap();

    let db_path = dir.join("qanas_radius.db");
    let conn = Connection::open(db_path).unwrap();
    let upd_err = conn
        .execute("UPDATE financial_ledger SET amount = 999 WHERE id = ?1", [entry.id])
        .unwrap_err()
        .to_string();
    assert!(upd_err.contains("financial_ledger is immutable"), "unexpected update err: {upd_err}");

    let del_err = conn
        .execute("DELETE FROM financial_ledger WHERE id = ?1", [entry.id])
        .unwrap_err()
        .to_string();
    assert!(del_err.contains("financial_ledger is immutable"), "unexpected delete err: {del_err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn um6_sqldb_multipart_upload_and_session_history_api() {
    let (addr, _state, cookie, dir) = spawn_test_server("sqldb_mp").await;

    // Build mock UM v6 sqldb with BLOB text, x100 price, expired userprofile fallback, binary IPv4 BLOBs
    let mock_path = dir.join("sqldb");
    {
        let conn = Connection::open(&mock_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE limitation (id INTEGER PRIMARY KEY, downloadLimit INTEGER, uploadLimit INTEGER, transferLimit INTEGER, rateLimit BLOB, uptimeLimit INTEGER, groupName BLOB, ipPool BLOB, addrList BLOB);
             CREATE TABLE profile (id INTEGER PRIMARY KEY, name BLOB, validity INTEGER, startsAt BLOB, price INTEGER, nameForUser BLOB, sharedUsers INTEGER);
             CREATE TABLE pparts (id INTEGER PRIMARY KEY, profileId INTEGER, limitId INTEGER, fromTime INTEGER, tillTime INTEGER, weekdays INTEGER);
             CREATE TABLE \"user\" (id INTEGER PRIMARY KEY, username BLOB, password BLOB, actualProfileId INTEGER, actualProfileName BLOB, uptimeUsed INTEGER, downloadUsed INTEGER, uploadUsed INTEGER, disabled INTEGER, callerId BLOB, comment BLOB, lastIp BLOB);
             CREATE TABLE userprofile (id INTEGER PRIMARY KEY, userId INTEGER, profileId INTEGER, activated INTEGER, endTime INTEGER, state INTEGER, price INTEGER);
             CREATE TABLE session (id INTEGER PRIMARY KEY, userId INTEGER, nasPortId BLOB, callingStationId BLOB, ipUser BLOB, ipRouter BLOB, acctSessionId BLOB, terminCause BLOB, fromTime INTEGER, tillTime INTEGER, upTime INTEGER, bytesDownload INTEGER, bytesUpload INTEGER);",
        )
        .unwrap();
        conn.execute("INSERT INTO limitation VALUES (1, 2147483648, 1073741824, 0, X'314D2F344D', 7200, X'68732D346D', X'706F6F6C2D756D', NULL)", []).unwrap();
        conn.execute("INSERT INTO profile VALUES (10, X'50726F2D3830', 2592000, X'6C6F676F6E', 8000, X'503830', 1)", []).unwrap();
        conn.execute("INSERT INTO pparts VALUES (1, 10, 1, 0, 86400, 127)", []).unwrap();
        conn.execute("INSERT INTO \"user\" VALUES (50, X'553530', X'503530', -1, NULL, 1200, 4096, 2048, 0, X'31313A32323A33333A34343A35353A3636', X'73716C', X'AC1000BD')", []).unwrap();
        conn.execute("INSERT INTO userprofile VALUES (99, 50, 10, 1700000000, 1702592000, 3, 8000)", []).unwrap();
        conn.execute("INSERT INTO session VALUES (1, 50, X'41502028343029', X'31313A32323A33333A34343A35353A3636', X'AC1000BD', X'C0A85801', X'7365732D3530', X'557365722D52657175657374', 1700000100, 1700001300, 1200, 4096, 2048)", []).unwrap();
    }
    let raw_sqlite = std::fs::read(&mock_path).unwrap();

    let boundary = "----QanasBoundaryTest123";
    let mut mp = Vec::new();
    for (k, v) in [("dry_run", "false"), ("import_sessions", "1"), ("duplicate_policy", "skip")] {
        mp.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes());
    }
    mp.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sqldb\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    mp.extend_from_slice(&raw_sqlite);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let (st, body, _) = http_req(
        addr,
        "POST",
        "/api/import/v6/sqldb",
        Some(&cookie),
        Some(&mp),
        Some(&format!("multipart/form-data; boundary={boundary}")),
    )
    .await;
    assert_eq!(st, 200, "sqldb upload failed: {body}");
    let res: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(res["imported_count"].as_u64(), Some(1));
    assert_eq!(res["sessions_imported"].as_u64(), Some(1));

    // Verify scaled price (8000 -> 80.0), DL/UL limits & pool persisted on profile
    let (_, pbody, _) = http_req(addr, "GET", "/api/profiles", Some(&cookie), None, None).await;
    let profs: Vec<serde_json::Value> = serde_json::from_str(&pbody).unwrap();
    let p80 = profs.iter().find(|p| p["name"] == "Pro-80").unwrap();
    assert!((p80["price"].as_f64().unwrap() - 80.0).abs() < 0.01);
    assert_eq!(p80["download_limit_bytes"].as_i64(), Some(2_147_483_648));
    assert_eq!(p80["upload_limit_bytes"].as_i64(), Some(1_073_741_824));
    assert_eq!(p80["framed_pool"].as_str(), Some("pool-um"));

    // Verify Session History API returns decoded IPv4 172.16.0.189 & AP (40)
    let (sh_st, sh_body, _) = http_req(addr, "GET", "/api/sessions/history?q=U50", Some(&cookie), None, None).await;
    assert_eq!(sh_st, 200);
    let sh: serde_json::Value = serde_json::from_str(&sh_body).unwrap();
    assert_eq!(sh["total"].as_i64(), Some(1));
    assert_eq!(sh["items"][0]["framed_ip"].as_str(), Some("172.16.0.189"));
    assert_eq!(sh["items"][0]["nas_port_id"].as_str(), Some("AP (40)"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reverse_export_calculates_exact_remaining_balances() {
    let (addr, state, cookie, dir) = spawn_test_server("rev_exp").await;
    let now = chrono::Utc::now().timestamp();
    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "RevPack".into(),
                mikrotik_group: "hs-rev".into(),
                price: 100.0,
                validity_sec: 86400,
                uptime_limit_sec: 3600,
                quota_limit_bytes: 0,
                download_limit_bytes: 5_000_000_000,
                upload_limit_bytes: 2_000_000_000,
                shared_users: 1,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();

    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "REV-B".into(),
            profile_id: prof.id,
            reseller_id: None,
            prefix: None,
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 100.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: vec![
                NewVoucherInsert { username: "REV_UNUSED".into(), username_norm: "rev_unused".into(), ..Default::default() },
                NewVoucherInsert { username: "REV_ACTIVE".into(), username_norm: "rev_active".into(), ..Default::default() },
            ],
            now,
            reply,
        })
        .await
        .unwrap();

    // Simulate REV_ACTIVE consumption: 1000s uptime, 1GB download (bytes_out), 500MB upload (bytes_in)
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        conn.execute(
            "UPDATE vouchers SET status = 'active', uptime_used_sec = 1000, bytes_out = 1000000000, bytes_in = 500000000, expires_at = ?1 WHERE username = 'REV_ACTIVE'",
            [now + 10_000],
        ).unwrap();
    }

    // Check Hotspot .rsc
    let (st_hs, rsc_hs, _) = http_req(addr, "GET", "/api/export/mikrotik/rsc?target=hotspot", Some(&cookie), None, None).await;
    assert_eq!(st_hs, 200);
    assert!(rsc_hs.contains("add name=\"REV_UNUSED\" profile=\"hs-rev\" limit-uptime=3600s limit-bytes-out=5000000000 limit-bytes-in=2000000000"));
    assert!(rsc_hs.contains("add name=\"REV_ACTIVE\" profile=\"hs-rev\" limit-uptime=2600s limit-bytes-out=4000000000 limit-bytes-in=1500000000"));

    // Check UM v6 .rsc creates dedicated remaining profile for active card
    let (st_u6, rsc_u6, _) = http_req(addr, "GET", "/api/export/mikrotik/rsc?target=um_v6", Some(&cookie), None, None).await;
    assert_eq!(st_u6, 200);
    assert!(rsc_u6.contains("uptime-limit=2600s download-limit=4000000000 upload-limit=1500000000"));
    assert!(rsc_u6.contains("profile=\"RevPack\""));
    assert!(rsc_u6.contains("profile=\"rem_RevPack_"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn radius_dl_ul_64bit_mschapv2_pool_ip_interim_allowed_nas_and_queued_profile() {
    let (addr, state, cookie, dir) = spawn_test_server("rad_s4").await;
    let now = chrono::Utc::now().timestamp();

    let nas1 = state
        .db
        .send_write(|reply| DbWriteCmd::CreateNas {
            input: NasInput {
                name: "AllowedNAS".into(),
                ip_address: "127.0.0.1".into(),
                nas_identifier: None,
                secret: "s4secret".into(),
                ros_version: "v7".into(),
                coa_port: 3799,
                require_msg_auth: false,
                is_active: true,
            },
            now,
            reply,
        })
        .await
        .unwrap();
    let nas2 = state
        .db
        .send_write(|reply| DbWriteCmd::CreateNas {
            input: NasInput {
                name: "BlockedNAS".into(),
                ip_address: "127.0.0.2".into(),
                nas_identifier: None,
                secret: "s4secret".into(),
                ros_version: "v7".into(),
                coa_port: 3799,
                require_msg_auth: false,
                is_active: true,
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.nas_by_ip.insert(nas1.ip_address.clone(), nas1.clone());
    state.nas_by_id.insert(nas1.id, nas1.clone());
    state.nas_by_ip.insert(nas2.ip_address.clone(), nas2.clone());
    state.nas_by_id.insert(nas2.id, nas2.clone());

    let prof_a = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "UM-Full-A".into(),
                mikrotik_group: "pppoe-a".into(),
                price: 200.0,
                validity_sec: 86400,
                uptime_limit_sec: 3600,
                download_limit_bytes: 6_i64 * 1024 * 1024 * 1024, // 6 GiB (> 4 GiB!)
                upload_limit_bytes: 5_i64 * 1024 * 1024 * 1024,   // 5 GiB (> 4 GiB!)
                framed_pool: Some("pppoe-pool".into()),
                acct_interim_interval: Some(120),
                allowed_nas_id: Some(nas1.id),
                shared_users: 1,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    let prof_b = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "UM-Queued-B".into(),
                mikrotik_group: "pppoe-b".into(),
                price: 100.0,
                validity_sec: 7200,
                uptime_limit_sec: 1800,
                shared_users: 1,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof_a.id, prof_a.clone());
    state.profiles_by_id.insert(prof_b.id, prof_b.clone());

    let vid = state
        .db
        .send_write(|reply| DbWriteCmd::CreateSingleVoucher {
            username: "PPPOE_U1".into(),
            username_norm: "pppoe_u1".into(),
            password: Some("pass99".into()),
            profile_id: prof_a.id,
            lock_mac_override: None,
            expires_at: None,
            download_limit_bytes: 0,
            upload_limit_bytes: 0,
            framed_ip_address: Some("10.88.1.55".into()),
            framed_pool: None,
            allowed_nas_id: None,
            now,
            reply,
        })
        .await
        .unwrap();

    // Queue Profile B onto PPPOE_U1
    let (qp_st, _, _) = http_req(
        addr,
        "POST",
        &format!("/api/vouchers/{vid}/queued-profiles"),
        Some(&cookie),
        Some(serde_json::json!({ "profile_id": prof_b.id }).to_string().as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(qp_st, 200);

    // Start UDP RADIUS listeners on ephemeral localhost ports
    let auth_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let acct_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let auth_addr = auth_sock.local_addr().unwrap();
    let acct_addr = acct_sock.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    tokio::spawn(radius::serve_radius(Arc::clone(&state), auth_sock, acct_sock, sd_rx));

    // 1) Sending from disallowed NAS (127.0.0.2) returns Access-Reject
    let nas2_sock = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let bad_req_auth: [u8; 16] = rand::random();
    let mut pap = b"pass99".to_vec();
    pap.resize(16, 0);
    let mut h = Md5::new();
    h.update(b"s4secret");
    h.update(bad_req_auth);
    let pad = h.finalize();
    for i in 0..16 {
        pap[i] ^= pad[i];
    }
    let bad_pkt = encode_radius_client_pkt(
        CODE_ACCESS_REQUEST,
        1,
        bad_req_auth,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "PPPOE_U1"),
            RadiusAttr { attr_type: ATTR_USER_PASSWORD, value: pap },
        ],
        "s4secret",
    );
    nas2_sock.send_to(&bad_pkt, auth_addr).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), nas2_sock.recv_from(&mut buf)).await.unwrap().unwrap();
    let bad_resp = RadiusPacket::parse(&buf[..n]).unwrap();
    assert_eq!(bad_resp.code, CODE_ACCESS_REJECT);

    // 2) Authentic MS-CHAPv2 login from Allowed NAS (127.0.0.1)
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let auth_chal: [u8; 16] = rand::random();
    let peer_chal: [u8; 16] = rand::random();
    let ch = challenge_hash(&peer_chal, &auth_chal, b"PPPOE_U1");
    let nt = challenge_response(&ch, &nt_password_hash("pass99"));
    let mut ms2 = [0u8; 50];
    ms2[0] = 3;
    ms2[2..18].copy_from_slice(&peer_chal);
    ms2[26..50].copy_from_slice(&nt);

    let req_pkt = encode_radius_client_pkt(
        CODE_ACCESS_REQUEST,
        2,
        rand::random(),
        &[
            RadiusAttr::string(ATTR_USER_NAME, "PPPOE_U1"),
            RadiusAttr::vsa_bytes(VENDOR_MICROSOFT, MS_CHAP_CHALLENGE, &auth_chal),
            RadiusAttr::vsa_bytes(VENDOR_MICROSOFT, MS_CHAP2_RESPONSE, &ms2),
        ],
        "s4secret",
    );
    cli.send_to(&req_pkt, auth_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli.recv_from(&mut buf)).await.unwrap().unwrap();
    let resp = RadiusPacket::parse(&buf[..n]).unwrap();
    assert_eq!(resp.code, CODE_ACCESS_ACCEPT);

    let vsa_u32 = |vid: u32, vt: u8| -> Option<u32> {
        let b = resp.get_vsa(vid, vt)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let dl_total = (((vsa_u32(VENDOR_MIKROTIK, MIKROTIK_XMIT_LIMIT_GIGAWORDS).unwrap() as u64) << 32)
        | (vsa_u32(VENDOR_MIKROTIK, MIKROTIK_XMIT_LIMIT).unwrap() as u64)) as i64;
    let ul_total = (((vsa_u32(VENDOR_MIKROTIK, MIKROTIK_RECV_LIMIT_GIGAWORDS).unwrap() as u64) << 32)
        | (vsa_u32(VENDOR_MIKROTIK, MIKROTIK_RECV_LIMIT).unwrap() as u64)) as i64;
    assert_eq!(dl_total, 6_i64 * 1024 * 1024 * 1024);
    assert_eq!(ul_total, 5_i64 * 1024 * 1024 * 1024);
    assert_eq!(resp.get_u32(ATTR_ACCT_INTERIM_INTERVAL), Some(120));
    assert_eq!(resp.get_ipv4(ATTR_FRAMED_IP_ADDRESS), Some(Ipv4Addr::new(10, 88, 1, 55)));
    assert_eq!(resp.get_string(ATTR_FRAMED_POOL).as_deref(), Some("pppoe-pool"));
    let ms_succ = resp.get_vsa(VENDOR_MICROSOFT, MS_CHAP2_SUCCESS).unwrap();
    assert!(std::str::from_utf8(&ms_succ[1..]).unwrap().starts_with("S="));
    assert!(resp.get_vsa(VENDOR_MICROSOFT, MS_MPPE_SEND_KEY).is_some());
    assert!(resp.get_vsa(VENDOR_MICROSOFT, MS_MPPE_RECV_KEY).is_some());

    // 3) Exhaust 6 GiB download limit via Accounting Start + Stop -> triggers Queued Profile B promotion!
    let start_pkt = encode_radius_client_pkt(
        CODE_ACCOUNTING_REQUEST,
        10,
        [0u8; 16],
        &[
            RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, ACCT_STATUS_START),
            RadiusAttr::string(ATTR_ACCT_SESSION_ID, "s-qp-1"),
            RadiusAttr::string(ATTR_USER_NAME, "PPPOE_U1"),
        ],
        "s4secret",
    );
    cli.send_to(&start_pkt, acct_addr).await.unwrap();
    let (n, _) = cli.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n]).unwrap().code, CODE_ACCOUNTING_RESPONSE);

    let stop_pkt = encode_radius_client_pkt(
        CODE_ACCOUNTING_REQUEST,
        11,
        [0u8; 16],
        &[
            RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, ACCT_STATUS_STOP),
            RadiusAttr::string(ATTR_ACCT_SESSION_ID, "s-qp-1"),
            RadiusAttr::string(ATTR_USER_NAME, "PPPOE_U1"),
            RadiusAttr::u32_val(ATTR_ACCT_SESSION_TIME, 600),
            RadiusAttr::u32_val(ATTR_ACCT_INPUT_OCTETS, 1000),
            RadiusAttr::u32_val(ATTR_ACCT_INPUT_GIGAWORDS, 0),
            RadiusAttr::u32_val(ATTR_ACCT_OUTPUT_OCTETS, 0),
            RadiusAttr::u32_val(ATTR_ACCT_OUTPUT_GIGAWORDS, 2), // 8 GiB DL > 6 GiB limit!
        ],
        "s4secret",
    );
    cli.send_to(&stop_pkt, acct_addr).await.unwrap();
    let (n, _) = cli.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n]).unwrap().code, CODE_ACCOUNTING_RESPONSE);

    // Next auth login MUST get Profile B ("pppoe-b") with zeroed counters!
    let mut pap2 = b"pass99".to_vec();
    pap2.resize(16, 0);
    let r2_auth: [u8; 16] = rand::random();
    let mut h2 = Md5::new();
    h2.update(b"s4secret");
    h2.update(r2_auth);
    let pad2 = h2.finalize();
    for i in 0..16 {
        pap2[i] ^= pad2[i];
    }
    let req2 = encode_radius_client_pkt(
        CODE_ACCESS_REQUEST,
        12,
        r2_auth,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "PPPOE_U1"),
            RadiusAttr { attr_type: ATTR_USER_PASSWORD, value: pap2 },
        ],
        "s4secret",
    );
    cli.send_to(&req2, auth_addr).await.unwrap();
    let (n, _) = cli.recv_from(&mut buf).await.unwrap();
    let resp2 = RadiusPacket::parse(&buf[..n]).unwrap();
    assert_eq!(resp2.code, CODE_ACCESS_ACCEPT);
    assert_eq!(
        std::str::from_utf8(resp2.get_vsa(VENDOR_MIKROTIK, MIKROTIK_GROUP).unwrap()).unwrap(),
        "pppoe-b"
    );

    // Verify Reset Counters API sets status back to unused
    let (st_rst, body_rst, _) = http_req(
        addr,
        "POST",
        &format!("/api/vouchers/{vid}/reset-counters"),
        Some(&cookie),
        Some(br#"{"clear_mac":true}"#),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_rst, 200);
    let rst_json: serde_json::Value = serde_json::from_str(&body_rst).unwrap();
    assert_eq!(rst_json["status"].as_str(), Some("unused"));

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rbac_enforces_403_for_viewer_and_reseller_and_admin_only_guards() {
    let (addr, state, owner_cookie, dir) = spawn_test_server("rbac_s4").await;
    let now = chrono::Utc::now().timestamp();
    let pos = state
        .db
        .send_write(|reply| DbWriteCmd::CreatePos {
            input: PosInput { name: "Shop1".into(), pos_type: "pos".into(), is_active: true, ..Default::default() },
            now,
            reply,
        })
        .await
        .unwrap();
    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput { name: "P-Rbac".into(), mikrotik_group: "g-r".into(), ..Default::default() },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    for (uname, role, rid) in [
        ("viewer1", "viewer", None),
        ("reseller1", "reseller", Some(pos.id)),
        ("op1", "operator", None),
    ] {
        let ureq = serde_json::json!({ "username": uname, "password": "password123", "role": role, "reseller_id": rid }).to_string();
        let (st, b, _) = http_req(addr, "POST", "/api/users", Some(&owner_cookie), Some(ureq.as_bytes()), Some("application/json")).await;
        assert_eq!(st, 200, "create {uname} failed: {b}");
    }

    let v_cookie = login_cookie(addr, "viewer1", "password123").await;
    let r_cookie = login_cookie(addr, "reseller1", "password123").await;
    let o_cookie = login_cookie(addr, "op1", "password123").await;

    let checks: Vec<(&str, &str, Option<&[u8]>)> = vec![
        ("POST", "/api/nas", Some(br#"{"name":"N1","ip_address":"10.0.0.1","secret":"s"}"#)),
        ("POST", "/api/sectors", Some(br#"{"name":"S1","match_type":"nas_port","match_value":"p1"}"#)),
        ("PUT", "/api/settings", Some(br#"{"default_currency":"USD"}"#)),
        ("POST", "/api/profiles", Some(br#"{"name":"X","mikrotik_group":"gx"}"#)),
        ("POST", "/api/batches", Some(serde_json::json!({"profile_id":prof.id,"quantity":5}).to_string().into_bytes().leak())),
        ("POST", "/api/vouchers/bulk-delete", Some(br#"{"voucher_ids":[1]}"#)),
        ("POST", "/api/vouchers/cleanup", Some(br#"{"statuses":["disabled"],"older_than_days":30}"#)),
        ("POST", "/api/maintenance/vacuum", None),
        ("GET", "/api/maintenance/backup", None),
        ("GET", "/api/export/mikrotik/rsc?target=um_v6", None),
        ("GET", "/api/mikrotik-script?ros_version=v6", None),
        ("POST", "/api/import/v6/ftp", Some(br#"{"host":"127.0.0.1","username":"admin","password":"pw"}"#)),
        ("POST", "/api/pos", Some(br#"{"name":"NewPOS"}"#)),
    ];

    for (m, p, b) in &checks {
        let ct = b.map(|_| "application/json");
        let (st_v, _, _) = http_req(addr, m, p, Some(&v_cookie), *b, ct).await;
        assert_eq!(st_v, 403, "viewer should get 403 on {m} {p}, got {st_v}");
        let (st_r, _, _) = http_req(addr, m, p, Some(&r_cookie), *b, ct).await;
        assert_eq!(st_r, 403, "reseller should get 403 on {m} {p}, got {st_r}");
    }

    // Operator succeeds on batches/vouchers, gets 403 on Admin-only endpoints
    let op_batch = serde_json::json!({ "profile_id": prof.id, "quantity": 2 }).to_string();
    let (st_ob, _, _) = http_req(addr, "POST", "/api/batches", Some(&o_cookie), Some(op_batch.as_bytes()), Some("application/json")).await;
    assert_eq!(st_ob, 200);
    let (st_ovac, _, _) = http_req(addr, "POST", "/api/maintenance/vacuum", Some(&o_cookie), None, None).await;
    assert_eq!(st_ovac, 403);
    let (st_oexp, _, _) = http_req(addr, "GET", "/api/export/mikrotik/rsc?target=um_v6", Some(&o_cookie), None, None).await;
    assert_eq!(st_oexp, 403);
    let (st_omk, _, _) = http_req(addr, "GET", "/api/mikrotik-script?ros_version=v6", Some(&o_cookie), None, None).await;
    assert_eq!(st_omk, 403);
    let (st_admk, _, _) = http_req(addr, "GET", "/api/mikrotik-script?ros_version=v6", Some(&owner_cookie), None, None).await;
    assert_eq!(st_admk, 200);
    let (st_opftp, _, _) = http_req(addr, "POST", "/api/import/v6/ftp", Some(&o_cookie), Some(br#"{"host":"127.0.0.1","username":"admin","password":"pw"}"#), Some("application/json")).await;
    assert_eq!(st_opftp, 403);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mikrotik_tcp_api_client_mock_roundtrip() {
    let (addr, _state, cookie, dir) = spawn_test_server("mt_mock").await;

    async fn write_ros_word(s: &mut TcpStream, w: &str) {
        let b = w.as_bytes();
        s.write_u8(b.len() as u8).await.unwrap();
        if !b.is_empty() {
            s.write_all(b).await.unwrap();
        }
    }
    async fn read_ros_sentence(s: &mut TcpStream) -> Vec<String> {
        let mut words = Vec::new();
        loop {
            let l = s.read_u8().await.unwrap() as usize;
            if l == 0 {
                break;
            }
            let mut buf = vec![0u8; l];
            s.read_exact(&mut buf).await.unwrap();
            words.push(String::from_utf8_lossy(&buf).into_owned());
        }
        words
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        loop {
            let sent = read_ros_sentence(&mut sock).await;
            if sent.is_empty() {
                break;
            }
            match sent[0].as_str() {
                "/login" => {
                    write_ros_word(&mut sock, "!done").await;
                    write_ros_word(&mut sock, "").await;
                }
                "/system/resource/print" => {
                    for w in ["!re", "=version=7.16 (stable)", "=board-name=RB5009", "=architecture-name=arm64"] {
                        write_ros_word(&mut sock, w).await;
                    }
                    write_ros_word(&mut sock, "").await;
                    write_ros_word(&mut sock, "!done").await;
                    write_ros_word(&mut sock, "").await;
                }
                "/system/identity/print" => {
                    for w in ["!re", "=name=AlqanasCore"] {
                        write_ros_word(&mut sock, w).await;
                    }
                    write_ros_word(&mut sock, "").await;
                    write_ros_word(&mut sock, "!done").await;
                    write_ros_word(&mut sock, "").await;
                    break;
                }
                _ => {
                    write_ros_word(&mut sock, "!done").await;
                    write_ros_word(&mut sock, "").await;
                }
            }
            sock.flush().await.unwrap();
        }
    });

    let body = serde_json::json!({
        "host": "127.0.0.1",
        "port": api_port,
        "username": "admin",
        "password": "pw"
    })
    .to_string();
    let (st, resp, _) = http_req(
        addr,
        "POST",
        "/api/mikrotik/api/test",
        Some(&cookie),
        Some(body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, 200, "api/test failed: {resp}");
    let j: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(j["is_v7"].as_bool(), Some(true));
    assert_eq!(j["identity"].as_str(), Some("AlqanasCore"));

    let _ = HashMap::<String, String>::new();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn um_v6_api_pull_uses_profile_limitation_retires_expired_and_guards_today_sales() {
    let (addr, _state, cookie, dir) = spawn_test_server("um6_hotfix").await;
    let now = chrono::Utc::now().timestamp();
    let cmds_seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cmds_ref = cmds_seen.clone();

    async fn write_w(s: &mut TcpStream, w: &str) {
        let b = w.as_bytes();
        if b.len() < 0x80 {
            s.write_u8(b.len() as u8).await.unwrap();
        } else {
            let l = b.len() as u16;
            s.write_u8(((l >> 8) as u8) | 0x80).await.unwrap();
            s.write_u8((l & 0xff) as u8).await.unwrap();
        }
        if !b.is_empty() {
            s.write_all(b).await.unwrap();
        }
    }
    async fn read_sent(s: &mut TcpStream) -> Vec<String> {
        let mut words = Vec::new();
        loop {
            let b0 = match s.read_u8().await {
                Ok(v) => v as usize,
                Err(_) => return words,
            };
            let len = if b0 == 0 {
                0
            } else if b0 < 0x80 {
                b0
            } else {
                let b1 = s.read_u8().await.unwrap() as usize;
                ((b0 & !0x80) << 8) | b1
            };
            if len == 0 {
                break;
            }
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await.unwrap();
            words.push(String::from_utf8_lossy(&buf).into_owned());
        }
        words
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = listener.local_addr().unwrap().port();
    let end_time_hist_today = (now + 3 * 86400 - 3600).to_string(); // validity 3d -> first_login was 1h ago today!
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cmds_c = cmds_ref.clone();
            let eth = end_time_hist_today.clone();
            tokio::spawn(async move {
                loop {
                    let sent = read_sent(&mut sock).await;
                    if sent.is_empty() {
                        break;
                    }
                    let cmd = sent[0].clone();
                    cmds_c.lock().unwrap().push(cmd.clone());
                    match cmd.as_str() {
                        "/login" => {
                            write_w(&mut sock, "!done").await;
                            write_w(&mut sock, "").await;
                        }
                        "/tool/user-manager/profile/limitation/print" => {
                            for w in [
                                "!re",
                                "=name=Lim350",
                                "=uptime-limit=3h",
                                "=transfer-limit=350MiB",
                                "=download-limit=800MiB",
                                "=upload-limit=2GiB",
                                "=group-name=grp-350",
                            ] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            write_w(&mut sock, "!done").await;
                            write_w(&mut sock, "").await;
                        }
                        "/tool/user-manager/profile/profile-limitation/print" => {
                            for w in ["!re", "=profile=Pack350", "=limitation=Lim350"] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            write_w(&mut sock, "!done").await;
                            write_w(&mut sock, "").await;
                        }
                        "/tool/user-manager/profile/print" => {
                            for w in ["!re", "=name=Pack350", "=price=250", "=validity=3d", "=shared-users=2"] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            write_w(&mut sock, "!done").await;
                            write_w(&mut sock, "").await;
                        }
                        "/tool/user-manager/user/print" => {
                            // 1) Active historical card (exp - 3d = 1h ago today)
                            for w in [
                                "!re",
                                "=username=ACT_TODAY_HIST",
                                "=password=p1",
                                "=actual-profile=Pack350",
                                "=uptime-used=10m",
                                "=download-used=10MiB",
                                "=upload-used=2MiB",
                                &format!("=end-time={eth}"),
                                "=disabled=false",
                            ] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            // 2) Active card with no end-time
                            for w in [
                                "!re",
                                "=username=ACT_NOEXP",
                                "=password=p2",
                                "=actual-profile=Pack350",
                                "=uptime-used=15m",
                                "=disabled=false",
                            ] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            // 3) Unused card
                            for w in [
                                "!re",
                                "=username=UNU200",
                                "=password=p3",
                                "=actual-profile=Pack350",
                                "=uptime-used=0s",
                                "=disabled=false",
                            ] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            // 4) Expired card with cleared actual-profile (must NOT create UM-Imported)
                            for w in [
                                "!re",
                                "=username=EXP_NOLINK",
                                "=actual-profile=",
                                "=uptime-used=3h",
                                "=download-used=367001600",
                                "=disabled=false",
                            ] {
                                write_w(&mut sock, w).await;
                            }
                            write_w(&mut sock, "").await;
                            write_w(&mut sock, "!done").await;
                            write_w(&mut sock, "").await;
                        }
                        _ => {
                            write_w(&mut sock, "!done").await;
                            write_w(&mut sock, "").await;
                        }
                    }
                    sock.flush().await.unwrap();
                }
            });
        }
    });

    // 1. Dry-run verify top-level shape, profile-limitation path, limits, and retired_expired_count
    let dry_body = serde_json::json!({
        "host": "127.0.0.1",
        "port": api_port,
        "username": "admin",
        "password": "pw",
        "source": "um_v6",
        "default_profile": "UM-Imported",
        "dry_run": true
    })
    .to_string();
    let (st_dry, resp_dry, _) = http_req(
        addr,
        "POST",
        "/api/import/mikrotik/api",
        Some(&cookie),
        Some(dry_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_dry, 200, "dry run failed: {resp_dry}");
    let dj: serde_json::Value = serde_json::from_str(&resp_dry).unwrap();
    assert_eq!(dj["total_found"].as_u64(), Some(3));
    assert_eq!(dj["retired_expired_count"].as_u64(), Some(1));
    let profs_create = dj["profiles_to_create"].as_array().unwrap();
    assert_eq!(profs_create.len(), 1);
    assert_eq!(profs_create[0]["name"].as_str(), Some("Pack350"));
    assert_eq!(profs_create[0]["uptime_limit_sec"].as_i64(), Some(10_800));
    assert_eq!(profs_create[0]["quota_limit_bytes"].as_i64(), Some(350 * 1024 * 1024));
    assert!(
        cmds_seen
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "/tool/user-manager/profile/limitation/print"),
        "expected pull_um_v6 to call /tool/user-manager/profile/limitation/print"
    );
    assert!(
        cmds_seen
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "/tool/user-manager/profile/profile-limitation/print"),
        "expected pull_um_v6 to call /tool/user-manager/profile/profile-limitation/print"
    );

    // 2. Execute import
    let exec_body = serde_json::json!({
        "host": "127.0.0.1",
        "port": api_port,
        "username": "admin",
        "password": "pw",
        "source": "um_v6",
        "default_profile": "UM-Imported",
        "dry_run": false
    })
    .to_string();
    let (st_ex, resp_ex, _) = http_req(
        addr,
        "POST",
        "/api/import/mikrotik/api",
        Some(&cookie),
        Some(exec_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_ex, 200, "exec failed: {resp_ex}");
    let ej: serde_json::Value = serde_json::from_str(&resp_ex).unwrap();
    assert_eq!(ej["imported_count"].as_u64(), Some(3));
    assert_eq!(ej["retired_expired_count"].as_u64(), Some(1));

    // Verify DB state directly
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        let dummy_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM profiles WHERE name IN ('UM-Imported', 'MikroTik-Imported')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dummy_cnt, 0, "dummy profile must NOT be created for expired profile-less vouchers");

        let (dl, ul): (i64, i64) = conn
            .query_row(
                "SELECT download_limit_bytes, upload_limit_bytes FROM profiles WHERE name = 'Pack350'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(dl, 800 * 1024 * 1024);
        assert_eq!(ul, 2 * 1024 * 1024 * 1024);

        let retired_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM retired_voucher_codes WHERE code = 'EXP_NOLINK'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(retired_cnt, 1);

        let noexp_first: Option<i64> = conn
            .query_row(
                "SELECT first_login_at FROM vouchers WHERE username = 'ACT_NOEXP'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(noexp_first, None, "active import without end-time must keep first_login_at = NULL");
    }

    // 3. Today's analytics & sales report must NOT be inflated by historical imported vouchers
    let (st_an, resp_an, _) = http_req(addr, "GET", "/api/analytics/dashboard?period=today", Some(&cookie), None, None).await;
    assert_eq!(st_an, 200);
    let an_j: serde_json::Value = serde_json::from_str(&resp_an).unwrap();
    assert_eq!(an_j["activated_count"].as_i64(), Some(0));
    assert_eq!(an_j["gross_revenue"].as_f64(), Some(0.0));

    let (st_rep, resp_rep, _) = http_req(addr, "GET", "/api/reports/sales?group_by=summary", Some(&cookie), None, None).await;
    assert_eq!(st_rep, 200);
    let rep_j: serde_json::Value = serde_json::from_str(&resp_rep).unwrap();
    assert_eq!(rep_j["total_cards"].as_i64(), Some(0));
    assert_eq!(rep_j["total_gross"].as_f64(), Some(0.0));

    // 4. Reverse UM v6 RSC export uses `/tool user-manager profile limitation` & `profile-limitation add`
    let (st_rsc, body_rsc, _) = http_req(addr, "GET", "/api/export/mikrotik/rsc?target=um_v6", Some(&cookie), None, None).await;
    assert_eq!(st_rsc, 200);
    assert!(body_rsc.contains("/tool user-manager profile limitation"));
    assert!(body_rsc.contains("profile-limitation add"));
    assert!(!body_rsc.contains("/tool user-manager profile limitation add profile="));

    // 5. Simulate real post-import activation on UNU200 (first_login_at > created_at) -> MUST count in Today sales
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        conn.execute(
            "UPDATE vouchers SET status = 'active', first_login_at = created_at + 5 WHERE username = 'UNU200'",
            [],
        )
        .unwrap();
    }
    let (st_an2, resp_an2, _) = http_req(addr, "GET", "/api/analytics/dashboard?period=today", Some(&cookie), None, None).await;
    assert_eq!(st_an2, 200);
    let an2_j: serde_json::Value = serde_json::from_str(&resp_an2).unwrap();
    assert_eq!(an2_j["activated_count"].as_i64(), Some(1));
    assert_eq!(an2_j["gross_revenue"].as_f64(), Some(250.0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ftp_sqldb_pull_auto_path_quick_check_retry_and_accurate_import() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let (addr, _state, cookie, dir) = spawn_test_server("ftp_sqldb").await;
    let now = chrono::Utc::now().timestamp();

    // 1. Create a real sqldb SQLite file covering all required columns including profileTillTime, lastSeenAt, state=3 expired, sessions
    let src_sqldb = dir.join("mock_router_sqldb");
    let prof_till = now + 500_000;
    let last_seen = now - 600;
    let activated_ts = now - 3_600; // earlier today before import (must NOT inflate Today sales!)
    {
        let conn = Connection::open(&src_sqldb).unwrap();
        conn.execute_batch(
            "CREATE TABLE limitation (id INTEGER PRIMARY KEY, downloadLimit INTEGER, uploadLimit INTEGER, transferLimit INTEGER, rateLimit BLOB, uptimeLimit INTEGER, groupName BLOB, ipPool BLOB, addrList BLOB);
             CREATE TABLE profile (id INTEGER PRIMARY KEY, name BLOB, validity INTEGER, startsAt BLOB, price INTEGER, nameForUser BLOB, sharedUsers INTEGER);
             CREATE TABLE pparts (id INTEGER PRIMARY KEY, profileId INTEGER, limitId INTEGER, fromTime INTEGER, tillTime INTEGER, weekdays INTEGER);
             CREATE TABLE \"user\" (id INTEGER PRIMARY KEY, username BLOB, password BLOB, actualProfileId INTEGER, actualProfileName BLOB, uptimeUsed INTEGER, downloadUsed INTEGER, uploadUsed INTEGER, disabled INTEGER, callerId BLOB, comment BLOB, lastIp BLOB, profileTillTime INTEGER, lastSeenAt INTEGER);
             CREATE TABLE userprofile (id INTEGER PRIMARY KEY, userId INTEGER, profileId INTEGER, activated INTEGER, endTime INTEGER, state INTEGER, price INTEGER);
             CREATE TABLE session (id INTEGER PRIMARY KEY, userId INTEGER, nasPortId BLOB, callingStationId BLOB, ipUser BLOB, ipRouter BLOB, acctSessionId BLOB, terminCause BLOB, fromTime INTEGER, tillTime INTEGER, upTime INTEGER, bytesDownload INTEGER, bytesUpload INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO limitation VALUES (1, 400000000, 100000000, 500000000, X'324D2F344D', 14400, X'68732D3530306D', X'706F6F6C2D667470', X'7669702D6C697374')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO profile VALUES (10, X'4654502D353030', 604800, X'6C6F676F6E', 35000, X'46353030', 2)",
            [],
        ).unwrap();
        conn.execute("INSERT INTO pparts VALUES (1, 10, 1, 0, 86400, 127)", []).unwrap();
        // Active card using user.profileTillTime and user.lastSeenAt
        conn.execute(
            "INSERT INTO \"user\" VALUES (1, X'4654505F414354', X'7031', 10, X'4654502D353030', 1200, 2000000, 500000, 0, NULL, X'6F6B', X'AC100055', ?1, ?2)",
            [prof_till, last_seen],
        ).unwrap();
        conn.execute(
            "INSERT INTO userprofile VALUES (11, 1, 10, ?1, 0, 2, 35000)",
            [activated_ts],
        ).unwrap();
        // Expired card (state=3) -> retired into retired_voucher_codes when retire_expired=true
        conn.execute(
            "INSERT INTO \"user\" VALUES (2, X'4654505F455850', X'7032', -1, NULL, 14400, 1000, 500, 0, NULL, NULL, NULL, 0, ?1)",
            [now - 90_000],
        ).unwrap();
        conn.execute(
            "INSERT INTO userprofile VALUES (12, 2, 10, ?1, ?2, 3, 35000)",
            [now - 700_000, now - 10_000],
        ).unwrap();
        conn.execute(
            "INSERT INTO session VALUES (1, 1, X'41502D31', X'41413A42423A43433A44443A45453A4646', X'AC100055', X'C0A85801', X'732D31', X'55736572', ?1, ?2, 1200, 2000000, 500000)",
            [now - 1800, now - 600],
        ).unwrap();
    }
    let valid_sqldb_bytes = Arc::new(std::fs::read(&src_sqldb).unwrap());
    let retr_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // 2. Spawn Mock PASV FTP Server:
    //    - `disk1/user-manager/sqldb` -> 550 (tests fallback discovery)
    //    - `user-manager/sqldb` -> 1st attempt sends corrupt data (quick_check fails -> triggers 500ms retry); 2nd attempt sends valid SQLite
    let ftp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ftp_port = ftp_listener.local_addr().unwrap().port();
    let bytes_ref = valid_sqldb_bytes.clone();
    let retr_ref = retr_attempts.clone();

    tokio::spawn(async move {
        while let Ok((ctrl, _)) = ftp_listener.accept().await {
            let b_ref = bytes_ref.clone();
            let r_ref = retr_ref.clone();
            tokio::spawn(async move {
                let (rh, mut wh) = ctrl.into_split();
                let mut reader = BufReader::new(rh);
                let _ = wh.write_all(b"220 MikroTik FTP ready\r\n").await;
                let _ = wh.flush().await;

                let mut pending_data: Option<TcpListener> = None;
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = wh.write_all(b"331 Password required\r\n").await;
                    } else if upper.starts_with("PASS ") {
                        let _ = wh.write_all(b"230 User logged in\r\n").await;
                    } else if upper == "TYPE I" {
                        let _ = wh.write_all(b"200 Type set to I\r\n").await;
                    } else if upper == "PASV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let dp = dl.local_addr().unwrap().port();
                        pending_data = Some(dl);
                        let msg = format!("227 Entering Passive Mode (127,0,0,1,{},{}).\r\n", dp >> 8, dp & 0xff);
                        let _ = wh.write_all(msg.as_bytes()).await;
                    } else if upper.starts_with("RETR ") {
                        let path = cmd[5..].trim();
                        if path == "user-manager/sqldb" {
                            if let Some(dl) = pending_data.take() {
                                let _ = wh.write_all(b"150 Opening BINARY data connection\r\n").await;
                                let _ = wh.flush().await;
                                let (mut ds, _) = dl.accept().await.unwrap();
                                let try_idx = r_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                if try_idx == 0 {
                                    let _ = ds.write_all(b"CORRUPTED_TORN_SQLITE_STREAM").await;
                                } else {
                                    let _ = ds.write_all(&b_ref).await;
                                }
                                let _ = ds.shutdown().await;
                                drop(ds);
                                let _ = wh.write_all(b"226 Transfer complete\r\n").await;
                            }
                        } else {
                            pending_data.take();
                            let _ = wh.write_all(b"550 File not found\r\n").await;
                        }
                    } else if upper == "QUIT" {
                        let _ = wh.write_all(b"221 Goodbye\r\n").await;
                        let _ = wh.flush().await;
                        break;
                    } else {
                        let _ = wh.write_all(b"500 Unknown command\r\n").await;
                    }
                    let _ = wh.flush().await;
                }
            });
        }
    });

    // 3. Call POST /api/import/v6/ftp with empty remote_path (auto-detect + retry + execute)
    let req_body = serde_json::json!({
        "host": "127.0.0.1",
        "ftp_port": ftp_port,
        "username": "admin",
        "password": "secret",
        "remote_path": "",
        "dry_run": false,
        "import_sessions": true,
        "retire_expired": true,
        "duplicate_policy": "skip"
    })
    .to_string();
    let (st, resp, _) = http_req(
        addr,
        "POST",
        "/api/import/v6/ftp",
        Some(&cookie),
        Some(req_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, 200, "ftp import failed: {resp}");
    let rj: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(rj["resolved_path"].as_str(), Some("user-manager/sqldb"));
    assert_eq!(rj["file_size_bytes"].as_u64(), Some(valid_sqldb_bytes.len() as u64));
    assert_eq!(rj["imported_count"].as_u64(), Some(1));
    assert_eq!(rj["retired_expired_count"].as_u64(), Some(1));
    assert_eq!(rj["sessions_imported"].as_u64(), Some(1));
    assert!(retr_attempts.load(std::sync::atomic::Ordering::SeqCst) >= 2, "expected automatic retry after quick_check failure");

    // 4. Verify SQLite target values & zero leftover temp files
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        let (tr, dl, ul, up, val, acc_p, prt_p, grp, pool, al): (i64, i64, i64, i64, i64, f64, f64, String, Option<String>, Option<String>) = conn.query_row(
            "SELECT quota_limit_bytes, download_limit_bytes, upload_limit_bytes, uptime_limit_sec, validity_sec, accounting_price, printed_price, mikrotik_group, framed_pool, address_list
             FROM profiles WHERE name = 'FTP-500'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
        ).unwrap();
        assert_eq!(tr, 500_000_000);
        assert_eq!(dl, 400_000_000);
        assert_eq!(ul, 100_000_000);
        assert_eq!(up, 14_400);
        assert_eq!(val, 604_800);
        assert!((acc_p - 350.0).abs() < 0.01);
        assert!((prt_p - 350.0).abs() < 0.01);
        assert_eq!(grp, "hs-500m");
        assert_eq!(pool.as_deref(), Some("pool-ftp"));
        assert_eq!(al.as_deref(), Some("vip-list"));

        let (v_first, v_last, v_exp, v_up, v_in, v_out): (Option<i64>, Option<i64>, Option<i64>, i64, i64, i64) = conn.query_row(
            "SELECT first_login_at, last_login_at, expires_at, uptime_used_sec, bytes_in, bytes_out FROM vouchers WHERE username = 'FTP_ACT'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        ).unwrap();
        assert_eq!(v_first, Some(activated_ts));
        assert_eq!(v_last, Some(last_seen));
        assert_eq!(v_exp, Some(prof_till));
        assert_eq!(v_up, 1200);
        assert_eq!(v_out, 2_000_000);
        assert_eq!(v_in, 500_000);

        let retired: i64 = conn.query_row(
            "SELECT COUNT(*) FROM retired_voucher_codes WHERE code = 'FTP_EXP'",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(retired, 1);
    }

    // Verify temporary `/tmp/qanas_ftp_sqldb_*.db` file was automatically cleaned up
    let leftover_tmp = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("qanas_ftp_sqldb_"))
        .count();
    assert_eq!(leftover_tmp, 0, "expected FTP temporary sqldb files to be automatically removed");

    // 5. Verify Today's analytics stayed 0 (historical imported activation does not inflate Today sales)
    let (st_an, resp_an, _) = http_req(addr, "GET", "/api/analytics/dashboard?period=today", Some(&cookie), None, None).await;
    assert_eq!(st_an, 200);
    let an_j: serde_json::Value = serde_json::from_str(&resp_an).unwrap();
    assert_eq!(an_j["activated_count"].as_i64(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sqldb_last_ip_mac_reimport_upsert_sync_dedup_and_live_acct_tracking() {
    let (addr, state, cookie, dir) = spawn_test_server("sync_s5").await;
    let now = chrono::Utc::now().timestamp();

    let nas = state
        .db
        .send_write(|reply| DbWriteCmd::CreateNas {
            input: NasInput {
                name: "SyncNAS".into(),
                ip_address: "127.0.0.1".into(),
                nas_identifier: None,
                secret: "syncsec".into(),
                ros_version: "v6".into(),
                coa_port: 3799,
                require_msg_auth: false,
                is_active: true,
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.nas_by_ip.insert(nas.ip_address.clone(), nas.clone());
    state.nas_by_id.insert(nas.id, nas.clone());

    // 1. Build initial sqldb with lastIp (172.16.5.42 -> AC 10 05 2A) & lastMAC (11:22:33:44:55:66)
    let sqldb_path = dir.join("sync_sqldb");
    {
        let conn = Connection::open(&sqldb_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE limitation (id INTEGER PRIMARY KEY, downloadLimit INTEGER, uploadLimit INTEGER, transferLimit INTEGER, rateLimit BLOB, uptimeLimit INTEGER, groupName BLOB, ipPool BLOB, addrList BLOB);
             CREATE TABLE profile (id INTEGER PRIMARY KEY, name BLOB, validity INTEGER, startsAt BLOB, price INTEGER, nameForUser BLOB, sharedUsers INTEGER);
             CREATE TABLE pparts (id INTEGER PRIMARY KEY, profileId INTEGER, limitId INTEGER, fromTime INTEGER, tillTime INTEGER, weekdays INTEGER);
             CREATE TABLE \"user\" (id INTEGER PRIMARY KEY, username BLOB, password BLOB, actualProfileId INTEGER, actualProfileName BLOB, uptimeUsed INTEGER, downloadUsed INTEGER, uploadUsed INTEGER, disabled INTEGER, callerId BLOB, comment BLOB, lastIp BLOB, lastMAC BLOB, profileTillTime INTEGER, lastSeenAt INTEGER);
             CREATE TABLE userprofile (id INTEGER PRIMARY KEY, userId INTEGER, profileId INTEGER, activated INTEGER, endTime INTEGER, state INTEGER, price INTEGER);
             CREATE TABLE session (id INTEGER PRIMARY KEY, userId INTEGER, nasPortId BLOB, callingStationId BLOB, ipUser BLOB, ipRouter BLOB, acctSessionId BLOB, terminCause BLOB, fromTime INTEGER, tillTime INTEGER, upTime INTEGER, bytesDownload INTEGER, bytesUpload INTEGER);",
        ).unwrap();
        conn.execute("INSERT INTO limitation VALUES (1, 0, 0, 500000000, NULL, 3600, X'68732D73796E63', NULL, NULL)", []).unwrap();
        conn.execute("INSERT INTO profile VALUES (10, X'53796E635061636B', 86400, X'6C6F676F6E', 10000, X'5350', 1)", []).unwrap();
        conn.execute("INSERT INTO pparts VALUES (1, 10, 1, 0, 86400, 127)", []).unwrap();
        conn.execute(
            "INSERT INTO \"user\" VALUES (1, X'53594E433031', X'707731', 10, X'53796E635061636B', 300, 1000000, 200000, 0, NULL, NULL, X'AC10052A', X'31313A32323A33333A34343A35353A3636', ?1, ?2)",
            [now + 50_000, now - 1000],
        ).unwrap();
        conn.execute("INSERT INTO userprofile VALUES (11, 1, 10, ?1, ?2, 2, 10000)", [now - 2000, now + 50_000]).unwrap();
        conn.execute("INSERT INTO session VALUES (1, 1, X'41502D31', X'31313A32323A33333A34343A35353A3636', X'AC10052A', X'C0A85801', X'732D313031', X'55736572', ?1, ?2, 300, 1000000, 200000)", [now - 1300, now - 1000]).unwrap();
    }

    async fn upload_sqldb(addr: SocketAddr, cookie: &str, bytes: &[u8], dup_policy: &str) -> serde_json::Value {
        let bnd = "----QanasSyncBnd999";
        let mut mp = Vec::new();
        for (k, v) in [("dry_run", "false"), ("import_sessions", "1"), ("duplicate_policy", dup_policy)] {
            mp.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes());
        }
        mp.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sqldb\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        mp.extend_from_slice(bytes);
        mp.extend_from_slice(format!("\r\n--{bnd}--\r\n").as_bytes());
        let (st, body, _) = http_req(
            addr,
            "POST",
            "/api/import/v6/sqldb",
            Some(cookie),
            Some(&mp),
            Some(&format!("multipart/form-data; boundary={bnd}")),
        ).await;
        assert_eq!(st, 200, "sqldb import failed: {body}");
        serde_json::from_str(&body).unwrap()
    }

    let r1 = upload_sqldb(addr, &cookie, &std::fs::read(&sqldb_path).unwrap(), "skip").await;
    assert_eq!(r1["imported_count"].as_u64(), Some(1));
    assert_eq!(r1["sessions_imported"].as_u64(), Some(1));

    // Search by last_ip & last_mac
    let (st_ip, body_ip, _) = http_req(addr, "GET", "/api/vouchers?q=172.16.5.42", Some(&cookie), None, None).await;
    assert_eq!(st_ip, 200);
    let lip_j: serde_json::Value = serde_json::from_str(&body_ip).unwrap();
    assert_eq!(lip_j["total"].as_i64(), Some(1));
    let vid = lip_j["items"][0]["id"].as_i64().unwrap();
    let orig_batch_id = lip_j["items"][0]["batch_id"].as_i64().unwrap();

    let (st_mac, body_mac, _) = http_req(addr, "GET", "/api/vouchers?q=11:22:33:44:55:66", Some(&cookie), None, None).await;
    assert_eq!(st_mac, 200);
    let lmac_j: serde_json::Value = serde_json::from_str(&body_mac).unwrap();
    assert_eq!(lmac_j["total"].as_i64(), Some(1));

    let (st_det, body_det, _) = http_req(addr, "GET", &format!("/api/vouchers/{vid}/details"), Some(&cookie), None, None).await;
    assert_eq!(st_det, 200);
    let det_j: serde_json::Value = serde_json::from_str(&body_det).unwrap();
    assert_eq!(det_j["voucher"]["last_ip"].as_str(), Some("172.16.5.42"));
    assert_eq!(det_j["voucher"]["last_mac"].as_str(), Some("11:22:33:44:55:66"));
    assert!(det_j["voucher"]["locked_mac"].is_null());
    assert!(det_j["voucher"]["framed_ip_address"].is_null());

    // 2. Modify sqldb usage + lastIp (172.16.5.99) + lastMAC (AA:BB:CC:DD:EE:11) + profile limits + 1 duplicate session (s-101) + 1 new session (s-102)
    {
        let conn = Connection::open(&sqldb_path).unwrap();
        conn.execute("UPDATE limitation SET transferLimit = 900000000, uptimeLimit = 7200 WHERE id = 1", []).unwrap();
        conn.execute(
            "UPDATE \"user\" SET uptimeUsed = 900, downloadUsed = 8000000, lastIp = X'AC100563', lastMAC = X'41413A42423A43433A44443A45453A3131', lastSeenAt = ?1 WHERE id = 1",
            [now - 100],
        ).unwrap();
        conn.execute(
            "INSERT INTO session VALUES (2, 1, X'41502D32', X'41413A42423A43433A44443A45453A3131', X'AC100563', X'C0A85801', X'732D313032', X'55736572', ?1, ?2, 600, 7000000, 0)",
            [now - 700, now - 100],
        ).unwrap();
    }

    let r2 = upload_sqldb(addr, &cookie, &std::fs::read(&sqldb_path).unwrap(), "update").await;
    assert_eq!(r2["imported_count"].as_u64(), Some(0));
    assert_eq!(r2["updated_count"].as_u64(), Some(1));
    assert!(r2["batch_id"].is_null(), "pure update sync must NOT return/create a batch");
    assert_eq!(r2["sessions_imported"].as_u64(), Some(1), "only the 1 new session (s-102) should be inserted; s-101 deduplicated");

    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        let bcnt: i64 = conn.query_row("SELECT COUNT(*) FROM batches", [], |r| r.get(0)).unwrap();
        assert_eq!(bcnt, 1, "no empty batch row may be created on pure update");
        let shcnt: i64 = conn.query_row("SELECT COUNT(*) FROM session_history", [], |r| r.get(0)).unwrap();
        assert_eq!(shcnt, 2, "session_history must contain exactly 2 unique sessions");

        let (v_bid, v_up, v_out, v_lip, v_lmac): (i64, i64, i64, Option<String>, Option<String>) = conn.query_row(
            "SELECT batch_id, uptime_used_sec, bytes_out, last_ip, last_mac FROM vouchers WHERE id = ?1",
            [vid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        ).unwrap();
        assert_eq!(v_bid, orig_batch_id);
        assert_eq!(v_up, 900);
        assert_eq!(v_out, 8_000_000);
        assert_eq!(v_lip.as_deref(), Some("172.16.5.99"));
        assert_eq!(v_lmac.as_deref(), Some("AA:BB:CC:DD:EE:11"));

        let cached_p = state
            .profiles_by_id
            .iter()
            .find(|e| e.value().name == "SyncPack")
            .unwrap()
            .value()
            .clone();
        assert_eq!(cached_p.quota_limit_bytes, 900_000_000, "RAM profile cache must update immediately on re-import");
        assert_eq!(cached_p.uptime_limit_sec, 7200);
    }

    // 3. Test live Accounting-Start / Interim-Update / Stop updates vouchers.last_ip & last_mac
    let acct_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let acct_addr = acct_sock.local_addr().unwrap();
    let (sd_tx, mut sd_rx) = watch::channel(false);
    {
        let st_c = state.clone();
        let sk_c = acct_sock.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = sd_rx.changed() => { if *sd_rx.borrow() { break; } }
                    res = sk_c.recv_from(&mut buf) => {
                        if let Ok((len, peer)) = res {
                            let s2 = st_c.clone();
                            let k2 = sk_c.clone();
                            let d = buf[..len].to_vec();
                            tokio::spawn(async move { radius::acct::handle_accounting_request(s2, k2, peer, d).await; });
                        }
                    }
                }
            }
        });
    }

    async fn send_acct(acct_addr: SocketAddr, id: u8, stype: u32, ip: Ipv4Addr, mac: &str) {
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut req_auth = [0u8; 16];
        let attrs = vec![
            RadiusAttr { attr_type: ATTR_ACCT_STATUS_TYPE, value: stype.to_be_bytes().to_vec() },
            RadiusAttr { attr_type: ATTR_ACCT_SESSION_ID, value: b"live-s-1".to_vec() },
            RadiusAttr { attr_type: ATTR_USER_NAME, value: b"SYNC01".to_vec() },
            RadiusAttr { attr_type: ATTR_FRAMED_IP_ADDRESS, value: ip.octets().to_vec() },
            RadiusAttr { attr_type: 31, value: mac.as_bytes().to_vec() }, // Calling-Station-Id
            RadiusAttr { attr_type: ATTR_ACCT_SESSION_TIME, value: 60u32.to_be_bytes().to_vec() },
        ];
        let mut out = vec![CODE_ACCOUNTING_REQUEST, id, 0, 0];
        out.extend_from_slice(&req_auth);
        for a in &attrs {
            out.push(a.attr_type);
            out.push((2 + a.value.len()) as u8);
            out.extend_from_slice(&a.value);
        }
        let l = (out.len() as u16).to_be_bytes();
        out[2] = l[0];
        out[3] = l[1];
        let mut h = Md5::new();
        h.update(&out);
        h.update(b"syncsec");
        req_auth.copy_from_slice(&h.finalize());
        out[4..20].copy_from_slice(&req_auth);
        cli.send_to(&out, acct_addr).await.unwrap();
        let mut r = [0u8; 1024];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut r)).await.unwrap().unwrap();
        assert_eq!(r[0], CODE_ACCOUNTING_RESPONSE);
        assert!(n >= 20);
    }

    send_acct(acct_addr, 1, ACCT_STATUS_START, Ipv4Addr::new(10, 20, 30, 40), "DE:AD:BE:EF:00:01").await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        let (ip, mac): (Option<String>, Option<String>) = conn.query_row(
            "SELECT last_ip, last_mac FROM vouchers WHERE id = ?1", [vid], |r| Ok((r.get(0)?, r.get(1)?))
        ).unwrap();
        assert_eq!(ip.as_deref(), Some("10.20.30.40"));
        assert_eq!(mac.as_deref(), Some("DE:AD:BE:EF:00:01"));
    }

    send_acct(acct_addr, 2, ACCT_STATUS_INTERIM_UPDATE, Ipv4Addr::new(10, 20, 30, 41), "DE:AD:BE:EF:00:99").await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        let (ip, mac): (Option<String>, Option<String>) = conn.query_row(
            "SELECT last_ip, last_mac FROM vouchers WHERE id = ?1", [vid], |r| Ok((r.get(0)?, r.get(1)?))
        ).unwrap();
        assert_eq!(ip.as_deref(), Some("10.20.30.41"));
        assert_eq!(mac.as_deref(), Some("DE:AD:BE:EF:00:99"));
    }

    send_acct(acct_addr, 3, ACCT_STATUS_STOP, Ipv4Addr::new(10, 20, 30, 42), "DE:AD:BE:EF:00:02").await;
    {
        let conn = Connection::open(dir.join("qanas_radius.db")).unwrap();
        let (ip, mac): (Option<String>, Option<String>) = conn.query_row(
            "SELECT last_ip, last_mac FROM vouchers WHERE id = ?1", [vid], |r| Ok((r.get(0)?, r.get(1)?))
        ).unwrap();
        assert_eq!(ip.as_deref(), Some("10.20.30.42"));
        assert_eq!(mac.as_deref(), Some("DE:AD:BE:EF:00:02"));
    }

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}
