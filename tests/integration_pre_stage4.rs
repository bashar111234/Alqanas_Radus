use md5::{Digest, Md5};
use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd, NasInput, PosInput, ProfileInput};
use qanas_radius::models::NewVoucherInsert;
use qanas_radius::radius::mschapv2::{
    challenge_hash, challenge_response, nt_password_hash, MS_CHAP2_RESPONSE, MS_CHAP2_SUCCESS,
    MS_CHAP_CHALLENGE, MS_MPPE_RECV_KEY, MS_MPPE_SEND_KEY, VENDOR_MICROSOFT,
};
use qanas_radius::radius::packet::{
    RadiusAttr, RadiusPacket, ACCT_STATUS_START, ACCT_STATUS_STOP, ATTR_ACCT_INPUT_GIGAWORDS,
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
