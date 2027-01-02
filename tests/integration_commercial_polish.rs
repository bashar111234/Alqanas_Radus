use md5::{Digest, Md5};
use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd, NasInput, ProfileInput, StopSessionCmd};
use qanas_radius::models::NewVoucherInsert;
use qanas_radius::radius;
use qanas_radius::radius::packet::{
    RadiusAttr, RadiusPacket, ACCT_STATUS_START, ACCT_STATUS_STOP, ATTR_ACCT_INPUT_OCTETS,
    ATTR_ACCT_OUTPUT_OCTETS, ATTR_ACCT_SESSION_ID, ATTR_ACCT_SESSION_TIME, ATTR_ACCT_STATUS_TYPE,
    ATTR_CALLING_STATION_ID, ATTR_FRAMED_IP_ADDRESS, ATTR_NAS_PORT_ID, ATTR_REPLY_MESSAGE,
    ATTR_USER_NAME, ATTR_USER_PASSWORD, CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT,
    CODE_ACCESS_REQUEST, CODE_ACCOUNTING_REQUEST, CODE_ACCOUNTING_RESPONSE,
};
use qanas_radius::security;
use qanas_radius::state::AppState;
use qanas_radius::time_guard::date_str_in_tz;
use qanas_radius::web;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qanas_cp_{}_{}_{}",
        name,
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn http_req_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&[u8]>,
    content_type: Option<&str>,
) -> (u16, Vec<u8>, Vec<String>) {
    http_req_raw_with_headers(addr, method, path, cookie, body, content_type, &[]).await
}

async fn http_req_raw_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<u8>, Vec<String>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or(&[]);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));

    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let split_pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..split_pos]).into_owned();
    let resp_body = if split_pos + 4 <= resp.len() {
        resp[split_pos + 4..].to_vec()
    } else {
        Vec::new()
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let headers: Vec<String> = head.lines().skip(1).map(|s| s.to_string()).collect();
    (status, resp_body, headers)
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&[u8]>,
    content_type: Option<&str>,
) -> (u16, String, Vec<String>) {
    let (st, raw, hdrs) = http_req_raw(addr, method, path, cookie, body, content_type).await;
    (st, String::from_utf8_lossy(&raw).into_owned(), hdrs)
}

async fn spawn_full_server(
    name: &str,
) -> (
    SocketAddr,
    SocketAddr,
    SocketAddr,
    Arc<AppState>,
    String,
    std::path::PathBuf,
    watch::Sender<bool>,
) {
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

    let nas = db
        .send_write(|reply| DbWriteCmd::CreateNas {
            input: NasInput {
                name: "TestNAS".into(),
                ip_address: "127.0.0.1".into(),
                nas_identifier: None,
                secret: "testsec123".into(),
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
    let _ = nas;

    let boot = db.load_boot_data().await.unwrap();
    let state = AppState::new(cfg, db, secret, boot);

    let auth_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let auth_addr = auth_sock.local_addr().unwrap();
    let acct_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let acct_addr = acct_sock.local_addr().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(radius::serve_radius(
        state.clone(),
        auth_sock,
        acct_sock,
        shutdown_rx,
    ));
    let router = web::build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let login_payload = r#"{"username":"admin","password":"admin123"}"#;
    let (_, _, hdrs) = http_req(
        http_addr,
        "POST",
        "/api/auth/login",
        None,
        Some(login_payload.as_bytes()),
        Some("application/json"),
    )
    .await;
    let cookie = hdrs
        .iter()
        .find(|h| h.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|h| h.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap().to_string())
        .unwrap();

    (http_addr, auth_addr, acct_addr, state, cookie, data_dir, shutdown_tx)
}

fn encode_pap(user: &str, pw: &str, secret: &str, req_auth: &[u8; 16]) -> Vec<u8> {
    let mut padded = pw.as_bytes().to_vec();
    let rem = padded.len() % 16;
    if padded.is_empty() || rem != 0 {
        padded.resize(padded.len() + (16 - rem), 0);
    }
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = req_auth.to_vec();
    for chunk in padded.chunks(16) {
        let mut h = Md5::new();
        h.update(secret.as_bytes());
        h.update(&prev);
        let digest = h.finalize();
        let xored: Vec<u8> = chunk.iter().zip(digest.iter()).map(|(a, b)| a ^ b).collect();
        prev = xored.clone();
        out.extend_from_slice(&xored);
    }
    let _ = user;
    out
}

fn build_radius_pkt(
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
async fn auto_sector_discovery_and_safe_rename_keep_grouping_intact() {
    let (http_addr, auth_addr, acct_addr, state, cookie, dir, stx) =
        spawn_full_server("auto_sec").await;
    let now = chrono::Utc::now().timestamp();

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "SecProf".into(),
                mikrotik_group: "g_sec".into(),
                price: 200.0,
                validity_sec: 86400,
                validity_mode: "first_auth".into(),
                uptime_limit_sec: 3600,
                shared_users: 2,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "B-SEC".into(),
            profile_id: prof.id,
            reseller_id: None,
            prefix: None,
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 200.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: vec![NewVoucherInsert {
                username: "SEC100".into(),
                username_norm: "sec100".into(),
                password: Some("pass".into()),
                ..Default::default()
            }],
            now,
            reply,
        })
        .await
        .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ra: [u8; 16] = rand::random();
    let auth_pkt = build_radius_pkt(
        CODE_ACCESS_REQUEST,
        10,
        ra,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "SEC100"),
            RadiusAttr {
                attr_type: ATTR_USER_PASSWORD,
                value: encode_pap("SEC100", "pass", "testsec123", &ra),
            },
            RadiusAttr::string(ATTR_NAS_PORT_ID, "AP (63)"),
            RadiusAttr::string(ATTR_CALLING_STATION_ID, "AA:BB:CC:DD:EE:10"),
        ],
        "testsec123",
    );
    client.send_to(&auth_pkt, auth_addr).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    let resp = RadiusPacket::parse(&buf[..n]).unwrap();
    assert_eq!(resp.code, CODE_ACCESS_ACCEPT);

    // Check auto-discovered sector exists with match_type = nas_port_id & match_value = "AP (63)"
    let (st, sec_body, _) = http_req(http_addr, "GET", "/api/sectors", Some(&cookie), None, None).await;
    assert_eq!(st, 200);
    let secs: Vec<serde_json::Value> = serde_json::from_str(&sec_body).unwrap();
    let discovered = secs.iter().find(|s| s["match_value"] == "AP (63)").expect("sector AP (63) should be auto-discovered");
    assert_eq!(discovered["match_type"], "nas_port_id");
    assert_eq!(discovered["auto_discovered"], true);
    let sid = discovered["id"].as_i64().unwrap();

    // Rename sector display name while preserving match_value
    let rename_body = r#"{"name":"أكسس المسجد","notes":"شارع 20"}"#;
    let (st_up, up_body, _) = http_req(
        http_addr,
        "PUT",
        &format!("/api/sectors/{sid}"),
        Some(&cookie),
        Some(rename_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_up, 200, "rename failed: {up_body}");
    let updated: serde_json::Value = serde_json::from_str(&up_body).unwrap();
    assert_eq!(updated["name"], "أكسس المسجد");
    assert_eq!(updated["match_value"], "AP (63)");

    // Accounting Start + Stop with same NAS-Port-Id -> should bind to SAME sector_id without duplicates
    let acct_start = build_radius_pkt(
        CODE_ACCOUNTING_REQUEST,
        11,
        [0u8; 16],
        &[
            RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, ACCT_STATUS_START),
            RadiusAttr::string(ATTR_ACCT_SESSION_ID, "s-ap63-1"),
            RadiusAttr::string(ATTR_USER_NAME, "SEC100"),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "AP (63)"),
            RadiusAttr::ipv4(ATTR_FRAMED_IP_ADDRESS, Ipv4Addr::new(10, 0, 1, 50)),
        ],
        "testsec123",
    );
    client.send_to(&acct_start, acct_addr).await.unwrap();
    let (n2, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n2]).unwrap().code, CODE_ACCOUNTING_RESPONSE);

    let acct_stop = build_radius_pkt(
        CODE_ACCOUNTING_REQUEST,
        12,
        [0u8; 16],
        &[
            RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, ACCT_STATUS_STOP),
            RadiusAttr::string(ATTR_ACCT_SESSION_ID, "s-ap63-1"),
            RadiusAttr::string(ATTR_USER_NAME, "SEC100"),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "AP (63)"),
            RadiusAttr::u32_val(ATTR_ACCT_SESSION_TIME, 120),
            RadiusAttr::u32_val(ATTR_ACCT_INPUT_OCTETS, 1500),
            RadiusAttr::u32_val(ATTR_ACCT_OUTPUT_OCTETS, 3500),
        ],
        "testsec123",
    );
    client.send_to(&acct_stop, acct_addr).await.unwrap();
    let (n3, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n3]).unwrap().code, CODE_ACCOUNTING_RESPONSE);

    let (_, sec_body2, _) = http_req(http_addr, "GET", "/api/sectors", Some(&cookie), None, None).await;
    let secs2: Vec<serde_json::Value> = serde_json::from_str(&sec_body2).unwrap();
    assert_eq!(secs2.iter().filter(|s| s["match_value"] == "AP (63)").count(), 1);
    assert_eq!(secs2[0]["sessions_count"], 1);
    assert_eq!(secs2[0]["total_bytes"], 5000);

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn instant_vouchers_and_quick_search_and_stale_cleanup_work() {
    let (http_addr, _auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("instant_qs").await;
    let now = chrono::Utc::now().timestamp();

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "FastCard".into(),
                mikrotik_group: "g_fast".into(),
                price: 150.0,
                default_template_id: Some(1),
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    let over_body = serde_json::json!({ "profile_id": prof.id, "quantity": 51 }).to_string();
    let (st_over, _, _) = http_req(
        http_addr,
        "POST",
        "/api/vouchers/instant",
        Some(&cookie),
        Some(over_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_over, 400);

    let ok_body = serde_json::json!({
        "profile_id": prof.id,
        "quantity": 3,
        "prefix": "INST-",
        "note": "زبون واتساب"
    })
    .to_string();
    let (st_ok, resp_ok, _) = http_req(
        http_addr,
        "POST",
        "/api/vouchers/instant",
        Some(&cookie),
        Some(ok_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_ok, 200, "instant failed: {resp_ok}");
    let batch: serde_json::Value = serde_json::from_str(&resp_ok).unwrap();
    assert_eq!(batch["template_id"], 1);
    let cards = batch["cards"].as_array().unwrap();
    assert_eq!(cards.len(), 3);
    let serial0 = cards[0]["serial_no"].as_i64().unwrap();
    assert!(cards[1]["serial_no"].as_i64().unwrap() > serial0);

    // Quick search by serial number
    let (st_qs, qs_body, _) = http_req(
        http_addr,
        "GET",
        &format!("/api/vouchers/quick-search?q=%23{serial0}"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_qs, 200);
    let qs_items: Vec<serde_json::Value> = serde_json::from_str(&qs_body).unwrap();
    assert_eq!(qs_items.len(), 1);
    assert_eq!(qs_items[0]["username"], cards[0]["username"]);

    // Test manual Stale Cleanup endpoint (force_all)
    let v_row = state
        .db
        .lookup_voucher_for_auth(
            cards[0]["username"].as_str().unwrap().into(),
            cards[0]["username"].as_str().unwrap().to_lowercase(),
            false,
        )
        .await
        .unwrap()
        .unwrap();
    state.upsert_active_session(qanas_radius::models::ActiveSession {
        acct_session_id: "stale-test-1".into(),
        nas_id: 1,
        nas_ip: "127.0.0.1".into(),
        username: v_row.username.clone(),
        voucher_id: v_row.id,
        profile_id: prof.id,
        reseller_id: None,
        framed_ip: Some("10.10.0.5".into()),
        calling_station_id: Some("11:22:33:44:55:99".into()),
        called_station_id: None,
        nas_port_id: Some("vlan5".into()),
        sector_id: None,
        started_at: now - 4000,
        last_interim_at: now - 3900,
        session_time_sec: 100,
        bytes_in: 1000,
        bytes_out: 2000,
        base_uptime_used_sec: 0,
        base_bytes_used: 0,
        base_bytes_in: 0,
        base_bytes_out: 0,
        uptime_limit_sec: 0,
        quota_limit_bytes: 0,
        download_limit_bytes: 0,
        upload_limit_bytes: 0,
        expires_at: None,
    });
    let (st_cl, cl_body, _) = http_req(
        http_addr,
        "POST",
        "/api/sessions/cleanup-stale",
        Some(&cookie),
        Some(br#"{"force_all":true}"#),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_cl, 200, "cleanup stale failed: {cl_body}");
    let cl_json: serde_json::Value = serde_json::from_str(&cl_body).unwrap();
    assert_eq!(cl_json["cleaned"], 1);
    assert_eq!(state.active_sessions.len(), 0);

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn maintenance_rollup_preserves_sales_and_sector_reports_forever() {
    let (http_addr, _auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("maint_rollup").await;
    let now = chrono::Utc::now().timestamp();
    let old_ts = now - 45 * 86_400;
    let old_date = date_str_in_tz(old_ts, "Asia/Aden");

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "MaintProf".into(),
                mikrotik_group: "g_m".into(),
                price: 500.0,
                accounting_price: 500.0,
                commission_value: 10.0,
                commission_mode: "percent".into(),
                validity_sec: 86400,
                validity_mode: "first_auth".into(),
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    let sec = state
        .db
        .send_write(|reply| DbWriteCmd::CreateSector {
            input: qanas_radius::db::SectorInput {
                name: "AP-North".into(),
                match_type: "nas_port_id".into(),
                match_value: "eth2".into(),
                nas_id: Some(1),
                notes: None,
            },
            reply,
        })
        .await
        .unwrap();

    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "B-MAINT".into(),
            profile_id: prof.id,
            reseller_id: None,
            prefix: None,
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 500.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: vec![
                NewVoucherInsert { username: "OLD_EXP".into(), username_norm: "old_exp".into(), ..Default::default() },
                NewVoucherInsert { username: "KEEP_UN".into(), username_norm: "keep_un".into(), ..Default::default() },
                NewVoucherInsert { username: "KEEP_AC".into(), username_norm: "keep_ac".into(), ..Default::default() },
            ],
            now: old_ts,
            reply,
        })
        .await
        .unwrap();

    let v_old = state.db.lookup_voucher_for_auth("OLD_EXP".into(), "old_exp".into(), false).await.unwrap().unwrap();
    state
        .db
        .send_write(|reply| DbWriteCmd::ActivateVoucher {
            voucher_id: v_old.id,
            first_login_at: old_ts,
            expires_at: Some(old_ts + 86400),
            locked_mac: None,
            activation_sector_id: Some(sec.id),
            stat_date: old_date.clone(),
            profile_id: prof.id,
            reseller_id: None,
            unit_price: 500.0,
            reply,
        })
        .await
        .unwrap();
    state
        .db
        .send_write(|reply| DbWriteCmd::StopSession {
            cmd: StopSessionCmd {
                acct_session_id: "hist-old-1".into(),
                nas_id: 1,
                nas_ip: "127.0.0.1".into(),
                username: "OLD_EXP".into(),
                voucher_id: v_old.id,
                sector_id: Some(sec.id),
                framed_ip: None,
                calling_station_id: Some("22:22:22:22:22:22".into()),
                called_station_id: None,
                nas_port_id: Some("eth2".into()),
                started_at: old_ts,
                stopped_at: old_ts + 600,
                duration_sec: 600,
                bytes_in: 100_000,
                bytes_out: 400_000,
                terminate_cause: "Session-Timeout".into(),
                stat_date: old_date.clone(),
            },
            reply,
        })
        .await
        .unwrap();
    state
        .db
        .send_write(|reply| DbWriteCmd::MarkVoucherStatus {
            voucher_id: v_old.id,
            status: "expired_validity".into(),
            expired_at: old_ts + 86400,
            reply,
        })
        .await
        .unwrap();

    // Activate KEEP_AC with active date today (NOT old, NOT expired)
    let today_str = date_str_in_tz(now, "Asia/Aden");
    let v_ac = state.db.lookup_voucher_for_auth("KEEP_AC".into(), "keep_ac".into(), false).await.unwrap().unwrap();
    state
        .db
        .send_write(|reply| DbWriteCmd::ActivateVoucher {
            voucher_id: v_ac.id,
            first_login_at: now - 10,
            expires_at: Some(now + 86400),
            locked_mac: None,
            activation_sector_id: Some(sec.id),
            stat_date: today_str.clone(),
            profile_id: prof.id,
            reseller_id: None,
            unit_price: 500.0,
            reply,
        })
        .await
        .unwrap();

    let (st_m, body_m, _) = http_req(http_addr, "POST", "/api/system/maintenance/run", Some(&cookie), Some(b"{}"), Some("application/json")).await;
    assert_eq!(st_m, 200, "maintenance failed: {body_m}");
    let rep: serde_json::Value = serde_json::from_str(&body_m).unwrap();
    assert_eq!(rep["quick_check_ok"], true);
    assert_eq!(rep["purged_vouchers"], 1, "only OLD_EXP should be purged");
    assert_eq!(rep["purged_history"], 1);

    // KEEP_UN & KEEP_AC must stay intact; OLD_EXP must be in retired_voucher_codes
    assert!(state.db.lookup_voucher_for_auth("OLD_EXP".into(), "old_exp".into(), false).await.unwrap().is_none());
    assert!(state.db.lookup_voucher_for_auth("KEEP_UN".into(), "keep_un".into(), false).await.unwrap().is_some());
    assert!(state.db.lookup_voucher_for_auth("KEEP_AC".into(), "keep_ac".into(), false).await.unwrap().is_some());
    let taken = state.db.load_taken_voucher_codes().await.unwrap();
    assert!(taken.contains("old_exp"));

    // Historical sales report covering old_date still reflects purged OLD_EXP revenue & traffic
    let (st_sr, body_sr, _) = http_req(
        http_addr,
        "GET",
        &format!("/api/reports/sales?from_date={old_date}&to_date={old_date}&group_by=monthly&deduct_commission=true"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_sr, 200);
    let sr: serde_json::Value = serde_json::from_str(&body_sr).unwrap();
    assert_eq!(sr["total_cards"], 1);
    assert!((sr["total_gross"].as_f64().unwrap() - 500.0).abs() < 0.01);
    assert!((sr["total_net"].as_f64().unwrap() - 450.0).abs() < 0.01);
    assert_eq!(sr["total_bytes"], 500_000);

    // Historical ports report covering old_date still shows AP-North sessions & bytes after session_history purge
    let (st_pr, body_pr, _) = http_req(
        http_addr,
        "GET",
        &format!("/api/reports/ports?from_date={old_date}&to_date={old_date}"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_pr, 200);
    let pr: serde_json::Value = serde_json::from_str(&body_pr).unwrap();
    let prows = pr["rows"].as_array().unwrap();
    assert_eq!(prows[0]["label"], "AP-North");
    assert_eq!(prows[0]["sessions_count"], 1);
    assert_eq!(prows[0]["total_bytes"], 500_000);

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn anti_brute_force_counts_only_not_found_by_mac_and_unbans() {
    let (http_addr, auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("bf_mac").await;
    let now = chrono::Utc::now().timestamp();

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "BfProf".into(),
                mikrotik_group: "g_bf".into(),
                price: 50.0,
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
            batch_code: "B-BF".into(),
            profile_id: prof.id,
            reseller_id: None,
            prefix: None,
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 50.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: vec![NewVoucherInsert {
                username: "KNOWN1".into(),
                username_norm: "known1".into(),
                password: Some("goodpw".into()),
                ..Default::default()
            }],
            now,
            reply,
        })
        .await
        .unwrap();

    // Set threshold = 3 attempts in 60s window -> 600s ban
    let set_body = r#"{"brute_force_enabled":true,"brute_force_max_attempts":3,"brute_force_window_sec":60,"brute_force_block_sec":600}"#;
    let (st_set, _, _) = http_req(
        http_addr,
        "PUT",
        "/api/settings",
        Some(&cookie),
        Some(set_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_set, 200);

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 2048];

    // 1. Wrong password 6 times on MAC 11:22:33:44:55:66 must NOT trigger brute-force ban!
    for i in 0..6u8 {
        let ra: [u8; 16] = rand::random();
        let pkt = build_radius_pkt(
            CODE_ACCESS_REQUEST,
            i,
            ra,
            &[
                RadiusAttr::string(ATTR_USER_NAME, "KNOWN1"),
                RadiusAttr {
                    attr_type: ATTR_USER_PASSWORD,
                    value: encode_pap("KNOWN1", "badpw", "testsec123", &ra),
                },
                RadiusAttr::string(ATTR_CALLING_STATION_ID, "11:22:33:44:55:66"),
            ],
            "testsec123",
        );
        client.send_to(&pkt, auth_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        let r = RadiusPacket::parse(&buf[..n]).unwrap();
        assert_eq!(r.code, CODE_ACCESS_REJECT);
        assert_eq!(r.get_string(ATTR_REPLY_MESSAGE).as_deref(), Some("كلمة المرور غير صحيحة"));
    }

    // 2. 3 unknown cards (`not_found`) from MAC AA:BB:CC:DD:EE:01 MUST ban it
    for i in 10..13u8 {
        let ra: [u8; 16] = rand::random();
        let pkt = build_radius_pkt(
            CODE_ACCESS_REQUEST,
            i,
            ra,
            &[
                RadiusAttr::string(ATTR_USER_NAME, &format!("NOPE{i}")),
                RadiusAttr {
                    attr_type: ATTR_USER_PASSWORD,
                    value: encode_pap(&format!("NOPE{i}"), "", "testsec123", &ra),
                },
                RadiusAttr::string(ATTR_CALLING_STATION_ID, "aa:bb:cc:dd:ee:01"),
            ],
            "testsec123",
        );
        client.send_to(&pkt, auth_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(RadiusPacket::parse(&buf[..n]).unwrap().code, CODE_ACCESS_REJECT);
    }

    // Next attempt from banned MAC (even with valid card!) gets blocked message immediately
    let ra_b: [u8; 16] = rand::random();
    let pkt_b = build_radius_pkt(
        CODE_ACCESS_REQUEST,
        20,
        ra_b,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "KNOWN1"),
            RadiusAttr {
                attr_type: ATTR_USER_PASSWORD,
                value: encode_pap("KNOWN1", "goodpw", "testsec123", &ra_b),
            },
            RadiusAttr::string(ATTR_CALLING_STATION_ID, "AA:BB:CC:DD:EE:01"),
        ],
        "testsec123",
    );
    client.send_to(&pkt_b, auth_addr).await.unwrap();
    let (nb, _) = client.recv_from(&mut buf).await.unwrap();
    let rb = RadiusPacket::parse(&buf[..nb]).unwrap();
    assert_eq!(rb.code, CODE_ACCESS_REJECT);
    assert_eq!(rb.get_string(ATTR_REPLY_MESSAGE).as_deref(), Some("محظور مؤقتاً (تخمين متكرر)"));

    // Verify GET /api/security/bans & DELETE unban
    let (st_bans, body_bans, _) = http_req(http_addr, "GET", "/api/security/bans", Some(&cookie), None, None).await;
    assert_eq!(st_bans, 200);
    let bans: Vec<serde_json::Value> = serde_json::from_str(&body_bans).unwrap();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0]["calling_station_id"], "AA:BB:CC:DD:EE:01");

    let (st_un, _, _) = http_req(http_addr, "DELETE", "/api/security/bans/AA%3ABB%3ACC%3ADD%3AEE%3A01", Some(&cookie), None, None).await;
    assert_eq!(st_un, 200);

    // Valid card succeeds right after unban
    client.send_to(&pkt_b, auth_addr).await.unwrap();
    let (nok, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..nok]).unwrap().code, CODE_ACCESS_ACCEPT);

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn backup_with_assets_tar_gz_and_hot_restore_with_integrity_check() {
    let (http_addr, _auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("backup_restore").await;
    let now = chrono::Utc::now().timestamp();

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "BakProf".into(),
                mikrotik_group: "g_bak".into(),
                price: 100.0,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();

    // Upload fake valid PNG header to template #1
    let png_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let (st_img, img_resp, _) = http_req(
        http_addr,
        "POST",
        "/api/templates/1/image/front",
        Some(&cookie),
        Some(&png_bytes),
        Some("image/png"),
    )
    .await;
    assert_eq!(st_img, 200, "upload image failed: {img_resp}");
    let tpl_json: serde_json::Value = serde_json::from_str(&img_resp).unwrap();
    let asset_url = tpl_json["front_image_path"].as_str().unwrap().to_string();

    // Seed BEFORE_RESTORE voucher
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "BEFORE_RESTORE_BATCH".into(),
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
            vouchers: vec![NewVoucherInsert { username: "BAK_BEFORE".into(), username_norm: "bak_before".into(), ..Default::default() }],
            now,
            reply,
        })
        .await
        .unwrap();

    // Download .tar.gz backup with assets included
    let (st_dl, tar_gz_bytes, _) = http_req_raw(
        http_addr,
        "GET",
        "/api/system/backup?include_assets=1",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_dl, 200);
    assert!(tar_gz_bytes.len() > 100 && tar_gz_bytes[0] == 0x1f && tar_gz_bytes[1] == 0x8b);

    // Mutate DB & delete template asset image on disk
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "TEMP_MUTATION_BATCH".into(),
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
            vouchers: vec![NewVoucherInsert { username: "BAK_MUTATED".into(), username_norm: "bak_mutated".into(), ..Default::default() }],
            now,
            reply,
        })
        .await
        .unwrap();
    if let Some(fname) = asset_url.strip_prefix("/api/templates/assets/") {
        let _ = std::fs::remove_file(dir.join("template_assets").join(fname));
    }

    // Corrupt upload rejected cleanly
    let (st_bad, _, _) = http_req(
        http_addr,
        "POST",
        "/api/system/restore-backup",
        Some(&cookie),
        Some(b"definitely-not-a-valid-backup"),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st_bad, 400);

    // Valid multipart restore of .tar.gz succeeds and hot-swaps DB + restores asset
    let boundary = "----QanasBoundary999";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"backup.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\n").as_bytes());
    mp.extend_from_slice(&tar_gz_bytes);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let (st_res, body_res, _) = http_req(
        http_addr,
        "POST",
        "/api/system/restore-backup",
        Some(&cookie),
        Some(&mp),
        Some(&format!("multipart/form-data; boundary={boundary}")),
    )
    .await;
    assert_eq!(st_res, 200, "restore failed: {body_res}");
    let res_json: serde_json::Value = serde_json::from_str(&body_res).unwrap();
    assert_eq!(res_json["format"], "tar.gz");
    assert_eq!(res_json["assets_count"], 1);
    assert!(dir.join(res_json["safety_backup"].as_str().unwrap().trim_start_matches("data/")).exists());

    // Mutated voucher is gone, original voucher + asset image restored
    assert!(state.db.lookup_voucher_for_auth("BAK_BEFORE".into(), "bak_before".into(), false).await.unwrap().is_some());
    assert!(state.db.lookup_voucher_for_auth("BAK_MUTATED".into(), "bak_mutated".into(), false).await.unwrap().is_none());
    let (st_asset, raw_asset, _) = http_req_raw(http_addr, "GET", &asset_url, Some(&cookie), None, None).await;
    assert_eq!(st_asset, 200);
    assert_eq!(raw_asset, png_bytes);

    let _ = tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn instant_vouchers_charset_lengths_and_defaults_persist() {
    let (http_addr, _auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("instant_opts").await;
    let now = chrono::Utc::now().timestamp();

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "InstantOptProf".into(),
                mikrotik_group: "g_inst_opt".into(),
                price: 200.0,
                printed_price: 200.0,
                validity_sec: 86400,
                uptime_limit_sec: 3600,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    // 1) Digits-only, len 8, password_mode=none
    let body1 = serde_json::json!({
        "profile_id": prof.id,
        "quantity": 3,
        "charset": "digits",
        "username_len": 8,
        "password_mode": "none"
    })
    .to_string();
    let (st1, resp1, _) = http_req(
        http_addr,
        "POST",
        "/api/vouchers/instant",
        Some(&cookie),
        Some(body1.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st1, 200, "instant digits failed: {resp1}");
    let v1: serde_json::Value = serde_json::from_str(&resp1).unwrap();
    let cards1 = v1["cards"].as_array().unwrap();
    assert_eq!(cards1.len(), 3);
    for c in cards1 {
        let u = c["username"].as_str().unwrap();
        assert_eq!(u.len(), 8);
        assert!(u.chars().all(|ch| ch.is_ascii_digit()), "expected digits only: {u}");
        assert!(c["password"].is_null());
    }

    // 2) Mixed alnum, len 10, random password_len 7
    let body2 = serde_json::json!({
        "profile_id": prof.id,
        "quantity": 2,
        "charset": "mixed",
        "username_len": 10,
        "password_mode": "random",
        "password_len": 7
    })
    .to_string();
    let (st2, resp2, _) = http_req(
        http_addr,
        "POST",
        "/api/vouchers/instant",
        Some(&cookie),
        Some(body2.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st2, 200, "instant mixed failed: {resp2}");
    let v2: serde_json::Value = serde_json::from_str(&resp2).unwrap();
    let cards2 = v2["cards"].as_array().unwrap();
    assert_eq!(cards2.len(), 2);
    for c in cards2 {
        let u = c["username"].as_str().unwrap();
        let p = c["password"].as_str().unwrap();
        assert_eq!(u.len(), 10);
        assert_eq!(p.len(), 7);
        assert!(u.chars().all(|ch| ch.is_ascii_alphanumeric()));
        assert!(p.chars().all(|ch| ch.is_ascii_alphanumeric()));
    }

    // 3) Settings persistence for instant defaults & Telegram report flags
    let cfg_body = serde_json::json!({
        "instant_default_charset": "mixed",
        "instant_default_len": 9,
        "instant_default_pw_mode": "random",
        "instant_default_pw_len": 7,
        "instant_default_template": "__simple__",
        "telegram_report_all_sectors": true,
        "telegram_report_include_pos": true
    })
    .to_string();
    let (st_put, put_res, _) = http_req(
        http_addr,
        "PUT",
        "/api/settings",
        Some(&cookie),
        Some(cfg_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_put, 200, "put settings failed: {put_res}");
    let (st_get, get_res, _) = http_req(http_addr, "GET", "/api/settings", Some(&cookie), None, None).await;
    assert_eq!(st_get, 200);
    let sg: serde_json::Value = serde_json::from_str(&get_res).unwrap();
    assert_eq!(sg["instant_default_charset"], "mixed");
    assert_eq!(sg["instant_default_len"], 9);
    assert_eq!(sg["instant_default_pw_mode"], "random");
    assert_eq!(sg["instant_default_pw_len"], 7);
    assert_eq!(sg["instant_default_template"], "__simple__");
    assert_eq!(sg["telegram_report_all_sectors"], true);
    assert_eq!(sg["telegram_report_include_pos"], true);

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn telegram_daily_report_all_sectors_pos_and_chunking() {
    let (http_addr, _auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("tg_flex").await;
    let now = chrono::Utc::now().timestamp();
    let today = date_str_in_tz(now, "Asia/Aden");

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "TgProf".into(),
                mikrotik_group: "g_tg".into(),
                price: 150.0,
                printed_price: 150.0,
                validity_sec: 86400,
                uptime_limit_sec: 3600,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();

    // Create 2 POS resellers
    let (_, b_pos1, _) = http_req(
        http_addr,
        "POST",
        "/api/pos",
        Some(&cookie),
        Some(r#"{"name":"بقالة الأمل"}"#.as_bytes()),
        Some("application/json"),
    )
    .await;
    let pos1_id = serde_json::from_str::<serde_json::Value>(&b_pos1).unwrap()["id"].as_i64().unwrap();

    let (_, b_pos2, _) = http_req(
        http_addr,
        "POST",
        "/api/pos",
        Some(&cookie),
        Some(r#"{"name":"سوبرماركت النور"}"#.as_bytes()),
        Some("application/json"),
    )
    .await;
    let pos2_id = serde_json::from_str::<serde_json::Value>(&b_pos2).unwrap()["id"].as_i64().unwrap();

    // Create vouchers for POS 1 (5 cards, activate 2 today -> 3 unused left) and POS 2 (5 unused cards)
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "B-POS1".into(),
            profile_id: prof.id,
            reseller_id: Some(pos1_id),
            prefix: None,
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 150.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: (1..=5)
                .map(|i| NewVoucherInsert {
                    username: format!("POS1_{i}"),
                    username_norm: format!("pos1_{i}"),
                    ..Default::default()
                })
                .collect(),
            now,
            reply,
        })
        .await
        .unwrap();
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "B-POS2".into(),
            profile_id: prof.id,
            reseller_id: Some(pos2_id),
            prefix: None,
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: 150.0,
            template_id: None,
            printed_by: Some(1),
            vouchers: (1..=5)
                .map(|i| NewVoucherInsert {
                    username: format!("POS2_{i}"),
                    username_norm: format!("pos2_{i}"),
                    ..Default::default()
                })
                .collect(),
            now,
            reply,
        })
        .await
        .unwrap();

    for i in 1..=2 {
        let v = state
            .db
            .lookup_voucher_for_auth(format!("POS1_{i}"), format!("pos1_{i}"), false)
            .await
            .unwrap()
            .unwrap();
        state
            .db
            .send_write(|reply| DbWriteCmd::ActivateVoucher {
                voucher_id: v.id,
                first_login_at: now,
                expires_at: Some(now + 86400),
                locked_mac: None,
                activation_sector_id: None,
                stat_date: today.clone(),
                profile_id: prof.id,
                reseller_id: Some(pos1_id),
                unit_price: 150.0,
                reply,
            })
            .await
            .unwrap();
    }

    // Create 14 distinct sectors & record session history today for all 14
    let v_ref = state
        .db
        .lookup_voucher_for_auth("POS1_1".into(), "pos1_1".into(), false)
        .await
        .unwrap()
        .unwrap();
    for idx in 1..=14i64 {
        let sec = state
            .db
            .send_write(|reply| DbWriteCmd::CreateSector {
                input: qanas_radius::db::SectorInput {
                    name: format!("Sector-{idx:02}"),
                    match_type: "nas_port_id".into(),
                    match_value: format!("port-{idx:02}"),
                    nas_id: Some(1),
                    notes: None,
                },
                reply,
            })
            .await
            .unwrap();
        state
            .db
            .send_write(|reply| DbWriteCmd::StopSession {
                cmd: StopSessionCmd {
                    acct_session_id: format!("tg-sec-{idx}"),
                    nas_id: 1,
                    nas_ip: "127.0.0.1".into(),
                    username: "POS1_1".into(),
                    voucher_id: v_ref.id,
                    sector_id: Some(sec.id),
                    framed_ip: None,
                    calling_station_id: Some(format!("AA:00:00:00:00:{idx:02}")),
                    called_station_id: None,
                    nas_port_id: Some(format!("port-{idx:02}")),
                    started_at: now - 300,
                    stopped_at: now,
                    duration_sec: 300,
                    bytes_in: 100_000,
                    bytes_out: idx * 1_000_000,
                    terminate_cause: "User-Request".into(),
                    stat_date: today.clone(),
                },
                reply,
            })
            .await
            .unwrap();
    }

    // Mode A: default flags (false/false) -> top 10 sectors only, no POS section
    let txt_default = qanas_radius::finance::telegram::build_daily_report_text(&state, &today)
        .await
        .unwrap();
    assert!(txt_default.contains("أعلى 10"));
    assert!(txt_default.contains("Sector-14"));
    assert!(!txt_default.contains("Sector-01:"));
    assert!(!txt_default.contains("ملخص البقالات"));

    // Mode B: all_sectors = true & include_pos = true
    let cfg_body = serde_json::json!({
        "telegram_report_all_sectors": true,
        "telegram_report_include_pos": true
    })
    .to_string();
    let (st_cfg, _, _) = http_req(
        http_addr,
        "PUT",
        "/api/settings",
        Some(&cookie),
        Some(cfg_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_cfg, 200);

    let txt_full = qanas_radius::finance::telegram::build_daily_report_text(&state, &today)
        .await
        .unwrap();
    assert!(txt_full.contains("14 أكسس"));
    for idx in 1..=14 {
        assert!(
            txt_full.contains(&format!("Sector-{idx:02}:")),
            "missing Sector-{idx:02} in full report:\n{txt_full}"
        );
    }
    assert!(txt_full.contains("ملخص البقالات"));
    assert!(txt_full.contains("بقالة الأمل: مُفعّل اليوم 2 | متبقي بالمخزون 3"));
    assert!(txt_full.contains("سوبرماركت النور: مُفعّل اليوم 0 | متبقي بالمخزون 5"));

    // Verify send_message HTTP chunking (>3900 chars -> 3 HTTP POSTs to mock Telegram API)
    let mock_tg = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_tg.local_addr().unwrap();
    let received_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let rec_clone = received_bodies.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = mock_tg.accept().await {
            let rec = rec_clone.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&buf[..pos]);
                            for l in hdr.lines() {
                                if let Some((k, v)) = l.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + content_len {
                            let body = String::from_utf8_lossy(&buf[he..he + content_len]).into_owned();
                            rec.lock().await.push(body);
                            break;
                        }
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
                    .await;
            });
        }
    });

    let mut tg_cfg = state.settings_snapshot();
    tg_cfg.telegram_enabled = true;
    tg_cfg.telegram_bot_token = "12345:MOCKTOKEN".into();
    tg_cfg.telegram_chat_id = "-100999".into();
    tg_cfg.telegram_api_base = format!("http://{mock_addr}");
    let huge_text = (1..=220)
        .map(|i| format!("• سطر تقرير رقم {i:03}: إجمالي الحركة 12.34 GB وعدد الجلسات 55"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(huge_text.chars().count() > 8000);
    qanas_radius::finance::telegram::send_message(&tg_cfg, &huge_text)
        .await
        .expect("chunked send_message to mock local server should succeed");

    let posts = received_bodies.lock().await;
    assert!(posts.len() >= 3, "expected >=3 chunks, got {}", posts.len());
    for raw in posts.iter() {
        let j: serde_json::Value = serde_json::from_str(raw).unwrap();
        let chunk_txt = j["text"].as_str().unwrap();
        assert!(chunk_txt.chars().count() <= 3900);
    }

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn same_mac_roaming_allowed_and_replaces_old_session_while_other_mac_rejected() {
    let (http_addr, auth_addr, acct_addr, state, cookie, dir, stx) =
        spawn_full_server("mac_roam").await;
    let now = chrono::Utc::now().timestamp();

    // Bind a mock CoA UDP listener and point NAS #1's coa_port to it so we verify PoD in background
    let coa_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let coa_port = coa_sock.local_addr().unwrap().port();
    if let Some(mut nas) = state.nas_by_id.get_mut(&1) {
        nas.coa_port = coa_port;
    }

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "Roam1Device".into(),
                mikrotik_group: "g_roam".into(),
                price: 100.0,
                printed_price: 100.0,
                validity_sec: 86400,
                uptime_limit_sec: 3600,
                shared_users: 1,
                kick_oldest_on_limit: false,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "B-ROAM".into(),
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
            vouchers: vec![NewVoucherInsert {
                username: "ROAM01".into(),
                username_norm: "roam01".into(),
                password: Some("pw123".into()),
                ..Default::default()
            }],
            now,
            reply,
        })
        .await
        .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 2048];
    let mac_phone_upper = "AA:BB:CC:11:22:33";
    let mac_phone_lower = "aa:bb:cc:11:22:33";
    let mac_other = "99:88:77:66:55:44";

    // 1. Phone authenticates on AP-1 / VLAN-10
    let ra1: [u8; 16] = rand::random();
    let auth1 = build_radius_pkt(
        CODE_ACCESS_REQUEST,
        1,
        ra1,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "ROAM01"),
            RadiusAttr {
                attr_type: ATTR_USER_PASSWORD,
                value: encode_pap("ROAM01", "pw123", "testsec123", &ra1),
            },
            RadiusAttr::string(ATTR_CALLING_STATION_ID, mac_phone_upper),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "vlan-10"),
        ],
        "testsec123",
    );
    client.send_to(&auth1, auth_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n]).unwrap().code, CODE_ACCESS_ACCEPT);

    // 2. NAS sends Accounting-Start for session "sess-ap1" with same phone MAC
    let acct1 = build_radius_pkt(
        CODE_ACCOUNTING_REQUEST,
        10,
        [0u8; 16],
        &[
            RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, ACCT_STATUS_START),
            RadiusAttr::string(ATTR_ACCT_SESSION_ID, "sess-ap1"),
            RadiusAttr::string(ATTR_USER_NAME, "ROAM01"),
            RadiusAttr::string(ATTR_CALLING_STATION_ID, mac_phone_upper),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "vlan-10"),
            RadiusAttr {
                attr_type: ATTR_FRAMED_IP_ADDRESS,
                value: Ipv4Addr::new(10, 10, 0, 10).octets().to_vec(),
            },
        ],
        "testsec123",
    );
    client.send_to(&acct1, acct_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n]).unwrap().code, CODE_ACCOUNTING_RESPONSE);
    assert_eq!(state.active_sessions.len(), 1);

    // 3. Same phone roams to AP-2 / VLAN-20 (different IP & port & lowercase MAC) while "sess-ap1" is live
    //    shared_users = 1 MUST NOT reject same MAC! Must accept immediately + close old session + spawn PoD.
    let ra2: [u8; 16] = rand::random();
    let auth2 = build_radius_pkt(
        CODE_ACCESS_REQUEST,
        3,
        ra2,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "ROAM01"),
            RadiusAttr {
                attr_type: ATTR_USER_PASSWORD,
                value: encode_pap("ROAM01", "pw123", "testsec123", &ra2),
            },
            RadiusAttr::string(ATTR_CALLING_STATION_ID, mac_phone_lower),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "vlan-20"),
            RadiusAttr {
                attr_type: ATTR_FRAMED_IP_ADDRESS,
                value: Ipv4Addr::new(10, 20, 0, 20).octets().to_vec(),
            },
        ],
        "testsec123",
    );
    client.send_to(&auth2, auth_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        RadiusPacket::parse(&buf[..n]).unwrap().code,
        CODE_ACCESS_ACCEPT,
        "Same MAC roaming with shared_users=1 must be accepted!"
    );

    // Verify background PoD Disconnect-Request was sent for old session "sess-ap1"
    let mut coa_buf = [0u8; 1024];
    let (cn, _) = tokio::time::timeout(Duration::from_secs(2), coa_sock.recv_from(&mut coa_buf))
        .await
        .expect("expected background PoD Disconnect-Request on roaming")
        .unwrap();
    let pod_pkt = RadiusPacket::parse(&coa_buf[..cn]).unwrap();
    assert_eq!(pod_pkt.code, 40); // CODE_DISCONNECT_REQUEST
    assert_eq!(pod_pkt.get_string(ATTR_ACCT_SESSION_ID).as_deref(), Some("sess-ap1"));

    // Verify old session removed from RAM
    assert_eq!(state.active_sessions.len(), 0);

    // 4. Re-start live session on AP-2 for the phone MAC
    let acct2 = build_radius_pkt(
        CODE_ACCOUNTING_REQUEST,
        11,
        [0u8; 16],
        &[
            RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, ACCT_STATUS_START),
            RadiusAttr::string(ATTR_ACCT_SESSION_ID, "sess-ap2"),
            RadiusAttr::string(ATTR_USER_NAME, "ROAM01"),
            RadiusAttr::string(ATTR_CALLING_STATION_ID, mac_phone_lower),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "vlan-20"),
        ],
        "testsec123",
    );
    client.send_to(&acct2, acct_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(RadiusPacket::parse(&buf[..n]).unwrap().code, CODE_ACCOUNTING_RESPONSE);
    assert_eq!(state.active_sessions.len(), 1);

    // 5. A DIFFERENT MAC while "sess-ap2" is live MUST STILL be rejected by shared_users=1!
    let ra3: [u8; 16] = rand::random();
    let auth3 = build_radius_pkt(
        CODE_ACCESS_REQUEST,
        4,
        ra3,
        &[
            RadiusAttr::string(ATTR_USER_NAME, "ROAM01"),
            RadiusAttr {
                attr_type: ATTR_USER_PASSWORD,
                value: encode_pap("ROAM01", "pw123", "testsec123", &ra3),
            },
            RadiusAttr::string(ATTR_CALLING_STATION_ID, mac_other),
            RadiusAttr::string(ATTR_NAS_PORT_ID, "vlan-20"),
        ],
        "testsec123",
    );
    client.send_to(&auth3, auth_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    let r3 = RadiusPacket::parse(&buf[..n]).unwrap();
    assert_eq!(r3.code, CODE_ACCESS_REJECT);
    assert_eq!(
        r3.get_string(ATTR_REPLY_MESSAGE).as_deref(),
        Some("تم الوصول للحد الأقصى للأجهزة المتصلة بهذا الكرت")
    );

    let _ = (http_addr, cookie);
    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn server_pdf_export_simple_jpeg_png_preview_and_utf8_csv_with_voucher_sector_history() {
    let (http_addr, _auth_addr, _acct_addr, state, cookie, dir, stx) =
        spawn_full_server("pdf_csv_export").await;
    let now = chrono::Utc::now().timestamp();
    let today = date_str_in_tz(now, "Asia/Aden");

    let prof = state
        .db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "ExportProf".into(),
                mikrotik_group: "g_exp".into(),
                price: 250.0,
                printed_price: 250.0,
                validity_sec: 86400,
                uptime_limit_sec: 7200,
                ..Default::default()
            },
            now,
            reply,
        })
        .await
        .unwrap();
    state.profiles_by_id.insert(prof.id, prof.clone());

    let (_, b_pos, _) = http_req(
        http_addr,
        "POST",
        "/api/pos",
        Some(&cookie),
        Some(r#"{"name":"بقالة الأمل"}"#.as_bytes()),
        Some("application/json"),
    )
    .await;
    let pos_id = serde_json::from_str::<serde_json::Value>(&b_pos).unwrap()["id"]
        .as_i64()
        .unwrap();

    // Create batch with 6 vouchers (including random passwords)
    let batch_body = serde_json::json!({
        "profile_id": prof.id,
        "reseller_id": pos_id,
        "quantity": 6,
        "username_len": 8,
        "charset": "digits",
        "password_mode": "random",
        "password_len": 4
    })
    .to_string();
    let (st_b, b_res, _) = http_req(
        http_addr,
        "POST",
        "/api/batches",
        Some(&cookie),
        Some(batch_body.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_b, 200, "create batch failed: {b_res}");
    let batch_json: serde_json::Value = serde_json::from_str(&b_res).unwrap();
    let batch_id = batch_json["batch_id"].as_i64().unwrap();
    let first_uname = batch_json["cards"][0]["username"].as_str().unwrap().to_string();

    // 1. Export CSV with UTF-8 BOM (verify Content-Length preserved even with Accept-Encoding: gzip)
    let (st_csv, csv_raw, csv_hdrs) = http_req_raw_with_headers(
        http_addr,
        "GET",
        &format!("/api/batches/{batch_id}/export-csv"),
        Some(&cookie),
        None,
        None,
        &[("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(st_csv, 200);
    assert!(csv_raw.starts_with(&[0xEF, 0xBB, 0xBF]), "CSV must start with UTF-8 BOM");
    assert!(
        csv_hdrs
            .iter()
            .any(|h| h.to_ascii_lowercase() == format!("content-length: {}", csv_raw.len())),
        "expected exact content-length for CSV even with gzip client header: {csv_hdrs:?}"
    );
    let csv_txt = String::from_utf8_lossy(&csv_raw[3..]);
    assert!(csv_txt.starts_with("التسلسل,اسم المستخدم,كلمة المرور,الباقة,السعر,نقطة البيع,الدفعة"));
    assert!(csv_txt.contains(&first_uname));
    assert!(csv_txt.contains("بقالة الأمل"));
    assert!(csv_hdrs
        .iter()
        .any(|h| h.to_ascii_lowercase().contains("content-disposition") && h.contains(".csv")));

    // 2. Export Batch PDF with Simple Data Template (__simple__) -> ASCII only => Base-14 ONLY (no TTF embedded)
    let (st_spdf, spdf_raw, spdf_hdrs) = http_req_raw_with_headers(
        http_addr,
        "GET",
        &format!("/api/batches/{batch_id}/export-pdf?template_id=__simple__"),
        Some(&cookie),
        None,
        None,
        &[("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(st_spdf, 200);
    assert!(spdf_raw.starts_with(b"%PDF-1.4\n"), "invalid PDF header");
    assert!(spdf_raw.ends_with(b"%%EOF\n"));
    assert!(spdf_raw.windows(9).any(|w| w == b"startxref"));
    assert!(
        spdf_hdrs
            .iter()
            .any(|h| h.to_ascii_lowercase() == format!("content-length: {}", spdf_raw.len())),
        "expected exact content-length for PDF: {spdf_hdrs:?}"
    );
    assert!(
        !spdf_raw.windows(12).any(|w| w == b"/CIDFontType2"),
        "ASCII-only simple PDF must use lightweight Base-14 fonts without embedding TrueType"
    );
    assert!(
        !spdf_raw.windows(10).any(|w| w == b"/FontFile2"),
        "ASCII-only PDF must not embed FontFile2 stream"
    );
    assert!(spdf_hdrs
        .iter()
        .any(|h| h.to_ascii_lowercase().contains("content-disposition") && h.contains(".pdf")));

    // 3. Create template, upload a JPEG (4-comp CMYK + Adobe APP14), export batch PDF & verify /DeviceCMYK /Decode [1 0 1 0 1 0 1 0]
    let tpl_req = serde_json::json!({
        "name": "JpegExportTpl",
        "template_type": "a4_scratch",
        "config_json": {
            "card_width_mm": 68.6,
            "card_height_mm": 19.5,
            "margin_top_mm": 2,
            "margin_side_mm": 2,
            "gap_x_mm": 0,
            "gap_y_mm": 0,
            "global_show_labels": false,
            "enable_bg": true,
            "cut_marks": true,
            "fields": {
                "username": { "show": true, "x": 50, "y": 50, "size": 14, "font": "mono", "bold": true, "color": "#020617", "show_label": true },
                "pos": { "show": false, "x": 20, "y": 80, "size": 9, "font": "sans", "bold": false, "color": "#334155" }
            }
        }
    })
    .to_string();
    let (st_t, t_res, _) = http_req(
        http_addr,
        "POST",
        "/api/templates",
        Some(&cookie),
        Some(tpl_req.as_bytes()),
        Some("application/json"),
    )
    .await;
    assert_eq!(st_t, 200, "create tpl failed: {t_res}");
    let tpl_id = serde_json::from_str::<serde_json::Value>(&t_res).unwrap()["id"]
        .as_i64()
        .unwrap();

    // Minimal valid Adobe APP14 CMYK JPEG (SOI + APP14 "Adobe" + SOF0 16x16 4-comp + EOI)
    let jpeg_cmyk_bytes: Vec<u8> = vec![
        0xFF, 0xD8,
        // APP14 marker (len = 14): "Adobe" + version/flags/transform
        0xFF, 0xEE, 0x00, 0x0E, b'A', b'd', b'o', b'b', b'e', 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x02,
        // SOF0 marker (len = 8 + 3*4 = 20): 8-bit, 16x16, 4 components
        0xFF, 0xC0, 0x00, 0x14, 0x08, 0x00, 0x10, 0x00, 0x10, 0x04,
        0x01, 0x11, 0x00, 0x02, 0x11, 0x00, 0x03, 0x11, 0x00, 0x04, 0x11, 0x00,
        0xFF, 0xD9,
    ];
    let (st_up, _, _) = http_req_raw(
        http_addr,
        "POST",
        &format!("/api/templates/{tpl_id}/image/front"),
        Some(&cookie),
        Some(&jpeg_cmyk_bytes),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st_up, 200);

    let (st_jpdf, jpdf_raw, _) = http_req_raw(
        http_addr,
        "GET",
        &format!("/api/batches/{batch_id}/export-pdf?template_id={tpl_id}"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_jpdf, 200);
    assert!(jpdf_raw.starts_with(b"%PDF-1.4\n"));
    assert!(jpdf_raw.ends_with(b"%%EOF\n"));
    assert!(
        jpdf_raw.windows(10).any(|w| w == b"/DCTDecode"),
        "expected /DCTDecode XObject in JPEG PDF"
    );
    assert!(
        jpdf_raw.windows(9).any(|w| w == b"/Width 16"),
        "expected /Width 16 in JPEG XObject"
    );
    let decode_pat = b"/DeviceCMYK /Decode [1 0 1 0 1 0 1 0]";
    assert!(
        jpdf_raw.windows(decode_pat.len()).any(|w| w == decode_pat),
        "expected /Decode [1 0 1 0 1 0 1 0] for Adobe APP14 CMYK JPEG"
    );
    assert!(
        !jpdf_raw.windows(10).any(|w| w == b"/FontFile2"),
        "ASCII-only scratch PDF must not embed FontFile2"
    );

    // 4. Test PNG back image with iCCP RGB profile + POST /api/templates/preview-pdf
    let png_rgba_icc_2x2 = {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut p = Vec::new();
        p.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut push_chunk = |tag: &[u8; 4], data: &[u8]| {
            p.extend_from_slice(&(data.len() as u32).to_be_bytes());
            p.extend_from_slice(tag);
            p.extend_from_slice(data);
            p.extend_from_slice(&[0u8; 4]);
        };
        // IHDR: 2x2, bit_depth=8, color_type=6 (RGBA), interlace=0
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&2u32.to_be_bytes());
        ihdr.extend_from_slice(&2u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(b"IHDR", &ihdr);
        // iCCP: profile name + NUL + compression(0) + zlib-compressed minimal ICC header ("RGB " at offset 16..20)
        let mut fake_icc = vec![0u8; 128];
        fake_icc[16..20].copy_from_slice(b"RGB ");
        let mut icc_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        icc_enc.write_all(&fake_icc).unwrap();
        let icc_zlib = icc_enc.finish().unwrap();
        let mut iccp = Vec::new();
        iccp.extend_from_slice(b"Display P3");
        iccp.push(0); // NUL
        iccp.push(0); // zlib deflate
        iccp.extend_from_slice(&icc_zlib);
        push_chunk(b"iCCP", &iccp);

        let raw_scanlines = [
            0u8, 255, 0, 0, 255, 0, 255, 0, 255, // row 0 (filter=0)
            0u8, 0, 0, 255, 255, 255, 255, 0, 200, // row 1 (partial alpha -> /SMask)
        ];
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw_scanlines).unwrap();
        let idat = enc.finish().unwrap();
        push_chunk(b"IDAT", &idat);
        push_chunk(b"IEND", &[]);
        p
    };
    let (st_pngup, _, _) = http_req_raw(
        http_addr,
        "POST",
        &format!("/api/templates/{tpl_id}/image/back"),
        Some(&cookie),
        Some(&png_rgba_icc_2x2),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st_pngup, 200);

    let prev_body = serde_json::json!({
        "template_id": tpl_id.to_string(),
        "template_type": "a4_scratch",
        "config_json": {
            "card_width_mm": 68.6,
            "card_height_mm": 19.5,
            "margin_top_mm": 2,
            "margin_side_mm": 2,
            "gap_x_mm": 0,
            "gap_y_mm": 0,
            "duplex": true,
            "global_show_labels": false,
            "fields": {
                "username": { "show": true, "x": 50, "y": 50, "size": 12, "font": "mono", "bold": true, "color": "#000000" }
            }
        },
        "batch_code": "SIM-A4",
        "profile_name": "معاينة",
        "pos_name": "9",
        "cards": [
            { "serial_no": 65297, "username": "88441122", "password": "4411", "price": 250.0, "pos_name": "9" },
            { "serial_no": 65298, "username": "99552233", "password": "5522", "price": 250.0, "pos_name": "9" }
        ]
    })
    .to_string();
    let (st_prev, prev_pdf, prev_hdrs) = http_req_raw_with_headers(
        http_addr,
        "POST",
        "/api/templates/preview-pdf",
        Some(&cookie),
        Some(prev_body.as_bytes()),
        Some("application/json"),
        &[("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(st_prev, 200);
    assert!(
        prev_hdrs
            .iter()
            .any(|h| h.to_ascii_lowercase() == format!("content-length: {}", prev_pdf.len())),
        "expected exact content-length for preview-pdf: {prev_hdrs:?}"
    );
    assert!(prev_pdf.starts_with(b"%PDF-1.4\n"));
    assert!(prev_pdf.windows(10).any(|w| w == b"/DCTDecode"));
    assert!(prev_pdf.windows(6).any(|w| w == b"/SMask"));
    let icc_cs_pat = b"[/ICCBased";
    assert!(
        prev_pdf.windows(icc_cs_pat.len()).any(|w| w == icc_cs_pat),
        "expected [/ICCBased ...] color space from PNG iCCP chunk"
    );
    let icc_dict_pat = b"/N 3 /Alternate /DeviceRGB";
    assert!(
        prev_pdf.windows(icc_dict_pat.len()).any(|w| w == icc_dict_pat),
        "expected /N 3 /Alternate /DeviceRGB in ICC profile stream"
    );
    assert!(prev_pdf.windows(b"/Count 2".len()).any(|w| w == b"/Count 2")); // front + duplex back page

    // 5. Verify voucher details returns sector_name for history rows
    let v = state
        .db
        .lookup_voucher_for_auth(first_uname.clone(), first_uname.to_lowercase(), false)
        .await
        .unwrap()
        .unwrap();
    let sec = state
        .db
        .send_write(|reply| DbWriteCmd::CreateSector {
            input: qanas_radius::db::SectorInput {
                name: "أكسس المسجد".into(),
                match_type: "nas_port_id".into(),
                match_value: "AP-Mosque".into(),
                nas_id: Some(1),
                notes: None,
            },
            reply,
        })
        .await
        .unwrap();
    state
        .db
        .send_write(|reply| DbWriteCmd::StopSession {
            cmd: StopSessionCmd {
                acct_session_id: "hist-det-sec-1".into(),
                nas_id: 1,
                nas_ip: "127.0.0.1".into(),
                username: first_uname.clone(),
                voucher_id: v.id,
                sector_id: Some(sec.id),
                framed_ip: None,
                calling_station_id: Some("AA:11:22:33:44:55".into()),
                called_station_id: None,
                nas_port_id: Some("AP-Mosque".into()),
                started_at: now - 120,
                stopped_at: now,
                duration_sec: 120,
                bytes_in: 1000,
                bytes_out: 2000,
                terminate_cause: "1".into(),
                stat_date: today,
            },
            reply,
        })
        .await
        .unwrap();

    let (st_det, det_body, _) = http_req(
        http_addr,
        "GET",
        &format!("/api/vouchers/{}/details", v.id),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_det, 200);
    let det_json: serde_json::Value = serde_json::from_str(&det_body).unwrap();
    assert_eq!(det_json["sessions"][0]["sector_name"], "أكسس المسجد");
    assert_eq!(det_json["sessions"][0]["terminate_cause"], "1");

    let _ = stx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}
