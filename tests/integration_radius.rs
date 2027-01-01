use md5::{Digest, Md5};
use qanas_radius::config::AppConfig;
use qanas_radius::db::{DbHandle, DbWriteCmd, NasInput, ProfileInput};
use qanas_radius::models::{NewVoucherInsert, VoucherStatus};
use qanas_radius::radius::packet::{
    RadiusAttr, RadiusPacket, ACCT_STATUS_ACCOUNTING_ON, ACCT_STATUS_INTERIM_UPDATE,
    ACCT_STATUS_START, ACCT_STATUS_STOP, ATTR_ACCT_INPUT_GIGAWORDS, ATTR_ACCT_INPUT_OCTETS,
    ATTR_ACCT_OUTPUT_GIGAWORDS, ATTR_ACCT_OUTPUT_OCTETS, ATTR_ACCT_SESSION_ID,
    ATTR_ACCT_SESSION_TIME, ATTR_ACCT_STATUS_TYPE, ATTR_CALLING_STATION_ID, ATTR_CHAP_CHALLENGE,
    ATTR_CHAP_PASSWORD, ATTR_FRAMED_IP_ADDRESS, ATTR_MESSAGE_AUTHENTICATOR, ATTR_REPLY_MESSAGE,
    ATTR_SESSION_TIMEOUT, ATTR_USER_NAME, ATTR_USER_PASSWORD, ATTR_VENDOR_SPECIFIC,
    CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT, CODE_ACCESS_REQUEST, CODE_ACCOUNTING_REQUEST,
    CODE_ACCOUNTING_RESPONSE, CODE_DISCONNECT_ACK, CODE_DISCONNECT_REQUEST, MIKROTIK_GROUP,
    MIKROTIK_TOTAL_LIMIT, MIKROTIK_TOTAL_LIMIT_GIGAWORDS, VENDOR_MIKROTIK,
};
use qanas_radius::radius::{self, watchdog};
use qanas_radius::security::{self, CodeCharset};
use qanas_radius::state::AppState;
use qanas_radius::web;
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qanas_test_{}_{}_{}",
        name,
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_chap_request(
    ident: u8,
    username: &str,
    password: &str,
    secret: &str,
    mac: Option<&str>,
    include_msg_auth: bool,
) -> (Vec<u8>, [u8; 16]) {
    let req_auth: [u8; 16] = rand::random();
    let challenge: [u8; 16] = rand::random();
    let chap_id: u8 = 0x55;

    let mut h = Md5::new();
    h.update([chap_id]);
    h.update(password.as_bytes());
    h.update(challenge);
    let chap_hash = h.finalize();
    let mut chap_attr = Vec::with_capacity(17);
    chap_attr.push(chap_id);
    chap_attr.extend_from_slice(&chap_hash);

    let mut attrs = vec![
        RadiusAttr::string(ATTR_USER_NAME, username),
        RadiusAttr {
            attr_type: ATTR_CHAP_PASSWORD,
            value: chap_attr,
        },
        RadiusAttr {
            attr_type: ATTR_CHAP_CHALLENGE,
            value: challenge.to_vec(),
        },
    ];
    if let Some(m) = mac {
        attrs.push(RadiusAttr::string(ATTR_CALLING_STATION_ID, m));
    }

    encode_client_packet(CODE_ACCESS_REQUEST, ident, req_auth, &attrs, secret, include_msg_auth)
}

fn make_pap_request(
    ident: u8,
    username: &str,
    password: &str,
    secret: &str,
    mac: Option<&str>,
    include_msg_auth: bool,
) -> (Vec<u8>, [u8; 16]) {
    let req_auth: [u8; 16] = rand::random();
    let mut padded = password.as_bytes().to_vec();
    if padded.is_empty() {
        padded.resize(16, 0);
    } else {
        while padded.len() % 16 != 0 {
            padded.push(0);
        }
    }
    let mut enc = Vec::new();
    let mut prev = req_auth;
    for chunk in padded.chunks_exact(16) {
        let mut h = Md5::new();
        h.update(secret.as_bytes());
        h.update(prev);
        let pad = h.finalize();
        let mut c = [0u8; 16];
        for i in 0..16 {
            c[i] = chunk[i] ^ pad[i];
        }
        enc.extend_from_slice(&c);
        prev = c;
    }

    let mut attrs = vec![
        RadiusAttr::string(ATTR_USER_NAME, username),
        RadiusAttr {
            attr_type: ATTR_USER_PASSWORD,
            value: enc,
        },
    ];
    if let Some(m) = mac {
        attrs.push(RadiusAttr::string(ATTR_CALLING_STATION_ID, m));
    }

    encode_client_packet(CODE_ACCESS_REQUEST, ident, req_auth, &attrs, secret, include_msg_auth)
}

fn encode_client_packet(
    code: u8,
    ident: u8,
    req_auth: [u8; 16],
    attrs: &[RadiusAttr],
    secret: &str,
    include_msg_auth: bool,
) -> (Vec<u8>, [u8; 16]) {
    use hmac::{Hmac, Mac};
    type HmacMd5 = Hmac<Md5>;

    let mut buf = vec![code, ident, 0, 0];
    buf.extend_from_slice(&req_auth);
    for a in attrs {
        buf.push(a.attr_type);
        buf.push((2 + a.value.len()) as u8);
        buf.extend_from_slice(&a.value);
    }
    let msg_off = if include_msg_auth {
        buf.push(ATTR_MESSAGE_AUTHENTICATOR);
        buf.push(18);
        let off = buf.len();
        buf.extend_from_slice(&[0u8; 16]);
        Some(off)
    } else {
        None
    };
    let len = buf.len() as u16;
    buf[2..4].copy_from_slice(&len.to_be_bytes());
    if let Some(off) = msg_off {
        let mut mac = <HmacMd5 as Mac>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&buf);
        buf[off..off + 16].copy_from_slice(&mac.finalize().into_bytes());
    }
    (buf, req_auth)
}

fn make_acct_request(
    ident: u8,
    status_type: u32,
    username: &str,
    session_id: &str,
    session_time: u32,
    in_bytes: u64,
    out_bytes: u64,
    secret: &str,
) -> Vec<u8> {
    let mut attrs = vec![
        RadiusAttr::u32_val(ATTR_ACCT_STATUS_TYPE, status_type),
        RadiusAttr::string(ATTR_ACCT_SESSION_ID, session_id),
        RadiusAttr::string(ATTR_USER_NAME, username),
        RadiusAttr::ipv4(ATTR_FRAMED_IP_ADDRESS, Ipv4Addr::new(10, 5, 50, 10)),
    ];
    if status_type == ACCT_STATUS_INTERIM_UPDATE || status_type == ACCT_STATUS_STOP {
        attrs.push(RadiusAttr::u32_val(ATTR_ACCT_SESSION_TIME, session_time));
        attrs.push(RadiusAttr::u32_val(
            ATTR_ACCT_INPUT_OCTETS,
            (in_bytes & 0xFFFF_FFFF) as u32,
        ));
        attrs.push(RadiusAttr::u32_val(
            ATTR_ACCT_INPUT_GIGAWORDS,
            (in_bytes >> 32) as u32,
        ));
        attrs.push(RadiusAttr::u32_val(
            ATTR_ACCT_OUTPUT_OCTETS,
            (out_bytes & 0xFFFF_FFFF) as u32,
        ));
        attrs.push(RadiusAttr::u32_val(
            ATTR_ACCT_OUTPUT_GIGAWORDS,
            (out_bytes >> 32) as u32,
        ));
    }
    let (pkt, _) = RadiusPacket::encode_coa_request(CODE_ACCOUNTING_REQUEST, ident, &attrs, secret);
    pkt
}

fn parse_mikrotik_vsas(pkt: &RadiusPacket) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    for a in &pkt.attrs {
        if a.attr_type == ATTR_VENDOR_SPECIFIC && a.value.len() >= 6 {
            let vid = u32::from_be_bytes([a.value[0], a.value[1], a.value[2], a.value[3]]);
            if vid == VENDOR_MIKROTIK {
                let mut pos = 4;
                while pos + 2 <= a.value.len() {
                    let vt = a.value[pos];
                    let vl = a.value[pos + 1] as usize;
                    if vl < 2 || pos + vl > a.value.len() {
                        break;
                    }
                    out.push((vt, a.value[pos + 2..pos + vl].to_vec()));
                    pos += vl;
                }
            }
        }
    }
    out
}

async fn send_udp_and_recv(
    sock: &UdpSocket,
    target: SocketAddr,
    pkt: &[u8],
) -> (RadiusPacket, Vec<u8>) {
    sock.send_to(pkt, target).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("RADIUS response timed out")
        .unwrap();
    let raw = buf[..n].to_vec();
    let parsed = RadiusPacket::parse(&raw).unwrap();
    (parsed, raw)
}

async fn http_req(addr: SocketAddr, req_str: &str) -> (u16, String, Vec<String>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req_str.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let headers: Vec<String> = head.lines().skip(1).map(|s| s.to_string()).collect();
    (status, body.to_string(), headers)
}

#[tokio::test]
async fn end_to_end_radius_protocols_and_scale() {
    let data_dir = temp_dir("e2e");
    let mut cfg = AppConfig::default();
    cfg.data_dir = data_dir.clone();
    cfg.web_dir = std::path::PathBuf::from("./web");
    cfg.radius_auth_listen = "127.0.0.1:0".to_string();
    cfg.radius_acct_listen = "127.0.0.1:0".to_string();
    cfg.http_listen = "127.0.0.1:0".to_string();

    let session_secret = security::load_or_create_session_secret(&cfg.data_dir, None).unwrap();
    let db = DbHandle::open(cfg.db_path(), 4).await.unwrap();
    let now = chrono::Utc::now().timestamp();

    let admin_hash = security::hash_password("admin123").unwrap();
    db.send_write(|reply| DbWriteCmd::SeedAdminIfEmpty {
        username: "admin".to_string(),
        password_hash: admin_hash,
        now,
        reply,
    })
    .await
    .unwrap();

    // Start mock CoA / PoD UDP receiver (MikroTik port 3799 equivalent)
    let coa_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let coa_port = coa_sock.local_addr().unwrap().port();
    let pod_count = Arc::new(AtomicUsize::new(0));
    let pod_count_clone = Arc::clone(&pod_count);
    let coa_sock_task = Arc::clone(&coa_sock);
    let secret = "qanas_test_secret";
    let coa_secret = secret.to_string();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut coa_sd = shutdown_rx.clone();
    let coa_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                res = coa_sock_task.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        if let Ok(pkt) = RadiusPacket::parse(&buf[..n]) {
                            if pkt.code == CODE_DISCONNECT_REQUEST {
                                pod_count_clone.fetch_add(1, Ordering::SeqCst);
                                let ack = RadiusPacket::encode_response(
                                    CODE_DISCONNECT_ACK,
                                    pkt.identifier,
                                    &pkt.authenticator,
                                    &[],
                                    &coa_secret,
                                    false,
                                );
                                let _ = coa_sock_task.send_to(&ack, peer).await;
                            }
                        }
                    }
                }
                _ = coa_sd.changed() => {
                    if *coa_sd.borrow() { break; }
                }
            }
        }
    });

    // Insert NAS (127.0.0.1) + Profiles
    let nas = db
        .send_write(|reply| DbWriteCmd::CreateNas {
            input: NasInput {
                name: "Test-MikroTik".to_string(),
                ip_address: "127.0.0.1".to_string(),
                nas_identifier: Some("MT-1".to_string()),
                secret: secret.to_string(),
                ros_version: "v7".to_string(),
                coa_port,
                require_msg_auth: false,
                is_active: true,
            },
            now,
            reply,
        })
        .await
        .unwrap();

    // Profile 1: 10 GiB quota (tests 64-bit Gigawords!), 3600s uptime, shared=1, kick_oldest=true, lock_mac=false
    let prof_10g = db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "10GB-Kick".to_string(),
                mikrotik_group: "hs-10g".to_string(),
                price: 500.0,
                validity_sec: 86400,
                validity_mode: "first_auth".to_string(),
                uptime_limit_sec: 3600,
                quota_limit_bytes: 10_i64 * 1024 * 1024 * 1024, // 10 GiB > 4 GiB!
                shared_users: 1,
                kick_oldest_on_limit: true,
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

    // Profile 2: Lock MAC enabled, passwordless voucher test, shared=2
    let prof_mac = db
        .send_write(|reply| DbWriteCmd::CreateProfile {
            input: ProfileInput {
                name: "LockMac-2Dev".to_string(),
                mikrotik_group: "hs-mac".to_string(),
                price: 200.0,
                validity_sec: 7200,
                validity_mode: "first_auth".to_string(),
                uptime_limit_sec: 1800,
                quota_limit_bytes: 500 * 1024 * 1024, // 500 MB
                shared_users: 2,
                kick_oldest_on_limit: false,
                lock_mac_on_first_login: true,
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

    // Seed specific test vouchers
    db.send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
        batch_code: "TEST-B1".to_string(),
        profile_id: prof_10g.id,
        reseller_id: None,
        prefix: None,
        suffix: None,
        note: None,
        promo_id: None,
        append_batch_id: None,
        unit_price: prof_10g.price,
        template_id: None,
        printed_by: None,
        vouchers: vec![NewVoucherInsert {
            username: "K10G".to_string(),
            username_norm: "k10g".to_string(),
            password: Some("pass10g".to_string()),
            expires_at: None,
            ..Default::default()
        }],
        now,
        reply,
    })
    .await
    .unwrap();

    db.send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
        batch_code: "TEST-B2".to_string(),
        profile_id: prof_mac.id,
        reseller_id: None,
        prefix: None,
        suffix: None,
        note: None,
        promo_id: None,
        append_batch_id: None,
        unit_price: prof_mac.price,
        template_id: None,
        printed_by: None,
        vouchers: vec![NewVoucherInsert {
            username: "NOPASS1".to_string(),
            username_norm: "nopass1".to_string(),
            password: None, // NULL password -> HTTP CHAP uses ""
            expires_at: None,
            ..Default::default()
        }],
        now,
        reply,
    })
    .await
    .unwrap();

    let boot = db.load_boot_data().await.unwrap();
    let state = AppState::new(cfg, db, session_secret, boot);

    let (auth_sock, acct_sock) = radius::bind_radius_sockets("127.0.0.1:0", "127.0.0.1:0")
        .await
        .unwrap();
    let auth_addr = auth_sock.local_addr().unwrap();
    let acct_addr = acct_sock.local_addr().unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let router = web::build_router(state.clone());
    let mut http_sd = shutdown_rx.clone();
    let http_task = tokio::spawn(async move {
        axum::serve(http_listener, router)
            .with_graceful_shutdown(async move {
                let _ = http_sd.changed().await;
            })
            .await
            .unwrap();
    });

    let radius_task = tokio::spawn(radius::serve_radius(
        state.clone(),
        auth_sock,
        acct_sock,
        shutdown_rx.clone(),
    ));
    let wd_task = tokio::spawn(watchdog::run_watchdog(state.clone(), shutdown_rx.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // 1. Test HTTP CHAP with NULL password & Lock-MAC = true + Message-Authenticator (v7)
    let (pkt, req_auth) = make_chap_request(1, "NOPASS1", "", secret, Some("AA:BB:CC:11:22:33"), true);
    let (resp, resp_raw) = send_udp_and_recv(&client, auth_addr, &pkt).await;
    assert_eq!(resp.code, CODE_ACCESS_ACCEPT);
    assert!(resp.msg_auth_offset.is_some());
    assert!(resp.verify_response_authenticator(&resp_raw, &req_auth, secret));
    let vsas = parse_mikrotik_vsas(&resp);
    assert!(vsas.iter().any(|(t, v)| *t == MIKROTIK_GROUP && v == b"hs-mac"));

    // Different MAC should be rejected because lock_mac_on_first_login=true on prof_mac
    let (pkt_bad_mac, _) = make_chap_request(2, "NOPASS1", "", secret, Some("DD:EE:FF:44:55:66"), true);
    let (resp_bad_mac, _) = send_udp_and_recv(&client, auth_addr, &pkt_bad_mac).await;
    assert_eq!(resp_bad_mac.code, CODE_ACCESS_REJECT);
    assert!(resp_bad_mac.get_string(ATTR_REPLY_MESSAGE).unwrap().contains("مقيد"));

    // 2. Test PAP + 64-bit Quota (10 GiB -> Gigawords=2, Low=2GiB) + Lock-MAC=false by default
    let (pkt_pap, _) = make_pap_request(3, "K10G", "pass10g", secret, Some("11:22:33:44:55:66"), false);
    let (resp_pap, _) = send_udp_and_recv(&client, auth_addr, &pkt_pap).await;
    assert_eq!(resp_pap.code, CODE_ACCESS_ACCEPT);
    let vsas10g = parse_mikrotik_vsas(&resp_pap);
    let low = vsas10g
        .iter()
        .find(|(t, _)| *t == MIKROTIK_TOTAL_LIMIT)
        .map(|(_, v)| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap();
    let high = vsas10g
        .iter()
        .find(|(t, _)| *t == MIKROTIK_TOTAL_LIMIT_GIGAWORDS)
        .map(|(_, v)| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap();
    let total_returned = ((high as u64) << 32) | (low as u64);
    assert_eq!(total_returned, 10 * 1024 * 1024 * 1024);
    assert_eq!(
        resp_pap.get_u32(ATTR_SESSION_TIMEOUT).unwrap(),
        3600
    );

    // 3. Test Accounting-Start -> Interim-Update (5 GiB used) -> Re-auth checks remaining 5 GiB -> kick_oldest PoD
    let acct_start = make_acct_request(10, ACCT_STATUS_START, "K10G", "sess-k1", 0, 0, 0, secret);
    let (acct_r1, _) = send_udp_and_recv(&client, acct_addr, &acct_start).await;
    assert_eq!(acct_r1.code, CODE_ACCOUNTING_RESPONSE);

    let five_gib: u64 = 5 * 1024 * 1024 * 1024;
    let acct_int = make_acct_request(
        11,
        ACCT_STATUS_INTERIM_UPDATE,
        "K10G",
        "sess-k1",
        600,
        2 * 1024 * 1024 * 1024,
        3 * 1024 * 1024 * 1024,
        secret,
    );
    let (acct_r2, _) = send_udp_and_recv(&client, acct_addr, &acct_int).await;
    assert_eq!(acct_r2.code, CODE_ACCOUNTING_RESPONSE);

    // Second login with shared_users=1 & kick_oldest_on_limit=true should kick sess-k1 via PoD and allow login with remaining 5 GiB / 3000s!
    let (pkt_kick, _) = make_pap_request(12, "K10G", "pass10g", secret, Some("99:88:77:66:55:44"), false);
    let (resp_kick, _) = send_udp_and_recv(&client, auth_addr, &pkt_kick).await;
    assert_eq!(resp_kick.code, CODE_ACCESS_ACCEPT);
    assert!(pod_count.load(Ordering::SeqCst) >= 1, "Expected PoD Disconnect-Request");
    assert_eq!(resp_kick.get_u32(ATTR_SESSION_TIMEOUT).unwrap(), 3000);
    let vsas5g = parse_mikrotik_vsas(&resp_kick);
    let low5 = vsas5g
        .iter()
        .find(|(t, _)| *t == MIKROTIK_TOTAL_LIMIT)
        .map(|(_, v)| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap();
    let high5 = vsas5g
        .iter()
        .find(|(t, _)| *t == MIKROTIK_TOTAL_LIMIT_GIGAWORDS)
        .map(|(_, v)| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap();
    assert_eq!(((high5 as u64) << 32) | (low5 as u64), five_gib);

    // 4. Test Idempotent Accounting-Stop (sending duplicate Stop packets does NOT double-deduct!)
    let acct_start2 = make_acct_request(13, ACCT_STATUS_START, "K10G", "sess-k2", 0, 0, 0, secret);
    send_udp_and_recv(&client, acct_addr, &acct_start2).await;
    for id in 14..=16 {
        let stop_dup = make_acct_request(id, ACCT_STATUS_STOP, "K10G", "sess-k2", 120, 1000, 2000, secret);
        let (r_stop, _) = send_udp_and_recv(&client, acct_addr, &stop_dup).await;
        assert_eq!(r_stop.code, CODE_ACCOUNTING_RESPONSE);
    }
    let row_after_stop = state
        .db
        .lookup_voucher_for_auth("K10G".into(), "k10g".into(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row_after_stop.uptime_used_sec, 720); // 600 from kicked sess-k1 + 120 ONCE from sess-k2
    assert_eq!(row_after_stop.bytes_in + row_after_stop.bytes_out, five_gib as i64 + 3000);

    // 5. Test Accounting-Interim exceeding quota triggers automatic PoD and marks expired_quota
    let acct_s_mac = make_acct_request(20, ACCT_STATUS_START, "NOPASS1", "sess-mac1", 0, 0, 0, secret);
    send_udp_and_recv(&client, acct_addr, &acct_s_mac).await;
    let prev_pods = pod_count.load(Ordering::SeqCst);
    let acct_over_quota = make_acct_request(
        21,
        ACCT_STATUS_INTERIM_UPDATE,
        "NOPASS1",
        "sess-mac1",
        300,
        300 * 1024 * 1024,
        250 * 1024 * 1024, // 550 MB > 500 MB quota!
        secret,
    );
    send_udp_and_recv(&client, acct_addr, &acct_over_quota).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(pod_count.load(Ordering::SeqCst) > prev_pods);
    let row_mac = state
        .db
        .lookup_voucher_for_auth("NOPASS1".into(), "nopass1".into(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row_mac.status, VoucherStatus::ExpiredQuota.as_str());

    // 6. Test HTTP /check access control + Login + /api/dashboard + /api/mikrotik-script
    let (chk_closed_st, _, _) = http_req(
        http_addr,
        "GET /api/public/check?username=K10G HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(chk_closed_st, 403, "public_check should be blocked by default");

    let login_body = r#"{"username":"admin","password":"admin123"}"#;
    let login_req = format!(
        "POST /api/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        login_body.len(),
        login_body
    );
    let (login_status, login_resp_body, login_hdrs) = http_req(http_addr, &login_req).await;
    assert_eq!(login_status, 200, "Login failed: {login_resp_body}");
    let cookie_val = login_hdrs
        .iter()
        .find(|h| h.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|h| h.split(':').nth(1))
        .and_then(|v| v.split(';').next())
        .unwrap()
        .trim()
        .to_string();

    // Logged-in admin CAN access /api/public/check even when public_check_enabled=false
    let (chk_admin_st, chk_admin_body, _) = http_req(
        http_addr,
        &format!(
            "GET /api/public/check?username=K10G HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(chk_admin_st, 200);
    assert!(chk_admin_body.contains("\"found\":true"));
    assert!(chk_admin_body.contains("K10G"));

    // Enable public_check_enabled=true and confirm public visitor gets 200
    let en_body = r#"{"public_check_enabled":true}"#;
    let (st_en, _, _) = http_req(
        http_addr,
        &format!(
            "PUT /api/settings HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            en_body.len(),
            en_body
        ),
    )
    .await;
    assert_eq!(st_en, 200);
    let (chk_status, chk_body, _) = http_req(
        http_addr,
        "GET /api/public/check?username=K10G HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(chk_status, 200);
    assert!(chk_body.contains("\"found\":true"));
    assert!(chk_body.contains("K10G"));

    let dash_req = format!(
        "GET /api/dashboard HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nConnection: close\r\n\r\n"
    );
    let (dash_status, dash_body, _) = http_req(http_addr, &dash_req).await;
    assert_eq!(dash_status, 200);
    assert!(dash_body.contains("total_vouchers"));

    let mk_req = format!(
        "GET /api/mikrotik-script?ros_version=v7 HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_val}\r\nConnection: close\r\n\r\n"
    );
    let (mk_status, mk_body, _) = http_req(http_addr, &mk_req).await;
    assert_eq!(mk_status, 200);
    assert!(mk_body.contains("shared-users=unlimited"));
    assert!(mk_body.contains("ntp server"));

    // 7. Scale Test: Generate 5,000 vouchers in ONE transaction + Simulate 2,000 concurrent active sessions!
    let t_batch = Instant::now();
    let mut batch_vouchers = Vec::with_capacity(5000);
    let mut uniq = HashSet::with_capacity(5000);
    for i in 0..5000 {
        let u = format!("L{i:05}{}", security::generate_code(3, CodeCharset::UpperAlnum));
        uniq.insert(u.clone());
        batch_vouchers.push(NewVoucherInsert {
            username_norm: u.to_lowercase(),
            username: u,
            password: None,
            expires_at: None,
            ..Default::default()
        });
    }
    let print_res = state
        .db
        .send_write(|reply| DbWriteCmd::CreateBatchAndVouchers {
            batch_code: "LOAD-5000".to_string(),
            profile_id: prof_10g.id,
            reseller_id: None,
            prefix: Some("L".to_string()),
            suffix: None,
            note: None,
            promo_id: None,
            append_batch_id: None,
            unit_price: prof_10g.price,
            template_id: None,
            printed_by: None,
            vouchers: batch_vouchers.clone(),
            now,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(print_res.cards.len(), 5000);
    println!("Generated 5,000 vouchers in single tx in {:?}", t_batch.elapsed());

    // Simulate 2,000 concurrent logins + Accounting Start + Interim-Update across 64 parallel NAS worker sockets
    let t_2k = Instant::now();
    let workers = 64usize;
    let total_sessions = 2000usize;
    let cards = Arc::new(print_res.cards);
    let mut futs = Vec::with_capacity(workers);
    for w in 0..workers {
        let cards_ref = Arc::clone(&cards);
        let sec = secret.to_string();
        futs.push(tokio::spawn(async move {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut idx = w;
            while idx < total_sessions {
                let uname = &cards_ref[idx].username;
                let (auth_pkt, _) = make_chap_request((idx % 250) as u8, uname, "", &sec, None, false);
                let (auth_r, _) = send_udp_and_recv(&s, auth_addr, &auth_pkt).await;
                assert_eq!(auth_r.code, CODE_ACCESS_ACCEPT);

                let sid = format!("load-{idx}");
                let st_pkt = make_acct_request(1, ACCT_STATUS_START, uname, &sid, 0, 0, 0, &sec);
                let (st_r, _) = send_udp_and_recv(&s, acct_addr, &st_pkt).await;
                assert_eq!(st_r.code, CODE_ACCOUNTING_RESPONSE);

                let int_pkt = make_acct_request(2, ACCT_STATUS_INTERIM_UPDATE, uname, &sid, 60, 1024, 2048, &sec);
                let (int_r, _) = send_udp_and_recv(&s, acct_addr, &int_pkt).await;
                assert_eq!(int_r.code, CODE_ACCOUNTING_RESPONSE);

                idx += workers;
            }
        }));
    }
    for f in futs {
        f.await.unwrap();
    }
    assert!(
        state.active_sessions.len() >= 2000,
        "Expected >= 2000 live sessions in RAM, got {}",
        state.active_sessions.len()
    );
    println!("Authenticated + Started + Interim-Updated 2,000 concurrent sessions in {:?}", t_2k.elapsed());

    // Verify Time Sanity Guard rejects 1970 clock and accepts valid 2026 clock
    assert!(!qanas_radius::time_guard::is_time_sane(1_000, 1_740_000_000, true));
    assert!(qanas_radius::time_guard::is_time_sane(1_798_000_000, 1_740_000_000, true));

    // Batch flush all 2,000 active sessions to SQLite WAL
    let t_flush = Instant::now();
    watchdog::flush_batch(&state, chrono::Utc::now().timestamp(), 0)
        .await
        .unwrap();
    println!("Batch flushed 2,000 active sessions to WAL in {:?}", t_flush.elapsed());

    // Test Accounting-On (NAS reboot) clears all sessions of NAS cleanly after migrating counters!
    let acct_on = make_acct_request(99, ACCT_STATUS_ACCOUNTING_ON, "NAS", "nas-boot", 0, 0, 0, secret);
    let (on_resp, _) = send_udp_and_recv(&client, acct_addr, &acct_on).await;
    assert_eq!(on_resp.code, CODE_ACCOUNTING_RESPONSE);
    assert_eq!(
        state.active_sessions.iter().filter(|e| e.key().1 == nas.id).count(),
        0
    );

    // Shutdown cleanly
    let _ = shutdown_tx.send(true);
    let _ = tokio::join!(radius_task, wd_task, http_task, coa_task);
    state.db.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}
