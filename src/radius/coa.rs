use crate::models::NasClient;
use crate::radius::packet::{
    RadiusAttr, RadiusPacket, ATTR_ACCT_SESSION_ID, ATTR_CALLING_STATION_ID,
    ATTR_FRAMED_IP_ADDRESS, ATTR_NAS_IP_ADDRESS, ATTR_REPLY_MESSAGE, ATTR_SESSION_TIMEOUT,
    ATTR_USER_NAME, CODE_COA_ACK, CODE_COA_NAK, CODE_COA_REQUEST, CODE_DISCONNECT_ACK,
    CODE_DISCONNECT_NAK, CODE_DISCONNECT_REQUEST, MIKROTIK_RECV_LIMIT,
    MIKROTIK_RECV_LIMIT_GIGAWORDS, MIKROTIK_TOTAL_LIMIT, MIKROTIK_TOTAL_LIMIT_GIGAWORDS,
    MIKROTIK_XMIT_LIMIT, MIKROTIK_XMIT_LIMIT_GIGAWORDS, VENDOR_MIKROTIK,
};
use anyhow::{Context, Result};
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub enum CoaOutcome {
    Ack,
    Nak(Option<String>),
    Timeout,
}

/// Send a RADIUS Disconnect-Request (PoD) to a MikroTik NAS on its configured CoA port (default 3799).
pub async fn send_disconnect(
    nas: &NasClient,
    username: &str,
    acct_session_id: &str,
    framed_ip: Option<&str>,
    calling_station_id: Option<&str>,
) -> Result<CoaOutcome> {
    let mut attrs = vec![
        RadiusAttr::string(ATTR_USER_NAME, username),
        RadiusAttr::string(ATTR_ACCT_SESSION_ID, acct_session_id),
    ];
    if let Some(fip) = framed_ip.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        attrs.push(RadiusAttr::ipv4(ATTR_FRAMED_IP_ADDRESS, fip));
    }
    if let Some(mac) = calling_station_id.filter(|s| !s.trim().is_empty()) {
        attrs.push(RadiusAttr::string(ATTR_CALLING_STATION_ID, mac));
    }

    send_coa_packet(
        nas,
        CODE_DISCONNECT_REQUEST,
        CODE_DISCONNECT_ACK,
        CODE_DISCONNECT_NAK,
        attrs,
    )
    .await
}

/// Send a RADIUS CoA-Request (Code 43) to update live `Session-Timeout` and `Mikrotik-Total-Limit` on MikroTik.
pub async fn send_coa_update(
    nas: &NasClient,
    username: &str,
    acct_session_id: &str,
    framed_ip: Option<&str>,
    session_timeout: Option<u32>,
    total_limit_bytes: Option<u64>,
) -> Result<CoaOutcome> {
    send_coa_update_limits(
        nas,
        username,
        acct_session_id,
        framed_ip,
        session_timeout,
        total_limit_bytes,
        None,
        None,
    )
    .await
}

/// Send a RADIUS CoA-Request (Code 43) supporting total, download (`Xmit`), and upload (`Recv`) 64-bit limits.
pub async fn send_coa_update_limits(
    nas: &NasClient,
    username: &str,
    acct_session_id: &str,
    framed_ip: Option<&str>,
    session_timeout: Option<u32>,
    total_limit_bytes: Option<u64>,
    download_limit_bytes: Option<u64>,
    upload_limit_bytes: Option<u64>,
) -> Result<CoaOutcome> {
    let mut attrs = vec![
        RadiusAttr::string(ATTR_USER_NAME, username),
        RadiusAttr::string(ATTR_ACCT_SESSION_ID, acct_session_id),
    ];
    if let Some(fip) = framed_ip.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        attrs.push(RadiusAttr::ipv4(ATTR_FRAMED_IP_ADDRESS, fip));
    }
    if let Some(timeout) = session_timeout {
        attrs.push(RadiusAttr::u32_val(ATTR_SESSION_TIMEOUT, timeout));
    }
    if let Some(limit) = total_limit_bytes {
        let low = (limit & 0xFFFF_FFFF) as u32;
        let high = (limit >> 32) as u32;
        attrs.push(RadiusAttr::vsa_u32(VENDOR_MIKROTIK, MIKROTIK_TOTAL_LIMIT, low));
        attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MIKROTIK,
            MIKROTIK_TOTAL_LIMIT_GIGAWORDS,
            high,
        ));
    }
    if let Some(dl) = download_limit_bytes {
        let low = (dl & 0xFFFF_FFFF) as u32;
        let high = (dl >> 32) as u32;
        attrs.push(RadiusAttr::vsa_u32(VENDOR_MIKROTIK, MIKROTIK_XMIT_LIMIT, low));
        attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MIKROTIK,
            MIKROTIK_XMIT_LIMIT_GIGAWORDS,
            high,
        ));
    }
    if let Some(ul) = upload_limit_bytes {
        let low = (ul & 0xFFFF_FFFF) as u32;
        let high = (ul >> 32) as u32;
        attrs.push(RadiusAttr::vsa_u32(VENDOR_MIKROTIK, MIKROTIK_RECV_LIMIT, low));
        attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MIKROTIK,
            MIKROTIK_RECV_LIMIT_GIGAWORDS,
            high,
        ));
    }

    send_coa_packet(nas, CODE_COA_REQUEST, CODE_COA_ACK, CODE_COA_NAK, attrs).await
}

async fn send_coa_packet(
    nas: &NasClient,
    req_code: u8,
    ack_code: u8,
    nak_code: u8,
    mut attrs: Vec<RadiusAttr>,
) -> Result<CoaOutcome> {
    let target_ip: IpAddr = nas
        .ip_address
        .parse()
        .with_context(|| format!("Invalid NAS IP for CoA: {}", nas.ip_address))?;
    let bind_addr = if target_ip.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let target = SocketAddr::new(target_ip, nas.coa_port);

    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;

    if let IpAddr::V4(nas_v4) = target_ip {
        attrs.push(RadiusAttr::ipv4(ATTR_NAS_IP_ADDRESS, nas_v4));
    }

    let ident: u8 = rand::thread_rng().gen();
    let (pkt_bytes, req_auth) =
        RadiusPacket::encode_coa_request(req_code, ident, &attrs, &nas.secret);

    let mut recv_buf = [0u8; 4096];
    for _attempt in 0..2 {
        sock.send(&pkt_bytes).await?;
        match tokio::time::timeout(Duration::from_millis(1200), sock.recv(&mut recv_buf)).await {
            Ok(Ok(n)) => {
                if let Ok(resp) = RadiusPacket::parse(&recv_buf[..n]) {
                    if resp.identifier != ident {
                        continue;
                    }
                    if !resp.verify_response_authenticator(&recv_buf[..n], &req_auth, &nas.secret) {
                        continue;
                    }
                    if resp.code == ack_code {
                        return Ok(CoaOutcome::Ack);
                    }
                    if resp.code == nak_code {
                        let msg = resp.get_string(ATTR_REPLY_MESSAGE);
                        return Ok(CoaOutcome::Nak(msg));
                    }
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }

    Ok(CoaOutcome::Timeout)
}
