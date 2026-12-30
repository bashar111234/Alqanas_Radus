use crate::models::NasClient;
use crate::radius::packet::{
    RadiusAttr, RadiusPacket, ATTR_ACCT_SESSION_ID, ATTR_CALLING_STATION_ID,
    ATTR_FRAMED_IP_ADDRESS, ATTR_NAS_IP_ADDRESS, ATTR_REPLY_MESSAGE, ATTR_USER_NAME,
    CODE_DISCONNECT_ACK, CODE_DISCONNECT_NAK, CODE_DISCONNECT_REQUEST,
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

    let mut attrs = vec![
        RadiusAttr::string(ATTR_USER_NAME, username),
        RadiusAttr::string(ATTR_ACCT_SESSION_ID, acct_session_id),
    ];
    if let IpAddr::V4(nas_v4) = target_ip {
        attrs.push(RadiusAttr::ipv4(ATTR_NAS_IP_ADDRESS, nas_v4));
    }
    if let Some(fip) = framed_ip.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        attrs.push(RadiusAttr::ipv4(ATTR_FRAMED_IP_ADDRESS, fip));
    }
    if let Some(mac) = calling_station_id.filter(|s| !s.trim().is_empty()) {
        attrs.push(RadiusAttr::string(ATTR_CALLING_STATION_ID, mac));
    }

    let ident: u8 = rand::thread_rng().gen();
    let (pkt_bytes, req_auth) =
        RadiusPacket::encode_coa_request(CODE_DISCONNECT_REQUEST, ident, &attrs, &nas.secret);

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
                    if resp.code == CODE_DISCONNECT_ACK {
                        return Ok(CoaOutcome::Ack);
                    }
                    if resp.code == CODE_DISCONNECT_NAK {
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
