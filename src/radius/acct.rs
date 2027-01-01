use crate::db::{DbWriteCmd, StopSessionCmd};
use crate::models::{ActiveSession, NasClient};
use crate::radius::coa;
use crate::radius::packet::{
    RadiusPacket, ACCT_STATUS_ACCOUNTING_OFF, ACCT_STATUS_ACCOUNTING_ON,
    ACCT_STATUS_INTERIM_UPDATE, ACCT_STATUS_START, ACCT_STATUS_STOP, ATTR_ACCT_INPUT_GIGAWORDS,
    ATTR_ACCT_INPUT_OCTETS, ATTR_ACCT_OUTPUT_GIGAWORDS, ATTR_ACCT_OUTPUT_OCTETS,
    ATTR_ACCT_SESSION_ID, ATTR_ACCT_SESSION_TIME, ATTR_ACCT_STATUS_TYPE,
    ATTR_ACCT_TERMINATE_CAUSE, ATTR_CALLED_STATION_ID, ATTR_CALLING_STATION_ID,
    ATTR_FRAMED_IP_ADDRESS, ATTR_NAS_PORT_ID, ATTR_USER_NAME, CODE_ACCOUNTING_RESPONSE,
};
use crate::state::AppState;
use crate::time_guard::date_str_in_tz;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

pub async fn handle_accounting_request(
    state: Arc<AppState>,
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    raw: Vec<u8>,
) {
    let Ok(pkt) = RadiusPacket::parse(&raw) else {
        return;
    };

    let peer_ip = peer.ip().to_string();
    let Some(nas) = state.nas_by_ip.get(&peer_ip).map(|r| r.value().clone()) else {
        return;
    };
    if !nas.is_active {
        return;
    }

    if !pkt.verify_accounting_authenticator(&raw, &nas.secret) {
        warn!(nas = %nas.name, ip = %peer_ip, "Invalid Accounting-Request authenticator; dropping");
        return;
    }
    if pkt.msg_auth_offset.is_some() && !pkt.verify_message_authenticator(&raw, &nas.secret) {
        warn!(nas = %nas.name, ip = %peer_ip, "Invalid Message-Authenticator on Accounting-Request");
        return;
    }

    let Some(status_type) = pkt.get_u32(ATTR_ACCT_STATUS_TYPE) else {
        return;
    };
    let now = chrono::Utc::now().timestamp();
    let cfg = state.settings_snapshot();
    let include_msg_auth = pkt.msg_auth_offset.is_some();

    match status_type {
        ACCT_STATUS_ACCOUNTING_ON | ACCT_STATUS_ACCOUNTING_OFF => {
            let removed = state.remove_nas_sessions(nas.id);
            let stat_date = date_str_in_tz(now, &cfg.timezone);
            match state
                .db
                .send_write(|reply| DbWriteCmd::FlushNasReset {
                    nas_id: nas.id,
                    sessions: removed,
                    now,
                    stat_date,
                    reply,
                })
                .await
            {
                Ok(count) => info!(nas = %nas.name, migrated = count, "Processed Accounting-On/Off NAS reset"),
                Err(e) => warn!(nas = %nas.name, error = %e, "Failed Accounting-On/Off flush"),
            }
            send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
        }
        ACCT_STATUS_START => {
            let Some(sess_id) = pkt.get_string(ATTR_ACCT_SESSION_ID) else {
                send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
                return;
            };
            let Some(raw_user) = pkt.get_string(ATTR_USER_NAME) else {
                send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
                return;
            };
            let username = if cfg.trim_username {
                raw_user.trim().to_string()
            } else {
                raw_user
            };
            let username_norm = username.trim().to_lowercase();

            if let Ok(Some(v)) = state
                .db
                .lookup_voucher_for_auth(username.clone(), username_norm, cfg.case_insensitive_username)
                .await
            {
                let framed_ip = pkt.get_ipv4(ATTR_FRAMED_IP_ADDRESS).map(|ip| ip.to_string());
                let calling_station_id = pkt.get_string(ATTR_CALLING_STATION_ID);
                let called_station_id = pkt.get_string(ATTR_CALLED_STATION_ID);
                let nas_port_id = pkt.get_string(ATTR_NAS_PORT_ID);
                let sector_id = state
                    .resolve_or_discover_sector(
                        nas.id,
                        called_station_id.as_deref(),
                        nas_port_id.as_deref(),
                        framed_ip.as_deref(),
                        now,
                    )
                    .await;
                let dl_limit = v.effective_download_limit();
                let ul_limit = v.effective_upload_limit();
                let seen_ip = clean_ip_opt(&framed_ip);
                let seen_mac = clean_mac_opt(&calling_station_id);
                let sess = ActiveSession {
                    acct_session_id: sess_id,
                    nas_id: nas.id,
                    nas_ip: nas.ip_address.clone(),
                    username: v.username,
                    voucher_id: v.id,
                    profile_id: v.profile_id,
                    reseller_id: v.reseller_id,
                    framed_ip,
                    calling_station_id,
                    called_station_id,
                    nas_port_id,
                    sector_id,
                    started_at: now,
                    last_interim_at: now,
                    session_time_sec: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    base_uptime_used_sec: v.uptime_used_sec,
                    base_bytes_used: v.bytes_in.saturating_add(v.bytes_out),
                    base_bytes_in: v.bytes_in,
                    base_bytes_out: v.bytes_out,
                    uptime_limit_sec: if v.profile.uptime_limit_sec > 0 {
                        v.profile.uptime_limit_sec.saturating_add(v.extra_uptime_sec)
                    } else {
                        0
                    },
                    quota_limit_bytes: if v.profile.quota_limit_bytes > 0 {
                        v.profile.quota_limit_bytes.saturating_add(v.extra_quota_bytes)
                    } else {
                        0
                    },
                    download_limit_bytes: dl_limit,
                    upload_limit_bytes: ul_limit,
                    expires_at: v.expires_at,
                };
                state.upsert_active_session(sess);
                state.db.update_voucher_last_seen(v.id, seen_ip, seen_mac, now);
            }
            send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
        }
        ACCT_STATUS_INTERIM_UPDATE => {
            let Some(sess_id) = pkt.get_string(ATTR_ACCT_SESSION_ID) else {
                send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
                return;
            };
            let session_time_sec = pkt.get_u32(ATTR_ACCT_SESSION_TIME).unwrap_or(0) as i64;
            let bytes_in = combine_64bit(
                pkt.get_u32(ATTR_ACCT_INPUT_OCTETS).unwrap_or(0),
                pkt.get_u32(ATTR_ACCT_INPUT_GIGAWORDS).unwrap_or(0),
            );
            let bytes_out = combine_64bit(
                pkt.get_u32(ATTR_ACCT_OUTPUT_OCTETS).unwrap_or(0),
                pkt.get_u32(ATTR_ACCT_OUTPUT_GIGAWORDS).unwrap_or(0),
            );
            let framed_ip = pkt.get_ipv4(ATTR_FRAMED_IP_ADDRESS).map(|ip| ip.to_string());
            let mut pkt_mac = pkt.get_string(ATTR_CALLING_STATION_ID);
            let mut eff_ip = framed_ip.clone();
            let mut eff_mac = pkt_mac.clone();

            let key = (sess_id.clone(), nas.id);
            let mut voucher_id_opt: Option<i64> = None;
            let mut existing_missing_sector: Option<(Option<String>, Option<String>, Option<String>)> = None;
            let mut existing_sector_id: Option<i64> = None;

            if let Some(mut entry) = state.active_sessions.get_mut(&key) {
                let s = entry.value_mut();
                s.last_interim_at = now;
                s.session_time_sec = s.session_time_sec.max(session_time_sec);
                s.bytes_in = s.bytes_in.max(bytes_in);
                s.bytes_out = s.bytes_out.max(bytes_out);
                if framed_ip.is_some() {
                    s.framed_ip = framed_ip.clone();
                }
                if eff_ip.is_none() {
                    eff_ip = s.framed_ip.clone();
                }
                if let Some(m) = pkt_mac.take() {
                    if !m.trim().is_empty() && m.trim() != "00:00:00:00:00:00" {
                        s.calling_station_id = Some(m.clone());
                        eff_mac = Some(m);
                    }
                }
                if eff_mac.is_none() {
                    eff_mac = s.calling_station_id.clone();
                }
                if s.sector_id.is_none() {
                    let pkt_port = pkt.get_string(ATTR_NAS_PORT_ID).or_else(|| s.nas_port_id.clone());
                    let pkt_called = pkt.get_string(ATTR_CALLED_STATION_ID).or_else(|| s.called_station_id.clone());
                    if pkt_port.is_some() || pkt_called.is_some() {
                        existing_missing_sector = Some((pkt_called, pkt_port, eff_ip.clone()));
                    }
                } else {
                    existing_sector_id = s.sector_id;
                }
                voucher_id_opt = Some(s.voucher_id);
            } else if let Some(raw_user) = pkt.get_string(ATTR_USER_NAME) {
                let username = if cfg.trim_username {
                    raw_user.trim().to_string()
                } else {
                    raw_user
                };
                let username_norm = username.trim().to_lowercase();
                if let Ok(Some(v)) = state
                    .db
                    .lookup_voucher_for_auth(username, username_norm, cfg.case_insensitive_username)
                    .await
                {
                    let calling_station_id = pkt.get_string(ATTR_CALLING_STATION_ID);
                    let called_station_id = pkt.get_string(ATTR_CALLED_STATION_ID);
                    let nas_port_id = pkt.get_string(ATTR_NAS_PORT_ID);
                    let sector_id = state
                        .resolve_or_discover_sector(
                            nas.id,
                            called_station_id.as_deref(),
                            nas_port_id.as_deref(),
                            framed_ip.as_deref(),
                            now,
                        )
                        .await;
                    voucher_id_opt = Some(v.id);
                    let dl_limit = v.effective_download_limit();
                    let ul_limit = v.effective_upload_limit();
                    let sess = ActiveSession {
                        acct_session_id: sess_id,
                        nas_id: nas.id,
                        nas_ip: nas.ip_address.clone(),
                        username: v.username,
                        voucher_id: v.id,
                        profile_id: v.profile_id,
                        reseller_id: v.reseller_id,
                        framed_ip,
                        calling_station_id,
                        called_station_id,
                        nas_port_id,
                        sector_id,
                        started_at: now.saturating_sub(session_time_sec),
                        last_interim_at: now,
                        session_time_sec,
                        bytes_in,
                        bytes_out,
                        base_uptime_used_sec: v.uptime_used_sec,
                        base_bytes_used: v.bytes_in.saturating_add(v.bytes_out),
                        base_bytes_in: v.bytes_in,
                        base_bytes_out: v.bytes_out,
                        uptime_limit_sec: if v.profile.uptime_limit_sec > 0 {
                            v.profile.uptime_limit_sec.saturating_add(v.extra_uptime_sec)
                        } else {
                            0
                        },
                        quota_limit_bytes: if v.profile.quota_limit_bytes > 0 {
                            v.profile.quota_limit_bytes.saturating_add(v.extra_quota_bytes)
                        } else {
                            0
                        },
                        download_limit_bytes: dl_limit,
                        upload_limit_bytes: ul_limit,
                        expires_at: v.expires_at,
                    };
                    state.upsert_active_session(sess);
                }
            }

            if let Some(sid) = existing_sector_id {
                state.touch_sector_seen(sid, now);
            } else if let Some((cs, np, ip)) = existing_missing_sector {
                if let Some(sid) = state
                    .resolve_or_discover_sector(nas.id, cs.as_deref(), np.as_deref(), ip.as_deref(), now)
                    .await
                {
                    if let Some(mut entry) = state.active_sessions.get_mut(&key) {
                        entry.value_mut().sector_id = Some(sid);
                        if entry.value().nas_port_id.is_none() {
                            entry.value_mut().nas_port_id = np;
                        }
                    }
                }
            }

            if let Some(vid) = voucher_id_opt {
                state.db.update_voucher_last_seen(
                    vid,
                    clean_ip_opt(&eff_ip),
                    clean_mac_opt(&eff_mac),
                    now,
                );
                check_multi_session_limits_and_pod(Arc::clone(&state), vid, now).await;
            }
            send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
        }
        ACCT_STATUS_STOP => {
            let Some(sess_id) = pkt.get_string(ATTR_ACCT_SESSION_ID) else {
                send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
                return;
            };

            let stop_key = (sess_id.clone(), nas.id);
            if state.recently_stopped.contains_key(&stop_key) {
                debug!(acct_session_id = %sess_id, nas_id = nas.id, "Duplicate Accounting-Stop skipped in RAM");
                send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
                return;
            }

            let pkt_time = pkt.get_u32(ATTR_ACCT_SESSION_TIME).unwrap_or(0) as i64;
            let pkt_in = combine_64bit(
                pkt.get_u32(ATTR_ACCT_INPUT_OCTETS).unwrap_or(0),
                pkt.get_u32(ATTR_ACCT_INPUT_GIGAWORDS).unwrap_or(0),
            );
            let pkt_out = combine_64bit(
                pkt.get_u32(ATTR_ACCT_OUTPUT_OCTETS).unwrap_or(0),
                pkt.get_u32(ATTR_ACCT_OUTPUT_GIGAWORDS).unwrap_or(0),
            );
            let terminate_cause = pkt
                .get_u32(ATTR_ACCT_TERMINATE_CAUSE)
                .map(terminate_cause_label)
                .unwrap_or_else(|| "User-Request".to_string());

            let removed_opt = state.remove_active_session(&sess_id, nas.id);
            let mut stop_cmd_opt = if let Some(s) = removed_opt {
                let pkt_called = pkt.get_string(ATTR_CALLED_STATION_ID).or(s.called_station_id);
                let pkt_port = pkt.get_string(ATTR_NAS_PORT_ID).or(s.nas_port_id);
                let eff_ip = pkt
                    .get_ipv4(ATTR_FRAMED_IP_ADDRESS)
                    .map(|ip| ip.to_string())
                    .or(s.framed_ip);
                let resolved_sec = if s.sector_id.is_some() {
                    s.sector_id
                } else {
                    state
                        .resolve_or_discover_sector(
                            nas.id,
                            pkt_called.as_deref(),
                            pkt_port.as_deref(),
                            eff_ip.as_deref(),
                            now,
                        )
                        .await
                };
                Some(StopSessionCmd {
                    acct_session_id: sess_id.clone(),
                    nas_id: nas.id,
                    nas_ip: nas.ip_address.clone(),
                    username: s.username,
                    voucher_id: s.voucher_id,
                    sector_id: resolved_sec,
                    framed_ip: eff_ip,
                    calling_station_id: pkt.get_string(ATTR_CALLING_STATION_ID).or(s.calling_station_id),
                    called_station_id: pkt_called,
                    nas_port_id: pkt_port,
                    started_at: s.started_at,
                    stopped_at: now,
                    duration_sec: pkt_time.max(s.session_time_sec),
                    bytes_in: pkt_in.max(s.bytes_in),
                    bytes_out: pkt_out.max(s.bytes_out),
                    terminate_cause,
                    stat_date: date_str_in_tz(now, &cfg.timezone),
                })
            } else if let Some(raw_user) = pkt.get_string(ATTR_USER_NAME) {
                let username = if cfg.trim_username {
                    raw_user.trim().to_string()
                } else {
                    raw_user
                };
                let username_norm = username.trim().to_lowercase();
                if let Ok(Some(v)) = state
                    .db
                    .lookup_voucher_for_auth(username, username_norm, cfg.case_insensitive_username)
                    .await
                {
                    let framed_ip = pkt.get_ipv4(ATTR_FRAMED_IP_ADDRESS).map(|ip| ip.to_string());
                    let called_station_id = pkt.get_string(ATTR_CALLED_STATION_ID);
                    let nas_port_id = pkt.get_string(ATTR_NAS_PORT_ID);
                    let sector_id = state
                        .resolve_or_discover_sector(
                            nas.id,
                            called_station_id.as_deref(),
                            nas_port_id.as_deref(),
                            framed_ip.as_deref(),
                            now,
                        )
                        .await;
                    Some(StopSessionCmd {
                        acct_session_id: sess_id.clone(),
                        nas_id: nas.id,
                        nas_ip: nas.ip_address.clone(),
                        username: v.username,
                        voucher_id: v.id,
                        sector_id,
                        framed_ip,
                        calling_station_id: pkt.get_string(ATTR_CALLING_STATION_ID),
                        called_station_id,
                        nas_port_id,
                        started_at: now.saturating_sub(pkt_time),
                        stopped_at: now,
                        duration_sec: pkt_time,
                        bytes_in: pkt_in,
                        bytes_out: pkt_out,
                        terminate_cause,
                        stat_date: date_str_in_tz(now, &cfg.timezone),
                    })
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(ref cmd) = stop_cmd_opt {
                if let Some(sid) = cmd.sector_id {
                    state.touch_sector_seen(sid, now);
                }
            }
            let _ = &mut stop_cmd_opt;

            if let Some(cmd) = stop_cmd_opt {
                if let Err(e) = state
                    .db
                    .send_write(|reply| DbWriteCmd::StopSession { cmd, reply })
                    .await
                {
                    warn!(error = %e, "Failed to persist Accounting-Stop");
                } else {
                    state.recently_stopped.insert(stop_key, now);
                }
            }

            send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
        }
        _ => {
            send_acct_response(&sock, peer, &pkt, &nas, include_msg_auth).await;
        }
    }
}

async fn check_multi_session_limits_and_pod(state: Arc<AppState>, voucher_id: i64, now: i64) {
    let sessions = state.get_voucher_live_sessions(voucher_id);
    if sessions.is_empty() {
        return;
    }

    let sample = &sessions[0];
    let total_live_time: i64 = sessions.iter().map(|s| s.session_time_sec).sum();
    let total_live_in: i64 = sessions.iter().map(|s| s.bytes_in).sum();
    let total_live_out: i64 = sessions.iter().map(|s| s.bytes_out).sum();
    let total_live_bytes: i64 = total_live_in.saturating_add(total_live_out);

    let total_uptime = sample.base_uptime_used_sec.saturating_add(total_live_time);
    let total_bytes = sample.base_bytes_used.saturating_add(total_live_bytes);
    let total_upload = sample.base_bytes_in.saturating_add(total_live_in);
    let total_download = sample.base_bytes_out.saturating_add(total_live_out);

    let exceeded_status: Option<&'static str> = if sample
        .expires_at
        .map(|exp| now >= exp)
        .unwrap_or(false)
    {
        Some("expired_validity")
    } else if sample.uptime_limit_sec > 0 && total_uptime >= sample.uptime_limit_sec {
        Some("expired_uptime")
    } else if sample.quota_limit_bytes > 0 && total_bytes >= sample.quota_limit_bytes {
        Some("expired_quota")
    } else if sample.download_limit_bytes > 0 && total_download >= sample.download_limit_bytes {
        Some("expired_quota")
    } else if sample.upload_limit_bytes > 0 && total_upload >= sample.upload_limit_bytes {
        Some("expired_quota")
    } else {
        None
    };

    let Some(new_status) = exceeded_status else {
        return;
    };

    let _ = state
        .db
        .send_write(|reply| DbWriteCmd::MarkVoucherStatus {
            voucher_id,
            status: new_status.to_string(),
            expired_at: now,
            reply,
        })
        .await;

    info!(voucher_id, reason = new_status, sessions = sessions.len(), "Voucher limit reached during Interim-Update; sending PoD to all active sessions");

    for s in sessions {
        let Some(nas) = state.nas_by_id.get(&s.nas_id).map(|r| r.value().clone()) else {
            continue;
        };
        tokio::spawn(async move {
            let _ = coa::send_disconnect(
                &nas,
                &s.username,
                &s.acct_session_id,
                s.framed_ip.as_deref(),
                s.calling_station_id.as_deref(),
            )
            .await;
        });
    }
}

pub fn combine_64bit(octets: u32, gigawords: u32) -> i64 {
    let total = ((gigawords as u64) << 32) | (octets as u64);
    total.min(i64::MAX as u64) as i64
}

fn terminate_cause_label(code: u32) -> String {
    match code {
        1 => "User-Request".to_string(),
        2 => "Lost-Carrier".to_string(),
        3 => "Lost-Service".to_string(),
        4 => "Idle-Timeout".to_string(),
        5 => "Session-Timeout".to_string(),
        6 => "Admin-Reset".to_string(),
        7 => "Admin-Reboot".to_string(),
        11 => "NAS-Reboot".to_string(),
        _ => format!("Cause-{code}"),
    }
}

async fn send_acct_response(
    sock: &UdpSocket,
    peer: SocketAddr,
    pkt: &RadiusPacket,
    nas: &NasClient,
    include_msg_auth: bool,
) {
    let encoded = RadiusPacket::encode_response(
        CODE_ACCOUNTING_RESPONSE,
        pkt.identifier,
        &pkt.authenticator,
        &[],
        &nas.secret,
        include_msg_auth,
    );
    let _ = sock.send_to(&encoded, peer).await;
}

fn clean_ip_opt(ip: &Option<String>) -> Option<String> {
    ip.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0.0.0.0")
        .map(str::to_string)
}

fn clean_mac_opt(mac: &Option<String>) -> Option<String> {
    mac.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00")
        .map(str::to_string)
}
