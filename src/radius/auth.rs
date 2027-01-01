use crate::db::DbWriteCmd;
use crate::models::{NasClient, Profile, VoucherLookupRow, VoucherStatus};
use crate::radius::coa;
use crate::radius::mschapv2::{
    verify_mschapv2, MsChapV2Verification, MS_CHAP2_RESPONSE, MS_CHAP2_SUCCESS, MS_CHAP_CHALLENGE,
    MS_MPPE_ENCRYPTION_POLICY, MS_MPPE_ENCRYPTION_TYPES, MS_MPPE_RECV_KEY, MS_MPPE_SEND_KEY,
    VENDOR_MICROSOFT,
};
use crate::radius::packet::{
    RadiusAttr, RadiusPacket, ATTR_ACCT_INTERIM_INTERVAL, ATTR_ACCT_SESSION_ID,
    ATTR_CALLED_STATION_ID, ATTR_CALLING_STATION_ID, ATTR_CHAP_PASSWORD, ATTR_FRAMED_IP_ADDRESS,
    ATTR_FRAMED_POOL, ATTR_NAS_PORT_ID, ATTR_REPLY_MESSAGE, ATTR_SESSION_TIMEOUT, ATTR_USER_NAME,
    ATTR_USER_PASSWORD, CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT, MIKROTIK_ADDRESS_LIST,
    MIKROTIK_GROUP, MIKROTIK_RATE_LIMIT, MIKROTIK_RECV_LIMIT, MIKROTIK_RECV_LIMIT_GIGAWORDS,
    MIKROTIK_TOTAL_LIMIT, MIKROTIK_TOTAL_LIMIT_GIGAWORDS, MIKROTIK_XMIT_LIMIT,
    MIKROTIK_XMIT_LIMIT_GIGAWORDS, VENDOR_MIKROTIK,
};
use crate::state::AppState;
use crate::time_guard::{date_str_in_tz, is_time_sane, remaining_window_sec};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

pub async fn handle_access_request(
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
        debug!(ip = %peer_ip, "Ignoring Access-Request from unknown NAS");
        return;
    };
    if !nas.is_active {
        return;
    }

    if pkt.msg_auth_offset.is_some() {
        if !pkt.verify_message_authenticator(&raw, &nas.secret) {
            warn!(nas = %nas.name, ip = %peer_ip, "Invalid Message-Authenticator; dropping packet");
            return;
        }
    } else if nas.require_msg_auth {
        warn!(nas = %nas.name, ip = %peer_ip, "Missing required Message-Authenticator (RouterOS v7 strict mode); dropping packet");
        return;
    }

    let Some(raw_username) = pkt.get_string(ATTR_USER_NAME) else {
        return;
    };

    let cfg = state.settings_snapshot();
    let username = if cfg.trim_username {
        raw_username.trim().to_string()
    } else {
        raw_username
    };
    if username.is_empty() {
        return;
    }
    let username_norm = username.trim().to_lowercase();
    let calling_station_id = pkt
        .get_string(ATTR_CALLING_STATION_ID)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let called_station_id = pkt
        .get_string(ATTR_CALLED_STATION_ID)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let nas_port_id = pkt
        .get_string(ATTR_NAS_PORT_ID)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let framed_ip = pkt.get_ipv4(ATTR_FRAMED_IP_ADDRESS).map(|ip| ip.to_string());

    let include_msg_auth = pkt.msg_auth_offset.is_some() || nas.require_msg_auth;
    let now = chrono::Utc::now().timestamp();

    let bf_key: Option<String> = calling_station_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00")
        .map(|s| s.to_ascii_uppercase());
    if let Some(ref key) = bf_key {
        if state.is_brute_force_blocked(key, now) {
            send_reject(
                &state,
                &sock,
                peer,
                &pkt,
                &nas,
                include_msg_auth,
                &username,
                &calling_station_id,
                "brute_force_blocked",
                "محظور مؤقتاً (تخمين متكرر)",
                now,
            )
            .await;
            return;
        }
    }

    // Atomic per-username lock prevents concurrent duplicate login race conditions
    let user_lock = state.get_user_lock(&username_norm);
    let _guard = user_lock.lock().await;

    let lookup_res = state
        .db
        .lookup_voucher_for_auth(username.clone(), username_norm.clone(), cfg.case_insensitive_username)
        .await;

    let voucher = match lookup_res {
        Ok(Some(v)) => v,
        Ok(None) => {
            if let Some(ref key) = bf_key {
                state.record_auth_failure(key, now);
            }
            send_reject(
                &state,
                &sock,
                peer,
                &pkt,
                &nas,
                include_msg_auth,
                &username,
                &calling_station_id,
                "not_found",
                "بيانات الكرت غير صحيحة",
                now,
            )
            .await;
            return;
        }
        Err(e) => {
            warn!(error = %e, "Database error during voucher lookup");
            return;
        }
    };

    // Verify MS-CHAPv2, HTTP/PPP CHAP, or PAP password (NULL password treated as empty "")
    let expected_pw = voucher.password.as_deref().unwrap_or("");
    let mut mschapv2_ok: Option<MsChapV2Verification> = None;
    let auth_ok = if let (Some(ch), Some(ms2)) = (
        pkt.get_vsa(VENDOR_MICROSOFT, MS_CHAP_CHALLENGE),
        pkt.get_vsa(VENDOR_MICROSOFT, MS_CHAP2_RESPONSE),
    ) {
        let raw_user = pkt.get_string(ATTR_USER_NAME).unwrap_or_default();
        let verified = verify_mschapv2(
            &raw_user,
            expected_pw,
            ch,
            ms2,
            nas.secret.as_bytes(),
            &pkt.authenticator,
        )
        .or_else(|| {
            if raw_user != voucher.username {
                verify_mschapv2(
                    &voucher.username,
                    expected_pw,
                    ch,
                    ms2,
                    nas.secret.as_bytes(),
                    &pkt.authenticator,
                )
            } else {
                None
            }
        });
        if verified.is_some() {
            mschapv2_ok = verified;
            true
        } else {
            false
        }
    } else if pkt.get_bytes(ATTR_CHAP_PASSWORD).is_some() {
        pkt.verify_chap_password(expected_pw).unwrap_or(false)
    } else if pkt.get_bytes(ATTR_USER_PASSWORD).is_some() {
        pkt.decrypt_pap_password(&nas.secret)
            .map(|p| p == expected_pw)
            .unwrap_or(false)
    } else {
        false
    };

    if !auth_ok {
        send_reject(
            &state,
            &sock,
            peer,
            &pkt,
            &nas,
            include_msg_auth,
            &voucher.username,
            &calling_station_id,
            "wrong_password",
            "كلمة المرور غير صحيحة",
            now,
        )
        .await;
        return;
    }

    if voucher.batch_is_frozen {
        send_reject(
            &state,
            &sock,
            peer,
            &pkt,
            &nas,
            include_msg_auth,
            &voucher.username,
            &calling_station_id,
            "batch_frozen",
            "هذه الدفعة مجمدة حالياً",
            now,
        )
        .await;
        return;
    }

    let mut voucher = voucher;
    if let Some(req_nas_id) = voucher.effective_allowed_nas_id() {
        if req_nas_id != nas.id {
            send_reject(
                &state,
                &sock,
                peer,
                &pkt,
                &nas,
                include_msg_auth,
                &voucher.username,
                &calling_station_id,
                "nas_not_allowed",
                "هذا الكرت مقيد براوتر آخر ولا يمكن استخدامه هنا",
                now,
            )
            .await;
            return;
        }
    }

    if !is_time_sane(now, cfg.last_known_time, cfg.time_guard_enabled) {
        send_reject(
            &state,
            &sock,
            peer,
            &pkt,
            &nas,
            include_msg_auth,
            &voucher.username,
            &calling_station_id,
            "time_unsynced",
            "السيرفر يقوم بمزامنة الوقت، حاول بعد لحظة",
            now,
        )
        .await;
        return;
    }

    let mut current_status = VoucherStatus::from_str(&voucher.status);
    match current_status {
        VoucherStatus::Disabled => {
            send_reject(
                &state,
                &sock,
                peer,
                &pkt,
                &nas,
                include_msg_auth,
                &voucher.username,
                &calling_station_id,
                current_status.as_str(),
                current_status.arabic_reason(),
                now,
            )
            .await;
            return;
        }
        VoucherStatus::ExpiredValidity
        | VoucherStatus::ExpiredUptime
        | VoucherStatus::ExpiredQuota => {
            let promoted = state
                .db
                .send_write(|reply| DbWriteCmd::TryPromoteQueuedProfile {
                    voucher_id: voucher.id,
                    now,
                    reply,
                })
                .await;
            if matches!(promoted, Ok(Some(_))) {
                if let Ok(Some(reloaded)) = state
                    .db
                    .lookup_voucher_for_auth(
                        voucher.username.clone(),
                        voucher.username_norm.clone(),
                        cfg.case_insensitive_username,
                    )
                    .await
                {
                    voucher = reloaded;
                    current_status = VoucherStatus::from_str(&voucher.status);
                    if let Some(req_nas_id) = voucher.effective_allowed_nas_id() {
                        if req_nas_id != nas.id {
                            send_reject(
                                &state,
                                &sock,
                                peer,
                                &pkt,
                                &nas,
                                include_msg_auth,
                                &voucher.username,
                                &calling_station_id,
                                "nas_not_allowed",
                                "الباقة الجديدة مقيدة براوتر آخر",
                                now,
                            )
                            .await;
                            return;
                        }
                    }
                }
            }
            if !matches!(current_status, VoucherStatus::Unused | VoucherStatus::Active) {
                send_reject(
                    &state,
                    &sock,
                    peer,
                    &pkt,
                    &nas,
                    include_msg_auth,
                    &voucher.username,
                    &calling_station_id,
                    current_status.as_str(),
                    current_status.arabic_reason(),
                    now,
                )
                .await;
                return;
            }
        }
        VoucherStatus::Unused | VoucherStatus::Active => {}
    }

    let window_remaining = remaining_window_sec(
        voucher.profile.allowed_hours_json.as_deref(),
        voucher.profile.time_window_enabled,
        now,
        &cfg.timezone,
    );
    if matches!(window_remaining, Some(0)) {
        send_reject(
            &state,
            &sock,
            peer,
            &pkt,
            &nas,
            include_msg_auth,
            &voucher.username,
            &calling_station_id,
            "outside_allowed_hours",
            "الوقت الحالي خارج أوقات العمل المسموحة للباقة",
            now,
        )
        .await;
        return;
    }

    let lock_mac_enabled = voucher
        .lock_mac_override
        .map(|v| v != 0)
        .unwrap_or(voucher.profile.lock_mac_on_first_login);

    if lock_mac_enabled {
        if let (Some(ref bound_mac), Some(ref req_mac)) = (&voucher.locked_mac, &calling_station_id) {
            if !bound_mac.eq_ignore_ascii_case(req_mac) {
                send_reject(
                    &state,
                    &sock,
                    peer,
                    &pkt,
                    &nas,
                    include_msg_auth,
                    &voucher.username,
                    &calling_station_id,
                    "wrong_mac",
                    "هذا الكرت مقيد بجهاز آخر",
                    now,
                )
                .await;
                return;
            }
        }
    }

    // Aggregate active sessions & check validity/uptime/total/download/upload limits (promoting queued profile if exhausted)
    let mut live_sessions;
    let mut computed_expires_at;
    let mut uptime_limit;
    let mut quota_limit;
    let mut download_limit;
    let mut upload_limit;
    let mut total_uptime_used;
    let mut total_bytes_used;
    let mut total_dl_used;
    let mut total_ul_used;

    let mut attempt = 0u8;
    loop {
        live_sessions = state.get_voucher_live_sessions(voucher.id);
        let live_uptime: i64 = live_sessions.iter().map(|s| s.session_time_sec).sum();
        let live_in: i64 = live_sessions.iter().map(|s| s.bytes_in).sum();
        let live_out: i64 = live_sessions.iter().map(|s| s.bytes_out).sum();
        let live_bytes: i64 = live_in.saturating_add(live_out);

        computed_expires_at = compute_effective_expires_at(&voucher, &voucher.profile, now);
        uptime_limit = if voucher.profile.uptime_limit_sec > 0 {
            Some(voucher.profile.uptime_limit_sec.saturating_add(voucher.extra_uptime_sec))
        } else {
            None
        };
        quota_limit = if voucher.profile.quota_limit_bytes > 0 {
            Some(voucher.profile.quota_limit_bytes.saturating_add(voucher.extra_quota_bytes))
        } else {
            None
        };
        let eff_dl = voucher.effective_download_limit();
        download_limit = if eff_dl > 0 { Some(eff_dl) } else { None };
        let eff_ul = voucher.effective_upload_limit();
        upload_limit = if eff_ul > 0 { Some(eff_ul) } else { None };

        total_uptime_used = voucher.uptime_used_sec.saturating_add(live_uptime);
        total_bytes_used = voucher
            .bytes_in
            .saturating_add(voucher.bytes_out)
            .saturating_add(live_bytes);
        total_dl_used = voucher.bytes_out.saturating_add(live_out);
        total_ul_used = voucher.bytes_in.saturating_add(live_in);

        let exhausted: Option<(&'static str, &'static str)> = if computed_expires_at.map(|e| now >= e).unwrap_or(false) {
            Some(("expired_validity", "انتهت الصلاحية الزمنية لهذا الكرت"))
        } else if uptime_limit.map(|l| total_uptime_used >= l).unwrap_or(false) {
            Some(("expired_uptime", "انتهى رصيد الوقت لهذا الكرت"))
        } else if quota_limit.map(|l| total_bytes_used >= l).unwrap_or(false) {
            Some(("expired_quota", "انتهى رصيد البيانات لهذا الكرت"))
        } else if download_limit.map(|l| total_dl_used >= l).unwrap_or(false) {
            Some(("expired_quota", "انتهى رصيد التحميل لهذا الكرت"))
        } else if upload_limit.map(|l| total_ul_used >= l).unwrap_or(false) {
            Some(("expired_quota", "انتهى رصيد الرفع لهذا الكرت"))
        } else {
            None
        };

        if let Some((exp_code, exp_msg)) = exhausted {
            let _ = state
                .db
                .send_write(|reply| DbWriteCmd::MarkVoucherStatus {
                    voucher_id: voucher.id,
                    status: exp_code.to_string(),
                    expired_at: now,
                    reply,
                })
                .await;
            if attempt == 0 && live_sessions.is_empty() {
                let promoted = state
                    .db
                    .send_write(|reply| DbWriteCmd::TryPromoteQueuedProfile {
                        voucher_id: voucher.id,
                        now,
                        reply,
                    })
                    .await;
                if matches!(promoted, Ok(Some(_))) {
                    if let Ok(Some(reloaded)) = state
                        .db
                        .lookup_voucher_for_auth(
                            voucher.username.clone(),
                            voucher.username_norm.clone(),
                            cfg.case_insensitive_username,
                        )
                        .await
                    {
                        voucher = reloaded;
                        current_status = VoucherStatus::from_str(&voucher.status);
                        attempt += 1;
                        continue;
                    }
                }
            }
            send_reject(
                &state,
                &sock,
                peer,
                &pkt,
                &nas,
                include_msg_auth,
                &voucher.username,
                &calling_station_id,
                exp_code,
                exp_msg,
                now,
            )
            .await;
            return;
        }
        break;
    }

    // Same-MAC Roaming: if the voucher already has a live session with the exact same MAC
    // (case-insensitive), close/replace it cleanly and exclude it from concurrent device count
    // so subscribers roaming between APs/VLANs are never rejected by shared_users limit.
    let req_mac_clean = calling_station_id
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty() && *m != "00:00:00:00:00:00");
    let req_acct_sess = pkt.get_string(ATTR_ACCT_SESSION_ID);

    if let Some(req_mac) = req_mac_clean {
        let mut remaining_sessions = Vec::with_capacity(live_sessions.len());
        let mut same_mac_sessions = Vec::new();
        for s in live_sessions {
            let is_same_mac = s
                .calling_station_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|sm| sm.eq_ignore_ascii_case(req_mac));
            if is_same_mac {
                same_mac_sessions.push(s);
            } else {
                remaining_sessions.push(s);
            }
        }
        live_sessions = remaining_sessions;

        if !same_mac_sessions.is_empty() {
            let stat_date = date_str_in_tz(now, &cfg.timezone);
            for old in same_mac_sessions {
                let need_pod = old.nas_id != nas.id
                    || old.framed_ip != framed_ip
                    || old.nas_port_id != nas_port_id
                    || old.called_station_id != called_station_id
                    || req_acct_sess
                        .as_deref()
                        .is_none_or(|sid| sid != old.acct_session_id);
                if need_pod {
                    if let Some(old_nas) =
                        state.nas_by_id.get(&old.nas_id).map(|r| r.value().clone())
                    {
                        let pod_user = old.username.clone();
                        let pod_sid = old.acct_session_id.clone();
                        let pod_ip = old.framed_ip.clone();
                        let pod_mac = old.calling_station_id.clone();
                        tokio::spawn(async move {
                            let _ = coa::send_disconnect(
                                &old_nas,
                                &pod_user,
                                &pod_sid,
                                pod_ip.as_deref(),
                                pod_mac.as_deref(),
                            )
                            .await;
                        });
                    }
                }
                state.remove_active_session(&old.acct_session_id, old.nas_id);
                state
                    .recently_stopped
                    .insert((old.acct_session_id.clone(), old.nas_id), now);
                let _ = state
                    .db
                    .send_write(|reply| DbWriteCmd::StopSession {
                        cmd: crate::db::StopSessionCmd {
                            acct_session_id: old.acct_session_id,
                            nas_id: old.nas_id,
                            nas_ip: old.nas_ip,
                            username: old.username,
                            voucher_id: old.voucher_id,
                            sector_id: old.sector_id,
                            framed_ip: old.framed_ip,
                            calling_station_id: old.calling_station_id,
                            called_station_id: old.called_station_id,
                            nas_port_id: old.nas_port_id,
                            started_at: old.started_at,
                            stopped_at: now,
                            duration_sec: old.session_time_sec,
                            bytes_in: old.bytes_in,
                            bytes_out: old.bytes_out,
                            terminate_cause: "User-Roaming".to_string(),
                            stat_date: stat_date.clone(),
                        },
                        reply,
                    })
                    .await;
            }
        }
    }

    // Check shared_users limit and handle kick_oldest_on_limit via PoD (port 3799)
    let max_shared = voucher.profile.shared_users;
    if max_shared > 0 && (live_sessions.len() as i64) >= max_shared {
        if voucher.profile.kick_oldest_on_limit {
            live_sessions.sort_by_key(|s| s.started_at);
            let to_kick = (live_sessions.len() as i64 - max_shared + 1) as usize;
            let stat_date = date_str_in_tz(now, &cfg.timezone);
            for old in live_sessions.into_iter().take(to_kick) {
                if let Some(old_nas) = state.nas_by_id.get(&old.nas_id).map(|r| r.value().clone()) {
                    let _ = coa::send_disconnect(
                        &old_nas,
                        &old.username,
                        &old.acct_session_id,
                        old.framed_ip.as_deref(),
                        old.calling_station_id.as_deref(),
                    )
                    .await;
                }
                state.remove_active_session(&old.acct_session_id, old.nas_id);
                state
                    .recently_stopped
                    .insert((old.acct_session_id.clone(), old.nas_id), now);
                let _ = state
                    .db
                    .send_write(|reply| DbWriteCmd::StopSession {
                        cmd: crate::db::StopSessionCmd {
                            acct_session_id: old.acct_session_id,
                            nas_id: old.nas_id,
                            nas_ip: old.nas_ip,
                            username: old.username,
                            voucher_id: old.voucher_id,
                            sector_id: old.sector_id,
                            framed_ip: old.framed_ip,
                            calling_station_id: old.calling_station_id,
                            called_station_id: old.called_station_id,
                            nas_port_id: old.nas_port_id,
                            started_at: old.started_at,
                            stopped_at: now,
                            duration_sec: old.session_time_sec,
                            bytes_in: old.bytes_in,
                            bytes_out: old.bytes_out,
                            terminate_cause: "Session-Limit-Kick".to_string(),
                            stat_date: stat_date.clone(),
                        },
                        reply,
                    })
                    .await;
            }
        } else {
            send_reject(
                &state,
                &sock,
                peer,
                &pkt,
                &nas,
                include_msg_auth,
                &voucher.username,
                &calling_station_id,
                "shared_limit",
                "تم الوصول للحد الأقصى للأجهزة المتصلة بهذا الكرت",
                now,
            )
            .await;
            return;
        }
    }

    // Persist first activation (daily_stats) or optional MAC binding
    let new_locked_mac = if lock_mac_enabled && voucher.locked_mac.is_none() {
        calling_station_id.clone()
    } else {
        None
    };

    if current_status == VoucherStatus::Unused || new_locked_mac.is_some() {
        let sector_id = state
            .resolve_or_discover_sector(
                nas.id,
                called_station_id.as_deref(),
                nas_port_id.as_deref(),
                framed_ip.as_deref(),
                now,
            )
            .await;
        let stat_date = date_str_in_tz(now, &cfg.timezone);
        let unit_price = if voucher.profile.accounting_price > 0.0 {
            voucher.profile.accounting_price
        } else {
            voucher.profile.price
        };
        if let Err(e) = state
            .db
            .send_write(|reply| DbWriteCmd::ActivateVoucher {
                voucher_id: voucher.id,
                first_login_at: now,
                expires_at: computed_expires_at,
                locked_mac: new_locked_mac,
                activation_sector_id: sector_id,
                stat_date,
                profile_id: voucher.profile_id,
                reseller_id: voucher.reseller_id,
                unit_price,
                reply,
            })
            .await
        {
            warn!(error = %e, voucher_id = voucher.id, "Failed to persist voucher activation");
            return;
        }
    } else {
        if nas_port_id.as_deref().map(str::trim).is_some_and(|s| !s.is_empty())
            || called_station_id.as_deref().map(str::trim).is_some_and(|s| !s.is_empty())
        {
            let _ = state
                .resolve_or_discover_sector(
                    nas.id,
                    called_station_id.as_deref(),
                    nas_port_id.as_deref(),
                    framed_ip.as_deref(),
                    now,
                )
                .await;
        }
        state.db.touch_voucher_last_login(voucher.id, now);
    }

    // Build Access-Accept response attributes
    let mut reply_attrs = vec![RadiusAttr::vsa_string(
        VENDOR_MIKROTIK,
        MIKROTIK_GROUP,
        &voucher.profile.mikrotik_group,
    )];

    let rem_uptime_opt = uptime_limit.map(|l| (l - total_uptime_used).max(1));
    let rem_validity_opt = computed_expires_at.map(|e| (e - now).max(1));
    let mut session_timeout = match (rem_uptime_opt, rem_validity_opt) {
        (Some(u), Some(v)) => Some(u.min(v)),
        (Some(u), None) => Some(u),
        (None, Some(v)) => Some(v),
        (None, None) => None,
    };
    if let Some(w_rem) = window_remaining.filter(|&w| w > 0) {
        session_timeout = Some(match session_timeout {
            Some(cur) => cur.min(w_rem),
            None => w_rem,
        });
    }
    if let Some(timeout) = session_timeout {
        reply_attrs.push(RadiusAttr::u32_val(
            ATTR_SESSION_TIMEOUT,
            timeout.min(u32::MAX as i64) as u32,
        ));
    }

    if let Some(qlimit) = quota_limit {
        let rem_bytes = (qlimit - total_bytes_used).max(1) as u64;
        let low = (rem_bytes & 0xFFFF_FFFF) as u32;
        let high = (rem_bytes >> 32) as u32;
        reply_attrs.push(RadiusAttr::vsa_u32(VENDOR_MIKROTIK, MIKROTIK_TOTAL_LIMIT, low));
        reply_attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MIKROTIK,
            MIKROTIK_TOTAL_LIMIT_GIGAWORDS,
            high,
        ));
    }

    if let Some(dl_limit) = download_limit {
        let rem_dl = (dl_limit - total_dl_used).max(1) as u64;
        let low = (rem_dl & 0xFFFF_FFFF) as u32;
        let high = (rem_dl >> 32) as u32;
        reply_attrs.push(RadiusAttr::vsa_u32(VENDOR_MIKROTIK, MIKROTIK_XMIT_LIMIT, low));
        reply_attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MIKROTIK,
            MIKROTIK_XMIT_LIMIT_GIGAWORDS,
            high,
        ));
    }

    if let Some(ul_limit) = upload_limit {
        let rem_ul = (ul_limit - total_ul_used).max(1) as u64;
        let low = (rem_ul & 0xFFFF_FFFF) as u32;
        let high = (rem_ul >> 32) as u32;
        reply_attrs.push(RadiusAttr::vsa_u32(VENDOR_MIKROTIK, MIKROTIK_RECV_LIMIT, low));
        reply_attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MIKROTIK,
            MIKROTIK_RECV_LIMIT_GIGAWORDS,
            high,
        ));
    }

    let interim_interval = voucher.effective_interim_interval(cfg.acct_interim_interval);
    if interim_interval > 0 {
        reply_attrs.push(RadiusAttr::u32_val(
            ATTR_ACCT_INTERIM_INTERVAL,
            interim_interval.min(u32::MAX as i64) as u32,
        ));
    }

    if let Some(ip) = voucher
        .framed_ip_address
        .as_deref()
        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
    {
        reply_attrs.push(RadiusAttr::ipv4(ATTR_FRAMED_IP_ADDRESS, ip));
    }
    if let Some(pool) = voucher.effective_framed_pool() {
        reply_attrs.push(RadiusAttr::string(ATTR_FRAMED_POOL, pool));
    }

    if let Some(ms2) = mschapv2_ok {
        reply_attrs.push(RadiusAttr::vsa_bytes(
            VENDOR_MICROSOFT,
            MS_CHAP2_SUCCESS,
            &ms2.success_attr,
        ));
        reply_attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MICROSOFT,
            MS_MPPE_ENCRYPTION_POLICY,
            1,
        ));
        reply_attrs.push(RadiusAttr::vsa_u32(
            VENDOR_MICROSOFT,
            MS_MPPE_ENCRYPTION_TYPES,
            6,
        ));
        reply_attrs.push(RadiusAttr::vsa_bytes(
            VENDOR_MICROSOFT,
            MS_MPPE_SEND_KEY,
            &ms2.mppe_send_key_attr,
        ));
        reply_attrs.push(RadiusAttr::vsa_bytes(
            VENDOR_MICROSOFT,
            MS_MPPE_RECV_KEY,
            &ms2.mppe_recv_key_attr,
        ));
    }

    let effective_rate_limit = voucher
        .profile
        .custom_rate_limit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let down = voucher.profile.rate_down_kbps;
            let up = voucher.profile.rate_up_kbps;
            if down > 0 || up > 0 {
                // RouterOS Hotspot Mikrotik-Rate-Limit syntax is <rx-rate>/<tx-rate> (rx = client upload, tx = client download)
                let rx = if up > 0 { format!("{up}k") } else { "0".to_string() };
                let tx = if down > 0 { format!("{down}k") } else { "0".to_string() };
                Some(format!("{rx}/{tx}"))
            } else {
                None
            }
        });
    if let Some(ref rl) = effective_rate_limit {
        reply_attrs.push(RadiusAttr::vsa_string(
            VENDOR_MIKROTIK,
            MIKROTIK_RATE_LIMIT,
            rl,
        ));
    }

    if let Some(ref al) = voucher.profile.address_list {
        let trimmed = al.trim();
        if !trimmed.is_empty() {
            reply_attrs.push(RadiusAttr::vsa_string(
                VENDOR_MIKROTIK,
                MIKROTIK_ADDRESS_LIST,
                trimmed,
            ));
        }
    }

    let encoded = RadiusPacket::encode_response(
        CODE_ACCESS_ACCEPT,
        pkt.identifier,
        &pkt.authenticator,
        &reply_attrs,
        &nas.secret,
        include_msg_auth,
    );
    let _ = sock.send_to(&encoded, peer).await;

    if let Some(ref key) = bf_key {
        state.clear_auth_failures(key);
    }
    state.record_auth_log(
        voucher.username,
        nas.ip_address,
        calling_station_id,
        "accept",
        None,
        now,
    );
}

fn compute_effective_expires_at(voucher: &VoucherLookupRow, profile: &Profile, now: i64) -> Option<i64> {
    if let Some(exp) = voucher.expires_at {
        return Some(exp);
    }
    if profile.validity_sec <= 0 {
        return None;
    }
    match profile.validity_mode.as_str() {
        "created" => Some(voucher.created_at.saturating_add(profile.validity_sec)),
        "fixed_date" => voucher.expires_at,
        _ => Some(now.saturating_add(profile.validity_sec)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_reject(
    state: &AppState,
    sock: &UdpSocket,
    peer: SocketAddr,
    pkt: &RadiusPacket,
    nas: &NasClient,
    include_msg_auth: bool,
    username: &str,
    calling_station_id: &Option<String>,
    reason_code: &str,
    reply_msg_ar: &str,
    now: i64,
) {
    let attrs = vec![RadiusAttr::string(ATTR_REPLY_MESSAGE, reply_msg_ar)];
    let encoded = RadiusPacket::encode_response(
        CODE_ACCESS_REJECT,
        pkt.identifier,
        &pkt.authenticator,
        &attrs,
        &nas.secret,
        include_msg_auth,
    );
    let _ = sock.send_to(&encoded, peer).await;

    state.record_auth_log(
        username.to_string(),
        nas.ip_address.clone(),
        calling_station_id.clone(),
        "reject",
        Some(reason_code.to_string()),
        now,
    );
}
