use crate::config::AppConfig;
use crate::db::{BootData, DbHandle, DbWriteCmd};
use crate::models::{
    ActiveSession, AuthLogFlushItem, BruteForceBanItem, NasClient, Profile, Sector, SystemSettings,
};
use dashmap::DashMap;
use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct BruteForceEntry {
    pub failures: u32,
    pub window_start: i64,
    pub blocked_until: i64,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct AuthLogDedupKey {
    pub username: String,
    pub nas_ip: String,
    pub calling_station_id: Option<String>,
    pub result: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthLogDedupEntry {
    pub hit_count: i64,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// Shared hot in-memory state protecting flash storage and ensuring <1ms RADIUS responses.
pub struct AppState {
    pub config: AppConfig,
    pub db: DbHandle,
    pub session_secret: [u8; 32],

    pub nas_by_ip: DashMap<String, NasClient>,
    pub nas_by_id: DashMap<i64, NasClient>,
    pub profiles_by_id: DashMap<i64, Profile>,
    pub sectors: RwLock<Vec<Sector>>,
    pub settings: RwLock<SystemSettings>,

    /// Live active sessions keyed by `(acct_session_id, nas_id)`.
    pub active_sessions: DashMap<(String, i64), ActiveSession>,
    /// O(1) secondary index: `voucher_id -> Vec<(acct_session_id, nas_id)>`.
    pub voucher_sessions: DashMap<i64, Vec<(String, i64)>>,

    /// Per-username atomic lock preventing double concurrent logins.
    pub user_locks: DashMap<String, Arc<Mutex<()>>>,

    /// In-memory brute-force tracking.
    pub brute_force: DashMap<String, BruteForceEntry>,

    /// 60-second auth log deduplication buffer in RAM.
    pub auth_log_dedup: DashMap<AuthLogDedupKey, AuthLogDedupEntry>,

    /// Short-lived in-memory cache of recently stopped sessions `(acct_session_id, nas_id) -> stopped_at`.
    pub recently_stopped: DashMap<(String, i64), i64>,

    /// Previous active-session counts per NAS router for mass-outage transition detection.
    pub prev_nas_sessions: DashMap<i64, usize>,

    /// Throttled last_seen_at write tracker for auto-discovered / active sectors.
    pub sector_last_touch: DashMap<i64, i64>,

    /// Serializes auto-discovery inserts for unknown NAS-Port-Id sectors.
    sector_discover_lock: Mutex<()>,
}

impl AppState {
    pub fn new(config: AppConfig, db: DbHandle, session_secret: [u8; 32], boot: BootData) -> Arc<Self> {
        let state = Arc::new(Self {
            config,
            db,
            session_secret,
            nas_by_ip: DashMap::new(),
            nas_by_id: DashMap::new(),
            profiles_by_id: DashMap::new(),
            sectors: RwLock::new(boot.sectors),
            settings: RwLock::new(boot.settings),
            active_sessions: DashMap::new(),
            voucher_sessions: DashMap::new(),
            user_locks: DashMap::new(),
            brute_force: DashMap::new(),
            auth_log_dedup: DashMap::new(),
            recently_stopped: DashMap::new(),
            prev_nas_sessions: DashMap::new(),
            sector_last_touch: DashMap::new(),
            sector_discover_lock: Mutex::new(()),
        });

        for nas in boot.nas_clients {
            state.nas_by_ip.insert(nas.ip_address.clone(), nas.clone());
            state.nas_by_id.insert(nas.id, nas);
        }
        for prof in boot.profiles {
            state.profiles_by_id.insert(prof.id, prof);
        }
        for sess in boot.active_sessions {
            state.upsert_active_session(sess);
        }
        state
    }

    pub fn settings_snapshot(&self) -> SystemSettings {
        self.settings.read().unwrap().clone()
    }

    pub fn get_user_lock(&self, key: &str) -> Arc<Mutex<()>> {
        if let Some(entry) = self.user_locks.get(key) {
            return Arc::clone(entry.value());
        }
        let new_lock = Arc::new(Mutex::new(()));
        let entry = self
            .user_locks
            .entry(key.to_string())
            .or_insert_with(|| Arc::clone(&new_lock));
        Arc::clone(entry.value())
    }

    /// Insert or update an active session and maintain the O(1) `voucher_sessions` index.
    pub fn upsert_active_session(&self, session: ActiveSession) {
        let key = (session.acct_session_id.clone(), session.nas_id);
        let voucher_id = session.voucher_id;
        self.active_sessions.insert(key.clone(), session);
        let mut entry = self.voucher_sessions.entry(voucher_id).or_default();
        if !entry.contains(&key) {
            entry.push(key);
        }
    }

    /// Remove an active session from both maps atomically.
    pub fn remove_active_session(&self, acct_session_id: &str, nas_id: i64) -> Option<ActiveSession> {
        let key = (acct_session_id.to_string(), nas_id);
        let removed = self.active_sessions.remove(&key).map(|(_, s)| s);
        if let Some(ref sess) = removed {
            let mut should_remove_key = false;
            if let Some(mut list) = self.voucher_sessions.get_mut(&sess.voucher_id) {
                list.retain(|k| k != &key);
                if list.is_empty() {
                    should_remove_key = true;
                }
            }
            if should_remove_key {
                self.voucher_sessions.remove_if(&sess.voucher_id, |_, v| v.is_empty());
            }
        }
        removed
    }

    /// Remove and return all active sessions belonging to a specific NAS (for Accounting-On/Off).
    pub fn remove_nas_sessions(&self, nas_id: i64) -> Vec<ActiveSession> {
        let keys: Vec<(String, i64)> = self
            .active_sessions
            .iter()
            .filter(|e| e.key().1 == nas_id)
            .map(|e| e.key().clone())
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for (sid, nid) in keys {
            if let Some(s) = self.remove_active_session(&sid, nid) {
                removed.push(s);
            }
        }
        removed
    }

    /// Remove and return all active sessions belonging to a specific voucher (e.g. on counter reset or promotion).
    pub fn remove_voucher_sessions(&self, voucher_id: i64) -> Vec<ActiveSession> {
        let Some((_, keys)) = self.voucher_sessions.remove(&voucher_id) else {
            return Vec::new();
        };
        let mut removed = Vec::with_capacity(keys.len());
        for (sid, nid) in keys {
            if let Some(s) = self.active_sessions.remove(&(sid, nid)).map(|(_, v)| v) {
                removed.push(s);
            }
        }
        removed
    }

    /// Retrieve all live sessions for a voucher in O(1) via secondary index.
    pub fn get_voucher_live_sessions(&self, voucher_id: i64) -> Vec<ActiveSession> {
        let Some(keys) = self.voucher_sessions.get(&voucher_id) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(keys.len());
        for key in keys.iter() {
            if let Some(sess) = self.active_sessions.get(key) {
                out.push(sess.value().clone());
            }
        }
        out
    }

    pub fn is_brute_force_blocked(&self, key: &str, now: i64) -> bool {
        let cfg = self.settings_snapshot();
        if !cfg.brute_force_enabled {
            return false;
        }
        if let Some(entry) = self.brute_force.get(key) {
            return entry.blocked_until > now;
        }
        false
    }

    pub fn record_auth_failure(&self, key: &str, now: i64) {
        let cfg = self.settings_snapshot();
        if !cfg.brute_force_enabled {
            return;
        }
        let mut entry = self.brute_force.entry(key.to_string()).or_insert(BruteForceEntry {
            failures: 0,
            window_start: now,
            blocked_until: 0,
        });
        if now - entry.window_start > cfg.brute_force_window_sec {
            entry.failures = 1;
            entry.window_start = now;
            entry.blocked_until = 0;
        } else {
            entry.failures = entry.failures.saturating_add(1);
            if entry.failures >= cfg.brute_force_max_attempts {
                entry.blocked_until = now + cfg.brute_force_block_sec;
            }
        }
    }

    pub fn clear_auth_failures(&self, key: &str) {
        self.brute_force.remove(key);
    }

    pub fn list_brute_force_bans(&self, now: i64) -> Vec<BruteForceBanItem> {
        let mut items: Vec<BruteForceBanItem> = self
            .brute_force
            .iter()
            .filter(|e| e.value().blocked_until > now)
            .map(|e| BruteForceBanItem {
                mac_key: e.key().clone(),
                calling_station_id: e.key().clone(),
                attempts: e.value().failures,
                blocked_until: e.value().blocked_until,
                remaining_sec: (e.value().blocked_until - now).max(0),
            })
            .collect();
        items.sort_by(|a, b| b.remaining_sec.cmp(&a.remaining_sec));
        items
    }

    pub fn unban_brute_force_mac(&self, mac: &str) -> bool {
        let trimmed = mac.trim();
        if trimmed.is_empty() {
            return false;
        }
        let norm = trimmed.to_ascii_uppercase();
        if self.brute_force.remove(&norm).is_some() || self.brute_force.remove(trimmed).is_some() {
            return true;
        }
        let matched: Option<String> = self
            .brute_force
            .iter()
            .find(|e| e.key().eq_ignore_ascii_case(trimmed))
            .map(|e| e.key().clone());
        if let Some(k) = matched {
            self.brute_force.remove(&k).is_some()
        } else {
            false
        }
    }

    /// Record auth result in 60s dedup buffer to prevent auth_logs bloat on NAS retries.
    pub fn record_auth_log(
        &self,
        username: String,
        nas_ip: String,
        calling_station_id: Option<String>,
        result: &str,
        reason: Option<String>,
        now: i64,
    ) {
        let key = AuthLogDedupKey {
            username,
            nas_ip,
            calling_station_id,
            result: result.to_string(),
            reason,
        };
        let mut entry = self.auth_log_dedup.entry(key).or_insert(AuthLogDedupEntry {
            hit_count: 0,
            first_seen: now,
            last_seen: now,
        });
        entry.hit_count += 1;
        entry.last_seen = now;
    }

    /// Drain auth log entries ready to flush (older than `min_age_sec`, or 0 for full shutdown flush).
    pub fn drain_auth_logs(&self, now: i64, min_age_sec: i64) -> Vec<AuthLogFlushItem> {
        let keys: Vec<AuthLogDedupKey> = self
            .auth_log_dedup
            .iter()
            .filter(|e| now - e.value().first_seen >= min_age_sec)
            .map(|e| e.key().clone())
            .collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some((key, val)) = self.auth_log_dedup.remove(&k) {
                out.push(AuthLogFlushItem {
                    username: key.username,
                    nas_ip: key.nas_ip,
                    calling_station_id: key.calling_station_id,
                    result: key.result,
                    reason: key.reason,
                    hit_count: val.hit_count,
                    created_at: val.last_seen,
                });
            }
        }
        out
    }

    /// Match optional sector from RADIUS attributes only (no RouterOS API, no phone MAC dependency).
    pub fn resolve_sector_id(
        &self,
        nas_id: i64,
        called_station: Option<&str>,
        nas_port_id: Option<&str>,
        framed_ip: Option<&str>,
    ) -> Option<i64> {
        if !self.settings_snapshot().sector_tracking_enabled {
            return None;
        }
        let sectors = self.sectors.read().unwrap();
        let parsed_ip = framed_ip.and_then(|s| s.parse::<IpAddr>().ok());
        for sec in sectors.iter() {
            if let Some(target_nas) = sec.nas_id {
                if target_nas != nas_id {
                    continue;
                }
            }
            match sec.match_type.as_str() {
                "called_station" => {
                    if let Some(cs) = called_station {
                        if cs.eq_ignore_ascii_case(sec.match_value.trim()) {
                            return Some(sec.id);
                        }
                    }
                }
                "nas_port" | "nas_port_id" => {
                    if let Some(np) = nas_port_id {
                        if np.trim().eq_ignore_ascii_case(sec.match_value.trim()) {
                            return Some(sec.id);
                        }
                    }
                }
                "ip_cidr" => {
                    if let (Some(ip), Ok(net)) = (parsed_ip, sec.match_value.trim().parse::<IpNet>()) {
                        if net.contains(&ip) {
                            return Some(sec.id);
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn touch_sector_seen(&self, sector_id: i64, now: i64) {
        let should_write = self
            .sector_last_touch
            .get(&sector_id)
            .map(|ts| now - *ts >= 60)
            .unwrap_or(true);
        if should_write {
            self.sector_last_touch.insert(sector_id, now);
            self.db.touch_sector_last_seen(sector_id, now);
        }
    }

    pub async fn resolve_or_discover_sector(
        &self,
        nas_id: i64,
        called_station: Option<&str>,
        nas_port_id: Option<&str>,
        framed_ip: Option<&str>,
        now: i64,
    ) -> Option<i64> {
        if !self.settings_snapshot().sector_tracking_enabled {
            return None;
        }
        if let Some(sid) = self.resolve_sector_id(nas_id, called_station, nas_port_id, framed_ip) {
            self.touch_sector_seen(sid, now);
            return Some(sid);
        }
        let port_val = nas_port_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 120)?;

        let _guard = self.sector_discover_lock.lock().await;
        // Double-check after lock acquisition to avoid duplicate writes
        if let Some(sid) = self.resolve_sector_id(nas_id, called_station, nas_port_id, framed_ip) {
            self.touch_sector_seen(sid, now);
            return Some(sid);
        }

        let port_str = port_val.to_string();
        match self
            .db
            .send_write(|reply| DbWriteCmd::EnsureAutoSector {
                match_value: port_str,
                now,
                reply,
            })
            .await
        {
            Ok((sid, refreshed_sectors)) => {
                *self.sectors.write().unwrap() = refreshed_sectors;
                self.sector_last_touch.insert(sid, now);
                Some(sid)
            }
            Err(_) => None,
        }
    }

    /// Periodic RAM housekeeping for unheld locks, expired brute-force windows, and stopped cache.
    pub fn housekeep(&self, now: i64) {
        let win = self.settings_snapshot().brute_force_window_sec.max(600);
        self.user_locks.retain(|_, v| Arc::strong_count(v) > 1);
        self.brute_force
            .retain(|_, v| v.blocked_until > now || now - v.window_start <= win);
        self.recently_stopped.retain(|_, ts| now - *ts <= 900);
        self.sector_last_touch.retain(|_, ts| now - *ts <= 3600);
    }
}
