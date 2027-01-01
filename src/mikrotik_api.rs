//! Pure-Rust MikroTik RouterOS TCP API (port 8728) client & Zero Lock-in `.rsc` reverse exporter.
//! Supports RouterOS v6.43+ modern login AND legacy pre-6.43 challenge login over raw Tokio TCP
//! with zero external HTTP/TLS/reqwest bloat (ARMv7 musl ready).

use crate::importer::um_v6::{parse_ros_end_time_in_tz, ParsedImportBundle};
use crate::importer::um_v6_sqldb::ParsedSqldbBundle;
use crate::importer::{
    infer_voucher_status, parse_ros_bytes, parse_ros_duration_sec, ImportedProfileSpec,
    ImportedVoucherRecord,
};
use crate::models::{
    ExportVoucherSpec, NasClient, PrintVoucherCard, Profile, ProfileUmExtras, VoucherUmExtras,
};
use anyhow::{anyhow, bail, Context, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReverseExportTarget {
    UmV6,
    UmV7,
    Hotspot,
}

impl ReverseExportTarget {
    pub fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "um_v6" | "um6" | "v6" => Ok(Self::UmV6),
            "um_v7" | "um7" | "v7" => Ok(Self::UmV7),
            "hotspot" | "hs" => Ok(Self::Hotspot),
            other => bail!("هدف التصدير العكسي غير مدعوم: {other} (استخدم um_v6 أو um_v7 أو hotspot)"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UmV6 => "um_v6",
            Self::UmV7 => "um_v7",
            Self::Hotspot => "hotspot",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RouterOsSystemInfo {
    pub is_v7: bool,
    pub version: String,
    pub board_name: String,
    pub architecture_name: String,
    pub identity: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReversePushReport {
    pub target: String,
    pub profiles_pushed: usize,
    pub limitations_created: usize,
    pub vouchers_pushed: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HotspotCardCreateSpec {
    pub username: String,
    pub password: Option<String>,
    pub profile: String,
    pub limit_uptime_sec: i64,
    pub limit_bytes_total: i64,
    pub comment: Option<String>,
}

/// Asynchronous client speaking the binary RouterOS API protocol over TCP (default port 8728).
pub struct RouterOsApiClient {
    stream: TcpStream,
}

impl RouterOsApiClient {
    pub async fn connect_and_login(
        host: &str,
        port: u16,
        username: &str,
        password: &str,
    ) -> Result<Self> {
        let addr = format!("{}:{port}", host.trim());
        let stream = timeout(Duration::from_secs(12), TcpStream::connect(&addr))
            .await
            .with_context(|| format!("انتهت مهلة الاتصال بالراوتر {addr}"))?
            .with_context(|| format!("فشل الاتصال بمنفذ RouterOS API ({addr})"))?;
        let mut client = Self { stream };
        client.login(username.trim(), password).await?;
        Ok(client)
    }

    async fn write_word(&mut self, word: &[u8]) -> Result<()> {
        let len = word.len();
        let mut len_buf = [0u8; 5];
        let n = if len < 0x80 {
            len_buf[0] = len as u8;
            1
        } else if len < 0x4000 {
            let v = (len as u16) | 0x8000;
            len_buf[0..2].copy_from_slice(&v.to_be_bytes());
            2
        } else if len < 0x200000 {
            let v = (len as u32) | 0x00C0_0000;
            let b = v.to_be_bytes();
            len_buf[0..3].copy_from_slice(&b[1..4]);
            3
        } else if len < 0x10000000 {
            let v = (len as u32) | 0xE000_0000;
            len_buf[0..4].copy_from_slice(&v.to_be_bytes());
            4
        } else {
            len_buf[0] = 0xF0;
            len_buf[1..5].copy_from_slice(&(len as u32).to_be_bytes());
            5
        };
        self.stream.write_all(&len_buf[..n]).await?;
        if !word.is_empty() {
            self.stream.write_all(word).await?;
        }
        Ok(())
    }

    async fn write_sentence(&mut self, words: &[&str]) -> Result<()> {
        for w in words {
            self.write_word(w.as_bytes()).await?;
        }
        self.write_word(b"").await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_word(&mut self) -> Result<Vec<u8>> {
        let b0 = timeout(Duration::from_secs(45), self.stream.read_u8())
            .await
            .context("انتهت مهلة القراءة من RouterOS API")??;
        let len: usize = if b0 & 0x80 == 0 {
            b0 as usize
        } else if b0 & 0xC0 == 0x80 {
            let b1 = self.stream.read_u8().await?;
            (((b0 & 0x3F) as usize) << 8) | (b1 as usize)
        } else if b0 & 0xE0 == 0xC0 {
            let mut rest = [0u8; 2];
            self.stream.read_exact(&mut rest).await?;
            (((b0 & 0x1F) as usize) << 16) | ((rest[0] as usize) << 8) | (rest[1] as usize)
        } else if b0 & 0xF0 == 0xE0 {
            let mut rest = [0u8; 3];
            self.stream.read_exact(&mut rest).await?;
            (((b0 & 0x0F) as usize) << 24)
                | ((rest[0] as usize) << 16)
                | ((rest[1] as usize) << 8)
                | (rest[2] as usize)
        } else if b0 == 0xF0 {
            let mut rest = [0u8; 4];
            self.stream.read_exact(&mut rest).await?;
            u32::from_be_bytes(rest) as usize
        } else {
            bail!("بايت طول غير صالح من RouterOS API: 0x{b0:02x}");
        };

        if len == 0 {
            return Ok(Vec::new());
        }
        if len > 16 * 1024 * 1024 {
            bail!("طول كلمة مبالغ فيه من RouterOS API: {len}");
        }
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;
        Ok(buf)
    }

    async fn read_sentence(&mut self) -> Result<(String, HashMap<String, String>)> {
        let mut tag = String::new();
        let mut attrs = HashMap::new();
        loop {
            let word = self.read_word().await?;
            if word.is_empty() {
                break;
            }
            let s = String::from_utf8_lossy(&word).into_owned();
            if tag.is_empty() && s.starts_with('!') {
                tag = s;
            } else if let Some(rest) = s.strip_prefix('=') {
                if let Some((k, v)) = rest.split_once('=') {
                    attrs.insert(k.to_string(), v.to_string());
                } else {
                    attrs.insert(rest.to_string(), String::new());
                }
            }
        }
        Ok((tag, attrs))
    }

    pub async fn command(&mut self, words: &[&str]) -> Result<Vec<HashMap<String, String>>> {
        self.write_sentence(words).await?;
        let mut rows = Vec::new();
        let mut last_trap: Option<String> = None;
        loop {
            let (tag, attrs) = self.read_sentence().await?;
            match tag.as_str() {
                "!re" => rows.push(attrs),
                "!trap" | "!fatal" => {
                    let msg = attrs
                        .get("message")
                        .cloned()
                        .unwrap_or_else(|| "RouterOS API error".to_string());
                    last_trap = Some(msg.clone());
                    if tag == "!fatal" {
                        bail!("RouterOS fatal: {msg}");
                    }
                }
                "!done" => {
                    if let Some(err) = last_trap {
                        bail!("{err}");
                    }
                    break;
                }
                "" => break,
                _ => {}
            }
        }
        Ok(rows)
    }

    async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        let name_arg = format!("=name={username}");
        let pw_arg = format!("=password={password}");
        self.write_sentence(&["/login", &name_arg, &pw_arg]).await?;
        let (tag, attrs) = self.read_sentence().await?;
        if tag == "!trap" || tag == "!fatal" {
            let msg = attrs
                .get("message")
                .cloned()
                .unwrap_or_else(|| "فشل تسجيل الدخول في RouterOS API".to_string());
            bail!("{msg}");
        }
        // Handle legacy pre-6.43 challenge login
        if let Some(challenge_hex) = attrs.get("ret") {
            let challenge = hex_decode_bytes(challenge_hex)?;
            let mut md5 = Md5::new();
            md5.update([0u8]);
            md5.update(password.as_bytes());
            md5.update(&challenge);
            let digest = md5.finalize();
            let resp_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            let resp_arg = format!("=response=00{resp_hex}");
            self.write_sentence(&["/login", &name_arg, &resp_arg]).await?;
            let (tag2, attrs2) = self.read_sentence().await?;
            if tag2 == "!trap" || tag2 == "!fatal" {
                let msg = attrs2
                    .get("message")
                    .cloned()
                    .unwrap_or_else(|| "بيانات الدخول إلى الراوتر غير صحيحة".to_string());
                bail!("{msg}");
            }
        }
        Ok(())
    }

    pub async fn detect_system(&mut self) -> Result<RouterOsSystemInfo> {
        let res_rows = self.command(&["/system/resource/print"]).await?;
        let r = res_rows
            .first()
            .ok_or_else(|| anyhow!("لم يُرجع الراوتر معلومات النظام"))?;
        let version = r.get("version").cloned().unwrap_or_default();
        let board_name = r.get("board-name").cloned().unwrap_or_default();
        let architecture_name = r.get("architecture-name").cloned().unwrap_or_default();
        let is_v7 = version.trim_start().starts_with("7.");

        let id_rows = self.command(&["/system/identity/print"]).await.unwrap_or_default();
        let identity = id_rows
            .first()
            .and_then(|x| x.get("name"))
            .cloned()
            .unwrap_or_else(|| board_name.clone());

        Ok(RouterOsSystemInfo {
            is_v7,
            version,
            board_name,
            architecture_name,
            identity,
        })
    }

    /// Pull User Manager v6 profiles, limitations & users directly via API.
    pub async fn pull_um_v6(&mut self, default_profile: &str, tz_name: &str, now: i64) -> Result<ParsedSqldbBundle> {
        let lim_primary = self
            .command(&["/tool/user-manager/profile/limitation/print"])
            .await
            .unwrap_or_default();
        let lim_rows = if lim_primary.is_empty() {
            self.command(&["/tool/user-manager/limitation/print"])
                .await
                .unwrap_or_default()
        } else {
            lim_primary
        };
        let plim_rows = self
            .command(&["/tool/user-manager/profile/profile-limitation/print"])
            .await
            .unwrap_or_default();
        let prof_rows = self
            .command(&["/tool/user-manager/profile/print"])
            .await
            .context("فشل جلب باقات User Manager v6")?;
        let user_rows = self
            .command(&["/tool/user-manager/user/print"])
            .await
            .context("فشل جلب كروت User Manager v6")?;

        let mut limits: HashMap<String, &HashMap<String, String>> = HashMap::new();
        for l in &lim_rows {
            if let Some(name) = l.get("name") {
                limits.insert(name.clone(), l);
            }
        }

        let mut prof_links: HashMap<String, Vec<&HashMap<String, String>>> = HashMap::new();
        for pl in &plim_rows {
            if let Some(pname) = pl.get("profile") {
                prof_links.entry(pname.clone()).or_default().push(pl);
            }
        }

        let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
        let mut profile_extras: HashMap<String, ProfileUmExtras> = HashMap::new();
        for p in &prof_rows {
            let Some(name) = p.get("name").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let price = p
                .get("price")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(0.0);
            let validity_sec = p.get("validity").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let shared_users = p
                .get("override-shared-users")
                .or_else(|| p.get("shared-users"))
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);

            let mut up_lim = 0i64;
            let mut tr_lim = 0i64;
            let mut dl_lim = 0i64;
            let mut ul_lim = 0i64;
            let mut group_name = None;
            let mut rate_limit = None;
            let mut framed_pool = None;
            let mut addr_list = None;

            if let Some(links) = prof_links.get(name) {
                for lk in links {
                    if let Some(lname) = lk.get("limitation") {
                        if let Some(lim) = limits.get(lname) {
                            up_lim = up_lim.max(lim.get("uptime-limit").map(|s| parse_ros_duration_sec(s)).unwrap_or(0));
                            tr_lim = tr_lim.max(lim.get("transfer-limit").map(|s| parse_ros_bytes(s)).unwrap_or(0));
                            dl_lim = dl_lim.max(lim.get("download-limit").map(|s| parse_ros_bytes(s)).unwrap_or(0));
                            ul_lim = ul_lim.max(lim.get("upload-limit").map(|s| parse_ros_bytes(s)).unwrap_or(0));
                            if group_name.is_none() {
                                group_name = lim.get("group-name").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                            }
                            if rate_limit.is_none() {
                                let rx = lim.get("rate-limit-rx").map(|s| s.trim()).unwrap_or("");
                                let tx = lim.get("rate-limit-tx").map(|s| s.trim()).unwrap_or("");
                                if !rx.is_empty() || !tx.is_empty() {
                                    rate_limit = Some(format!("{}/{}", if rx.is_empty() { "0" } else { rx }, if tx.is_empty() { "0" } else { tx }));
                                }
                            }
                            if framed_pool.is_none() {
                                framed_pool = lim.get("ip-pool").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                            }
                            if addr_list.is_none() {
                                addr_list = lim.get("address-list").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                            }
                        }
                    }
                }
            }

            let spec = ImportedProfileSpec {
                name: name.to_string(),
                mikrotik_group: group_name.unwrap_or_else(|| name.to_string()),
                price,
                validity_sec,
                uptime_limit_sec: up_lim,
                quota_limit_bytes: tr_lim,
                shared_users,
            };
            profiles_map.insert(name.to_string(), spec);
            profile_extras.insert(
                name.to_lowercase(),
                ProfileUmExtras {
                    download_limit_bytes: dl_lim,
                    upload_limit_bytes: ul_lim,
                    rate_limit,
                    framed_pool,
                    address_list: addr_list,
                    time_window_enabled: false,
                    allowed_hours_json: None,
                },
            );
        }

        let mut vouchers = Vec::new();
        let mut voucher_extras: HashMap<String, VoucherUmExtras> = HashMap::new();
        let mut retired_codes = Vec::new();
        for u in &user_rows {
            let Some(username) = u
                .get("username")
                .or_else(|| u.get("name"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let password = u.get("password").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let raw_profile = u
                .get("actual-profile")
                .or_else(|| u.get("profile"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let uptime_used_sec = u.get("uptime-used").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let bytes_out = u.get("download-used").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let bytes_in = u.get("upload-used").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let disabled = u.get("disabled").map(|s| matches!(s.as_str(), "true" | "yes" | "1")).unwrap_or(false);
            let locked_mac = u.get("caller-id").map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
            let expires_at = u.get("end-time").and_then(|s| parse_ros_end_time_in_tz(s, tz_name));
            let has_last_seen = u
                .get("last-seen")
                .map(|s| {
                    let t = s.trim();
                    !t.is_empty() && t != "never"
                })
                .unwrap_or(false);
            let comment = u.get("comment").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

            // In RouterOS v6, expired vouchers clear `actual-profile`. Retire them cleanly into `retired_voucher_codes`
            // without polluting profiles with a phantom `UM-Imported` profile.
            let expired_or_used = disabled
                || uptime_used_sec > 0
                || bytes_in > 0
                || bytes_out > 0
                || has_last_seen
                || expires_at.map(|e| e > 0 && now >= e).unwrap_or(false);
            let profile_known = raw_profile
                .as_ref()
                .map(|p| profiles_map.contains_key(p))
                .unwrap_or(false);
            if raw_profile.is_none() || (!profile_known && expired_or_used) {
                if expired_or_used || expires_at.is_none() {
                    retired_codes.push(username.to_string());
                    continue;
                }
            }

            let profile_name = raw_profile.unwrap_or_else(|| default_profile.to_string());
            profiles_map.entry(profile_name.clone()).or_insert_with(|| ImportedProfileSpec {
                name: profile_name.clone(),
                mikrotik_group: profile_name.clone(),
                price: 0.0,
                validity_sec: 0,
                uptime_limit_sec: 0,
                quota_limit_bytes: 0,
                shared_users: 1,
            });

            let prof_ref = profiles_map.get(&profile_name);
            let status = infer_voucher_status(
                disabled,
                uptime_used_sec,
                bytes_in.saturating_add(bytes_out),
                expires_at,
                prof_ref,
                now,
            );
            let prof_validity = prof_ref.map(|p| p.validity_sec).unwrap_or(0);
            let est_first_login_at = match expires_at {
                Some(exp) if prof_validity > 0 => {
                    let cand = exp.saturating_sub(prof_validity);
                    if cand > 0 && cand <= now {
                        Some(cand)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let last_ip = pick_valid_ip_attr(u, &["last-ip"]);
            let last_mac = pick_valid_mac_attr(u, &["last-mac", "mac-address"]);
            if est_first_login_at.is_some() || last_ip.is_some() || last_mac.is_some() {
                voucher_extras.insert(
                    username.to_lowercase(),
                    VoucherUmExtras {
                        download_limit_bytes: 0,
                        upload_limit_bytes: 0,
                        framed_ip_address: None,
                        framed_pool: None,
                        first_login_at: est_first_login_at,
                        last_login_at: None,
                        last_ip,
                        last_mac,
                    },
                );
            }
            vouchers.push(ImportedVoucherRecord {
                username: username.to_string(),
                password,
                profile_name,
                status,
                uptime_used_sec,
                bytes_in,
                bytes_out,
                locked_mac,
                expires_at,
                comment,
            });
        }

        if vouchers.is_empty() && retired_codes.is_empty() {
            bail!("لم يتم العثور على مستخدمين في User Manager v6 على هذا الراوتر");
        }

        Ok(ParsedSqldbBundle {
            bundle: ParsedImportBundle {
                detected_format: "um6_api".to_string(),
                profiles: profiles_map.into_values().collect(),
                vouchers,
                warnings: Vec::new(),
            },
            profile_extras,
            voucher_extras,
            sessions: Vec::new(),
            retired_codes,
        })
    }

    /// Pull User Manager v7 profiles, limitations, user-profiles & users directly via API.
    pub async fn pull_um_v7(&mut self, default_profile: &str, tz_name: &str, now: i64) -> Result<ParsedSqldbBundle> {
        let lim_rows = self
            .command(&["/user-manager/limitation/print"])
            .await
            .unwrap_or_default();
        let plim_rows = self
            .command(&["/user-manager/profile-limitation/print"])
            .await
            .unwrap_or_default();
        let prof_rows = self
            .command(&["/user-manager/profile/print"])
            .await
            .context("فشل جلب باقات User Manager v7")?;
        let up_rows = self
            .command(&["/user-manager/user-profile/print"])
            .await
            .unwrap_or_default();
        let user_rows = self
            .command(&["/user-manager/user/print"])
            .await
            .context("فشل جلب كروت User Manager v7")?;

        let mut limits: HashMap<String, &HashMap<String, String>> = HashMap::new();
        for l in &lim_rows {
            if let Some(n) = l.get("name") {
                limits.insert(n.clone(), l);
            }
        }
        let mut plinks: HashMap<String, Vec<String>> = HashMap::new();
        for pl in &plim_rows {
            if let (Some(p), Some(l)) = (pl.get("profile"), pl.get("limitation")) {
                plinks.entry(p.clone()).or_default().push(l.clone());
            }
        }

        let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
        let mut profile_extras: HashMap<String, ProfileUmExtras> = HashMap::new();
        for p in &prof_rows {
            let Some(name) = p.get("name").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let price = p.get("price").and_then(|s| s.trim().parse::<f64>().ok()).unwrap_or(0.0);
            let validity_sec = p.get("validity").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let mut up_lim = 0i64;
            let mut tr_lim = 0i64;
            let mut dl_lim = 0i64;
            let mut ul_lim = 0i64;
            let mut rate_limit = None;
            if let Some(l_names) = plinks.get(name) {
                for ln in l_names {
                    if let Some(lim) = limits.get(ln) {
                        up_lim = up_lim.max(lim.get("uptime-limit").map(|s| parse_ros_duration_sec(s)).unwrap_or(0));
                        tr_lim = tr_lim.max(lim.get("transfer-limit").map(|s| parse_ros_bytes(s)).unwrap_or(0));
                        dl_lim = dl_lim.max(lim.get("download-limit").map(|s| parse_ros_bytes(s)).unwrap_or(0));
                        ul_lim = ul_lim.max(lim.get("upload-limit").map(|s| parse_ros_bytes(s)).unwrap_or(0));
                        if rate_limit.is_none() {
                            let rx = lim.get("rate-limit-rx").map(|s| s.trim()).unwrap_or("");
                            let tx = lim.get("rate-limit-tx").map(|s| s.trim()).unwrap_or("");
                            if !rx.is_empty() || !tx.is_empty() {
                                rate_limit = Some(format!("{}/{}", if rx.is_empty() { "0" } else { rx }, if tx.is_empty() { "0" } else { tx }));
                            }
                        }
                    }
                }
            }
            let spec = ImportedProfileSpec {
                name: name.to_string(),
                mikrotik_group: name.to_string(),
                price,
                validity_sec,
                uptime_limit_sec: up_lim,
                quota_limit_bytes: tr_lim,
                shared_users: 1,
            };
            profiles_map.insert(name.to_string(), spec);
            profile_extras.insert(
                name.to_lowercase(),
                ProfileUmExtras {
                    download_limit_bytes: dl_lim,
                    upload_limit_bytes: ul_lim,
                    rate_limit,
                    framed_pool: None,
                    address_list: None,
                    time_window_enabled: false,
                    allowed_hours_json: None,
                },
            );
        }

        // Latest user-profile per user gives profile + state + end-time in UM v7
        let mut up_by_user: HashMap<String, (String, Option<String>, Option<i64>)> = HashMap::new();
        for up in &up_rows {
            if let Some(u) = up.get("user") {
                let pname = up.get("profile").cloned().unwrap_or_default();
                let state = up.get("state").cloned();
                let end_t = up.get("end-time").and_then(|s| parse_ros_end_time_in_tz(s, tz_name));
                up_by_user.insert(u.clone(), (pname, state, end_t));
            }
        }

        let mut vouchers = Vec::new();
        let mut voucher_extras: HashMap<String, VoucherUmExtras> = HashMap::new();
        for u in &user_rows {
            let Some(username) = u
                .get("name")
                .or_else(|| u.get("username"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let password = u.get("password").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let (up_pname, up_state, up_end) = up_by_user
                .get(username)
                .cloned()
                .unwrap_or_default();

            let profile_name = if !up_pname.trim().is_empty() {
                up_pname
            } else {
                u.get("group")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "default")
                    .unwrap_or_else(|| default_profile.to_string())
            };
            profiles_map.entry(profile_name.clone()).or_insert_with(|| ImportedProfileSpec {
                name: profile_name.clone(),
                mikrotik_group: profile_name.clone(),
                price: 0.0,
                validity_sec: 0,
                uptime_limit_sec: 0,
                quota_limit_bytes: 0,
                shared_users: 1,
            });
            let uptime_used_sec = u.get("total-uptime").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let bytes_out = u.get("total-download").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let bytes_in = u.get("total-upload").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let disabled = u.get("disabled").map(|s| matches!(s.as_str(), "true" | "yes" | "1")).unwrap_or(false);
            let locked_mac = u.get("caller-id").map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
            let last_ip = pick_valid_ip_attr(u, &["last-ip", "framed-ip"]);
            let last_mac = pick_valid_mac_attr(u, &["last-mac", "mac-address"]);
            if last_ip.is_some() || last_mac.is_some() {
                voucher_extras.insert(
                    username.to_lowercase(),
                    VoucherUmExtras {
                        last_ip,
                        last_mac,
                        ..Default::default()
                    },
                );
            }
            let comment = u.get("comment").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let status = if disabled {
                "disabled".to_string()
            } else if up_state.as_deref() == Some("used") {
                "expired_validity".to_string()
            } else {
                infer_voucher_status(
                    false,
                    uptime_used_sec,
                    bytes_in.saturating_add(bytes_out),
                    up_end,
                    profiles_map.get(&profile_name),
                    now,
                )
            };
            vouchers.push(ImportedVoucherRecord {
                username: username.to_string(),
                password,
                profile_name,
                status,
                uptime_used_sec,
                bytes_in,
                bytes_out,
                locked_mac,
                expires_at: up_end,
                comment,
            });
        }

        if vouchers.is_empty() {
            bail!("لم يتم العثور على مستخدمين في User Manager v7 على هذا الراوتر");
        }

        Ok(ParsedSqldbBundle {
            bundle: ParsedImportBundle {
                detected_format: "um7_api".to_string(),
                profiles: profiles_map.into_values().collect(),
                vouchers,
                warnings: Vec::new(),
            },
            profile_extras,
            voucher_extras,
            sessions: Vec::new(),
            retired_codes: Vec::new(),
        })
    }

    /// Pull local MikroTik Hotspot `/ip/hotspot/user` + profiles directly into RADIUS.
    pub async fn pull_hotspot(&mut self, default_profile: &str, now: i64) -> Result<ParsedSqldbBundle> {
        let prof_rows = self
            .command(&["/ip/hotspot/user/profile/print"])
            .await
            .unwrap_or_default();
        let user_rows = self
            .command(&["/ip/hotspot/user/print"])
            .await
            .context("فشل جلب كروت الهوتسبوت المحلية")?;

        let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
        let mut profile_extras: HashMap<String, ProfileUmExtras> = HashMap::new();
        for p in &prof_rows {
            let Some(name) = p.get("name").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let shared_users = p
                .get("shared-users")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let uptime_limit_sec = p.get("session-timeout").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let rate_limit = p.get("rate-limit").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let framed_pool = p.get("address-pool").map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s != "none");
            let address_list = p.get("address-list").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            profiles_map.insert(
                name.to_string(),
                ImportedProfileSpec {
                    name: name.to_string(),
                    mikrotik_group: name.to_string(),
                    price: 0.0,
                    validity_sec: 0,
                    uptime_limit_sec,
                    quota_limit_bytes: 0,
                    shared_users,
                },
            );
            profile_extras.insert(
                name.to_lowercase(),
                ProfileUmExtras {
                    download_limit_bytes: 0,
                    upload_limit_bytes: 0,
                    rate_limit,
                    framed_pool,
                    address_list,
                    time_window_enabled: false,
                    allowed_hours_json: None,
                },
            );
        }

        let mut vouchers = Vec::new();
        let mut voucher_extras: HashMap<String, VoucherUmExtras> = HashMap::new();
        for u in &user_rows {
            let Some(username) = u.get("name").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            if username == "default-trial" {
                continue;
            }
            let password = u.get("password").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let profile_name = u
                .get("profile")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(default_profile)
                .to_string();
            let lim_uptime = u.get("limit-uptime").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let lim_total = u.get("limit-bytes-total").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let lim_ul = u.get("limit-bytes-in").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let lim_dl = u.get("limit-bytes-out").map(|s| parse_ros_bytes(s)).unwrap_or(0);

            let spec = profiles_map.entry(profile_name.clone()).or_insert_with(|| ImportedProfileSpec {
                name: profile_name.clone(),
                mikrotik_group: profile_name.clone(),
                price: 0.0,
                validity_sec: 0,
                uptime_limit_sec: lim_uptime,
                quota_limit_bytes: lim_total,
                shared_users: 1,
            });
            let uptime_used_sec = u.get("uptime").map(|s| parse_ros_duration_sec(s)).unwrap_or(0);
            let bytes_in = u.get("bytes-in").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let bytes_out = u.get("bytes-out").map(|s| parse_ros_bytes(s)).unwrap_or(0);
            let disabled = u.get("disabled").map(|s| matches!(s.as_str(), "true" | "yes" | "1")).unwrap_or(false);
            let locked_mac = u.get("mac-address").map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
            let comment = u.get("comment").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

            let eff_up_lim = if lim_uptime > 0 { lim_uptime } else { spec.uptime_limit_sec };
            let eff_q_lim = if lim_total > 0 { lim_total } else { spec.quota_limit_bytes };
            let status = if disabled {
                "disabled".to_string()
            } else if eff_up_lim > 0 && uptime_used_sec >= eff_up_lim {
                "expired_uptime".to_string()
            } else if (eff_q_lim > 0 && bytes_in.saturating_add(bytes_out) >= eff_q_lim)
                || (lim_dl > 0 && bytes_out >= lim_dl)
                || (lim_ul > 0 && bytes_in >= lim_ul)
            {
                "expired_quota".to_string()
            } else if uptime_used_sec > 0 || bytes_in > 0 || bytes_out > 0 {
                "active".to_string()
            } else {
                "unused".to_string()
            };

            let last_ip = pick_valid_ip_attr(u, &["last-ip", "address"]);
            let last_mac = pick_valid_mac_attr(u, &["mac-address", "last-mac"]);
            if lim_dl > 0 || lim_ul > 0 || last_ip.is_some() || last_mac.is_some() {
                voucher_extras.insert(
                    username.to_lowercase(),
                    VoucherUmExtras {
                        download_limit_bytes: lim_dl,
                        upload_limit_bytes: lim_ul,
                        last_ip,
                        last_mac,
                        ..Default::default()
                    },
                );
            }

            let _ = now;
            vouchers.push(ImportedVoucherRecord {
                username: username.to_string(),
                password,
                profile_name,
                status,
                uptime_used_sec,
                bytes_in,
                bytes_out,
                locked_mac,
                expires_at: None,
                comment,
            });
        }

        if vouchers.is_empty() {
            bail!("لم يتم العثور على كروت في Hotspot Users على هذا الراوتر");
        }

        Ok(ParsedSqldbBundle {
            bundle: ParsedImportBundle {
                detected_format: "hotspot_api".to_string(),
                profiles: profiles_map.into_values().collect(),
                vouchers,
                warnings: Vec::new(),
            },
            profile_extras,
            voucher_extras,
            sessions: Vec::new(),
            retired_codes: Vec::new(),
        })
    }

    pub async fn list_hotspot_profiles(&mut self) -> Result<Vec<String>> {
        let rows = self.command(&["/ip/hotspot/user/profile/print"]).await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| r.get("name").map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect())
    }

    /// Create local Hotspot users directly on MikroTik via `/ip/hotspot/user/add`.
    pub async fn push_hotspot_users(
        &mut self,
        specs: &[HotspotCardCreateSpec],
    ) -> Result<(usize, Vec<String>)> {
        let mut created = 0usize;
        let mut errors = Vec::new();
        for s in specs {
            let mut args: Vec<String> = vec![
                "/ip/hotspot/user/add".to_string(),
                format!("=name={}", s.username),
                format!("=profile={}", s.profile),
            ];
            if let Some(ref pw) = s.password {
                args.push(format!("=password={pw}"));
            }
            if s.limit_uptime_sec > 0 {
                args.push(format!("=limit-uptime={}s", s.limit_uptime_sec));
            }
            if s.limit_bytes_total > 0 {
                args.push(format!("=limit-bytes-total={}", s.limit_bytes_total));
            }
            if let Some(ref c) = s.comment {
                args.push(format!("=comment={c}"));
            }
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            match self.command(&refs).await {
                Ok(_) => created += 1,
                Err(e) => errors.push(format!("{}: {e}", s.username)),
            }
        }
        Ok((created, errors))
    }

    /// Push reverse-exported profiles & vouchers directly into MikroTik UM v6, UM v7, or Hotspot.
    pub async fn push_reverse_export(
        &mut self,
        target: ReverseExportTarget,
        profiles: &[Profile],
        vouchers: &[ExportVoucherSpec],
        customer: &str,
    ) -> Result<ReversePushReport> {
        let mut prof_count = 0usize;
        let mut lim_count = 0usize;
        let mut voucher_count = 0usize;
        let mut errors = Vec::new();

        match target {
            ReverseExportTarget::Hotspot => {
                for p in profiles {
                    let g = if p.mikrotik_group.trim().is_empty() {
                        &p.name
                    } else {
                        &p.mikrotik_group
                    };
                    let mut args = vec![
                        "/ip/hotspot/user/profile/add".to_string(),
                        format!("=name={g}"),
                        format!("=shared-users={}", p.shared_users.max(1)),
                    ];
                    if p.uptime_limit_sec > 0 {
                        args.push(format!("=session-timeout={}s", p.uptime_limit_sec));
                    }
                    if let Some(rl) = profile_rate_limit_str(p) {
                        args.push(format!("=rate-limit={rl}"));
                    }
                    if let Some(ref pool) = p.framed_pool {
                        if !pool.trim().is_empty() {
                            args.push(format!("=address-pool={}", pool.trim()));
                        }
                    }
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    if self.command(&refs).await.is_ok() {
                        prof_count += 1;
                    }
                }
                for v in vouchers {
                    let mut args = vec![
                        "/ip/hotspot/user/add".to_string(),
                        format!("=name={}", v.username),
                        format!("=profile={}", v.mikrotik_group),
                    ];
                    if let Some(ref pw) = v.password {
                        args.push(format!("=password={pw}"));
                    }
                    if let Some(up) = v.remaining_uptime_sec {
                        if up > 0 {
                            args.push(format!("=limit-uptime={up}s"));
                        }
                    }
                    if let Some(tr) = v.remaining_transfer_bytes {
                        if tr > 0 {
                            args.push(format!("=limit-bytes-total={tr}"));
                        }
                    }
                    if let Some(dl) = v.remaining_download_bytes {
                        if dl > 0 {
                            args.push(format!("=limit-bytes-out={dl}"));
                        }
                    }
                    if let Some(ul) = v.remaining_upload_bytes {
                        if ul > 0 {
                            args.push(format!("=limit-bytes-in={ul}"));
                        }
                    }
                    if let Some(ref mac) = v.locked_mac {
                        args.push(format!("=mac-address={mac}"));
                    }
                    if let Some(ref note) = v.note {
                        args.push(format!("=comment={note}"));
                    }
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    match self.command(&refs).await {
                        Ok(_) => voucher_count += 1,
                        Err(e) => errors.push(format!("{}: {e}", v.username)),
                    }
                }
            }
            ReverseExportTarget::UmV6 => {
                let mut created_rem_profiles: HashSet<String> = HashSet::new();
                for p in profiles {
                    let lim_name = format!("qlim_{}", sanitize_ros_ident(&p.name));
                    let mut largs = vec![
                        "/tool/user-manager/profile/limitation/add".to_string(),
                        format!("=name={lim_name}"),
                        format!("=owner={customer}"),
                    ];
                    if p.uptime_limit_sec > 0 {
                        largs.push(format!("=uptime-limit={}s", p.uptime_limit_sec));
                    }
                    if p.quota_limit_bytes > 0 {
                        largs.push(format!("=transfer-limit={}", p.quota_limit_bytes));
                    }
                    if p.download_limit_bytes > 0 {
                        largs.push(format!("=download-limit={}", p.download_limit_bytes));
                    }
                    if p.upload_limit_bytes > 0 {
                        largs.push(format!("=upload-limit={}", p.upload_limit_bytes));
                    }
                    if !p.mikrotik_group.is_empty() {
                        largs.push(format!("=group-name={}", p.mikrotik_group));
                    }
                    if let Some(ref pool) = p.framed_pool {
                        largs.push(format!("=ip-pool={pool}"));
                    }
                    if let Some(ref al) = p.address_list {
                        largs.push(format!("=address-list={al}"));
                    }
                    let lrefs: Vec<&str> = largs.iter().map(String::as_str).collect();
                    if self.command(&lrefs).await.is_ok() {
                        lim_count += 1;
                    }

                    let mut pargs = vec![
                        "/tool/user-manager/profile/add".to_string(),
                        format!("=name={}", p.name),
                        format!("=owner={customer}"),
                        format!("=price={:.0}", p.price),
                        "=starts-at=logon".to_string(),
                    ];
                    if p.validity_sec > 0 {
                        pargs.push(format!("=validity={}s", p.validity_sec));
                    }
                    let prefs: Vec<&str> = pargs.iter().map(String::as_str).collect();
                    if self.command(&prefs).await.is_ok() {
                        prof_count += 1;
                    }
                    let link_args = [
                        "/tool/user-manager/profile/profile-limitation/add".to_string(),
                        format!("=profile={}", p.name),
                        format!("=limitation={lim_name}"),
                    ];
                    let lkrefs: Vec<&str> = link_args.iter().map(String::as_str).collect();
                    let _ = self.command(&lkrefs).await;
                }

                for v in vouchers {
                    let target_prof = if voucher_needs_remaining_profile(v) {
                        let rp = remaining_profile_name(v);
                        if created_rem_profiles.insert(rp.clone()) {
                            let rlim = format!("lim_{rp}");
                            let mut largs = vec![
                                "/tool/user-manager/profile/limitation/add".to_string(),
                                format!("=name={rlim}"),
                                format!("=owner={customer}"),
                                format!("=group-name={}", v.mikrotik_group),
                            ];
                            if let Some(up) = v.remaining_uptime_sec {
                                largs.push(format!("=uptime-limit={}s", up.max(1)));
                            }
                            if let Some(tr) = v.remaining_transfer_bytes {
                                largs.push(format!("=transfer-limit={}", tr.max(1)));
                            }
                            if let Some(dl) = v.remaining_download_bytes {
                                largs.push(format!("=download-limit={}", dl.max(1)));
                            }
                            if let Some(ul) = v.remaining_upload_bytes {
                                largs.push(format!("=upload-limit={}", ul.max(1)));
                            }
                            let lrefs: Vec<&str> = largs.iter().map(String::as_str).collect();
                            if self.command(&lrefs).await.is_ok() {
                                lim_count += 1;
                            }
                            let mut pargs = vec![
                                "/tool/user-manager/profile/add".to_string(),
                                format!("=name={rp}"),
                                format!("=owner={customer}"),
                                "=starts-at=now".to_string(),
                            ];
                            if let Some(val) = v.remaining_validity_sec {
                                pargs.push(format!("=validity={}s", val.max(60)));
                            }
                            let prefs: Vec<&str> = pargs.iter().map(String::as_str).collect();
                            if self.command(&prefs).await.is_ok() {
                                prof_count += 1;
                            }
                            let link_args = [
                                "/tool/user-manager/profile/profile-limitation/add".to_string(),
                                format!("=profile={rp}"),
                                format!("=limitation={rlim}"),
                            ];
                            let lkrefs: Vec<&str> = link_args.iter().map(String::as_str).collect();
                            let _ = self.command(&lkrefs).await;
                        }
                        rp
                    } else {
                        v.profile_name.clone()
                    };

                    let mut uargs = vec![
                        "/tool/user-manager/user/add".to_string(),
                        format!("=username={}", v.username),
                        format!("=customer={customer}"),
                    ];
                    if let Some(ref pw) = v.password {
                        uargs.push(format!("=password={pw}"));
                    }
                    if let Some(ref mac) = v.locked_mac {
                        uargs.push(format!("=caller-id={mac}"));
                    }
                    if let Some(ref note) = v.note {
                        uargs.push(format!("=comment={note}"));
                    }
                    let urefs: Vec<&str> = uargs.iter().map(String::as_str).collect();
                    match self.command(&urefs).await {
                        Ok(_) => {
                            let ap_args = [
                                "/tool/user-manager/user/create-and-activate-profile".to_string(),
                                format!("=numbers={}", v.username),
                                format!("=customer={customer}"),
                                format!("=profile={target_prof}"),
                            ];
                            let ap_refs: Vec<&str> = ap_args.iter().map(String::as_str).collect();
                            let _ = self.command(&ap_refs).await;
                            voucher_count += 1;
                        }
                        Err(e) => errors.push(format!("{}: {e}", v.username)),
                    }
                }
            }
            ReverseExportTarget::UmV7 => {
                let mut created_rem_profiles: HashSet<String> = HashSet::new();
                for p in profiles {
                    let lim_name = format!("qlim_{}", sanitize_ros_ident(&p.name));
                    let mut largs = vec![
                        "/user-manager/limitation/add".to_string(),
                        format!("=name={lim_name}"),
                    ];
                    if p.uptime_limit_sec > 0 {
                        largs.push(format!("=uptime-limit={}s", p.uptime_limit_sec));
                    }
                    if p.quota_limit_bytes > 0 {
                        largs.push(format!("=transfer-limit={}", p.quota_limit_bytes));
                    }
                    if p.download_limit_bytes > 0 {
                        largs.push(format!("=download-limit={}", p.download_limit_bytes));
                    }
                    if p.upload_limit_bytes > 0 {
                        largs.push(format!("=upload-limit={}", p.upload_limit_bytes));
                    }
                    let lrefs: Vec<&str> = largs.iter().map(String::as_str).collect();
                    if self.command(&lrefs).await.is_ok() {
                        lim_count += 1;
                    }

                    let mut pargs = vec![
                        "/user-manager/profile/add".to_string(),
                        format!("=name={}", p.name),
                        format!("=price={:.0}", p.price),
                        "=starts-when=logon".to_string(),
                    ];
                    if p.validity_sec > 0 {
                        pargs.push(format!("=validity={}s", p.validity_sec));
                    }
                    let prefs: Vec<&str> = pargs.iter().map(String::as_str).collect();
                    if self.command(&prefs).await.is_ok() {
                        prof_count += 1;
                    }
                    let lk = [
                        "/user-manager/profile-limitation/add".to_string(),
                        format!("=profile={}", p.name),
                        format!("=limitation={lim_name}"),
                    ];
                    let lkrefs: Vec<&str> = lk.iter().map(String::as_str).collect();
                    let _ = self.command(&lkrefs).await;
                }

                for v in vouchers {
                    let target_prof = if voucher_needs_remaining_profile(v) {
                        let rp = remaining_profile_name(v);
                        if created_rem_profiles.insert(rp.clone()) {
                            let rlim = format!("lim_{rp}");
                            let mut largs = vec![
                                "/user-manager/limitation/add".to_string(),
                                format!("=name={rlim}"),
                            ];
                            if let Some(up) = v.remaining_uptime_sec {
                                largs.push(format!("=uptime-limit={}s", up.max(1)));
                            }
                            if let Some(tr) = v.remaining_transfer_bytes {
                                largs.push(format!("=transfer-limit={}", tr.max(1)));
                            }
                            if let Some(dl) = v.remaining_download_bytes {
                                largs.push(format!("=download-limit={}", dl.max(1)));
                            }
                            if let Some(ul) = v.remaining_upload_bytes {
                                largs.push(format!("=upload-limit={}", ul.max(1)));
                            }
                            let lrefs: Vec<&str> = largs.iter().map(String::as_str).collect();
                            if self.command(&lrefs).await.is_ok() {
                                lim_count += 1;
                            }
                            let mut pargs = vec![
                                "/user-manager/profile/add".to_string(),
                                format!("=name={rp}"),
                                "=starts-when=immediately".to_string(),
                            ];
                            if let Some(val) = v.remaining_validity_sec {
                                pargs.push(format!("=validity={}s", val.max(60)));
                            }
                            let prefs: Vec<&str> = pargs.iter().map(String::as_str).collect();
                            if self.command(&prefs).await.is_ok() {
                                prof_count += 1;
                            }
                            let lk = [
                                "/user-manager/profile-limitation/add".to_string(),
                                format!("=profile={rp}"),
                                format!("=limitation={rlim}"),
                            ];
                            let lkrefs: Vec<&str> = lk.iter().map(String::as_str).collect();
                            let _ = self.command(&lkrefs).await;
                        }
                        rp
                    } else {
                        v.profile_name.clone()
                    };

                    let mut uargs = vec![
                        "/user-manager/user/add".to_string(),
                        format!("=name={}", v.username),
                        format!("=shared-users={}", v.shared_users.max(1)),
                    ];
                    if let Some(ref pw) = v.password {
                        uargs.push(format!("=password={pw}"));
                    }
                    if !v.mikrotik_group.is_empty() {
                        uargs.push(format!("=attributes=Mikrotik-Group:{}", v.mikrotik_group));
                    }
                    if let Some(ref mac) = v.locked_mac {
                        uargs.push(format!("=caller-id={mac}"));
                    }
                    if let Some(ref note) = v.note {
                        uargs.push(format!("=comment={note}"));
                    }
                    let urefs: Vec<&str> = uargs.iter().map(String::as_str).collect();
                    match self.command(&urefs).await {
                        Ok(_) => {
                            let up_args = [
                                "/user-manager/user-profile/add".to_string(),
                                format!("=user={}", v.username),
                                format!("=profile={target_prof}"),
                            ];
                            let up_refs: Vec<&str> = up_args.iter().map(String::as_str).collect();
                            let _ = self.command(&up_refs).await;
                            voucher_count += 1;
                        }
                        Err(e) => errors.push(format!("{}: {e}", v.username)),
                    }
                }
            }
        }

        Ok(ReversePushReport {
            target: target.as_str().to_string(),
            profiles_pushed: prof_count,
            limitations_created: lim_count,
            vouchers_pushed: voucher_count,
            errors,
        })
    }
}

/// Generate a standalone RouterOS `.rsc` script for Zero-Lock-in rollback to UM v6, UM v7, or Hotspot.
/// - `unused` cards export with full original profile (`starts-at=logon` / `starts-when=logon`).
/// - `active` cards export with exact remaining limits (`remaining_uptime_sec`, `remaining_transfer_bytes`,
///   `remaining_download_bytes`, `remaining_upload_bytes`, `remaining_validity_sec`).
pub fn generate_reverse_export_rsc(
    target: ReverseExportTarget,
    profiles: &[Profile],
    vouchers: &[ExportVoucherSpec],
    customer: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# ============================================================\n");
    out.push_str("# Alqanas RADIUS - Reverse Migration Export (.rsc)\n");
    out.push_str(&format!("# Target: {} | Profiles: {} | Vouchers: {}\n", target.as_str(), profiles.len(), vouchers.len()));
    out.push_str("# Zero Lock-in: unused cards keep full profiles; active cards preserve exact remaining balance\n");
    out.push_str("# ============================================================\n\n");

    let c = rsc_quote(customer);

    match target {
        ReverseExportTarget::Hotspot => {
            out.push_str("/ip hotspot user profile\n");
            for p in profiles {
                let g = if p.mikrotik_group.trim().is_empty() {
                    &p.name
                } else {
                    &p.mikrotik_group
                };
                out.push_str(&format!(
                    ":do {{ add name={} shared-users={}",
                    rsc_quote(g),
                    p.shared_users.max(1)
                ));
                if p.uptime_limit_sec > 0 {
                    out.push_str(&format!(" session-timeout={}s", p.uptime_limit_sec));
                }
                if let Some(rl) = profile_rate_limit_str(p) {
                    out.push_str(&format!(" rate-limit={}", rsc_quote(&rl)));
                }
                if let Some(ref pool) = p.framed_pool {
                    if !pool.trim().is_empty() {
                        out.push_str(&format!(" address-pool={}", rsc_quote(pool.trim())));
                    }
                }
                out.push_str(" } on-error={}\n");
            }
            out.push_str("\n/ip hotspot user\n");
            for (idx, v) in vouchers.iter().enumerate() {
                out.push_str(&format!(
                    ":do {{ add name={} profile={}",
                    rsc_quote(&v.username),
                    rsc_quote(&v.mikrotik_group)
                ));
                if let Some(ref pw) = v.password {
                    out.push_str(&format!(" password={}", rsc_quote(pw)));
                }
                if let Some(up) = v.remaining_uptime_sec {
                    if up > 0 {
                        out.push_str(&format!(" limit-uptime={up}s"));
                    }
                }
                if let Some(tr) = v.remaining_transfer_bytes {
                    if tr > 0 {
                        out.push_str(&format!(" limit-bytes-total={tr}"));
                    }
                }
                if let Some(dl) = v.remaining_download_bytes {
                    if dl > 0 {
                        out.push_str(&format!(" limit-bytes-out={dl}"));
                    }
                }
                if let Some(ul) = v.remaining_upload_bytes {
                    if ul > 0 {
                        out.push_str(&format!(" limit-bytes-in={ul}"));
                    }
                }
                if let Some(ref mac) = v.locked_mac {
                    out.push_str(&format!(" mac-address={}", rsc_quote(mac)));
                }
                if let Some(ref note) = v.note {
                    out.push_str(&format!(" comment={}", rsc_quote(note)));
                }
                out.push_str(" } on-error={}\n");
                if (idx + 1) % 200 == 0 {
                    out.push_str(":delay 100ms\n");
                }
            }
        }
        ReverseExportTarget::UmV6 => {
            out.push_str("/tool user-manager profile limitation\n");
            for p in profiles {
                let lim_name = format!("qlim_{}", sanitize_ros_ident(&p.name));
                out.push_str(&format!(
                    ":do {{ add name={} owner={c}",
                    rsc_quote(&lim_name)
                ));
                if p.uptime_limit_sec > 0 {
                    out.push_str(&format!(" uptime-limit={}s", p.uptime_limit_sec));
                }
                if p.quota_limit_bytes > 0 {
                    out.push_str(&format!(" transfer-limit={}", p.quota_limit_bytes));
                }
                if p.download_limit_bytes > 0 {
                    out.push_str(&format!(" download-limit={}", p.download_limit_bytes));
                }
                if p.upload_limit_bytes > 0 {
                    out.push_str(&format!(" upload-limit={}", p.upload_limit_bytes));
                }
                if !p.mikrotik_group.is_empty() {
                    out.push_str(&format!(" group-name={}", rsc_quote(&p.mikrotik_group)));
                }
                out.push_str(" } on-error={}\n");
            }
            out.push_str("\n/tool user-manager profile\n");
            for p in profiles {
                out.push_str(&format!(
                    ":do {{ add name={} owner={c} price={:.0} starts-at=logon",
                    rsc_quote(&p.name),
                    p.price
                ));
                if p.validity_sec > 0 {
                    out.push_str(&format!(" validity={}s", p.validity_sec));
                }
                out.push_str(" } on-error={}\n");
                let lim_name = format!("qlim_{}", sanitize_ros_ident(&p.name));
                out.push_str(&format!(
                    ":do {{ profile-limitation add profile={} limitation={} }} on-error={{}}\n",
                    rsc_quote(&p.name),
                    rsc_quote(&lim_name)
                ));
            }

            let mut rem_profiles_emitted = HashSet::new();
            out.push_str("\n# Active/Partially-Consumed Vouchers Remaining Profiles & Users\n");
            for (idx, v) in vouchers.iter().enumerate() {
                let target_prof = if voucher_needs_remaining_profile(v) {
                    let rp = remaining_profile_name(v);
                    if rem_profiles_emitted.insert(rp.clone()) {
                        let rlim = format!("lim_{rp}");
                        out.push_str(&format!(
                            ":do {{ /tool user-manager profile limitation add name={} owner={c} group-name={}",
                            rsc_quote(&rlim),
                            rsc_quote(&v.mikrotik_group)
                        ));
                        if let Some(up) = v.remaining_uptime_sec {
                            out.push_str(&format!(" uptime-limit={}s", up.max(1)));
                        }
                        if let Some(tr) = v.remaining_transfer_bytes {
                            out.push_str(&format!(" transfer-limit={}", tr.max(1)));
                        }
                        if let Some(dl) = v.remaining_download_bytes {
                            out.push_str(&format!(" download-limit={}", dl.max(1)));
                        }
                        if let Some(ul) = v.remaining_upload_bytes {
                            out.push_str(&format!(" upload-limit={}", ul.max(1)));
                        }
                        out.push_str(" } on-error={}\n");

                        out.push_str(&format!(
                            ":do {{ /tool user-manager profile add name={} owner={c} starts-at=now",
                            rsc_quote(&rp)
                        ));
                        if let Some(val) = v.remaining_validity_sec {
                            out.push_str(&format!(" validity={}s", val.max(60)));
                        }
                        out.push_str(" } on-error={}\n");
                        out.push_str(&format!(
                            ":do {{ /tool user-manager profile profile-limitation add profile={} limitation={} }} on-error={{}}\n",
                            rsc_quote(&rp),
                            rsc_quote(&rlim)
                        ));
                    }
                    rp
                } else {
                    v.profile_name.clone()
                };

                out.push_str(&format!(
                    ":do {{ /tool user-manager user add username={} customer={c}",
                    rsc_quote(&v.username)
                ));
                if let Some(ref pw) = v.password {
                    out.push_str(&format!(" password={}", rsc_quote(pw)));
                }
                if let Some(ref mac) = v.locked_mac {
                    out.push_str(&format!(" caller-id={}", rsc_quote(mac)));
                }
                if let Some(ref note) = v.note {
                    out.push_str(&format!(" comment={}", rsc_quote(note)));
                }
                out.push_str(" } on-error={}\n");
                out.push_str(&format!(
                    ":do {{ /tool user-manager user create-and-activate-profile numbers={} customer={c} profile={} }} on-error={{}}\n",
                    rsc_quote(&v.username),
                    rsc_quote(&target_prof)
                ));
                if (idx + 1) % 150 == 0 {
                    out.push_str(":delay 100ms\n");
                }
            }
        }
        ReverseExportTarget::UmV7 => {
            out.push_str("/user-manager limitation\n");
            for p in profiles {
                let lim_name = format!("qlim_{}", sanitize_ros_ident(&p.name));
                out.push_str(&format!(":do {{ add name={}", rsc_quote(&lim_name)));
                if p.uptime_limit_sec > 0 {
                    out.push_str(&format!(" uptime-limit={}s", p.uptime_limit_sec));
                }
                if p.quota_limit_bytes > 0 {
                    out.push_str(&format!(" transfer-limit={}", p.quota_limit_bytes));
                }
                if p.download_limit_bytes > 0 {
                    out.push_str(&format!(" download-limit={}", p.download_limit_bytes));
                }
                if p.upload_limit_bytes > 0 {
                    out.push_str(&format!(" upload-limit={}", p.upload_limit_bytes));
                }
                out.push_str(" } on-error={}\n");
            }
            out.push_str("\n/user-manager profile\n");
            for p in profiles {
                out.push_str(&format!(
                    ":do {{ add name={} price={:.0} starts-when=logon",
                    rsc_quote(&p.name),
                    p.price
                ));
                if p.validity_sec > 0 {
                    out.push_str(&format!(" validity={}s", p.validity_sec));
                }
                out.push_str(" } on-error={}\n");
                let lim_name = format!("qlim_{}", sanitize_ros_ident(&p.name));
                out.push_str(&format!(
                    ":do {{ /user-manager profile-limitation add profile={} limitation={} }} on-error={{}}\n",
                    rsc_quote(&p.name),
                    rsc_quote(&lim_name)
                ));
            }

            let mut rem_profiles_emitted = HashSet::new();
            out.push_str("\n# Active/Partially-Consumed Vouchers Remaining Profiles & Users\n");
            for (idx, v) in vouchers.iter().enumerate() {
                let target_prof = if voucher_needs_remaining_profile(v) {
                    let rp = remaining_profile_name(v);
                    if rem_profiles_emitted.insert(rp.clone()) {
                        let rlim = format!("lim_{rp}");
                        out.push_str(&format!(":do {{ /user-manager limitation add name={}", rsc_quote(&rlim)));
                        if let Some(up) = v.remaining_uptime_sec {
                            out.push_str(&format!(" uptime-limit={}s", up.max(1)));
                        }
                        if let Some(tr) = v.remaining_transfer_bytes {
                            out.push_str(&format!(" transfer-limit={}", tr.max(1)));
                        }
                        if let Some(dl) = v.remaining_download_bytes {
                            out.push_str(&format!(" download-limit={}", dl.max(1)));
                        }
                        if let Some(ul) = v.remaining_upload_bytes {
                            out.push_str(&format!(" upload-limit={}", ul.max(1)));
                        }
                        out.push_str(" } on-error={}\n");

                        out.push_str(&format!(
                            ":do {{ /user-manager profile add name={} starts-when=immediately",
                            rsc_quote(&rp)
                        ));
                        if let Some(val) = v.remaining_validity_sec {
                            out.push_str(&format!(" validity={}s", val.max(60)));
                        }
                        out.push_str(" } on-error={}\n");
                        out.push_str(&format!(
                            ":do {{ /user-manager profile-limitation add profile={} limitation={} }} on-error={{}}\n",
                            rsc_quote(&rp),
                            rsc_quote(&rlim)
                        ));
                    }
                    rp
                } else {
                    v.profile_name.clone()
                };

                out.push_str(&format!(
                    ":do {{ /user-manager user add name={} shared-users={}",
                    rsc_quote(&v.username),
                    v.shared_users.max(1)
                ));
                if let Some(ref pw) = v.password {
                    out.push_str(&format!(" password={}", rsc_quote(pw)));
                }
                if !v.mikrotik_group.is_empty() {
                    out.push_str(&format!(" attributes=Mikrotik-Group:{}", rsc_quote(&v.mikrotik_group)));
                }
                if let Some(ref mac) = v.locked_mac {
                    out.push_str(&format!(" caller-id={}", rsc_quote(mac)));
                }
                if let Some(ref note) = v.note {
                    out.push_str(&format!(" comment={}", rsc_quote(note)));
                }
                out.push_str(" } on-error={}\n");
                out.push_str(&format!(
                    ":do {{ /user-manager user-profile add user={} profile={} }} on-error={{}}\n",
                    rsc_quote(&v.username),
                    rsc_quote(&target_prof)
                ));
                if (idx + 1) % 150 == 0 {
                    out.push_str(":delay 100ms\n");
                }
            }
        }
    }

    out
}

pub fn build_hotspot_print_cards(
    specs: &[HotspotCardCreateSpec],
    profile_name: &str,
    price: f64,
    batch_code: &str,
    now: i64,
) -> Vec<PrintVoucherCard> {
    specs
        .iter()
        .enumerate()
        .map(|(i, s)| PrintVoucherCard {
            serial_no: (i + 1) as i64,
            username: s.username.clone(),
            password: s.password.clone(),
            profile_name: profile_name.to_string(),
            mikrotik_group: s.profile.clone(),
            price,
            validity_sec: 0,
            uptime_limit_sec: s.limit_uptime_sec,
            quota_limit_bytes: s.limit_bytes_total,
            batch_code: batch_code.to_string(),
            pos_name: Some("Hotspot Local".to_string()),
            is_free_promo: false,
            promo_code: None,
            print_count: 1,
            created_at: now,
            status: "unused".to_string(),
        })
        .collect()
}

pub fn voucher_needs_remaining_profile(v: &ExportVoucherSpec) -> bool {
    v.status != "unused"
}

fn remaining_profile_name(v: &ExportVoucherSpec) -> String {
    let base = sanitize_ros_ident(&v.profile_name);
    format!("rem_{base}_{}", v.id)
}

fn profile_rate_limit_str(p: &Profile) -> Option<String> {
    p.custom_rate_limit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if p.rate_down_kbps > 0 || p.rate_up_kbps > 0 {
                let rx = if p.rate_up_kbps > 0 { format!("{}k", p.rate_up_kbps) } else { "0".to_string() };
                let tx = if p.rate_down_kbps > 0 { format!("{}k", p.rate_down_kbps) } else { "0".to_string() };
                Some(format!("{rx}/{tx}"))
            } else {
                None
            }
        })
}

fn sanitize_ros_ident(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if cleaned.is_empty() {
        "prof".to_string()
    } else {
        cleaned.chars().take(24).collect()
    }
}

fn rsc_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$");
    format!("\"{escaped}\"")
}

fn hex_decode_bytes(s: &str) -> Result<Vec<u8>> {
    crate::security::hex_decode(s.trim()).context("صيغة challenge من RouterOS غير صالحة")
}

#[allow(dead_code)]
fn _nas_host_port(nas: &NasClient, override_port: Option<u16>) -> (&str, u16) {
    (nas.ip_address.as_str(), override_port.unwrap_or(8728))
}

fn pick_valid_ip_attr(map: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| map.get(*k))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "0.0.0.0")
        .map(str::to_string)
}

fn pick_valid_mac_attr(map: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| map.get(*k))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00")
        .map(str::to_string)
}
