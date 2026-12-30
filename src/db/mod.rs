pub mod migrations;

use crate::models::{
    ActiveSession, AdminUser, AuthLogFlushItem, AuthLogView, BatchPrintResponse, BatchSummary,
    DashboardStats, NasClient, NewVoucherInsert, PrintVoucherCard, Profile, Sector, SystemSettings,
    VoucherListItem, VoucherLookupRow,
};
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tracing::{error, info, warn};

/// Read-Only SQLite WAL connection pool for non-blocking queries & reprints.
pub struct ReadPool {
    sem: Semaphore,
    conns: Mutex<Vec<Connection>>,
}

impl ReadPool {
    pub fn open(db_path: &Path, size: usize) -> Result<Self> {
        let count = size.clamp(1, 16);
        let mut conns = Vec::with_capacity(count);
        for _ in 0..count {
            let conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .with_context(|| format!("Failed to open RO SQLite connection: {}", db_path.display()))?;
            conn.execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA cache_size = -2048;
                 PRAGMA mmap_size = 0;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA busy_timeout = 5000;",
            )
            .context("Failed to configure RO SQLite PRAGMAs")?;
            conns.push(conn);
        }
        Ok(Self {
            sem: Semaphore::new(count),
            conns: Mutex::new(conns),
        })
    }

    pub async fn run<F, T>(self: &Arc<Self>, f: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        struct ConnReturnGuard {
            pool: Arc<ReadPool>,
            conn: Option<Connection>,
        }
        impl Drop for ConnReturnGuard {
            fn drop(&mut self) {
                if let Some(conn) = self.conn.take() {
                    if let Ok(mut guard) = self.pool.conns.lock() {
                        guard.push(conn);
                    }
                }
            }
        }

        let _permit = self
            .sem
            .acquire()
            .await
            .map_err(|_| anyhow!("ReadPool semaphore closed"))?;
        let conn = {
            let mut guard = self.conns.lock().unwrap();
            guard.pop().ok_or_else(|| anyhow!("ReadPool exhausted"))?
        };
        let conn_guard = ConnReturnGuard {
            pool: Arc::clone(self),
            conn: Some(conn),
        };
        tokio::task::spawn_blocking(move || {
            let _keep_guard = conn_guard;
            f(_keep_guard.conn.as_ref().unwrap())
        })
        .await
        .context("ReadPool blocking task panicked")?
    }
}

#[derive(Debug)]
pub struct NasInput {
    pub name: String,
    pub ip_address: String,
    pub nas_identifier: Option<String>,
    pub secret: String,
    pub ros_version: String,
    pub coa_port: u16,
    pub require_msg_auth: bool,
    pub is_active: bool,
}

#[derive(Debug)]
pub struct ProfileInput {
    pub name: String,
    pub mikrotik_group: String,
    pub price: f64,
    pub validity_sec: i64,
    pub validity_mode: String,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub shared_users: i64,
    pub kick_oldest_on_limit: bool,
    pub lock_mac_on_first_login: bool,
    pub custom_rate_limit: Option<String>,
    pub address_list: Option<String>,
    pub allowed_hours_json: Option<String>,
}

#[derive(Debug)]
pub struct SectorInput {
    pub name: String,
    pub match_type: String,
    pub match_value: String,
    pub nas_id: Option<i64>,
    pub notes: Option<String>,
}

#[derive(Debug)]
pub struct StopSessionCmd {
    pub acct_session_id: String,
    pub nas_id: i64,
    pub nas_ip: String,
    pub username: String,
    pub voucher_id: i64,
    pub sector_id: Option<i64>,
    pub framed_ip: Option<String>,
    pub calling_station_id: Option<String>,
    pub started_at: i64,
    pub stopped_at: i64,
    pub duration_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub terminate_cause: String,
    pub stat_date: String,
}

pub enum DbWriteCmd {
    SeedAdminIfEmpty {
        username: String,
        password_hash: String,
        now: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    CreateNas {
        input: NasInput,
        now: i64,
        reply: oneshot::Sender<Result<NasClient>>,
    },
    UpdateNas {
        id: i64,
        input: NasInput,
        reply: oneshot::Sender<Result<NasClient>>,
    },
    DeleteNas {
        id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    CreateProfile {
        input: ProfileInput,
        now: i64,
        reply: oneshot::Sender<Result<Profile>>,
    },
    UpdateProfile {
        id: i64,
        input: ProfileInput,
        reply: oneshot::Sender<Result<Profile>>,
    },
    DeleteProfile {
        id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    CreateSector {
        input: SectorInput,
        reply: oneshot::Sender<Result<Sector>>,
    },
    DeleteSector {
        id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    CreateBatchAndVouchers {
        batch_code: String,
        profile_id: i64,
        reseller_id: Option<i64>,
        prefix: Option<String>,
        unit_price: f64,
        vouchers: Vec<NewVoucherInsert>,
        now: i64,
        reply: oneshot::Sender<Result<BatchPrintResponse>>,
    },
    SetBatchFrozen {
        batch_id: i64,
        is_frozen: bool,
        reply: oneshot::Sender<Result<bool>>,
    },
    SetVoucherStatus {
        voucher_id: i64,
        status: String,
        reply: oneshot::Sender<Result<bool>>,
    },
    UnlockVoucherMac {
        voucher_id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    UpdateSettings {
        settings: Vec<(String, String)>,
        reply: oneshot::Sender<Result<()>>,
    },
    ActivateVoucher {
        voucher_id: i64,
        first_login_at: i64,
        expires_at: Option<i64>,
        locked_mac: Option<String>,
        activation_sector_id: Option<i64>,
        stat_date: String,
        profile_id: i64,
        reseller_id: Option<i64>,
        unit_price: f64,
        reply: oneshot::Sender<Result<()>>,
    },
    MarkVoucherStatus {
        voucher_id: i64,
        status: String,
        expired_at: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    StopSession {
        cmd: StopSessionCmd,
        reply: oneshot::Sender<Result<bool>>,
    },
    FlushNasReset {
        nas_id: i64,
        sessions: Vec<ActiveSession>,
        now: i64,
        stat_date: String,
        reply: oneshot::Sender<Result<usize>>,
    },
    ExpireStaleSessions {
        sessions: Vec<ActiveSession>,
        now: i64,
        stat_date: String,
        reply: oneshot::Sender<Result<usize>>,
    },
    BatchFlush {
        active_sessions: Vec<ActiveSession>,
        auth_logs: Vec<AuthLogFlushItem>,
        last_known_time: i64,
        expired_vouchers: Vec<(i64, String, i64)>,
        reply: oneshot::Sender<Result<()>>,
    },
    InsertAuditLog {
        admin_id: Option<i64>,
        action: String,
        target: Option<String>,
        details_json: Option<String>,
        now: i64,
    },
    Shutdown(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct DbHandle {
    writer_tx: mpsc::Sender<DbWriteCmd>,
    read_pool: Arc<ReadPool>,
}

pub struct BootData {
    pub nas_clients: Vec<NasClient>,
    pub profiles: Vec<Profile>,
    pub sectors: Vec<Sector>,
    pub settings: SystemSettings,
    pub active_sessions: Vec<ActiveSession>,
}

impl DbHandle {
    /// Open SQLite WAL writer thread + Read-Only pool, running migrations first.
    pub async fn open(db_path: PathBuf, read_pool_size: usize) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create data directory {}", parent.display()))?;
        }

        let (writer_tx, mut writer_rx) = mpsc::channel::<DbWriteCmd>(4096);
        let (init_tx, init_rx) = oneshot::channel::<Result<()>>();
        let writer_db_path = db_path.clone();

        std::thread::Builder::new()
            .name("qanas-db-writer".to_string())
            .spawn(move || {
                let mut conn = match open_writer_connection(&writer_db_path) {
                    Ok(c) => {
                        let _ = init_tx.send(Ok(()));
                        c
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };

                while let Some(cmd) = writer_rx.blocking_recv() {
                    if let DbWriteCmd::Shutdown(ack) = cmd {
                        if let Err(e) = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
                            warn!(error = %e, "WAL checkpoint on shutdown returned warning");
                        }
                        let _ = ack.send(());
                        break;
                    }
                    handle_write_cmd(&mut conn, cmd);
                }
            })
            .context("Failed to spawn SQLite writer thread")?;

        init_rx
            .await
            .context("Writer thread initialization channel dropped")??;

        let read_pool = Arc::new(ReadPool::open(&db_path, read_pool_size)?);
        info!(db = %db_path.display(), read_pool_size, "SQLite WAL writer & read pool ready");

        Ok(Self {
            writer_tx,
            read_pool,
        })
    }

    pub fn read_pool(&self) -> &Arc<ReadPool> {
        &self.read_pool
    }

    pub async fn send_write<T>(&self, build: impl FnOnce(oneshot::Sender<Result<T>>) -> DbWriteCmd) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(build(tx))
            .await
            .map_err(|_| anyhow!("SQLite writer channel closed"))?;
        rx.await.map_err(|_| anyhow!("SQLite writer reply dropped"))?
    }

    pub async fn audit(&self, admin_id: Option<i64>, action: &str, target: Option<&str>, details_json: Option<String>) {
        let now = chrono::Utc::now().timestamp();
        let _ = self
            .writer_tx
            .send(DbWriteCmd::InsertAuditLog {
                admin_id,
                action: action.to_string(),
                target: target.map(str::to_string),
                details_json,
                now,
            })
            .await;
    }

    pub async fn shutdown(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        if self.writer_tx.send(DbWriteCmd::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
        Ok(())
    }

    // ---- Read Queries (via Read-Only WAL Pool) ----

    pub async fn load_boot_data(&self) -> Result<BootData> {
        self.read_pool
            .run(|conn| {
                let nas_clients = query_all_nas(conn)?;
                let profiles = query_all_profiles(conn)?;
                let sectors = query_all_sectors(conn)?;
                let settings = query_system_settings(conn)?;
                let active_sessions = query_persisted_active_sessions(conn)?;
                Ok(BootData {
                    nas_clients,
                    profiles,
                    sectors,
                    settings,
                    active_sessions,
                })
            })
            .await
    }

    pub async fn lookup_voucher_for_auth(
        &self,
        username: String,
        username_norm: String,
        case_insensitive: bool,
    ) -> Result<Option<VoucherLookupRow>> {
        self.read_pool
            .run(move |conn| {
                let sql = if case_insensitive {
                    "SELECT v.id, v.username, v.username_norm, v.password, v.profile_id, v.batch_id, v.reseller_id,
                            v.status, v.uptime_used_sec, v.bytes_in, v.bytes_out, v.extra_uptime_sec,
                            v.extra_quota_bytes, v.lock_mac_override, v.locked_mac, v.created_at,
                            v.first_login_at, v.expires_at, v.expired_at, v.activation_sector_id,
                            COALESCE(b.is_frozen, 0),
                            p.id, p.name, p.mikrotik_group, p.price, p.validity_sec, p.validity_mode,
                            p.uptime_limit_sec, p.quota_limit_bytes, p.shared_users, p.kick_oldest_on_limit,
                            p.lock_mac_on_first_login, p.custom_rate_limit, p.address_list,
                            p.allowed_hours_json, p.created_at
                     FROM vouchers v
                     JOIN profiles p ON p.id = v.profile_id
                     LEFT JOIN batches b ON b.id = v.batch_id
                     WHERE v.username_norm = ?1
                     ORDER BY CASE WHEN v.username = ?2 THEN 0 ELSE 1 END, v.id ASC
                     LIMIT 1"
                } else {
                    "SELECT v.id, v.username, v.username_norm, v.password, v.profile_id, v.batch_id, v.reseller_id,
                            v.status, v.uptime_used_sec, v.bytes_in, v.bytes_out, v.extra_uptime_sec,
                            v.extra_quota_bytes, v.lock_mac_override, v.locked_mac, v.created_at,
                            v.first_login_at, v.expires_at, v.expired_at, v.activation_sector_id,
                            COALESCE(b.is_frozen, 0),
                            p.id, p.name, p.mikrotik_group, p.price, p.validity_sec, p.validity_mode,
                            p.uptime_limit_sec, p.quota_limit_bytes, p.shared_users, p.kick_oldest_on_limit,
                            p.lock_mac_on_first_login, p.custom_rate_limit, p.address_list,
                            p.allowed_hours_json, p.created_at
                     FROM vouchers v
                     JOIN profiles p ON p.id = v.profile_id
                     LEFT JOIN batches b ON b.id = v.batch_id
                     WHERE v.username = ?1
                     LIMIT 1"
                };

                let mut stmt = conn.prepare_cached(sql)?;
                let mapper = |row: &rusqlite::Row<'_>| -> rusqlite::Result<VoucherLookupRow> {
                    Ok(VoucherLookupRow {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        username_norm: row.get(2)?,
                        password: row.get(3)?,
                        profile_id: row.get(4)?,
                        batch_id: row.get(5)?,
                        reseller_id: row.get(6)?,
                        status: row.get(7)?,
                        uptime_used_sec: row.get(8)?,
                        bytes_in: row.get(9)?,
                        bytes_out: row.get(10)?,
                        extra_uptime_sec: row.get(11)?,
                        extra_quota_bytes: row.get(12)?,
                        lock_mac_override: row.get(13)?,
                        locked_mac: row.get(14)?,
                        created_at: row.get(15)?,
                        first_login_at: row.get(16)?,
                        expires_at: row.get(17)?,
                        expired_at: row.get(18)?,
                        activation_sector_id: row.get(19)?,
                        batch_is_frozen: row.get::<_, i64>(20)? != 0,
                        profile: Profile {
                            id: row.get(21)?,
                            name: row.get(22)?,
                            mikrotik_group: row.get(23)?,
                            price: row.get(24)?,
                            validity_sec: row.get(25)?,
                            validity_mode: row.get(26)?,
                            uptime_limit_sec: row.get(27)?,
                            quota_limit_bytes: row.get(28)?,
                            shared_users: row.get(29)?,
                            kick_oldest_on_limit: row.get::<_, i64>(30)? != 0,
                            lock_mac_on_first_login: row.get::<_, i64>(31)? != 0,
                            custom_rate_limit: row.get(32)?,
                            address_list: row.get(33)?,
                            allowed_hours_json: row.get(34)?,
                            created_at: row.get(35)?,
                        },
                    })
                };

                let row = if case_insensitive {
                    stmt.query_row(params![username_norm, username], mapper).optional()?
                } else {
                    stmt.query_row(params![username], mapper).optional()?
                };
                Ok(row)
            })
            .await
    }

    pub async fn find_admin_by_username(&self, username: String) -> Result<Option<AdminUser>> {
        self.read_pool
            .run(move |conn| {
                conn.query_row(
                    "SELECT id, username, password_hash, role, reseller_id, is_active
                     FROM admin_users WHERE username = ?1 LIMIT 1",
                    params![username],
                    |row| {
                        Ok(AdminUser {
                            id: row.get(0)?,
                            username: row.get(1)?,
                            password_hash: row.get(2)?,
                            role: row.get(3)?,
                            reseller_id: row.get(4)?,
                            is_active: row.get::<_, i64>(5)? != 0,
                        })
                    },
                )
                .optional()
                .map_err(Into::into)
            })
            .await
    }

    pub async fn list_nas(&self) -> Result<Vec<NasClient>> {
        self.read_pool.run(query_all_nas).await
    }

    pub async fn list_profiles(&self) -> Result<Vec<Profile>> {
        self.read_pool.run(query_all_profiles).await
    }

    pub async fn list_sectors(&self) -> Result<Vec<Sector>> {
        self.read_pool.run(query_all_sectors).await
    }

    pub async fn list_batches(&self) -> Result<Vec<BatchSummary>> {
        self.read_pool
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT b.id, b.batch_code, b.profile_id, p.name, b.reseller_id, b.prefix,
                            b.quantity, b.unit_price, b.is_frozen, b.created_at,
                            COALESCE(SUM(CASE WHEN v.status = 'unused' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.status = 'active' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.status LIKE 'expired_%' THEN 1 ELSE 0 END), 0)
                     FROM batches b
                     JOIN profiles p ON p.id = b.profile_id
                     LEFT JOIN vouchers v ON v.batch_id = b.id
                     GROUP BY b.id
                     ORDER BY b.id DESC
                     LIMIT 200",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(BatchSummary {
                            id: row.get(0)?,
                            batch_code: row.get(1)?,
                            profile_id: row.get(2)?,
                            profile_name: row.get(3)?,
                            reseller_id: row.get(4)?,
                            prefix: row.get(5)?,
                            quantity: row.get(6)?,
                            unit_price: row.get(7)?,
                            is_frozen: row.get::<_, i64>(8)? != 0,
                            created_at: row.get(9)?,
                            unused_count: row.get(10)?,
                            active_count: row.get(11)?,
                            expired_count: row.get(12)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_batch_for_print(&self, batch_id: i64) -> Result<Option<BatchPrintResponse>> {
        self.read_pool
            .run(move |conn| {
                let batch = conn
                    .query_row(
                        "SELECT b.id, b.batch_code, p.name, p.mikrotik_group, b.unit_price, b.quantity, b.created_at,
                                p.validity_sec, p.uptime_limit_sec, p.quota_limit_bytes
                         FROM batches b
                         JOIN profiles p ON p.id = b.profile_id
                         WHERE b.id = ?1",
                        params![batch_id],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, f64>(4)?,
                                row.get::<_, i64>(5)?,
                                row.get::<_, i64>(6)?,
                                row.get::<_, i64>(7)?,
                                row.get::<_, i64>(8)?,
                                row.get::<_, i64>(9)?,
                            ))
                        },
                    )
                    .optional()?;

                let Some((id, batch_code, profile_name, mikrotik_group, unit_price, quantity, created_at, validity_sec, uptime_limit_sec, quota_limit_bytes)) = batch else {
                    return Ok(None);
                };

                let mut stmt = conn.prepare(
                    "SELECT username, password, status FROM vouchers WHERE batch_id = ?1 ORDER BY id ASC",
                )?;
                let cards = stmt
                    .query_map(params![id], |row| {
                        Ok(PrintVoucherCard {
                            username: row.get(0)?,
                            password: row.get(1)?,
                            profile_name: profile_name.clone(),
                            mikrotik_group: mikrotik_group.clone(),
                            price: unit_price,
                            validity_sec,
                            uptime_limit_sec,
                            quota_limit_bytes,
                            batch_code: batch_code.clone(),
                            status: row.get(2)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                Ok(Some(BatchPrintResponse {
                    batch_id: id,
                    batch_code,
                    profile_name,
                    unit_price,
                    quantity,
                    created_at,
                    cards,
                }))
            })
            .await
    }

    pub async fn list_vouchers(
        &self,
        search: Option<String>,
        status: Option<String>,
        batch_id: Option<i64>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<VoucherListItem>, i64)> {
        self.read_pool
            .run(move |conn| {
                let search_norm = search
                    .as_deref()
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty());
                let status_f = status.filter(|s| !s.trim().is_empty() && s != "all");

                let mut where_parts = Vec::new();
                let mut dyn_params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

                if let Some(ref sn) = search_norm {
                    where_parts.push(format!("v.username_norm LIKE ?{}", dyn_params.len() + 1));
                    dyn_params.push(Box::new(format!("{sn}%")));
                }
                if let Some(ref st) = status_f {
                    where_parts.push(format!("v.status = ?{}", dyn_params.len() + 1));
                    dyn_params.push(Box::new(st.clone()));
                }
                if let Some(bid) = batch_id {
                    where_parts.push(format!("v.batch_id = ?{}", dyn_params.len() + 1));
                    dyn_params.push(Box::new(bid));
                }

                let where_sql = if where_parts.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", where_parts.join(" AND "))
                };

                let count_sql = format!("SELECT COUNT(*) FROM vouchers v {where_sql}");
                let param_refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();
                let total: i64 = conn.query_row(&count_sql, param_refs.as_slice(), |r| r.get(0))?;

                let limit_idx = dyn_params.len() + 1;
                let offset_idx = dyn_params.len() + 2;
                let query_sql = format!(
                    "SELECT v.id, v.username, v.password, v.profile_id, p.name, v.batch_id, b.batch_code,
                            v.status, v.uptime_used_sec, v.bytes_in, v.bytes_out,
                            (p.uptime_limit_sec + v.extra_uptime_sec),
                            (p.quota_limit_bytes + v.extra_quota_bytes),
                            v.locked_mac, v.created_at, v.first_login_at, v.expires_at, v.expired_at
                     FROM vouchers v
                     JOIN profiles p ON p.id = v.profile_id
                     LEFT JOIN batches b ON b.id = v.batch_id
                     {where_sql}
                     ORDER BY v.id DESC
                     LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
                );
                dyn_params.push(Box::new(limit.clamp(1, 500)));
                dyn_params.push(Box::new(offset.max(0)));
                let full_refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();

                let mut stmt = conn.prepare(&query_sql)?;
                let items = stmt
                    .query_map(full_refs.as_slice(), |row| {
                        Ok(VoucherListItem {
                            id: row.get(0)?,
                            username: row.get(1)?,
                            password: row.get(2)?,
                            profile_id: row.get(3)?,
                            profile_name: row.get(4)?,
                            batch_id: row.get(5)?,
                            batch_code: row.get(6)?,
                            status: row.get(7)?,
                            uptime_used_sec: row.get(8)?,
                            bytes_in: row.get(9)?,
                            bytes_out: row.get(10)?,
                            uptime_limit_sec: row.get(11)?,
                            quota_limit_bytes: row.get(12)?,
                            locked_mac: row.get(13)?,
                            created_at: row.get(14)?,
                            first_login_at: row.get(15)?,
                            expires_at: row.get(16)?,
                            expired_at: row.get(17)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                Ok((items, total))
            })
            .await
    }

    pub async fn list_auth_logs(&self, limit: i64) -> Result<Vec<AuthLogView>> {
        self.read_pool
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, username, nas_ip, calling_station_id, result, reason, hit_count, created_at
                     FROM auth_logs ORDER BY id DESC LIMIT ?1",
                )?;
                let rows = stmt
                    .query_map(params![limit.clamp(1, 500)], |row| {
                        Ok(AuthLogView {
                            id: row.get(0)?,
                            username: row.get(1)?,
                            nas_ip: row.get(2)?,
                            calling_station_id: row.get(3)?,
                            result: row.get(4)?,
                            reason: row.get(5)?,
                            hit_count: row.get(6)?,
                            created_at: row.get(7)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_dashboard_counts(&self, today_date: String) -> Result<DashboardStats> {
        self.read_pool
            .run(move |conn| {
                let mut stats = DashboardStats {
                    active_sessions_count: 0,
                    total_vouchers: 0,
                    unused_vouchers: 0,
                    active_vouchers: 0,
                    disabled_vouchers: 0,
                    expired_validity_vouchers: 0,
                    expired_uptime_vouchers: 0,
                    expired_quota_vouchers: 0,
                    today_activated_count: 0,
                    today_revenue: 0.0,
                    today_bytes: 0,
                    nas_count: 0,
                    profiles_count: 0,
                    server_time: chrono::Utc::now().timestamp(),
                    time_is_sane: true,
                    currency: "YER".to_string(),
                    timezone: "Asia/Aden".to_string(),
                };

                let mut stmt = conn.prepare("SELECT status, COUNT(*) FROM vouchers GROUP BY status")?;
                let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
                for row in rows {
                    let (st, cnt) = row?;
                    stats.total_vouchers += cnt;
                    match st.as_str() {
                        "unused" => stats.unused_vouchers = cnt,
                        "active" => stats.active_vouchers = cnt,
                        "disabled" => stats.disabled_vouchers = cnt,
                        "expired_validity" => stats.expired_validity_vouchers = cnt,
                        "expired_uptime" => stats.expired_uptime_vouchers = cnt,
                        "expired_quota" => stats.expired_quota_vouchers = cnt,
                        _ => {}
                    }
                }

                let (act, rev, bytes): (i64, f64, i64) = conn
                    .query_row(
                        "SELECT COALESCE(SUM(activated_count), 0), COALESCE(SUM(activated_revenue), 0), COALESCE(SUM(total_bytes), 0)
                         FROM daily_stats WHERE stat_date = ?1",
                        params![today_date],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .unwrap_or((0, 0.0, 0));
                stats.today_activated_count = act;
                stats.today_revenue = rev;
                stats.today_bytes = bytes;
                Ok(stats)
            })
            .await
    }
}

fn open_writer_connection(db_path: &Path) -> Result<Connection> {
    let mut conn = Connection::open(db_path)
        .with_context(|| format!("Failed to open writer SQLite connection: {}", db_path.display()))?;
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -8192;
         PRAGMA mmap_size = 0;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;",
    )
    .context("Failed to configure writer SQLite PRAGMAs")?;

    migrations::run_migrations(&mut conn)?;
    Ok(conn)
}

fn query_all_nas(conn: &Connection) -> Result<Vec<NasClient>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, ip_address, nas_identifier, secret, ros_version, coa_port, require_msg_auth, is_active, created_at
         FROM nas_clients ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(NasClient {
                id: row.get(0)?,
                name: row.get(1)?,
                ip_address: row.get(2)?,
                nas_identifier: row.get(3)?,
                secret: row.get(4)?,
                ros_version: row.get(5)?,
                coa_port: row.get::<_, i64>(6)? as u16,
                require_msg_auth: row.get::<_, i64>(7)? != 0,
                is_active: row.get::<_, i64>(8)? != 0,
                created_at: row.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn query_all_profiles(conn: &Connection) -> Result<Vec<Profile>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, mikrotik_group, price, validity_sec, validity_mode, uptime_limit_sec,
                quota_limit_bytes, shared_users, kick_oldest_on_limit, lock_mac_on_first_login,
                custom_rate_limit, address_list, allowed_hours_json, created_at
         FROM profiles ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(Profile {
                id: row.get(0)?,
                name: row.get(1)?,
                mikrotik_group: row.get(2)?,
                price: row.get(3)?,
                validity_sec: row.get(4)?,
                validity_mode: row.get(5)?,
                uptime_limit_sec: row.get(6)?,
                quota_limit_bytes: row.get(7)?,
                shared_users: row.get(8)?,
                kick_oldest_on_limit: row.get::<_, i64>(9)? != 0,
                lock_mac_on_first_login: row.get::<_, i64>(10)? != 0,
                custom_rate_limit: row.get(11)?,
                address_list: row.get(12)?,
                allowed_hours_json: row.get(13)?,
                created_at: row.get(14)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn query_all_sectors(conn: &Connection) -> Result<Vec<Sector>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, match_type, match_value, nas_id, notes FROM sectors ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(Sector {
                id: row.get(0)?,
                name: row.get(1)?,
                match_type: row.get(2)?,
                match_value: row.get(3)?,
                nas_id: row.get(4)?,
                notes: row.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn query_system_settings(conn: &Connection) -> Result<SystemSettings> {
    let mut stmt = conn.prepare("SELECT key, value FROM system_settings")?;
    let mut map = HashMap::new();
    let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
    for row in rows {
        let (k, v) = row?;
        map.insert(k, v);
    }
    Ok(SystemSettings::from_map(&map))
}

fn query_persisted_active_sessions(conn: &Connection) -> Result<Vec<ActiveSession>> {
    let mut stmt = conn.prepare(
        "SELECT a.acct_session_id, a.nas_id, a.nas_ip, a.username, a.voucher_id,
                v.profile_id, v.reseller_id, a.framed_ip, a.calling_station_id,
                a.called_station_id, a.nas_port_id, a.sector_id, a.started_at,
                a.last_interim_at, a.session_time_sec, a.bytes_in, a.bytes_out,
                v.uptime_used_sec, (v.bytes_in + v.bytes_out),
                CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                v.expires_at
         FROM active_sessions a
         JOIN vouchers v ON v.id = a.voucher_id
         JOIN profiles p ON p.id = v.profile_id",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ActiveSession {
                acct_session_id: row.get(0)?,
                nas_id: row.get(1)?,
                nas_ip: row.get(2)?,
                username: row.get(3)?,
                voucher_id: row.get(4)?,
                profile_id: row.get(5)?,
                reseller_id: row.get(6)?,
                framed_ip: row.get(7)?,
                calling_station_id: row.get(8)?,
                called_station_id: row.get(9)?,
                nas_port_id: row.get(10)?,
                sector_id: row.get(11)?,
                started_at: row.get(12)?,
                last_interim_at: row.get(13)?,
                session_time_sec: row.get(14)?,
                bytes_in: row.get(15)?,
                bytes_out: row.get(16)?,
                base_uptime_used_sec: row.get(17)?,
                base_bytes_used: row.get(18)?,
                uptime_limit_sec: row.get(19)?,
                quota_limit_bytes: row.get(20)?,
                expires_at: row.get(21)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn evaluate_voucher_expiry(
    status: &str,
    uptime_used: i64,
    bytes_used: i64,
    uptime_limit: i64,
    quota_limit: i64,
    expires_at: Option<i64>,
    now: i64,
) -> (&'static str, Option<i64>) {
    if status == "disabled" {
        return ("disabled", None);
    }
    if let Some(exp) = expires_at {
        if now >= exp {
            return ("expired_validity", Some(now));
        }
    }
    if uptime_limit > 0 && uptime_used >= uptime_limit {
        return ("expired_uptime", Some(now));
    }
    if quota_limit > 0 && bytes_used >= quota_limit {
        return ("expired_quota", Some(now));
    }
    ("active", None)
}

fn migrate_voucher_after_session_tx(
    tx: &rusqlite::Transaction<'_>,
    voucher_id: i64,
    add_duration: i64,
    add_in: i64,
    add_out: i64,
    now: i64,
    stat_date: &str,
    sector_id: Option<i64>,
) -> Result<()> {
    tx.execute(
        "UPDATE vouchers
         SET uptime_used_sec = uptime_used_sec + ?2,
             bytes_in = bytes_in + ?3,
             bytes_out = bytes_out + ?4
         WHERE id = ?1",
        params![voucher_id, add_duration.max(0), add_in.max(0), add_out.max(0)],
    )?;

    let info = tx
        .query_row(
            "SELECT v.status, v.uptime_used_sec, (v.bytes_in + v.bytes_out),
                    CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                    CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                    v.expires_at, v.profile_id, v.reseller_id
             FROM vouchers v
             JOIN profiles p ON p.id = v.profile_id
             WHERE v.id = ?1",
            params![voucher_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()?;

    if let Some((status, uptime_used, bytes_used, uptime_limit, quota_limit, expires_at, profile_id, reseller_id)) = info {
        let (next_status, expired_at) = evaluate_voucher_expiry(
            &status,
            uptime_used,
            bytes_used,
            uptime_limit,
            quota_limit,
            expires_at,
            now,
        );
        if next_status != status {
            tx.execute(
                "UPDATE vouchers SET status = ?2, expired_at = COALESCE(expired_at, ?3) WHERE id = ?1",
                params![voucher_id, next_status, expired_at],
            )?;
        }

        let total_delta_bytes = add_in.max(0).saturating_add(add_out.max(0));
        if total_delta_bytes > 0 {
            tx.execute(
                "INSERT INTO daily_stats (stat_date, profile_id, reseller_id, sector_id, activated_count, activated_revenue, total_bytes)
                 VALUES (?1, ?2, ?3, ?4, 0, 0, ?5)
                 ON CONFLICT(stat_date, profile_id, reseller_id, sector_id)
                 DO UPDATE SET total_bytes = total_bytes + excluded.total_bytes",
                params![
                    stat_date,
                    profile_id,
                    reseller_id.unwrap_or(0),
                    sector_id.unwrap_or(0),
                    total_delta_bytes
                ],
            )?;
        }
    }
    Ok(())
}

fn handle_write_cmd(conn: &mut Connection, cmd: DbWriteCmd) {
    match cmd {
        DbWriteCmd::SeedAdminIfEmpty {
            username,
            password_hash,
            now,
            reply,
        } => {
            let res = (|| -> Result<()> {
                let count: i64 = conn.query_row("SELECT COUNT(*) FROM admin_users", [], |r| r.get(0))?;
                if count == 0 {
                    conn.execute(
                        "INSERT INTO admin_users (username, password_hash, role, is_active, created_at)
                         VALUES (?1, ?2, 'owner', 1, ?3)",
                        params![username, password_hash, now],
                    )?;
                }
                Ok(())
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateNas { input, now, reply } => {
            let res = (|| -> Result<NasClient> {
                conn.execute(
                    "INSERT INTO nas_clients (name, ip_address, nas_identifier, secret, ros_version, coa_port, require_msg_auth, is_active, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        input.name,
                        input.ip_address,
                        input.nas_identifier,
                        input.secret,
                        input.ros_version,
                        input.coa_port as i64,
                        if input.require_msg_auth { 1 } else { 0 },
                        if input.is_active { 1 } else { 0 },
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                Ok(NasClient {
                    id,
                    name: input.name,
                    ip_address: input.ip_address,
                    nas_identifier: input.nas_identifier,
                    secret: input.secret,
                    ros_version: input.ros_version,
                    coa_port: input.coa_port,
                    require_msg_auth: input.require_msg_auth,
                    is_active: input.is_active,
                    created_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateNas { id, input, reply } => {
            let res = (|| -> Result<NasClient> {
                let existing_secret: String = conn.query_row(
                    "SELECT secret FROM nas_clients WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                let final_secret = if input.secret.trim().is_empty() {
                    existing_secret
                } else {
                    input.secret
                };
                conn.execute(
                    "UPDATE nas_clients
                     SET name = ?2, ip_address = ?3, nas_identifier = ?4, secret = ?5,
                         ros_version = ?6, coa_port = ?7, require_msg_auth = ?8, is_active = ?9
                     WHERE id = ?1",
                    params![
                        id,
                        input.name,
                        input.ip_address,
                        input.nas_identifier,
                        final_secret,
                        input.ros_version,
                        input.coa_port as i64,
                        if input.require_msg_auth { 1 } else { 0 },
                        if input.is_active { 1 } else { 0 },
                    ],
                )?;
                let created_at: i64 = conn.query_row(
                    "SELECT created_at FROM nas_clients WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                Ok(NasClient {
                    id,
                    name: input.name,
                    ip_address: input.ip_address,
                    nas_identifier: input.nas_identifier,
                    secret: final_secret,
                    ros_version: input.ros_version,
                    coa_port: input.coa_port,
                    require_msg_auth: input.require_msg_auth,
                    is_active: input.is_active,
                    created_at,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeleteNas { id, reply } => {
            let res = conn
                .execute("DELETE FROM nas_clients WHERE id = ?1", params![id])
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateProfile { input, now, reply } => {
            let res = (|| -> Result<Profile> {
                conn.execute(
                    "INSERT INTO profiles (name, mikrotik_group, price, validity_sec, validity_mode, uptime_limit_sec,
                                           quota_limit_bytes, shared_users, kick_oldest_on_limit, lock_mac_on_first_login,
                                           custom_rate_limit, address_list, allowed_hours_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        input.name,
                        input.mikrotik_group,
                        input.price,
                        input.validity_sec,
                        input.validity_mode,
                        input.uptime_limit_sec,
                        input.quota_limit_bytes,
                        input.shared_users,
                        if input.kick_oldest_on_limit { 1 } else { 0 },
                        if input.lock_mac_on_first_login { 1 } else { 0 },
                        input.custom_rate_limit,
                        input.address_list,
                        input.allowed_hours_json,
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                Ok(Profile {
                    id,
                    name: input.name,
                    mikrotik_group: input.mikrotik_group,
                    price: input.price,
                    validity_sec: input.validity_sec,
                    validity_mode: input.validity_mode,
                    uptime_limit_sec: input.uptime_limit_sec,
                    quota_limit_bytes: input.quota_limit_bytes,
                    shared_users: input.shared_users,
                    kick_oldest_on_limit: input.kick_oldest_on_limit,
                    lock_mac_on_first_login: input.lock_mac_on_first_login,
                    custom_rate_limit: input.custom_rate_limit,
                    address_list: input.address_list,
                    allowed_hours_json: input.allowed_hours_json,
                    created_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateProfile { id, input, reply } => {
            let res = (|| -> Result<Profile> {
                conn.execute(
                    "UPDATE profiles
                     SET name = ?2, mikrotik_group = ?3, price = ?4, validity_sec = ?5, validity_mode = ?6,
                         uptime_limit_sec = ?7, quota_limit_bytes = ?8, shared_users = ?9,
                         kick_oldest_on_limit = ?10, lock_mac_on_first_login = ?11,
                         custom_rate_limit = ?12, address_list = ?13, allowed_hours_json = ?14
                     WHERE id = ?1",
                    params![
                        id,
                        input.name,
                        input.mikrotik_group,
                        input.price,
                        input.validity_sec,
                        input.validity_mode,
                        input.uptime_limit_sec,
                        input.quota_limit_bytes,
                        input.shared_users,
                        if input.kick_oldest_on_limit { 1 } else { 0 },
                        if input.lock_mac_on_first_login { 1 } else { 0 },
                        input.custom_rate_limit,
                        input.address_list,
                        input.allowed_hours_json,
                    ],
                )?;
                let created_at: i64 = conn.query_row(
                    "SELECT created_at FROM profiles WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                Ok(Profile {
                    id,
                    name: input.name,
                    mikrotik_group: input.mikrotik_group,
                    price: input.price,
                    validity_sec: input.validity_sec,
                    validity_mode: input.validity_mode,
                    uptime_limit_sec: input.uptime_limit_sec,
                    quota_limit_bytes: input.quota_limit_bytes,
                    shared_users: input.shared_users,
                    kick_oldest_on_limit: input.kick_oldest_on_limit,
                    lock_mac_on_first_login: input.lock_mac_on_first_login,
                    custom_rate_limit: input.custom_rate_limit,
                    address_list: input.address_list,
                    allowed_hours_json: input.allowed_hours_json,
                    created_at,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeleteProfile { id, reply } => {
            let res = conn
                .execute("DELETE FROM profiles WHERE id = ?1", params![id])
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateSector { input, reply } => {
            let res = (|| -> Result<Sector> {
                conn.execute(
                    "INSERT INTO sectors (name, match_type, match_value, nas_id, notes)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![input.name, input.match_type, input.match_value, input.nas_id, input.notes],
                )?;
                let id = conn.last_insert_rowid();
                Ok(Sector {
                    id,
                    name: input.name,
                    match_type: input.match_type,
                    match_value: input.match_value,
                    nas_id: input.nas_id,
                    notes: input.notes,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeleteSector { id, reply } => {
            let res = conn
                .execute("DELETE FROM sectors WHERE id = ?1", params![id])
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateBatchAndVouchers {
            batch_code,
            profile_id,
            reseller_id,
            prefix,
            unit_price,
            vouchers,
            now,
            reply,
        } => {
            let res = (|| -> Result<BatchPrintResponse> {
                let tx = conn.transaction()?;
                let (profile_name, mikrotik_group, validity_sec, uptime_limit_sec, quota_limit_bytes): (
                    String,
                    String,
                    i64,
                    i64,
                    i64,
                ) = tx.query_row(
                    "SELECT name, mikrotik_group, validity_sec, uptime_limit_sec, quota_limit_bytes
                     FROM profiles WHERE id = ?1",
                    params![profile_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )?;

                let quantity = vouchers.len() as i64;
                tx.execute(
                    "INSERT INTO batches (batch_code, profile_id, reseller_id, prefix, quantity, unit_price, is_frozen, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
                    params![batch_code, profile_id, reseller_id, prefix, quantity, unit_price, now],
                )?;
                let batch_id = tx.last_insert_rowid();

                let mut cards = Vec::with_capacity(vouchers.len());
                {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO vouchers (username, username_norm, password, profile_id, batch_id, reseller_id,
                                               status, created_at, expires_at, source)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unused', ?7, ?8, 'local')",
                    )?;
                    for v in &vouchers {
                        stmt.execute(params![
                            v.username,
                            v.username_norm,
                            v.password,
                            profile_id,
                            batch_id,
                            reseller_id,
                            now,
                            v.expires_at
                        ])?;
                        cards.push(PrintVoucherCard {
                            username: v.username.clone(),
                            password: v.password.clone(),
                            profile_name: profile_name.clone(),
                            mikrotik_group: mikrotik_group.clone(),
                            price: unit_price,
                            validity_sec,
                            uptime_limit_sec,
                            quota_limit_bytes,
                            batch_code: batch_code.clone(),
                            status: "unused".to_string(),
                        });
                    }
                }
                tx.commit()?;
                Ok(BatchPrintResponse {
                    batch_id,
                    batch_code,
                    profile_name,
                    unit_price,
                    quantity,
                    created_at: now,
                    cards,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::SetBatchFrozen {
            batch_id,
            is_frozen,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE batches SET is_frozen = ?2 WHERE id = ?1",
                    params![batch_id, if is_frozen { 1 } else { 0 }],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::SetVoucherStatus {
            voucher_id,
            status,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE vouchers SET status = ?2 WHERE id = ?1",
                    params![voucher_id, status],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::UnlockVoucherMac { voucher_id, reply } => {
            let res = conn
                .execute(
                    "UPDATE vouchers SET locked_mac = NULL WHERE id = ?1",
                    params![voucher_id],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateSettings { settings, reply } => {
            let res = (|| -> Result<()> {
                let tx = conn.transaction()?;
                {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO system_settings (key, value) VALUES (?1, ?2)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    )?;
                    for (k, v) in settings {
                        stmt.execute(params![k, v])?;
                    }
                }
                tx.commit()?;
                Ok(())
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::ActivateVoucher {
            voucher_id,
            first_login_at,
            expires_at,
            locked_mac,
            activation_sector_id,
            stat_date,
            profile_id,
            reseller_id,
            unit_price,
            reply,
        } => {
            let res = (|| -> Result<()> {
                let tx = conn.transaction()?;
                let changed = tx.execute(
                    "UPDATE vouchers
                     SET status = 'active',
                         first_login_at = COALESCE(first_login_at, ?2),
                         expires_at = COALESCE(expires_at, ?3),
                         locked_mac = COALESCE(locked_mac, ?4),
                         activation_sector_id = COALESCE(activation_sector_id, ?5)
                     WHERE id = ?1 AND status = 'unused'",
                    params![
                        voucher_id,
                        first_login_at,
                        expires_at,
                        locked_mac,
                        activation_sector_id
                    ],
                )?;

                if changed > 0 {
                    tx.execute(
                        "INSERT INTO daily_stats (stat_date, profile_id, reseller_id, sector_id, activated_count, activated_revenue, total_bytes)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, 0)
                         ON CONFLICT(stat_date, profile_id, reseller_id, sector_id)
                         DO UPDATE SET activated_count = activated_count + 1,
                                       activated_revenue = activated_revenue + excluded.activated_revenue",
                        params![
                            stat_date,
                            profile_id,
                            reseller_id.unwrap_or(0),
                            activation_sector_id.unwrap_or(0),
                            unit_price
                        ],
                    )?;
                } else if let Some(mac) = locked_mac {
                    tx.execute(
                        "UPDATE vouchers SET locked_mac = COALESCE(locked_mac, ?2) WHERE id = ?1",
                        params![voucher_id, mac],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::MarkVoucherStatus {
            voucher_id,
            status,
            expired_at,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE vouchers SET status = ?2, expired_at = COALESCE(expired_at, ?3)
                     WHERE id = ?1 AND status IN ('unused', 'active')",
                    params![voucher_id, status, expired_at],
                )
                .map(|_| ())
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::StopSession { cmd, reply } => {
            let res = (|| -> Result<bool> {
                let tx = conn.transaction()?;
                let already_stopped: bool = tx.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM session_history
                        WHERE acct_session_id = ?1 AND nas_id = ?2 AND stopped_at >= ?3
                    )",
                    params![cmd.acct_session_id, cmd.nas_id, cmd.started_at],
                    |r| r.get(0),
                )?;

                tx.execute(
                    "DELETE FROM active_sessions WHERE acct_session_id = ?1 AND nas_id = ?2",
                    params![cmd.acct_session_id, cmd.nas_id],
                )?;

                if already_stopped {
                    tx.commit()?;
                    return Ok(false);
                }

                tx.execute(
                    "INSERT INTO session_history (
                        acct_session_id, nas_id, username, voucher_id, nas_ip, sector_id,
                        framed_ip, calling_station_id, started_at, stopped_at, duration_sec,
                        bytes_in, bytes_out, terminate_cause
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        cmd.acct_session_id,
                        cmd.nas_id,
                        cmd.username,
                        cmd.voucher_id,
                        cmd.nas_ip,
                        cmd.sector_id,
                        cmd.framed_ip,
                        cmd.calling_station_id,
                        cmd.started_at,
                        cmd.stopped_at,
                        cmd.duration_sec.max(0),
                        cmd.bytes_in.max(0),
                        cmd.bytes_out.max(0),
                        cmd.terminate_cause
                    ],
                )?;

                migrate_voucher_after_session_tx(
                    &tx,
                    cmd.voucher_id,
                    cmd.duration_sec,
                    cmd.bytes_in,
                    cmd.bytes_out,
                    cmd.stopped_at,
                    &cmd.stat_date,
                    cmd.sector_id,
                )?;

                tx.commit()?;
                Ok(true)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::FlushNasReset {
            nas_id,
            sessions,
            now,
            stat_date,
            reply,
        } => {
            let res = migrate_session_list_tx(conn, Some(nas_id), sessions, now, &stat_date, "NAS-Reboot");
            let _ = reply.send(res);
        }
        DbWriteCmd::ExpireStaleSessions {
            sessions,
            now,
            stat_date,
            reply,
        } => {
            let res = migrate_session_list_tx(conn, None, sessions, now, &stat_date, "Stale-Timeout");
            let _ = reply.send(res);
        }
        DbWriteCmd::BatchFlush {
            active_sessions,
            auth_logs,
            last_known_time,
            expired_vouchers,
            reply,
        } => {
            let res = (|| -> Result<()> {
                let tx = conn.transaction()?;

                if !active_sessions.is_empty() {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO active_sessions (
                            acct_session_id, nas_id, nas_ip, username, voucher_id,
                            framed_ip, calling_station_id, called_station_id, nas_port_id,
                            sector_id, started_at, last_interim_at, session_time_sec, bytes_in, bytes_out
                         )
                         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
                         WHERE NOT EXISTS (
                            SELECT 1 FROM session_history h
                            WHERE h.acct_session_id = ?1 AND h.nas_id = ?2 AND h.stopped_at >= ?11
                         )
                         ON CONFLICT(acct_session_id, nas_id) DO UPDATE SET
                            last_interim_at = MAX(active_sessions.last_interim_at, excluded.last_interim_at),
                            session_time_sec = MAX(active_sessions.session_time_sec, excluded.session_time_sec),
                            bytes_in = MAX(active_sessions.bytes_in, excluded.bytes_in),
                            bytes_out = MAX(active_sessions.bytes_out, excluded.bytes_out),
                            framed_ip = COALESCE(excluded.framed_ip, active_sessions.framed_ip)",
                    )?;
                    for s in &active_sessions {
                        stmt.execute(params![
                            s.acct_session_id,
                            s.nas_id,
                            s.nas_ip,
                            s.username,
                            s.voucher_id,
                            s.framed_ip,
                            s.calling_station_id,
                            s.called_station_id,
                            s.nas_port_id,
                            s.sector_id,
                            s.started_at,
                            s.last_interim_at,
                            s.session_time_sec,
                            s.bytes_in,
                            s.bytes_out,
                        ])?;
                    }
                }

                if !auth_logs.is_empty() {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO auth_logs (username, nas_ip, calling_station_id, result, reason, hit_count, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    )?;
                    for log in &auth_logs {
                        stmt.execute(params![
                            log.username,
                            log.nas_ip,
                            log.calling_station_id,
                            log.result,
                            log.reason,
                            log.hit_count,
                            log.created_at
                        ])?;
                    }
                }

                if !expired_vouchers.is_empty() {
                    let mut stmt = tx.prepare_cached(
                        "UPDATE vouchers SET status = ?2, expired_at = COALESCE(expired_at, ?3)
                         WHERE id = ?1 AND status IN ('unused', 'active')",
                    )?;
                    for (vid, st, exp_at) in &expired_vouchers {
                        stmt.execute(params![vid, st, exp_at])?;
                    }
                }

                if last_known_time > 0 {
                    tx.execute(
                        "INSERT INTO system_settings (key, value) VALUES ('last_known_time', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![last_known_time.to_string()],
                    )?;
                }

                tx.commit()?;
                Ok(())
            })();
            if let Err(ref e) = res {
                error!(error = %e, "BatchFlush failed");
            }
            let _ = reply.send(res);
        }
        DbWriteCmd::InsertAuditLog {
            admin_id,
            action,
            target,
            details_json,
            now,
        } => {
            if let Err(e) = conn.execute(
                "INSERT INTO audit_logs (admin_id, action, target, details_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![admin_id, action, target, details_json, now],
            ) {
                warn!(error = %e, "Failed to insert audit log");
            }
        }
        DbWriteCmd::Shutdown(_) => unreachable!(),
    }
}

fn migrate_session_list_tx(
    conn: &mut Connection,
    nas_id_scope: Option<i64>,
    sessions: Vec<ActiveSession>,
    now: i64,
    stat_date: &str,
    terminate_cause: &str,
) -> Result<usize> {
    let tx = conn.transaction()?;
    let mut merged: HashMap<(String, i64), ActiveSession> = HashMap::new();
    for s in sessions {
        merged.insert((s.acct_session_id.clone(), s.nas_id), s);
    }

    if let Some(nid) = nas_id_scope {
        let mut stmt = tx.prepare(
            "SELECT a.acct_session_id, a.nas_id, a.nas_ip, a.username, a.voucher_id,
                    v.profile_id, v.reseller_id, a.framed_ip, a.calling_station_id,
                    a.called_station_id, a.nas_port_id, a.sector_id, a.started_at,
                    a.last_interim_at, a.session_time_sec, a.bytes_in, a.bytes_out
             FROM active_sessions a
             JOIN vouchers v ON v.id = a.voucher_id
             WHERE a.nas_id = ?1",
        )?;
        let db_rows = stmt.query_map(params![nid], |row| {
            Ok(ActiveSession {
                acct_session_id: row.get(0)?,
                nas_id: row.get(1)?,
                nas_ip: row.get(2)?,
                username: row.get(3)?,
                voucher_id: row.get(4)?,
                profile_id: row.get(5)?,
                reseller_id: row.get(6)?,
                framed_ip: row.get(7)?,
                calling_station_id: row.get(8)?,
                called_station_id: row.get(9)?,
                nas_port_id: row.get(10)?,
                sector_id: row.get(11)?,
                started_at: row.get(12)?,
                last_interim_at: row.get(13)?,
                session_time_sec: row.get(14)?,
                bytes_in: row.get(15)?,
                bytes_out: row.get(16)?,
                base_uptime_used_sec: 0,
                base_bytes_used: 0,
                uptime_limit_sec: 0,
                quota_limit_bytes: 0,
                expires_at: None,
            })
        })?;
        for row in db_rows {
            let s = row?;
            merged
                .entry((s.acct_session_id.clone(), s.nas_id))
                .and_modify(|cur| {
                    cur.session_time_sec = cur.session_time_sec.max(s.session_time_sec);
                    cur.bytes_in = cur.bytes_in.max(s.bytes_in);
                    cur.bytes_out = cur.bytes_out.max(s.bytes_out);
                })
                .or_insert(s);
        }
    }

    let mut migrated = 0usize;
    for s in merged.into_values() {
        let already_stopped: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM session_history
                WHERE acct_session_id = ?1 AND nas_id = ?2 AND stopped_at >= ?3
            )",
            params![s.acct_session_id, s.nas_id, s.started_at],
            |r| r.get(0),
        )?;

        tx.execute(
            "DELETE FROM active_sessions WHERE acct_session_id = ?1 AND nas_id = ?2",
            params![s.acct_session_id, s.nas_id],
        )?;

        if already_stopped {
            continue;
        }

        tx.execute(
            "INSERT INTO session_history (
                acct_session_id, nas_id, username, voucher_id, nas_ip, sector_id,
                framed_ip, calling_station_id, started_at, stopped_at, duration_sec,
                bytes_in, bytes_out, terminate_cause
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                s.acct_session_id,
                s.nas_id,
                s.username,
                s.voucher_id,
                s.nas_ip,
                s.sector_id,
                s.framed_ip,
                s.calling_station_id,
                s.started_at,
                now,
                s.session_time_sec.max(0),
                s.bytes_in.max(0),
                s.bytes_out.max(0),
                terminate_cause
            ],
        )?;

        migrate_voucher_after_session_tx(
            &tx,
            s.voucher_id,
            s.session_time_sec,
            s.bytes_in,
            s.bytes_out,
            now,
            stat_date,
            s.sector_id,
        )?;
        migrated += 1;
    }

    if let Some(nid) = nas_id_scope {
        tx.execute("DELETE FROM active_sessions WHERE nas_id = ?1", params![nid])?;
    }

    tx.commit()?;
    Ok(migrated)
}
