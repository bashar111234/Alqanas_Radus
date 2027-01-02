pub mod migrations;

use crate::importer::um_v6::ParsedImportBundle;
use crate::importer::{
    ImportExecuteResponse, ImportPreviewResponse, ImportStatusCounts, ImportedProfileSpec,
};
use crate::models::{
    ActiveSession, AdminUser, AdminUserView, AuditLogItem, AuthLogFlushItem, AuthLogView,
    BatchPrintLogItem, BatchPrintResponse, BatchSummary, CardTemplate, CleanupFilter,
    CleanupPreviewResponse, DailyPosSummaryRow, DailyProfileSummaryRow, DailySectorSummaryRow,
    DailyTelegramSummary, DashboardStats, ExportVoucherSpec, ExtendedVoucherInfo,
    FinancialLedgerEntry, HistoricalSessionInsert, ImportOptions, MaintenanceRunReport,
    MaintenanceStatus, NasClient, NewVoucherInsert, PosPoint, PrintVoucherCard, Profile,
    ProfileUmExtras, ProfileView, Promotion, QueuedProfileItem, Sector, SessionHistoryFilter,
    SessionHistoryResponse, SessionHistoryRow, SessionHistoryTotals, SettlementResult,
    SmartAlertItem, SystemSettings, VoucherDetailResponse, VoucherListItem, VoucherLookupRow,
    VoucherSessionHistoryItem, VoucherUmExtras,
};
use crate::time_guard::date_str_in_tz;
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tracing::{error, info, warn};

/// Read-Only SQLite WAL connection pool for non-blocking queries & reprints.
pub struct ReadPool {
    db_path: PathBuf,
    size: usize,
    sem: Semaphore,
    conns: Mutex<Vec<Connection>>,
}

fn open_ro_connections(db_path: &Path, count: usize) -> Result<Vec<Connection>> {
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
    Ok(conns)
}

impl ReadPool {
    pub fn open(db_path: &Path, size: usize) -> Result<Self> {
        let count = size.clamp(1, 16);
        let conns = open_ro_connections(db_path, count)?;
        Ok(Self {
            db_path: db_path.to_path_buf(),
            size: count,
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

#[derive(Debug, Default)]
pub struct ProfileInput {
    pub name: String,
    pub mikrotik_group: String,
    pub price: f64,
    pub accounting_price: f64,
    pub printed_price: f64,
    pub commission_value: f64,
    pub commission_mode: String,
    pub validity_sec: i64,
    pub validity_mode: String,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub shared_users: i64,
    pub kick_oldest_on_limit: bool,
    pub lock_mac_on_first_login: bool,
    pub custom_rate_limit: Option<String>,
    pub rate_down_kbps: i64,
    pub rate_up_kbps: i64,
    pub address_list: Option<String>,
    pub allowed_hours_json: Option<String>,
    pub time_window_enabled: bool,
    pub stock_alert_enabled: bool,
    pub stock_warn_percent: i64,
    pub stock_critical_percent: i64,
    pub default_template_id: Option<i64>,
    pub download_limit_bytes: i64,
    pub upload_limit_bytes: i64,
    pub framed_pool: Option<String>,
    pub acct_interim_interval: Option<i64>,
    pub allowed_nas_id: Option<i64>,
}

#[derive(Debug, Default)]
pub struct PosInput {
    pub name: String,
    pub pos_code: Option<String>,
    pub pos_type: String,
    pub phone: Option<String>,
    pub location: Option<String>,
    pub commission_percent: f64,
    pub commission_mode: String,
    pub alerts_enabled: bool,
    pub card_prefix: Option<String>,
    pub card_suffix: Option<String>,
    pub is_active: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Default)]
pub struct PromotionInput {
    pub name: String,
    pub promo_type: String,
    pub every_n: i64,
    pub free_count: i64,
    pub bonus_code_prefix: Option<String>,
    pub bonus_note: Option<String>,
    pub is_active: bool,
}

#[derive(Debug, Default, Clone)]
pub struct VoucherFilterParams {
    pub search: Option<String>,
    pub status: Option<String>,
    pub profile_id: Option<i64>,
    pub batch_id: Option<i64>,
    pub reseller_id: Option<i64>,
    pub is_archived: Option<bool>,
    pub expired_only: bool,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
    pub limit: i64,
    pub offset: i64,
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
    pub called_station_id: Option<String>,
    pub nas_port_id: Option<String>,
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
    UpdateSectorNameNotes {
        id: i64,
        name: String,
        notes: Option<String>,
        reply: oneshot::Sender<Result<Option<Sector>>>,
    },
    EnsureAutoSector {
        match_value: String,
        now: i64,
        reply: oneshot::Sender<Result<(i64, Vec<Sector>)>>,
    },
    TouchSectorLastSeen {
        sector_id: i64,
        now: i64,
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
        suffix: Option<String>,
        note: Option<String>,
        promo_id: Option<i64>,
        append_batch_id: Option<i64>,
        unit_price: f64,
        template_id: Option<i64>,
        printed_by: Option<i64>,
        vouchers: Vec<NewVoucherInsert>,
        now: i64,
        reply: oneshot::Sender<Result<BatchPrintResponse>>,
    },
    RecordBatchPrint {
        batch_id: i64,
        template_id: Option<i64>,
        print_mode: String,
        cards_count: i64,
        printed_by: Option<i64>,
        now: i64,
        reply: oneshot::Sender<Result<i64>>,
    },
    SetBatchFrozen {
        batch_id: i64,
        is_frozen: bool,
        reply: oneshot::Sender<Result<bool>>,
    },
    SetBatchArchived {
        batch_id: i64,
        is_archived: bool,
        reply: oneshot::Sender<Result<bool>>,
    },
    SetVouchersArchived {
        voucher_ids: Vec<i64>,
        is_archived: bool,
        reply: oneshot::Sender<Result<usize>>,
    },
    BulkDeleteVouchers {
        voucher_ids: Vec<i64>,
        reply: oneshot::Sender<Result<(usize, usize)>>,
    },
    TouchVoucherLastLogin {
        voucher_id: i64,
        now: i64,
    },
    UpdateVoucherLastSeen {
        voucher_id: i64,
        last_ip: Option<String>,
        last_mac: Option<String>,
        now: i64,
    },
    CreatePos {
        input: PosInput,
        now: i64,
        reply: oneshot::Sender<Result<PosPoint>>,
    },
    UpdatePos {
        id: i64,
        input: PosInput,
        reply: oneshot::Sender<Result<PosPoint>>,
    },
    DeletePos {
        id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    CreatePromotion {
        input: PromotionInput,
        now: i64,
        reply: oneshot::Sender<Result<Promotion>>,
    },
    UpdatePromotion {
        id: i64,
        input: PromotionInput,
        reply: oneshot::Sender<Result<Promotion>>,
    },
    DeletePromotion {
        id: i64,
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
    CreateSingleVoucher {
        username: String,
        username_norm: String,
        password: Option<String>,
        profile_id: i64,
        lock_mac_override: Option<i64>,
        expires_at: Option<i64>,
        download_limit_bytes: i64,
        upload_limit_bytes: i64,
        framed_ip_address: Option<String>,
        framed_pool: Option<String>,
        allowed_nas_id: Option<i64>,
        now: i64,
        reply: oneshot::Sender<Result<i64>>,
    },
    UpdateVoucherDetails {
        voucher_id: i64,
        password: Option<String>,
        profile_id: i64,
        lock_mac_override: Option<i64>,
        download_limit_bytes: i64,
        upload_limit_bytes: i64,
        framed_ip_address: Option<String>,
        framed_pool: Option<String>,
        allowed_nas_id: Option<i64>,
        reply: oneshot::Sender<Result<bool>>,
    },
    ResetVoucherCounters {
        voucher_id: i64,
        clear_mac: bool,
        reply: oneshot::Sender<Result<(String, String)>>,
    },
    AddQueuedProfile {
        voucher_id: i64,
        profile_id: i64,
        sort_order: Option<i64>,
        now: i64,
        reply: oneshot::Sender<Result<QueuedProfileItem>>,
    },
    DeleteQueuedProfile {
        voucher_id: i64,
        item_id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    TryPromoteQueuedProfile {
        voucher_id: i64,
        now: i64,
        reply: oneshot::Sender<Result<Option<QueuedProfileItem>>>,
    },
    DeleteSingleVoucher {
        voucher_id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    ExtendVoucher {
        voucher_id: i64,
        add_uptime_sec: i64,
        add_quota_bytes: i64,
        add_validity_sec: i64,
        new_expires_at: Option<i64>,
        reactivate: bool,
        now: i64,
        reply: oneshot::Sender<Result<ExtendedVoucherInfo>>,
    },
    SeedDefaultTemplatesIfEmpty {
        now: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    CreateTemplate {
        name: String,
        template_type: String,
        config_json: String,
        now: i64,
        reply: oneshot::Sender<Result<CardTemplate>>,
    },
    UpdateTemplate {
        id: i64,
        name: String,
        template_type: String,
        config_json: String,
        now: i64,
        reply: oneshot::Sender<Result<CardTemplate>>,
    },
    SetTemplateImage {
        id: i64,
        side: String,
        image_path: Option<String>,
        now: i64,
        reply: oneshot::Sender<Result<CardTemplate>>,
    },
    DeleteTemplate {
        id: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    CleanupVouchers {
        filter: CleanupFilter,
        now: i64,
        reply: oneshot::Sender<Result<usize>>,
    },
    CleanupOldLogs {
        session_history_days: i64,
        auth_logs_days: i64,
        now: i64,
        reply: oneshot::Sender<Result<(usize, usize)>>,
    },
    ExecuteImport {
        source: String,
        bundle: ParsedImportBundle,
        duplicate_policy: String,
        profile_map: HashMap<String, i64>,
        batch_code: String,
        options: ImportOptions,
        now: i64,
        reply: oneshot::Sender<Result<(ImportExecuteResponse, Vec<Profile>)>>,
    },
    ExecuteSqldbImport {
        source: String,
        bundle: ParsedImportBundle,
        duplicate_policy: String,
        profile_map: HashMap<String, i64>,
        batch_code: String,
        options: ImportOptions,
        profile_extras: HashMap<String, ProfileUmExtras>,
        voucher_extras: HashMap<String, VoucherUmExtras>,
        historical_sessions: Vec<HistoricalSessionInsert>,
        retired_codes: Vec<String>,
        now: i64,
        reply: oneshot::Sender<Result<(ImportExecuteResponse, Vec<Profile>, usize)>>,
    },
    RunVacuum {
        now: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    CreateBackup {
        dest_path: PathBuf,
        now: i64,
        reply: oneshot::Sender<Result<u64>>,
    },
    AutoArchiveConsumedBatches {
        reply: oneshot::Sender<Result<usize>>,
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
    CleanupCustomStaleSessions {
        sessions: Vec<ActiveSession>,
        now: i64,
        stat_date: String,
        reply: oneshot::Sender<Result<usize>>,
    },
    RunMaintenance {
        tz_name: String,
        purge_expired_days: i64,
        purge_logs_days: i64,
        now: i64,
        reply: oneshot::Sender<Result<MaintenanceRunReport>>,
    },
    HotRestoreDatabase {
        staged_db_path: PathBuf,
        staged_assets_dir: PathBuf,
        assets_dir: PathBuf,
        backup_safety_path: PathBuf,
        reply: oneshot::Sender<Result<()>>,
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
    CreateAdminUser {
        username: String,
        password_hash: String,
        role: String,
        reseller_id: Option<i64>,
        is_active: bool,
        now: i64,
        reply: oneshot::Sender<Result<AdminUserView>>,
    },
    UpdateAdminUser {
        id: i64,
        role: String,
        reseller_id: Option<i64>,
        is_active: bool,
        new_password_hash: Option<String>,
        reply: oneshot::Sender<Result<AdminUserView>>,
    },
    ExecuteSettlement {
        pos_id: i64,
        admin_id: i64,
        note: Option<String>,
        now: i64,
        reply: oneshot::Sender<Result<SettlementResult>>,
    },
    CreateLedgerEntry {
        entry_type: String,
        reseller_id: Option<i64>,
        batch_id: Option<i64>,
        amount: f64,
        category: Option<String>,
        note: Option<String>,
        admin_id: i64,
        now: i64,
        reply: oneshot::Sender<Result<FinancialLedgerEntry>>,
    },
    ReverseLedgerEntry {
        entry_id: i64,
        note: Option<String>,
        admin_id: i64,
        now: i64,
        reply: oneshot::Sender<Result<FinancialLedgerEntry>>,
    },
    UpsertSmartAlerts {
        alerts: Vec<SmartAlertItem>,
        clear_missing_stock: bool,
        active_stock_keys: Vec<String>,
        reply: oneshot::Sender<Result<Vec<SmartAlertItem>>>,
    },
    AckSmartAlert {
        id: i64,
        is_read: bool,
        reply: oneshot::Sender<Result<bool>>,
    },
    SnoozeSmartAlert {
        id: i64,
        snoozed_until: i64,
        reply: oneshot::Sender<Result<bool>>,
    },
    Shutdown(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct DbHandle {
    db_path: PathBuf,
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
                    handle_write_cmd(&mut conn, &writer_db_path, cmd);
                }
            })
            .context("Failed to spawn SQLite writer thread")?;

        init_rx
            .await
            .context("Writer thread initialization channel dropped")??;

        let read_pool = Arc::new(ReadPool::open(&db_path, read_pool_size)?);
        info!(db = %db_path.display(), read_pool_size, "SQLite WAL writer & read pool ready");

        Ok(Self {
            db_path,
            writer_tx,
            read_pool,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Safely swap the live SQLite database with a verified backup image, refresh ReadPool connections, and reload BootData.
    pub async fn hot_restore_database(
        &self,
        staged_db_path: PathBuf,
        staged_assets_dir: PathBuf,
        assets_dir: PathBuf,
        backup_safety_path: PathBuf,
    ) -> Result<BootData> {
        let _permits = self
            .read_pool
            .sem
            .acquire_many(self.read_pool.size as u32)
            .await
            .map_err(|_| anyhow!("ReadPool semaphore closed during restore"))?;
        {
            let mut conns = self.read_pool.conns.lock().unwrap();
            conns.clear();
        }

        let swap_res = self
            .send_write(|reply| DbWriteCmd::HotRestoreDatabase {
                staged_db_path,
                staged_assets_dir,
                assets_dir,
                backup_safety_path,
                reply,
            })
            .await;

        let refreshed = open_ro_connections(&self.read_pool.db_path, self.read_pool.size)?;
        {
            let mut conns = self.read_pool.conns.lock().unwrap();
            *conns = refreshed;
        }
        drop(_permits);

        swap_res?;
        self.load_boot_data().await
    }

    pub fn touch_sector_last_seen(&self, sector_id: i64, now: i64) {
        let _ = self
            .writer_tx
            .try_send(DbWriteCmd::TouchSectorLastSeen { sector_id, now });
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

    pub fn touch_voucher_last_login(&self, voucher_id: i64, now: i64) {
        let _ = self
            .writer_tx
            .try_send(DbWriteCmd::TouchVoucherLastLogin { voucher_id, now });
    }

    pub fn update_voucher_last_seen(
        &self,
        voucher_id: i64,
        last_ip: Option<String>,
        last_mac: Option<String>,
        now: i64,
    ) {
        let _ = self.writer_tx.try_send(DbWriteCmd::UpdateVoucherLastSeen {
            voucher_id,
            last_ip,
            last_mac,
            now,
        });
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
                    format!(
                        "SELECT v.id, v.username, v.username_norm, v.password, v.profile_id, v.batch_id, v.reseller_id,
                                v.status, v.uptime_used_sec, v.bytes_in, v.bytes_out, v.extra_uptime_sec,
                                v.extra_quota_bytes, v.lock_mac_override, v.locked_mac, v.created_at,
                                v.first_login_at, v.expires_at, v.expired_at, v.activation_sector_id,
                                COALESCE(b.is_frozen, 0),
                                v.download_limit_bytes, v.upload_limit_bytes,
                                v.framed_ip_address, v.framed_pool, v.allowed_nas_id,
                                {PROFILE_SELECT_COLS}
                         FROM vouchers v
                         JOIN profiles p ON p.id = v.profile_id
                         LEFT JOIN batches b ON b.id = v.batch_id
                         WHERE v.username_norm = ?1
                         ORDER BY CASE WHEN v.username = ?2 THEN 0 ELSE 1 END, v.id ASC
                         LIMIT 1"
                    )
                } else {
                    format!(
                        "SELECT v.id, v.username, v.username_norm, v.password, v.profile_id, v.batch_id, v.reseller_id,
                                v.status, v.uptime_used_sec, v.bytes_in, v.bytes_out, v.extra_uptime_sec,
                                v.extra_quota_bytes, v.lock_mac_override, v.locked_mac, v.created_at,
                                v.first_login_at, v.expires_at, v.expired_at, v.activation_sector_id,
                                COALESCE(b.is_frozen, 0),
                                v.download_limit_bytes, v.upload_limit_bytes,
                                v.framed_ip_address, v.framed_pool, v.allowed_nas_id,
                                {PROFILE_SELECT_COLS}
                         FROM vouchers v
                         JOIN profiles p ON p.id = v.profile_id
                         LEFT JOIN batches b ON b.id = v.batch_id
                         WHERE v.username = ?1
                         LIMIT 1"
                    )
                };

                let mut stmt = conn.prepare_cached(&sql)?;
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
                        download_limit_bytes: row.get(21)?,
                        upload_limit_bytes: row.get(22)?,
                        framed_ip_address: row.get(23)?,
                        framed_pool: row.get(24)?,
                        allowed_nas_id: row.get(25)?,
                        profile: map_profile_from_offset(row, 26)?,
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

    pub async fn list_profiles_view(&self) -> Result<Vec<ProfileView>> {
        self.read_pool
            .run(|conn| {
                let sql = format!(
                    "SELECT {PROFILE_SELECT_COLS},
                            COUNT(v.id),
                            COALESCE(SUM(CASE WHEN v.status = 'unused' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.status = 'active' THEN 1 ELSE 0 END), 0)
                     FROM profiles p
                     LEFT JOIN vouchers v ON v.profile_id = p.id
                     GROUP BY p.id
                     ORDER BY p.id ASC"
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(ProfileView {
                            profile: map_profile_from_offset(row, 0)?,
                            voucher_count: row.get(31)?,
                            unused_count: row.get(32)?,
                            active_count: row.get(33)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_profile_by_id(&self, id: i64) -> Result<Option<Profile>> {
        self.read_pool
            .run(move |conn| {
                let sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles p WHERE p.id = ?1");
                conn.query_row(&sql, params![id], |row| map_profile_from_offset(row, 0))
                    .optional()
                    .map_err(Into::into)
            })
            .await
    }

    pub async fn load_taken_voucher_codes(&self) -> Result<HashSet<String>> {
        self.read_pool
            .run(|conn| {
                let mut set = HashSet::new();
                let mut stmt = conn.prepare(
                    "SELECT username_norm FROM vouchers
                     UNION
                     SELECT code FROM retired_voucher_codes",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for code in rows.flatten() {
                    let norm = code.trim().to_lowercase();
                    if !norm.is_empty() {
                        set.insert(norm);
                    }
                }
                Ok(set)
            })
            .await
    }

    pub async fn list_pos(&self) -> Result<Vec<PosPoint>> {
        self.read_pool
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, pos_code, pos_type, phone, location, commission_percent, commission_mode,
                            alerts_enabled, card_prefix, card_suffix, is_active, notes, created_at
                     FROM resellers ORDER BY id ASC",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(PosPoint {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            pos_code: row.get(2)?,
                            pos_type: row.get(3)?,
                            phone: row.get(4)?,
                            location: row.get(5)?,
                            commission_percent: row.get(6)?,
                            commission_mode: row.get(7)?,
                            alerts_enabled: row.get::<_, i64>(8)? != 0,
                            card_prefix: row.get(9)?,
                            card_suffix: row.get(10)?,
                            is_active: row.get::<_, i64>(11)? != 0,
                            notes: row.get(12)?,
                            created_at: row.get(13)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn list_promotions(&self) -> Result<Vec<Promotion>> {
        self.read_pool
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, promo_type, every_n, free_count, bonus_code_prefix, bonus_note, is_active, created_at
                     FROM promotions ORDER BY id DESC",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(Promotion {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            promo_type: row.get(2)?,
                            every_n: row.get(3)?,
                            free_count: row.get(4)?,
                            bonus_code_prefix: row.get(5)?,
                            bonus_note: row.get(6)?,
                            is_active: row.get::<_, i64>(7)? != 0,
                            created_at: row.get(8)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_promotion(&self, id: i64) -> Result<Option<Promotion>> {
        self.read_pool
            .run(move |conn| {
                conn.query_row(
                    "SELECT id, name, promo_type, every_n, free_count, bonus_code_prefix, bonus_note, is_active, created_at
                     FROM promotions WHERE id = ?1",
                    params![id],
                    |row| {
                        Ok(Promotion {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            promo_type: row.get(2)?,
                            every_n: row.get(3)?,
                            free_count: row.get(4)?,
                            bonus_code_prefix: row.get(5)?,
                            bonus_note: row.get(6)?,
                            is_active: row.get::<_, i64>(7)? != 0,
                            created_at: row.get(8)?,
                        })
                    },
                )
                .optional()
                .map_err(Into::into)
            })
            .await
    }

    pub async fn list_sectors(&self) -> Result<Vec<Sector>> {
        self.read_pool.run(query_all_sectors).await
    }

    pub async fn quick_search_vouchers(&self, query: String, limit: i64) -> Result<Vec<VoucherListItem>> {
        self.read_pool
            .run(move |conn| {
                let q_trim = query.trim().trim_start_matches('#').to_string();
                let norm = q_trim.to_lowercase();
                if norm.is_empty() {
                    return Ok(Vec::new());
                }
                let contains = format!("%{norm}%");
                let prefix = format!("{norm}%");
                let lim = limit.clamp(1, 30);
                let mut stmt = conn.prepare(
                    "SELECT v.id, COALESCE(v.serial_no, v.id), v.username, v.password,
                            v.profile_id, p.name, v.batch_id, b.batch_code,
                            v.reseller_id, r.name, v.status,
                            v.uptime_used_sec, v.bytes_in, v.bytes_out,
                            v.extra_uptime_sec, v.extra_quota_bytes,
                            CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                            CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                            p.validity_sec, v.lock_mac_override, v.locked_mac,
                            v.is_free_promo, v.promo_code, v.is_archived, v.note,
                            v.created_at, v.first_login_at, v.last_login_at, v.expires_at, v.expired_at,
                            CASE WHEN v.download_limit_bytes > 0 THEN v.download_limit_bytes ELSE p.download_limit_bytes END,
                            CASE WHEN v.upload_limit_bytes > 0 THEN v.upload_limit_bytes ELSE p.upload_limit_bytes END,
                            v.framed_ip_address,
                            COALESCE(NULLIF(TRIM(v.framed_pool), ''), p.framed_pool),
                            COALESCE(v.allowed_nas_id, p.allowed_nas_id),
                            nas_allow.name,
                            v.last_ip,
                            v.last_mac
                     FROM vouchers v
                     JOIN profiles p ON p.id = v.profile_id
                     LEFT JOIN batches b ON b.id = v.batch_id
                     LEFT JOIN resellers r ON r.id = v.reseller_id
                     LEFT JOIN nas_clients nas_allow ON nas_allow.id = COALESCE(v.allowed_nas_id, p.allowed_nas_id)
                     WHERE v.username_norm LIKE ?1
                        OR CAST(COALESCE(v.serial_no, v.id) AS TEXT) = ?2
                        OR LOWER(COALESCE(v.locked_mac, '')) LIKE ?3
                        OR LOWER(COALESCE(v.last_mac, '')) LIKE ?3
                        OR LOWER(COALESCE(v.last_ip, '')) LIKE ?3
                        OR LOWER(COALESCE(v.framed_ip_address, '')) LIKE ?3
                     ORDER BY CASE
                        WHEN v.username_norm = ?4 THEN 0
                        WHEN CAST(COALESCE(v.serial_no, v.id) AS TEXT) = ?2 THEN 1
                        ELSE 2
                     END, v.id DESC
                     LIMIT ?5",
                )?;
                let rows = stmt
                    .query_map(params![prefix, q_trim, contains, norm, lim], map_voucher_list_item)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_daily_telegram_summary(
        &self,
        stat_date: String,
        currency: String,
        include_all_sectors: bool,
        include_pos: bool,
    ) -> Result<DailyTelegramSummary> {
        self.read_pool
            .run(move |conn| {
                let (total_activations, total_revenue): (i64, f64) = conn
                    .query_row(
                        "SELECT COALESCE(SUM(activated_count), 0), COALESCE(SUM(activated_revenue), 0)
                         FROM daily_stats WHERE stat_date = ?1",
                        params![stat_date],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap_or((0, 0.0));

                let mut p_stmt = conn.prepare(
                    "SELECT p.name, COALESCE(SUM(d.activated_count), 0), COALESCE(SUM(d.free_count), 0), COALESCE(SUM(d.activated_revenue), 0)
                     FROM daily_stats d
                     JOIN profiles p ON p.id = d.profile_id
                     WHERE d.stat_date = ?1
                     GROUP BY d.profile_id
                     HAVING COALESCE(SUM(d.activated_count), 0) > 0
                     ORDER BY SUM(d.activated_revenue) DESC, SUM(d.activated_count) DESC",
                )?;
                let profile_breakdown = p_stmt
                    .query_map(params![stat_date], |r| {
                        Ok(DailyProfileSummaryRow {
                            profile_name: r.get(0)?,
                            cards_count: r.get(1)?,
                            free_cards_count: r.get(2)?,
                            revenue: r.get(3)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let sector_limit_clause = if include_all_sectors { "" } else { " LIMIT 10" };
                let sec_sql = format!(
                    "SELECT s.name, COALESCE(ds.sessions_count, 0), COALESCE(ds.bytes_in + ds.bytes_out, 0)
                     FROM daily_sector_stats ds
                     JOIN sectors s ON s.id = ds.sector_id
                     WHERE ds.stat_date = ?1
                       AND (ds.sessions_count > 0 OR (ds.bytes_in + ds.bytes_out) > 0)
                     ORDER BY (ds.bytes_in + ds.bytes_out) DESC, ds.sessions_count DESC{sector_limit_clause}"
                );
                let mut s_stmt = conn.prepare(&sec_sql)?;
                let top_sectors = s_stmt
                    .query_map(params![stat_date], |r| {
                        Ok(DailySectorSummaryRow {
                            sector_name: r.get(0)?,
                            sessions_count: r.get(1)?,
                            total_bytes: r.get(2)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let total_sector_bytes: i64 = conn
                    .query_row(
                        "SELECT COALESCE(SUM(bytes_in + bytes_out), 0) FROM daily_sector_stats WHERE stat_date = ?1",
                        params![stat_date],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);

                let pos_breakdown = if include_pos {
                    let mut pos_stmt = conn.prepare(
                        "SELECT r.name,
                                COALESCE(d.act_cnt, 0) AS act_today,
                                COALESCE(u.unused_cnt, 0) AS rem_unused
                         FROM resellers r
                         LEFT JOIN (
                             SELECT reseller_id, SUM(activated_count) AS act_cnt
                             FROM daily_stats
                             WHERE stat_date = ?1 AND reseller_id > 0
                             GROUP BY reseller_id
                         ) d ON d.reseller_id = r.id
                         LEFT JOIN (
                             SELECT reseller_id, COUNT(*) AS unused_cnt
                             FROM vouchers
                             WHERE status = 'unused' AND reseller_id IS NOT NULL
                             GROUP BY reseller_id
                         ) u ON u.reseller_id = r.id
                         WHERE r.is_active = 1 OR COALESCE(d.act_cnt, 0) > 0 OR COALESCE(u.unused_cnt, 0) > 0
                         ORDER BY act_today DESC, rem_unused DESC, r.name ASC",
                    )?;
                    let rows = pos_stmt
                        .query_map(params![stat_date], |r| {
                            Ok(DailyPosSummaryRow {
                                pos_name: r.get(0)?,
                                active_today: r.get(1)?,
                                remaining_unused: r.get(2)?,
                            })
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    rows
                } else {
                    Vec::new()
                };

                Ok(DailyTelegramSummary {
                    stat_date,
                    currency,
                    total_activations,
                    total_revenue,
                    total_sector_bytes,
                    show_all_sectors: include_all_sectors,
                    profile_breakdown,
                    top_sectors,
                    pos_breakdown,
                })
            })
            .await
    }

    pub async fn list_batches(&self) -> Result<Vec<BatchSummary>> {
        self.read_pool
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT b.id, b.batch_code, b.profile_id, p.name, b.reseller_id, r.name,
                            b.prefix, b.suffix, b.note, b.promo_id, b.quantity, b.unit_price,
                            b.is_frozen, b.is_archived, b.print_count, b.last_printed_at,
                            b.template_id, b.created_at,
                            COALESCE(SUM(CASE WHEN v.status = 'unused' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.status = 'active' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.status LIKE 'expired_%' THEN 1 ELSE 0 END), 0)
                     FROM batches b
                     JOIN profiles p ON p.id = b.profile_id
                     LEFT JOIN resellers r ON r.id = b.reseller_id
                     LEFT JOIN vouchers v ON v.batch_id = b.id
                     GROUP BY b.id
                     ORDER BY b.id DESC
                     LIMIT 400",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(BatchSummary {
                            id: row.get(0)?,
                            batch_code: row.get(1)?,
                            profile_id: row.get(2)?,
                            profile_name: row.get(3)?,
                            reseller_id: row.get(4)?,
                            pos_name: row.get(5)?,
                            prefix: row.get(6)?,
                            suffix: row.get(7)?,
                            note: row.get(8)?,
                            promo_id: row.get(9)?,
                            quantity: row.get(10)?,
                            unit_price: row.get(11)?,
                            is_frozen: row.get::<_, i64>(12)? != 0,
                            is_archived: row.get::<_, i64>(13)? != 0,
                            print_count: row.get(14)?,
                            last_printed_at: row.get(15)?,
                            template_id: row.get(16)?,
                            created_at: row.get(17)?,
                            unused_count: row.get(18)?,
                            active_count: row.get(19)?,
                            expired_count: row.get(20)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn list_batch_print_logs(&self, limit: i64) -> Result<Vec<BatchPrintLogItem>> {
        self.read_pool
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT l.id, l.batch_id, b.batch_code, p.name, l.template_id, l.print_mode, l.cards_count, l.printed_at
                     FROM batch_print_logs l
                     JOIN batches b ON b.id = l.batch_id
                     JOIN profiles p ON p.id = b.profile_id
                     ORDER BY l.id DESC
                     LIMIT ?1",
                )?;
                let rows = stmt
                    .query_map(params![limit.clamp(1, 200)], |row| {
                        Ok(BatchPrintLogItem {
                            id: row.get(0)?,
                            batch_id: row.get(1)?,
                            batch_code: row.get(2)?,
                            profile_name: row.get(3)?,
                            template_id: row.get(4)?,
                            print_mode: row.get(5)?,
                            cards_count: row.get(6)?,
                            printed_at: row.get(7)?,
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
                        "SELECT b.id, b.batch_code, p.name, p.mikrotik_group,
                                CASE WHEN p.printed_price > 0 THEN p.printed_price ELSE b.unit_price END,
                                b.quantity, b.print_count, b.template_id, b.created_at,
                                p.validity_sec, p.uptime_limit_sec, p.quota_limit_bytes,
                                r.name, b.note
                         FROM batches b
                         JOIN profiles p ON p.id = b.profile_id
                         LEFT JOIN resellers r ON r.id = b.reseller_id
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
                                row.get::<_, Option<i64>>(7)?,
                                row.get::<_, i64>(8)?,
                                row.get::<_, i64>(9)?,
                                row.get::<_, i64>(10)?,
                                row.get::<_, i64>(11)?,
                                row.get::<_, Option<String>>(12)?,
                                row.get::<_, Option<String>>(13)?,
                            ))
                        },
                    )
                    .optional()?;

                let Some((id, batch_code, profile_name, mikrotik_group, unit_price, quantity, print_count, template_id, created_at, validity_sec, uptime_limit_sec, quota_limit_bytes, pos_name, note)) = batch else {
                    return Ok(None);
                };

                let mut stmt = conn.prepare(
                    "SELECT COALESCE(v.serial_no, v.id), v.username, v.password, v.status,
                            v.is_free_promo, v.promo_code, v.created_at
                     FROM vouchers v WHERE v.batch_id = ?1 ORDER BY COALESCE(v.serial_no, v.id) ASC, v.id ASC",
                )?;
                let cards = stmt
                    .query_map(params![id], |row| {
                        Ok(PrintVoucherCard {
                            serial_no: row.get(0)?,
                            username: row.get(1)?,
                            password: row.get(2)?,
                            profile_name: profile_name.clone(),
                            mikrotik_group: mikrotik_group.clone(),
                            price: unit_price,
                            validity_sec,
                            uptime_limit_sec,
                            quota_limit_bytes,
                            batch_code: batch_code.clone(),
                            pos_name: pos_name.clone(),
                            is_free_promo: row.get::<_, i64>(4)? != 0,
                            promo_code: row.get(5)?,
                            print_count,
                            created_at: row.get(6)?,
                            status: row.get(3)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                Ok(Some(BatchPrintResponse {
                    batch_id: id,
                    batch_code,
                    profile_name,
                    pos_name,
                    note,
                    unit_price,
                    quantity,
                    print_count,
                    template_id,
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
        self.list_vouchers_filtered(VoucherFilterParams {
            search,
            status,
            batch_id,
            limit,
            offset,
            ..Default::default()
        })
        .await
    }

    pub async fn list_vouchers_filtered(
        &self,
        f: VoucherFilterParams,
    ) -> Result<(Vec<VoucherListItem>, i64)> {
        self.read_pool
            .run(move |conn| {
                let search_trim = f.search.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let status_f = f.status.filter(|s| !s.trim().is_empty() && s != "all");

                let mut where_parts = Vec::new();
                let mut dyn_params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

                if let Some(raw_q) = search_trim {
                    let norm = raw_q.to_lowercase();
                    let p_idx = dyn_params.len() + 1;
                    let exact_idx = dyn_params.len() + 2;
                    let contains_idx = dyn_params.len() + 3;
                    dyn_params.push(Box::new(format!("{norm}%")));
                    dyn_params.push(Box::new(raw_q.to_string()));
                    dyn_params.push(Box::new(format!("%{norm}%")));
                    where_parts.push(format!(
                        "(v.username_norm LIKE ?{p_idx}
                          OR CAST(COALESCE(v.serial_no, v.id) AS TEXT) = ?{exact_idx}
                          OR LOWER(COALESCE(v.password, '')) LIKE ?{contains_idx}
                          OR LOWER(COALESCE(v.locked_mac, '')) LIKE ?{contains_idx}
                          OR LOWER(COALESCE(v.last_ip, '')) LIKE ?{contains_idx}
                          OR LOWER(COALESCE(v.last_mac, '')) LIKE ?{contains_idx}
                          OR LOWER(COALESCE(b.batch_code, '')) LIKE ?{contains_idx})"
                    ));
                }
                if f.expired_only {
                    where_parts.push("v.status LIKE 'expired_%'".to_string());
                } else if let Some(ref st) = status_f {
                    if st == "expired" {
                        where_parts.push("v.status LIKE 'expired_%'".to_string());
                    } else {
                        where_parts.push(format!("v.status = ?{}", dyn_params.len() + 1));
                        dyn_params.push(Box::new(st.clone()));
                    }
                }
                if let Some(pid) = f.profile_id {
                    where_parts.push(format!("v.profile_id = ?{}", dyn_params.len() + 1));
                    dyn_params.push(Box::new(pid));
                }
                if let Some(bid) = f.batch_id {
                    where_parts.push(format!("v.batch_id = ?{}", dyn_params.len() + 1));
                    dyn_params.push(Box::new(bid));
                }
                if let Some(rid) = f.reseller_id {
                    where_parts.push(format!("v.reseller_id = ?{}", dyn_params.len() + 1));
                    dyn_params.push(Box::new(rid));
                }
                if let Some(arch) = f.is_archived {
                    where_parts.push(format!(
                        "COALESCE(v.is_archived, COALESCE(b.is_archived, 0)) = ?{}",
                        dyn_params.len() + 1
                    ));
                    dyn_params.push(Box::new(if arch { 1i64 } else { 0i64 }));
                }

                let where_sql = if where_parts.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", where_parts.join(" AND "))
                };

                let count_sql = format!(
                    "SELECT COUNT(*) FROM vouchers v
                     LEFT JOIN batches b ON b.id = v.batch_id
                     {where_sql}"
                );
                let param_refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();
                let total: i64 = conn.query_row(&count_sql, param_refs.as_slice(), |r| r.get(0))?;

                let sort_col = match f.sort_by.as_deref() {
                    Some("serial_no") => "COALESCE(v.serial_no, v.id)",
                    Some("created_at") => "v.created_at",
                    Some("last_login_at") => "COALESCE(v.last_login_at, v.first_login_at, 0)",
                    _ => "v.id",
                };
                let sort_dir = match f.sort_dir.as_deref() {
                    Some("asc") => "ASC",
                    _ => "DESC",
                };

                let limit_idx = dyn_params.len() + 1;
                let offset_idx = dyn_params.len() + 2;
                let query_sql = format!(
                    "SELECT v.id, COALESCE(v.serial_no, v.id), v.username, v.password,
                            v.profile_id, p.name, v.batch_id, b.batch_code,
                            v.reseller_id, r.name, v.status,
                            v.uptime_used_sec, v.bytes_in, v.bytes_out,
                            v.extra_uptime_sec, v.extra_quota_bytes,
                            CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                            CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                            p.validity_sec, v.lock_mac_override, v.locked_mac,
                            v.is_free_promo, v.promo_code, v.is_archived, v.note,
                            v.created_at, v.first_login_at, v.last_login_at, v.expires_at, v.expired_at,
                            CASE WHEN v.download_limit_bytes > 0 THEN v.download_limit_bytes ELSE p.download_limit_bytes END,
                            CASE WHEN v.upload_limit_bytes > 0 THEN v.upload_limit_bytes ELSE p.upload_limit_bytes END,
                            v.framed_ip_address,
                            COALESCE(NULLIF(TRIM(v.framed_pool), ''), p.framed_pool),
                            COALESCE(v.allowed_nas_id, p.allowed_nas_id),
                            nas_allow.name,
                            v.last_ip,
                            v.last_mac
                     FROM vouchers v
                     JOIN profiles p ON p.id = v.profile_id
                     LEFT JOIN batches b ON b.id = v.batch_id
                     LEFT JOIN resellers r ON r.id = v.reseller_id
                     LEFT JOIN nas_clients nas_allow ON nas_allow.id = COALESCE(v.allowed_nas_id, p.allowed_nas_id)
                     {where_sql}
                     ORDER BY {sort_col} {sort_dir}, v.id {sort_dir}
                     LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
                );
                let lim = if f.limit <= 0 { 100 } else { f.limit.clamp(1, 1000) };
                dyn_params.push(Box::new(lim));
                dyn_params.push(Box::new(f.offset.max(0)));
                let full_refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();

                let mut stmt = conn.prepare(&query_sql)?;
                let items = stmt
                    .query_map(full_refs.as_slice(), map_voucher_list_item)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                Ok((items, total))
            })
            .await
    }

    pub async fn get_voucher_details(&self, id: i64) -> Result<Option<VoucherDetailResponse>> {
        self.read_pool
            .run(move |conn| {
                let row = conn
                    .query_row(
                        "SELECT v.id, COALESCE(v.serial_no, v.id), v.username, v.password,
                                v.profile_id, p.name, v.batch_id, b.batch_code,
                                v.reseller_id, r.name, v.status,
                                v.uptime_used_sec, v.bytes_in, v.bytes_out,
                                v.extra_uptime_sec, v.extra_quota_bytes,
                                CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                                CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                                p.validity_sec, v.lock_mac_override, v.locked_mac,
                                v.is_free_promo, v.promo_code, v.is_archived, v.note,
                                v.created_at, v.first_login_at, v.last_login_at, v.expires_at, v.expired_at,
                                CASE WHEN v.download_limit_bytes > 0 THEN v.download_limit_bytes ELSE p.download_limit_bytes END,
                                CASE WHEN v.upload_limit_bytes > 0 THEN v.upload_limit_bytes ELSE p.upload_limit_bytes END,
                                v.framed_ip_address,
                                COALESCE(NULLIF(TRIM(v.framed_pool), ''), p.framed_pool),
                                COALESCE(v.allowed_nas_id, p.allowed_nas_id),
                                nas_allow.name,
                                v.last_ip,
                                v.last_mac,
                                p.mikrotik_group, v.source
                         FROM vouchers v
                         JOIN profiles p ON p.id = v.profile_id
                         LEFT JOIN batches b ON b.id = v.batch_id
                         LEFT JOIN resellers r ON r.id = v.reseller_id
                         LEFT JOIN nas_clients nas_allow ON nas_allow.id = COALESCE(v.allowed_nas_id, p.allowed_nas_id)
                         WHERE v.id = ?1",
                        params![id],
                        |r| Ok((map_voucher_list_item(r)?, r.get::<_, String>(38)?, r.get::<_, String>(39)?)),
                    )
                    .optional()?;

                let Some((voucher, mikrotik_group, source)) = row else {
                    return Ok(None);
                };

                let mut stmt = conn.prepare(
                    "SELECT sh.acct_session_id, sh.nas_ip, s.name, sh.nas_port_id,
                            sh.framed_ip, sh.calling_station_id,
                            sh.started_at, sh.stopped_at, sh.duration_sec, sh.bytes_in, sh.bytes_out, sh.terminate_cause
                     FROM session_history sh
                     LEFT JOIN sectors s ON s.id = sh.sector_id
                     WHERE sh.voucher_id = ?1
                     ORDER BY sh.stopped_at DESC
                     LIMIT 50",
                )?;
                let sessions = stmt
                    .query_map(params![id], |r| {
                        Ok(VoucherSessionHistoryItem {
                            acct_session_id: r.get(0)?,
                            nas_ip: r.get(1)?,
                            sector_name: r.get(2)?,
                            nas_port_id: r.get(3)?,
                            framed_ip: r.get(4)?,
                            calling_station_id: r.get(5)?,
                            started_at: r.get(6)?,
                            stopped_at: r.get(7)?,
                            duration_sec: r.get(8)?,
                            bytes_in: r.get(9)?,
                            bytes_out: r.get(10)?,
                            terminate_cause: r.get(11)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let queued_profiles = query_queued_profiles(conn, id)?;

                Ok(Some(VoucherDetailResponse {
                    voucher,
                    mikrotik_group,
                    source,
                    sessions,
                    queued_profiles,
                }))
            })
            .await
    }

    pub async fn list_queued_profiles(&self, voucher_id: i64) -> Result<Vec<QueuedProfileItem>> {
        self.read_pool
            .run(move |conn| query_queued_profiles(conn, voucher_id))
            .await
    }

    pub async fn list_session_history(&self, filter: SessionHistoryFilter) -> Result<SessionHistoryResponse> {
        self.read_pool
            .run(move |conn| query_session_history(conn, &filter))
            .await
    }

    pub async fn list_vouchers_for_export(
        &self,
        include_expired: bool,
        batch_id: Option<i64>,
        now: i64,
    ) -> Result<(Vec<Profile>, Vec<ExportVoucherSpec>)> {
        self.read_pool
            .run(move |conn| query_vouchers_for_export(conn, include_expired, batch_id, now))
            .await
    }

    pub async fn get_maintenance_status(&self, db_path: PathBuf) -> Result<MaintenanceStatus> {
        let db_size_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let wal_size_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let db_path_str = db_path.display().to_string();

        self.read_pool
            .run(move |conn| {
                let settings = query_system_settings(conn)?;
                let vouchers_count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM vouchers", [], |r| r.get(0))?;
                let history_count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM session_history", [], |r| r.get(0))?;
                let auth_logs_count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM auth_logs", [], |r| r.get(0))?;
                let archived_batches_count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM batches WHERE is_archived = 1", [], |r| r.get(0))?;

                Ok(MaintenanceStatus {
                    db_path: db_path_str,
                    db_size_bytes,
                    wal_size_bytes,
                    last_backup_at: settings.last_backup_at,
                    last_cleanup_at: settings.last_cleanup_at,
                    vouchers_count,
                    history_count,
                    auth_logs_count,
                    archived_batches_count,
                })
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

    pub async fn list_templates(&self) -> Result<Vec<CardTemplate>> {
        self.read_pool
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, template_type, config_json, front_image_path, back_image_path, logo_image_path, updated_at
                     FROM card_templates ORDER BY id ASC",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(CardTemplate {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            template_type: row.get(2)?,
                            config_json: row.get(3)?,
                            front_image_path: row.get(4)?,
                            back_image_path: row.get(5)?,
                            logo_image_path: row.get(6)?,
                            updated_at: row.get(7)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_template(&self, id: i64) -> Result<Option<CardTemplate>> {
        self.read_pool
            .run(move |conn| {
                conn.query_row(
                    "SELECT id, name, template_type, config_json, front_image_path, back_image_path, logo_image_path, updated_at
                     FROM card_templates WHERE id = ?1",
                    params![id],
                    |row| {
                        Ok(CardTemplate {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            template_type: row.get(2)?,
                            config_json: row.get(3)?,
                            front_image_path: row.get(4)?,
                            back_image_path: row.get(5)?,
                            logo_image_path: row.get(6)?,
                            updated_at: row.get(7)?,
                        })
                    },
                )
                .optional()
                .map_err(Into::into)
            })
            .await
    }

    pub async fn preview_voucher_cleanup(
        &self,
        filter: CleanupFilter,
        now: i64,
    ) -> Result<CleanupPreviewResponse> {
        self.read_pool
            .run(move |conn| {
                let (where_sql, params_vec) = build_cleanup_where(&filter, now)?;
                let refs: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|b| b.as_ref()).collect();

                let total_matching: i64 = conn.query_row(
                    &format!(
                        "SELECT COUNT(*) FROM vouchers v
                         WHERE {where_sql}
                           AND NOT EXISTS (SELECT 1 FROM active_sessions a WHERE a.voucher_id = v.id)"
                    ),
                    refs.as_slice(),
                    |r| r.get(0),
                )?;

                let skipped_online: i64 = conn.query_row(
                    &format!(
                        "SELECT COUNT(*) FROM vouchers v
                         WHERE {where_sql}
                           AND EXISTS (SELECT 1 FROM active_sessions a WHERE a.voucher_id = v.id)"
                    ),
                    refs.as_slice(),
                    |r| r.get(0),
                )?;

                let mut stmt = conn.prepare(&format!(
                    "SELECT v.username FROM vouchers v
                     WHERE {where_sql}
                       AND NOT EXISTS (SELECT 1 FROM active_sessions a WHERE a.voucher_id = v.id)
                     ORDER BY v.id DESC LIMIT 15"
                ))?;
                let sample_usernames = stmt
                    .query_map(refs.as_slice(), |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                Ok(CleanupPreviewResponse {
                    total_matching,
                    skipped_online,
                    sample_usernames,
                })
            })
            .await
    }

    pub async fn preview_import(
        &self,
        source: String,
        bundle: ParsedImportBundle,
    ) -> Result<ImportPreviewResponse> {
        self.read_pool
            .run(move |conn| {
                let mut existing_profiles: HashMap<String, String> = HashMap::new();
                {
                    let mut stmt = conn.prepare("SELECT name FROM profiles")?;
                    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                    for name in rows.flatten() {
                        existing_profiles.insert(name.trim().to_lowercase(), name);
                    }
                }

                let mut existing_users: std::collections::HashSet<String> = std::collections::HashSet::new();
                {
                    let mut stmt = conn.prepare("SELECT username_norm FROM vouchers")?;
                    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                    for u in rows.flatten() {
                        existing_users.insert(u);
                    }
                }

                let mut profiles_to_create: Vec<ImportedProfileSpec> = Vec::new();
                let mut existing_profiles_matched: Vec<String> = Vec::new();
                for p in &bundle.profiles {
                    let key = p.name.trim().to_lowercase();
                    if existing_profiles.contains_key(&key) {
                        existing_profiles_matched.push(p.name.clone());
                    } else {
                        profiles_to_create.push(p.clone());
                    }
                }

                let mut duplicate_count = 0usize;
                let mut new_count = 0usize;
                let mut counts = ImportStatusCounts::default();
                let mut seen_in_file = std::collections::HashSet::new();

                for v in &bundle.vouchers {
                    let norm = v.username.trim().to_lowercase();
                    if existing_users.contains(&norm) || !seen_in_file.insert(norm) {
                        duplicate_count += 1;
                    } else {
                        new_count += 1;
                    }
                    match v.status.as_str() {
                        "unused" => counts.unused += 1,
                        "active" => counts.active += 1,
                        "disabled" => counts.disabled += 1,
                        "expired_validity" => counts.expired_validity += 1,
                        "expired_uptime" => counts.expired_uptime += 1,
                        "expired_quota" => counts.expired_quota += 1,
                        _ => {}
                    }
                }

                Ok(ImportPreviewResponse {
                    source,
                    detected_format: bundle.detected_format,
                    total_found: bundle.vouchers.len(),
                    new_count,
                    duplicate_count,
                    retired_expired_count: 0,
                    status_counts: counts,
                    profiles_to_create,
                    existing_profiles_matched,
                    warnings: bundle.warnings,
                    sample_rows: bundle.vouchers.into_iter().take(25).collect(),
                })
            })
            .await
    }

    pub async fn list_admin_users(&self) -> Result<Vec<AdminUserView>> {
        self.read_pool
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT u.id, u.username, u.role, u.reseller_id, r.name, u.is_active, u.created_at
                     FROM admin_users u
                     LEFT JOIN resellers r ON r.id = u.reseller_id
                     ORDER BY u.id ASC",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(AdminUserView {
                            id: row.get(0)?,
                            username: row.get(1)?,
                            role: row.get(2)?,
                            reseller_id: row.get(3)?,
                            pos_name: row.get(4)?,
                            is_active: row.get::<_, i64>(5)? != 0,
                            created_at: row.get(6)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn list_audit_logs(&self, limit: i64, action_filter: Option<String>) -> Result<Vec<AuditLogItem>> {
        let lim = limit.clamp(10, 500);
        self.read_pool
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT a.id, a.admin_id, u.username, a.action, a.target, a.details_json, a.created_at
                     FROM audit_logs a
                     LEFT JOIN admin_users u ON u.id = a.admin_id
                     WHERE (?1 IS NULL OR TRIM(?1) = '' OR a.action = ?1)
                     ORDER BY a.id DESC
                     LIMIT ?2",
                )?;
                let rows = stmt
                    .query_map(params![action_filter, lim], |row| {
                        Ok(AuditLogItem {
                            id: row.get(0)?,
                            admin_id: row.get(1)?,
                            admin_username: row.get(2)?,
                            action: row.get(3)?,
                            target: row.get(4)?,
                            details_json: row.get(5)?,
                            created_at: row.get(6)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await
    }
}

/// Shared formula to calculate single-card commission respecting POS or Profile overrides.
pub fn compute_card_commission(
    unit_price: f64,
    pos_comm_val: f64,
    pos_comm_mode: &str,
    prof_comm_val: f64,
    prof_comm_mode: &str,
) -> f64 {
    if unit_price <= 0.0 {
        return 0.0;
    }
    let (val, mode) = if pos_comm_val > 0.0 {
        (pos_comm_val, pos_comm_mode)
    } else if prof_comm_val > 0.0 {
        (prof_comm_val, prof_comm_mode)
    } else {
        return 0.0;
    };
    let raw = if mode == "fixed" {
        val
    } else {
        unit_price * (val / 100.0)
    };
    raw.clamp(0.0, unit_price)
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

const PROFILE_SELECT_COLS: &str =
    "p.id, p.name, p.mikrotik_group, p.price, p.accounting_price, p.printed_price,
     p.commission_value, p.commission_mode, p.validity_sec, p.validity_mode,
     p.uptime_limit_sec, p.quota_limit_bytes, p.shared_users, p.kick_oldest_on_limit,
     p.lock_mac_on_first_login, p.custom_rate_limit, p.rate_down_kbps, p.rate_up_kbps,
     p.address_list, p.allowed_hours_json, p.time_window_enabled, p.stock_alert_enabled,
     p.stock_warn_percent, p.stock_critical_percent, p.default_template_id, p.created_at,
     p.download_limit_bytes, p.upload_limit_bytes, p.framed_pool,
     p.acct_interim_interval, p.allowed_nas_id";

fn map_profile_from_offset(row: &rusqlite::Row<'_>, off: usize) -> rusqlite::Result<Profile> {
    Ok(Profile {
        id: row.get(off)?,
        name: row.get(off + 1)?,
        mikrotik_group: row.get(off + 2)?,
        price: row.get(off + 3)?,
        accounting_price: row.get(off + 4)?,
        printed_price: row.get(off + 5)?,
        commission_value: row.get(off + 6)?,
        commission_mode: row.get(off + 7)?,
        validity_sec: row.get(off + 8)?,
        validity_mode: row.get(off + 9)?,
        uptime_limit_sec: row.get(off + 10)?,
        quota_limit_bytes: row.get(off + 11)?,
        shared_users: row.get(off + 12)?,
        kick_oldest_on_limit: row.get::<_, i64>(off + 13)? != 0,
        lock_mac_on_first_login: row.get::<_, i64>(off + 14)? != 0,
        custom_rate_limit: row.get(off + 15)?,
        rate_down_kbps: row.get(off + 16)?,
        rate_up_kbps: row.get(off + 17)?,
        address_list: row.get(off + 18)?,
        allowed_hours_json: row.get(off + 19)?,
        time_window_enabled: row.get::<_, i64>(off + 20)? != 0,
        stock_alert_enabled: row.get::<_, i64>(off + 21)? != 0,
        stock_warn_percent: row.get(off + 22)?,
        stock_critical_percent: row.get(off + 23)?,
        default_template_id: row.get(off + 24)?,
        created_at: row.get(off + 25)?,
        download_limit_bytes: row.get(off + 26)?,
        upload_limit_bytes: row.get(off + 27)?,
        framed_pool: row.get(off + 28)?,
        acct_interim_interval: row.get(off + 29)?,
        allowed_nas_id: row.get(off + 30)?,
    })
}

fn map_voucher_list_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<VoucherListItem> {
    let uptime_used_sec: i64 = row.get(11)?;
    let bytes_in: i64 = row.get(12)?;
    let bytes_out: i64 = row.get(13)?;
    let uptime_limit_sec: i64 = row.get(16)?;
    let quota_limit_bytes: i64 = row.get(17)?;
    let download_limit_bytes: i64 = row.get(30)?;
    let upload_limit_bytes: i64 = row.get(31)?;
    let remaining_uptime_sec = if uptime_limit_sec > 0 {
        Some((uptime_limit_sec - uptime_used_sec).max(0))
    } else {
        None
    };
    let remaining_quota_bytes = if quota_limit_bytes > 0 {
        Some((quota_limit_bytes - bytes_in.saturating_add(bytes_out)).max(0))
    } else {
        None
    };
    let remaining_download_bytes = if download_limit_bytes > 0 {
        Some((download_limit_bytes - bytes_out).max(0))
    } else {
        None
    };
    let remaining_upload_bytes = if upload_limit_bytes > 0 {
        Some((upload_limit_bytes - bytes_in).max(0))
    } else {
        None
    };
    Ok(VoucherListItem {
        id: row.get(0)?,
        serial_no: row.get(1)?,
        username: row.get(2)?,
        password: row.get(3)?,
        profile_id: row.get(4)?,
        profile_name: row.get(5)?,
        batch_id: row.get(6)?,
        batch_code: row.get(7)?,
        reseller_id: row.get(8)?,
        pos_name: row.get(9)?,
        status: row.get(10)?,
        uptime_used_sec,
        bytes_in,
        bytes_out,
        extra_uptime_sec: row.get(14)?,
        extra_quota_bytes: row.get(15)?,
        uptime_limit_sec,
        quota_limit_bytes,
        remaining_uptime_sec,
        remaining_quota_bytes,
        download_limit_bytes,
        upload_limit_bytes,
        remaining_download_bytes,
        remaining_upload_bytes,
        validity_sec: row.get(18)?,
        lock_mac_override: row.get(19)?,
        locked_mac: row.get(20)?,
        last_ip: row.get(36)?,
        last_mac: row.get(37)?,
        framed_ip_address: row.get(32)?,
        framed_pool: row.get(33)?,
        allowed_nas_id: row.get(34)?,
        allowed_nas_name: row.get(35)?,
        is_free_promo: row.get::<_, i64>(21)? != 0,
        promo_code: row.get(22)?,
        is_archived: row.get::<_, i64>(23)? != 0,
        note: row.get(24)?,
        created_at: row.get(25)?,
        first_login_at: row.get(26)?,
        last_login_at: row.get(27)?,
        expires_at: row.get(28)?,
        expired_at: row.get(29)?,
        is_online: false,
    })
}

fn query_all_profiles(conn: &Connection) -> Result<Vec<Profile>> {
    let sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles p ORDER BY p.id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map([], |row| map_profile_from_offset(row, 0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn query_all_sectors(conn: &Connection) -> Result<Vec<Sector>> {
    let mut stmt = conn.prepare(
        "SELECT s.id, s.name, s.match_type, s.match_value, s.nas_id, s.notes,
                COALESCE(s.auto_discovered, 0), s.last_seen_at,
                COALESCE(ds.sc, 0) + COALESCE(uh.sc, 0),
                COALESCE(ds.tb, 0) + COALESCE(uh.tb, 0),
                COALESCE(ds.ut, 0) + COALESCE(uh.ut, 0)
         FROM sectors s
         LEFT JOIN (
             SELECT sector_id,
                    SUM(sessions_count) AS sc,
                    SUM(bytes_in + bytes_out) AS tb,
                    SUM(uptime_sec) AS ut
             FROM daily_sector_stats
             GROUP BY sector_id
         ) ds ON ds.sector_id = s.id
         LEFT JOIN (
             SELECT sector_id,
                    COUNT(*) AS sc,
                    SUM(bytes_in + bytes_out) AS tb,
                    SUM(duration_sec) AS ut
             FROM session_history
             WHERE sector_id IS NOT NULL AND COALESCE(stats_rolled_up, 0) = 0
             GROUP BY sector_id
         ) uh ON uh.sector_id = s.id
         ORDER BY s.id ASC",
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
                auto_discovered: row.get::<_, i64>(6)? != 0,
                last_seen_at: row.get(7)?,
                sessions_count: row.get(8)?,
                total_bytes: row.get(9)?,
                uptime_sec: row.get(10)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn db_total_size(db_path: &Path) -> u64 {
    let main_sz = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let wal_sz = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    main_sz.saturating_add(wal_sz)
}

/// Idempotent pre-purge rollup ensuring expired vouchers & old session_history never erase permanent daily_stats or daily_sector_stats.
fn rollup_unrolled_stats_tx(tx: &rusqlite::Transaction<'_>, tz_name: &str) -> Result<(usize, usize)> {
    let mut rolled_vouchers = 0usize;
    let mut v_stmt = tx.prepare(
        "SELECT v.id, v.first_login_at, v.profile_id, v.reseller_id, v.activation_sector_id,
                v.is_free_promo,
                CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                COALESCE(r.commission_percent, 0), COALESCE(r.commission_mode, 'percent'),
                p.commission_value, p.commission_mode,
                v.uptime_used_sec, (v.bytes_in + v.bytes_out), v.source, v.created_at
         FROM vouchers v
         JOIN profiles p ON p.id = v.profile_id
         LEFT JOIN resellers r ON r.id = v.reseller_id
         WHERE COALESCE(v.stats_rolled_up, 0) = 0
           AND v.first_login_at IS NOT NULL",
    )?;
    let v_rows = v_stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, f64>(6)?,
                r.get::<_, f64>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, f64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, i64>(14)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(v_stmt);

    for (vid, first_ts, pid, rid, sec_id, is_free, price, r_cv, r_cm, p_cv, p_cm, up, bytes, src, created) in v_rows {
        let is_legacy_import = (src.starts_with("api_") || src.starts_with("um_") || src.starts_with("import_"))
            && first_ts <= created;
        if !is_legacy_import {
            let sdate = date_str_in_tz(first_ts, tz_name);
            let (eff_rev, free_inc, comm_inc) = if is_free != 0 {
                (0.0, 1i64, 0.0)
            } else {
                (price, 0i64, compute_card_commission(price, r_cv, &r_cm, p_cv, &p_cm))
            };
            tx.execute(
                "INSERT INTO daily_stats (stat_date, profile_id, reseller_id, sector_id, activated_count, activated_revenue, total_bytes, free_count, commission_amount, uptime_sec)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(stat_date, profile_id, reseller_id, sector_id)
                 DO UPDATE SET activated_count = activated_count + 1,
                               activated_revenue = activated_revenue + excluded.activated_revenue,
                               free_count = free_count + excluded.free_count,
                               commission_amount = commission_amount + excluded.commission_amount,
                               total_bytes = MAX(total_bytes, excluded.total_bytes),
                               uptime_sec = MAX(uptime_sec, excluded.uptime_sec)",
                params![
                    sdate,
                    pid,
                    rid.unwrap_or(0),
                    sec_id.unwrap_or(0),
                    eff_rev,
                    bytes.max(0),
                    free_inc,
                    comm_inc,
                    up.max(0),
                ],
            )?;
            rolled_vouchers += 1;
        }
        tx.execute("UPDATE vouchers SET stats_rolled_up = 1 WHERE id = ?1", params![vid])?;
    }

    let mut rolled_sessions = 0usize;
    let mut s_stmt = tx.prepare(
        "SELECT id, stopped_at, sector_id, duration_sec, bytes_in, bytes_out
         FROM session_history
         WHERE COALESCE(stats_rolled_up, 0) = 0",
    )?;
    let s_rows = s_stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(s_stmt);

    for (hid, stopped_at, sec_id_opt, dur, bin, bout) in s_rows {
        if let Some(sid) = sec_id_opt {
            let sdate = date_str_in_tz(stopped_at, tz_name);
            tx.execute(
                "INSERT INTO daily_sector_stats (stat_date, sector_id, sessions_count, bytes_in, bytes_out, uptime_sec)
                 VALUES (?1, ?2, 1, ?3, ?4, ?5)
                 ON CONFLICT(stat_date, sector_id)
                 DO UPDATE SET sessions_count = sessions_count + 1,
                               bytes_in = bytes_in + excluded.bytes_in,
                               bytes_out = bytes_out + excluded.bytes_out,
                               uptime_sec = uptime_sec + excluded.uptime_sec",
                params![sdate, sid, bin.max(0), bout.max(0), dur.max(0)],
            )?;
            rolled_sessions += 1;
        }
        tx.execute("UPDATE session_history SET stats_rolled_up = 1 WHERE id = ?1", params![hid])?;
    }

    Ok((rolled_vouchers, rolled_sessions))
}

fn run_maintenance_tx(
    conn: &mut Connection,
    db_path: &Path,
    tz_name: &str,
    purge_expired_days: i64,
    purge_logs_days: i64,
    now: i64,
) -> Result<MaintenanceRunReport> {
    let db_size_before = db_total_size(db_path);

    let check_rows: Vec<String> = {
        let mut st = conn.prepare("PRAGMA quick_check")?;
        let rows = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let quick_check_ok = check_rows.len() == 1 && check_rows[0] == "ok";
    let quick_check_detail = check_rows.join("; ");

    let (rolled_up_vouchers, rolled_up_sessions, purged_vouchers, purged_history, purged_auth_logs) = {
        let tx = conn.transaction()?;
        let (rv, rs) = rollup_unrolled_stats_tx(&tx, tz_name)?;

        let pv = if purge_expired_days > 0 {
            let cutoff = now.saturating_sub(purge_expired_days * 86_400);
            tx.execute(
                "DELETE FROM vouchers
                 WHERE status IN ('expired_validity', 'expired_uptime', 'expired_quota')
                   AND COALESCE(expired_at, expires_at, created_at) <= ?1
                   AND NOT EXISTS (SELECT 1 FROM active_sessions a WHERE a.voucher_id = vouchers.id)",
                params![cutoff],
            )?
        } else {
            0
        };

        let (ph, pa) = if purge_logs_days > 0 {
            let cutoff = now.saturating_sub(purge_logs_days * 86_400);
            let h = tx.execute(
                "DELETE FROM session_history WHERE stopped_at <= ?1 AND COALESCE(stats_rolled_up, 0) = 1",
                params![cutoff],
            )?;
            let a = tx.execute(
                "DELETE FROM auth_logs WHERE created_at <= ?1",
                params![cutoff],
            )?;
            (h, a)
        } else {
            (0, 0)
        };

        tx.execute(
            "INSERT INTO system_settings (key, value) VALUES ('last_cleanup_at', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![now.to_string()],
        )?;
        tx.commit()?;
        (rv, rs, pv, ph, pa)
    };

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize; VACUUM;")?;

    let db_size_after = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let wal_size_after = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    Ok(MaintenanceRunReport {
        quick_check_ok,
        quick_check_detail,
        rolled_up_vouchers,
        rolled_up_sessions,
        purged_vouchers,
        purged_history,
        purged_auth_logs,
        db_size_before,
        db_size_after,
        wal_size_after,
        ran_at: now,
    })
}

fn hot_restore_writer(
    conn: &mut Connection,
    db_path: &Path,
    staged_db_path: &Path,
    staged_assets_dir: &Path,
    assets_dir: &Path,
    backup_safety_path: &Path,
) -> Result<()> {
    if let Some(parent) = backup_safety_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(backup_safety_path);
    conn.execute("VACUUM INTO ?1", params![backup_safety_path.display().to_string()])
        .context("تعذر إنشاء نسخة الأمان قبل الاستعادة")?;

    let dummy = Connection::open_in_memory()?;
    let old_conn = std::mem::replace(conn, dummy);
    drop(old_conn);

    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", db_path.display(), suffix));
        let _ = std::fs::remove_file(p);
    }

    std::fs::copy(staged_db_path, db_path)
        .with_context(|| format!("فشل نسخ قاعدة البيانات المستعادة إلى {}", db_path.display()))?;

    if staged_assets_dir.exists() {
        let mut copied_any = false;
        for ent in std::fs::read_dir(staged_assets_dir)? {
            let ent = ent?;
            let path = ent.path();
            if path.is_file() {
                if !copied_any {
                    std::fs::create_dir_all(assets_dir)?;
                    copied_any = true;
                }
                if let Some(fname) = path.file_name() {
                    std::fs::copy(&path, assets_dir.join(fname))?;
                }
            }
        }
    }

    let fresh_conn = open_writer_connection(db_path)?;
    *conn = fresh_conn;
    Ok(())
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
                v.bytes_in, v.bytes_out,
                CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                CASE WHEN v.download_limit_bytes > 0 THEN v.download_limit_bytes ELSE p.download_limit_bytes END,
                CASE WHEN v.upload_limit_bytes > 0 THEN v.upload_limit_bytes ELSE p.upload_limit_bytes END,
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
                base_bytes_in: row.get(19)?,
                base_bytes_out: row.get(20)?,
                uptime_limit_sec: row.get(21)?,
                quota_limit_bytes: row.get(22)?,
                download_limit_bytes: row.get(23)?,
                upload_limit_bytes: row.get(24)?,
                expires_at: row.get(25)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn evaluate_voucher_expiry_full(
    status: &str,
    uptime_used: i64,
    bytes_in: i64,
    bytes_out: i64,
    uptime_limit: i64,
    quota_limit: i64,
    download_limit: i64,
    upload_limit: i64,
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
    let bytes_used = bytes_in.saturating_add(bytes_out);
    if quota_limit > 0 && bytes_used >= quota_limit {
        return ("expired_quota", Some(now));
    }
    if download_limit > 0 && bytes_out >= download_limit {
        return ("expired_quota", Some(now));
    }
    if upload_limit > 0 && bytes_in >= upload_limit {
        return ("expired_quota", Some(now));
    }
    ("active", None)
}

fn try_promote_queued_profile_tx(
    tx: &rusqlite::Transaction<'_>,
    voucher_id: i64,
    now: i64,
) -> Result<Option<QueuedProfileItem>> {
    let next = tx
        .query_row(
            "SELECT vqp.id, vqp.profile_id, vqp.sort_order, vqp.created_at,
                    v.username, p.name, p.validity_sec
             FROM voucher_queued_profiles vqp
             JOIN vouchers v ON v.id = vqp.voucher_id
             JOIN profiles p ON p.id = vqp.profile_id
             WHERE vqp.voucher_id = ?1 AND vqp.status = 'waiting'
             ORDER BY vqp.sort_order ASC, vqp.id ASC
             LIMIT 1",
            params![voucher_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()?;

    let Some((q_id, profile_id, sort_order, created_at, username, profile_name, validity_sec)) = next else {
        return Ok(None);
    };

    tx.execute(
        "UPDATE voucher_queued_profiles SET status = 'done'
         WHERE voucher_id = ?1 AND status = 'active'",
        params![voucher_id],
    )?;
    tx.execute(
        "UPDATE voucher_queued_profiles SET status = 'active', activated_at = ?2
         WHERE id = ?1",
        params![q_id, now],
    )?;

    let new_expires_at = if validity_sec > 0 {
        Some(now.saturating_add(validity_sec))
    } else {
        None
    };

    tx.execute(
        "UPDATE vouchers
         SET profile_id = ?2,
             status = 'active',
             uptime_used_sec = 0,
             bytes_in = 0,
             bytes_out = 0,
             extra_uptime_sec = 0,
             extra_quota_bytes = 0,
             download_limit_bytes = 0,
             upload_limit_bytes = 0,
             first_login_at = ?3,
             last_login_at = ?3,
             expires_at = ?4,
             expired_at = NULL
         WHERE id = ?1",
        params![voucher_id, profile_id, now, new_expires_at],
    )?;

    let details = serde_json::json!({
        "voucher_id": voucher_id,
        "queued_item_id": q_id,
        "new_profile_id": profile_id,
        "new_profile_name": profile_name,
    })
    .to_string();
    let _ = tx.execute(
        "INSERT INTO audit_logs (admin_id, action, target, details_json, created_at)
         VALUES (NULL, 'queued_profile_activated', ?1, ?2, ?3)",
        params![username, details, now],
    );

    Ok(Some(QueuedProfileItem {
        id: q_id,
        voucher_id,
        profile_id,
        profile_name,
        sort_order,
        status: "active".to_string(),
        created_at,
        activated_at: Some(now),
    }))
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
    last_ip: Option<&str>,
    last_mac: Option<&str>,
) -> Result<()> {
    let clean_ip = last_ip
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0.0.0.0");
    let clean_mac = last_mac
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00");
    tx.execute(
        "UPDATE vouchers
         SET uptime_used_sec = uptime_used_sec + ?2,
             bytes_in = bytes_in + ?3,
             bytes_out = bytes_out + ?4,
             last_login_at = MAX(COALESCE(last_login_at, 0), ?5),
             last_ip = COALESCE(?6, last_ip),
             last_mac = COALESCE(?7, last_mac)
         WHERE id = ?1",
        params![
            voucher_id,
            add_duration.max(0),
            add_in.max(0),
            add_out.max(0),
            now,
            clean_ip,
            clean_mac,
        ],
    )?;

    let info = tx
        .query_row(
            "SELECT v.status, v.uptime_used_sec, v.bytes_in, v.bytes_out,
                    CASE WHEN p.uptime_limit_sec > 0 THEN p.uptime_limit_sec + v.extra_uptime_sec ELSE 0 END,
                    CASE WHEN p.quota_limit_bytes > 0 THEN p.quota_limit_bytes + v.extra_quota_bytes ELSE 0 END,
                    CASE WHEN v.download_limit_bytes > 0 THEN v.download_limit_bytes ELSE p.download_limit_bytes END,
                    CASE WHEN v.upload_limit_bytes > 0 THEN v.upload_limit_bytes ELSE p.upload_limit_bytes END,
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
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Option<i64>>(10)?,
                ))
            },
        )
        .optional()?;

    if let Some((status, uptime_used, bytes_in, bytes_out, uptime_limit, quota_limit, dl_limit, ul_limit, expires_at, profile_id, reseller_id)) = info {
        let (next_status, expired_at) = evaluate_voucher_expiry_full(
            &status,
            uptime_used,
            bytes_in,
            bytes_out,
            uptime_limit,
            quota_limit,
            dl_limit,
            ul_limit,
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
        let delta_dur = add_duration.max(0);
        if total_delta_bytes > 0 || delta_dur > 0 {
            tx.execute(
                "INSERT INTO daily_stats (stat_date, profile_id, reseller_id, sector_id, activated_count, activated_revenue, total_bytes, uptime_sec)
                 VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?6)
                 ON CONFLICT(stat_date, profile_id, reseller_id, sector_id)
                 DO UPDATE SET total_bytes = total_bytes + excluded.total_bytes,
                               uptime_sec = uptime_sec + excluded.uptime_sec",
                params![
                    stat_date,
                    profile_id,
                    reseller_id.unwrap_or(0),
                    sector_id.unwrap_or(0),
                    total_delta_bytes,
                    delta_dur
                ],
            )?;
        }

        if let Some(sid) = sector_id {
            tx.execute(
                "INSERT INTO daily_sector_stats (stat_date, sector_id, sessions_count, bytes_in, bytes_out, uptime_sec)
                 VALUES (?1, ?2, 1, ?3, ?4, ?5)
                 ON CONFLICT(stat_date, sector_id)
                 DO UPDATE SET sessions_count = sessions_count + 1,
                               bytes_in = bytes_in + excluded.bytes_in,
                               bytes_out = bytes_out + excluded.bytes_out,
                               uptime_sec = uptime_sec + excluded.uptime_sec",
                params![
                    stat_date,
                    sid,
                    add_in.max(0),
                    add_out.max(0),
                    delta_dur
                ],
            )?;
        }

        if next_status.starts_with("expired_") {
            let has_other_active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM active_sessions WHERE voucher_id = ?1)",
                params![voucher_id],
                |r| r.get(0),
            )?;
            if !has_other_active {
                let _ = try_promote_queued_profile_tx(tx, voucher_id, now)?;
            }
        }
    }
    Ok(())
}

fn handle_write_cmd(conn: &mut Connection, db_path: &Path, cmd: DbWriteCmd) {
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
                let acct_price = if input.accounting_price == 0.0 && input.price != 0.0 {
                    input.price
                } else {
                    input.accounting_price
                };
                let pr_price = if input.printed_price == 0.0 && input.price != 0.0 {
                    input.price
                } else {
                    input.printed_price
                };
                let base_price = if acct_price != 0.0 { acct_price } else { input.price };
                let comm_mode = if input.commission_mode == "fixed" {
                    "fixed".to_string()
                } else {
                    "percent".to_string()
                };
                let validity_mode = if input.validity_mode.trim().is_empty() {
                    "first_auth".to_string()
                } else {
                    input.validity_mode
                };
                let shared_users = if input.shared_users <= 0 { 1 } else { input.shared_users };
                let warn_pct = if input.stock_warn_percent <= 0 {
                    70
                } else {
                    input.stock_warn_percent.clamp(1, 100)
                };
                let crit_pct = if input.stock_critical_percent <= 0 {
                    95
                } else {
                    input.stock_critical_percent.clamp(1, 100)
                };

                let interim_val = input.acct_interim_interval.unwrap_or(300).clamp(0, 86400);

                conn.execute(
                    "INSERT INTO profiles (
                        name, mikrotik_group, price, accounting_price, printed_price,
                        commission_value, commission_mode, validity_sec, validity_mode,
                        uptime_limit_sec, quota_limit_bytes, shared_users, kick_oldest_on_limit,
                        lock_mac_on_first_login, custom_rate_limit, rate_down_kbps, rate_up_kbps,
                        address_list, allowed_hours_json, time_window_enabled,
                        stock_alert_enabled, stock_warn_percent, stock_critical_percent,
                        default_template_id, download_limit_bytes, upload_limit_bytes,
                        framed_pool, acct_interim_interval, allowed_nas_id, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30)",
                    params![
                        input.name,
                        input.mikrotik_group,
                        base_price,
                        acct_price,
                        pr_price,
                        input.commission_value,
                        comm_mode,
                        input.validity_sec,
                        validity_mode,
                        input.uptime_limit_sec,
                        input.quota_limit_bytes,
                        shared_users,
                        if input.kick_oldest_on_limit { 1 } else { 0 },
                        if input.lock_mac_on_first_login { 1 } else { 0 },
                        input.custom_rate_limit,
                        input.rate_down_kbps.max(0),
                        input.rate_up_kbps.max(0),
                        input.address_list,
                        input.allowed_hours_json,
                        if input.time_window_enabled { 1 } else { 0 },
                        if input.stock_alert_enabled { 1 } else { 0 },
                        warn_pct,
                        crit_pct,
                        input.default_template_id,
                        input.download_limit_bytes.max(0),
                        input.upload_limit_bytes.max(0),
                        input.framed_pool,
                        interim_val,
                        input.allowed_nas_id,
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                Ok(Profile {
                    id,
                    name: input.name,
                    mikrotik_group: input.mikrotik_group,
                    price: base_price,
                    accounting_price: acct_price,
                    printed_price: pr_price,
                    commission_value: input.commission_value,
                    commission_mode: comm_mode,
                    validity_sec: input.validity_sec,
                    validity_mode,
                    uptime_limit_sec: input.uptime_limit_sec,
                    quota_limit_bytes: input.quota_limit_bytes,
                    shared_users,
                    kick_oldest_on_limit: input.kick_oldest_on_limit,
                    lock_mac_on_first_login: input.lock_mac_on_first_login,
                    custom_rate_limit: input.custom_rate_limit,
                    rate_down_kbps: input.rate_down_kbps.max(0),
                    rate_up_kbps: input.rate_up_kbps.max(0),
                    address_list: input.address_list,
                    allowed_hours_json: input.allowed_hours_json,
                    time_window_enabled: input.time_window_enabled,
                    stock_alert_enabled: input.stock_alert_enabled,
                    stock_warn_percent: warn_pct,
                    stock_critical_percent: crit_pct,
                    default_template_id: input.default_template_id,
                    download_limit_bytes: input.download_limit_bytes.max(0),
                    upload_limit_bytes: input.upload_limit_bytes.max(0),
                    framed_pool: input.framed_pool,
                    acct_interim_interval: interim_val,
                    allowed_nas_id: input.allowed_nas_id,
                    created_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateProfile { id, input, reply } => {
            let res = (|| -> Result<Profile> {
                let acct_price = if input.accounting_price == 0.0 && input.price != 0.0 {
                    input.price
                } else {
                    input.accounting_price
                };
                let pr_price = if input.printed_price == 0.0 && input.price != 0.0 {
                    input.price
                } else {
                    input.printed_price
                };
                let base_price = if acct_price != 0.0 { acct_price } else { input.price };
                let comm_mode = if input.commission_mode == "fixed" {
                    "fixed".to_string()
                } else {
                    "percent".to_string()
                };
                let validity_mode = if input.validity_mode.trim().is_empty() {
                    "first_auth".to_string()
                } else {
                    input.validity_mode
                };
                let shared_users = if input.shared_users <= 0 { 1 } else { input.shared_users };
                let warn_pct = if input.stock_warn_percent <= 0 {
                    70
                } else {
                    input.stock_warn_percent.clamp(1, 100)
                };
                let crit_pct = if input.stock_critical_percent <= 0 {
                    95
                } else {
                    input.stock_critical_percent.clamp(1, 100)
                };
                let interim_val = match input.acct_interim_interval {
                    Some(v) => v.clamp(0, 86400),
                    None => conn
                        .query_row(
                            "SELECT acct_interim_interval FROM profiles WHERE id = ?1",
                            params![id],
                            |r| r.get::<_, i64>(0),
                        )
                        .unwrap_or(300),
                };

                conn.execute(
                    "UPDATE profiles
                     SET name = ?2, mikrotik_group = ?3, price = ?4, accounting_price = ?5, printed_price = ?6,
                         commission_value = ?7, commission_mode = ?8, validity_sec = ?9, validity_mode = ?10,
                         uptime_limit_sec = ?11, quota_limit_bytes = ?12, shared_users = ?13,
                         kick_oldest_on_limit = ?14, lock_mac_on_first_login = ?15,
                         custom_rate_limit = ?16, rate_down_kbps = ?17, rate_up_kbps = ?18,
                         address_list = ?19, allowed_hours_json = ?20, time_window_enabled = ?21,
                         stock_alert_enabled = ?22, stock_warn_percent = ?23, stock_critical_percent = ?24,
                         default_template_id = ?25, download_limit_bytes = ?26, upload_limit_bytes = ?27,
                         framed_pool = ?28, acct_interim_interval = ?29, allowed_nas_id = ?30
                     WHERE id = ?1",
                    params![
                        id,
                        input.name,
                        input.mikrotik_group,
                        base_price,
                        acct_price,
                        pr_price,
                        input.commission_value,
                        comm_mode,
                        input.validity_sec,
                        validity_mode,
                        input.uptime_limit_sec,
                        input.quota_limit_bytes,
                        shared_users,
                        if input.kick_oldest_on_limit { 1 } else { 0 },
                        if input.lock_mac_on_first_login { 1 } else { 0 },
                        input.custom_rate_limit,
                        input.rate_down_kbps.max(0),
                        input.rate_up_kbps.max(0),
                        input.address_list,
                        input.allowed_hours_json,
                        if input.time_window_enabled { 1 } else { 0 },
                        if input.stock_alert_enabled { 1 } else { 0 },
                        warn_pct,
                        crit_pct,
                        input.default_template_id,
                        input.download_limit_bytes.max(0),
                        input.upload_limit_bytes.max(0),
                        input.framed_pool,
                        interim_val,
                        input.allowed_nas_id,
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
                    price: base_price,
                    accounting_price: acct_price,
                    printed_price: pr_price,
                    commission_value: input.commission_value,
                    commission_mode: comm_mode,
                    validity_sec: input.validity_sec,
                    validity_mode,
                    uptime_limit_sec: input.uptime_limit_sec,
                    quota_limit_bytes: input.quota_limit_bytes,
                    shared_users,
                    kick_oldest_on_limit: input.kick_oldest_on_limit,
                    lock_mac_on_first_login: input.lock_mac_on_first_login,
                    custom_rate_limit: input.custom_rate_limit,
                    rate_down_kbps: input.rate_down_kbps.max(0),
                    rate_up_kbps: input.rate_up_kbps.max(0),
                    address_list: input.address_list,
                    allowed_hours_json: input.allowed_hours_json,
                    time_window_enabled: input.time_window_enabled,
                    stock_alert_enabled: input.stock_alert_enabled,
                    stock_warn_percent: warn_pct,
                    stock_critical_percent: crit_pct,
                    default_template_id: input.default_template_id,
                    download_limit_bytes: input.download_limit_bytes.max(0),
                    upload_limit_bytes: input.upload_limit_bytes.max(0),
                    framed_pool: input.framed_pool,
                    acct_interim_interval: interim_val,
                    allowed_nas_id: input.allowed_nas_id,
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
                    "INSERT INTO sectors (name, match_type, match_value, nas_id, notes, auto_discovered, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL)",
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
                    auto_discovered: false,
                    last_seen_at: None,
                    sessions_count: 0,
                    total_bytes: 0,
                    uptime_sec: 0,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateSectorNameNotes { id, name, notes, reply } => {
            let res = (|| -> Result<Option<Sector>> {
                let n = conn.execute(
                    "UPDATE sectors SET name = ?2, notes = ?3 WHERE id = ?1",
                    params![id, name, notes],
                )?;
                if n == 0 {
                    return Ok(None);
                }
                let all = query_all_sectors(conn)?;
                Ok(all.into_iter().find(|s| s.id == id))
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::EnsureAutoSector { match_value, now, reply } => {
            let res = (|| -> Result<(i64, Vec<Sector>)> {
                let existing: Option<i64> = conn
                    .query_row(
                        "SELECT id FROM sectors
                         WHERE match_type IN ('nas_port_id', 'nas_port')
                           AND LOWER(match_value) = LOWER(?1)
                         ORDER BY id ASC LIMIT 1",
                        params![match_value],
                        |r| r.get(0),
                    )
                    .optional()?;
                let sid = if let Some(eid) = existing {
                    conn.execute(
                        "UPDATE sectors SET last_seen_at = MAX(COALESCE(last_seen_at, 0), ?2) WHERE id = ?1",
                        params![eid, now],
                    )?;
                    eid
                } else {
                    conn.execute(
                        "INSERT OR IGNORE INTO sectors (name, match_type, match_value, nas_id, notes, auto_discovered, last_seen_at)
                         VALUES (?1, 'nas_port_id', ?1, NULL, 'مكتشف تلقائياً من حزم RADIUS', 1, ?2)",
                        params![match_value, now],
                    )?;
                    conn.query_row(
                        "SELECT id FROM sectors
                         WHERE match_type IN ('nas_port_id', 'nas_port')
                           AND LOWER(match_value) = LOWER(?1)
                         ORDER BY id ASC LIMIT 1",
                        params![match_value],
                        |r| r.get(0),
                    )?
                };
                let all = query_all_sectors(conn)?;
                Ok((sid, all))
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::TouchSectorLastSeen { sector_id, now } => {
            let _ = conn.execute(
                "UPDATE sectors SET last_seen_at = MAX(COALESCE(last_seen_at, 0), ?2) WHERE id = ?1",
                params![sector_id, now],
            );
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
            suffix,
            note,
            promo_id,
            append_batch_id,
            unit_price,
            template_id,
            printed_by,
            vouchers,
            now,
            reply,
        } => {
            let res = (|| -> Result<BatchPrintResponse> {
                let tx = conn.transaction()?;

                let (effective_batch_id, effective_batch_code, effective_profile_id, effective_reseller_id, effective_tpl_id, effective_note, effective_print_count, existing_unit_price): (
                    i64,
                    String,
                    i64,
                    Option<i64>,
                    Option<i64>,
                    Option<String>,
                    i64,
                    Option<f64>,
                ) = if let Some(target_bid) = append_batch_id {
                    let row = tx
                        .query_row(
                            "SELECT batch_code, profile_id, reseller_id, template_id, note, print_count, unit_price
                             FROM batches WHERE id = ?1",
                            params![target_bid],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, i64>(1)?,
                                    r.get::<_, Option<i64>>(2)?,
                                    r.get::<_, Option<i64>>(3)?,
                                    r.get::<_, Option<String>>(4)?,
                                    r.get::<_, i64>(5)?,
                                    r.get::<_, f64>(6)?,
                                ))
                            },
                        )
                        .optional()?
                        .ok_or_else(|| anyhow!("رقم الدفعة المحدد للإلحاق غير موجود (#{target_bid})"))?;
                    let add_qty = vouchers.len() as i64;
                    tx.execute(
                        "UPDATE batches
                         SET quantity = quantity + ?2,
                             last_printed_at = ?3,
                             template_id = COALESCE(?4, template_id)
                         WHERE id = ?1",
                        params![target_bid, add_qty, now, template_id],
                    )?;
                    (
                        target_bid,
                        row.0,
                        row.1,
                        reseller_id.or(row.2),
                        template_id.or(row.3),
                        note.or(row.4),
                        row.5,
                        Some(row.6),
                    )
                } else {
                    let quantity = vouchers.len() as i64;
                    tx.execute(
                        "INSERT INTO batches (batch_code, profile_id, reseller_id, prefix, suffix, note, promo_id, quantity, unit_price, is_frozen, is_archived, print_count, last_printed_at, template_id, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, 1, ?10, ?11, ?10)",
                        params![
                            batch_code,
                            profile_id,
                            reseller_id,
                            prefix,
                            suffix,
                            note,
                            promo_id,
                            quantity,
                            unit_price,
                            now,
                            template_id
                        ],
                    )?;
                    let bid = tx.last_insert_rowid();
                    (bid, batch_code, profile_id, reseller_id, template_id, note, 1, None)
                };

                let (profile_name, mikrotik_group, validity_sec, uptime_limit_sec, quota_limit_bytes, card_printed_price): (
                    String,
                    String,
                    i64,
                    i64,
                    i64,
                    f64,
                ) = tx.query_row(
                    "SELECT name, mikrotik_group, validity_sec, uptime_limit_sec, quota_limit_bytes,
                            CASE WHEN printed_price > 0 THEN printed_price ELSE price END
                     FROM profiles WHERE id = ?1",
                    params![effective_profile_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )?;

                let pos_name: Option<String> = match effective_reseller_id {
                    Some(rid) => tx
                        .query_row("SELECT name FROM resellers WHERE id = ?1", params![rid], |r| r.get(0))
                        .optional()?,
                    None => None,
                };

                let quantity = vouchers.len() as i64;
                let start_serial = allocate_serials_tx(&tx, quantity)?;
                let final_unit_price = existing_unit_price.unwrap_or(unit_price);
                let display_card_price = if card_printed_price > 0.0 {
                    card_printed_price
                } else {
                    final_unit_price
                };

                let mut cards = Vec::with_capacity(vouchers.len());
                {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO vouchers (
                            username, username_norm, password, profile_id, batch_id, reseller_id,
                            status, created_at, expires_at, serial_no, is_free_promo, promo_code, note, source
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unused', ?7, ?8, ?9, ?10, ?11, ?12, 'local')",
                    )?;
                    for (idx, v) in vouchers.iter().enumerate() {
                        let serial_no = start_serial + idx as i64;
                        stmt.execute(params![
                            v.username,
                            v.username_norm,
                            v.password,
                            effective_profile_id,
                            effective_batch_id,
                            effective_reseller_id,
                            now,
                            v.expires_at,
                            serial_no,
                            if v.is_free_promo { 1 } else { 0 },
                            v.promo_code,
                            v.note
                        ])?;
                        cards.push(PrintVoucherCard {
                            serial_no,
                            username: v.username.clone(),
                            password: v.password.clone(),
                            profile_name: profile_name.clone(),
                            mikrotik_group: mikrotik_group.clone(),
                            price: display_card_price,
                            validity_sec,
                            uptime_limit_sec,
                            quota_limit_bytes,
                            batch_code: effective_batch_code.clone(),
                            pos_name: pos_name.clone(),
                            is_free_promo: v.is_free_promo,
                            promo_code: v.promo_code.clone(),
                            print_count: effective_print_count,
                            created_at: now,
                            status: "unused".to_string(),
                        });
                    }
                }

                tx.execute(
                    "INSERT INTO batch_print_logs (batch_id, template_id, print_mode, cards_count, printed_by, printed_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        effective_batch_id,
                        effective_tpl_id,
                        if append_batch_id.is_some() { "append" } else { "generate" },
                        quantity,
                        printed_by,
                        now
                    ],
                )?;

                tx.commit()?;
                Ok(BatchPrintResponse {
                    batch_id: effective_batch_id,
                    batch_code: effective_batch_code,
                    profile_name,
                    pos_name,
                    note: effective_note,
                    unit_price: display_card_price,
                    quantity,
                    print_count: effective_print_count,
                    template_id: effective_tpl_id,
                    created_at: now,
                    cards,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::RecordBatchPrint {
            batch_id,
            template_id,
            print_mode,
            cards_count,
            printed_by,
            now,
            reply,
        } => {
            let res = (|| -> Result<i64> {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE batches SET print_count = print_count + 1, last_printed_at = ?2 WHERE id = ?1",
                    params![batch_id, now],
                )?;
                tx.execute(
                    "INSERT INTO batch_print_logs (batch_id, template_id, print_mode, cards_count, printed_by, printed_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![batch_id, template_id, print_mode, cards_count, printed_by, now],
                )?;
                let cnt: i64 = tx.query_row(
                    "SELECT print_count FROM batches WHERE id = ?1",
                    params![batch_id],
                    |r| r.get(0),
                )?;
                tx.commit()?;
                Ok(cnt)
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
        DbWriteCmd::SetBatchArchived {
            batch_id,
            is_archived,
            reply,
        } => {
            let res = (|| -> Result<bool> {
                let tx = conn.transaction()?;
                let val = if is_archived { 1 } else { 0 };
                let changed = tx.execute(
                    "UPDATE batches SET is_archived = ?2 WHERE id = ?1",
                    params![batch_id, val],
                )?;
                tx.execute(
                    "UPDATE vouchers SET is_archived = ?2 WHERE batch_id = ?1",
                    params![batch_id, val],
                )?;
                tx.commit()?;
                Ok(changed > 0)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::SetVouchersArchived {
            voucher_ids,
            is_archived,
            reply,
        } => {
            let res = (|| -> Result<usize> {
                let tx = conn.transaction()?;
                let val = if is_archived { 1 } else { 0 };
                let mut total = 0usize;
                let mut stmt = tx.prepare_cached("UPDATE vouchers SET is_archived = ?2 WHERE id = ?1")?;
                for vid in voucher_ids {
                    total += stmt.execute(params![vid, val])?;
                }
                drop(stmt);
                tx.commit()?;
                Ok(total)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::BulkDeleteVouchers { voucher_ids, reply } => {
            let res = (|| -> Result<(usize, usize)> {
                let tx = conn.transaction()?;
                let mut deleted = 0usize;
                let mut skipped_online = 0usize;
                let mut check_stmt = tx.prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM active_sessions WHERE voucher_id = ?1)",
                )?;
                let mut del_stmt = tx.prepare_cached("DELETE FROM vouchers WHERE id = ?1")?;
                for vid in voucher_ids {
                    let is_online: bool = check_stmt.query_row(params![vid], |r| r.get(0))?;
                    if is_online {
                        skipped_online += 1;
                    } else {
                        deleted += del_stmt.execute(params![vid])?;
                    }
                }
                drop(check_stmt);
                drop(del_stmt);
                tx.commit()?;
                if deleted > 0 {
                    let _ = conn.execute_batch("PRAGMA incremental_vacuum(200);");
                }
                Ok((deleted, skipped_online))
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::TouchVoucherLastLogin { voucher_id, now } => {
            let _ = conn.execute(
                "UPDATE vouchers SET last_login_at = MAX(COALESCE(last_login_at, 0), ?2) WHERE id = ?1",
                params![voucher_id, now],
            );
        }
        DbWriteCmd::UpdateVoucherLastSeen {
            voucher_id,
            last_ip,
            last_mac,
            now,
        } => {
            let clean_ip = last_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "0.0.0.0");
            let clean_mac = last_mac
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00");
            let _ = conn.execute(
                "UPDATE vouchers
                 SET last_login_at = MAX(COALESCE(last_login_at, 0), ?4),
                     last_ip = COALESCE(?2, last_ip),
                     last_mac = COALESCE(?3, last_mac)
                 WHERE id = ?1",
                params![voucher_id, clean_ip, clean_mac, now],
            );
        }
        DbWriteCmd::CreatePos { input, now, reply } => {
            let res = (|| -> Result<PosPoint> {
                let comm_mode = if input.commission_mode == "fixed" { "fixed" } else { "percent" };
                let pos_type = if input.pos_type.trim().is_empty() { "pos" } else { input.pos_type.trim() };
                conn.execute(
                    "INSERT INTO resellers (name, pos_code, pos_type, phone, location, commission_percent, commission_mode, alerts_enabled, card_prefix, card_suffix, is_active, notes, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        input.name,
                        input.pos_code,
                        pos_type,
                        input.phone,
                        input.location,
                        input.commission_percent,
                        comm_mode,
                        if input.alerts_enabled { 1 } else { 0 },
                        input.card_prefix,
                        input.card_suffix,
                        if input.is_active { 1 } else { 0 },
                        input.notes,
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                Ok(PosPoint {
                    id,
                    name: input.name,
                    pos_code: input.pos_code,
                    pos_type: pos_type.to_string(),
                    phone: input.phone,
                    location: input.location,
                    commission_percent: input.commission_percent,
                    commission_mode: comm_mode.to_string(),
                    alerts_enabled: input.alerts_enabled,
                    card_prefix: input.card_prefix,
                    card_suffix: input.card_suffix,
                    is_active: input.is_active,
                    notes: input.notes,
                    created_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdatePos { id, input, reply } => {
            let res = (|| -> Result<PosPoint> {
                let comm_mode = if input.commission_mode == "fixed" { "fixed" } else { "percent" };
                let pos_type = if input.pos_type.trim().is_empty() { "pos" } else { input.pos_type.trim() };
                conn.execute(
                    "UPDATE resellers
                     SET name = ?2, pos_code = ?3, pos_type = ?4, phone = ?5, location = ?6,
                         commission_percent = ?7, commission_mode = ?8, alerts_enabled = ?9,
                         card_prefix = ?10, card_suffix = ?11, is_active = ?12, notes = ?13
                     WHERE id = ?1",
                    params![
                        id,
                        input.name,
                        input.pos_code,
                        pos_type,
                        input.phone,
                        input.location,
                        input.commission_percent,
                        comm_mode,
                        if input.alerts_enabled { 1 } else { 0 },
                        input.card_prefix,
                        input.card_suffix,
                        if input.is_active { 1 } else { 0 },
                        input.notes
                    ],
                )?;
                let created_at: i64 = conn.query_row(
                    "SELECT created_at FROM resellers WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                Ok(PosPoint {
                    id,
                    name: input.name,
                    pos_code: input.pos_code,
                    pos_type: pos_type.to_string(),
                    phone: input.phone,
                    location: input.location,
                    commission_percent: input.commission_percent,
                    commission_mode: comm_mode.to_string(),
                    alerts_enabled: input.alerts_enabled,
                    card_prefix: input.card_prefix,
                    card_suffix: input.card_suffix,
                    is_active: input.is_active,
                    notes: input.notes,
                    created_at,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeletePos { id, reply } => {
            let res = (|| -> Result<bool> {
                let has_refs: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM vouchers WHERE reseller_id = ?1)
                         OR EXISTS(SELECT 1 FROM batches WHERE reseller_id = ?1)
                         OR EXISTS(SELECT 1 FROM financial_ledger WHERE reseller_id = ?1)",
                    params![id],
                    |r| r.get(0),
                )?;
                if has_refs {
                    anyhow::bail!("لا يمكن حذف نقطة البيع لوجود دفعات أو كروت أو قيود مالية مرتبطة بها؛ يمكنك تعطيلها بدلاً من الحذف");
                }
                let n = conn.execute("DELETE FROM resellers WHERE id = ?1", params![id])?;
                Ok(n > 0)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::CreatePromotion { input, now, reply } => {
            let res = (|| -> Result<Promotion> {
                conn.execute(
                    "INSERT INTO promotions (name, promo_type, every_n, free_count, bonus_code_prefix, bonus_note, is_active, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        input.name,
                        input.promo_type,
                        input.every_n.max(0),
                        input.free_count.max(0),
                        input.bonus_code_prefix,
                        input.bonus_note,
                        if input.is_active { 1 } else { 0 },
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                Ok(Promotion {
                    id,
                    name: input.name,
                    promo_type: input.promo_type,
                    every_n: input.every_n.max(0),
                    free_count: input.free_count.max(0),
                    bonus_code_prefix: input.bonus_code_prefix,
                    bonus_note: input.bonus_note,
                    is_active: input.is_active,
                    created_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdatePromotion { id, input, reply } => {
            let res = (|| -> Result<Promotion> {
                conn.execute(
                    "UPDATE promotions SET name = ?2, promo_type = ?3, every_n = ?4, free_count = ?5, bonus_code_prefix = ?6, bonus_note = ?7, is_active = ?8 WHERE id = ?1",
                    params![
                        id,
                        input.name,
                        input.promo_type,
                        input.every_n.max(0),
                        input.free_count.max(0),
                        input.bonus_code_prefix,
                        input.bonus_note,
                        if input.is_active { 1 } else { 0 },
                    ],
                )?;
                let created_at: i64 = conn.query_row(
                    "SELECT created_at FROM promotions WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                Ok(Promotion {
                    id,
                    name: input.name,
                    promo_type: input.promo_type,
                    every_n: input.every_n.max(0),
                    free_count: input.free_count.max(0),
                    bonus_code_prefix: input.bonus_code_prefix,
                    bonus_note: input.bonus_note,
                    is_active: input.is_active,
                    created_at,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeletePromotion { id, reply } => {
            let res = conn
                .execute("DELETE FROM promotions WHERE id = ?1", params![id])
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
        DbWriteCmd::CreateSingleVoucher {
            username,
            username_norm,
            password,
            profile_id,
            lock_mac_override,
            expires_at,
            download_limit_bytes,
            upload_limit_bytes,
            framed_ip_address,
            framed_pool,
            allowed_nas_id,
            now,
            reply,
        } => {
            let res = (|| -> Result<i64> {
                let tx = conn.transaction()?;
                let is_retired: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM retired_voucher_codes WHERE code = ?1)",
                    params![username_norm],
                    |r| r.get(0),
                )?;
                if is_retired {
                    anyhow::bail!("رقم الكرت مستخدم ومحذوف مسبقاً ولا يمكن إعادة استخدامه لمنع التكرار");
                }
                let serial_no = allocate_serials_tx(&tx, 1)?;
                tx.execute(
                    "INSERT INTO vouchers (
                        username, username_norm, password, profile_id, status, lock_mac_override,
                        download_limit_bytes, upload_limit_bytes, framed_ip_address, framed_pool, allowed_nas_id,
                        created_at, expires_at, serial_no, source
                     ) VALUES (?1, ?2, ?3, ?4, 'unused', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'local')",
                    params![
                        username,
                        username_norm,
                        password,
                        profile_id,
                        lock_mac_override,
                        download_limit_bytes.max(0),
                        upload_limit_bytes.max(0),
                        framed_ip_address,
                        framed_pool,
                        allowed_nas_id,
                        now,
                        expires_at,
                        serial_no
                    ],
                )?;
                let id = tx.last_insert_rowid();
                tx.commit()?;
                Ok(id)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateVoucherDetails {
            voucher_id,
            password,
            profile_id,
            lock_mac_override,
            download_limit_bytes,
            upload_limit_bytes,
            framed_ip_address,
            framed_pool,
            allowed_nas_id,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE vouchers
                     SET password = ?2, profile_id = ?3, lock_mac_override = ?4,
                         download_limit_bytes = ?5, upload_limit_bytes = ?6,
                         framed_ip_address = ?7, framed_pool = ?8, allowed_nas_id = ?9
                     WHERE id = ?1",
                    params![
                        voucher_id,
                        password,
                        profile_id,
                        lock_mac_override,
                        download_limit_bytes.max(0),
                        upload_limit_bytes.max(0),
                        framed_ip_address,
                        framed_pool,
                        allowed_nas_id,
                    ],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::ResetVoucherCounters {
            voucher_id,
            clear_mac,
            reply,
        } => {
            let res = (|| -> Result<(String, String)> {
                let tx = conn.transaction()?;
                let username: String = tx
                    .query_row(
                        "SELECT username FROM vouchers WHERE id = ?1",
                        params![voucher_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(|| anyhow!("الكرت غير موجود"))?;

                tx.execute(
                    "DELETE FROM active_sessions WHERE voucher_id = ?1",
                    params![voucher_id],
                )?;

                if clear_mac {
                    tx.execute(
                        "UPDATE vouchers
                         SET status = 'unused',
                             uptime_used_sec = 0,
                             bytes_in = 0,
                             bytes_out = 0,
                             first_login_at = NULL,
                             last_login_at = NULL,
                             expires_at = NULL,
                             expired_at = NULL,
                             locked_mac = NULL
                         WHERE id = ?1",
                        params![voucher_id],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE vouchers
                         SET status = 'unused',
                             uptime_used_sec = 0,
                             bytes_in = 0,
                             bytes_out = 0,
                             first_login_at = NULL,
                             last_login_at = NULL,
                             expires_at = NULL,
                             expired_at = NULL
                         WHERE id = ?1",
                        params![voucher_id],
                    )?;
                }
                tx.commit()?;
                Ok((username, "unused".to_string()))
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::AddQueuedProfile {
            voucher_id,
            profile_id,
            sort_order,
            now,
            reply,
        } => {
            let res = (|| -> Result<QueuedProfileItem> {
                let tx = conn.transaction()?;
                let exists_v: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM vouchers WHERE id = ?1)",
                    params![voucher_id],
                    |r| r.get(0),
                )?;
                if !exists_v {
                    anyhow::bail!("الكرت غير موجود");
                }
                let profile_name: String = tx
                    .query_row(
                        "SELECT name FROM profiles WHERE id = ?1",
                        params![profile_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(|| anyhow!("الباقة غير موجودة"))?;

                let next_order = match sort_order {
                    Some(o) => o,
                    None => {
                        tx.query_row(
                            "SELECT COALESCE(MAX(sort_order), 0) + 1 FROM voucher_queued_profiles WHERE voucher_id = ?1",
                            params![voucher_id],
                            |r| r.get(0),
                        )?
                    }
                };

                tx.execute(
                    "INSERT INTO voucher_queued_profiles (voucher_id, profile_id, sort_order, status, created_at)
                     VALUES (?1, ?2, ?3, 'waiting', ?4)",
                    params![voucher_id, profile_id, next_order, now],
                )?;
                let id = tx.last_insert_rowid();
                tx.commit()?;
                Ok(QueuedProfileItem {
                    id,
                    voucher_id,
                    profile_id,
                    profile_name,
                    sort_order: next_order,
                    status: "waiting".to_string(),
                    created_at: now,
                    activated_at: None,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeleteQueuedProfile {
            voucher_id,
            item_id,
            reply,
        } => {
            let res = conn
                .execute(
                    "DELETE FROM voucher_queued_profiles WHERE id = ?1 AND voucher_id = ?2",
                    params![item_id, voucher_id],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::TryPromoteQueuedProfile {
            voucher_id,
            now,
            reply,
        } => {
            let res = (|| -> Result<Option<QueuedProfileItem>> {
                let tx = conn.transaction()?;
                let promoted = try_promote_queued_profile_tx(&tx, voucher_id, now)?;
                tx.commit()?;
                Ok(promoted)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeleteSingleVoucher { voucher_id, reply } => {
            let res = (|| -> Result<bool> {
                let is_online: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM active_sessions WHERE voucher_id = ?1)",
                    params![voucher_id],
                    |r| r.get(0),
                )?;
                if is_online {
                    anyhow::bail!("لا يمكن حذف كرت متصل حالياً؛ افصل الجلسة أولاً");
                }
                let deleted = conn.execute("DELETE FROM vouchers WHERE id = ?1", params![voucher_id])?;
                Ok(deleted > 0)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::ExtendVoucher {
            voucher_id,
            add_uptime_sec,
            add_quota_bytes,
            add_validity_sec,
            new_expires_at,
            reactivate,
            now,
            reply,
        } => {
            let res = (|| -> Result<ExtendedVoucherInfo> {
                let tx = conn.transaction()?;
                let row = tx
                    .query_row(
                        "SELECT v.username, v.status, v.uptime_used_sec, (v.bytes_in + v.bytes_out),
                                v.extra_uptime_sec, v.extra_quota_bytes, v.first_login_at, v.expires_at,
                                p.uptime_limit_sec, p.quota_limit_bytes
                         FROM vouchers v
                         JOIN profiles p ON p.id = v.profile_id
                         WHERE v.id = ?1",
                        params![voucher_id],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, i64>(3)?,
                                r.get::<_, i64>(4)?,
                                r.get::<_, i64>(5)?,
                                r.get::<_, Option<i64>>(6)?,
                                r.get::<_, Option<i64>>(7)?,
                                r.get::<_, i64>(8)?,
                                r.get::<_, i64>(9)?,
                            ))
                        },
                    )
                    .optional()?
                    .ok_or_else(|| anyhow!("الكرت غير موجود"))?;

                let (username, cur_status, up_used, bytes_used, ex_up, ex_q, first_login, cur_exp, p_up, p_q) = row;
                let next_ex_up = ex_up.saturating_add(add_uptime_sec.max(0));
                let next_ex_q = ex_q.saturating_add(add_quota_bytes.max(0));

                let next_exp = if let Some(explicit) = new_expires_at {
                    Some(explicit)
                } else if add_validity_sec > 0 {
                    let base = cur_exp.map(|e| e.max(now)).unwrap_or(now);
                    Some(base.saturating_add(add_validity_sec))
                } else {
                    cur_exp
                };

                let total_up_limit = if p_up > 0 { p_up.saturating_add(next_ex_up) } else { 0 };
                let total_q_limit = if p_q > 0 { p_q.saturating_add(next_ex_q) } else { 0 };

                let next_status = if reactivate {
                    if cur_status == "unused" && first_login.is_none() {
                        "unused".to_string()
                    } else {
                        let (eval_st, _) = evaluate_voucher_expiry(
                            "active",
                            up_used,
                            bytes_used,
                            total_up_limit,
                            total_q_limit,
                            next_exp,
                            now,
                        );
                        eval_st.to_string()
                    }
                } else {
                    cur_status
                };

                let next_expired_at: Option<i64> = if next_status == "active" || next_status == "unused" {
                    None
                } else {
                    Some(now)
                };

                tx.execute(
                    "UPDATE vouchers
                     SET extra_uptime_sec = ?2,
                         extra_quota_bytes = ?3,
                         expires_at = ?4,
                         status = ?5,
                         expired_at = ?6
                     WHERE id = ?1",
                    params![
                        voucher_id,
                        next_ex_up,
                        next_ex_q,
                        next_exp,
                        next_status,
                        next_expired_at
                    ],
                )?;
                tx.commit()?;

                let rem_up = if total_up_limit > 0 {
                    Some((total_up_limit - up_used).max(0))
                } else {
                    None
                };
                let rem_q = if total_q_limit > 0 {
                    Some((total_q_limit - bytes_used).max(0))
                } else {
                    None
                };
                Ok(ExtendedVoucherInfo {
                    voucher_id,
                    username,
                    status: next_status,
                    uptime_limit_sec: total_up_limit,
                    quota_limit_bytes: total_q_limit,
                    expires_at: next_exp,
                    remaining_uptime_sec: rem_up,
                    remaining_quota_bytes: rem_q,
                    coa_results: Vec::new(),
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::SeedDefaultTemplatesIfEmpty { now, reply } => {
            let res = seed_default_templates(conn, now);
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateTemplate {
            name,
            template_type,
            config_json,
            now,
            reply,
        } => {
            let res = (|| -> Result<CardTemplate> {
                conn.execute(
                    "INSERT INTO card_templates (name, template_type, config_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![name, template_type, config_json, now],
                )?;
                let id = conn.last_insert_rowid();
                Ok(CardTemplate {
                    id,
                    name,
                    template_type,
                    config_json,
                    front_image_path: None,
                    back_image_path: None,
                    logo_image_path: None,
                    updated_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateTemplate {
            id,
            name,
            template_type,
            config_json,
            now,
            reply,
        } => {
            let res = (|| -> Result<CardTemplate> {
                conn.execute(
                    "UPDATE card_templates SET name = ?2, template_type = ?3, config_json = ?4, updated_at = ?5 WHERE id = ?1",
                    params![id, name, template_type, config_json, now],
                )?;
                let (front, back, logo): (Option<String>, Option<String>, Option<String>) = conn.query_row(
                    "SELECT front_image_path, back_image_path, logo_image_path FROM card_templates WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                Ok(CardTemplate {
                    id,
                    name,
                    template_type,
                    config_json,
                    front_image_path: front,
                    back_image_path: back,
                    logo_image_path: logo,
                    updated_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::SetTemplateImage {
            id,
            side,
            image_path,
            now,
            reply,
        } => {
            let res = (|| -> Result<CardTemplate> {
                let col = match side.as_str() {
                    "back" => "back_image_path",
                    "logo" => "logo_image_path",
                    _ => "front_image_path",
                };
                conn.execute(
                    &format!("UPDATE card_templates SET {col} = ?2, updated_at = ?3 WHERE id = ?1"),
                    params![id, image_path, now],
                )?;
                conn.query_row(
                    "SELECT id, name, template_type, config_json, front_image_path, back_image_path, logo_image_path, updated_at
                     FROM card_templates WHERE id = ?1",
                    params![id],
                    |row| {
                        Ok(CardTemplate {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            template_type: row.get(2)?,
                            config_json: row.get(3)?,
                            front_image_path: row.get(4)?,
                            back_image_path: row.get(5)?,
                            logo_image_path: row.get(6)?,
                            updated_at: row.get(7)?,
                        })
                    },
                )
                .map_err(Into::into)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::DeleteTemplate { id, reply } => {
            let res = (|| -> Result<bool> {
                conn.execute("UPDATE profiles SET default_template_id = NULL WHERE default_template_id = ?1", params![id])?;
                conn.execute("UPDATE batches SET template_id = NULL WHERE template_id = ?1", params![id])?;
                let n = conn.execute("DELETE FROM card_templates WHERE id = ?1", params![id])?;
                Ok(n > 0)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::CleanupVouchers { filter, now, reply } => {
            let res = (|| -> Result<usize> {
                let tz_name: String = conn
                    .query_row("SELECT value FROM system_settings WHERE key = 'timezone'", [], |r| r.get(0))
                    .unwrap_or_else(|_| "Asia/Aden".to_string());
                let tx = conn.transaction()?;
                let _ = rollup_unrolled_stats_tx(&tx, &tz_name)?;
                let (where_sql, params_vec) = build_cleanup_where(&filter, now)?;
                let refs: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|b| b.as_ref()).collect();
                let deleted = tx.execute(
                    &format!(
                        "DELETE FROM vouchers WHERE id IN (
                            SELECT v.id FROM vouchers v
                            WHERE {where_sql}
                              AND NOT EXISTS (SELECT 1 FROM active_sessions a WHERE a.voucher_id = v.id)
                        )"
                    ),
                    refs.as_slice(),
                )?;
                tx.commit()?;
                if deleted > 0 {
                    let _ = conn.execute_batch("PRAGMA incremental_vacuum(200);");
                }
                Ok(deleted)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::CleanupOldLogs {
            session_history_days,
            auth_logs_days,
            now,
            reply,
        } => {
            let res = (|| -> Result<(usize, usize)> {
                let tz_name: String = conn
                    .query_row("SELECT value FROM system_settings WHERE key = 'timezone'", [], |r| r.get(0))
                    .unwrap_or_else(|_| "Asia/Aden".to_string());
                let tx = conn.transaction()?;
                let _ = rollup_unrolled_stats_tx(&tx, &tz_name)?;
                let hist_deleted = if session_history_days > 0 {
                    let cutoff = now.saturating_sub(session_history_days * 86_400);
                    tx.execute(
                        "DELETE FROM session_history WHERE stopped_at <= ?1",
                        params![cutoff],
                    )?
                } else {
                    0
                };
                let auth_deleted = if auth_logs_days > 0 {
                    let cutoff = now.saturating_sub(auth_logs_days * 86_400);
                    tx.execute(
                        "DELETE FROM auth_logs WHERE created_at <= ?1",
                        params![cutoff],
                    )?
                } else {
                    0
                };
                tx.commit()?;
                if hist_deleted + auth_deleted > 0 {
                    let _ = conn.execute_batch("PRAGMA incremental_vacuum(200);");
                }
                Ok((hist_deleted, auth_deleted))
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::ExecuteImport {
            source,
            bundle,
            duplicate_policy,
            profile_map,
            batch_code,
            options,
            now,
            reply,
        } => {
            let res = execute_import_tx(
                conn,
                &source,
                bundle,
                &duplicate_policy,
                &profile_map,
                &batch_code,
                &options,
                now,
            );
            let _ = reply.send(res);
        }
        DbWriteCmd::RunVacuum { now, reply } => {
            let res = (|| -> Result<()> {
                conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
                conn.execute(
                    "INSERT INTO system_settings (key, value) VALUES ('last_cleanup_at', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![now.to_string()],
                )?;
                Ok(())
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateBackup { dest_path, now, reply } => {
            let res = (|| -> Result<u64> {
                let _ = std::fs::remove_file(&dest_path);
                conn.execute(
                    "INSERT INTO system_settings (key, value) VALUES ('last_backup_at', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![now.to_string()],
                )?;
                conn.execute("VACUUM INTO ?1", params![dest_path.display().to_string()])?;
                let sz = std::fs::metadata(&dest_path).map(|m| m.len()).unwrap_or(0);
                Ok(sz)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::AutoArchiveConsumedBatches { reply } => {
            let res = auto_archive_consumed_batches_tx(conn);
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
                let meta: Option<(i64, f64, String, f64, String)> = tx
                    .query_row(
                        "SELECT v.is_free_promo,
                                COALESCE(r.commission_percent, 0), COALESCE(r.commission_mode, 'percent'),
                                p.commission_value, p.commission_mode
                         FROM vouchers v
                         JOIN profiles p ON p.id = v.profile_id
                         LEFT JOIN resellers r ON r.id = v.reseller_id
                         WHERE v.id = ?1",
                        params![voucher_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?;
                let changed = tx.execute(
                    "UPDATE vouchers
                     SET status = 'active',
                         first_login_at = COALESCE(first_login_at, ?2),
                         last_login_at = ?2,
                         expires_at = COALESCE(expires_at, ?3),
                         locked_mac = COALESCE(locked_mac, ?4),
                         activation_sector_id = COALESCE(activation_sector_id, ?5),
                         stats_rolled_up = 1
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
                    let (is_free, r_cv, r_cm, p_cv, p_cm) =
                        meta.unwrap_or((0, 0.0, "percent".to_string(), 0.0, "percent".to_string()));
                    let (eff_rev, free_inc, comm_inc) = if is_free != 0 {
                        (0.0, 1i64, 0.0)
                    } else {
                        let c = compute_card_commission(unit_price, r_cv, &r_cm, p_cv, &p_cm);
                        (unit_price, 0i64, c)
                    };
                    tx.execute(
                        "INSERT INTO daily_stats (stat_date, profile_id, reseller_id, sector_id, activated_count, activated_revenue, total_bytes, free_count, commission_amount)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, 0, ?6, ?7)
                         ON CONFLICT(stat_date, profile_id, reseller_id, sector_id)
                         DO UPDATE SET activated_count = activated_count + 1,
                                       activated_revenue = activated_revenue + excluded.activated_revenue,
                                       free_count = free_count + excluded.free_count,
                                       commission_amount = commission_amount + excluded.commission_amount",
                        params![
                            stat_date,
                            profile_id,
                            reseller_id.unwrap_or(0),
                            activation_sector_id.unwrap_or(0),
                            eff_rev,
                            free_inc,
                            comm_inc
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
                    "INSERT OR IGNORE INTO session_history (
                        acct_session_id, nas_id, username, voucher_id, nas_ip, sector_id,
                        framed_ip, calling_station_id, called_station_id, nas_port_id,
                        started_at, stopped_at, duration_sec, bytes_in, bytes_out, terminate_cause, stats_rolled_up
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1)",
                    params![
                        cmd.acct_session_id,
                        cmd.nas_id,
                        cmd.username,
                        cmd.voucher_id,
                        cmd.nas_ip,
                        cmd.sector_id,
                        cmd.framed_ip,
                        cmd.calling_station_id,
                        cmd.called_station_id,
                        cmd.nas_port_id,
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
                    cmd.framed_ip.as_deref(),
                    cmd.calling_station_id.as_deref(),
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
        DbWriteCmd::CleanupCustomStaleSessions {
            sessions,
            now,
            stat_date,
            reply,
        } => {
            let res = migrate_session_list_tx(conn, None, sessions, now, &stat_date, "Stale-Cleanup");
            let _ = reply.send(res);
        }
        DbWriteCmd::RunMaintenance {
            tz_name,
            purge_expired_days,
            purge_logs_days,
            now,
            reply,
        } => {
            let res = run_maintenance_tx(conn, db_path, &tz_name, purge_expired_days, purge_logs_days, now);
            let _ = reply.send(res);
        }
        DbWriteCmd::HotRestoreDatabase {
            staged_db_path,
            staged_assets_dir,
            assets_dir,
            backup_safety_path,
            reply,
        } => {
            let res = hot_restore_writer(
                conn,
                db_path,
                &staged_db_path,
                &staged_assets_dir,
                &assets_dir,
                &backup_safety_path,
            );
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
        DbWriteCmd::CreateAdminUser {
            username,
            password_hash,
            role,
            reseller_id,
            is_active,
            now,
            reply,
        } => {
            let res = (|| -> Result<AdminUserView> {
                conn.execute(
                    "INSERT INTO admin_users (username, password_hash, role, reseller_id, is_active, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![username, password_hash, role, reseller_id, if is_active { 1 } else { 0 }, now],
                )?;
                let id = conn.last_insert_rowid();
                let pos_name = reseller_id.and_then(|rid| {
                    conn.query_row("SELECT name FROM resellers WHERE id = ?1", params![rid], |r| r.get::<_, String>(0)).ok()
                });
                Ok(AdminUserView {
                    id,
                    username,
                    role,
                    reseller_id,
                    pos_name,
                    is_active,
                    created_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpdateAdminUser {
            id,
            role,
            reseller_id,
            is_active,
            new_password_hash,
            reply,
        } => {
            let res = (|| -> Result<AdminUserView> {
                if let Some(hash) = new_password_hash {
                    conn.execute(
                        "UPDATE admin_users SET role = ?2, reseller_id = ?3, is_active = ?4, password_hash = ?5 WHERE id = ?1",
                        params![id, role, reseller_id, if is_active { 1 } else { 0 }, hash],
                    )?;
                } else {
                    conn.execute(
                        "UPDATE admin_users SET role = ?2, reseller_id = ?3, is_active = ?4 WHERE id = ?1",
                        params![id, role, reseller_id, if is_active { 1 } else { 0 }],
                    )?;
                }
                conn.query_row(
                    "SELECT u.id, u.username, u.role, u.reseller_id, r.name, u.is_active, u.created_at
                     FROM admin_users u
                     LEFT JOIN resellers r ON r.id = u.reseller_id
                     WHERE u.id = ?1",
                    params![id],
                    |row| {
                        Ok(AdminUserView {
                            id: row.get(0)?,
                            username: row.get(1)?,
                            role: row.get(2)?,
                            reseller_id: row.get(3)?,
                            pos_name: row.get(4)?,
                            is_active: row.get::<_, i64>(5)? != 0,
                            created_at: row.get(6)?,
                        })
                    },
                )
                .map_err(Into::into)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::ExecuteSettlement {
            pos_id,
            admin_id,
            note,
            now,
            reply,
        } => {
            let res = (|| -> Result<SettlementResult> {
                let tx = conn.transaction()?;
                let (pos_name, pos_comm_val, pos_comm_mode): (String, f64, String) = tx
                    .query_row(
                        "SELECT name, commission_percent, commission_mode FROM resellers WHERE id = ?1",
                        params![pos_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?
                    .ok_or_else(|| anyhow!("نقطة البيع غير موجودة"))?;

                let mut voucher_ids = Vec::new();
                let mut gross_amount = 0.0;
                let mut commission_amount = 0.0;
                {
                    let mut stmt = tx.prepare(
                        "SELECT v.id,
                                CASE WHEN p.accounting_price > 0 THEN p.accounting_price ELSE p.price END,
                                p.commission_value,
                                p.commission_mode
                         FROM vouchers v
                         JOIN profiles p ON p.id = v.profile_id
                         WHERE v.reseller_id = ?1
                           AND v.settlement_id IS NULL
                           AND v.first_login_at IS NOT NULL
                           AND v.is_free_promo = 0",
                    )?;
                    let rows = stmt.query_map(params![pos_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, f64>(1)?,
                            r.get::<_, f64>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    })?;
                    for row in rows {
                        let (vid, price, p_cv, p_cm) = row?;
                        let comm = compute_card_commission(price, pos_comm_val, &pos_comm_mode, p_cv, &p_cm);
                        voucher_ids.push(vid);
                        gross_amount += price;
                        commission_amount += comm;
                    }
                }

                if voucher_ids.is_empty() {
                    return Err(anyhow!("لا توجد كروت مفعّلة غير مصفّاة لنقطة البيع ({pos_name})"));
                }
                let net_amount = (gross_amount - commission_amount).max(0.0);
                let summary_cat = format!("gross={gross_amount:.2}|comm={commission_amount:.2}|cards={}", voucher_ids.len());
                let full_note = note
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("تسوية جرد {pos_name}: {} كرت (صافي {net_amount:.2})", voucher_ids.len()));

                tx.execute(
                    "INSERT INTO financial_ledger (entry_type, reseller_id, batch_id, amount, category, note, created_by, created_at)
                     VALUES ('reseller_settlement', ?1, NULL, ?2, ?3, ?4, ?5, ?6)",
                    params![pos_id, net_amount, summary_cat, full_note, admin_id, now],
                )?;
                let ledger_id = tx.last_insert_rowid();

                {
                    let mut upd = tx.prepare_cached(
                        "UPDATE vouchers SET settlement_id = ?1, settled_at = ?2 WHERE id = ?3",
                    )?;
                    for vid in &voucher_ids {
                        upd.execute(params![ledger_id, now, vid])?;
                    }
                }
                tx.commit()?;
                Ok(SettlementResult {
                    ledger_id,
                    pos_id,
                    settled_vouchers: voucher_ids.len(),
                    gross_amount,
                    commission_amount,
                    net_amount,
                    settled_at: now,
                })
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::CreateLedgerEntry {
            entry_type,
            reseller_id,
            batch_id,
            amount,
            category,
            note,
            admin_id,
            now,
            reply,
        } => {
            let res = (|| -> Result<FinancialLedgerEntry> {
                if !matches!(entry_type.as_str(), "reseller_payment" | "reseller_issue" | "expense" | "adjustment") {
                    return Err(anyhow!("نوع القيد المالي غير صالح"));
                }
                if amount.abs() < 0.001 {
                    return Err(anyhow!("المبلغ يجب أن لا يساوي صفراً"));
                }
                let stored_amt = match entry_type.as_str() {
                    "reseller_payment" | "expense" | "reseller_issue" => amount.abs(),
                    _ => amount,
                };
                conn.execute(
                    "INSERT INTO financial_ledger (entry_type, reseller_id, batch_id, amount, category, note, created_by, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![entry_type, reseller_id, batch_id, stored_amt, category, note, admin_id, now],
                )?;
                let id = conn.last_insert_rowid();
                query_ledger_entry_by_id(conn, id)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::ReverseLedgerEntry {
            entry_id,
            note,
            admin_id,
            now,
            reply,
        } => {
            let res = (|| -> Result<FinancialLedgerEntry> {
                let tx = conn.transaction()?;
                let orig = tx
                    .query_row(
                        "SELECT id, entry_type, reseller_id, batch_id, amount, category
                         FROM financial_ledger WHERE id = ?1",
                        params![entry_id],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, Option<i64>>(2)?,
                                r.get::<_, Option<i64>>(3)?,
                                r.get::<_, f64>(4)?,
                                r.get::<_, Option<String>>(5)?,
                            ))
                        },
                    )
                    .optional()?
                    .ok_or_else(|| anyhow!("القيد المالي غير موجود"))?;

                if orig.1 == "reversal" {
                    return Err(anyhow!("لا يمكن عكس قيد عكسي"));
                }
                let already_reversed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM financial_ledger WHERE reversed_entry_id = ?1)",
                    params![entry_id],
                    |r| r.get(0),
                )?;
                if already_reversed {
                    return Err(anyhow!("تم عكس هذا القيد مسبقاً ولا يمكن تكرار العكس"));
                }

                let rev_note = note
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("قيد عكسي للقيد #{entry_id}"));
                tx.execute(
                    "INSERT INTO financial_ledger (entry_type, reseller_id, batch_id, amount, category, note, reversed_entry_id, created_by, created_at)
                     VALUES ('reversal', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![orig.2, orig.3, -orig.4, Some(orig.1.clone()), rev_note, entry_id, admin_id, now],
                )?;
                let rev_id = tx.last_insert_rowid();

                // If reversing a POS settlement, unmark those vouchers so they can be accurately re-settled later.
                if orig.1 == "reseller_settlement" {
                    tx.execute(
                        "UPDATE vouchers SET settlement_id = NULL, settled_at = NULL WHERE settlement_id = ?1",
                        params![entry_id],
                    )?;
                }

                let out = query_ledger_entry_by_id(&tx, rev_id)?;
                tx.commit()?;
                Ok(out)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::UpsertSmartAlerts {
            alerts,
            clear_missing_stock,
            active_stock_keys,
            reply,
        } => {
            let res = (|| -> Result<Vec<SmartAlertItem>> {
                let tx = conn.transaction()?;
                let mut newly_triggered = Vec::new();
                for a in alerts {
                    let existing: Option<(i64, i64, i64)> = tx
                        .query_row(
                            "SELECT id, is_read, snoozed_until FROM smart_alerts WHERE alert_key = ?1",
                            params![a.alert_key],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;

                    if let Some((_eid, was_read, snoozed)) = existing {
                        let re_alert = a.updated_at > snoozed && was_read == 0;
                        tx.execute(
                            "UPDATE smart_alerts
                             SET category = ?2, severity = ?3, title = ?4, message = ?5,
                                 target_type = ?6, target_id = ?7, metric_value = ?8,
                                 prev_value = ?9, change_percent = ?10, is_persistent = ?11,
                                 updated_at = ?12
                             WHERE alert_key = ?1",
                            params![
                                a.alert_key,
                                a.category,
                                a.severity,
                                a.title,
                                a.message,
                                a.target_type,
                                a.target_id,
                                a.metric_value,
                                a.prev_value,
                                a.change_percent,
                                if a.is_persistent { 1 } else { 0 },
                                a.updated_at,
                            ],
                        )?;
                        let _ = re_alert;
                    } else {
                        tx.execute(
                            "INSERT INTO smart_alerts (
                                alert_key, category, severity, title, message, target_type, target_id,
                                metric_value, prev_value, change_percent, is_persistent, is_read,
                                snoozed_until, created_at, updated_at
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, 0, ?12, ?12)",
                            params![
                                a.alert_key,
                                a.category,
                                a.severity,
                                a.title,
                                a.message,
                                a.target_type,
                                a.target_id,
                                a.metric_value,
                                a.prev_value,
                                a.change_percent,
                                if a.is_persistent { 1 } else { 0 },
                                a.updated_at,
                            ],
                        )?;
                        newly_triggered.push(a);
                    }
                }
                if clear_missing_stock {
                    let mut stmt = tx.prepare("SELECT alert_key FROM smart_alerts WHERE category = 'stock'")?;
                    let keys: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(0))?
                        .filter_map(|r| r.ok())
                        .collect();
                    drop(stmt);
                    for k in keys {
                        if !active_stock_keys.contains(&k) {
                            tx.execute("DELETE FROM smart_alerts WHERE alert_key = ?1", params![k])?;
                        }
                    }
                }
                tx.commit()?;
                Ok(newly_triggered)
            })();
            let _ = reply.send(res);
        }
        DbWriteCmd::AckSmartAlert { id, is_read, reply } => {
            let res = conn
                .execute(
                    "UPDATE smart_alerts SET is_read = ?2 WHERE id = ?1",
                    params![id, if is_read { 1 } else { 0 }],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::SnoozeSmartAlert { id, snoozed_until, reply } => {
            let res = conn
                .execute(
                    "UPDATE smart_alerts SET snoozed_until = ?2 WHERE id = ?1",
                    params![id, snoozed_until],
                )
                .map(|n| n > 0)
                .map_err(Into::into);
            let _ = reply.send(res);
        }
        DbWriteCmd::ExecuteSqldbImport {
            source,
            bundle,
            duplicate_policy,
            profile_map,
            batch_code,
            options,
            profile_extras,
            voucher_extras,
            historical_sessions,
            retired_codes,
            now,
            reply,
        } => {
            let res = execute_sqldb_import_tx(
                conn,
                &source,
                bundle,
                &duplicate_policy,
                &profile_map,
                &batch_code,
                &options,
                &profile_extras,
                &voucher_extras,
                &historical_sessions,
                &retired_codes,
                now,
            );
            let _ = reply.send(res);
        }
        DbWriteCmd::Shutdown(_) => unreachable!(),
    }
}

fn query_queued_profiles(conn: &Connection, voucher_id: i64) -> Result<Vec<QueuedProfileItem>> {
    let mut stmt = conn.prepare(
        "SELECT vqp.id, vqp.voucher_id, vqp.profile_id, p.name, vqp.sort_order,
                vqp.status, vqp.created_at, vqp.activated_at
         FROM voucher_queued_profiles vqp
         JOIN profiles p ON p.id = vqp.profile_id
         WHERE vqp.voucher_id = ?1
         ORDER BY vqp.sort_order ASC, vqp.id ASC",
    )?;
    let rows = stmt
        .query_map(params![voucher_id], |r| {
            Ok(QueuedProfileItem {
                id: r.get(0)?,
                voucher_id: r.get(1)?,
                profile_id: r.get(2)?,
                profile_name: r.get(3)?,
                sort_order: r.get(4)?,
                status: r.get(5)?,
                created_at: r.get(6)?,
                activated_at: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn query_session_history(
    conn: &Connection,
    f: &SessionHistoryFilter,
) -> Result<SessionHistoryResponse> {
    let mut where_parts = Vec::new();
    let mut dyn_params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

    if let Some(raw_q) = f.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(format!("%{}%", raw_q.to_lowercase())));
        where_parts.push(format!(
            "(LOWER(COALESCE(h.username, '')) LIKE ?{idx}
              OR LOWER(COALESCE(h.calling_station_id, '')) LIKE ?{idx}
              OR LOWER(COALESCE(h.framed_ip, '')) LIKE ?{idx}
              OR LOWER(COALESCE(h.acct_session_id, '')) LIKE ?{idx})"
        ));
    }
    if let Some(ref nas_ip) = f.nas_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(nas_ip.to_string()));
        where_parts.push(format!("h.nas_ip = ?{idx}"));
    }
    if let Some(ref port_id) = f.nas_port_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(format!("%{}%", port_id.to_lowercase())));
        where_parts.push(format!("(LOWER(COALESCE(h.nas_port_id, '')) LIKE ?{idx} OR LOWER(COALESCE(s.name, '')) LIKE ?{idx})"));
    }
    if let Some(ref cause) = f.terminate_cause.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(format!("%{}%", cause.to_lowercase())));
        where_parts.push(format!("LOWER(COALESCE(h.terminate_cause, '')) LIKE ?{idx}"));
    }
    if let Some(from_ts) = f.from_ts {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(from_ts));
        where_parts.push(format!("h.stopped_at >= ?{idx}"));
    }
    if let Some(to_ts) = f.to_ts {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(to_ts));
        where_parts.push(format!("h.stopped_at <= ?{idx}"));
    }

    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };

    let param_refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();
    let agg_sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(h.duration_sec), 0), COALESCE(SUM(h.bytes_in), 0), COALESCE(SUM(h.bytes_out), 0)
         FROM session_history h
         LEFT JOIN sectors s ON s.id = h.sector_id
         {where_sql}"
    );
    let (total, total_duration_sec, total_bytes_in, total_bytes_out): (i64, i64, i64, i64) =
        conn.query_row(&agg_sql, param_refs.as_slice(), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;

    let lim = if f.limit <= 0 { 50 } else { f.limit.clamp(1, 200) };
    let pages = ((total + lim - 1) / lim).max(1);
    let page = f.page.max(1).min(pages);
    let offset = (page - 1) * lim;

    let lim_idx = dyn_params.len() + 1;
    let off_idx = dyn_params.len() + 2;
    let list_sql = format!(
        "SELECT h.id, h.acct_session_id, h.nas_id, h.nas_ip, h.username, h.voucher_id,
                h.sector_id, s.name, h.framed_ip, h.calling_station_id,
                h.called_station_id, h.nas_port_id, h.started_at, h.stopped_at,
                h.duration_sec, h.bytes_in, h.bytes_out, h.terminate_cause
         FROM session_history h
         LEFT JOIN sectors s ON s.id = h.sector_id
         {where_sql}
         ORDER BY h.stopped_at DESC, h.id DESC
         LIMIT ?{lim_idx} OFFSET ?{off_idx}"
    );
    dyn_params.push(Box::new(lim));
    dyn_params.push(Box::new(offset));
    let full_refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();

    let mut stmt = conn.prepare(&list_sql)?;
    let items = stmt
        .query_map(full_refs.as_slice(), |r| {
            Ok(SessionHistoryRow {
                id: r.get(0)?,
                acct_session_id: r.get(1)?,
                nas_id: r.get(2)?,
                nas_ip: r.get(3)?,
                username: r.get(4)?,
                voucher_id: r.get(5)?,
                sector_id: r.get(6)?,
                sector_name: r.get(7)?,
                framed_ip: r.get(8)?,
                calling_station_id: r.get(9)?,
                called_station_id: r.get(10)?,
                nas_port_id: r.get(11)?,
                started_at: r.get(12)?,
                stopped_at: r.get(13)?,
                duration_sec: r.get(14)?,
                bytes_in: r.get(15)?,
                bytes_out: r.get(16)?,
                terminate_cause: r.get(17)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(SessionHistoryResponse {
        items,
        total,
        page,
        limit: lim,
        pages,
        totals: SessionHistoryTotals {
            sessions_count: total,
            total_duration_sec,
            total_bytes_in,
            total_bytes_out,
            total_bytes: total_bytes_in.saturating_add(total_bytes_out),
        },
    })
}

fn query_vouchers_for_export(
    conn: &Connection,
    include_expired: bool,
    batch_id: Option<i64>,
    now: i64,
) -> Result<(Vec<Profile>, Vec<ExportVoucherSpec>)> {
    let profiles = query_all_profiles(conn)?;

    let mut where_parts = Vec::new();
    let mut dyn_params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if !include_expired {
        where_parts.push("v.status IN ('unused', 'active')".to_string());
    } else {
        where_parts.push("v.status != 'disabled'".to_string());
    }
    if let Some(bid) = batch_id {
        let idx = dyn_params.len() + 1;
        dyn_params.push(Box::new(bid));
        where_parts.push(format!("v.batch_id = ?{idx}"));
    }
    let where_sql = format!("WHERE {}", where_parts.join(" AND "));
    let sql = format!(
        "SELECT v.id, v.username, v.password, v.status, v.profile_id,
                p.name, p.mikrotik_group, p.price, p.validity_sec, p.shared_users,
                p.uptime_limit_sec, v.extra_uptime_sec,
                p.quota_limit_bytes, v.extra_quota_bytes,
                CASE WHEN v.download_limit_bytes > 0 THEN v.download_limit_bytes ELSE p.download_limit_bytes END,
                CASE WHEN v.upload_limit_bytes > 0 THEN v.upload_limit_bytes ELSE p.upload_limit_bytes END,
                v.uptime_used_sec, v.bytes_in, v.bytes_out, v.expires_at,
                v.locked_mac, p.custom_rate_limit, p.rate_down_kbps, p.rate_up_kbps,
                COALESCE(NULLIF(TRIM(v.framed_pool), ''), p.framed_pool),
                p.address_list, v.note
         FROM vouchers v
         JOIN profiles p ON p.id = v.profile_id
         {where_sql}
         ORDER BY v.id ASC"
    );
    let refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let vouchers = stmt
        .query_map(refs.as_slice(), |r| {
            let status: String = r.get(3)?;
            let validity_sec: i64 = r.get(8)?;
            let p_uptime: i64 = r.get(10)?;
            let v_ex_up: i64 = r.get(11)?;
            let p_quota: i64 = r.get(12)?;
            let v_ex_q: i64 = r.get(13)?;
            let dl_limit: i64 = r.get(14)?;
            let ul_limit: i64 = r.get(15)?;
            let up_used: i64 = r.get(16)?;
            let bytes_in: i64 = r.get(17)?;
            let bytes_out: i64 = r.get(18)?;
            let expires_at: Option<i64> = r.get(19)?;
            let custom_rl: Option<String> = r.get(21)?;
            let rate_down_kbps: i64 = r.get(22)?;
            let rate_up_kbps: i64 = r.get(23)?;

            let eff_uptime = if p_uptime > 0 { p_uptime.saturating_add(v_ex_up) } else { 0 };
            let eff_quota = if p_quota > 0 { p_quota.saturating_add(v_ex_q) } else { 0 };

            let (rem_up, rem_tr, rem_dl, rem_ul, rem_val) = if status == "unused" {
                (
                    if eff_uptime > 0 { Some(eff_uptime) } else { None },
                    if eff_quota > 0 { Some(eff_quota) } else { None },
                    if dl_limit > 0 { Some(dl_limit) } else { None },
                    if ul_limit > 0 { Some(ul_limit) } else { None },
                    if validity_sec > 0 { Some(validity_sec) } else { None },
                )
            } else {
                (
                    if eff_uptime > 0 { Some((eff_uptime - up_used).max(0)) } else { None },
                    if eff_quota > 0 { Some((eff_quota - bytes_in.saturating_add(bytes_out)).max(0)) } else { None },
                    if dl_limit > 0 { Some((dl_limit - bytes_out).max(0)) } else { None },
                    if ul_limit > 0 { Some((ul_limit - bytes_in).max(0)) } else { None },
                    match expires_at {
                        Some(exp) => Some((exp - now).max(0)),
                        None if validity_sec > 0 => Some(validity_sec),
                        None => None,
                    },
                )
            };

            let rate_limit = custom_rl
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    if rate_down_kbps > 0 || rate_up_kbps > 0 {
                        let rx = if rate_up_kbps > 0 { format!("{rate_up_kbps}k") } else { "0".to_string() };
                        let tx = if rate_down_kbps > 0 { format!("{rate_down_kbps}k") } else { "0".to_string() };
                        Some(format!("{rx}/{tx}"))
                    } else {
                        None
                    }
                });

            Ok(ExportVoucherSpec {
                id: r.get(0)?,
                username: r.get(1)?,
                password: r.get(2)?,
                status,
                profile_id: r.get(4)?,
                profile_name: r.get(5)?,
                mikrotik_group: r.get(6)?,
                price: r.get(7)?,
                validity_sec,
                shared_users: r.get(9)?,
                uptime_limit_sec: eff_uptime,
                quota_limit_bytes: eff_quota,
                download_limit_bytes: dl_limit,
                upload_limit_bytes: ul_limit,
                remaining_uptime_sec: rem_up,
                remaining_transfer_bytes: rem_tr,
                remaining_download_bytes: rem_dl,
                remaining_upload_bytes: rem_ul,
                remaining_validity_sec: rem_val,
                expires_at,
                locked_mac: r.get(20)?,
                rate_limit,
                framed_pool: r.get(24)?,
                address_list: r.get(25)?,
                note: r.get(26)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok((profiles, vouchers))
}

fn execute_sqldb_import_tx(
    conn: &mut Connection,
    source: &str,
    bundle: ParsedImportBundle,
    duplicate_policy: &str,
    profile_map: &HashMap<String, i64>,
    batch_code: &str,
    options: &ImportOptions,
    profile_extras: &HashMap<String, ProfileUmExtras>,
    voucher_extras: &HashMap<String, VoucherUmExtras>,
    historical_sessions: &[HistoricalSessionInsert],
    retired_codes: &[String],
    now: i64,
) -> Result<(ImportExecuteResponse, Vec<Profile>, usize)> {
    let (mut resp, mut created_profiles) = execute_import_tx(
        conn,
        source,
        bundle,
        duplicate_policy,
        profile_map,
        batch_code,
        options,
        now,
    )?;

    if !profile_extras.is_empty()
        || !voucher_extras.is_empty()
        || !historical_sessions.is_empty()
        || !retired_codes.is_empty()
    {
        let overwrite = duplicate_policy == "update";
        let tx = conn.transaction()?;

        let prof_sel_sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles p WHERE LOWER(TRIM(p.name)) = ?1");
        for (pname_lower, ex) in profile_extras {
            tx.execute(
                "UPDATE profiles
                 SET download_limit_bytes = CASE WHEN ?9 != 0 OR download_limit_bytes = 0 THEN ?2 ELSE download_limit_bytes END,
                     upload_limit_bytes = CASE WHEN ?9 != 0 OR upload_limit_bytes = 0 THEN ?3 ELSE upload_limit_bytes END,
                     custom_rate_limit = CASE WHEN ?9 != 0 THEN COALESCE(?4, custom_rate_limit) ELSE COALESCE(custom_rate_limit, ?4) END,
                     framed_pool = CASE WHEN ?9 != 0 THEN COALESCE(?5, framed_pool) ELSE COALESCE(framed_pool, ?5) END,
                     address_list = CASE WHEN ?9 != 0 THEN COALESCE(?6, address_list) ELSE COALESCE(address_list, ?6) END,
                     time_window_enabled = CASE WHEN ?7 != 0 THEN 1 WHEN ?9 != 0 THEN 0 ELSE time_window_enabled END,
                     allowed_hours_json = CASE WHEN ?9 != 0 THEN COALESCE(?8, allowed_hours_json) ELSE COALESCE(allowed_hours_json, ?8) END
                 WHERE LOWER(TRIM(name)) = ?1",
                params![
                    pname_lower,
                    ex.download_limit_bytes.max(0),
                    ex.upload_limit_bytes.max(0),
                    ex.rate_limit,
                    ex.framed_pool,
                    ex.address_list,
                    if ex.time_window_enabled { 1 } else { 0 },
                    ex.allowed_hours_json,
                    if overwrite { 1 } else { 0 },
                ],
            )?;
            if let Ok(Some(fresh_p)) = tx
                .query_row(&prof_sel_sql, params![pname_lower], |r| map_profile_from_offset(r, 0))
                .optional()
            {
                if let Some(pos) = created_profiles.iter().position(|p| p.id == fresh_p.id) {
                    created_profiles[pos] = fresh_p;
                } else if overwrite {
                    created_profiles.push(fresh_p);
                }
            }
        }

        if !voucher_extras.is_empty() {
            let mut stmt = tx.prepare_cached(
                "UPDATE vouchers
                 SET download_limit_bytes = CASE WHEN ?8 != 0 OR download_limit_bytes = 0 THEN MAX(0, ?2) ELSE download_limit_bytes END,
                     upload_limit_bytes = CASE WHEN ?8 != 0 OR upload_limit_bytes = 0 THEN MAX(0, ?3) ELSE upload_limit_bytes END,
                     framed_ip_address = COALESCE(framed_ip_address, ?4),
                     framed_pool = COALESCE(?5, framed_pool),
                     first_login_at = COALESCE(?6, first_login_at),
                     last_login_at = CASE
                         WHEN MAX(COALESCE(last_login_at, 0), COALESCE(?7, 0), COALESCE(?6, 0)) > 0
                         THEN MAX(COALESCE(last_login_at, 0), COALESCE(?7, 0), COALESCE(?6, 0))
                         ELSE NULL
                     END,
                     last_ip = COALESCE(?9, last_ip),
                     last_mac = COALESCE(?10, last_mac)
                 WHERE username_norm = ?1
                   AND (?8 != 0 OR created_at = ?11)",
            )?;
            for (uname_norm, ex) in voucher_extras {
                stmt.execute(params![
                    uname_norm,
                    ex.download_limit_bytes.max(0),
                    ex.upload_limit_bytes.max(0),
                    ex.framed_ip_address,
                    ex.framed_pool,
                    ex.first_login_at,
                    ex.last_login_at,
                    if overwrite { 1i64 } else { 0i64 },
                    ex.last_ip,
                    ex.last_mac,
                    now,
                ])?;
            }
        }

        let mut sessions_imported = 0usize;
        if !historical_sessions.is_empty() {
            let mut user_map: HashMap<String, i64> = HashMap::new();
            {
                let mut u_stmt = tx.prepare("SELECT username_norm, id FROM vouchers")?;
                let rows = u_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
                for (un, id) in rows.flatten() {
                    user_map.insert(un, id);
                }
            }
            let mut ins_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO session_history (
                    acct_session_id, nas_id, username, voucher_id, nas_ip, sector_id,
                    framed_ip, calling_station_id, called_station_id, nas_port_id,
                    started_at, stopped_at, duration_sec, bytes_in, bytes_out, terminate_cause
                 ) VALUES (?1, NULL, ?2, ?3, ?4, NULL, ?5, ?6, NULL, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;
            for chunk in historical_sessions.chunks(1000) {
                for s in chunk {
                    let vid = user_map.get(&s.username_norm).copied();
                    let inserted = ins_stmt.execute(params![
                        s.acct_session_id,
                        s.username_norm,
                        vid,
                        s.nas_ip,
                        s.framed_ip,
                        s.calling_station_id,
                        s.nas_port_id,
                        s.started_at,
                        s.stopped_at,
                        s.duration_sec.max(0),
                        s.bytes_in.max(0),
                        s.bytes_out.max(0),
                        s.terminate_cause,
                    ])?;
                    sessions_imported += inserted;
                }
            }
        }
        let mut retired_expired_count = 0usize;
        if !retired_codes.is_empty() {
            let mut r_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO retired_voucher_codes (code, retired_at, source) VALUES (?1, ?2, ?3)",
            )?;
            for code in retired_codes {
                let trimmed = code.trim();
                if !trimmed.is_empty() {
                    r_stmt.execute(params![trimmed, now, source])?;
                    retired_expired_count += 1;
                }
            }
        }
        tx.commit()?;
        resp.retired_expired_count = retired_expired_count;
        if retired_expired_count > 0 {
            resp.warnings.push(format!(
                "تمت إحالة {retired_expired_count} كرت منتهي بدون باقة مباشرة إلى الأكواد المحظورة لضمان عدم تكرارها دون إنشاء باقة وهمية."
            ));
        }
        if sessions_imported > 0 {
            resp.warnings.push(format!("تم استيراد {sessions_imported} جلسة تاريخية إلى سجل الجلسات."));
        }
        return Ok((resp, created_profiles, sessions_imported));
    }

    Ok((resp, created_profiles, 0))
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
                base_bytes_in: 0,
                base_bytes_out: 0,
                uptime_limit_sec: 0,
                quota_limit_bytes: 0,
                download_limit_bytes: 0,
                upload_limit_bytes: 0,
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
            "INSERT OR IGNORE INTO session_history (
                acct_session_id, nas_id, username, voucher_id, nas_ip, sector_id,
                framed_ip, calling_station_id, called_station_id, nas_port_id,
                started_at, stopped_at, duration_sec, bytes_in, bytes_out, terminate_cause, stats_rolled_up
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1)",
            params![
                s.acct_session_id,
                s.nas_id,
                s.username,
                s.voucher_id,
                s.nas_ip,
                s.sector_id,
                s.framed_ip,
                s.calling_station_id,
                s.called_station_id,
                s.nas_port_id,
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
            s.framed_ip.as_deref(),
            s.calling_station_id.as_deref(),
        )?;
        migrated += 1;
    }

    if let Some(nid) = nas_id_scope {
        tx.execute("DELETE FROM active_sessions WHERE nas_id = ?1", params![nid])?;
    }

    tx.commit()?;
    Ok(migrated)
}

fn build_cleanup_where(filter: &CleanupFilter, now: i64) -> Result<(String, Vec<Box<dyn rusqlite::ToSql>>)> {
    let allowed = [
        "expired_validity",
        "expired_uptime",
        "expired_quota",
        "disabled",
        "unused",
    ];
    let statuses: Vec<String> = filter
        .statuses
        .iter()
        .filter(|s| allowed.contains(&s.as_str()))
        .cloned()
        .collect();
    if statuses.is_empty() {
        anyhow::bail!("اختر حالة واحدة على الأقل للتنظيف");
    }

    let mut parts = Vec::new();
    let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

    let placeholders: Vec<String> = statuses
        .iter()
        .map(|st| {
            let idx = params_vec.len() + 1;
            params_vec.push(Box::new(st.clone()));
            format!("?{idx}")
        })
        .collect();
    parts.push(format!("v.status IN ({})", placeholders.join(", ")));

    if filter.older_than_days > 0 {
        let cutoff = now.saturating_sub(filter.older_than_days * 86_400);
        let idx = params_vec.len() + 1;
        params_vec.push(Box::new(cutoff));
        parts.push(format!(
            "COALESCE(v.expired_at, v.expires_at, v.created_at) <= ?{idx}"
        ));
    }
    if let Some(bid) = filter.batch_id {
        let idx = params_vec.len() + 1;
        params_vec.push(Box::new(bid));
        parts.push(format!("v.batch_id = ?{idx}"));
    }
    if let Some(pid) = filter.profile_id {
        let idx = params_vec.len() + 1;
        params_vec.push(Box::new(pid));
        parts.push(format!("v.profile_id = ?{idx}"));
    }

    Ok((parts.join(" AND "), params_vec))
}

fn allocate_serials_tx(tx: &rusqlite::Transaction<'_>, count: i64) -> Result<i64> {
    let max_existing: i64 = tx.query_row(
        "SELECT COALESCE(MAX(COALESCE(serial_no, id)), 0) FROM vouchers",
        [],
        |r| r.get(0),
    )?;
    let cur_setting: i64 = tx
        .query_row(
            "SELECT value FROM system_settings WHERE key = 'next_voucher_serial'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(1);
    let start = cur_setting.max(max_existing + 1).max(1);
    let next_val = start.saturating_add(count.max(0));
    tx.execute(
        "INSERT INTO system_settings (key, value) VALUES ('next_voucher_serial', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![next_val.to_string()],
    )?;
    Ok(start)
}

fn auto_archive_consumed_batches_tx(conn: &mut Connection) -> Result<usize> {
    let tx = conn.transaction()?;
    let mut stmt = tx.prepare(
        "SELECT b.id FROM batches b
         WHERE b.is_archived = 0
           AND b.quantity > 0
           AND NOT EXISTS (
               SELECT 1 FROM vouchers v
               WHERE v.batch_id = b.id AND v.status IN ('unused', 'active')
           )
           AND NOT EXISTS (
               SELECT 1 FROM active_sessions a
               JOIN vouchers v2 ON v2.id = a.voucher_id
               WHERE v2.batch_id = b.id
           )",
    )?;
    let ids: Vec<i64> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);

    let mut count = 0usize;
    for bid in ids {
        tx.execute("UPDATE batches SET is_archived = 1 WHERE id = ?1", params![bid])?;
        tx.execute("UPDATE vouchers SET is_archived = 1 WHERE batch_id = ?1", params![bid])?;
        count += 1;
    }
    tx.commit()?;
    Ok(count)
}

fn seed_default_templates(conn: &mut Connection, now: i64) -> Result<()> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM card_templates", [], |r| r.get(0))?;
    if count > 0 {
        return Ok(());
    }

    let defaults = [
        (
            "استوديو خدش A4 احترافي",
            "a4_scratch",
            serde_json::json!({
                "card_width_mm": 64,
                "card_height_mm": 42,
                "gap_x_mm": 3,
                "gap_y_mm": 3,
                "margin_top_mm": 8,
                "margin_side_mm": 7,
                "show_border": true,
                "border_width_px": 1,
                "border_color": "#0EA5E9",
                "cut_marks": true,
                "enable_bg": true,
                "duplex": false,
                "show_unit": true,
                "unit_currency": "RY",
                "qr_url_template": "http://hotspot.local/login?username={username}&password={password}",
                "page_number": { "show": true, "x": 50, "y": 97, "size": 9 },
                "page_note": { "show": true, "mode": "batch_pos_date", "text": "", "x": 8, "y": 4, "size": 9 },
                "fields": {
                    "text1": { "show": true, "text": "شبكة القناص اللاسلكية", "label": "", "show_label": false, "x": 50, "y": 14, "size": 11, "color": "#0EA5E9", "font": "sans", "bold": true, "italic": false },
                    "profile": { "show": true, "label": "الباقة:", "show_label": false, "x": 16, "y": 30, "size": 9, "color": "#0F172A", "font": "sans", "bold": true, "italic": false },
                    "price": { "show": true, "label": "السعر:", "show_label": false, "x": 84, "y": 30, "size": 10, "color": "#047857", "font": "sans", "bold": true, "italic": false },
                    "username": { "show": true, "label": "الكود:", "show_label": true, "x": 56, "y": 50, "size": 14, "color": "#020617", "font": "mono", "bold": true, "italic": false },
                    "password": { "show": true, "label": "المرور:", "show_label": true, "x": 56, "y": 66, "size": 10, "color": "#334155", "font": "mono", "bold": false, "italic": false },
                    "uptime": { "show": true, "label": "الوقت:", "show_label": true, "x": 38, "y": 80, "size": 8, "color": "#475569", "font": "sans", "bold": false, "italic": false },
                    "quota": { "show": true, "label": "البيانات:", "show_label": true, "x": 66, "y": 80, "size": 8, "color": "#475569", "font": "sans", "bold": false, "italic": false },
                    "validity": { "show": false, "label": "الصلاحية:", "show_label": true, "x": 50, "y": 90, "size": 8, "color": "#64748B", "font": "sans", "bold": false, "italic": false },
                    "serial": { "show": true, "label": "#", "show_label": true, "x": 84, "y": 91, "size": 8, "color": "#64748B", "font": "mono", "bold": false, "italic": false },
                    "pos": { "show": false, "label": "نقطة:", "show_label": true, "x": 20, "y": 91, "size": 8, "color": "#64748B", "font": "sans", "bold": false, "italic": false },
                    "qr": { "show": true, "x": 16, "y": 58, "w_mm": 13, "h_mm": 13 },
                    "logo": { "show": false, "x": 84, "y": 14, "w_mm": 10, "h_mm": 10 }
                }
            })
            .to_string(),
        ),
        (
            "قالب جداول بيانات A4",
            "a4_table",
            serde_json::json!({
                "columns": 4,
                "manual_card_width_mm": 0,
                "center_split": { "enabled": true, "col_lines": true, "row_lines": true, "line_width_px": 1, "cell_padding_px": 3 },
                "show_border": true,
                "border_width_px": 1,
                "border_color": "#0EA5E9",
                "cut_marks": true,
                "font_size": 10,
                "show_label": true,
                "show_unit": true,
                "unit_currency": "RY",
                "page_number": { "show": true, "x": 50, "y": 97, "size": 9 },
                "page_note": { "show": true, "mode": "batch_pos_date", "text": "", "x": 8, "y": 4, "size": 9 },
                "rows": [
                    { "key": "text1", "label": "الشبكة", "value": "شبكة القناص", "enabled": true },
                    { "key": "text2", "label": "الباقة", "value": "", "enabled": false },
                    { "key": "username", "label": "اسم المستخدم", "enabled": true },
                    { "key": "password", "label": "كلمة المرور", "enabled": true },
                    { "key": "uptime", "label": "الوقت", "enabled": true },
                    { "key": "validity", "label": "الصلاحية", "enabled": true },
                    { "key": "quota", "label": "التحميل", "enabled": true },
                    { "key": "price", "label": "السعر", "enabled": true },
                    { "key": "pos", "label": "نقطة البيع", "enabled": true },
                    { "key": "serial", "label": "التسلسل", "enabled": true },
                    { "key": "print_date", "label": "تاريخ الطباعة", "enabled": false },
                    { "key": "print_count", "label": "رقم الطبعة", "enabled": false },
                    { "key": "text3", "label": "التواصل", "value": "772432226", "enabled": true },
                    { "key": "text4", "label": "إعلان 1", "value": "", "enabled": false },
                    { "key": "text5", "label": "إعلان 2", "value": "", "enabled": false }
                ]
            })
            .to_string(),
        ),
        (
            "قالب A4 بخلفية مخصصة + وجهين",
            "a4_image_overlay",
            serde_json::json!({
                "card_width_mm": 64,
                "card_height_mm": 40,
                "gap_x_mm": 3,
                "gap_y_mm": 3,
                "margin_top_mm": 8,
                "margin_side_mm": 7,
                "duplex": true,
                "cut_marks": true,
                "enable_bg": true,
                "show_border": true,
                "border_width_px": 1,
                "border_color": "#0EA5E9",
                "show_unit": true,
                "unit_currency": "RY",
                "qr_url_template": "http://hotspot.local/login?username={username}&password={password}",
                "fields": {
                    "username": { "show": true, "label": "", "show_label": false, "x": 54, "y": 46, "size": 14, "color": "#0F1E2E", "font": "mono", "bold": true, "italic": false },
                    "password": { "show": true, "label": "المرور:", "show_label": true, "x": 54, "y": 62, "size": 10, "color": "#334E68", "font": "mono", "bold": false, "italic": false },
                    "profile": { "show": true, "label": "", "show_label": false, "x": 20, "y": 18, "size": 10, "color": "#0B6E99", "font": "sans", "bold": true, "italic": false },
                    "price": { "show": true, "label": "", "show_label": false, "x": 82, "y": 18, "size": 10, "color": "#0F7B55", "font": "sans", "bold": true, "italic": false },
                    "serial": { "show": true, "label": "#", "show_label": true, "x": 82, "y": 86, "size": 8, "color": "#475569", "font": "mono", "bold": false, "italic": false },
                    "qr": { "show": true, "x": 16, "y": 64, "w_mm": 12, "h_mm": 12 }
                }
            })
            .to_string(),
        ),
        (
            "قالب حراري 80mm + QR",
            "thermal_80",
            serde_json::json!({
                "brand_title": "شبكة القناص",
                "show_price": true,
                "show_limits": true,
                "show_password": true,
                "show_serial": true,
                "show_pos": true,
                "show_qr": true,
                "unit_currency": "RY",
                "qr_url_template": "http://hotspot.local/login?username={username}&password={password}",
                "footer_note": "شكراً لاستخدامكم شبكتنا"
            })
            .to_string(),
        ),
        (
            "قالب حراري 58mm + QR",
            "thermal_58",
            serde_json::json!({
                "brand_title": "شبكة القناص",
                "show_price": true,
                "show_limits": true,
                "show_password": true,
                "show_serial": true,
                "show_pos": false,
                "show_qr": true,
                "unit_currency": "RY",
                "qr_url_template": "http://hotspot.local/login?username={username}&password={password}",
                "footer_note": "أهلاً بكم"
            })
            .to_string(),
        ),
    ];

    for (name, ttype, cfg_json) in defaults {
        conn.execute(
            "INSERT INTO card_templates (name, template_type, config_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, ttype, cfg_json, now],
        )?;
    }
    Ok(())
}

fn execute_import_tx(
    conn: &mut Connection,
    source: &str,
    bundle: ParsedImportBundle,
    duplicate_policy: &str,
    profile_map: &HashMap<String, i64>,
    batch_code: &str,
    options: &ImportOptions,
    now: i64,
) -> Result<(ImportExecuteResponse, Vec<Profile>)> {
    let tx = conn.transaction()?;

    let mut resolved_profiles: HashMap<String, i64> = HashMap::new();
    {
        let mut stmt = tx.prepare("SELECT id, name FROM profiles")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for (pid, pname) in rows.flatten() {
            resolved_profiles.insert(pname.trim().to_lowercase(), pid);
        }
    }

    for (src_name, &target_pid) in profile_map {
        if target_pid > 0 {
            resolved_profiles.insert(src_name.trim().to_lowercase(), target_pid);
        }
    }

    let overwrite = duplicate_policy == "update";
    let mut touched_profiles = Vec::new();
    let mut profiles_created = 0usize;
    let prof_sel_sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles p WHERE p.id = ?1");

    for spec in &bundle.profiles {
        let key = spec.name.trim().to_lowercase();
        if let Some(&existing_pid) = resolved_profiles.get(&key) {
            if overwrite {
                let shared = spec.shared_users.max(options.default_shared_users.unwrap_or(1));
                tx.execute(
                    "UPDATE profiles
                     SET mikrotik_group = CASE WHEN TRIM(?2) != '' THEN ?2 ELSE mikrotik_group END,
                         price = CASE WHEN ?3 > 0 THEN ?3 ELSE price END,
                         accounting_price = CASE WHEN ?3 > 0 THEN ?3 ELSE accounting_price END,
                         printed_price = CASE WHEN ?3 > 0 THEN ?3 ELSE printed_price END,
                         validity_sec = ?4,
                         uptime_limit_sec = ?5,
                         quota_limit_bytes = ?6,
                         shared_users = CASE WHEN ?7 > 1 THEN ?7 ELSE shared_users END
                     WHERE id = ?1",
                    params![
                        existing_pid,
                        spec.mikrotik_group,
                        spec.price,
                        spec.validity_sec,
                        spec.uptime_limit_sec,
                        spec.quota_limit_bytes,
                        shared,
                    ],
                )?;
                if let Ok(Some(fresh_p)) = tx
                    .query_row(&prof_sel_sql, params![existing_pid], |r| map_profile_from_offset(r, 0))
                    .optional()
                {
                    touched_profiles.push(fresh_p);
                }
            }
            continue;
        }
        let shared = spec.shared_users.max(options.default_shared_users.unwrap_or(1));
        tx.execute(
            "INSERT INTO profiles (
                name, mikrotik_group, price, accounting_price, printed_price,
                validity_sec, validity_mode, uptime_limit_sec, quota_limit_bytes,
                shared_users, kick_oldest_on_limit, lock_mac_on_first_login,
                default_template_id, created_at
             ) VALUES (?1, ?2, ?3, ?3, ?3, ?4, 'first_auth', ?5, ?6, ?7, 0, 0, ?8, ?9)",
            params![
                spec.name,
                spec.mikrotik_group,
                spec.price,
                spec.validity_sec,
                spec.uptime_limit_sec,
                spec.quota_limit_bytes,
                shared,
                options.template_id,
                now
            ],
        )?;
        let pid = tx.last_insert_rowid();
        resolved_profiles.insert(key, pid);
        profiles_created += 1;
        touched_profiles.push(Profile {
            id: pid,
            name: spec.name.clone(),
            mikrotik_group: spec.mikrotik_group.clone(),
            price: spec.price,
            accounting_price: spec.price,
            printed_price: spec.price,
            commission_value: 0.0,
            commission_mode: "percent".to_string(),
            validity_sec: spec.validity_sec,
            validity_mode: "first_auth".to_string(),
            uptime_limit_sec: spec.uptime_limit_sec,
            quota_limit_bytes: spec.quota_limit_bytes,
            shared_users: shared,
            kick_oldest_on_limit: false,
            lock_mac_on_first_login: false,
            custom_rate_limit: None,
            rate_down_kbps: 0,
            rate_up_kbps: 0,
            address_list: None,
            allowed_hours_json: None,
            time_window_enabled: false,
            stock_alert_enabled: false,
            stock_warn_percent: 70,
            stock_critical_percent: 95,
            default_template_id: options.template_id,
            download_limit_bytes: 0,
            upload_limit_bytes: 0,
            framed_pool: None,
            acct_interim_interval: 300,
            allowed_nas_id: None,
            created_at: now,
        });
    }

    if bundle.vouchers.is_empty() {
        tx.commit()?;
        return Ok((
            ImportExecuteResponse {
                source: source.to_string(),
                batch_id: None,
                batch_code: None,
                profiles_created,
                imported_count: 0,
                skipped_duplicates: 0,
                updated_count: 0,
                retired_expired_count: 0,
                warnings: bundle.warnings,
            },
            touched_profiles,
        ));
    }

    let primary_profile_id = bundle
        .vouchers
        .first()
        .and_then(|v| resolved_profiles.get(&v.profile_name.trim().to_lowercase()).copied())
        .or_else(|| resolved_profiles.values().next().copied())
        .ok_or_else(|| anyhow!("لا توجد باقة صالحة لربط الكروت المستوردة"))?;

    let append_target: Option<(i64, String, Option<i64>)> = if let Some(target_bid) = options.append_batch_id {
        let row = tx
            .query_row(
                "SELECT batch_code, reseller_id FROM batches WHERE id = ?1",
                params![target_bid],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()?
            .ok_or_else(|| anyhow!("رقم الدفعة المحدد للإلحاق غير موجود (#{target_bid})"))?;
        Some((target_bid, row.0, options.reseller_id.or(row.1)))
    } else {
        None
    };

    let mut lazy_batch: Option<(i64, String, Option<i64>)> = None;
    let mut next_serial_opt: Option<i64> = None;
    let mut imported_count = 0usize;
    let mut skipped_duplicates = 0usize;
    let mut updated_count = 0usize;
    let mut seen_in_file: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(bundle.vouchers.len());

    {
        let mut exists_stmt = tx.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM vouchers WHERE username_norm = ?1)",
        )?;
        let mut insert_stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO vouchers (
                username, username_norm, password, profile_id, batch_id, reseller_id, status,
                uptime_used_sec, bytes_in, bytes_out, lock_mac_override, locked_mac, created_at,
                first_login_at, last_login_at, expires_at, expired_at, serial_no, note, source
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )?;
        let mut update_stmt = tx.prepare_cached(
            "UPDATE vouchers SET
                password = COALESCE(?2, password),
                profile_id = ?3,
                status = ?4,
                uptime_used_sec = ?5,
                bytes_in = ?6,
                bytes_out = ?7,
                locked_mac = COALESCE(?8, locked_mac),
                expires_at = COALESCE(?9, expires_at),
                expired_at = CASE WHEN ?4 LIKE 'expired_%' THEN COALESCE(expired_at, ?11) ELSE NULL END,
                source = ?10
             WHERE username_norm = ?1",
        )?;

        for v in &bundle.vouchers {
            let pid = resolved_profiles
                .get(&v.profile_name.trim().to_lowercase())
                .copied()
                .unwrap_or(primary_profile_id);
            let username = v.username.trim();
            let username_norm = username.to_lowercase();
            let first_in_file = seen_in_file.insert(username_norm.clone());
            let already_exists: bool = exists_stmt.query_row(params![username_norm], |r| r.get(0))?;
            let expired_at = if v.status.starts_with("expired_") { Some(now) } else { None };

            if !already_exists && first_in_file {
                if lazy_batch.is_none() {
                    if let Some((tbid, ref tbcode, tres)) = append_target {
                        lazy_batch = Some((tbid, tbcode.clone(), tres));
                    } else {
                        tx.execute(
                            "INSERT INTO batches (batch_code, profile_id, reseller_id, prefix, quantity, unit_price, is_frozen, is_archived, print_count, last_printed_at, template_id, created_at)
                             VALUES (?1, ?2, ?3, ?4, 0, 0, 0, 0, 1, ?5, ?6, ?5)",
                            params![batch_code, primary_profile_id, options.reseller_id, source, now, options.template_id],
                        )?;
                        lazy_batch = Some((tx.last_insert_rowid(), batch_code.to_string(), options.reseller_id));
                    }
                }
                let (batch_id, _, effective_reseller_id) = lazy_batch.as_ref().unwrap();
                if next_serial_opt.is_none() {
                    next_serial_opt = Some(allocate_serials_tx(&tx, 0)?);
                }
                let serial_no = *next_serial_opt.as_ref().unwrap();
                *next_serial_opt.as_mut().unwrap() += 1;

                // Never stamp `now` on imported vouchers: real activation time comes from `sqldb`/API if known, else NULL.
                let first_login_at: Option<i64> = None;
                let inserted = insert_stmt.execute(params![
                    username,
                    username_norm,
                    v.password,
                    pid,
                    batch_id,
                    effective_reseller_id,
                    v.status,
                    v.uptime_used_sec,
                    v.bytes_in,
                    v.bytes_out,
                    options.lock_mac_override,
                    v.locked_mac,
                    now,
                    first_login_at,
                    first_login_at,
                    v.expires_at,
                    expired_at,
                    serial_no,
                    v.comment,
                    source,
                ])?;
                if inserted > 0 {
                    imported_count += 1;
                }
            } else if overwrite && already_exists {
                let updated = update_stmt.execute(params![
                    username_norm,
                    v.password,
                    pid,
                    v.status,
                    v.uptime_used_sec,
                    v.bytes_in,
                    v.bytes_out,
                    v.locked_mac,
                    v.expires_at,
                    source,
                    now,
                ])?;
                if updated > 0 && first_in_file {
                    updated_count += 1;
                }
            } else {
                skipped_duplicates += 1;
            }
        }
    }

    if imported_count > 0 {
        let _ = allocate_serials_tx(&tx, 0)?;
        if let Some((bid, _, _)) = lazy_batch {
            if options.append_batch_id.is_some() {
                tx.execute(
                    "UPDATE batches SET quantity = quantity + ?2, last_printed_at = ?3 WHERE id = ?1",
                    params![bid, imported_count as i64, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE batches SET quantity = ?2 WHERE id = ?1",
                    params![bid, imported_count as i64],
                )?;
            }
        }
    }

    tx.commit()?;
    Ok((
        ImportExecuteResponse {
            source: source.to_string(),
            batch_id: if imported_count > 0 { lazy_batch.as_ref().map(|b| b.0) } else { None },
            batch_code: if imported_count > 0 { lazy_batch.as_ref().map(|b| b.1.clone()) } else { None },
            profiles_created,
            imported_count,
            skipped_duplicates,
            updated_count,
            retired_expired_count: 0,
            warnings: bundle.warnings,
        },
        touched_profiles,
    ))
}

pub fn query_ledger_entry_by_id(conn: &Connection, id: i64) -> Result<FinancialLedgerEntry> {
    let row = conn.query_row(
        "SELECT f.id, f.entry_type, f.reseller_id, r.name, f.batch_id, f.amount,
                f.category, f.note, f.reversed_entry_id,
                EXISTS(SELECT 1 FROM financial_ledger rev WHERE rev.reversed_entry_id = f.id),
                f.created_by, u.username, f.created_at
         FROM financial_ledger f
         LEFT JOIN resellers r ON r.id = f.reseller_id
         LEFT JOIN admin_users u ON u.id = f.created_by
         WHERE f.id = ?1",
        params![id],
        |r| {
            Ok(FinancialLedgerEntry {
                id: r.get(0)?,
                entry_type: r.get(1)?,
                reseller_id: r.get(2)?,
                pos_name: r.get(3)?,
                batch_id: r.get(4)?,
                amount: r.get(5)?,
                category: r.get(6)?,
                note: r.get(7)?,
                reversed_entry_id: r.get(8)?,
                is_reversed: r.get::<_, i64>(9)? != 0,
                created_by: r.get(10)?,
                created_by_name: r.get(11)?,
                created_at: r.get(12)?,
            })
        },
    )?;
    Ok(row)
}
