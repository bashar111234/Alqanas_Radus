use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use tracing::info;

const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "001_init.sql", include_str!("../../migrations/001_init.sql")),
    (
        2,
        "002_stage2_upgrade.sql",
        include_str!("../../migrations/002_stage2_upgrade.sql"),
    ),
    (
        3,
        "003_stage3_finance_analytics.sql",
        include_str!("../../migrations/003_stage3_finance_analytics.sql"),
    ),
    (
        4,
        "004_stage3_5_um_parity_and_migration.sql",
        include_str!("../../migrations/004_stage3_5_um_parity_and_migration.sql"),
    ),
    (
        5,
        "005_voucher_last_seen_and_sync.sql",
        include_str!("../../migrations/005_voucher_last_seen_and_sync.sql"),
    ),
    (
        6,
        "006_commercial_polish.sql",
        include_str!("../../migrations/006_commercial_polish.sql"),
    ),
    (
        7,
        "007_studio_instant_tg_flex.sql",
        include_str!("../../migrations/007_studio_instant_tg_flex.sql"),
    ),
];

/// Apply pending embedded SQL migrations inside transactions.
pub fn run_migrations(conn: &mut Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );",
    )
    .context("Failed to ensure schema_migrations table")?;

    let now = chrono::Utc::now().timestamp();

    for &(version, name, sql) in MIGRATIONS {
        let already: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
                params![version],
                |row| row.get(0),
            )
            .context("Failed to check applied migration")?;

        if !already {
            info!(version, name, "Applying database migration");
            let tx = conn.transaction().context("Failed to begin migration transaction")?;
            tx.execute_batch(sql)
                .with_context(|| format!("Failed executing migration {name}"))?;
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![version, name, now],
            )
            .context("Failed recording migration version")?;
            tx.commit().context("Failed committing migration transaction")?;
        }
    }

    Ok(())
}
