use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Application configuration loaded from `config.toml` and overridden by environment variables.
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_web_dir")]
    pub web_dir: PathBuf,
    #[serde(default)]
    pub require_sentinel_file: String,

    #[serde(default = "default_http_listen")]
    pub http_listen: String,
    #[serde(default = "default_radius_auth_listen")]
    pub radius_auth_listen: String,
    #[serde(default = "default_radius_acct_listen")]
    pub radius_acct_listen: String,

    #[serde(default = "default_flush_interval_sec")]
    pub flush_interval_sec: u64,
    #[serde(default = "default_read_pool_size")]
    pub read_pool_size: usize,

    #[serde(default = "default_admin_user")]
    pub default_admin_user: String,
    #[serde(default = "default_admin_password")]
    pub default_admin_password: String,
    #[serde(default)]
    pub session_secret: Option<String>,
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}
fn default_web_dir() -> PathBuf {
    PathBuf::from("./web")
}
fn default_http_listen() -> String {
    "0.0.0.0:8096".to_string()
}
fn default_radius_auth_listen() -> String {
    "0.0.0.0:1812".to_string()
}
fn default_radius_acct_listen() -> String {
    "0.0.0.0:1813".to_string()
}
fn default_flush_interval_sec() -> u64 {
    30
}
fn default_read_pool_size() -> usize {
    4
}
fn default_admin_user() -> String {
    "admin".to_string()
}
fn default_admin_password() -> String {
    "admin123".to_string()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            web_dir: default_web_dir(),
            require_sentinel_file: String::new(),
            http_listen: default_http_listen(),
            radius_auth_listen: default_radius_auth_listen(),
            radius_acct_listen: default_radius_acct_listen(),
            flush_interval_sec: default_flush_interval_sec(),
            read_pool_size: default_read_pool_size(),
            default_admin_user: default_admin_user(),
            default_admin_password: default_admin_password(),
            session_secret: None,
        }
    }
}

impl AppConfig {
    /// Load configuration from `CONFIG_FILE` (or `./config.toml`), then apply environment overrides.
    pub fn load() -> Result<Self> {
        let config_path = std::env::var("CONFIG_FILE").unwrap_or_else(|_| "config.toml".to_string());
        let mut cfg = if Path::new(&config_path).exists() {
            let raw = std::fs::read_to_string(&config_path)
                .with_context(|| format!("Failed to read config file: {config_path}"))?;
            toml::from_str::<Self>(&raw)
                .with_context(|| format!("Failed to parse TOML config: {config_path}"))?
        } else {
            Self::default()
        };

        if let Ok(v) = std::env::var("DATA_DIR") {
            if !v.trim().is_empty() {
                cfg.data_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("WEB_DIR") {
            if !v.trim().is_empty() {
                cfg.web_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("REQUIRE_SENTINEL_FILE") {
            cfg.require_sentinel_file = v;
        }
        if let Ok(v) = std::env::var("HTTP_LISTEN") {
            if !v.trim().is_empty() {
                cfg.http_listen = v;
            }
        }
        if let Ok(v) = std::env::var("RADIUS_AUTH_LISTEN") {
            if !v.trim().is_empty() {
                cfg.radius_auth_listen = v;
            }
        }
        if let Ok(v) = std::env::var("RADIUS_ACCT_LISTEN") {
            if !v.trim().is_empty() {
                cfg.radius_acct_listen = v;
            }
        }
        if let Ok(v) = std::env::var("FLUSH_INTERVAL_SEC") {
            if let Ok(parsed) = v.parse::<u64>() {
                cfg.flush_interval_sec = parsed.max(5);
            }
        }
        if let Ok(v) = std::env::var("READ_POOL_SIZE") {
            if let Ok(parsed) = v.parse::<usize>() {
                cfg.read_pool_size = parsed.clamp(1, 16);
            }
        }
        if let Ok(v) = std::env::var("SESSION_SECRET") {
            if !v.trim().is_empty() {
                cfg.session_secret = Some(v);
            }
        }

        cfg.validate_sentinel()?;
        Ok(cfg)
    }

    /// Prevent creating or opening SQLite on internal NAND if an external USB sentinel file is required.
    pub fn validate_sentinel(&self) -> Result<()> {
        let sentinel = self.require_sentinel_file.trim();
        if !sentinel.is_empty() && !Path::new(sentinel).exists() {
            bail!(
                "Required sentinel file '{}' does not exist; aborting to protect internal flash storage",
                sentinel
            );
        }
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("qanas_radius.db")
    }
}
