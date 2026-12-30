use crate::db::DbWriteCmd;
use crate::models::SystemSettings;
use crate::state::AppState;
use crate::time_guard::date_str_in_tz;
use anyhow::{anyhow, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write;
use std::path::Path;
use tokio::process::Command;

fn ensure_configured(cfg: &SystemSettings) -> Result<()> {
    if !cfg.telegram_enabled {
        anyhow::bail!("بوت Telegram غير مفعّل في الإعدادات");
    }
    if cfg.telegram_bot_token.trim().is_empty() || cfg.telegram_chat_id.trim().is_empty() {
        anyhow::bail!("يجب إدخال Bot Token و Chat ID لـ Telegram");
    }
    Ok(())
}

/// Send a plain/HTML message via Telegram Bot API (invoking system curl to avoid binary bloat on KT-9200).
pub async fn send_message(cfg: &SystemSettings, text: &str) -> Result<()> {
    ensure_configured(cfg)?;
    let base = cfg.telegram_api_base.trim_end_matches('/');
    let url = format!("{base}/bot{}/sendMessage", cfg.telegram_bot_token.trim());
    let body = serde_json::json!({
        "chat_id": cfg.telegram_chat_id.trim(),
        "text": text,
    })
    .to_string();

    let out = Command::new("curl")
        .arg("-sS")
        .arg("-f")
        .arg("--max-time")
        .arg("12")
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("-d")
        .arg(&body)
        .arg(&url)
        .output()
        .await
        .context("تعذر تشغيل curl لإرسال إشعار Telegram")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("فشل إرسال رسالة Telegram: {stderr}"));
    }
    Ok(())
}

/// Send a file attachment via Telegram Bot API `sendDocument`.
pub async fn send_document(cfg: &SystemSettings, file_path: &Path, caption: &str) -> Result<()> {
    ensure_configured(cfg)?;
    let base = cfg.telegram_api_base.trim_end_matches('/');
    let url = format!("{base}/bot{}/sendDocument", cfg.telegram_bot_token.trim());

    let out = Command::new("curl")
        .arg("-sS")
        .arg("-f")
        .arg("--max-time")
        .arg("45")
        .arg("-F")
        .arg(format!("chat_id={}", cfg.telegram_chat_id.trim()))
        .arg("-F")
        .arg(format!("caption={caption}"))
        .arg("-F")
        .arg(format!("document=@{}", file_path.display()))
        .arg(&url)
        .output()
        .await
        .context("تعذر تشغيل curl لرفع النسخة إلى Telegram")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("فشل رفع النسخة إلى Telegram: {stderr}"));
    }
    Ok(())
}

/// Create a clean SQLite snapshot (`VACUUM INTO`), gzip-compress it in RAM, and upload to Telegram.
pub async fn send_compressed_backup(state: &AppState, caption_prefix: &str) -> Result<String> {
    let cfg = state.settings_snapshot();
    ensure_configured(&cfg)?;

    let now = chrono::Utc::now().timestamp();
    let date_tag = date_str_in_tz(now, &cfg.timezone);
    let stamp = format!("{}_{}", date_tag.replace('-', ""), rand::random::<u32>());
    let raw_tmp = state.config.data_dir.join(format!(".tg_raw_{stamp}.db"));
    let gz_tmp = state
        .config
        .data_dir
        .join(format!("qanas-radius-backup-{}.db.gz", date_tag));

    let dest = raw_tmp.clone();
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBackup {
            dest_path: dest,
            now,
            reply,
        })
        .await?;

    let raw_bytes = tokio::fs::read(&raw_tmp).await?;
    let _ = tokio::fs::remove_file(&raw_tmp).await;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw_bytes)?;
    let gz_bytes = encoder.finish()?;
    tokio::fs::write(&gz_tmp, &gz_bytes).await?;

    let caption = format!(
        "{caption_prefix}\nالتاريخ: {date_tag}\nالحجم المضغوط: {} KB",
        (gz_bytes.len() / 1024).max(1)
    );
    let send_res = send_document(&cfg, &gz_tmp, &caption).await;
    let _ = tokio::fs::remove_file(&gz_tmp).await;
    send_res?;

    let _ = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateSettings {
            settings: vec![
                ("telegram_last_backup_date".to_string(), date_tag.clone()),
                ("last_backup_at".to_string(), now.to_string()),
            ],
            reply,
        })
        .await;
    {
        let mut w = state.settings.write().unwrap();
        w.telegram_last_backup_date = date_tag.clone();
        w.last_backup_at = now;
    }

    Ok(format!("تم إرسال النسخة الاحتياطية المضغوطة ({} KB) بنجاح", (gz_bytes.len() / 1024).max(1)))
}
