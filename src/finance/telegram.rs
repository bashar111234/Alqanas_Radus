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

fn split_telegram_chunks(text: &str, max_chars: usize) -> Vec<String> {
    if text.chars().count() <= max_chars {
        return vec![text.to_string()];
    }
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;
    for line in text.split_inclusive('\n') {
        let line_len = line.chars().count();
        if line_len > max_chars {
            if !cur.is_empty() {
                chunks.push(cur.trim_end_matches('\n').to_string());
                cur.clear();
                cur_len = 0;
            }
            let mut sub = String::new();
            let mut sub_len = 0usize;
            for ch in line.chars() {
                if sub_len >= max_chars {
                    chunks.push(sub.clone());
                    sub.clear();
                    sub_len = 0;
                }
                sub.push(ch);
                sub_len += 1;
            }
            if !sub.is_empty() {
                cur = sub;
                cur_len = sub_len;
            }
            continue;
        }
        if cur_len + line_len > max_chars && !cur.is_empty() {
            chunks.push(cur.trim_end_matches('\n').to_string());
            cur.clear();
            cur_len = 0;
        }
        cur.push_str(line);
        cur_len += line_len;
    }
    if !cur.is_empty() {
        chunks.push(cur.trim_end_matches('\n').to_string());
    }
    chunks
}

/// Send a plain/HTML message via Telegram Bot API, automatically splitting messages over 3900 chars.
pub async fn send_message(cfg: &SystemSettings, text: &str) -> Result<()> {
    ensure_configured(cfg)?;
    let base = cfg.telegram_api_base.trim_end_matches('/');
    let url = format!("{base}/bot{}/sendMessage", cfg.telegram_bot_token.trim());
    let chunks = split_telegram_chunks(text, 3900);

    for chunk in chunks {
        let body = serde_json::json!({
            "chat_id": cfg.telegram_chat_id.trim(),
            "text": chunk,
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
    let include_assets = cfg.telegram_backup_include_assets;
    let out_ext = if include_assets { "tar.gz" } else { "db.gz" };
    let gz_tmp = state
        .config
        .data_dir
        .join(format!("qanas-radius-backup-{}.{out_ext}", date_tag));

    let dest = raw_tmp.clone();
    state
        .db
        .send_write(|reply| DbWriteCmd::CreateBackup {
            dest_path: dest,
            now,
            reply,
        })
        .await?;

    let archive_size: usize = if include_assets {
        let assets_dir = state.config.data_dir.join("template_assets");
        let raw_clone = raw_tmp.clone();
        let gz_clone = gz_tmp.clone();
        let sz = tokio::task::spawn_blocking(move || {
            crate::backup::build_tar_gz_backup(&raw_clone, &assets_dir, true, &gz_clone)
        })
        .await
        .map_err(|e| anyhow!("فشل مهام ضغط النسخة: {e}"))??;
        let _ = tokio::fs::remove_file(&raw_tmp).await;
        sz as usize
    } else {
        let raw_bytes = tokio::fs::read(&raw_tmp).await?;
        let _ = tokio::fs::remove_file(&raw_tmp).await;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw_bytes)?;
        let gz_bytes = encoder.finish()?;
        tokio::fs::write(&gz_tmp, &gz_bytes).await?;
        gz_bytes.len()
    };

    let assets_note = if include_assets { " (شاملة صور القوالب)" } else { "" };
    let caption = format!(
        "{caption_prefix}{assets_note}\nالتاريخ: {date_tag}\nالحجم المضغوط: {} KB",
        (archive_size / 1024).max(1)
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

    Ok(format!("تم إرسال النسخة الاحتياطية المضغوطة ({} KB) بنجاح", (archive_size / 1024).max(1)))
}

fn fmt_gb(bytes: i64) -> String {
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gb >= 1.0 {
        format!("{gb:.2} GB")
    } else {
        let mb = bytes as f64 / (1024.0 * 1024.0);
        format!("{mb:.1} MB")
    }
}

pub async fn build_daily_report_text(state: &AppState, stat_date: &str) -> Result<String> {
    let cfg = state.settings_snapshot();
    let summary = state
        .db
        .get_daily_telegram_summary(
            stat_date.to_string(),
            cfg.default_currency.clone(),
            cfg.telegram_report_all_sectors,
            cfg.telegram_report_include_pos,
        )
        .await?;

    let mut lines = Vec::new();
    lines.push(format!("التقرير اليومي - القناص RADIUS ({})", summary.stat_date));
    lines.push("-----------------------------".to_string());
    lines.push(format!(
        "1) مبيعات وتفعيلات اليوم: {} كرت | الإيراد: {:.2} {}",
        summary.total_activations, summary.total_revenue, summary.currency
    ));

    lines.push(String::new());
    lines.push("2) تفصيل التفعيلات حسب الباقة:".to_string());
    if summary.profile_breakdown.is_empty() {
        lines.push("   • لا توجد تفعيلات جديدة اليوم".to_string());
    } else {
        for p in &summary.profile_breakdown {
            let free_tag = if p.free_cards_count > 0 {
                format!(" (منها {} مجاني)", p.free_cards_count)
            } else {
                String::new()
            };
            lines.push(format!(
                "   • {}: {} كرت{} — {:.2} {}",
                p.profile_name, p.cards_count, free_tag, p.revenue, summary.currency
            ));
        }
    }

    lines.push(String::new());
    let sec_title = if summary.show_all_sectors {
        format!(
            "3) استهلاك كافة الأكسسات/القطاعات اليوم ({} أكسس | إجمالي البيانات: {}):",
            summary.top_sectors.len(),
            fmt_gb(summary.total_sector_bytes)
        )
    } else {
        format!(
            "3) ملخص استهلاك الأكسسات/القطاعات اليوم (أعلى 10 | إجمالي البيانات: {}):",
            fmt_gb(summary.total_sector_bytes)
        )
    };
    lines.push(sec_title);
    if summary.top_sectors.is_empty() {
        lines.push("   • لا يوجد استهلاك مسجّل للأكسسات اليوم".to_string());
    } else {
        for (idx, s) in summary.top_sectors.iter().enumerate() {
            lines.push(format!(
                "   {}. {}: {} ({} جلسة)",
                idx + 1,
                s.sector_name,
                fmt_gb(s.total_bytes),
                s.sessions_count
            ));
        }
    }

    if cfg.telegram_report_include_pos {
        lines.push(String::new());
        lines.push("4) ملخص البقالات (نقاط البيع — تفعيلات اليوم والمخزون المتبقي):".to_string());
        if summary.pos_breakdown.is_empty() {
            lines.push("   • لا توجد نقاط بيع مسجلة".to_string());
        } else {
            for pos in &summary.pos_breakdown {
                lines.push(format!(
                    "   • {}: مُفعّل اليوم {} | متبقي بالمخزون {}",
                    pos.pos_name, pos.active_today, pos.remaining_unused
                ));
            }
        }
    }

    Ok(lines.join("\n"))
}

pub async fn send_daily_report(state: &AppState) -> Result<String> {
    let cfg = state.settings_snapshot();
    ensure_configured(&cfg)?;
    let now = chrono::Utc::now().timestamp();
    let today = date_str_in_tz(now, &cfg.timezone);
    let text = build_daily_report_text(state, &today).await?;
    send_message(&cfg, &text).await?;

    let _ = state
        .db
        .send_write(|reply| DbWriteCmd::UpdateSettings {
            settings: vec![("telegram_last_daily_report_date".to_string(), today.clone())],
            reply,
        })
        .await;
    {
        let mut w = state.settings.write().unwrap();
        w.telegram_last_daily_report_date = today.clone();
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::split_telegram_chunks;

    #[test]
    fn chunker_splits_cleanly_on_lines_under_limit() {
        let line = "   • قطاع رقم 123: 4.50 GB (12 جلسة)\n";
        let big = line.repeat(260); // > 9000 chars
        assert!(big.chars().count() > 8000);
        let chunks = split_telegram_chunks(&big, 3900);
        assert!(chunks.len() >= 3);
        for c in &chunks {
            assert!(c.chars().count() <= 3900);
            assert!(!c.is_empty());
        }
        let rejoined = chunks.join("\n") + "\n";
        assert_eq!(rejoined, big);
    }

    #[test]
    fn chunker_splits_oversized_single_line_safely() {
        let single = "A".repeat(8200);
        let chunks = split_telegram_chunks(&single, 3900);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].chars().count(), 3900);
        assert_eq!(chunks[1].chars().count(), 3900);
        assert_eq!(chunks[2].chars().count(), 400);
        assert_eq!(chunks.concat(), single);
    }
}
