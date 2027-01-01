use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const TAR_BLOCK: usize = 512;
const MAX_EXTRACT_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SINGLE_ASSET_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ExtractedBackup {
    pub staged_db_path: PathBuf,
    pub staged_assets_dir: PathBuf,
    pub assets_count: usize,
    pub format: String,
}

fn is_safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 90
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn write_octal(buf: &mut [u8], val: u64) {
    let width = buf.len() - 1;
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(width);
    buf[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    buf[width] = 0;
}

fn write_tar_header(w: &mut impl Write, rel_path: &str, size: u64, mtime: u64, is_dir: bool) -> Result<()> {
    let mut hdr = [0u8; TAR_BLOCK];
    let path_bytes = rel_path.as_bytes();
    if path_bytes.len() <= 100 {
        hdr[..path_bytes.len()].copy_from_slice(path_bytes);
    } else if let Some(pos) = rel_path.rfind('/') {
        let prefix = &rel_path[..pos];
        let name = &rel_path[pos + 1..];
        if prefix.len() > 155 || name.len() > 100 {
            bail!("Archive path too long for USTAR header: {rel_path}");
        }
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    } else {
        bail!("Archive filename too long for USTAR header: {rel_path}");
    }

    let mode = if is_dir { b"0000755\0" } else { b"0000644\0" };
    hdr[100..108].copy_from_slice(mode);
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    write_octal(&mut hdr[124..136], if is_dir { 0 } else { size });
    write_octal(&mut hdr[136..148], mtime);
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = if is_dir { b'5' } else { b'0' };
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    w.write_all(&hdr)?;
    Ok(())
}

fn stream_file_to_tar(w: &mut impl Write, archive_path: &str, disk_path: &Path, now: u64) -> Result<()> {
    let meta = fs::metadata(disk_path)
        .with_context(|| format!("Failed to stat backup source file {}", disk_path.display()))?;
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(now);

    write_tar_header(w, archive_path, size, mtime, false)?;
    let mut f = BufReader::new(File::open(disk_path)?);
    let mut buf = [0u8; 32768];
    let mut remaining = size;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..to_read])?;
        if n == 0 {
            bail!("Unexpected EOF while archiving {}", disk_path.display());
        }
        w.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    let rem = (size as usize) % TAR_BLOCK;
    if rem != 0 {
        let pad = vec![0u8; TAR_BLOCK - rem];
        w.write_all(&pad)?;
    }
    Ok(())
}

/// Build a streaming Pure-Rust `.tar.gz` archive containing `qanas_radius.db` and optional `template_assets/`.
pub fn build_tar_gz_backup(
    db_file: &Path,
    assets_dir: &Path,
    include_assets: bool,
    dest_tar_gz: &Path,
) -> Result<u64> {
    let out_file = File::create(dest_tar_gz)
        .with_context(|| format!("Failed creating archive {}", dest_tar_gz.display()))?;
    let gz = GzEncoder::new(BufWriter::new(out_file), Compression::default());
    let mut w = BufWriter::new(gz);
    let now = chrono::Utc::now().timestamp().max(0) as u64;

    stream_file_to_tar(&mut w, "qanas_radius.db", db_file, now)?;

    if include_assets && assets_dir.exists() {
        write_tar_header(&mut w, "template_assets/", 0, now, true)?;
        let mut entries = Vec::new();
        for ent in fs::read_dir(assets_dir)? {
            let ent = ent?;
            let path = ent.path();
            if !path.is_file() {
                continue;
            }
            if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                if is_safe_asset_name(fname) {
                    entries.push((fname.to_string(), path));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (fname, path) in entries {
            let rel = format!("template_assets/{fname}");
            stream_file_to_tar(&mut w, &rel, &path, now)?;
        }
    }

    // Standard two 512-byte EOF blocks
    let trailer = [0u8; TAR_BLOCK * 2];
    w.write_all(&trailer)?;
    let gz = w.into_inner()?;
    let inner = gz.finish()?;
    inner.into_inner().map_err(|e| anyhow!(e))?;
    Ok(fs::metadata(dest_tar_gz).map(|m| m.len()).unwrap_or(0))
}

fn parse_octal(field: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|e| anyhow!("Invalid TAR octal value '{s}': {e}"))
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK]) -> Result<()> {
    let recorded = parse_octal(&hdr[148..156])?;
    let mut sum: u32 = 0;
    for (idx, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += b' ' as u32;
        } else {
            sum += b as u32;
        }
    }
    if sum as u64 != recorded {
        bail!("تلف في رأس الأرشيف (TAR checksum mismatch)");
    }
    Ok(())
}

fn extract_tar_name(hdr: &[u8; TAR_BLOCK]) -> String {
    let read_cstr = |slice: &[u8]| -> String {
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).trim().to_string()
    };
    let name = read_cstr(&hdr[0..100]);
    let prefix = read_cstr(&hdr[345..500]);
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

/// Extract uploaded `.db` or `.tar.gz` backup into `stage_dir` and validate SQLite integrity.
pub fn extract_and_validate_backup(raw_bytes: &[u8], stage_dir: &Path) -> Result<ExtractedBackup> {
    if stage_dir.exists() {
        let _ = fs::remove_dir_all(stage_dir);
    }
    fs::create_dir_all(stage_dir)?;
    let staged_db_path = stage_dir.join("qanas_radius.db");
    let staged_assets_dir = stage_dir.join("template_assets");
    fs::create_dir_all(&staged_assets_dir)?;

    let mut assets_count = 0usize;
    let format: String;

    if raw_bytes.starts_with(b"SQLite format 3\0") {
        fs::write(&staged_db_path, raw_bytes)?;
        format = "sqlite".to_string();
    } else if raw_bytes.len() >= 2 && raw_bytes[0] == 0x1f && raw_bytes[1] == 0x8b {
        format = "tar.gz".to_string();
        let mut decoder = GzDecoder::new(raw_bytes);
        let mut total_extracted: u64 = 0;
        let mut got_db = false;
        let mut hdr = [0u8; TAR_BLOCK];

        loop {
            match decoder.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(anyhow!("فشل فك ضغط الأرشيف gzip: {e}")),
            }
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            verify_tar_checksum(&hdr)?;
            let size = parse_octal(&hdr[124..136])?;
            let typeflag = hdr[156];
            let raw_name = extract_tar_name(&hdr);
            let clean_name = raw_name.trim_start_matches("./").trim_end_matches('/');

            if raw_name.contains("..") || raw_name.starts_with('/') || raw_name.contains('\\') {
                bail!("مسار غير آمن داخل الأرشيف: {raw_name}");
            }

            if typeflag == b'5' {
                continue;
            }
            if typeflag != b'0' && typeflag != 0 {
                bail!("نوع ملف غير مدعوم داخل الأرشيف: {raw_name}");
            }

            total_extracted = total_extracted.saturating_add(size);
            if total_extracted > MAX_EXTRACT_TOTAL_BYTES {
                bail!("تجاوز حجم الأرشيف بعد فك الضغط الحد المسموح");
            }

            let target_opt: Option<PathBuf> = if clean_name == "qanas_radius.db" {
                got_db = true;
                Some(staged_db_path.clone())
            } else if let Some(fname) = clean_name.strip_prefix("template_assets/") {
                if !is_safe_asset_name(fname) {
                    bail!("اسم صورة قالب غير صالح داخل الأرشيف: {fname}");
                }
                if size > MAX_SINGLE_ASSET_BYTES {
                    bail!("حجم صورة القالب يتجاوز الحد المسموح: {fname}");
                }
                assets_count += 1;
                Some(staged_assets_dir.join(fname))
            } else {
                None
            };

            let mut remaining = size;
            let mut buf = [0u8; 32768];
            let mut out_writer = match &target_opt {
                Some(p) => Some(BufWriter::new(File::create(p)?)),
                None => None,
            };

            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                decoder
                    .read_exact(&mut buf[..to_read])
                    .map_err(|_| anyhow!("الأرشيف مقطوع أو تالف أثناء استخراج {clean_name}"))?;
                if let Some(ref mut w) = out_writer {
                    w.write_all(&buf[..to_read])?;
                }
                remaining -= to_read as u64;
            }
            if let Some(mut w) = out_writer {
                w.flush()?;
            }

            let pad = (TAR_BLOCK - (size as usize % TAR_BLOCK)) % TAR_BLOCK;
            if pad > 0 {
                let mut skip_buf = [0u8; TAR_BLOCK];
                let _ = decoder.read_exact(&mut skip_buf[..pad]);
            }
        }

        if !got_db {
            bail!("الأرشيف لا يحتوي على ملف قاعدة البيانات qanas_radius.db");
        }
    } else {
        bail!("صيغة الملف غير مدعومة؛ يُقبل فقط ملف .db أو .tar.gz");
    }

    validate_sqlite_integrity(&staged_db_path)?;

    Ok(ExtractedBackup {
        staged_db_path,
        staged_assets_dir,
        assets_count,
        format,
    })
}

pub fn validate_sqlite_integrity(db_path: &Path) -> Result<()> {
    let mut header = [0u8; 16];
    let mut f = File::open(db_path)?;
    if f.read_exact(&mut header).is_err() || &header != b"SQLite format 3\0" {
        bail!("الملف المرفوع ليس قاعدة بيانات SQLite صالحة");
    }

    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| anyhow!("تعذر فتح قاعدة البيانات المرفوعة: {e}"))?;
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len() != 1 || rows[0] != "ok" {
        let detail = rows.join("; ");
        bail!("فشل فحص سلامة قاعدة البيانات (integrity_check): {detail}");
    }

    let core_tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('vouchers','profiles','admin_users')",
        [],
        |r| r.get(0),
    )?;
    if core_tables < 3 {
        bail!("قاعدة البيانات المرفوعة لا تخص نظام القناص RADIUS (جداول أساسية مفقودة)");
    }

    Ok(())
}
