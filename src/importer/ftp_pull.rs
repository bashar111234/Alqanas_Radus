//! Lightweight streaming Pure-Rust FTP client for pulling RouterOS v6 `sqldb`.
//! Uses `tokio::net::TcpStream` + direct 16KB buffered disk streaming so RAM stays minimal on KT-9200.

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CTRL_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
const QUICK_CHECK_RETRIES: usize = 3;
const RETRY_DELAY: Duration = Duration::from_millis(500);

const DEFAULT_SQLDB_CANDIDATES: &[&str] = &[
    "disk1/user-manager/sqldb",
    "user-manager/sqldb",
    "flash/user-manager/sqldb",
];

/// Temporary file holding the downloaded `sqldb`, deleted automatically on Drop.
pub struct DownloadedSqldbFile {
    pub path: PathBuf,
    pub resolved_path: String,
    pub file_size_bytes: u64,
}

impl Drop for DownloadedSqldbFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Pull MikroTik User Manager v6 `sqldb` over FTP with streaming disk writes and `PRAGMA quick_check`.
pub async fn pull_sqldb_over_ftp(
    host: &str,
    ftp_port: u16,
    username: &str,
    password: &str,
    remote_path: Option<&str>,
) -> Result<DownloadedSqldbFile> {
    let host_clean = host.trim();
    if host_clean.is_empty() {
        bail!("يرجى إدخال عنوان IP الخاص بالراوتر");
    }
    let user_clean = username.trim();
    if user_clean.is_empty() {
        bail!("يرجى إدخال اسم مستخدم FTP");
    }

    let custom_path = remote_path.map(str::trim).filter(|s| !s.is_empty());
    let mut fixed_path: Option<String> = custom_path.map(str::to_string);
    let mut last_err: Option<anyhow::Error> = None;

    // 1 initial attempt + up to 3 automatic retries (500ms apart) if PRAGMA quick_check reports busy/corrupt mid-write.
    for attempt in 0..=QUICK_CHECK_RETRIES {
        if attempt > 0 {
            tokio::time::sleep(RETRY_DELAY).await;
        }

        let candidates: Vec<&str> = match fixed_path.as_deref() {
            Some(p) => vec![p],
            None => DEFAULT_SQLDB_CANDIDATES.to_vec(),
        };

        match try_ftp_download_and_verify(host_clean, ftp_port, user_clean, password, &candidates)
            .await
        {
            Ok(downloaded) => return Ok(downloaded),
            Err(FtpAttemptErr::Fatal(e)) => return Err(e),
            Err(FtpAttemptErr::Retryable { resolved, err }) => {
                if fixed_path.is_none() {
                    fixed_path = resolved;
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("فشل سحب قاعدة بيانات sqldb سليمة عبر FTP بعد عدة محاولات")
    }))
}

enum FtpAttemptErr {
    Fatal(anyhow::Error),
    Retryable {
        resolved: Option<String>,
        err: anyhow::Error,
    },
}

async fn try_ftp_download_and_verify(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    candidates: &[&str],
) -> std::result::Result<DownloadedSqldbFile, FtpAttemptErr> {
    let addr = format!("{host}:{port}");
    let ctrl_stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| FtpAttemptErr::Fatal(anyhow::anyhow!("انتهت مهلة الاتصال بخادم FTP على {addr}")))?
        .map_err(|e| FtpAttemptErr::Fatal(anyhow::anyhow!("تعذر الاتصال بخادم FTP ({addr}): {e}")))?;

    let (read_half, mut write_half) = ctrl_stream.into_split();
    let mut ctrl_reader = BufReader::new(read_half);

    let (code, msg) = read_ftp_reply(&mut ctrl_reader)
        .await
        .map_err(FtpAttemptErr::Fatal)?;
    if code / 100 != 2 {
        return Err(FtpAttemptErr::Fatal(anyhow::anyhow!(
            "رفض خادم FTP الاتصال: {code} {msg}"
        )));
    }

    send_ftp_cmd(&mut write_half, &format!("USER {username}"))
        .await
        .map_err(FtpAttemptErr::Fatal)?;
    let (ucode, umsg) = read_ftp_reply(&mut ctrl_reader)
        .await
        .map_err(FtpAttemptErr::Fatal)?;
    if ucode == 331 {
        send_ftp_cmd(&mut write_half, &format!("PASS {password}"))
            .await
            .map_err(FtpAttemptErr::Fatal)?;
        let (pcode, pmsg) = read_ftp_reply(&mut ctrl_reader)
            .await
            .map_err(FtpAttemptErr::Fatal)?;
        if pcode / 100 != 2 {
            return Err(FtpAttemptErr::Fatal(anyhow::anyhow!(
                "فشل تسجيل الدخول إلى FTP — تحقق من اسم المستخدم وكلمة المرور ({pcode} {pmsg})"
            )));
        }
    } else if ucode / 100 != 2 {
        return Err(FtpAttemptErr::Fatal(anyhow::anyhow!(
            "فشل التحقق من مستخدم FTP ({ucode} {umsg})"
        )));
    }

    send_ftp_cmd(&mut write_half, "TYPE I")
        .await
        .map_err(FtpAttemptErr::Fatal)?;
    let (tcode, tmsg) = read_ftp_reply(&mut ctrl_reader)
        .await
        .map_err(FtpAttemptErr::Fatal)?;
    if tcode / 100 != 2 {
        return Err(FtpAttemptErr::Fatal(anyhow::anyhow!(
            "تعذر تفعيل الوضع الثنائي (TYPE I) في FTP: {tcode} {tmsg}"
        )));
    }

    let mut path_errors = Vec::new();
    for &path in candidates {
        send_ftp_cmd(&mut write_half, "PASV")
            .await
            .map_err(|e| FtpAttemptErr::Retryable {
                resolved: Some(path.to_string()),
                err: e,
            })?;
        let (pasv_code, pasv_msg) =
            read_ftp_reply(&mut ctrl_reader)
                .await
                .map_err(|e| FtpAttemptErr::Retryable {
                    resolved: Some(path.to_string()),
                    err: e,
                })?;
        if pasv_code != 227 {
            return Err(FtpAttemptErr::Fatal(anyhow::anyhow!(
                "خادم FTP لم يدعم الوضع السلبي PASV ({pasv_code} {pasv_msg})"
            )));
        }
        let data_addr = parse_pasv_addr(&pasv_msg, host).map_err(FtpAttemptErr::Fatal)?;
        let mut data_stream = connect_pasv_stream(&data_addr, host)
            .await
            .map_err(FtpAttemptErr::Fatal)?;

        send_ftp_cmd(&mut write_half, &format!("RETR {path}"))
            .await
            .map_err(|e| FtpAttemptErr::Retryable {
                resolved: Some(path.to_string()),
                err: e,
            })?;
        let (rc_code, rc_msg) =
            read_ftp_reply(&mut ctrl_reader)
                .await
                .map_err(|e| FtpAttemptErr::Retryable {
                    resolved: Some(path.to_string()),
                    err: e,
                })?;
        if rc_code / 100 != 1 {
            drop(data_stream);
            path_errors.push(format!("{path}: {rc_code} {}", rc_msg.trim()));
            continue;
        }

        // Stream directly to disk in 16KB chunks without buffering the file in RAM.
        let tmp_path = std::env::temp_dir().join(format!(
            "qanas_ftp_sqldb_{}.db",
            rand::random::<u64>()
        ));
        let mut guard = DownloadedSqldbFile {
            path: tmp_path.clone(),
            resolved_path: path.to_string(),
            file_size_bytes: 0,
        };

        let size_res = timeout(TRANSFER_TIMEOUT, async {
            let mut file = tokio::fs::File::create(&tmp_path)
                .await
                .context("تعذر إنشاء ملف sqldb المؤقت على القرص")?;
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0u64;
            loop {
                let n = data_stream
                    .read(&mut buf)
                    .await
                    .context("انقطع الاتصال أثناء تنزيل sqldb عبر FTP")?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n])
                    .await
                    .context("فشلت الكتابة إلى ملف sqldb المؤقت")?;
                total += n as u64;
            }
            file.flush().await?;
            Ok::<u64, anyhow::Error>(total)
        })
        .await;

        drop(data_stream);
        let file_size = match size_res {
            Ok(Ok(sz)) => sz,
            Ok(Err(e)) => {
                return Err(FtpAttemptErr::Retryable {
                    resolved: Some(path.to_string()),
                    err: e,
                });
            }
            Err(_) => {
                return Err(FtpAttemptErr::Retryable {
                    resolved: Some(path.to_string()),
                    err: anyhow::anyhow!("انتهت مهلة نقل ملف sqldb عبر FTP (120 ثانية)"),
                });
            }
        };

        // Drain 226 transfer-complete reply if sent, then send QUIT politely.
        let _ = read_ftp_reply(&mut ctrl_reader).await;
        let _ = send_ftp_cmd(&mut write_half, "QUIT").await;

        guard.file_size_bytes = file_size;
        let check_path = guard.path.clone();
        let integrity = tokio::task::spawn_blocking(move || verify_sqlite_quick_check(&check_path))
            .await
            .map_err(|e| FtpAttemptErr::Retryable {
                resolved: Some(path.to_string()),
                err: anyhow::anyhow!("فشل فحص سلامة القاعدة المسحوبة: {e}"),
            })?;

        match integrity {
            Ok(()) => return Ok(guard),
            Err(e) => {
                return Err(FtpAttemptErr::Retryable {
                    resolved: Some(path.to_string()),
                    err: e,
                });
            }
        }
    }

    Err(FtpAttemptErr::Fatal(anyhow::anyhow!(
        "لم يتم العثور على ملف sqldb في المسارات المجربة ({})",
        path_errors.join(" | ")
    )))
}

fn verify_sqlite_quick_check(path: &std::path::Path) -> Result<()> {
    let mut f = std::fs::File::open(path).context("تعذر قراءة الملف المسحوب للتحقق من سلامته")?;
    let mut hdr = [0u8; 16];
    use std::io::Read;
    if f.read_exact(&mut hdr).is_err() || &hdr != b"SQLite format 3\0" {
        bail!("الملف المسحوب عبر FTP ليس قاعدة بيانات SQLite 3 صالحة (قد يكون غير مكتمل)");
    }
    drop(f);

    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("تعذر فتح قاعدة sqldb المسحوبة للفحص")?;
    let res: String = conn
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .context("تعذر تنفيذ PRAGMA quick_check على قاعدة sqldb المسحوبة")?;
    if !res.trim().eq_ignore_ascii_case("ok") {
        bail!("قاعدة sqldb المسحوبة غير متماسكة (quick_check: {res}) — يُرجى إعادة المحاولة أثناء هدوء الكتابة على الراوتر");
    }
    Ok(())
}

async fn send_ftp_cmd(writer: &mut tokio::net::tcp::OwnedWriteHalf, cmd: &str) -> Result<()> {
    let line = format!("{cmd}\r\n");
    timeout(CTRL_TIMEOUT, async {
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .context("انتهت مهلة إرسال أمر إلى خادم FTP")?
    .context("فشل إرسال أمر إلى خادم FTP")
}

async fn read_ftp_reply(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<(u16, String)> {
    let mut full = String::new();
    let mut first_code: Option<u16> = None;

    loop {
        let mut line = String::new();
        let n = timeout(CTRL_TIMEOUT, reader.read_line(&mut line))
            .await
            .context("انتهت مهلة استلام رد من خادم FTP")?
            .context("فشل قراءة رد خادم FTP")?;
        if n == 0 {
            bail!("أغلق خادم FTP الاتصال بشكل مفاجئ");
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if !full.is_empty() {
            full.push('\n');
        }
        full.push_str(trimmed);

        let bytes = trimmed.as_bytes();
        if bytes.len() >= 3 && bytes[0..3].iter().all(|b| b.is_ascii_digit()) {
            let code = trimmed[0..3].parse::<u16>().unwrap_or(0);
            match first_code {
                None => {
                    if bytes.len() == 3 || bytes[3] == b' ' {
                        return Ok((code, full));
                    } else if bytes[3] == b'-' {
                        first_code = Some(code);
                    }
                }
                Some(fc) => {
                    if code == fc && (bytes.len() == 3 || bytes[3] == b' ') {
                        return Ok((code, full));
                    }
                }
            }
        }
    }
}

/// Parse RFC 959 PASV reply `(h1,h2,h3,h4,p1,p2)` into `ip:port`.
pub fn parse_pasv_addr(reply: &str, fallback_host: &str) -> Result<String> {
    let start = reply
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("رد PASV غير مفهوم من خادم FTP: {reply}"))?;
    let end = reply[start + 1..]
        .find(')')
        .map(|i| start + 1 + i)
        .ok_or_else(|| anyhow::anyhow!("رد PASV غير مكتمل من خادم FTP: {reply}"))?;
    let parts: Vec<u16> = reply[start + 1..end]
        .split(',')
        .map(|s| s.trim().parse::<u16>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("أرقام PASV غير صالحة")?;
    if parts.len() != 6 || parts.iter().any(|&v| v > 255) {
        bail!("صيغة عنوان PASV غير صالحة: {reply}");
    }
    let ip = Ipv4Addr::new(
        parts[0] as u8,
        parts[1] as u8,
        parts[2] as u8,
        parts[3] as u8,
    );
    let port = (parts[4] << 8) | parts[5];
    let host_part = if ip.is_unspecified() {
        fallback_host.to_string()
    } else {
        ip.to_string()
    };
    Ok(format!("{host_part}:{port}"))
}

async fn connect_pasv_stream(data_addr: &str, control_host: &str) -> Result<TcpStream> {
    if let Ok(Ok(stream)) = timeout(CONNECT_TIMEOUT, TcpStream::connect(data_addr)).await {
        return Ok(stream);
    }
    // NAT fallback: if router advertised an internal LAN IP, retry with the connected control host + PASV port.
    if let Some((_, port_str)) = data_addr.rsplit_once(':') {
        let alt_addr = format!("{control_host}:{port_str}");
        if alt_addr != data_addr {
            if let Ok(Ok(stream)) = timeout(CONNECT_TIMEOUT, TcpStream::connect(&alt_addr)).await {
                return Ok(stream);
            }
        }
    }
    bail!("تعذر الاتصال بقناة بيانات FTP ({data_addr})")
}
