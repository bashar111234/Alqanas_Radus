use crate::importer::um_v6::{parse_csv_records, ParsedImportBundle};
use crate::importer::{
    infer_voucher_status, parse_ros_bytes, parse_ros_duration_sec, ImportedProfileSpec,
    ImportedVoucherRecord,
};
use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Ready-to-run RouterOS v7 Terminal script exporting User Manager users, groups, and live monitor counters to CSV.
pub const ROUTEROS_V7_EXPORT_SCRIPT: &str = r#"{
  :local fileName "um7_export.csv";
  /file print file=$fileName;
  :delay 300ms;
  :local out "username,password,profile,uptime_used,download_used,upload_used,disabled,caller_id,comment\r\n";
  :foreach k,v in=[/user-manager/user/print detail as-value] do={
    :local uid ($v->".id");
    :local uname ($v->"name");
    :local upass ($v->"password");
    :local ugroup ($v->"group");
    :local udis ($v->"disabled");
    :local ucmt ($v->"comment");
    :local up "00:00:00";
    :local dl "0";
    :local ul "0";
    :do {
      :local mon [/user-manager/user/monitor $uid once as-value];
      :if ([:len ($mon->"total-uptime")] > 0) do={ :set up ($mon->"total-uptime"); }
      :if ([:len ($mon->"total-download")] > 0) do={ :set dl ($mon->"total-download"); }
      :if ([:len ($mon->"total-upload")] > 0) do={ :set ul ($mon->"total-upload"); }
    } on-error={}
    :set out ($out . "\"$uname\",\"$upass\",\"$ugroup\",\"$up\",\"$dl\",\"$ul\",\"$udis\",\"\",\"$ucmt\"\r\n");
  }
  /file set [find name=$fileName] contents=$out;
  :put ("Exported um7_export.csv successfully");
}"#;

pub fn parse_um_v7_csv(input: &str, default_profile: &str, now: i64) -> Result<ParsedImportBundle> {
    let text = input.trim_start_matches('\u{feff}').trim();
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        bail!("ملف CSV فارغ");
    }
    parse_csv_records(&lines, default_profile, "um7_csv", now)
}

/// Inspect and parse a RouterOS v7 `um5.sqlite` database file.
/// Supports both relational SQLite tables (flat schema) and MikroTik native `id, msg BLOB` (`NvMessage` / `M2`) + `session` hex-column schema.
pub fn parse_um_v7_sqlite(
    db_path: &Path,
    default_profile: &str,
    now: i64,
) -> Result<ParsedImportBundle> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("تعذر فتح ملف um5.sqlite؛ تأكد أنه ملف SQLite3 صحيح")?;

    let mut table_names = HashSet::new();
    {
        let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows {
            table_names.insert(r?.to_ascii_lowercase());
        }
    }

    if table_names.is_empty() {
        bail!("ملف قاعدة البيانات لا يحتوي على أي جداول");
    }

    // Check which user table exists (`user` or `users`)
    let user_table = if table_names.contains("users") {
        "users"
    } else if table_names.contains("user") {
        "user"
    } else {
        bail!("لم يتم العثور على جدول user أو users داخل ملف SQLite");
    };

    let user_cols = table_columns(&conn, user_table)?;

    // Mode A: Relational SQLite tables (explicit username/name columns)
    if user_cols.iter().any(|c| matches!(c.as_str(), "username" | "name")) {
        return parse_relational_um_sqlite(&conn, &table_names, user_table, &user_cols, default_profile, now);
    }

    // Mode B: MikroTik native RouterOS v7 `um5.sqlite` (`id, msg BLOB` + `session` table)
    if user_cols.iter().any(|c| c == "msg") {
        return parse_native_blob_um5_sqlite(&conn, &table_names, default_profile, now);
    }

    bail!("بنية جدول المستخدمين داخل um5.sqlite غير مدعومة (الأعمدة: {:?})", user_cols);
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info([{table}])"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(cols.into_iter().map(|s| s.to_ascii_lowercase()).collect())
}

fn parse_relational_um_sqlite(
    conn: &Connection,
    tables: &HashSet<String>,
    user_table: &str,
    user_cols: &[String],
    default_profile: &str,
    now: i64,
) -> Result<ParsedImportBundle> {
    let mut profiles_by_id: HashMap<i64, ImportedProfileSpec> = HashMap::new();
    let mut profiles_by_name: HashMap<String, ImportedProfileSpec> = HashMap::new();

    if tables.contains("profiles") || tables.contains("profile") {
        let ptable = if tables.contains("profiles") { "profiles" } else { "profile" };
        let pcols = table_columns(conn, ptable)?;
        if pcols.iter().any(|c| c == "name") {
            let id_col = if pcols.iter().any(|c| c == "id") { "id" } else { "rowid" };
            let val_col = if pcols.iter().any(|c| c == "validity_sec") {
                "validity_sec"
            } else if pcols.iter().any(|c| c == "validity") {
                "validity"
            } else {
                "0"
            };
            let price_col = if pcols.iter().any(|c| c == "price") { "price" } else { "0" };
            let up_col = if pcols.iter().any(|c| c == "uptime_limit_sec") {
                "uptime_limit_sec"
            } else if pcols.iter().any(|c| c == "uptime_limit") {
                "uptime_limit"
            } else {
                "0"
            };
            let q_col = if pcols.iter().any(|c| c == "quota_limit_bytes") {
                "quota_limit_bytes"
            } else if pcols.iter().any(|c| c == "transfer_limit") {
                "transfer_limit"
            } else {
                "0"
            };
            let sh_col = if pcols.iter().any(|c| c == "shared_users") { "shared_users" } else { "1" };

            let sql = format!(
                "SELECT {id_col}, name, {price_col}, {val_col}, {up_col}, {q_col}, {sh_col} FROM [{ptable}]"
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                let rows = stmt.query_map([], |row| {
                    let id: i64 = row.get(0)?;
                    let name: String = row.get(1)?;
                    let price: f64 = row.get(2).unwrap_or(0.0);
                    let val_raw: rusqlite::types::Value = row.get(3)?;
                    let up_raw: rusqlite::types::Value = row.get(4)?;
                    let q_raw: rusqlite::types::Value = row.get(5)?;
                    let shared: i64 = row.get(6).unwrap_or(1);

                    let validity_sec = value_to_duration(&val_raw);
                    let uptime_limit_sec = value_to_duration(&up_raw);
                    let quota_limit_bytes = value_to_bytes(&q_raw);

                    Ok((
                        id,
                        ImportedProfileSpec {
                            name: name.clone(),
                            mikrotik_group: name,
                            price,
                            validity_sec,
                            uptime_limit_sec,
                            quota_limit_bytes,
                            shared_users: shared,
                        },
                    ))
                })?;
                for r in rows.flatten() {
                    profiles_by_name.insert(r.1.name.clone(), r.1.clone());
                    profiles_by_id.insert(r.0, r.1);
                }
            }
        }
    }

    let uname_col = if user_cols.iter().any(|c| c == "username") { "username" } else { "name" };
    let pw_col = if user_cols.iter().any(|c| c == "password") { "password" } else { "NULL" };
    let prof_col = if user_cols.iter().any(|c| c == "profile_name") {
        "profile_name"
    } else if user_cols.iter().any(|c| c == "group_name") {
        "group_name"
    } else if user_cols.iter().any(|c| c == "profile") {
        "profile"
    } else if user_cols.iter().any(|c| c == "profile_id") {
        "profile_id"
    } else {
        "NULL"
    };
    let up_col = if user_cols.iter().any(|c| c == "uptime_used_sec") {
        "uptime_used_sec"
    } else if user_cols.iter().any(|c| c == "uptime_used") {
        "uptime_used"
    } else {
        "0"
    };
    let in_col = if user_cols.iter().any(|c| c == "bytes_in") {
        "bytes_in"
    } else if user_cols.iter().any(|c| c == "download_used") {
        "download_used"
    } else {
        "0"
    };
    let out_col = if user_cols.iter().any(|c| c == "bytes_out") {
        "bytes_out"
    } else if user_cols.iter().any(|c| c == "upload_used") {
        "upload_used"
    } else {
        "0"
    };
    let dis_col = if user_cols.iter().any(|c| c == "disabled") { "disabled" } else { "0" };
    let mac_col = if user_cols.iter().any(|c| c == "locked_mac") {
        "locked_mac"
    } else if user_cols.iter().any(|c| c == "caller_id") {
        "caller_id"
    } else {
        "NULL"
    };
    let exp_col = if user_cols.iter().any(|c| c == "expires_at") { "expires_at" } else { "NULL" };

    let sql = format!(
        "SELECT {uname_col}, {pw_col}, {prof_col}, {up_col}, {in_col}, {out_col}, {dis_col}, {mac_col}, {exp_col} FROM [{user_table}]"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut vouchers = Vec::new();
    let rows = stmt.query_map([], |row| {
        let username: String = row.get(0)?;
        let password: Option<String> = row.get(1).ok().flatten();
        let prof_val: rusqlite::types::Value = row.get(2)?;
        let up_val: rusqlite::types::Value = row.get(3)?;
        let in_val: rusqlite::types::Value = row.get(4)?;
        let out_val: rusqlite::types::Value = row.get(5)?;
        let disabled: i64 = row.get(6).unwrap_or(0);
        let locked_mac: Option<String> = row.get(7).ok().flatten();
        let expires_at: Option<i64> = row.get(8).ok().flatten();

        let profile_name = match prof_val {
            rusqlite::types::Value::Integer(pid) => profiles_by_id
                .get(&pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| default_profile.to_string()),
            rusqlite::types::Value::Text(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => default_profile.to_string(),
        };

        Ok((
            username,
            password.filter(|s| !s.is_empty()),
            profile_name,
            value_to_duration(&up_val),
            value_to_bytes(&in_val),
            value_to_bytes(&out_val),
            disabled != 0,
            locked_mac.filter(|s| !s.trim().is_empty()),
            expires_at.filter(|&e| e > 0),
        ))
    })?;

    for r in rows.flatten() {
        let (username, password, profile_name, uptime_used_sec, bytes_in, bytes_out, disabled, locked_mac, expires_at) = r;
        if username.trim().is_empty() {
            continue;
        }
        profiles_by_name
            .entry(profile_name.clone())
            .or_insert_with(|| ImportedProfileSpec {
                name: profile_name.clone(),
                mikrotik_group: profile_name.clone(),
                price: 0.0,
                validity_sec: 0,
                uptime_limit_sec: 0,
                quota_limit_bytes: 0,
                shared_users: 1,
            });
        let status = infer_voucher_status(
            disabled,
            uptime_used_sec,
            bytes_in.saturating_add(bytes_out),
            expires_at,
            profiles_by_name.get(&profile_name),
            now,
        );
        vouchers.push(ImportedVoucherRecord {
            username: username.trim().to_string(),
            password,
            profile_name,
            status,
            uptime_used_sec,
            bytes_in,
            bytes_out,
            locked_mac,
            expires_at,
            comment: None,
        });
    }

    Ok(ParsedImportBundle {
        detected_format: "um7_sqlite_relational".to_string(),
        profiles: profiles_by_name.into_values().collect(),
        vouchers,
        warnings: Vec::new(),
    })
}

fn parse_native_blob_um5_sqlite(
    conn: &Connection,
    tables: &HashSet<String>,
    default_profile: &str,
    now: i64,
) -> Result<ParsedImportBundle> {
    let mut warnings = Vec::new();
    let mut session_usage: HashMap<String, (i64, i64, i64)> = HashMap::new();

    // Aggregate per-username session metrics from the `session` table if present
    if tables.contains("session") {
        let scols = table_columns(conn, "session")?;
        // In RouterOS um5.sqlite `session` table:
        // 20000007 is typically username; 8000009/800000b/800000c/800000d track uptime & octets.
        let user_col = scols
            .iter()
            .find(|c| matches!(c.as_str(), "20000007" | "username" | "user"))
            .cloned();
        if let Some(uc) = user_col {
            let mut stmt = conn.prepare(&format!("SELECT * FROM [session] WHERE [{uc}] IS NOT NULL"))?;
            let col_names: Vec<String> = stmt.column_names().iter().map(|s| s.to_ascii_lowercase()).collect();
            let u_idx = col_names.iter().position(|c| c == &uc).unwrap_or(0);
            let up_idx = col_names.iter().position(|c| matches!(c.as_str(), "8000009" | "uptime" | "acct_session_time"));
            let dl_idx = col_names.iter().position(|c| matches!(c.as_str(), "800000b" | "download" | "bytes_in"));
            let ul_idx = col_names.iter().position(|c| matches!(c.as_str(), "800000c" | "upload" | "bytes_out"));

            let rows = stmt.query_map([], |row| {
                let uname: String = row.get(u_idx)?;
                let up: i64 = up_idx.and_then(|i| row.get(i).ok()).unwrap_or(0);
                let dl: i64 = dl_idx.and_then(|i| row.get(i).ok()).unwrap_or(0);
                let ul: i64 = ul_idx.and_then(|i| row.get(i).ok()).unwrap_or(0);
                Ok((uname, up, dl, ul))
            })?;
            for (uname, up, dl, ul) in rows.flatten() {
                let e = session_usage.entry(uname).or_insert((0, 0, 0));
                e.0 = e.0.saturating_add(up.max(0));
                e.1 = e.1.saturating_add(dl.max(0));
                e.2 = e.2.saturating_add(ul.max(0));
            }
        }
    }

    // Decode M2 / NvMessage BLOBs from `user` table
    let mut stmt = conn.prepare("SELECT id, msg FROM [user]")?;
    let mut vouchers = Vec::new();
    let mut decoded_count = 0usize;
    let mut failed_blobs = 0usize;

    let rows = stmt.query_map([], |row| {
        let id: i64 = row.get(0)?;
        let blob: Option<Vec<u8>> = row.get(1)?;
        Ok((id, blob))
    })?;

    for r in rows.flatten() {
        let (_id, Some(blob)) = r else { continue };
        let parsed = decode_nvmessage_strings_and_flags(&blob);
        if let Some(username) = parsed.strings.first().cloned().filter(|s| !s.is_empty()) {
            decoded_count += 1;
            let password = parsed.strings.get(1).cloned().filter(|s| !s.is_empty());
            let (up, dl, ul) = session_usage.get(&username).copied().unwrap_or((0, 0, 0));
            let status = infer_voucher_status(
                parsed.disabled,
                up,
                dl.saturating_add(ul),
                None,
                None,
                now,
            );
            vouchers.push(ImportedVoucherRecord {
                username,
                password,
                profile_name: default_profile.to_string(),
                status,
                uptime_used_sec: up,
                bytes_in: dl,
                bytes_out: ul,
                locked_mac: None,
                expires_at: None,
                comment: None,
            });
        } else {
            failed_blobs += 1;
        }
    }

    if failed_blobs > 0 {
        warnings.push(format!(
            "تعذر فك ترميز {failed_blobs} سجل ثنائي (msg BLOB) — في إصدارات RouterOS 7 الحديثة يُفضل استخدام سكربت التصدير CSV المرفق لاستيراد الباقات وكامل العدادات بدقة 100%"
        ));
    }
    if decoded_count == 0 {
        bail!(
            "ملف um5.sqlite يستخدم حاويات msg BLOB ثنائية لم يُعثر فيها على نصوص مستخدمين؛ استخدم سكربت تصدير RouterOS v7 CSV من الواجهة لاستيراد كامل الكروت والباقات بدقة"
        );
    }

    let profile = ImportedProfileSpec {
        name: default_profile.to_string(),
        mikrotik_group: default_profile.to_string(),
        price: 0.0,
        validity_sec: 0,
        uptime_limit_sec: 0,
        quota_limit_bytes: 0,
        shared_users: 1,
    };

    Ok(ParsedImportBundle {
        detected_format: "um7_sqlite_native_blob".to_string(),
        profiles: vec![profile],
        vouchers,
        warnings,
    })
}

struct NvDecodedHint {
    strings: Vec<String>,
    disabled: bool,
}

/// Best-effort parser for MikroTik `M2` / `NvMessage` TLV BLOBs stored in `um5.sqlite`.
fn decode_nvmessage_strings_and_flags(blob: &[u8]) -> NvDecodedHint {
    let mut strings = Vec::new();
    let mut pos = 0usize;
    if blob.len() >= 2 && &blob[..2] == b"M2" {
        pos = 2;
    }

    while pos + 4 <= blob.len() {
        let tag = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]);
        pos += 4;
        let type_byte = (tag >> 24) & 0xF8;
        match type_byte {
            // 0x20xxxxxx -> short or long string
            0x20 => {
                let len = if (tag & 0x0100_0000) != 0 {
                    if pos >= blob.len() { break; }
                    let l = blob[pos] as usize;
                    pos += 1;
                    l
                } else {
                    if pos + 2 > blob.len() { break; }
                    let l = u16::from_le_bytes([blob[pos], blob[pos + 1]]) as usize;
                    pos += 2;
                    l
                };
                if pos + len > blob.len() {
                    break;
                }
                let s = String::from_utf8_lossy(&blob[pos..pos + len])
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                if !s.is_empty() && s.is_ascii() {
                    strings.push(s);
                }
                pos += len;
            }
            // 0x08xxxxxx -> u32 scalar
            0x08 => {
                if (tag & 0x0100_0000) != 0 {
                    if pos >= blob.len() { break; }
                    pos += 1;
                } else {
                    if pos + 4 > blob.len() { break; }
                    pos += 4;
                }
            }
            // 0x10xxxxxx / 0x80xxxxxx -> u64 scalar
            0x10 | 0x80 => {
                if pos + 8 > blob.len() { break; }
                pos += 8;
            }
            // 0x30xxxxxx / 0x18xxxxxx -> byte array
            0x30 | 0x18 => {
                if pos + 2 > blob.len() { break; }
                let len = u16::from_le_bytes([blob[pos], blob[pos + 1]]) as usize;
                pos += 2 + len;
            }
            _ => break,
        }
    }

    NvDecodedHint {
        strings,
        disabled: false,
    }
}

fn value_to_duration(v: &rusqlite::types::Value) -> i64 {
    match v {
        rusqlite::types::Value::Integer(i) => (*i).max(0),
        rusqlite::types::Value::Real(f) => (*f as i64).max(0),
        rusqlite::types::Value::Text(s) => parse_ros_duration_sec(s),
        _ => 0,
    }
}

fn value_to_bytes(v: &rusqlite::types::Value) -> i64 {
    match v {
        rusqlite::types::Value::Integer(i) => (*i).max(0),
        rusqlite::types::Value::Real(f) => (*f as i64).max(0),
        rusqlite::types::Value::Text(s) => parse_ros_bytes(s),
        _ => 0,
    }
}
