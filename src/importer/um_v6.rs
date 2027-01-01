use crate::importer::{
    infer_voucher_status, parse_csv_line, parse_ros_bytes, parse_ros_duration_sec,
    ImportedProfileSpec, ImportedVoucherRecord,
};
use anyhow::{bail, Result};
use chrono::{NaiveDateTime, TimeZone};
use std::collections::HashMap;

pub struct ParsedImportBundle {
    pub detected_format: String,
    pub profiles: Vec<ImportedProfileSpec>,
    pub vouchers: Vec<ImportedVoucherRecord>,
    pub warnings: Vec<String>,
}

/// Ready-to-run RouterOS v6 Terminal script using `print detail without-paging file=...`
/// (bypasses the 4KB `/file set` variable limit and safely exports 15,000+ users + profiles + limits).
pub const ROUTEROS_V6_EXPORT_SCRIPT: &str = r#"{
  /tool user-manager profile limitation print detail without-paging file=um6_limits.txt;
  :delay 500ms;
  /tool user-manager profile profile-limitation print detail without-paging file=um6_prof_limits.txt;
  :delay 500ms;
  /tool user-manager profile print detail without-paging file=um6_profiles.txt;
  :delay 500ms;
  /tool user-manager user print detail without-paging file=um6_users.txt;
  :put "Exported um6_users.txt, um6_profiles.txt, um6_limits.txt, um6_prof_limits.txt (supports 15,000+ users without 4KB cap).";
}"#;

/// Parse RouterOS `end-time` / expiry string in the configured local timezone (`Asia/Aden` by default).
pub fn parse_ros_end_time(raw: &str) -> Option<i64> {
    parse_ros_end_time_in_tz(raw, "Asia/Aden")
}

/// Parse RouterOS `end-time` / expiry string interpreting naive date/times in `tz_name` (not UTC).
pub fn parse_ros_end_time_in_tz(raw: &str, tz_name: &str) -> Option<i64> {
    let s = raw.trim().trim_matches('"');
    if s.is_empty() || matches!(s, "none" | "unlimited" | "infinity" | "-") {
        return None;
    }
    if let Ok(ts) = s.parse::<i64>() {
        return if ts > 0 { Some(ts) } else { None };
    }
    let tz = crate::time_guard::parse_tz(tz_name);
    let fmts = [
        "%b/%d/%Y %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%b/%d/%Y",
        "%Y-%m-%d",
    ];
    for fmt in fmts {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            if let Some(dt) = tz.from_local_datetime(&ndt).earliest() {
                return Some(dt.timestamp());
            }
        }
        if let Ok(nd) = chrono::NaiveDate::parse_from_str(s, fmt) {
            if let Some(ndt) = nd.and_hms_opt(23, 59, 59) {
                if let Some(dt) = tz.from_local_datetime(&ndt).earliest() {
                    return Some(dt.timestamp());
                }
            }
        }
    }
    None
}

/// Parse RouterOS v6 User Manager `print detail without-paging`, `print terse`, or CSV export.
pub fn parse_um_v6_text(input: &str, default_profile: &str, now: i64) -> Result<ParsedImportBundle> {
    parse_um_v6_text_in_tz(input, default_profile, now, "Asia/Aden")
}

/// Timezone-aware RouterOS v6 User Manager parser.
pub fn parse_um_v6_text_in_tz(
    input: &str,
    default_profile: &str,
    now: i64,
    tz_name: &str,
) -> Result<ParsedImportBundle> {
    let text = input.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        bail!("المحتوى فارغ؛ الصق مخرجات التصدير أو ملف um6_users.txt / CSV أولاً");
    }

    let raw_lines: Vec<&str> = text.lines().collect();
    let non_empty: Vec<&str> = raw_lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("Flags:"))
        .collect();
    if non_empty.is_empty() {
        bail!("لم يتم العثور على أسطر بيانات صالحة");
    }

    let has_detail_blocks = raw_lines.iter().any(|l| {
        let t = l.trim();
        !t.is_empty()
            && !t.starts_with('#')
            && (looks_like_numbered_item(t)
                || t.starts_with("Flags:")
                || t.contains("actual-profile=")
                || t.contains("uptime-limit=")
                || t.contains("validity="))
    });

    if has_detail_blocks && (non_empty.iter().any(|l| l.contains("uptime-used=") || l.contains("actual-profile=") || l.contains("username=") || l.contains("name="))) {
        let is_single_line_terse = non_empty.iter().all(|l| {
            looks_like_numbered_item(l) || !raw_lines.iter().any(|rl| rl.starts_with("     ") || rl.starts_with("\t"))
        });
        if is_single_line_terse && !text.contains("Flags:") && non_empty.iter().all(|l| l.contains('=')) {
            return parse_v6_terse_lines(&non_empty, default_profile, now, tz_name);
        }
        return parse_v6_detail_output(&raw_lines, default_profile, now, tz_name);
    }

    let first = non_empty[0];
    if first.contains("username=") || first.contains("name=") {
        return parse_v6_terse_lines(&non_empty, default_profile, now, tz_name);
    }

    parse_csv_records_in_tz(&non_empty, default_profile, "um6_csv", now, tz_name)
}

fn looks_like_numbered_item(trimmed: &str) -> bool {
    let mut chars = trimmed.chars().peekable();
    let mut has_digit = false;
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            has_digit = true;
            chars.next();
        } else {
            break;
        }
    }
    has_digit && matches!(chars.peek(), Some(' ') | Some('\t'))
}

fn strip_item_prefix(trimmed: &str) -> (bool, Option<String>, &str) {
    let mut rest = trimmed.trim_start();
    // Skip leading numeric item index e.g. "0" or "124"
    let digit_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let mut is_disabled = false;
    if digit_len > 0 && rest[digit_len..].starts_with(char::is_whitespace) {
        rest = rest[digit_len..].trim_start();
        // Parse optional RouterOS flag letters before first key=value or ;;;
        loop {
            if rest.starts_with(";;;") || rest.contains('=') && rest.split_whitespace().next().is_some_and(|w| w.contains('=')) {
                break;
            }
            if let Some((tok, tail)) = rest.split_once(char::is_whitespace) {
                if tok.len() <= 3 && tok.chars().all(|c| matches!(c, 'X' | 'A' | 'I' | 'D' | '*' | 'R')) {
                    if tok.contains('X') {
                        is_disabled = true;
                    }
                    rest = tail.trim_start();
                    continue;
                }
            }
            break;
        }
    }
    let mut inline_comment = None;
    if let Some(after) = rest.strip_prefix(";;;") {
        inline_comment = Some(after.trim().to_string());
        rest = "";
    }
    (is_disabled, inline_comment, rest)
}

/// Parse RouterOS v6 `/tool user-manager ... print detail without-paging` output.
/// Can contain user blocks plus optional profile / limitation blocks concatenated together.
fn parse_v6_detail_output(
    raw_lines: &[&str],
    default_profile: &str,
    now: i64,
    tz_name: &str,
) -> Result<ParsedImportBundle> {
    let mut blocks: Vec<(bool, Option<String>, String)> = Vec::new();
    let mut cur_disabled = false;
    let mut cur_comment: Option<String> = None;
    let mut cur_body = String::new();

    for line in raw_lines {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("Flags:")
        {
            continue;
        }
        let is_indented = line.starts_with("     ") || line.starts_with('\t');
        if !is_indented && looks_like_numbered_item(trimmed) {
            if !cur_body.trim().is_empty() {
                blocks.push((cur_disabled, cur_comment.take(), std::mem::take(&mut cur_body)));
            }
            let (dis, cmt, body) = strip_item_prefix(trimmed);
            cur_disabled = dis;
            cur_comment = cmt;
            cur_body.push_str(body);
        } else if let Some(after) = trimmed.strip_prefix(";;;") {
            if cur_comment.is_none() {
                cur_comment = Some(after.trim().to_string());
            }
        } else {
            if !cur_body.is_empty() {
                cur_body.push(' ');
            }
            cur_body.push_str(trimmed);
        }
    }
    if !cur_body.trim().is_empty() {
        blocks.push((cur_disabled, cur_comment.take(), cur_body));
    }

    let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut user_blocks: Vec<(bool, Option<String>, HashMap<String, String>)> = Vec::new();

    for (dis, cmt, body) in blocks {
        let kv = parse_terse_kv(&body);
        if kv.contains_key("username") || kv.contains_key("actual-profile") || kv.contains_key("uptime-used") {
            user_blocks.push((dis, cmt, kv));
        } else if let Some(name) = kv.get("name").cloned().filter(|s| !s.is_empty()) {
            // Heuristic: RouterOS `profile` or `profile limitation` item
            let validity_sec = kv
                .get("validity")
                .map(|s| parse_ros_duration_sec(s))
                .unwrap_or(0);
            let uptime_limit_sec = kv
                .get("uptime-limit")
                .map(|s| parse_ros_duration_sec(s))
                .unwrap_or(0);
            let transfer_limit = kv
                .get("transfer-limit")
                .map(|s| parse_ros_bytes(s))
                .unwrap_or(0);
            let dl_limit = kv
                .get("download-limit")
                .map(|s| parse_ros_bytes(s))
                .unwrap_or(0);
            let ul_limit = kv
                .get("upload-limit")
                .map(|s| parse_ros_bytes(s))
                .unwrap_or(0);
            let quota_limit_bytes = if transfer_limit > 0 {
                transfer_limit
            } else {
                dl_limit.saturating_add(ul_limit)
            };
            let price = kv
                .get("price")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let shared_users = kv
                .get("override-shared-users")
                .or_else(|| kv.get("shared-users"))
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let mikrotik_group = kv
                .get("group-name")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| name.clone());

            profiles_map.insert(
                name.clone(),
                ImportedProfileSpec {
                    name,
                    mikrotik_group,
                    price,
                    validity_sec,
                    uptime_limit_sec,
                    quota_limit_bytes,
                    shared_users,
                },
            );
        }
    }

    let mut vouchers = Vec::new();
    let mut warnings = Vec::new();
    let mut missing_mac_or_exp = 0usize;

    for (dis_flag, cmt_inline, kv) in user_blocks {
        let Some(username) = kv
            .get("username")
            .or_else(|| kv.get("name"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let password = kv
            .get("password")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let profile_name = kv
            .get("actual-profile")
            .or_else(|| kv.get("profile"))
            .or_else(|| kv.get("group"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_profile)
            .to_string();

        profiles_map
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

        let uptime_used_sec = kv
            .get("uptime-used")
            .or_else(|| kv.get("total-uptime"))
            .map(|s| parse_ros_duration_sec(s))
            .unwrap_or(0);
        let bytes_in = kv
            .get("download-used")
            .or_else(|| kv.get("total-download"))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);
        let bytes_out = kv
            .get("upload-used")
            .or_else(|| kv.get("total-upload"))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);
        let disabled = dis_flag
            || kv
                .get("disabled")
                .map(|s| matches!(s.as_str(), "yes" | "true" | "1"))
                .unwrap_or(false);

        let locked_mac = kv
            .get("caller-id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
        let expires_at = kv
            .get("end-time")
            .or_else(|| kv.get("expires-at"))
            .and_then(|s| parse_ros_end_time_in_tz(s, tz_name));
        let comment = kv
            .get("comment")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(cmt_inline);

        if locked_mac.is_none() && expires_at.is_none() {
            missing_mac_or_exp += 1;
        }

        let status = infer_voucher_status(
            disabled,
            uptime_used_sec,
            bytes_in.saturating_add(bytes_out),
            expires_at,
            profiles_map.get(&profile_name),
            now,
        );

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

    if vouchers.is_empty() {
        bail!("لم يتم العثور على مستخدمين في مخرجات print detail");
    }
    if missing_mac_or_exp > 0 && missing_mac_or_exp == vouchers.len() {
        warnings.push("ملاحظة: الكروت المستوردة لا تحتوي على caller-id أو end-time محدد (كروت غير مربوطة بماك أو بدون تاريخ انتهاء ثابت).".to_string());
    }

    Ok(ParsedImportBundle {
        detected_format: "um6_detail".to_string(),
        profiles: profiles_map.into_values().collect(),
        vouchers,
        warnings,
    })
}

pub fn parse_csv_records(
    lines: &[&str],
    default_profile: &str,
    format_name: &str,
    now: i64,
) -> Result<ParsedImportBundle> {
    parse_csv_records_in_tz(lines, default_profile, format_name, now, "Asia/Aden")
}

pub fn parse_csv_records_in_tz(
    lines: &[&str],
    default_profile: &str,
    format_name: &str,
    now: i64,
    tz_name: &str,
) -> Result<ParsedImportBundle> {
    let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut filtered_lines: Vec<&str> = Vec::with_capacity(lines.len());

    // Optional metadata profile rows from chunked RouterOS v7 export: #PROFILE,name,validity,price,shared_users,uptime_limit,quota_limit
    for &line in lines {
        if let Some(meta) = line.strip_prefix("#PROFILE,") {
            let parts = parse_csv_line(meta);
            if let Some(pname) = parts.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                profiles_map.insert(
                    pname.to_string(),
                    ImportedProfileSpec {
                        name: pname.to_string(),
                        mikrotik_group: pname.to_string(),
                        validity_sec: parts.get(1).map(|s| parse_ros_duration_sec(s)).unwrap_or(0),
                        price: parts.get(2).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0),
                        shared_users: parts.get(3).and_then(|s| s.parse::<i64>().ok()).unwrap_or(1).max(1),
                        uptime_limit_sec: parts.get(4).map(|s| parse_ros_duration_sec(s)).unwrap_or(0),
                        quota_limit_bytes: parts.get(5).map(|s| parse_ros_bytes(s)).unwrap_or(0),
                    },
                );
            }
            continue;
        }
        if !line.starts_with('#') {
            filtered_lines.push(line);
        }
    }

    if filtered_lines.is_empty() {
        bail!("لا توجد أسطر بيانات صالحة داخل الملف");
    }

    let first_cols = parse_csv_line(filtered_lines[0]);
    let lower_cols: Vec<String> = first_cols
        .iter()
        .map(|s| s.to_ascii_lowercase().replace([' ', '-'], "_"))
        .collect();

    let has_header = lower_cols.iter().any(|c| {
        matches!(
            c.as_str(),
            "username" | "name" | "user" | "كود" | "الكرت" | "المستخدم"
        )
    });

    let (col_map, start_idx) = if has_header {
        let mut m = HashMap::new();
        for (i, c) in lower_cols.iter().enumerate() {
            m.insert(c.as_str(), i);
        }
        (m, 1usize)
    } else {
        let mut m = HashMap::new();
        m.insert("username", 0);
        m.insert("password", 1);
        m.insert("profile", 2);
        m.insert("uptime_used", 3);
        m.insert("download_used", 4);
        m.insert("upload_used", 5);
        m.insert("disabled", 6);
        m.insert("caller_id", 7);
        m.insert("end_time", 8);
        m.insert("comment", 9);
        (m, 0usize)
    };

    let idx_of = |keys: &[&str]| -> Option<usize> {
        keys.iter().find_map(|k| col_map.get(k).copied())
    };

    let u_idx = idx_of(&["username", "name", "user", "الكرت", "المستخدم", "كود"])
        .unwrap_or(0);
    let p_idx = idx_of(&["password", "pass", "pwd", "كلمة_المرور"]);
    let prof_idx = idx_of(&["profile", "actual_profile", "group", "الباقة"]);
    let up_idx = idx_of(&["uptime_used", "total_uptime", "uptime", "uptimeused"]);
    let dl_idx = idx_of(&["download_used", "total_download", "download", "downloadused", "bytes_in"]);
    let ul_idx = idx_of(&["upload_used", "total_upload", "upload", "uploadused", "bytes_out"]);
    let dis_idx = idx_of(&["disabled", "state", "status"]);
    let mac_idx = idx_of(&["caller_id", "mac", "calling_station_id", "locked_mac"]);
    let exp_idx = idx_of(&["end_time", "expires_at", "valid_until"]);
    let cmt_idx = idx_of(&["comment", "notes"]);

    let mut vouchers = Vec::new();
    let mut warnings = Vec::new();

    for (line_no, line) in filtered_lines.iter().enumerate().skip(start_idx) {
        let cols = parse_csv_line(line);
        let Some(raw_user) = cols.get(u_idx).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            continue;
        };
        // Skip repeated headers from concatenated multi-part chunk CSV exports
        if raw_user.eq_ignore_ascii_case("username") && has_header {
            continue;
        }

        let password = p_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let profile_name = prof_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_profile)
            .to_string();

        profiles_map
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

        let uptime_used_sec = up_idx
            .and_then(|i| cols.get(i))
            .map(|s| parse_ros_duration_sec(s))
            .unwrap_or(0);
        let bytes_in = dl_idx
            .and_then(|i| cols.get(i))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);
        let bytes_out = ul_idx
            .and_then(|i| cols.get(i))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);

        let disabled_raw = dis_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let disabled = matches!(
            disabled_raw.as_str(),
            "yes" | "true" | "1" | "disabled" | "invalid"
        );

        let locked_mac = mac_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");

        let expires_at = exp_idx
            .and_then(|i| cols.get(i))
            .and_then(|s| parse_ros_end_time_in_tz(s, tz_name));

        let comment = cmt_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let status = infer_voucher_status(
            disabled,
            uptime_used_sec,
            bytes_in.saturating_add(bytes_out),
            expires_at,
            profiles_map.get(&profile_name),
            now,
        );

        if raw_user.len() > 64 {
            warnings.push(format!("السطر {}: اسم المستخدم طويل جداً تم تخطيه", line_no + 1));
            continue;
        }

        vouchers.push(ImportedVoucherRecord {
            username: raw_user.to_string(),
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

    if vouchers.is_empty() {
        bail!("لم يتم العثور على أي كروت صالحة داخل الملف");
    }

    Ok(ParsedImportBundle {
        detected_format: format_name.to_string(),
        profiles: profiles_map.into_values().collect(),
        vouchers,
        warnings,
    })
}

fn parse_v6_terse_lines(
    lines: &[&str],
    default_profile: &str,
    now: i64,
    tz_name: &str,
) -> Result<ParsedImportBundle> {
    let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut vouchers = Vec::new();

    for line in lines {
        let (dis_flag, cmt_inline, body) = strip_item_prefix(line);
        let kv = parse_terse_kv(body);
        let Some(username) = kv
            .get("username")
            .or_else(|| kv.get("name"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let password = kv
            .get("password")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let profile_name = kv
            .get("actual-profile")
            .or_else(|| kv.get("profile"))
            .or_else(|| kv.get("group"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_profile)
            .to_string();

        profiles_map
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

        let uptime_used_sec = kv
            .get("uptime-used")
            .or_else(|| kv.get("total-uptime"))
            .map(|s| parse_ros_duration_sec(s))
            .unwrap_or(0);
        let bytes_in = kv
            .get("download-used")
            .or_else(|| kv.get("total-download"))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);
        let bytes_out = kv
            .get("upload-used")
            .or_else(|| kv.get("total-upload"))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);
        let disabled = dis_flag
            || kv
                .get("disabled")
                .map(|s| matches!(s.as_str(), "yes" | "true" | "1"))
                .unwrap_or(false)
            || line.contains(" X ");

        let locked_mac = kv
            .get("caller-id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
        let expires_at = kv
            .get("end-time")
            .or_else(|| kv.get("expires-at"))
            .and_then(|s| parse_ros_end_time_in_tz(s, tz_name));
        let comment = kv
            .get("comment")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(cmt_inline);

        let status = infer_voucher_status(
            disabled,
            uptime_used_sec,
            bytes_in.saturating_add(bytes_out),
            expires_at,
            profiles_map.get(&profile_name),
            now,
        );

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

    if vouchers.is_empty() {
        bail!("لم يتم العثور على مستخدمين في مخرجات Terse");
    }

    Ok(ParsedImportBundle {
        detected_format: "um6_terse".to_string(),
        profiles: profiles_map.into_values().collect(),
        vouchers,
        warnings: Vec::new(),
    })
}

/// Quote-aware RouterOS key=value tokenizer (correctly preserves spaces inside quoted strings like `end-time="dec/30/2026 23:59:59"`).
fn parse_terse_kv(line: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    while i < len {
        while i < len && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let k_start = i;
        while i < len && chars[i] != '=' && !chars[i].is_whitespace() {
            i += 1;
        }
        if i >= len || chars[i] != '=' {
            while i < len && !chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        let key: String = chars[k_start..i].iter().collect();
        i += 1; // skip '='
        let mut val = String::new();
        if i < len && chars[i] == '"' {
            i += 1;
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    val.push(chars[i + 1]);
                    i += 2;
                } else if chars[i] == '"' {
                    i += 1;
                    break;
                } else {
                    val.push(chars[i]);
                    i += 1;
                }
            }
        } else {
            while i < len && !chars[i].is_whitespace() {
                val.push(chars[i]);
                i += 1;
            }
        }
        map.insert(key.to_ascii_lowercase(), val);
    }
    map
}
