use crate::importer::{
    infer_voucher_status, parse_csv_line, parse_ros_bytes, parse_ros_duration_sec,
    ImportedProfileSpec, ImportedVoucherRecord,
};
use anyhow::{bail, Result};
use std::collections::HashMap;

pub struct ParsedImportBundle {
    pub detected_format: String,
    pub profiles: Vec<ImportedProfileSpec>,
    pub vouchers: Vec<ImportedVoucherRecord>,
    pub warnings: Vec<String>,
}

/// Ready-to-run RouterOS v6 Terminal script exporting users, passwords, profiles, and live counters to CSV.
pub const ROUTEROS_V6_EXPORT_SCRIPT: &str = r#"{
  :local fileName "um6_export.csv";
  /file print file=$fileName;
  :delay 300ms;
  :local out "username,password,profile,uptime_used,download_used,upload_used,disabled,caller_id,comment\r\n";
  :foreach u in=[/tool user-manager user find] do={
    :local name [/tool user-manager user get $u username];
    :local pass [/tool user-manager user get $u password];
    :local prof [/tool user-manager user get $u actual-profile];
    :local up [/tool user-manager user get $u uptime-used];
    :local dl [/tool user-manager user get $u download-used];
    :local ul [/tool user-manager user get $u upload-used];
    :local dis [/tool user-manager user get $u disabled];
    :local mac [/tool user-manager user get $u caller-id];
    :local cmt [/tool user-manager user get $u comment];
    :set out ($out . "\"$name\",\"$pass\",\"$prof\",\"$up\",\"$dl\",\"$ul\",\"$dis\",\"$mac\",\"$cmt\"\r\n");
  }
  /file set [find name=$fileName] contents=$out;
  :put ("Exported um6_export.csv successfully");
}"#;

/// Parse RouterOS v6 User Manager CSV or key=value terse export into normalized records.
pub fn parse_um_v6_text(input: &str, default_profile: &str, now: i64) -> Result<ParsedImportBundle> {
    let text = input.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        bail!("المحتوى فارغ؛ الصق ملف CSV أو مخرجات التصدير أولاً");
    }

    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        bail!("لم يتم العثور على أسطر بيانات صالحة");
    }

    // Detect RouterOS `/tool user-manager user print terse` key=value lines vs CSV
    let first = lines[0];
    if first.contains("username=") || first.contains("name=") {
        return parse_v6_terse_lines(&lines, default_profile, now);
    }

    parse_csv_records(&lines, default_profile, "um6_csv", now)
}

pub fn parse_csv_records(
    lines: &[&str],
    default_profile: &str,
    format_name: &str,
    now: i64,
) -> Result<ParsedImportBundle> {
    let first_cols = parse_csv_line(lines[0]);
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
        m.insert("comment", 8);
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

    let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut vouchers = Vec::new();
    let mut warnings = Vec::new();

    for (line_no, line) in lines.iter().enumerate().skip(start_idx) {
        let cols = parse_csv_line(line);
        let Some(raw_user) = cols.get(u_idx).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            continue;
        };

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
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&v| v > 0);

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
) -> Result<ParsedImportBundle> {
    let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut vouchers = Vec::new();

    for line in lines {
        let kv = parse_terse_kv(line);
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
        let disabled = kv
            .get("disabled")
            .map(|s| matches!(s.as_str(), "yes" | "true" | "1"))
            .unwrap_or(false)
            || line.contains(" X ");

        let locked_mac = kv
            .get("caller-id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let comment = kv
            .get("comment")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let status = infer_voucher_status(
            disabled,
            uptime_used_sec,
            bytes_in.saturating_add(bytes_out),
            None,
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
            expires_at: None,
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

fn parse_terse_kv(line: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for token in line.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            map.insert(k.to_ascii_lowercase(), v.trim_matches('"').to_string());
        }
    }
    map
}
