pub mod flexible;
pub mod ftp_pull;
pub mod um_v6;
pub mod um_v6_sqldb;
pub mod um_v7;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedProfileSpec {
    pub name: String,
    pub mikrotik_group: String,
    pub price: f64,
    pub validity_sec: i64,
    pub uptime_limit_sec: i64,
    pub quota_limit_bytes: i64,
    pub shared_users: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedVoucherRecord {
    pub username: String,
    pub password: Option<String>,
    pub profile_name: String,
    pub status: String,
    pub uptime_used_sec: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub locked_mac: Option<String>,
    pub expires_at: Option<i64>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportPreviewResponse {
    pub source: String,
    pub detected_format: String,
    pub total_found: usize,
    pub new_count: usize,
    pub duplicate_count: usize,
    #[serde(default)]
    pub retired_expired_count: usize,
    pub status_counts: ImportStatusCounts,
    pub profiles_to_create: Vec<ImportedProfileSpec>,
    pub existing_profiles_matched: Vec<String>,
    pub warnings: Vec<String>,
    pub sample_rows: Vec<ImportedVoucherRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportStatusCounts {
    pub unused: usize,
    pub active: usize,
    pub disabled: usize,
    pub expired_validity: usize,
    pub expired_uptime: usize,
    pub expired_quota: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportExecuteResponse {
    pub source: String,
    pub batch_id: Option<i64>,
    pub batch_code: Option<String>,
    pub profiles_created: usize,
    pub imported_count: usize,
    pub skipped_duplicates: usize,
    pub updated_count: usize,
    #[serde(default)]
    pub retired_expired_count: usize,
    pub warnings: Vec<String>,
}

/// Parse RouterOS duration strings like `1d02:30:00`, `3w2d 04:05:06`, `00:45:12`, `12h30m`, or raw seconds.
pub fn parse_ros_duration_sec(raw: &str) -> i64 {
    let s = raw.trim();
    if s.is_empty() || s == "none" || s == "unlimited" {
        return 0;
    }
    if let Ok(secs) = s.parse::<i64>() {
        return secs.max(0);
    }

    let mut total_sec: i64 = 0;
    let mut num_buf = String::new();

    // Handle leading weeks/days suffixes e.g. "3w2d 04:05:06" or "1d00:10:00"
    if let Some(colon_idx) = s.find(':') {
        let prefix_end = s[..colon_idx]
            .rfind(|c: char| c.is_ascii_alphabetic() || c.is_whitespace())
            .map(|i| i + 1)
            .unwrap_or(0);
        let prefix = &s[..prefix_end];
        let rest = s[prefix_end..].trim();
        for ch in prefix.chars() {
            if ch.is_ascii_digit() {
                num_buf.push(ch);
            } else if !num_buf.is_empty() {
                let n = num_buf.parse::<i64>().unwrap_or(0);
                num_buf.clear();
                match ch {
                    'w' | 'W' => total_sec += n * 7 * 86400,
                    'd' | 'D' => total_sec += n * 86400,
                    'h' | 'H' => total_sec += n * 3600,
                    'm' | 'M' => total_sec += n * 60,
                    's' | 'S' => total_sec += n,
                    _ => {}
                }
            }
        }
        num_buf.clear();

        let time_parts: Vec<&str> = rest.split(':').collect();
        if time_parts.len() == 3 {
            let h = time_parts[0].trim().parse::<i64>().unwrap_or(0);
            let m = time_parts[1].trim().parse::<i64>().unwrap_or(0);
            let sec_str = time_parts[2]
                .split('.')
                .next()
                .unwrap_or("0")
                .trim();
            let sec = sec_str.parse::<i64>().unwrap_or(0);
            total_sec += h * 3600 + m * 60 + sec;
            return total_sec.max(0);
        }
    }

    // Pure unit string e.g. "2w3d12h30m"
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else if !num_buf.is_empty() {
            let n = num_buf.parse::<i64>().unwrap_or(0);
            num_buf.clear();
            match ch {
                'w' | 'W' => total_sec += n * 7 * 86400,
                'd' | 'D' => total_sec += n * 86400,
                'h' | 'H' => total_sec += n * 3600,
                'm' | 'M' => total_sec += n * 60,
                's' | 'S' => total_sec += n,
                _ => {}
            }
        }
    }
    total_sec.max(0)
}

/// Parse byte counts with optional RouterOS suffixes (`500M`, `2G`, `1024KiB`, `1048576`).
pub fn parse_ros_bytes(raw: &str) -> i64 {
    let s = raw.trim();
    if s.is_empty() || s == "none" || s == "unlimited" {
        return 0;
    }
    if let Ok(v) = s.parse::<i64>() {
        return v.max(0);
    }
    let split_pos = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split_pos].trim().parse().unwrap_or(0.0);
    let unit = s[split_pos..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (num * mult).max(0.0).min(i64::MAX as f64) as i64
}

/// Parse a CSV line handling quoted fields with escaped double-quotes.
pub fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' || c == ';' {
            fields.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

/// Derive final voucher status based on imported disabled flag, expiry timestamp, usage counters, and profile limits.
pub fn infer_voucher_status(
    disabled: bool,
    uptime_used: i64,
    bytes_used: i64,
    expires_at: Option<i64>,
    profile: Option<&ImportedProfileSpec>,
    now: i64,
) -> String {
    if disabled {
        return "disabled".to_string();
    }
    if let Some(exp) = expires_at {
        if exp > 0 && now >= exp {
            return "expired_validity".to_string();
        }
    }
    if let Some(p) = profile {
        if p.uptime_limit_sec > 0 && uptime_used >= p.uptime_limit_sec {
            return "expired_uptime".to_string();
        }
        if p.quota_limit_bytes > 0 && bytes_used >= p.quota_limit_bytes {
            return "expired_quota".to_string();
        }
    }
    if uptime_used > 0 || bytes_used > 0 || expires_at.is_some() {
        "active".to_string()
    } else {
        "unused".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_routeros_649_bytes_and_durations() {
        assert_eq!(parse_ros_bytes("350MiB"), 350 * 1024 * 1024);
        assert_eq!(parse_ros_bytes("800MiB"), 800 * 1024 * 1024);
        assert_eq!(parse_ros_bytes("2GiB"), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_ros_bytes("367001600"), 367_001_600);

        assert_eq!(parse_ros_duration_sec("3h"), 3 * 3600);
        assert_eq!(parse_ros_duration_sec("3d"), 3 * 86400);
        assert_eq!(parse_ros_duration_sec("1w2d"), 9 * 86400);
        assert_eq!(parse_ros_duration_sec("2w6d"), 20 * 86400);
        assert_eq!(parse_ros_duration_sec("4w2d"), 30 * 86400);
    }
}
