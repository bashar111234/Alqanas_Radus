use chrono::{Datelike, NaiveTime, TimeZone, Timelike, Utc, Weekday};
use chrono_tz::Tz;
use serde::Deserialize;

/// Minimum epoch timestamp considered valid (2025-01-01 00:00:00 UTC).
/// Guards against 1970/boot clocks on embedded OpenWrt before NTP sync.
pub const MIN_VALID_TIMESTAMP: i64 = 1_735_689_600;

/// Check whether system clock is sane relative to build floor and `last_known_time`.
pub fn is_time_sane(now: i64, last_known_time: i64, guard_enabled: bool) -> bool {
    if !guard_enabled {
        return true;
    }
    if now < MIN_VALID_TIMESTAMP {
        return false;
    }
    if last_known_time > MIN_VALID_TIMESTAMP && now + 300 < last_known_time {
        return false;
    }
    true
}

pub fn parse_tz(tz_name: &str) -> Tz {
    tz_name.parse::<Tz>().unwrap_or(chrono_tz::Asia::Aden)
}

/// Format `YYYY-MM-DD` in the configured timezone.
pub fn date_str_in_tz(ts: i64, tz_name: &str) -> String {
    let tz = parse_tz(tz_name);
    let dt = Utc
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&tz);
    dt.format("%Y-%m-%d").to_string()
}

/// Format `HH:MM` (24h) in the configured timezone.
pub fn hm_str_in_tz(ts: i64, tz_name: &str) -> String {
    let tz = parse_tz(tz_name);
    let dt = Utc
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&tz);
    dt.format("%H:%M").to_string()
}

#[derive(Debug, Deserialize)]
struct AllowedWindow {
    start: String,
    end: String,
}

#[derive(Debug, Deserialize)]
struct AllowedHoursConfig {
    #[serde(default)]
    days: Vec<serde_json::Value>,
    start: Option<String>,
    end: Option<String>,
    #[serde(default)]
    windows: Vec<AllowedWindow>,
}

fn weekday_matches(val: &serde_json::Value, wd: Weekday) -> bool {
    let day_num_sun0 = wd.num_days_from_sunday() as i64; // Sun=0..Sat=6
    if let Some(n) = val.as_i64() {
        return n == day_num_sun0;
    }
    if let Some(s) = val.as_str() {
        let lower = s.trim().to_lowercase();
        let expected = match wd {
            Weekday::Sun => "sun",
            Weekday::Mon => "mon",
            Weekday::Tue => "tue",
            Weekday::Wed => "wed",
            Weekday::Thu => "thu",
            Weekday::Fri => "fri",
            Weekday::Sat => "sat",
        };
        return lower.starts_with(expected);
    }
    false
}

fn parse_hhmm_seconds(s: &str) -> Option<(u32, bool)> {
    let trimmed = s.trim();
    if trimmed == "24:00" {
        return Some((86_400, true));
    }
    let t = NaiveTime::parse_from_str(trimmed, "%H:%M").ok()?;
    let secs = t.hour() * 3600 + t.minute() * 60;
    let is_end_of_day = t.hour() == 23 && t.minute() == 59;
    Some((secs, is_end_of_day))
}

fn window_remaining_sec(cur_sec: u32, start_str: &str, end_str: &str) -> Option<i64> {
    let (start_sec, _) = parse_hhmm_seconds(start_str)?;
    let (raw_end_sec, is_2359) = parse_hhmm_seconds(end_str)?;
    let end_sec = if is_2359 { 86_400 } else { raw_end_sec };

    if start_sec == end_sec {
        return Some((86_400 - cur_sec) as i64);
    }

    if start_sec < end_sec {
        if cur_sec >= start_sec && cur_sec < end_sec {
            Some((end_sec - cur_sec) as i64)
        } else {
            None
        }
    } else {
        // Overnight window (e.g. 22:00 -> 06:00) in local timezone
        if cur_sec >= start_sec {
            Some(((86_400 - cur_sec) + end_sec) as i64)
        } else if cur_sec < end_sec {
            Some((end_sec - cur_sec) as i64)
        } else {
            None
        }
    }
}

/// Evaluate optional `allowed_hours_json` against current local time in configured `tz_name` (e.g., `Asia/Aden`).
pub fn is_allowed_now(allowed_hours_json: Option<&str>, now: i64, tz_name: &str) -> bool {
    let Some(raw) = allowed_hours_json.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if serde_json::from_str::<AllowedHoursConfig>(raw).is_err() {
        return true;
    }
    remaining_window_sec(allowed_hours_json, true, now, tz_name)
        .map(|rem| rem > 0)
        .unwrap_or(true)
}

/// Return remaining seconds in the current active Time Window in the configured local `timezone`,
/// `Some(0)` if currently outside the allowed days/hours, or `None` if no time window restriction applies.
pub fn remaining_window_sec(
    allowed_hours_json: Option<&str>,
    time_window_enabled: bool,
    now: i64,
    tz_name: &str,
) -> Option<i64> {
    if !time_window_enabled {
        return None;
    }
    let raw = allowed_hours_json.map(str::trim).filter(|s| !s.is_empty())?;
    let cfg = serde_json::from_str::<AllowedHoursConfig>(raw).ok()?;

    let tz = parse_tz(tz_name);
    let dt = Utc
        .timestamp_opt(now, 0)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&tz);

    if !cfg.days.is_empty() && !cfg.days.iter().any(|d| weekday_matches(d, dt.weekday())) {
        return Some(0);
    }

    let cur_sec = dt.hour() * 3600 + dt.minute() * 60 + dt.second();

    if !cfg.windows.is_empty() {
        let mut best_rem: Option<i64> = None;
        for w in &cfg.windows {
            if let Some(rem) = window_remaining_sec(cur_sec, &w.start, &w.end) {
                best_rem = Some(best_rem.map(|b| b.max(rem)).unwrap_or(rem));
            }
        }
        return Some(best_rem.unwrap_or(0));
    }

    if let (Some(ref st), Some(ref en)) = (cfg.start, cfg.end) {
        if parse_hhmm_seconds(st).is_some() && parse_hhmm_seconds(en).is_some() {
            return Some(window_remaining_sec(cur_sec, st, en).unwrap_or(0));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_window_uses_local_timezone_not_utc() {
        // 2026-12-30 07:00:00 UTC == 10:00:00 Asia/Aden (UTC+3), Wednesday
        let ts_10am_aden = chrono::DateTime::parse_from_rfc3339("2026-12-30T07:00:00Z")
            .unwrap()
            .timestamp();
        let cfg = r#"{"days":["wed"],"start":"09:00","end":"12:00"}"#;
        let rem = remaining_window_sec(Some(cfg), true, ts_10am_aden, "Asia/Aden").unwrap();
        assert_eq!(rem, 7200);

        // In UTC it's 07:00 which is outside 09:00..12:00!
        let rem_utc = remaining_window_sec(Some(cfg), true, ts_10am_aden, "UTC").unwrap();
        assert_eq!(rem_utc, 0);
    }
}
