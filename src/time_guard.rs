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
    tz_name
        .parse::<Tz>()
        .unwrap_or(chrono_tz::Asia::Aden)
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

fn parse_hhmm_minutes(s: &str) -> Option<u32> {
    let t = NaiveTime::parse_from_str(s.trim(), "%H:%M").ok()?;
    Some(t.hour() * 60 + t.minute())
}

fn time_in_window(cur_min: u32, start_min: u32, end_min: u32) -> bool {
    if start_min <= end_min {
        cur_min >= start_min && cur_min <= end_min
    } else {
        // Overnight window (e.g., 22:00 to 06:00)
        cur_min >= start_min || cur_min <= end_min
    }
}

/// Evaluate optional `allowed_hours_json` against current local time in configured timezone.
pub fn is_allowed_now(allowed_hours_json: Option<&str>, now: i64, tz_name: &str) -> bool {
    let Some(raw) = allowed_hours_json.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(cfg) = serde_json::from_str::<AllowedHoursConfig>(raw) else {
        return true;
    };

    let tz = parse_tz(tz_name);
    let dt = Utc
        .timestamp_opt(now, 0)
        .single()
        .unwrap_or_else(Utc::now)
        .with_timezone(&tz);

    if !cfg.days.is_empty() && !cfg.days.iter().any(|d| weekday_matches(d, dt.weekday())) {
        return false;
    }

    let cur_min = dt.hour() * 60 + dt.minute();

    if !cfg.windows.is_empty() {
        return cfg.windows.iter().any(|w| {
            match (parse_hhmm_minutes(&w.start), parse_hhmm_minutes(&w.end)) {
                (Some(s), Some(e)) => time_in_window(cur_min, s, e),
                _ => true,
            }
        });
    }

    if let (Some(ref st), Some(ref en)) = (cfg.start, cfg.end) {
        if let (Some(s), Some(e)) = (parse_hhmm_minutes(st), parse_hhmm_minutes(en)) {
            return time_in_window(cur_min, s, e);
        }
    }

    true
}
