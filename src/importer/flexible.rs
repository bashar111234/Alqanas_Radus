use crate::importer::um_v6::ParsedImportBundle;
use crate::importer::{
    infer_voucher_status, parse_ros_bytes, parse_ros_duration_sec, ImportedProfileSpec,
    ImportedVoucherRecord,
};
use anyhow::{bail, Context, Result};
use calamine::{open_workbook_auto_from_rs, Data, Reader};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Cursor;

#[derive(Debug, Clone, Serialize)]
pub struct FlexibleFileInspect {
    pub detected_format: String,
    pub sheet_names: Vec<String>,
    pub total_rows: usize,
    pub max_columns: usize,
    pub has_header_guess: bool,
    pub headers: Vec<String>,
    pub preview_rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FlexibleMappingSpec {
    pub has_header: bool,
    pub sheet_name: Option<String>,
    pub delimiter: Option<String>,
    pub username_col: usize,
    pub password_col: Option<usize>,
    pub profile_col: Option<usize>,
    pub uptime_used_col: Option<usize>,
    pub download_col: Option<usize>,
    pub upload_col: Option<usize>,
    pub status_col: Option<usize>,
    pub mac_col: Option<usize>,
    pub comment_col: Option<usize>,
}

fn format_excel_cell(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(s) => s.trim().to_string(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.is_finite() && (f.fract().abs() < 1e-9) {
                format!("{}", *f as i64)
            } else {
                f.to_string()
            }
        }
        Data::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Data::DateTime(dt) => dt.to_string(),
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.trim().to_string(),
        Data::Error(_) => String::new(),
    }
}

fn is_spreadsheet_bytes(bytes: &[u8], filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".xlsx")
        || lower.ends_with(".xlsm")
        || lower.ends_with(".xls")
        || lower.ends_with(".ods")
    {
        return true;
    }
    // ZIP (XLSX/ODS) or OLE2 (XLS) magic headers
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0])
}

fn parse_delimited_row(line: &str, delim: char) -> Vec<String> {
    if delim == ' ' {
        return line.split_whitespace().map(|s| s.trim_matches('"').to_string()).collect();
    }
    let mut out = Vec::new();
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
        } else if c == delim {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn detect_text_delimiter(lines: &[&str], override_delim: Option<&str>) -> char {
    if let Some(d) = override_delim.map(str::trim).filter(|s| !s.is_empty()) {
        if d == "tab" || d == "\\t" || d == "\t" {
            return '\t';
        }
        if d == "space" || d == "ws" {
            return ' ';
        }
        if let Some(ch) = d.chars().next() {
            return ch;
        }
    }
    let sample: Vec<&str> = lines.iter().take(10).copied().collect();
    for cand in ['\t', ';', ',', '|'] {
        let count_first = sample.first().map(|l| l.matches(cand).count()).unwrap_or(0);
        if count_first > 0 {
            return cand;
        }
    }
    if sample.iter().any(|l| l.split_whitespace().count() > 1) {
        ' '
    } else {
        ','
    }
}

fn extract_rows(
    bytes: &[u8],
    filename: &str,
    sheet_name: Option<&str>,
    delimiter: Option<&str>,
) -> Result<(String, Vec<String>, Vec<Vec<String>>)> {
    if is_spreadsheet_bytes(bytes, filename) {
        let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes.to_vec()))
            .context("تعذر قراءة ملف Excel/Calc؛ تأكد أن الملف بصيغة xlsx/xls/ods سليمة")?;
        let sheet_names = wb.sheet_names();
        if sheet_names.is_empty() {
            bail!("ملف Excel لا يحتوي على أي أوراق عمل");
        }
        let target_sheet = sheet_name
            .and_then(|s| sheet_names.iter().find(|n| n == &s).cloned())
            .unwrap_or_else(|| sheet_names[0].clone());
        let range = wb
            .worksheet_range(&target_sheet)
            .context("تعذر فتح ورقة العمل المحددة")?;

        let mut rows = Vec::new();
        for r in range.rows() {
            let vals: Vec<String> = r.iter().map(format_excel_cell).collect();
            if vals.iter().any(|v| !v.is_empty()) {
                rows.push(vals);
            }
        }
        return Ok(("excel".to_string(), sheet_names, rows));
    }

    let text = String::from_utf8_lossy(bytes);
    let clean = text.trim_start_matches('\u{feff}');
    let lines: Vec<&str> = clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        bail!("الملف النصي/CSV فارغ ولا يحتوي على بيانات");
    }
    let delim = detect_text_delimiter(&lines, delimiter);
    let fmt = match delim {
        '\t' => "tsv",
        ';' => "csv_semicolon",
        ',' => "csv",
        ' ' => "txt_delimited",
        _ => "txt",
    };
    let rows: Vec<Vec<String>> = lines
        .into_iter()
        .map(|l| parse_delimited_row(l, delim))
        .filter(|r| r.iter().any(|c| !c.is_empty()))
        .collect();
    Ok((fmt.to_string(), Vec::new(), rows))
}

fn looks_like_header(row: &[String]) -> bool {
    row.iter().any(|cell| {
        let low = cell.trim().to_ascii_lowercase();
        matches!(
            low.as_str(),
            "username"
                | "user"
                | "name"
                | "code"
                | "card"
                | "password"
                | "pass"
                | "profile"
                | "group"
                | "الكرت"
                | "اسم المستخدم"
                | "المستخدم"
                | "كلمة المرور"
                | "الباقة"
                | "الكود"
        )
    })
}

pub fn inspect_flexible_file(
    bytes: &[u8],
    filename: &str,
    sheet_name: Option<&str>,
    delimiter: Option<&str>,
) -> Result<FlexibleFileInspect> {
    let (detected_format, sheet_names, rows) =
        extract_rows(bytes, filename, sheet_name, delimiter)?;
    if rows.is_empty() {
        bail!("لم يتم العثور على أي صفوف بيانات في الملف");
    }

    let max_columns = rows.iter().map(|r| r.len()).max().unwrap_or(1).max(1);
    let has_header_guess = looks_like_header(&rows[0]);
    let headers = if has_header_guess {
        (0..max_columns)
            .map(|i| {
                rows[0]
                    .get(i)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("عمود {}", i + 1))
            })
            .collect()
    } else {
        (0..max_columns).map(|i| format!("عمود {}", i + 1)).collect()
    };

    let preview_start = if has_header_guess { 1 } else { 0 };
    let preview_rows = rows.iter().skip(preview_start).take(12).cloned().collect();

    Ok(FlexibleFileInspect {
        detected_format,
        sheet_names,
        total_rows: rows.len().saturating_sub(preview_start),
        max_columns,
        has_header_guess,
        headers,
        preview_rows,
    })
}

pub fn parse_flexible_with_mapping(
    bytes: &[u8],
    filename: &str,
    mapping: &FlexibleMappingSpec,
    default_profile: &str,
    now: i64,
) -> Result<ParsedImportBundle> {
    let (detected_format, _sheets, rows) = extract_rows(
        bytes,
        filename,
        mapping.sheet_name.as_deref(),
        mapping.delimiter.as_deref(),
    )?;

    let start = if mapping.has_header { 1 } else { 0 };
    let mut profiles_map: HashMap<String, ImportedProfileSpec> = HashMap::new();
    let mut vouchers = Vec::new();
    let mut warnings = Vec::new();

    for (idx, cols) in rows.into_iter().enumerate().skip(start) {
        let Some(username) = cols
            .get(mapping.username_col)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        if username.len() > 64 {
            warnings.push(format!("صف {}: اسم مستخدم أطول من 64 حرف تم تخطيه", idx + 1));
            continue;
        }

        let password = mapping
            .password_col
            .and_then(|c| cols.get(c))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let profile_name = mapping
            .profile_col
            .and_then(|c| cols.get(c))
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

        let uptime_used_sec = mapping
            .uptime_used_col
            .and_then(|c| cols.get(c))
            .map(|s| parse_ros_duration_sec(s))
            .unwrap_or(0);
        let bytes_in = mapping
            .download_col
            .and_then(|c| cols.get(c))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);
        let bytes_out = mapping
            .upload_col
            .and_then(|c| cols.get(c))
            .map(|s| parse_ros_bytes(s))
            .unwrap_or(0);

        let disabled = mapping
            .status_col
            .and_then(|c| cols.get(c))
            .map(|s| {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "yes" | "true" | "1" | "disabled" | "invalid" | "موقوف" | "معطل"
                )
            })
            .unwrap_or(false);

        let locked_mac = mapping
            .mac_col
            .and_then(|c| cols.get(c))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");

        let comment = mapping
            .comment_col
            .and_then(|c| cols.get(c))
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
            username,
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
        bail!("لم يُعثر على كروت صالحة في العمود المختار");
    }

    Ok(ParsedImportBundle {
        detected_format: format!("flexible_{detected_format}"),
        profiles: profiles_map.into_values().collect(),
        vouchers,
        warnings,
    })
}
