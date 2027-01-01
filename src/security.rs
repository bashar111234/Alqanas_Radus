use anyhow::{bail, Context, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

/// Clear characters excluding visually confusing glyphs (0, O, o, 1, I, l).
const CLEAR_ALNUM_UPPER: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS_ONLY: &[u8] = b"0123456789";
const CLEAR_ALNUM_LOWER: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
const CLEAR_ALNUM_MIXED: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeCharset {
    UpperAlnum,
    LowerAlnum,
    MixedAlnum,
    Digits,
}

impl CodeCharset {
    pub fn from_str(s: &str) -> Self {
        match s {
            "digits" | "numeric" => Self::Digits,
            "lower" | "lower_alnum" => Self::LowerAlnum,
            "mixed" | "mixed_alnum" => Self::MixedAlnum,
            _ => Self::UpperAlnum,
        }
    }

    fn alphabet(&self) -> &'static [u8] {
        match self {
            Self::UpperAlnum => CLEAR_ALNUM_UPPER,
            Self::LowerAlnum => CLEAR_ALNUM_LOWER,
            Self::MixedAlnum => CLEAR_ALNUM_MIXED,
            Self::Digits => DIGITS_ONLY,
        }
    }
}

/// Generate a random voucher code using the chosen unambiguous alphabet.
pub fn generate_code(len: usize, charset: CodeCharset) -> String {
    let mut rng = rand::thread_rng();
    let alphabet = charset.alphabet();
    let target_len = len.clamp(4, 32);
    let mut out = String::with_capacity(target_len);
    for _ in 0..target_len {
        let idx = rng.gen_range(0..alphabet.len());
        out.push(alphabet[idx] as char);
    }
    out
}

/// Hash an admin/reseller password with Argon2id.
pub fn hash_password(plain: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("Argon2 hash failed: {e}"))?;
    Ok(hash.to_string())
}

/// Verify an admin/reseller password against an Argon2id hash.
pub fn verify_password(plain: &str, hash_str: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash_str) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

/// Constant-time byte comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        bail!("Odd hex string length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => bail!("Invalid hex character"),
    }
}

/// Load or generate a persistent 32-byte HMAC secret for admin session cookies.
pub fn load_or_create_session_secret(data_dir: &Path, override_secret: Option<&str>) -> Result<[u8; 32]> {
    if let Some(sec) = override_secret {
        if !sec.trim().is_empty() {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(b"qanas-session-key-derive")
                .expect("HMAC accepts any key size");
            mac.update(sec.as_bytes());
            let bytes = mac.finalize().into_bytes();
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }

    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("Failed to create data_dir {}", data_dir.display()))?;
    let secret_path = data_dir.join(".session_secret");
    if secret_path.exists() {
        let raw = std::fs::read_to_string(&secret_path)?;
        if let Ok(decoded) = hex_decode(raw.trim()) {
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(key);
            }
        }
    }

    let mut key = [0u8; 32];
    rand::thread_rng().fill(&mut key);
    let encoded = hex_encode(&key);
    std::fs::write(&secret_path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

#[derive(Debug, Clone)]
pub struct SessionClaims {
    pub admin_id: i64,
    pub username: String,
    pub role: String,
    pub reseller_id: Option<i64>,
    pub exp: i64,
}

/// Check if a role string is permitted within an allowed roles slice.
/// Treats `"owner"` and `"admin"` as synonymous full administrators, and allows
/// `"technician"` when `"operator"` is listed for backwards compatibility.
pub fn role_allowed(role: &str, allowed: &[&str]) -> bool {
    let norm = match role {
        "admin" => "owner",
        other => other,
    };
    if norm == "owner" {
        return allowed
            .iter()
            .any(|&r| matches!(r, "owner" | "admin" | "operator" | "technician" | "accountant"));
    }
    allowed.iter().any(|&a| {
        let a_norm = match a {
            "admin" => "owner",
            other => other,
        };
        if a_norm == "operator" {
            matches!(norm, "operator" | "technician")
        } else {
            a_norm == norm
        }
    })
}

/// Sign an admin session token (`payload_hex.sig_hex`) valid for `ttl_sec`.
pub fn sign_session_token(
    secret: &[u8; 32],
    admin_id: i64,
    username: &str,
    role: &str,
    reseller_id: Option<i64>,
    now: i64,
    ttl_sec: i64,
) -> String {
    let exp = now + ttl_sec;
    let res_val = reseller_id.unwrap_or(0);
    let payload = format!("{admin_id}|{username}|{role}|{exp}|{res_val}");
    let payload_hex = hex_encode(payload.as_bytes());
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(payload_hex.as_bytes());
    let sig_hex = hex_encode(&mac.finalize().into_bytes());
    format!("{payload_hex}.{sig_hex}")
}

/// Verify a session token signature and expiration.
pub fn verify_session_token(secret: &[u8; 32], token: &str, now: i64) -> Option<SessionClaims> {
    let (payload_hex, sig_hex) = token.split_once('.')?;
    let sig_bytes = hex_decode(sig_hex).ok()?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(payload_hex.as_bytes());
    let expected = mac.finalize().into_bytes();
    if !constant_time_eq(&sig_bytes, &expected) {
        return None;
    }

    let payload_bytes = hex_decode(payload_hex).ok()?;
    let payload = String::from_utf8(payload_bytes).ok()?;
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return None;
    }
    let admin_id = parts[0].parse::<i64>().ok()?;
    let username = parts[1].to_string();
    let role = parts[2].to_string();
    let exp = parts[3].parse::<i64>().ok()?;
    let reseller_id = if parts.len() == 5 {
        let v = parts[4].parse::<i64>().ok()?;
        if v > 0 { Some(v) } else { None }
    } else {
        None
    };
    if now >= exp {
        return None;
    }
    Some(SessionClaims {
        admin_id,
        username,
        role,
        reseller_id,
        exp,
    })
}
