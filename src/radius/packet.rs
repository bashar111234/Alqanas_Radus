use crate::security::constant_time_eq;
use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use std::net::Ipv4Addr;

type HmacMd5 = Hmac<Md5>;

pub const CODE_ACCESS_REQUEST: u8 = 1;
pub const CODE_ACCESS_ACCEPT: u8 = 2;
pub const CODE_ACCESS_REJECT: u8 = 3;
pub const CODE_ACCOUNTING_REQUEST: u8 = 4;
pub const CODE_ACCOUNTING_RESPONSE: u8 = 5;
pub const CODE_DISCONNECT_REQUEST: u8 = 40;
pub const CODE_DISCONNECT_ACK: u8 = 41;
pub const CODE_DISCONNECT_NAK: u8 = 42;
pub const CODE_COA_REQUEST: u8 = 43;
pub const CODE_COA_ACK: u8 = 44;
pub const CODE_COA_NAK: u8 = 45;

pub const ATTR_USER_NAME: u8 = 1;
pub const ATTR_USER_PASSWORD: u8 = 2;
pub const ATTR_CHAP_PASSWORD: u8 = 3;
pub const ATTR_NAS_IP_ADDRESS: u8 = 4;
pub const ATTR_NAS_PORT: u8 = 5;
pub const ATTR_FRAMED_IP_ADDRESS: u8 = 8;
pub const ATTR_REPLY_MESSAGE: u8 = 18;
pub const ATTR_VENDOR_SPECIFIC: u8 = 26;
pub const ATTR_SESSION_TIMEOUT: u8 = 27;
pub const ATTR_CALLED_STATION_ID: u8 = 30;
pub const ATTR_CALLING_STATION_ID: u8 = 31;
pub const ATTR_NAS_IDENTIFIER: u8 = 32;
pub const ATTR_ACCT_STATUS_TYPE: u8 = 40;
pub const ATTR_ACCT_INPUT_OCTETS: u8 = 42;
pub const ATTR_ACCT_OUTPUT_OCTETS: u8 = 43;
pub const ATTR_ACCT_SESSION_ID: u8 = 44;
pub const ATTR_ACCT_SESSION_TIME: u8 = 46;
pub const ATTR_ACCT_TERMINATE_CAUSE: u8 = 49;
pub const ATTR_ACCT_INPUT_GIGAWORDS: u8 = 52;
pub const ATTR_ACCT_OUTPUT_GIGAWORDS: u8 = 53;
pub const ATTR_CHAP_CHALLENGE: u8 = 60;
pub const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;
pub const ATTR_ACCT_INTERIM_INTERVAL: u8 = 85;
pub const ATTR_NAS_PORT_ID: u8 = 87;
pub const ATTR_FRAMED_POOL: u8 = 88;

pub const VENDOR_MIKROTIK: u32 = 14988;
pub const MIKROTIK_RECV_LIMIT: u8 = 1;
pub const MIKROTIK_XMIT_LIMIT: u8 = 2;
pub const MIKROTIK_GROUP: u8 = 3;
pub const MIKROTIK_RATE_LIMIT: u8 = 8;
pub const MIKROTIK_RECV_LIMIT_GIGAWORDS: u8 = 14;
pub const MIKROTIK_XMIT_LIMIT_GIGAWORDS: u8 = 15;
pub const MIKROTIK_TOTAL_LIMIT: u8 = 17;
pub const MIKROTIK_TOTAL_LIMIT_GIGAWORDS: u8 = 18;
pub const MIKROTIK_ADDRESS_LIST: u8 = 19;

pub const ACCT_STATUS_START: u32 = 1;
pub const ACCT_STATUS_STOP: u32 = 2;
pub const ACCT_STATUS_INTERIM_UPDATE: u32 = 3;
pub const ACCT_STATUS_ACCOUNTING_ON: u32 = 7;
pub const ACCT_STATUS_ACCOUNTING_OFF: u32 = 8;

#[derive(Debug, Clone)]
pub struct RadiusAttr {
    pub attr_type: u8,
    pub value: Vec<u8>,
}

impl RadiusAttr {
    pub fn string(attr_type: u8, s: &str) -> Self {
        Self {
            attr_type,
            value: s.as_bytes().to_vec(),
        }
    }

    pub fn u32_val(attr_type: u8, val: u32) -> Self {
        Self {
            attr_type,
            value: val.to_be_bytes().to_vec(),
        }
    }

    pub fn ipv4(attr_type: u8, ip: Ipv4Addr) -> Self {
        Self {
            attr_type,
            value: ip.octets().to_vec(),
        }
    }

    pub fn vsa_bytes(vendor_id: u32, vtype: u8, data: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(6 + data.len());
        buf.extend_from_slice(&vendor_id.to_be_bytes());
        buf.push(vtype);
        buf.push((2 + data.len()) as u8);
        buf.extend_from_slice(data);
        Self {
            attr_type: ATTR_VENDOR_SPECIFIC,
            value: buf,
        }
    }

    pub fn vsa_string(vendor_id: u32, vtype: u8, s: &str) -> Self {
        Self::vsa_bytes(vendor_id, vtype, s.as_bytes())
    }

    pub fn vsa_u32(vendor_id: u32, vtype: u8, val: u32) -> Self {
        Self::vsa_bytes(vendor_id, vtype, &val.to_be_bytes())
    }
}

#[derive(Debug, Clone)]
pub struct RadiusPacket {
    pub code: u8,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub attrs: Vec<RadiusAttr>,
    pub msg_auth_offset: Option<usize>,
    pub raw_len: usize,
}

impl RadiusPacket {
    /// Parse a RADIUS packet from wire bytes, recording any `Message-Authenticator` offset.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 20 {
            bail!("RADIUS packet too short: {} bytes", raw.len());
        }
        let code = raw[0];
        let identifier = raw[1];
        let length = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if length < 20 || length > raw.len() || length > 4096 {
            bail!("Invalid RADIUS packet length: {length} (buffer {})", raw.len());
        }
        let mut authenticator = [0u8; 16];
        authenticator.copy_from_slice(&raw[4..20]);

        let mut attrs = Vec::new();
        let mut msg_auth_offset: Option<usize> = None;
        let mut pos = 20usize;
        while pos < length {
            if pos + 2 > length {
                bail!("Truncated attribute header at offset {pos}");
            }
            let attr_type = raw[pos];
            let attr_len = raw[pos + 1] as usize;
            if attr_len < 2 || pos + attr_len > length {
                bail!("Invalid attribute length {attr_len} at offset {pos}");
            }
            let val_start = pos + 2;
            let val_end = pos + attr_len;
            if attr_type == ATTR_MESSAGE_AUTHENTICATOR {
                if attr_len != 18 {
                    bail!("Invalid Message-Authenticator length: {attr_len}");
                }
                if msg_auth_offset.is_some() {
                    bail!("Duplicate Message-Authenticator attribute");
                }
                msg_auth_offset = Some(val_start);
            }
            attrs.push(RadiusAttr {
                attr_type,
                value: raw[val_start..val_end].to_vec(),
            });
            pos += attr_len;
        }

        Ok(Self {
            code,
            identifier,
            authenticator,
            attrs,
            msg_auth_offset,
            raw_len: length,
        })
    }

    pub fn get_bytes(&self, attr_type: u8) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|a| a.attr_type == attr_type)
            .map(|a| a.value.as_slice())
    }

    pub fn get_string(&self, attr_type: u8) -> Option<String> {
        self.get_bytes(attr_type)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    pub fn get_u32(&self, attr_type: u8) -> Option<u32> {
        let b = self.get_bytes(attr_type)?;
        if b.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn get_ipv4(&self, attr_type: u8) -> Option<Ipv4Addr> {
        let b = self.get_bytes(attr_type)?;
        if b.len() != 4 {
            return None;
        }
        Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    }

    /// Extract a RADIUS Vendor-Specific (Attr 26) sub-attribute for `vendor_id` and `vendor_type`.
    pub fn get_vsa(&self, vendor_id: u32, vendor_type: u8) -> Option<&[u8]> {
        for a in &self.attrs {
            if a.attr_type != ATTR_VENDOR_SPECIFIC || a.value.len() < 6 {
                continue;
            }
            let vid = u32::from_be_bytes([a.value[0], a.value[1], a.value[2], a.value[3]]);
            if vid != vendor_id {
                continue;
            }
            let mut pos = 4;
            while pos + 2 <= a.value.len() {
                let vtype = a.value[pos];
                let vlen = a.value[pos + 1] as usize;
                if vlen < 2 || pos + vlen > a.value.len() {
                    break;
                }
                if vtype == vendor_type {
                    return Some(&a.value[pos + 2..pos + vlen]);
                }
                pos += vlen;
            }
        }
        None
    }

    /// Verify `Message-Authenticator` (Attr 80) HMAC-MD5 against raw packet bytes.
    pub fn verify_message_authenticator(&self, raw: &[u8], secret: &str) -> bool {
        let Some(offset) = self.msg_auth_offset else {
            return false;
        };
        if offset + 16 > self.raw_len || self.raw_len > raw.len() {
            return false;
        }
        let mut buf = raw[..self.raw_len].to_vec();
        let expected_mac = &raw[offset..offset + 16];
        buf[offset..offset + 16].fill(0);

        let Ok(mut mac) = <HmacMd5 as Mac>::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        mac.update(&buf);
        let computed = mac.finalize().into_bytes();
        constant_time_eq(&computed, expected_mac)
    }

    /// Verify `Accounting-Request` Request Authenticator per RFC 2866 Section 3.
    pub fn verify_accounting_authenticator(&self, raw: &[u8], secret: &str) -> bool {
        if self.raw_len < 20 || self.raw_len > raw.len() {
            return false;
        }
        let mut buf = raw[..self.raw_len].to_vec();
        buf[4..20].fill(0);
        let mut hasher = Md5::new();
        hasher.update(&buf);
        hasher.update(secret.as_bytes());
        let computed = hasher.finalize();
        constant_time_eq(&computed, &self.authenticator)
    }

    /// Verify Response Authenticator (`Disconnect-ACK`, `Disconnect-NAK`, `CoA-ACK`, `CoA-NAK`) against `sent_req_auth`.
    pub fn verify_response_authenticator(
        &self,
        raw: &[u8],
        sent_req_auth: &[u8; 16],
        secret: &str,
    ) -> bool {
        if self.raw_len < 20 || self.raw_len > raw.len() {
            return false;
        }
        let mut buf = raw[..self.raw_len].to_vec();
        buf[4..20].copy_from_slice(sent_req_auth);
        let mut hasher = Md5::new();
        hasher.update(&buf);
        hasher.update(secret.as_bytes());
        let computed = hasher.finalize();
        constant_time_eq(&computed, &self.authenticator)
    }

    /// Decrypt PAP `User-Password` (Attr 2) per RFC 2865 Section 5.2.
    pub fn decrypt_pap_password(&self, secret: &str) -> Option<String> {
        let enc = self.get_bytes(ATTR_USER_PASSWORD)?;
        if enc.is_empty() || enc.len() % 16 != 0 || enc.len() > 128 {
            return None;
        }
        let mut plain = Vec::with_capacity(enc.len());
        let mut prev: [u8; 16] = self.authenticator;

        for chunk in enc.chunks_exact(16) {
            let mut hasher = Md5::new();
            hasher.update(secret.as_bytes());
            hasher.update(prev);
            let pad = hasher.finalize();
            for i in 0..16 {
                plain.push(chunk[i] ^ pad[i]);
            }
            prev.copy_from_slice(chunk);
        }

        if let Some(null_pos) = plain.iter().position(|&b| b == 0) {
            plain.truncate(null_pos);
        }
        Some(String::from_utf8_lossy(&plain).into_owned())
    }

    /// Verify CHAP `CHAP-Password` (Attr 3) using `CHAP-Challenge` (Attr 60) or Request Authenticator.
    pub fn verify_chap_password(&self, expected_password: &str) -> Option<bool> {
        let chap_pw = self.get_bytes(ATTR_CHAP_PASSWORD)?;
        if chap_pw.len() != 17 {
            return Some(false);
        }
        let chap_id = chap_pw[0];
        let chap_resp = &chap_pw[1..17];
        let challenge = self
            .get_bytes(ATTR_CHAP_CHALLENGE)
            .unwrap_or(&self.authenticator);

        let mut hasher = Md5::new();
        hasher.update([chap_id]);
        hasher.update(expected_password.as_bytes());
        hasher.update(challenge);
        let computed = hasher.finalize();
        Some(constant_time_eq(&computed, chap_resp))
    }

    /// Encode a RADIUS response packet (`Access-Accept`, `Access-Reject`, `Accounting-Response`).
    /// Strictly follows RFC 3579 Section 3.2 when `include_msg_auth` is true:
    /// 1) Place `req_auth` in bytes 4..20 and zero Attr 80
    /// 2) Compute HMAC-MD5 for Attr 80 and write it into Attr 80
    /// 3) Compute MD5 Response Authenticator over the completed packet + secret
    pub fn encode_response(
        code: u8,
        identifier: u8,
        req_auth: &[u8; 16],
        attrs: &[RadiusAttr],
        secret: &str,
        include_msg_auth: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.push(code);
        buf.push(identifier);
        buf.extend_from_slice(&[0u8, 0u8]);
        buf.extend_from_slice(req_auth);

        for attr in attrs {
            if attr.attr_type == ATTR_MESSAGE_AUTHENTICATOR {
                continue;
            }
            if attr.value.len() <= 253 {
                buf.push(attr.attr_type);
                buf.push((2 + attr.value.len()) as u8);
                buf.extend_from_slice(&attr.value);
            }
        }

        let msg_auth_offset = if include_msg_auth {
            buf.push(ATTR_MESSAGE_AUTHENTICATOR);
            buf.push(18);
            let off = buf.len();
            buf.extend_from_slice(&[0u8; 16]);
            Some(off)
        } else {
            None
        };

        let total_len = buf.len() as u16;
        buf[2..4].copy_from_slice(&total_len.to_be_bytes());

        if let Some(off) = msg_auth_offset {
            let mut mac = <HmacMd5 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC key");
            mac.update(&buf);
            let digest = mac.finalize().into_bytes();
            buf[off..off + 16].copy_from_slice(&digest);
        }

        let mut hasher = Md5::new();
        hasher.update(&buf);
        hasher.update(secret.as_bytes());
        let resp_auth = hasher.finalize();
        buf[4..20].copy_from_slice(&resp_auth);
        buf
    }

    /// Encode a Disconnect-Request / CoA-Request packet per RFC 5176 Section 2.3.
    pub fn encode_coa_request(
        code: u8,
        identifier: u8,
        attrs: &[RadiusAttr],
        secret: &str,
    ) -> (Vec<u8>, [u8; 16]) {
        let mut buf = Vec::with_capacity(128);
        buf.push(code);
        buf.push(identifier);
        buf.extend_from_slice(&[0u8, 0u8]);
        buf.extend_from_slice(&[0u8; 16]);

        for attr in attrs {
            if attr.value.len() <= 253 {
                buf.push(attr.attr_type);
                buf.push((2 + attr.value.len()) as u8);
                buf.extend_from_slice(&attr.value);
            }
        }

        let total_len = buf.len() as u16;
        buf[2..4].copy_from_slice(&total_len.to_be_bytes());

        let mut hasher = Md5::new();
        hasher.update(&buf);
        hasher.update(secret.as_bytes());
        let req_auth_digest = hasher.finalize();
        let mut req_auth = [0u8; 16];
        req_auth.copy_from_slice(&req_auth_digest);
        buf[4..20].copy_from_slice(&req_auth);
        (buf, req_auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pap_roundtrip_works() {
        let secret = "testing123";
        let req_auth = [0x11u8; 16];
        let password = "secret-voucher";

        let mut padded = password.as_bytes().to_vec();
        while padded.len() % 16 != 0 {
            padded.push(0);
        }
        let mut enc = Vec::new();
        let mut prev = req_auth;
        for chunk in padded.chunks_exact(16) {
            let mut h = Md5::new();
            h.update(secret.as_bytes());
            h.update(prev);
            let pad = h.finalize();
            let mut c = [0u8; 16];
            for i in 0..16 {
                c[i] = chunk[i] ^ pad[i];
            }
            enc.extend_from_slice(&c);
            prev = c;
        }

        let mut raw = vec![CODE_ACCESS_REQUEST, 7, 0, 0];
        raw.extend_from_slice(&req_auth);
        raw.push(ATTR_USER_PASSWORD);
        raw.push((2 + enc.len()) as u8);
        raw.extend_from_slice(&enc);
        let len = raw.len() as u16;
        raw[2..4].copy_from_slice(&len.to_be_bytes());

        let pkt = RadiusPacket::parse(&raw).unwrap();
        assert_eq!(pkt.decrypt_pap_password(secret).as_deref(), Some(password));
    }

    #[test]
    fn response_msg_auth_verifies_under_rfc3579() {
        let secret = "mikrotik_secret";
        let req_auth = [0x42u8; 16];
        let attrs = vec![
            RadiusAttr::vsa_string(VENDOR_MIKROTIK, MIKROTIK_GROUP, "hotspot-2m"),
            RadiusAttr::u32_val(ATTR_SESSION_TIMEOUT, 3600),
        ];
        let encoded = RadiusPacket::encode_response(
            CODE_ACCESS_ACCEPT,
            9,
            &req_auth,
            &attrs,
            secret,
            true,
        );
        let parsed = RadiusPacket::parse(&encoded).unwrap();
        assert!(parsed.verify_response_authenticator(&encoded, &req_auth, secret));

        // Verify Message-Authenticator by restoring req_auth into bytes 4..20 and zeroing Attr 80
        let off = parsed.msg_auth_offset.unwrap();
        let mut verify_buf = encoded.clone();
        verify_buf[4..20].copy_from_slice(&req_auth);
        verify_buf[off..off + 16].fill(0);
        let mut mac = <HmacMd5 as Mac>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&verify_buf);
        let expected = mac.finalize().into_bytes();
        assert_eq!(&encoded[off..off + 16], expected.as_slice());
    }
}
