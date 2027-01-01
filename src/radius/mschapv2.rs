//! Pure-Rust RFC 2759 MS-CHAPv2 + RFC 2548 / RFC 3079 MPPE key derivation.
//! Zero external crypto dependencies (keeps static ARMv7 musl binaries minimal).

use md5::{Digest as Md5Digest, Md5};

pub const VENDOR_MICROSOFT: u32 = 311;
pub const MS_CHAP_RESPONSE: u8 = 1;
pub const MS_CHAP_ERROR: u8 = 2;
pub const MS_MPPE_ENCRYPTION_POLICY: u8 = 7;
pub const MS_MPPE_ENCRYPTION_TYPES: u8 = 8;
pub const MS_CHAP_CHALLENGE: u8 = 11;
pub const MS_MPPE_SEND_KEY: u8 = 16;
pub const MS_MPPE_RECV_KEY: u8 = 17;
pub const MS_CHAP2_RESPONSE: u8 = 25;
pub const MS_CHAP2_SUCCESS: u8 = 26;

#[derive(Debug, Clone)]
pub struct MsChapV2Verification {
    pub success_attr: Vec<u8>,
    pub mppe_send_key_attr: Vec<u8>,
    pub mppe_recv_key_attr: Vec<u8>,
}

/// Verify MS-CHAPv2 response against plaintext voucher password and produce
/// `MS-CHAP2-Success` plus encrypted `MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key` values.
pub fn verify_mschapv2(
    username: &str,
    password: &str,
    authenticator_challenge: &[u8],
    mschap2_response: &[u8],
    secret: &[u8],
    req_auth: &[u8; 16],
) -> Option<MsChapV2Verification> {
    if authenticator_challenge.len() != 16 || mschap2_response.len() != 50 {
        return None;
    }

    let ident = mschap2_response[0];
    let peer_challenge = &mschap2_response[2..18];
    let nt_response = &mschap2_response[26..50];

    let pw_hash = nt_password_hash(password);
    let challenge = challenge_hash(peer_challenge, authenticator_challenge, username.as_bytes());
    let expected_nt = challenge_response(&challenge, &pw_hash);

    if !constant_time_eq(&expected_nt, nt_response) {
        return None;
    }

    let pw_hash_hash = md4(&pw_hash);
    let auth_resp = generate_authenticator_response(
        &pw_hash_hash,
        nt_response,
        peer_challenge,
        authenticator_challenge,
        username.as_bytes(),
    );

    // MS-CHAP2-Success: 1-byte Ident + "S=<40 uppercase hex>"
    let mut success_attr = Vec::with_capacity(43);
    success_attr.push(ident);
    success_attr.extend_from_slice(auth_resp.as_bytes());

    // Master & asymmetric MPPE 128-bit keys (RFC 3079 Section 3.3 & 3.4)
    let master_key = get_master_key(&pw_hash_hash, nt_response);
    let send_key = get_asymmetric_start_key(&master_key, true);
    let recv_key = get_asymmetric_start_key(&master_key, false);

    // Distinct salts with MSB=1 (RFC 2548 Section 2.4.2 / 2.4.3)
    let salt_send: [u8; 2] = [0x80 | req_auth[0], req_auth[1]];
    let salt_recv: [u8; 2] = [0x80 | req_auth[2], req_auth[3] ^ 0x55];

    let mppe_send_key_attr = encrypt_mppe_key(&send_key, secret, req_auth, salt_send);
    let mppe_recv_key_attr = encrypt_mppe_key(&recv_key, secret, req_auth, salt_recv);

    Some(MsChapV2Verification {
        success_attr,
        mppe_send_key_attr,
        mppe_recv_key_attr,
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn nt_password_hash(password: &str) -> [u8; 16] {
    let mut utf16 = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    md4(&utf16)
}

pub fn challenge_hash(peer_challenge: &[u8], auth_challenge: &[u8], username: &[u8]) -> [u8; 8] {
    let mut buf = Vec::with_capacity(peer_challenge.len() + auth_challenge.len() + username.len());
    buf.extend_from_slice(peer_challenge);
    buf.extend_from_slice(auth_challenge);
    buf.extend_from_slice(username);
    let digest = sha1(&buf);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

pub fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; 24] {
    let mut zhash = [0u8; 21];
    zhash[..16].copy_from_slice(password_hash);
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&des_encrypt_7byte_key(challenge, &zhash[0..7]));
    out[8..16].copy_from_slice(&des_encrypt_7byte_key(challenge, &zhash[7..14]));
    out[16..24].copy_from_slice(&des_encrypt_7byte_key(challenge, &zhash[14..21]));
    out
}

pub fn generate_authenticator_response(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8],
    peer_challenge: &[u8],
    auth_challenge: &[u8],
    username: &[u8],
) -> String {
    const MAGIC1: &[u8] = b"Magic server to client signing constant";
    const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";

    let mut d1_in = Vec::with_capacity(16 + nt_response.len() + MAGIC1.len());
    d1_in.extend_from_slice(password_hash_hash);
    d1_in.extend_from_slice(nt_response);
    d1_in.extend_from_slice(MAGIC1);
    let d1 = sha1(&d1_in);

    let challenge = challenge_hash(peer_challenge, auth_challenge, username);
    let mut d2_in = Vec::with_capacity(20 + 8 + MAGIC2.len());
    d2_in.extend_from_slice(&d1);
    d2_in.extend_from_slice(&challenge);
    d2_in.extend_from_slice(MAGIC2);
    let d2 = sha1(&d2_in);

    let mut s = String::with_capacity(42);
    s.push_str("S=");
    for b in d2 {
        use std::fmt::Write;
        let _ = write!(s, "{:02X}", b);
    }
    s
}

fn get_master_key(password_hash_hash: &[u8; 16], nt_response: &[u8]) -> [u8; 16] {
    const MAGIC1: &[u8] = b"This is the MPPE Master Key";
    let mut buf = Vec::with_capacity(16 + nt_response.len() + MAGIC1.len());
    buf.extend_from_slice(password_hash_hash);
    buf.extend_from_slice(nt_response);
    buf.extend_from_slice(MAGIC1);
    let digest = sha1(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn get_asymmetric_start_key(master_key: &[u8; 16], is_server_send: bool) -> [u8; 16] {
    const MAGIC2: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const MAGIC3: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";
    let magic = if is_server_send { MAGIC3 } else { MAGIC2 };
    let pad1 = [0x00u8; 40];
    let pad2 = [0xf2u8; 40];

    let mut buf = Vec::with_capacity(16 + 40 + magic.len() + 40);
    buf.extend_from_slice(master_key);
    buf.extend_from_slice(&pad1);
    buf.extend_from_slice(magic);
    buf.extend_from_slice(&pad2);
    let digest = sha1(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// RFC 2548 Section 2.4.2 / 2.4.3 MPPE tunnel-password encryption.
fn encrypt_mppe_key(
    key: &[u8; 16],
    secret: &[u8],
    req_auth: &[u8; 16],
    salt: [u8; 2],
) -> Vec<u8> {
    // Plaintext = [key_len=16 (1B)] || key (16B) || zero-padding (15B) = 32 bytes
    let mut plain = [0u8; 32];
    plain[0] = 16;
    plain[1..17].copy_from_slice(key);

    let mut h1 = Md5::new();
    h1.update(secret);
    h1.update(req_auth);
    h1.update(salt);
    let b0 = h1.finalize();

    let mut c1 = [0u8; 16];
    for i in 0..16 {
        c1[i] = plain[i] ^ b0[i];
    }

    let mut h2 = Md5::new();
    h2.update(secret);
    h2.update(c1);
    let b1 = h2.finalize();

    let mut c2 = [0u8; 16];
    for i in 0..16 {
        c2[i] = plain[16 + i] ^ b1[i];
    }

    let mut out = Vec::with_capacity(34);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&c1);
    out.extend_from_slice(&c2);
    out
}

// ---------------- Pure-Rust RFC 1320 MD4 ----------------

pub fn md4(input: &[u8]) -> [u8; 16] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (aa, bb, cc, dd) = (a, b, c, d);

        #[inline]
        fn f(x: u32, y: u32, z: u32) -> u32 {
            (x & y) | (!x & z)
        }
        #[inline]
        fn g(x: u32, y: u32, z: u32) -> u32 {
            (x & y) | (x & z) | (y & z)
        }
        #[inline]
        fn h(x: u32, y: u32, z: u32) -> u32 {
            x ^ y ^ z
        }

        // Round 1
        let r1_idx = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let r1_s = [3, 7, 11, 19];
        for i in 0..16 {
            let k = r1_idx[i];
            let s = r1_s[i % 4];
            match i % 4 {
                0 => a = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]).rotate_left(s),
                1 => d = d.wrapping_add(f(a, b, c)).wrapping_add(x[k]).rotate_left(s),
                2 => c = c.wrapping_add(f(d, a, b)).wrapping_add(x[k]).rotate_left(s),
                _ => b = b.wrapping_add(f(c, d, a)).wrapping_add(x[k]).rotate_left(s),
            }
        }

        // Round 2
        let r2_idx = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        let r2_s = [3, 5, 9, 13];
        for i in 0..16 {
            let k = r2_idx[i];
            let s = r2_s[i % 4];
            let c2 = 0x5A82_7999u32;
            match i % 4 {
                0 => a = a.wrapping_add(g(b, c, d)).wrapping_add(x[k]).wrapping_add(c2).rotate_left(s),
                1 => d = d.wrapping_add(g(a, b, c)).wrapping_add(x[k]).wrapping_add(c2).rotate_left(s),
                2 => c = c.wrapping_add(g(d, a, b)).wrapping_add(x[k]).wrapping_add(c2).rotate_left(s),
                _ => b = b.wrapping_add(g(c, d, a)).wrapping_add(x[k]).wrapping_add(c2).rotate_left(s),
            }
        }

        // Round 3
        let r3_idx = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        let r3_s = [3, 9, 11, 15];
        for i in 0..16 {
            let k = r3_idx[i];
            let s = r3_s[i % 4];
            let c3 = 0x6ED9_EBA1u32;
            match i % 4 {
                0 => a = a.wrapping_add(h(b, c, d)).wrapping_add(x[k]).wrapping_add(c3).rotate_left(s),
                1 => d = d.wrapping_add(h(a, b, c)).wrapping_add(x[k]).wrapping_add(c3).rotate_left(s),
                2 => c = c.wrapping_add(h(d, a, b)).wrapping_add(x[k]).wrapping_add(c3).rotate_left(s),
                _ => b = b.wrapping_add(h(c, d, a)).wrapping_add(x[k]).wrapping_add(c3).rotate_left(s),
            }
        }

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

// ---------------- Pure-Rust FIPS 180-4 SHA-1 ----------------

pub fn sha1(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

// ---------------- Pure-Rust FIPS 46-3 Single DES ECB ----------------

fn des_encrypt_7byte_key(block8: &[u8], key7: &[u8]) -> [u8; 8] {
    let mut key8 = [0u8; 8];
    key8[0] = key7[0] & 0xfe;
    key8[1] = (key7[0] << 7) | ((key7[1] >> 1) & 0xfe);
    key8[2] = (key7[1] << 6) | ((key7[2] >> 2) & 0xfe);
    key8[3] = (key7[2] << 5) | ((key7[3] >> 3) & 0xfe);
    key8[4] = (key7[3] << 4) | ((key7[4] >> 4) & 0xfe);
    key8[5] = (key7[4] << 3) | ((key7[5] >> 5) & 0xfe);
    key8[6] = (key7[5] << 2) | ((key7[6] >> 6) & 0xfe);
    key8[7] = key7[6] << 1;

    let subkeys = des_key_schedule(&key8);
    let mut data64 = [0u8; 8];
    data64.copy_from_slice(&block8[..8]);
    let permuted = permute(&data64, &DES_IP);
    let mut l = u32::from_be_bytes([permuted[0], permuted[1], permuted[2], permuted[3]]);
    let mut r = u32::from_be_bytes([permuted[4], permuted[5], permuted[6], permuted[7]]);

    for sk in subkeys {
        let next_r = l ^ des_f(r, sk);
        l = r;
        r = next_r;
    }

    let mut rl = [0u8; 8];
    rl[0..4].copy_from_slice(&r.to_be_bytes());
    rl[4..8].copy_from_slice(&l.to_be_bytes());
    let fp = permute(&rl, &DES_FP);
    let mut out = [0u8; 8];
    out.copy_from_slice(&fp[..8]);
    out
}

fn permute_bits(src: u64, src_bits: usize, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (src >> (src_bits - pos as usize)) & 1;
        out = (out << 1) | bit;
    }
    out
}

fn permute(src: &[u8], table: &[u8]) -> Vec<u8> {
    let total_out = table.len();
    let mut out = vec![0u8; (total_out + 7) / 8];
    for (i, &pos) in table.iter().enumerate() {
        let p = (pos - 1) as usize;
        let bit = (src[p / 8] >> (7 - (p % 8))) & 1;
        if bit != 0 {
            out[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    out
}

fn des_key_schedule(key8: &[u8; 8]) -> [u64; 16] {
    const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
    let k64 = u64::from_be_bytes(*key8);
    let cd = permute_bits(k64, 64, &DES_PC1);
    let mut c = ((cd >> 28) as u32) & 0x0FFF_FFFF;
    let mut d = (cd as u32) & 0x0FFF_FFFF;
    let mut subkeys = [0u64; 16];
    for i in 0..16 {
        let sh = SHIFTS[i];
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFF_FFFF;
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFF_FFFF;
        let combined = ((c as u64) << 28) | (d as u64);
        subkeys[i] = permute_bits(combined, 56, &DES_PC2);
    }
    subkeys
}

fn des_f(r: u32, subkey48: u64) -> u32 {
    let e48 = permute_bits(r as u64, 32, &DES_E) ^ subkey48;
    let mut s_out = 0u32;
    for box_idx in 0..8 {
        let chunk = ((e48 >> (42 - box_idx * 6)) & 0x3F) as usize;
        let row = ((chunk & 0x20) >> 4) | (chunk & 0x01);
        let col = (chunk >> 1) & 0x0F;
        let val = DES_SBOX[box_idx][row * 16 + col] as u32;
        s_out = (s_out << 4) | val;
    }
    permute_bits(s_out as u64, 32, &DES_P) as u32
}

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11,
    12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];

const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Verified bit-for-bit against RFC 2759 Section 9.2 test vector.
    #[test]
    fn rfc2759_section_9_2_mschapv2_vector() {
        let username = "User";
        let password = "clientPass";
        let auth_challenge: [u8; 16] = [
            0x5B, 0x5D, 0x7C, 0x7D, 0x7B, 0x3F, 0x2F, 0x3E,
            0x3C, 0x2C, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28,
        ];
        let peer_challenge: [u8; 16] = [
            0x21, 0x40, 0x23, 0x24, 0x25, 0x5E, 0x26, 0x2A,
            0x28, 0x29, 0x5F, 0x2B, 0x3A, 0x33, 0x7C, 0x7E,
        ];

        let pw_hash = nt_password_hash(password);
        let expected_pw_hash: [u8; 16] = [
            0x44, 0xEB, 0xBA, 0x8D, 0x53, 0x12, 0xB8, 0xD6,
            0x11, 0x47, 0x44, 0x11, 0xF5, 0x69, 0x89, 0xAE,
        ];
        assert_eq!(pw_hash, expected_pw_hash);

        let ch = challenge_hash(&peer_challenge, &auth_challenge, username.as_bytes());
        assert_eq!(ch, [0xD0, 0x2E, 0x43, 0x86, 0xBC, 0xE9, 0x12, 0x26]);

        let nt_resp = challenge_response(&ch, &pw_hash);
        let expected_nt_resp: [u8; 24] = [
            0x82, 0x30, 0x9E, 0xCD, 0x8D, 0x70, 0x8B, 0x5E,
            0xA0, 0x8F, 0xAA, 0x39, 0x81, 0xCD, 0x83, 0x54,
            0x42, 0x33, 0x11, 0x4A, 0x3D, 0x85, 0xD6, 0xDF,
        ];
        assert_eq!(nt_resp, expected_nt_resp);

        let pw_hash_hash = md4(&pw_hash);
        let expected_hh: [u8; 16] = [
            0x41, 0xC0, 0x0C, 0x58, 0x4B, 0xD2, 0xD9, 0x1C,
            0x40, 0x17, 0xA2, 0xA1, 0x2F, 0xA5, 0x9F, 0x3F,
        ];
        assert_eq!(pw_hash_hash, expected_hh);

        let auth_resp = generate_authenticator_response(
            &pw_hash_hash,
            &nt_resp,
            &peer_challenge,
            &auth_challenge,
            username.as_bytes(),
        );
        assert_eq!(auth_resp, "S=407A5589115FD0D6209F510FE9C04566932CDA56");

        let mut ms2 = [0u8; 50];
        ms2[0] = 7;
        ms2[2..18].copy_from_slice(&peer_challenge);
        ms2[26..50].copy_from_slice(&nt_resp);
        let verified = verify_mschapv2(
            username,
            password,
            &auth_challenge,
            &ms2,
            b"testing123",
            &[1u8; 16],
        )
        .expect("RFC 2759 verification should succeed");
        assert_eq!(verified.success_attr[0], 7);
        assert_eq!(
            std::str::from_utf8(&verified.success_attr[1..]).unwrap(),
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        assert_eq!(verified.mppe_send_key_attr.len(), 34);
        assert_eq!(verified.mppe_recv_key_attr.len(), 34);
    }
}
