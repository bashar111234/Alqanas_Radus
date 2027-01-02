use crate::models::{BatchPrintResponse, PrintVoucherCard};
use anyhow::{anyhow, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::Path;

const MM_TO_PT: f64 = 72.0 / 25.4;
const A4_W_MM: f64 = 210.0;
const A4_H_MM: f64 = 297.0;

pub struct PdfTemplateInput {
    pub template_type: String,
    pub config_json: Value,
    pub front_image_bytes: Option<Vec<u8>>,
    pub back_image_bytes: Option<Vec<u8>>,
    pub logo_image_bytes: Option<Vec<u8>>,
    pub currency: String,
    pub data_dir: std::path::PathBuf,
}

enum DecodedImage {
    Jpeg {
        width: u32,
        height: u32,
        components: u8,
        adobe_app14_cmyk: bool,
        icc_compressed: Option<(u8, &'static str, Vec<u8>)>,
        raw: Vec<u8>,
    },
    Flate {
        width: u32,
        height: u32,
        color_space: &'static str,
        compressed: Vec<u8>,
        alpha_compressed: Option<Vec<u8>>,
        icc_compressed: Option<(u8, &'static str, Vec<u8>)>,
    },
}

fn validate_compressed_icc(
    compressed: &[u8],
    expected_components: u8,
) -> Option<(u8, &'static str, Vec<u8>)> {
    if compressed.is_empty() {
        return None;
    }
    let mut dec = ZlibDecoder::new(compressed).take(4 * 1024 * 1024);
    let mut raw_icc = Vec::new();
    if dec.read_to_end(&mut raw_icc).is_err() || raw_icc.len() < 20 {
        return None;
    }
    let (icc_n, alt_cs) = match &raw_icc[16..20] {
        b"GRAY" => (1u8, "/DeviceGray"),
        b"RGB " => (3u8, "/DeviceRGB"),
        b"CMYK" => (4u8, "/DeviceCMYK"),
        _ => return None,
    };
    if icc_n != expected_components {
        return None;
    }
    Some((icc_n, alt_cs, compressed.to_vec()))
}

fn validate_uncompressed_icc(
    raw_icc: &[u8],
    expected_components: u8,
) -> Option<(u8, &'static str, Vec<u8>)> {
    if raw_icc.len() < 20 {
        return None;
    }
    let (icc_n, alt_cs) = match &raw_icc[16..20] {
        b"GRAY" => (1u8, "/DeviceGray"),
        b"RGB " => (3u8, "/DeviceRGB"),
        b"CMYK" => (4u8, "/DeviceCMYK"),
        _ => return None,
    };
    if icc_n != expected_components {
        return None;
    }
    let comp = zlib_compress_default(raw_icc).ok()?;
    Some((icc_n, alt_cs, comp))
}

struct JpegInfo {
    width: u32,
    height: u32,
    components: u8,
    adobe_app14_cmyk: bool,
    icc_compressed: Option<(u8, &'static str, Vec<u8>)>,
}

fn parse_image(bytes: &[u8]) -> Result<DecodedImage> {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        let info = parse_jpeg_info(bytes)?;
        Ok(DecodedImage::Jpeg {
            width: info.width,
            height: info.height,
            components: info.components,
            adobe_app14_cmyk: info.adobe_app14_cmyk,
            icc_compressed: info.icc_compressed,
            raw: bytes.to_vec(),
        })
    } else if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        decode_png(bytes)
    } else {
        Err(anyhow!(
            "صيغة الصورة غير مدعومة لتوليد PDF (يُدعم JPEG و PNG فقط؛ يُرجى رفع صورة بصيغة PNG أو JPG)"
        ))
    }
}

fn parse_jpeg_info(bytes: &[u8]) -> Result<JpegInfo> {
    let mut i = 2usize;
    let mut dims: Option<(u32, u32, u8)> = None;
    let mut has_adobe_app14 = false;
    let mut icc_total: Option<u8> = None;
    let mut icc_chunks: BTreeMap<u8, &[u8]> = BTreeMap::new();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i] != 0xFF {
            i += 1;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            if marker == 0xD9 {
                break;
            }
            continue;
        }
        if marker == 0xDA {
            break;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        let payload = &bytes[i + 2..i + seg_len];

        if marker == 0xEE && payload.starts_with(b"Adobe") {
            has_adobe_app14 = true;
        } else if marker == 0xE2 && payload.len() > 14 && payload.starts_with(b"ICC_PROFILE\0") {
            let seq = payload[12];
            let total = payload[13];
            if seq >= 1 && total >= 1 && seq <= total {
                icc_total = Some(total);
                icc_chunks.insert(seq, &payload[14..]);
            }
        } else {
            let is_sof = matches!(
                marker,
                0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
            );
            if dims.is_none() && is_sof && payload.len() >= 6 {
                let h = u16::from_be_bytes([payload[1], payload[2]]) as u32;
                let w = u16::from_be_bytes([payload[3], payload[4]]) as u32;
                let comps = payload[5];
                if w > 0 && h > 0 && matches!(comps, 1 | 3 | 4) {
                    dims = Some((w, h, comps));
                }
            }
        }
        i += seg_len;
    }

    let (width, height, components) =
        dims.ok_or_else(|| anyhow!("تعذر قراءة أبعاد صورة JPEG في القالب"))?;
    let icc_compressed = if let Some(total) = icc_total {
        if icc_chunks.len() == total as usize && (1..=total).all(|k| icc_chunks.contains_key(&k)) {
            let mut raw_icc = Vec::new();
            for k in 1..=total {
                if let Some(chunk) = icc_chunks.get(&k) {
                    raw_icc.extend_from_slice(chunk);
                }
            }
            validate_uncompressed_icc(&raw_icc, components)
        } else {
            None
        }
    } else {
        None
    };

    Ok(JpegInfo {
        width,
        height,
        components,
        adobe_app14_cmyk: components == 4 && has_adobe_app14,
        icc_compressed,
    })
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn decode_png(bytes: &[u8]) -> Result<DecodedImage> {
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    let mut icc_raw_compressed: Option<Vec<u8>> = None;
    let mut has_ihdr = false;

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(len);
        if data_end + 4 > bytes.len() {
            break;
        }
        let chunk = &bytes[data_start..data_end];
        match ctype {
            b"IHDR" if chunk.len() >= 13 => {
                has_ihdr = true;
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                bit_depth = chunk[8];
                color_type = chunk[9];
                interlace = chunk[12];
            }
            b"PLTE" => {
                for rgb in chunk.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"iCCP" => {
                if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
                    if nul_pos + 2 < chunk.len() && chunk[nul_pos + 1] == 0 {
                        icc_raw_compressed = Some(chunk[nul_pos + 2..].to_vec());
                    }
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(chunk);
            }
            b"IDAT" => {
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if !has_ihdr || width == 0 || height == 0 {
        return Err(anyhow!("ملف PNG غير صالح"));
    }
    if interlace != 0 {
        return Err(anyhow!(
            "صورة PNG المتداخلة (Interlaced) غير مدعومة؛ احفظها بصيغة PNG عادي أو JPG"
        ));
    }
    if !matches!(bit_depth, 1 | 2 | 4 | 8) {
        return Err(anyhow!("عمق ألوان PNG غير مدعوم (يدعم حتى 8-bit)"));
    }

    let channels: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err(anyhow!("نمط ألوان PNG غير مدعوم")),
    };
    let row_bits = width as usize * channels * bit_depth as usize;
    let row_bytes = row_bits.div_ceil(8);
    let bpp = (channels * bit_depth as usize).div_ceil(8).max(1);

    let mut dec = ZlibDecoder::new(&idat[..]);
    let mut raw = Vec::with_capacity((row_bytes + 1) * height as usize);
    dec.read_to_end(&mut raw)
        .map_err(|_| anyhow!("تعذر فك ضغط بيانات PNG"))?;
    if raw.len() < (row_bytes + 1) * height as usize {
        return Err(anyhow!("بيانات PNG ناقصة"));
    }

    let mut unfiltered = vec![0u8; row_bytes * height as usize];
    for y in 0..height as usize {
        let in_off = y * (row_bytes + 1);
        let filter = raw[in_off];
        let src = &raw[in_off + 1..in_off + 1 + row_bytes];
        let out_off = y * row_bytes;
        for x in 0..row_bytes {
            let a = if x >= bpp { unfiltered[out_off + x - bpp] } else { 0 };
            let b = if y > 0 { unfiltered[out_off - row_bytes + x] } else { 0 };
            let c = if y > 0 && x >= bpp {
                unfiltered[out_off - row_bytes + x - bpp]
            } else {
                0
            };
            let v = match filter {
                0 => src[x],
                1 => src[x].wrapping_add(a),
                2 => src[x].wrapping_add(b),
                3 => src[x].wrapping_add(((a as u16 + b as u16) / 2) as u8),
                4 => src[x].wrapping_add(paeth(a, b, c)),
                _ => return Err(anyhow!("فلتر PNG غير معروف")),
            };
            unfiltered[out_off + x] = v;
        }
    }

    let px_count = width as usize * height as usize;
    let mut color_out: Vec<u8>;
    let mut alpha_out: Option<Vec<u8>> = None;
    let cs: &'static str;

    match color_type {
        0 => {
            cs = "/DeviceGray";
            color_out = Vec::with_capacity(px_count);
            if bit_depth == 8 {
                color_out.extend_from_slice(&unfiltered);
            } else {
                let max_val = ((1u16 << bit_depth) - 1) as u32;
                let mask = (1u8 << bit_depth) - 1;
                for y in 0..height as usize {
                    let row = &unfiltered[y * row_bytes..(y + 1) * row_bytes];
                    for x in 0..width as usize {
                        let bit_idx = x * bit_depth as usize;
                        let byte = row[bit_idx / 8];
                        let shift = 8 - bit_depth as usize - (bit_idx % 8);
                        let sample = (byte >> shift) & mask;
                        color_out.push(((sample as u32 * 255) / max_val) as u8);
                    }
                }
            }
        }
        2 => {
            cs = "/DeviceRGB";
            color_out = unfiltered;
        }
        3 => {
            cs = "/DeviceRGB";
            color_out = Vec::with_capacity(px_count * 3);
            let mut has_trns = !trns.is_empty();
            let mut alphas = if has_trns {
                Vec::with_capacity(px_count)
            } else {
                Vec::new()
            };
            let mask = (1u8 << bit_depth) - 1;
            for y in 0..height as usize {
                let row = &unfiltered[y * row_bytes..(y + 1) * row_bytes];
                for x in 0..width as usize {
                    let idx = if bit_depth == 8 {
                        row[x] as usize
                    } else {
                        let bit_idx = x * bit_depth as usize;
                        let byte = row[bit_idx / 8];
                        let shift = 8 - bit_depth as usize - (bit_idx % 8);
                        ((byte >> shift) & mask) as usize
                    };
                    let rgb = palette.get(idx).copied().unwrap_or([255, 255, 255]);
                    color_out.extend_from_slice(&rgb);
                    if has_trns {
                        let a = trns.get(idx).copied().unwrap_or(255);
                        alphas.push(a);
                    }
                }
            }
            if has_trns && !alphas.iter().any(|&a| a < 255) {
                has_trns = false;
            }
            if has_trns {
                alpha_out = Some(alphas);
            }
        }
        4 => {
            cs = "/DeviceGray";
            color_out = Vec::with_capacity(px_count);
            let mut alphas = Vec::with_capacity(px_count);
            for ga in unfiltered.chunks_exact(2) {
                color_out.push(ga[0]);
                alphas.push(ga[1]);
            }
            if alphas.iter().any(|&a| a < 255) {
                alpha_out = Some(alphas);
            }
        }
        6 => {
            cs = "/DeviceRGB";
            color_out = Vec::with_capacity(px_count * 3);
            let mut alphas = Vec::with_capacity(px_count);
            for rgba in unfiltered.chunks_exact(4) {
                color_out.extend_from_slice(&rgba[0..3]);
                alphas.push(rgba[3]);
            }
            if alphas.iter().any(|&a| a < 255) {
                alpha_out = Some(alphas);
            }
        }
        _ => unreachable!(),
    }

    let compressed = zlib_compress(&color_out)?;
    let alpha_compressed = match alpha_out {
        Some(a) => Some(zlib_compress(&a)?),
        None => None,
    };
    let expected_icc_comps: u8 = if cs == "/DeviceGray" { 1 } else { 3 };
    let icc_compressed = icc_raw_compressed
        .as_deref()
        .and_then(|c| validate_compressed_icc(c, expected_icc_comps));

    Ok(DecodedImage::Flate {
        width,
        height,
        color_space: cs,
        compressed,
        alpha_compressed,
        icc_compressed,
    })
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

fn zlib_compress_default(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

// ---- Optional Embedded TrueType Font (for Arabic / Unicode text alongside crisp Base-14 ASCII) ----
struct EmbeddedTtf {
    ttf_bytes: Vec<u8>,
    post_name: String,
    units_per_em: u16,
    bbox: [i16; 4],
    ascent: i16,
    descent: i16,
    cmap: HashMap<u16, u16>,
    adv_widths: Vec<u16>,
    default_adv: u16,
    used_gids: BTreeMap<u16, (u16, char)>,
}

impl EmbeddedTtf {
    fn try_load(data_dir: &Path, bold: bool) -> Option<Self> {
        let candidates = if bold {
            vec![
                data_dir.join("font-bold.ttf"),
                data_dir.join("font.ttf"),
                Path::new("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf").to_path_buf(),
                Path::new("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").to_path_buf(),
            ]
        } else {
            vec![
                data_dir.join("font.ttf"),
                Path::new("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").to_path_buf(),
            ]
        };
        for p in candidates {
            if let Ok(bytes) = std::fs::read(&p) {
                if let Some(parsed) = Self::parse(bytes, if bold { "DejaVuSans-Bold" } else { "DejaVuSans" }) {
                    return Some(parsed);
                }
            }
        }
        None
    }

    fn parse(bytes: Vec<u8>, name: &str) -> Option<Self> {
        if bytes.len() < 12 {
            return None;
        }
        let num_tables = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        if 12 + num_tables * 16 > bytes.len() {
            return None;
        }
        let mut tables: HashMap<[u8; 4], (usize, usize)> = HashMap::new();
        for i in 0..num_tables {
            let off = 12 + i * 16;
            let tag: [u8; 4] = bytes[off..off + 4].try_into().ok()?;
            let t_off = u32::from_be_bytes(bytes[off + 8..off + 12].try_into().ok()?) as usize;
            let t_len = u32::from_be_bytes(bytes[off + 12..off + 16].try_into().ok()?) as usize;
            if t_off + t_len <= bytes.len() {
                tables.insert(tag, (t_off, t_len));
            }
        }

        let &(head_off, head_len) = tables.get(b"head")?;
        if head_len < 44 {
            return None;
        }
        let units_per_em = u16::from_be_bytes([bytes[head_off + 18], bytes[head_off + 19]]);
        let bbox = [
            i16::from_be_bytes([bytes[head_off + 36], bytes[head_off + 37]]),
            i16::from_be_bytes([bytes[head_off + 38], bytes[head_off + 39]]),
            i16::from_be_bytes([bytes[head_off + 40], bytes[head_off + 41]]),
            i16::from_be_bytes([bytes[head_off + 42], bytes[head_off + 43]]),
        ];

        let &(hhea_off, hhea_len) = tables.get(b"hhea")?;
        if hhea_len < 36 {
            return None;
        }
        let ascent = i16::from_be_bytes([bytes[hhea_off + 4], bytes[hhea_off + 5]]);
        let descent = i16::from_be_bytes([bytes[hhea_off + 6], bytes[hhea_off + 7]]);
        let num_hmetrics = u16::from_be_bytes([bytes[hhea_off + 34], bytes[hhea_off + 35]]) as usize;

        let &(maxp_off, maxp_len) = tables.get(b"maxp")?;
        if maxp_len < 6 {
            return None;
        }
        let num_glyphs = u16::from_be_bytes([bytes[maxp_off + 4], bytes[maxp_off + 5]]) as usize;

        let &(hmtx_off, hmtx_len) = tables.get(b"hmtx")?;
        let mut adv_widths = Vec::with_capacity(num_glyphs);
        let mut last_adv = 600u16;
        for g in 0..num_glyphs {
            if g < num_hmetrics && g * 4 + 2 <= hmtx_len {
                let aw = u16::from_be_bytes([bytes[hmtx_off + g * 4], bytes[hmtx_off + g * 4 + 1]]);
                last_adv = aw;
                adv_widths.push(aw);
            } else {
                adv_widths.push(last_adv);
            }
        }
        let default_adv = last_adv;

        let &(cmap_off, cmap_len) = tables.get(b"cmap")?;
        if cmap_len < 4 {
            return None;
        }
        let num_sub = u16::from_be_bytes([bytes[cmap_off + 2], bytes[cmap_off + 3]]) as usize;
        let mut best_sub_off = None;
        for i in 0..num_sub {
            let rec = cmap_off + 4 + i * 8;
            if rec + 8 > cmap_off + cmap_len {
                break;
            }
            let pid = u16::from_be_bytes([bytes[rec], bytes[rec + 1]]);
            let eid = u16::from_be_bytes([bytes[rec + 2], bytes[rec + 3]]);
            let rel = u32::from_be_bytes([bytes[rec + 4], bytes[rec + 5], bytes[rec + 6], bytes[rec + 7]]) as usize;
            let abs_sub = cmap_off + rel;
            if abs_sub + 14 <= bytes.len() && u16::from_be_bytes([bytes[abs_sub], bytes[abs_sub + 1]]) == 4 {
                if pid == 3 && eid == 1 {
                    best_sub_off = Some(abs_sub);
                    break;
                } else if best_sub_off.is_none() && pid == 0 {
                    best_sub_off = Some(abs_sub);
                }
            }
        }
        let sub = best_sub_off?;
        let seg_count = u16::from_be_bytes([bytes[sub + 6], bytes[sub + 7]]) as usize / 2;
        let end_codes_off = sub + 14;
        let start_codes_off = end_codes_off + seg_count * 2 + 2;
        let id_delta_off = start_codes_off + seg_count * 2;
        let id_range_off = id_delta_off + seg_count * 2;
        if id_range_off + seg_count * 2 > bytes.len() {
            return None;
        }

        let mut cmap = HashMap::new();
        for s in 0..seg_count {
            let ec = u16::from_be_bytes([bytes[end_codes_off + s * 2], bytes[end_codes_off + s * 2 + 1]]);
            let sc = u16::from_be_bytes([bytes[start_codes_off + s * 2], bytes[start_codes_off + s * 2 + 1]]);
            if sc == 0xFFFF && ec == 0xFFFF {
                break;
            }
            let delta = i16::from_be_bytes([bytes[id_delta_off + s * 2], bytes[id_delta_off + s * 2 + 1]]);
            let ro = u16::from_be_bytes([bytes[id_range_off + s * 2], bytes[id_range_off + s * 2 + 1]]);
            for code in sc..=ec {
                let gid = if ro == 0 {
                    (code as i32 + delta as i32).rem_euclid(65536) as u16
                } else {
                    let glyph_idx_addr =
                        id_range_off + s * 2 + ro as usize + (code - sc) as usize * 2;
                    if glyph_idx_addr + 2 <= bytes.len() {
                        let g = u16::from_be_bytes([bytes[glyph_idx_addr], bytes[glyph_idx_addr + 1]]);
                        if g != 0 {
                            (g as i32 + delta as i32).rem_euclid(65536) as u16
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                };
                if gid != 0 {
                    cmap.insert(code, gid);
                }
            }
        }

        let mut used_gids = BTreeMap::new();
        used_gids.insert(0, (600, ' '));
        Some(Self {
            ttf_bytes: bytes,
            post_name: name.to_string(),
            units_per_em: units_per_em.max(1),
            bbox,
            ascent,
            descent,
            cmap,
            adv_widths,
            default_adv,
            used_gids,
        })
    }

    fn width_1000(&self, gid: u16) -> u16 {
        let raw = self.adv_widths.get(gid as usize).copied().unwrap_or(self.default_adv);
        ((raw as u32 * 1000) / self.units_per_em as u32).min(4000) as u16
    }

    fn encode_visual_and_measure(&mut self, visual_text: &str, font_pt: f64, letter_spacing_pt: f64) -> (String, f64) {
        let mut hex = String::with_capacity(visual_text.chars().count() * 4 + 2);
        hex.push('<');
        let mut total_1000: f64 = 0.0;
        let mut count = 0usize;
        for ch in visual_text.chars() {
            let cp = ch as u32;
            let gid = if cp <= 0xFFFF {
                self.cmap.get(&(cp as u16)).copied().unwrap_or(0)
            } else {
                0
            };
            let w = self.width_1000(gid);
            self.used_gids.entry(gid).or_insert((w, ch));
            total_1000 += w as f64;
            count += 1;
            let _ = write!(hex, "{gid:04X}");
        }
        hex.push('>');
        let extra = if count > 1 {
            (count - 1) as f64 * letter_spacing_pt
        } else {
            0.0
        };
        let width_pt = (total_1000 / 1000.0) * font_pt + extra;
        (hex, width_pt)
    }
}

// ---- Arabic Shaping (Presentation Forms-B + BiDi Visual Ordering) ----
fn arabic_forms(ch: char) -> Option<[char; 4]> {
    // [isolated, final, initial, medial]
    match ch {
        '\u{0621}' => Some(['\u{FE80}', '\u{FE80}', '\u{FE80}', '\u{FE80}']), // hamza
        '\u{0622}' => Some(['\u{FE81}', '\u{FE82}', '\u{FE81}', '\u{FE82}']), // alef madda
        '\u{0623}' => Some(['\u{FE83}', '\u{FE84}', '\u{FE83}', '\u{FE84}']), // alef hamza above
        '\u{0624}' => Some(['\u{FE85}', '\u{FE86}', '\u{FE85}', '\u{FE86}']), // waw hamza
        '\u{0625}' => Some(['\u{FE87}', '\u{FE88}', '\u{FE87}', '\u{FE88}']), // alef hamza below
        '\u{0626}' => Some(['\u{FE89}', '\u{FE8A}', '\u{FE8B}', '\u{FE8C}']), // yeh hamza
        '\u{0627}' => Some(['\u{FE8D}', '\u{FE8E}', '\u{FE8D}', '\u{FE8E}']), // alef
        '\u{0628}' => Some(['\u{FE8F}', '\u{FE90}', '\u{FE91}', '\u{FE92}']), // beh
        '\u{0629}' => Some(['\u{FE93}', '\u{FE94}', '\u{FE93}', '\u{FE94}']), // teh marbuta
        '\u{062A}' => Some(['\u{FE95}', '\u{FE96}', '\u{FE97}', '\u{FE98}']), // teh
        '\u{062B}' => Some(['\u{FE99}', '\u{FE9A}', '\u{FE9B}', '\u{FE9C}']), // theh
        '\u{062C}' => Some(['\u{FE9D}', '\u{FE9E}', '\u{FE9F}', '\u{FEA0}']), // jeem
        '\u{062D}' => Some(['\u{FEA1}', '\u{FEA2}', '\u{FEA3}', '\u{FEA4}']), // hah
        '\u{062E}' => Some(['\u{FEA5}', '\u{FEA6}', '\u{FEA7}', '\u{FEA8}']), // khah
        '\u{062F}' => Some(['\u{FEA9}', '\u{FEAA}', '\u{FEA9}', '\u{FEAA}']), // dal
        '\u{0630}' => Some(['\u{FEAB}', '\u{FEAC}', '\u{FEAB}', '\u{FEAC}']), // thal
        '\u{0631}' => Some(['\u{FEAD}', '\u{FEAE}', '\u{FEAD}', '\u{FEAE}']), // reh
        '\u{0632}' => Some(['\u{FEAF}', '\u{FEB0}', '\u{FEAF}', '\u{FEB0}']), // zain
        '\u{0633}' => Some(['\u{FEB1}', '\u{FEB2}', '\u{FEB3}', '\u{FEB4}']), // seen
        '\u{0634}' => Some(['\u{FEB5}', '\u{FEB6}', '\u{FEB7}', '\u{FEB8}']), // sheen
        '\u{0635}' => Some(['\u{FEB9}', '\u{FEBA}', '\u{FEBB}', '\u{FEBC}']), // sad
        '\u{0636}' => Some(['\u{FEBD}', '\u{FEBE}', '\u{FEBF}', '\u{FEC0}']), // dad
        '\u{0637}' => Some(['\u{FEC1}', '\u{FEC2}', '\u{FEC3}', '\u{FEC4}']), // tah
        '\u{0638}' => Some(['\u{FEC5}', '\u{FEC6}', '\u{FEC7}', '\u{FEC8}']), // zah
        '\u{0639}' => Some(['\u{FEC9}', '\u{FECA}', '\u{FECB}', '\u{FECC}']), // ain
        '\u{063A}' => Some(['\u{FECD}', '\u{FECE}', '\u{FECF}', '\u{FED0}']), // ghain
        '\u{0641}' => Some(['\u{FED1}', '\u{FED2}', '\u{FED3}', '\u{FED4}']), // feh
        '\u{0642}' => Some(['\u{FED5}', '\u{FED6}', '\u{FED7}', '\u{FED8}']), // qaf
        '\u{0643}' => Some(['\u{FED9}', '\u{FEDA}', '\u{FEDB}', '\u{FEDC}']), // kaf
        '\u{0644}' => Some(['\u{FEDD}', '\u{FEDE}', '\u{FEDF}', '\u{FEE0}']), // lam
        '\u{0645}' => Some(['\u{FEE1}', '\u{FEE2}', '\u{FEE3}', '\u{FEE4}']), // meem
        '\u{0646}' => Some(['\u{FEE5}', '\u{FEE6}', '\u{FEE7}', '\u{FEE8}']), // noon
        '\u{0647}' => Some(['\u{FEE9}', '\u{FEEA}', '\u{FEEB}', '\u{FEEC}']), // heh
        '\u{0648}' => Some(['\u{FEED}', '\u{FEEE}', '\u{FEED}', '\u{FEEE}']), // waw
        '\u{0649}' => Some(['\u{FEEF}', '\u{FEF0}', '\u{FEEF}', '\u{FEF0}']), // alef maksura
        '\u{064A}' => Some(['\u{FEF1}', '\u{FEF2}', '\u{FEF3}', '\u{FEF4}']), // yeh
        _ => None,
    }
}

fn arabic_connects_next(ch: char) -> bool {
    matches!(
        ch,
        '\u{0626}'
            | '\u{0628}'
            | '\u{062A}'..='\u{062E}'
            | '\u{0633}'..='\u{063A}'
            | '\u{0641}'..='\u{0647}'
            | '\u{064A}'
    )
}

fn is_arabic_letter(ch: char) -> bool {
    arabic_forms(ch).is_some()
}

fn is_arabic_diacritic(ch: char) -> bool {
    matches!(ch, '\u{064B}'..='\u{065F}' | '\u{0670}' | '\u{0640}')
}

fn is_rtl_char(ch: char) -> bool {
    matches!(ch, '\u{0600}'..='\u{06FF}' | '\u{FE70}'..='\u{FEFF}')
}

fn shape_arabic_visual(text: &str) -> String {
    let raw: Vec<char> = text.chars().filter(|&c| !is_arabic_diacritic(c) || c == '\u{0640}').collect();
    let mut shaped: Vec<(char, bool)> = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let ch = raw[i];
        let prev_connects = if i > 0 { arabic_connects_next(raw[i - 1]) } else { false };
        if ch == '\u{0644}' && i + 1 < raw.len() {
            let lig = match raw[i + 1] {
                '\u{0622}' => Some(('\u{FEF5}', '\u{FEF6}')),
                '\u{0623}' => Some(('\u{FEF7}', '\u{FEF8}')),
                '\u{0625}' => Some(('\u{FEF9}', '\u{FEFA}')),
                '\u{0627}' => Some(('\u{FEFB}', '\u{FEFC}')),
                _ => None,
            };
            if let Some((iso, fin)) = lig {
                shaped.push((if prev_connects { fin } else { iso }, true));
                i += 2;
                continue;
            }
        }
        if let Some(forms) = arabic_forms(ch) {
            let next_arabic = i + 1 < raw.len() && is_arabic_letter(raw[i + 1]);
            let can_next = arabic_connects_next(ch) && next_arabic;
            let idx = match (prev_connects, can_next) {
                (false, false) => 0,
                (true, false) => 1,
                (false, true) => 2,
                (true, true) => 3,
            };
            shaped.push((forms[idx], true));
        } else {
            shaped.push((ch, is_rtl_char(ch)));
        }
        i += 1;
    }

    // Visual BiDi: if any RTL character is present, order segments RTL cleanly while preserving LTR digits/ASCII
    if !shaped.iter().any(|&(_, rtl)| rtl) {
        return text.to_string();
    }

    let mut runs: Vec<(bool, Vec<char>)> = Vec::new();
    for &(c, rtl) in &shaped {
        let effective_rtl = if rtl {
            true
        } else if c == ' ' && runs.last().is_some_and(|(r, _)| *r) {
            true
        } else {
            false
        };
        if let Some((last_r, buf)) = runs.last_mut() {
            if *last_r == effective_rtl {
                buf.push(c);
                continue;
            }
        }
        runs.push((effective_rtl, vec![c]));
    }
    let mut out = String::with_capacity(text.len());
    for (rtl, mut chars) in runs.into_iter().rev() {
        if rtl {
            chars.reverse();
        }
        for c in chars {
            out.push(c);
        }
    }
    out
}

// ---- Helvetica Proportional Widths (ASCII 32..126 in 1/1000 em) ----
const HELVETICA_WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

fn measure_base14_pt(text: &str, font_family: &str, font_pt: f64, letter_spacing_pt: f64) -> f64 {
    let is_mono = font_family == "mono";
    let mut units = 0.0f64;
    let mut count = 0usize;
    for ch in text.chars() {
        let w = if is_mono {
            600.0
        } else {
            let b = ch as u32;
            if (32..=126).contains(&b) {
                HELVETICA_WIDTHS[(b - 32) as usize] as f64
            } else {
                556.0
            }
        };
        units += w;
        count += 1;
    }
    let extra = if count > 1 {
        (count - 1) as f64 * letter_spacing_pt
    } else {
        0.0
    };
    (units / 1000.0) * font_pt + extra
}

fn escape_pdf_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('(');
    for ch in s.chars() {
        match ch {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            c if (0x20..=0x7E).contains(&(c as u32)) => out.push(c),
            _ => out.push('?'),
        }
    }
    out.push(')');
    out
}

fn parse_hex_color(hex: Option<&str>, default: (f64, f64, f64)) -> (f64, f64, f64) {
    let Some(s) = hex else { return default };
    let t = s.trim().trim_start_matches('#');
    if t.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&t[0..2], 16),
            u8::from_str_radix(&t[2..4], 16),
            u8::from_str_radix(&t[4..6], 16),
        ) {
            return (r as f64 / 255.0, g as f64 / 255.0, b as f64 / 255.0);
        }
    }
    default
}

fn base14_font_key(family: &str, bold: bool, italic: bool) -> &'static str {
    match (family, bold, italic) {
        ("mono", false, false) => "F5",
        ("mono", true, false) => "F6",
        ("mono", false, true) => "F7",
        ("mono", true, true) => "F8",
        ("serif", false, false) => "F9",
        ("serif", true, false) => "F10",
        ("serif", false, true) => "F11",
        ("serif", true, true) => "F12",
        (_, false, false) => "F1",
        (_, true, false) => "F2",
        (_, false, true) => "F3",
        (_, true, true) => "F4",
    }
}

fn fmt_dur_ar(sec: i64) -> String {
    if sec <= 0 {
        return "مفتوح".to_string();
    }
    let d = sec / 86400;
    let h = (sec % 86400) / 3600;
    let m = (sec % 3600) / 60;
    let mut parts = Vec::new();
    if d > 0 {
        parts.push(format!("{d} يوم"));
    }
    if h > 0 {
        parts.push(format!("{h} س"));
    }
    if m > 0 && d == 0 {
        parts.push(format!("{m} د"));
    }
    if parts.is_empty() {
        format!("{sec} ث")
    } else {
        parts.join(" ")
    }
}

fn fmt_bytes_short(b: i64) -> String {
    if b <= 0 {
        return "مفتوح".to_string();
    }
    let kb = 1024.0;
    let mb = kb * 1024.0;
    let gb = mb * 1024.0;
    let f = b as f64;
    if f >= gb {
        format!("{:.2} GB", f / gb)
    } else if f >= mb {
        format!("{:.1} MB", f / mb)
    } else {
        format!("{} KB", (b / 1024).max(1))
    }
}

fn fmt_date_ymd(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "2026-01-01".to_string())
}

struct PdfFontsState {
    regular: Option<EmbeddedTtf>,
    bold: Option<EmbeddedTtf>,
}

impl PdfFontsState {
    fn draw_text_centered(
        &mut self,
        stream: &mut String,
        text: &str,
        cx_pt: f64,
        cy_pt: f64,
        font_family: &str,
        font_pt: f64,
        bold: bool,
        italic: bool,
        color: (f64, f64, f64),
        letter_spacing_pt: f64,
        data_dir: &Path,
    ) {
        let has_invis = text.chars().any(|c| {
            matches!(
                c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
        });
        let cleaned: std::borrow::Cow<'_, str> = if has_invis {
            std::borrow::Cow::Owned(
                text.chars()
                    .filter(|&c| {
                        !matches!(
                            c,
                            '\u{200B}'..='\u{200F}'
                                | '\u{202A}'..='\u{202E}'
                                | '\u{2066}'..='\u{2069}'
                                | '\u{FEFF}'
                        )
                    })
                    .collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(text)
        };
        let text = cleaned.as_ref();
        if text.is_empty() {
            return;
        }
        let baseline_y = cy_pt - font_pt * 0.32;
        let is_pure_ascii = text.chars().all(|c| (0x20..=0x7E).contains(&(c as u32)));

        if is_pure_ascii {
            let fkey = base14_font_key(font_family, bold, italic);
            let w_pt = measure_base14_pt(text, font_family, font_pt, letter_spacing_pt);
            let x_pt = cx_pt - w_pt / 2.0;
            let esc = escape_pdf_ascii(text);
            if letter_spacing_pt.abs() > 0.001 {
                let _ = writeln!(
                    stream,
                    "BT /{fkey} {font_pt:.2} Tf {:.3} {:.3} {:.3} rg {:.2} Tc {x_pt:.2} {baseline_y:.2} Td {esc} Tj 0 Tc ET",
                    color.0, color.1, color.2, letter_spacing_pt
                );
            } else {
                let _ = writeln!(
                    stream,
                    "BT /{fkey} {font_pt:.2} Tf {:.3} {:.3} {:.3} rg {x_pt:.2} {baseline_y:.2} Td {esc} Tj ET",
                    color.0, color.1, color.2
                );
            }
            return;
        }

        // Lazy-load TTF only when non-ASCII / Arabic text is rendered
        let use_bold = if bold {
            if self.bold.is_none() {
                self.bold = EmbeddedTtf::try_load(data_dir, true);
            }
            self.bold.is_some()
        } else {
            false
        };
        if !use_bold && self.regular.is_none() {
            self.regular = EmbeddedTtf::try_load(data_dir, false);
        }

        let ttf_opt = if use_bold {
            self.bold.as_mut()
        } else {
            self.regular.as_mut()
        };
        if let Some(ttf) = ttf_opt {
            let visual = shape_arabic_visual(text);
            let (hex_str, w_pt) = ttf.encode_visual_and_measure(&visual, font_pt, letter_spacing_pt);
            let x_pt = cx_pt - w_pt / 2.0;
            let fkey = if use_bold { "FArB" } else { "FArR" };
            if letter_spacing_pt.abs() > 0.001 {
                let _ = writeln!(
                    stream,
                    "BT /{fkey} {font_pt:.2} Tf {:.3} {:.3} {:.3} rg {:.2} Tc {x_pt:.2} {baseline_y:.2} Td {hex_str} Tj 0 Tc ET",
                    color.0, color.1, color.2, letter_spacing_pt
                );
            } else {
                let _ = writeln!(
                    stream,
                    "BT /{fkey} {font_pt:.2} Tf {:.3} {:.3} {:.3} rg {x_pt:.2} {baseline_y:.2} Td {hex_str} Tj ET",
                    color.0, color.1, color.2
                );
            }
        } else {
            // Fallback to ASCII-safe approximation if no system font exists (e.g. minimal embedded env)
            let ascii_only: String = text
                .chars()
                .filter(|c| (0x20..=0x7E).contains(&(*c as u32)))
                .collect();
            let fallback = if ascii_only.trim().is_empty() { "?" } else { ascii_only.trim() };
            let fkey = base14_font_key(font_family, bold, italic);
            let w_pt = measure_base14_pt(fallback, font_family, font_pt, 0.0);
            let x_pt = cx_pt - w_pt / 2.0;
            let esc = escape_pdf_ascii(fallback);
            let _ = writeln!(
                stream,
                "BT /{fkey} {font_pt:.2} Tf {:.3} {:.3} {:.3} rg {x_pt:.2} {baseline_y:.2} Td {esc} Tj ET",
                color.0, color.1, color.2
            );
        }
    }
}

fn json_f64(val: &Value, key: &str, default: f64) -> f64 {
    match val.get(key) {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(default),
        _ => default,
    }
}

fn json_bool(val: &Value, key: &str, default: bool) -> bool {
    match val.get(key) {
        Some(Value::Bool(b)) => *b,
        _ => default,
    }
}

struct A4LayoutMetrics {
    margin_top_mm: f64,
    gap_x_mm: f64,
    gap_y_mm: f64,
    card_w_mm: f64,
    card_h_mm: f64,
    cols: usize,
    per_page: usize,
    grid_left_mm: f64,
}

fn compute_a4_layout(cfg: &Value, ttype: &str) -> A4LayoutMetrics {
    let norm = match ttype {
        "a4_grid" | "a4_image_overlay" | "" => "a4_scratch",
        other => other,
    };
    let is_simple = norm == "simple_data";
    let is_table = norm == "a4_table";

    let margin_side_mm = json_f64(cfg, "margin_side_mm", if is_simple { 5.0 } else { 7.0 }).max(0.0);
    let margin_top_mm = json_f64(cfg, "margin_top_mm", if is_simple { 6.0 } else { 8.0 }).max(0.0);
    let gap_x_mm = json_f64(cfg, "gap_x_mm", if is_simple { 0.0 } else { 3.0 }).max(0.0);
    let gap_y_mm = json_f64(cfg, "gap_y_mm", if is_simple { 0.0 } else { 3.0 }).max(0.0);
    let avail_w = (A4_W_MM - 2.0 * margin_side_mm).max(20.0);
    let avail_h = (A4_H_MM - 2.0 * margin_top_mm).max(20.0);

    let (card_w_mm, card_h_mm, cols) = if is_simple {
        let cw = json_f64(cfg, "card_width_mm", 50.0).max(20.0);
        let ch = json_f64(cfg, "card_height_mm", 14.2).max(10.0);
        let c = ((avail_w + gap_x_mm + 1e-6) / (cw + gap_x_mm)).floor().max(1.0) as usize;
        (cw, ch, c)
    } else if is_table {
        let manual_w = json_f64(cfg, "manual_card_width_mm", 0.0);
        let req_cols = json_f64(cfg, "columns", 4.0).clamp(1.0, 10.0) as usize;
        let cw = if manual_w > 0.0 {
            manual_w
        } else {
            (((avail_w - gap_x_mm * (req_cols.saturating_sub(1) as f64)) / req_cols as f64) * 10.0).floor() / 10.0
        };
        let rows_len = cfg
            .get("rows")
            .and_then(|r| r.as_array())
            .map(|a| a.iter().filter(|x| json_bool(x, "enabled", true)).count())
            .unwrap_or(8)
            .max(1);
        let pad = cfg
            .get("center_split")
            .map(|cs| json_f64(cs, "cell_padding_px", 3.0))
            .unwrap_or(3.0);
        let fz = json_f64(cfg, "font_size", 10.0);
        let est_px = rows_len as f64 * (fz * 1.4 + pad * 2.0 + 2.0) + 8.0;
        let ch = ((est_px * 0.264583 * 10.0).round() / 10.0).max(10.0);
        let c = if manual_w > 0.0 {
            ((avail_w + gap_x_mm + 1e-6) / (cw + gap_x_mm)).floor().max(1.0) as usize
        } else {
            req_cols
        };
        (cw, ch, c)
    } else if norm == "thermal_58" || norm == "thermal_80" {
        let cw = if norm == "thermal_58" { 50.0 } else { 70.0 };
        let ch = 34.0;
        let c = ((avail_w + gap_x_mm + 1e-6) / (cw + gap_x_mm)).floor().max(1.0) as usize;
        (cw, ch, c)
    } else {
        let cw = json_f64(cfg, "card_width_mm", 64.0).max(20.0);
        let ch = json_f64(cfg, "card_height_mm", 42.0).max(10.0);
        let c = ((avail_w + gap_x_mm + 1e-6) / (cw + gap_x_mm)).floor().max(1.0) as usize;
        (cw, ch, c)
    };

    let rows = ((avail_h + gap_y_mm + 1e-6) / (card_h_mm + gap_y_mm))
        .floor()
        .max(1.0) as usize;
    let total_grid_w = cols as f64 * card_w_mm + cols.saturating_sub(1) as f64 * gap_x_mm;
    let grid_left_mm = margin_side_mm + ((avail_w - total_grid_w) / 2.0).max(0.0);

    A4LayoutMetrics {
        margin_top_mm,
        gap_x_mm,
        gap_y_mm,
        card_w_mm,
        card_h_mm,
        cols,
        per_page: cols * rows,
        grid_left_mm,
    }
}

fn format_card_field_text(
    key: &str,
    field: &Value,
    card: &PrintVoucherCard,
    global_labels_on: bool,
    global_show_unit: bool,
    currency: &str,
) -> Option<String> {
    let show_unit = global_show_unit && json_bool(field, "show_unit", true);
    let allow_label = global_labels_on && json_bool(field, "show_label", false);
    let label_str = field.get("label").and_then(|v| v.as_str()).unwrap_or("");

    let is_text = matches!(key, "text1" | "text2" | "text3");
    if is_text {
        let txt = field.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
        return if txt.is_empty() { None } else { Some(txt.to_string()) };
    }

    let raw_val = match key {
        "username" => card.username.clone(),
        "password" => card.password.clone().unwrap_or_default(),
        "serial" => card.serial_no.to_string(),
        "batch" => card.batch_code.clone(),
        "print_count" => card.print_count.max(1).to_string(),
        "print_date" => fmt_date_ymd(card.created_at),
        "pos" => card.pos_name.clone().unwrap_or_default(),
        "profile" => card.profile_name.clone(),
        "price" => {
            let p = if (card.price - card.price.round()).abs() < 0.001 {
                format!("{}", card.price.round() as i64)
            } else {
                format!("{:.2}", card.price)
            };
            if show_unit {
                format!("{p} {currency}")
            } else {
                p
            }
        }
        "uptime" => {
            if card.uptime_limit_sec > 0 {
                if show_unit {
                    fmt_dur_ar(card.uptime_limit_sec)
                } else {
                    (card.uptime_limit_sec / 60).to_string()
                }
            } else {
                "مفتوح".to_string()
            }
        }
        "validity" => {
            if card.validity_sec > 0 {
                if show_unit {
                    fmt_dur_ar(card.validity_sec)
                } else {
                    (card.validity_sec / 3600).to_string()
                }
            } else {
                "مفتوحة".to_string()
            }
        }
        "quota" => {
            if card.quota_limit_bytes > 0 {
                if show_unit {
                    fmt_bytes_short(card.quota_limit_bytes)
                } else {
                    (card.quota_limit_bytes / 1_048_576).to_string()
                }
            } else {
                "مفتوح".to_string()
            }
        }
        _ => String::new(),
    };

    if raw_val.trim().is_empty() {
        return None;
    }
    if allow_label && !label_str.is_empty() {
        if label_str == "#" {
            Some(format!("#{raw_val}"))
        } else {
            Some(format!("{label_str} {raw_val}"))
        }
    } else {
        Some(raw_val)
    }
}

pub fn generate_batch_pdf(batch: &BatchPrintResponse, tpl: &PdfTemplateInput) -> Result<Vec<u8>> {
    let cfg = &tpl.config_json;
    let norm_type = match tpl.template_type.as_str() {
        "a4_grid" | "a4_image_overlay" | "" => "a4_scratch",
        other => other,
    };
    let layout = compute_a4_layout(cfg, norm_type);
    let enable_bg = json_bool(cfg, "enable_bg", true);

    let front_img = if norm_type == "a4_scratch" && enable_bg {
        match &tpl.front_image_bytes {
            Some(b) if !b.is_empty() => Some(parse_image(b)?),
            _ => None,
        }
    } else {
        None
    };
    let back_img = if norm_type == "a4_scratch" && enable_bg {
        match &tpl.back_image_bytes {
            Some(b) if !b.is_empty() => Some(parse_image(b)?),
            _ => None,
        }
    } else {
        None
    };
    let logo_img = if norm_type == "a4_scratch" {
        match &tpl.logo_image_bytes {
            Some(b) if !b.is_empty() => Some(parse_image(b)?),
            _ => None,
        }
    } else {
        None
    };

    let global_labels_on = json_bool(cfg, "global_show_labels", false);
    let global_show_unit = json_bool(cfg, "show_unit", true);
    let show_border = json_bool(cfg, "show_border", true);
    let cut_marks = json_bool(cfg, "cut_marks", true);
    let border_w_pt = json_f64(cfg, "border_width_px", 1.0).max(0.4) * 0.75;
    let border_color = parse_hex_color(
        cfg.get("border_color")
            .or_else(|| cfg.get("accent_color"))
            .and_then(|v| v.as_str()),
        (0.055, 0.647, 0.914),
    );
    let fields_obj = cfg.get("fields").and_then(|v| v.as_object());
    let has_back_fields = fields_obj.is_some_and(|map| {
        map.values().any(|f| {
            json_bool(f, "show", false)
                && f.get("side").and_then(|s| s.as_str()).unwrap_or("front") == "back"
        })
    });
    let need_duplex = norm_type == "a4_scratch"
        && json_bool(cfg, "duplex", false)
        && (back_img.is_some() || has_back_fields);

    let mut fonts = PdfFontsState {
        regular: None,
        bold: None,
    };

    let per_page = layout.per_page.max(1);
    let total_pages = batch.cards.len().div_ceil(per_page).max(1);
    let mut compressed_pages: Vec<Vec<u8>> = Vec::with_capacity(if need_duplex { total_pages * 2 } else { total_pages });

    let page_num_cfg = cfg.get("page_number");
    let show_page_num = if norm_type == "simple_data" {
        page_num_cfg.is_some_and(|p| json_bool(p, "show", false))
    } else {
        page_num_cfg.map(|p| json_bool(p, "show", true)).unwrap_or(false)
    };
    let page_note_cfg = cfg.get("page_note");
    let show_page_note = page_note_cfg.is_some_and(|p| json_bool(p, "show", false));

    let field_order = [
        "username", "password", "profile", "price", "uptime", "quota", "validity", "pos",
        "serial", "batch", "print_count", "print_date", "text1", "text2", "text3",
    ];

    for p in 0..total_pages {
        let start = p * per_page;
        let end = (start + per_page).min(batch.cards.len());
        let slice = &batch.cards[start..end];

        let mut stream = String::with_capacity(slice.len() * 192);
        // Solid white page background for true color saturation
        let _ = writeln!(
            stream,
            "q 1 1 1 rg 0 0 {:.2} {:.2} re f Q",
            A4_W_MM * MM_TO_PT,
            A4_H_MM * MM_TO_PT
        );

        for (idx, card) in slice.iter().enumerate() {
            let col = idx % layout.cols;
            let row = idx / layout.cols;
            let left_mm = layout.grid_left_mm + col as f64 * (layout.card_w_mm + layout.gap_x_mm);
            let top_mm = layout.margin_top_mm + row as f64 * (layout.card_h_mm + layout.gap_y_mm);
            let x_pt = left_mm * MM_TO_PT;
            let w_pt = layout.card_w_mm * MM_TO_PT;
            let h_pt = layout.card_h_mm * MM_TO_PT;
            let y_bottom_pt = (A4_H_MM - top_mm - layout.card_h_mm) * MM_TO_PT;
            let y_top_pt = (A4_H_MM - top_mm) * MM_TO_PT;

            if norm_type == "simple_data" {
                let _ = writeln!(
                    stream,
                    "q 0.55 w 0.392 0.455 0.545 RG {:.2} {:.2} {:.2} {:.2} re S Q",
                    x_pt, y_bottom_pt, w_pt, h_pt
                );
                let has_pw = card.password.as_deref().is_some_and(|s| !s.trim().is_empty());
                let cx = x_pt + w_pt / 2.0;
                if has_pw {
                    let pw = card.password.as_deref().unwrap_or("");
                    fonts.draw_text_centered(
                        &mut stream,
                        &card.username,
                        cx,
                        y_bottom_pt + h_pt * 0.62,
                        "mono",
                        11.5 * 0.75,
                        true,
                        false,
                        (0.008, 0.024, 0.090),
                        0.0,
                        &tpl.data_dir,
                    );
                    fonts.draw_text_centered(
                        &mut stream,
                        pw,
                        cx,
                        y_bottom_pt + h_pt * 0.28,
                        "mono",
                        8.5 * 0.75,
                        false,
                        false,
                        (0.20, 0.255, 0.333),
                        0.0,
                        &tpl.data_dir,
                    );
                } else {
                    fonts.draw_text_centered(
                        &mut stream,
                        &card.username,
                        cx,
                        y_bottom_pt + h_pt * 0.50,
                        "mono",
                        13.0 * 0.75,
                        true,
                        false,
                        (0.008, 0.024, 0.090),
                        0.0,
                        &tpl.data_dir,
                    );
                }
                continue;
            }

            if norm_type == "a4_table" {
                let _ = writeln!(
                    stream,
                    "q {:.2} w {:.3} {:.3} {:.3} RG {:.2} {:.2} {:.2} {:.2} re S Q",
                    border_w_pt, border_color.0, border_color.1, border_color.2, x_pt, y_bottom_pt, w_pt, h_pt
                );
                let fz_pt = json_f64(cfg, "font_size", 10.0) * 0.75;
                let rows_arr = cfg.get("rows").and_then(|v| v.as_array());
                let enabled_keys: Vec<(&str, String)> = if let Some(arr) = rows_arr {
                    arr.iter()
                        .filter(|r| json_bool(r, "enabled", true))
                        .filter_map(|r| {
                            let k = r.get("key").and_then(|v| v.as_str()).unwrap_or("");
                            let txt = if k.starts_with("text") {
                                r.get("value").or_else(|| r.get("label")).and_then(|v| v.as_str()).unwrap_or("").to_string()
                            } else {
                                let lbl = r.get("label").and_then(|v| v.as_str()).unwrap_or("");
                                let val_str = match k {
                                    "username" => card.username.clone(),
                                    "password" => card.password.clone().unwrap_or_default(),
                                    "uptime" => if card.uptime_limit_sec > 0 { fmt_dur_ar(card.uptime_limit_sec) } else { "مفتوح".into() },
                                    "validity" => if card.validity_sec > 0 { fmt_dur_ar(card.validity_sec) } else { "مفتوحة".into() },
                                    "quota" => if card.quota_limit_bytes > 0 { fmt_bytes_short(card.quota_limit_bytes) } else { "مفتوح".into() },
                                    "price" => format!("{:.0} {}", card.price, tpl.currency),
                                    "pos" => card.pos_name.clone().unwrap_or_default(),
                                    "serial" => card.serial_no.to_string(),
                                    _ => String::new(),
                                };
                                if global_labels_on && !lbl.is_empty() {
                                    format!("{lbl}: {val_str}")
                                } else {
                                    val_str
                                }
                            };
                            if txt.trim().is_empty() { None } else { Some((k, txt)) }
                        })
                        .collect()
                } else {
                    vec![("username", card.username.clone())]
                };
                let n = enabled_keys.len().max(1);
                let row_h_pt = h_pt / n as f64;
                for (ri, (rk, rtext)) in enabled_keys.iter().enumerate() {
                    if ri > 0 {
                        let line_y = y_top_pt - ri as f64 * row_h_pt;
                        let _ = writeln!(
                            stream,
                            "q 0.45 w {:.3} {:.3} {:.3} RG {:.2} {:.2} m {:.2} {:.2} l S Q",
                            border_color.0, border_color.1, border_color.2, x_pt, line_y, x_pt + w_pt, line_y
                        );
                    }
                    let fam = if matches!(*rk, "username" | "password" | "serial") { "mono" } else { "sans" };
                    fonts.draw_text_centered(
                        &mut stream,
                        rtext,
                        x_pt + w_pt / 2.0,
                        y_top_pt - (ri as f64 + 0.5) * row_h_pt,
                        fam,
                        fz_pt,
                        *rk == "username" || rk.starts_with("text"),
                        false,
                        (0.059, 0.090, 0.165),
                        0.0,
                        &tpl.data_dir,
                    );
                }
                continue;
            }

            // a4_scratch / thermal card rendered cleanly in A4 coordinates
            if front_img.is_some() {
                let _ = writeln!(
                    stream,
                    "q {:.3} 0 0 {:.3} {:.3} {:.3} cm /ImF Do Q",
                    w_pt, h_pt, x_pt, y_bottom_pt
                );
            }

            if show_border {
                let _ = writeln!(
                    stream,
                    "q {:.2} w {:.3} {:.3} {:.3} RG {:.2} {:.2} {:.2} {:.2} re S Q",
                    border_w_pt, border_color.0, border_color.1, border_color.2, x_pt, y_bottom_pt, w_pt, h_pt
                );
            } else if cut_marks {
                let _ = writeln!(
                    stream,
                    "q 0.4 w [2 2] 0 d 0.55 0.60 0.68 RG {:.2} {:.2} {:.2} {:.2} re S Q",
                    x_pt, y_bottom_pt, w_pt, h_pt
                );
            }

            if let Some(map) = fields_obj {
                if logo_img.is_some() {
                    if let Some(lf) = map.get("logo") {
                        let side = lf.get("side").and_then(|v| v.as_str()).unwrap_or("front");
                        if json_bool(lf, "show", false) && side == "front" {
                            let lw_pt = json_f64(lf, "w_mm", 10.0) * MM_TO_PT;
                            let lh_pt = json_f64(lf, "h_mm", 10.0) * MM_TO_PT;
                            let lcx = x_pt + (json_f64(lf, "x", 84.0) / 100.0) * w_pt;
                            let lcy = y_top_pt - (json_f64(lf, "y", 14.0) / 100.0) * h_pt;
                            let _ = writeln!(
                                stream,
                                "q {:.3} 0 0 {:.3} {:.3} {:.3} cm /ImL Do Q",
                                lw_pt, lh_pt, lcx - lw_pt / 2.0, lcy - lh_pt / 2.0
                            );
                        }
                    }
                }

                for fk in &field_order {
                    let Some(f) = map.get(*fk) else { continue };
                    let side = f.get("side").and_then(|v| v.as_str()).unwrap_or("front");
                    if !json_bool(f, "show", false) || side != "front" {
                        continue;
                    }
                    let Some(txt) = format_card_field_text(
                        fk,
                        f,
                        card,
                        global_labels_on,
                        global_show_unit,
                        &tpl.currency,
                    ) else {
                        continue;
                    };
                    let fx_pct = json_f64(f, "x", 50.0);
                    let fy_pct = json_f64(f, "y", 50.0);
                    let font_pt = json_f64(f, "size", 10.0) * 0.75;
                    let fw = json_f64(f, "font_weight", if json_bool(f, "bold", false) { 800.0 } else { 500.0 });
                    let bold = fw >= 700.0 || json_bool(f, "bold", false);
                    let italic = json_bool(f, "italic", false);
                    let family = f.get("font").and_then(|v| v.as_str()).unwrap_or("sans");
                    let color = parse_hex_color(
                        f.get("color").and_then(|v| v.as_str()),
                        (0.059, 0.090, 0.165),
                    );
                    let ls_pt = json_f64(f, "letter_spacing", 0.0) * 0.75;
                    let cx_pt = x_pt + (fx_pct / 100.0) * w_pt;
                    let cy_pt = y_top_pt - (fy_pct / 100.0) * h_pt;

                    fonts.draw_text_centered(
                        &mut stream,
                        &txt,
                        cx_pt,
                        cy_pt,
                        family,
                        font_pt,
                        bold,
                        italic,
                        color,
                        ls_pt,
                        &tpl.data_dir,
                    );
                }
            }
        }

        if show_page_num {
            let pnum = page_num_cfg.unwrap();
            let px = (json_f64(pnum, "x", 50.0) / 100.0) * A4_W_MM * MM_TO_PT;
            let py = (1.0 - json_f64(pnum, "y", 97.0) / 100.0) * A4_H_MM * MM_TO_PT;
            let pfz = json_f64(pnum, "size", 9.0) * 0.75;
            let label = format!("{} / {}", p + 1, total_pages);
            fonts.draw_text_centered(
                &mut stream,
                &label,
                px,
                py,
                "sans",
                pfz,
                true,
                false,
                (0.20, 0.255, 0.333),
                0.0,
                &tpl.data_dir,
            );
        }

        if show_page_note {
            let pnote = page_note_cfg.unwrap();
            let mode = pnote.get("mode").and_then(|v| v.as_str()).unwrap_or("batch_pos_date");
            let note_text = if mode == "custom" {
                pnote.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string()
            } else {
                let d_str = fmt_date_ymd(batch.created_at);
                if let Some(ref pn) = batch.pos_name {
                    format!("{} - {} - {}", batch.batch_code, pn, d_str)
                } else {
                    format!("{} - {}", batch.batch_code, d_str)
                }
            };
            if !note_text.trim().is_empty() {
                let px = (json_f64(pnote, "x", 18.0) / 100.0) * A4_W_MM * MM_TO_PT;
                let py = (1.0 - json_f64(pnote, "y", 4.0) / 100.0) * A4_H_MM * MM_TO_PT;
                let pfz = json_f64(pnote, "size", 9.0) * 0.75;
                fonts.draw_text_centered(
                    &mut stream,
                    &note_text,
                    px,
                    py,
                    "sans",
                    pfz,
                    true,
                    false,
                    (0.20, 0.255, 0.333),
                    0.0,
                    &tpl.data_dir,
                );
            }
        }

        compressed_pages.push(zlib_compress(stream.as_bytes())?);

        // Duplex back page (mirrored columns for double-sided sheet alignment)
        if need_duplex {
            let mut bstream = String::with_capacity(slice.len() * 128);
            let _ = writeln!(
                bstream,
                "q 1 1 1 rg 0 0 {:.2} {:.2} re f Q",
                A4_W_MM * MM_TO_PT,
                A4_H_MM * MM_TO_PT
            );
            for (idx, card) in slice.iter().enumerate() {
                let orig_col = idx % layout.cols;
                let mirror_col = layout.cols.saturating_sub(1).saturating_sub(orig_col);
                let row = idx / layout.cols;
                let left_mm =
                    layout.grid_left_mm + mirror_col as f64 * (layout.card_w_mm + layout.gap_x_mm);
                let top_mm =
                    layout.margin_top_mm + row as f64 * (layout.card_h_mm + layout.gap_y_mm);
                let x_pt = left_mm * MM_TO_PT;
                let w_pt = layout.card_w_mm * MM_TO_PT;
                let h_pt = layout.card_h_mm * MM_TO_PT;
                let y_bottom_pt = (A4_H_MM - top_mm - layout.card_h_mm) * MM_TO_PT;
                let y_top_pt = (A4_H_MM - top_mm) * MM_TO_PT;

                if back_img.is_some() {
                    let _ = writeln!(
                        bstream,
                        "q {:.3} 0 0 {:.3} {:.3} {:.3} cm /ImB Do Q",
                        w_pt, h_pt, x_pt, y_bottom_pt
                    );
                }
                if show_border {
                    let _ = writeln!(
                        bstream,
                        "q {:.2} w {:.3} {:.3} {:.3} RG {:.2} {:.2} {:.2} {:.2} re S Q",
                        border_w_pt, border_color.0, border_color.1, border_color.2, x_pt, y_bottom_pt, w_pt, h_pt
                    );
                } else if cut_marks {
                    let _ = writeln!(
                        bstream,
                        "q 0.4 w [2 2] 0 d 0.55 0.60 0.68 RG {:.2} {:.2} {:.2} {:.2} re S Q",
                        x_pt, y_bottom_pt, w_pt, h_pt
                    );
                }
                if let Some(map) = fields_obj {
                    if logo_img.is_some() {
                        if let Some(lf) = map.get("logo") {
                            let side = lf.get("side").and_then(|v| v.as_str()).unwrap_or("front");
                            if json_bool(lf, "show", false) && side == "back" {
                                let lw_pt = json_f64(lf, "w_mm", 10.0) * MM_TO_PT;
                                let lh_pt = json_f64(lf, "h_mm", 10.0) * MM_TO_PT;
                                let lcx = x_pt + (json_f64(lf, "x", 84.0) / 100.0) * w_pt;
                                let lcy = y_top_pt - (json_f64(lf, "y", 14.0) / 100.0) * h_pt;
                                let _ = writeln!(
                                    bstream,
                                    "q {:.3} 0 0 {:.3} {:.3} {:.3} cm /ImL Do Q",
                                    lw_pt, lh_pt, lcx - lw_pt / 2.0, lcy - lh_pt / 2.0
                                );
                            }
                        }
                    }
                    for fk in &field_order {
                        let Some(f) = map.get(*fk) else { continue };
                        let side = f.get("side").and_then(|v| v.as_str()).unwrap_or("front");
                        if !json_bool(f, "show", false) || side != "back" {
                            continue;
                        }
                        let Some(txt) = format_card_field_text(
                            fk,
                            f,
                            card,
                            global_labels_on,
                            global_show_unit,
                            &tpl.currency,
                        ) else {
                            continue;
                        };
                        let font_pt = json_f64(f, "size", 10.0) * 0.75;
                        let fw = json_f64(f, "font_weight", if json_bool(f, "bold", false) { 800.0 } else { 500.0 });
                        let bold = fw >= 700.0 || json_bool(f, "bold", false);
                        let italic = json_bool(f, "italic", false);
                        let family = f.get("font").and_then(|v| v.as_str()).unwrap_or("sans");
                        let color = parse_hex_color(
                            f.get("color").and_then(|v| v.as_str()),
                            (0.059, 0.090, 0.165),
                        );
                        let ls_pt = json_f64(f, "letter_spacing", 0.0) * 0.75;
                        let cx_pt = x_pt + (json_f64(f, "x", 50.0) / 100.0) * w_pt;
                        let cy_pt = y_top_pt - (json_f64(f, "y", 50.0) / 100.0) * h_pt;
                        fonts.draw_text_centered(
                            &mut bstream,
                            &txt,
                            cx_pt,
                            cy_pt,
                            family,
                            font_pt,
                            bold,
                            italic,
                            color,
                            ls_pt,
                            &tpl.data_dir,
                        );
                    }
                }
            }
            compressed_pages.push(zlib_compress(bstream.as_bytes())?);
        }
    }

    assemble_pdf_document(
        &compressed_pages,
        front_img.as_ref(),
        back_img.as_ref(),
        logo_img.as_ref(),
        fonts.regular.as_ref(),
        fonts.bold.as_ref(),
    )
}

fn push_icc_profile(
    objs: &mut Vec<Vec<u8>>,
    n: u8,
    alternate: &str,
    icc_compressed: &[u8],
) -> u32 {
    let hdr = format!(
        "<< /N {n} /Alternate {alternate} /Filter /FlateDecode /Length {} >>\nstream\n",
        icc_compressed.len()
    );
    let mut body = Vec::with_capacity(hdr.len() + icc_compressed.len() + 12);
    body.extend_from_slice(hdr.as_bytes());
    body.extend_from_slice(icc_compressed);
    body.extend_from_slice(b"\nendstream");
    objs.push(body);
    objs.len() as u32
}

fn push_image_xobject(objs: &mut Vec<Vec<u8>>, img: &DecodedImage) -> u32 {
    match img {
        DecodedImage::Jpeg {
            width,
            height,
            components,
            adobe_app14_cmyk,
            icc_compressed,
            raw,
        } => {
            let cs_entry = match icc_compressed {
                Some((n, alt, ref icc_bytes)) => {
                    let icc_id = push_icc_profile(objs, *n, alt, icc_bytes);
                    format!("[/ICCBased {icc_id} 0 R]")
                }
                None => match components {
                    1 => "/DeviceGray",
                    4 => "/DeviceCMYK",
                    _ => "/DeviceRGB",
                }
                .to_string(),
            };
            let decode_entry = if *components == 4 && *adobe_app14_cmyk {
                " /Decode [1 0 1 0 1 0 1 0]"
            } else {
                ""
            };
            let hdr = format!(
                "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace {cs_entry}{decode_entry} /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
                raw.len()
            );
            let mut body = Vec::with_capacity(hdr.len() + raw.len() + 12);
            body.extend_from_slice(hdr.as_bytes());
            body.extend_from_slice(raw);
            body.extend_from_slice(b"\nendstream");
            objs.push(body);
            objs.len() as u32
        }
        DecodedImage::Flate {
            width,
            height,
            color_space,
            compressed,
            alpha_compressed,
            icc_compressed,
        } => {
            let cs_entry = match icc_compressed {
                Some((n, alt, ref icc_bytes)) => {
                    let icc_id = push_icc_profile(objs, *n, alt, icc_bytes);
                    format!("[/ICCBased {icc_id} 0 R]")
                }
                None => (*color_space).to_string(),
            };
            let smask_obj = if let Some(ac) = alpha_compressed {
                let ahdr = format!(
                    "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
                    ac.len()
                );
                let mut abody = Vec::with_capacity(ahdr.len() + ac.len() + 12);
                abody.extend_from_slice(ahdr.as_bytes());
                abody.extend_from_slice(ac);
                abody.extend_from_slice(b"\nendstream");
                objs.push(abody);
                Some(objs.len() as u32)
            } else {
                None
            };
            let smask_entry = smask_obj
                .map(|id| format!(" /SMask {id} 0 R"))
                .unwrap_or_default();
            let hdr = format!(
                "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace {cs_entry} /BitsPerComponent 8 /Filter /FlateDecode{smask_entry} /Length {} >>\nstream\n",
                compressed.len()
            );
            let mut body = Vec::with_capacity(hdr.len() + compressed.len() + 12);
            body.extend_from_slice(hdr.as_bytes());
            body.extend_from_slice(compressed);
            body.extend_from_slice(b"\nendstream");
            objs.push(body);
            objs.len() as u32
        }
    }
}

fn push_embedded_ttf_font(objs: &mut Vec<Vec<u8>>, ttf: &EmbeddedTtf) -> Result<u32> {
    let font_stream = zlib_compress_default(&ttf.ttf_bytes)?;
    let fs_hdr = format!(
        "<< /Length {} /Length1 {} /Filter /FlateDecode >>\nstream\n",
        font_stream.len(),
        ttf.ttf_bytes.len()
    );
    let mut fs_body = Vec::with_capacity(fs_hdr.len() + font_stream.len() + 12);
    fs_body.extend_from_slice(fs_hdr.as_bytes());
    fs_body.extend_from_slice(&font_stream);
    fs_body.extend_from_slice(b"\nendstream");
    objs.push(fs_body);
    let font_file2_id = objs.len() as u32;

    let scale = 1000.0 / ttf.units_per_em as f64;
    let fd_str = format!(
        "<< /Type /FontDescriptor /FontName /{} /Flags 32 /FontBBox [{} {} {} {}] /ItalicAngle 0 /Ascent {} /Descent {} /CapHeight 720 /StemV 80 /FontFile2 {} 0 R >>",
        ttf.post_name,
        (ttf.bbox[0] as f64 * scale) as i32,
        (ttf.bbox[1] as f64 * scale) as i32,
        (ttf.bbox[2] as f64 * scale) as i32,
        (ttf.bbox[3] as f64 * scale) as i32,
        (ttf.ascent as f64 * scale) as i32,
        (ttf.descent as f64 * scale) as i32,
        font_file2_id
    );
    objs.push(fd_str.into_bytes());
    let fd_id = objs.len() as u32;

    let mut w_entries = String::new();
    for (&gid, &(w, _)) in &ttf.used_gids {
        let _ = write!(w_entries, "{gid} [{w}] ");
    }
    let cid_str = format!(
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {fd_id} 0 R /CIDToGIDMap /Identity /W [ {w_entries}] >>",
        ttf.post_name
    );
    objs.push(cid_str.into_bytes());
    let cid_id = objs.len() as u32;

    let mut cmap_txt = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    let pairs: Vec<(u16, char)> = ttf.used_gids.iter().map(|(&g, &(_, c))| (g, c)).collect();
    for chunk in pairs.chunks(100) {
        let _ = writeln!(cmap_txt, "{} beginbfchar", chunk.len());
        for &(g, ch) in chunk {
            let _ = writeln!(cmap_txt, "<{:04X}> <{:04X}>", g, (ch as u32).min(0xFFFF));
        }
        cmap_txt.push_str("endbfchar\n");
    }
    cmap_txt.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend");
    let cmap_comp = zlib_compress(cmap_txt.as_bytes())?;
    let chdr = format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", cmap_comp.len());
    let mut cbody = Vec::with_capacity(chdr.len() + cmap_comp.len() + 12);
    cbody.extend_from_slice(chdr.as_bytes());
    cbody.extend_from_slice(&cmap_comp);
    cbody.extend_from_slice(b"\nendstream");
    objs.push(cbody);
    let to_uni_id = objs.len() as u32;

    let type0_str = format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /{} /Encoding /Identity-H /DescendantFonts [{cid_id} 0 R] /ToUnicode {to_uni_id} 0 R >>",
        ttf.post_name
    );
    objs.push(type0_str.into_bytes());
    Ok(objs.len() as u32)
}

fn assemble_pdf_document(
    compressed_pages: &[Vec<u8>],
    front_img: Option<&DecodedImage>,
    back_img: Option<&DecodedImage>,
    logo_img: Option<&DecodedImage>,
    ttf_reg: Option<&EmbeddedTtf>,
    ttf_bold: Option<&EmbeddedTtf>,
) -> Result<Vec<u8>> {
    // Object 1 = Catalog, Object 2 = Pages, Objects 3..14 = Standard Base-14 Fonts
    let mut objs: Vec<Vec<u8>> = vec![Vec::new(), Vec::new()];

    let base14 = [
        ("F1", "Helvetica"),
        ("F2", "Helvetica-Bold"),
        ("F3", "Helvetica-Oblique"),
        ("F4", "Helvetica-BoldOblique"),
        ("F5", "Courier"),
        ("F6", "Courier-Bold"),
        ("F7", "Courier-Oblique"),
        ("F8", "Courier-BoldOblique"),
        ("F9", "Times-Roman"),
        ("F10", "Times-Bold"),
        ("F11", "Times-Italic"),
        ("F12", "Times-BoldItalic"),
    ];
    let mut font_dict = String::new();
    for (fkey, fname) in &base14 {
        objs.push(
            format!("<< /Type /Font /Subtype /Type1 /BaseFont /{fname} /Encoding /WinAnsiEncoding >>")
                .into_bytes(),
        );
        let oid = objs.len() as u32;
        let _ = write!(font_dict, "/{fkey} {oid} 0 R ");
    }

    if let Some(t) = ttf_reg {
        let oid = push_embedded_ttf_font(&mut objs, t)?;
        let _ = write!(font_dict, "/FArR {oid} 0 R ");
    }
    if let Some(t) = ttf_bold {
        let oid = push_embedded_ttf_font(&mut objs, t)?;
        let _ = write!(font_dict, "/FArB {oid} 0 R ");
    }

    let mut xobj_dict = String::new();
    if let Some(img) = front_img {
        let oid = push_image_xobject(&mut objs, img);
        let _ = write!(xobj_dict, "/ImF {oid} 0 R ");
    }
    if let Some(img) = back_img {
        let oid = push_image_xobject(&mut objs, img);
        let _ = write!(xobj_dict, "/ImB {oid} 0 R ");
    }
    if let Some(img) = logo_img {
        let oid = push_image_xobject(&mut objs, img);
        let _ = write!(xobj_dict, "/ImL {oid} 0 R ");
    }

    let res_str = format!(
        "<< /Font << {font_dict}>> /XObject << {xobj_dict}>> >>"
    );
    objs.push(res_str.into_bytes());
    let res_id = objs.len() as u32;

    let mut page_ids = Vec::with_capacity(compressed_pages.len());
    let w_pt = A4_W_MM * MM_TO_PT;
    let h_pt = A4_H_MM * MM_TO_PT;

    for comp in compressed_pages {
        let chdr = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n",
            comp.len()
        );
        let mut cbody = Vec::with_capacity(chdr.len() + comp.len() + 12);
        cbody.extend_from_slice(chdr.as_bytes());
        cbody.extend_from_slice(comp);
        cbody.extend_from_slice(b"\nendstream");
        objs.push(cbody);
        let content_id = objs.len() as u32;

        let page_str = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w_pt:.2} {h_pt:.2}] /Resources {res_id} 0 R /Contents {content_id} 0 R >>"
        );
        objs.push(page_str.into_bytes());
        page_ids.push(objs.len() as u32);
    }

    let kids: String = page_ids.iter().map(|id| format!("{id} 0 R ")).collect();
    objs[0] = b"<< /Type /Catalog /Pages 2 0 R >>".to_vec();
    objs[1] = format!("<< /Type /Pages /Kids [ {kids}] /Count {} >>", page_ids.len()).into_bytes();

    // Serialize PDF 1.4 with accurate byte offsets for xref
    let mut out = Vec::with_capacity(64 * 1024);
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::with_capacity(objs.len());
    for (idx, body) in objs.iter().enumerate() {
        offsets.push(out.len());
        let obj_num = idx + 1;
        out.extend_from_slice(format!("{obj_num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in &offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    Ok(out)
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn generate_batch_csv(batch: &BatchPrintResponse) -> Vec<u8> {
    let mut out = String::with_capacity(batch.cards.len() * 64 + 128);
    // UTF-8 BOM for clean Arabic Excel import
    out.push('\u{FEFF}');
    out.push_str("التسلسل,اسم المستخدم,كلمة المرور,الباقة,السعر,نقطة البيع,الدفعة\r\n");
    for c in &batch.cards {
        let pw = c.password.as_deref().unwrap_or("");
        let pos = c.pos_name.as_deref().unwrap_or("");
        let price = if (c.price - c.price.round()).abs() < 0.001 {
            format!("{}", c.price.round() as i64)
        } else {
            format!("{:.2}", c.price)
        };
        let _ = write!(
            out,
            "{},{},{},{},{},{},{}\r\n",
            c.serial_no,
            csv_escape(&c.username),
            csv_escape(pw),
            csv_escape(&c.profile_name),
            csv_escape(&price),
            csv_escape(pos),
            csv_escape(&c.batch_code),
        );
    }
    out.into_bytes()
}
