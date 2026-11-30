use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::Poly1305;
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const TYPE_SOA: u16 = 6;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;
pub const HDR_LEN: usize = 12;
pub const MAX_LABEL: usize = 63;
pub const MAX_NAME: usize = 253;
pub const AAAA_CHUNK: usize = 15;
pub const AAAA_RR_LEN: i64 = 2 + 10 + 16;
pub const AAAA_MAX_RECS: i64 = 255;

pub const RCODE_OK: u8 = 0;
pub const RCODE_SERV_FAIL: u8 = 2;
pub const RCODE_NX_DOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

pub const TAG_LEN: usize = 8;
pub const SAMPLE_LEN: usize = 12;
pub const MIN_PLAIN: usize = SAMPLE_LEN - TAG_LEN;
pub const PUB_LEN: usize = 32;
pub const SIG_LEN: usize = 64;
pub const HELLO_REPLY_LEN: usize = PUB_LEN + 2 + SIG_LEN;

pub const SIG_CONTEXT: &[u8] = b"soar v1 hello";
pub const UNKNOWN_CONTEXT: &[u8] = b"soar v1 unknown session";
pub const KDF_LABEL: &str = "soar v1 ";

pub const FR_PADDING: u8 = 0x00;
pub const FR_PING: u8 = 0x01;
pub const FR_ACK: u8 = 0x02;
pub const FR_RESET: u8 = 0x03;
pub const FR_MAX_STREAM: u8 = 0x04;
pub const FR_CLOSE: u8 = 0x05;
pub const FR_LOST: u8 = 0x06;
pub const FR_OPENED: u8 = 0x07;
pub const FR_STREAM: u8 = 0x08;

pub const STREAM_FIN: u8 = 0x01;
pub const STREAM_LEN: u8 = 0x02;
pub const STREAM_OFF: u8 = 0x04;

pub const MAX_ACK_RANGES: usize = 16;
pub const MAX_LOST_PER_PKT: usize = 32;
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const B32_REV: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 32 {
        let c = B32[i];
        t[c as usize] = i as u8;
        if c >= b'a' {
            t[(c - b'a' + b'A') as usize] = i as u8;
        }
        i += 1;
    }
    t
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoarError {
    Short,
    Dns,
    Frame,
    Auth,
    BadSignature,
    Crypto,
    ZoneEmpty,
    ZoneNonPrintable,
    ZoneBadLabel,
    ZoneTooLong,
}

impl SoarError {
    pub fn code(self) -> i32 {
        match self {
            SoarError::Short => 1,
            SoarError::Dns => 2,
            SoarError::Frame => 3,
            SoarError::Auth => 4,
            SoarError::BadSignature => 5,
            SoarError::Crypto => 6,
            SoarError::ZoneEmpty => 7,
            SoarError::ZoneNonPrintable => 8,
            SoarError::ZoneBadLabel => 9,
            SoarError::ZoneTooLong => 10,
        }
    }
}

// --- QUIC varint (RFC 9000 §16) ---

#[inline]
pub fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

#[inline]
pub fn append_varint(b: &mut Vec<u8>, v: u64) {
    match varint_len(v) {
        1 => b.push(v as u8),
        2 => b.extend_from_slice(&[((v >> 8) as u8) | 0x40, v as u8]),
        4 => b.extend_from_slice(&[
            ((v >> 24) as u8) | 0x80,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]),
        _ => b.extend_from_slice(&[
            ((v >> 56) as u8) | 0xC0,
            (v >> 48) as u8,
            (v >> 40) as u8,
            (v >> 32) as u8,
            (v >> 24) as u8,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]),
    }
}

#[inline]
pub fn read_varint(b: &[u8]) -> Result<(u64, usize), SoarError> {
    if b.is_empty() {
        return Err(SoarError::Short);
    }
    let n = 1usize << (b[0] >> 6);
    if b.len() < n {
        return Err(SoarError::Short);
    }
    let mut v = (b[0] & 0x3F) as u64;
    for &byte in &b[1..n] {
        v = (v << 8) | (byte as u64);
    }
    Ok((v, n))
}

// --- Unpadded Base32 ---

#[inline]
pub fn b32_enc_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

pub fn b32_append(dst: &mut Vec<u8>, src: &[u8]) {
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &c in src {
        acc = (acc << 8) | (c as u64);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            dst.push(B32[((acc >> bits) & 0x1F) as usize]);
        }
    }
    if bits > 0 {
        dst.push(B32[((acc << (5 - bits)) & 0x1F) as usize]);
    }
}

pub fn b32_decode(src: &[u8]) -> Result<Vec<u8>, SoarError> {
    let mut dst = Vec::with_capacity(src.len() * 5 / 8);
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &c in src {
        let v = B32_REV[c as usize];
        if v == 0xFF {
            return Err(SoarError::Dns);
        }
        acc = (acc << 5) | (v as u64);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            dst.push((acc >> bits) as u8);
        }
    }
    Ok(dst)
}

// --- Zone & DNS Wire ---

fn trim_go_space(raw: &[u8]) -> &[u8] {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.trim().as_bytes();
    }
    let mut start = 0;
    while start < raw.len() && matches!(raw[start], b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r') {
        start += 1;
    }
    let mut end = raw.len();
    while end > start && matches!(raw[end - 1], b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r') {
        end -= 1;
    }
    &raw[start..end]
}

pub fn zone_max_payload(zone_text_len: usize, name_len: isize) -> isize {
    let capped = name_len.min(MAX_NAME as isize);
    let avail = capped - (zone_text_len as isize) - 1;
    let mut c = avail;
    while c > 0 && c + (c - 1) / (MAX_LABEL as isize) > avail {
        c -= 1;
    }
    (c * 5) / 8
}

pub fn parse_zone(raw: &[u8]) -> Result<(Vec<u8>, String), SoarError> {
    let mut s = trim_go_space(raw);
    if let Some(stripped) = s.strip_suffix(b".") {
        s = stripped;
    }
    for &b in s {
        if !(b'!'..=b'~').contains(&b) {
            return Err(SoarError::ZoneNonPrintable);
        }
    }
    if s.is_empty() {
        return Err(SoarError::ZoneEmpty);
    }
    let mut lower = Vec::with_capacity(s.len());
    for &b in s {
        lower.push(if b.is_ascii_uppercase() {
            b + (b'a' - b'A')
        } else {
            b
        });
    }
    let text = String::from_utf8(lower).map_err(|_| SoarError::ZoneNonPrintable)?;
    let mut wire = Vec::with_capacity(text.len() + 2);
    for label in text.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(SoarError::ZoneBadLabel);
        }
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    if zone_max_payload(text.len(), MAX_NAME as isize) < (2 + PUB_LEN) as isize {
        return Err(SoarError::ZoneTooLong);
    }
    Ok((wire, text))
}

#[inline]
fn append_opt(b: &mut Vec<u8>, size: u16) {
    b.push(0);
    b.extend_from_slice(&TYPE_OPT.to_be_bytes());
    b.extend_from_slice(&size.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
}

pub fn append_query(
    txn: u16,
    payload: &[u8],
    zone_wire: &[u8],
    qtype: u16,
    edns_size: u16,
) -> Vec<u8> {
    let mut enc = Vec::with_capacity(b32_enc_len(payload.len()));
    b32_append(&mut enc, payload);
    let mut b = Vec::with_capacity(HDR_LEN + enc.len() + enc.len() / MAX_LABEL + zone_wire.len() + 18);
    b.extend_from_slice(&txn.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    let mut rem = enc.as_slice();
    while !rem.is_empty() {
        let n = rem.len().min(MAX_LABEL);
        b.push(n as u8);
        b.extend_from_slice(&rem[..n]);
        rem = &rem[n..];
    }
    b.extend_from_slice(zone_wire);
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    append_opt(&mut b, edns_size);
    b
}

#[derive(Debug, Clone)]
pub struct ParsedQuery {
    pub txn: u16,
    pub rd: bool,
    pub question_end: usize,
    pub qtype: u16,
    pub payload: Option<Vec<u8>>,
    pub edns: usize,
    pub has_opt: bool,
    pub in_zone: bool,
    pub apex: bool,
}

pub fn parse_query(msg: &[u8], zone_wire: &[u8]) -> Result<ParsedQuery, SoarError> {
    if msg.len() < HDR_LEN
        || (msg[2] & 0x80) != 0
        || u16::from_be_bytes([msg[4], msg[5]]) != 1
    {
        return Err(SoarError::Dns);
    }
    let txn = u16::from_be_bytes([msg[0], msg[1]]);
    let rd = (msg[2] & 0x01) != 0;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut i = HDR_LEN;
    loop {
        if i >= msg.len() {
            return Err(SoarError::Dns);
        }
        let n = msg[i] as usize;
        if n == 0 {
            i += 1;
            break;
        }
        if n > MAX_LABEL || i + 1 + n > msg.len() {
            return Err(SoarError::Dns);
        }
        labels.push(&msg[i + 1..i + 1 + n]);
        i += 1 + n;
    }
    if i + 4 > msg.len() {
        return Err(SoarError::Dns);
    }
    let qtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
    let question_end = i + 4;
    i += 4;

    let mut has_opt = false;
    let mut edns = 512usize;
    let ar_count = u16::from_be_bytes([msg[10], msg[11]]);
    if ar_count > 0
        && i + 11 <= msg.len()
        && msg[i] == 0
        && u16::from_be_bytes([msg[i + 1], msg[i + 2]]) == TYPE_OPT
    {
        has_opt = true;
        edns = 512usize.max(u16::from_be_bytes([msg[i + 3], msg[i + 4]]) as usize);
    }

    let mut q = ParsedQuery {
        txn,
        rd,
        question_end,
        qtype,
        payload: None,
        edns,
        has_opt,
        in_zone: false,
        apex: false,
    };

    let mut zl = 0usize;
    let mut w = zone_wire;
    while !w.is_empty() {
        let l = w[0] as usize;
        if 1 + l > w.len() {
            return Err(SoarError::Dns);
        }
        zl += 1;
        w = &w[1 + l..];
    }

    if labels.len() < zl {
        return Ok(q);
    }
    let mut w = zone_wire;
    for &l in &labels[labels.len() - zl..] {
        let wl = w[0] as usize;
        if wl != l.len() || !w[1..1 + wl].eq_ignore_ascii_case(l) {
            return Ok(q);
        }
        w = &w[1 + wl..];
    }

    q.in_zone = true;
    q.apex = labels.len() == zl;
    if q.apex {
        return Ok(q);
    }

    let sub_labels = &labels[..labels.len() - zl];
    let total_enc: usize = sub_labels.iter().map(|s| s.len()).sum();
    let mut enc = Vec::with_capacity(total_enc);
    for &l in sub_labels {
        enc.extend_from_slice(l);
    }
    if let Ok(decoded) = b32_decode(&enc) {
        q.payload = Some(decoded);
    }
    Ok(q)
}

#[inline]
pub fn answer_overhead(question_len: usize, has_opt: bool) -> i64 {
    let mut n = (HDR_LEN + question_len + 2 + 2 + 2 + 4 + 2) as i64;
    if has_opt {
        n += 11;
    }
    n
}

pub fn capacity(question_len: usize, qtype: u16, has_opt: bool, limit: i64) -> i64 {
    let overhead = answer_overhead(question_len, has_opt);
    if qtype == TYPE_AAAA {
        let recs = ((limit - overhead + 12) / AAAA_RR_LEN).min(AAAA_MAX_RECS);
        return (recs * (AAAA_CHUNK as i64) - 2).max(0);
    }
    let room = limit - overhead;
    if room <= 1 {
        return 0;
    }
    room - (room + 255) / 256
}

fn append_answer_header(
    b: &mut Vec<u8>,
    txn: u16,
    rd: bool,
    has_opt: bool,
    question: &[u8],
    rcode: u8,
    an: u16,
) {
    b.extend_from_slice(&txn.to_be_bytes());
    let mut flags = 0x84u8;
    if rd {
        flags |= 0x01;
    }
    let ar = if has_opt { 1u8 } else { 0u8 };
    b.extend_from_slice(&[flags, rcode, 0, 1]);
    b.extend_from_slice(&an.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, ar]);
    b.extend_from_slice(question);
}

pub fn append_answer(
    txn: u16,
    rd: bool,
    qtype: u16,
    has_opt: bool,
    question: &[u8],
    rcode: u8,
    payload: Option<&[u8]>,
) -> Vec<u8> {
    if qtype == TYPE_AAAA
        && let Some(p) = payload
    {
        let mut data = Vec::with_capacity(2 + p.len());
        data.extend_from_slice(&(p.len() as u16).to_be_bytes());
        data.extend_from_slice(p);
        let recs = data.len().div_ceil(AAAA_CHUNK);
        let mut b = Vec::with_capacity(HDR_LEN + question.len() + recs * 28 + 11);
        append_answer_header(&mut b, txn, rd, has_opt, question, rcode, recs as u16);
        for i in 0..recs {
            b.extend_from_slice(&[0xC0, HDR_LEN as u8]);
            b.extend_from_slice(&TYPE_AAAA.to_be_bytes());
            b.extend_from_slice(&CLASS_IN.to_be_bytes());
            b.extend_from_slice(&[0, 0, 0, 0, 0, 16, i as u8]);
            let start = i * AAAA_CHUNK;
            let end = ((i + 1) * AAAA_CHUNK).min(data.len());
            let chunk = &data[start..end];
            b.extend_from_slice(chunk);
            b.extend(std::iter::repeat_n(0u8, AAAA_CHUNK - chunk.len()));
        }
        if has_opt {
            append_opt(&mut b, 1232);
        }
        return b;
    }

    let extra = payload.map_or(0, |p| 16 + p.len() + p.len() / 255);
    let mut b = Vec::with_capacity(HDR_LEN + question.len() + extra + 11);
    let an = if payload.is_some() { 1u8 } else { 0u8 };
    let ar = if has_opt { 1u8 } else { 0u8 };
    let mut flags = 0x84u8;
    if rd {
        flags |= 0x01;
    }
    b.extend_from_slice(&txn.to_be_bytes());
    b.extend_from_slice(&[flags, rcode, 0, 1, 0, an, 0, 0, 0, ar]);
    b.extend_from_slice(question);
    if let Some(mut p) = payload {
        b.extend_from_slice(&[0xC0, HDR_LEN as u8]);
        b.extend_from_slice(&TYPE_TXT.to_be_bytes());
        b.extend_from_slice(&CLASS_IN.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]);
        let rdlen = if p.is_empty() {
            1
        } else {
            p.len() + p.len().div_ceil(255)
        };
        b.extend_from_slice(&(rdlen as u16).to_be_bytes());
        if p.is_empty() {
            b.push(0);
        }
        while !p.is_empty() {
            let n = p.len().min(255);
            b.push(n as u8);
            b.extend_from_slice(&p[..n]);
            p = &p[n..];
        }
    }
    if has_opt {
        append_opt(&mut b, 1232);
    }
    b
}

pub fn append_no_data(
    txn: u16,
    rd: bool,
    qtype: u16,
    apex: bool,
    has_opt: bool,
    question: &[u8],
    zone_wire: &[u8],
) -> Vec<u8> {
    let soa = apex && qtype == TYPE_SOA;
    let mut flags = 0x84u8;
    if rd {
        flags |= 0x01;
    }
    let (an, ns) = if soa { (1u8, 0u8) } else { (0u8, 1u8) };
    let ar = if has_opt { 1u8 } else { 0u8 };

    let mut rd_data = Vec::with_capacity(zone_wire.len() * 2 + 2 + 20);
    rd_data.extend_from_slice(zone_wire);
    rd_data.push(0);
    rd_data.extend_from_slice(zone_wire);
    rd_data.push(0);
    for v in [1u32, 3600, 600, 86400, 60] {
        rd_data.extend_from_slice(&v.to_be_bytes());
    }

    let mut b = Vec::with_capacity(HDR_LEN + question.len() + zone_wire.len() + 11 + rd_data.len() + 11);
    b.extend_from_slice(&txn.to_be_bytes());
    b.extend_from_slice(&[flags, RCODE_OK, 0, 1, 0, an, 0, ns, 0, ar]);
    b.extend_from_slice(question);
    b.extend_from_slice(zone_wire);
    b.push(0);
    b.extend_from_slice(&TYPE_SOA.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 60]);
    b.extend_from_slice(&(rd_data.len() as u16).to_be_bytes());
    b.extend_from_slice(&rd_data);
    if has_opt {
        append_opt(&mut b, 1232);
    }
    b
}

pub fn skip_name(msg: &[u8], mut i: usize) -> Result<usize, SoarError> {
    loop {
        if i >= msg.len() {
            return Err(SoarError::Dns);
        }
        let n = msg[i] as usize;
        if n == 0 {
            return Ok(i + 1);
        }
        if (n & 0xC0) == 0xC0 {
            return Ok(i + 2);
        }
        if n > MAX_LABEL {
            return Err(SoarError::Dns);
        }
        i += 1 + n;
    }
}

#[derive(Debug, Clone)]
pub struct ParsedAnswer {
    pub txn: u16,
    pub tc: bool,
    pub rcode: u8,
    pub question_end: usize,
    pub txt: Vec<u8>,
    pub has_txt: bool,
}

pub fn parse_answer(msg: &[u8]) -> Result<ParsedAnswer, SoarError> {
    if msg.len() < HDR_LEN || (msg[2] & 0x80) == 0 {
        return Err(SoarError::Dns);
    }
    if u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return Err(SoarError::Dns);
    }
    let txn = u16::from_be_bytes([msg[0], msg[1]]);
    let tc = (msg[2] & 0x02) != 0;
    let rcode = msg[3] & 0x0F;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut i = skip_name(msg, HDR_LEN)?;
    if i + 4 > msg.len() {
        return Err(SoarError::Dns);
    }
    let question_end = i + 4;
    i += 4;

    let mut has_txt = false;
    let mut txt = Vec::new();
    let mut aaaa: Vec<&[u8]> = Vec::new();

    for _ in 0..an {
        i = skip_name(msg, i)?;
        if i + 10 > msg.len() {
            return Err(SoarError::Dns);
        }
        let typ = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
        i += 10;
        if i + rdlen > msg.len() {
            return Err(SoarError::Dns);
        }
        if typ == TYPE_AAAA && rdlen == 16 {
            aaaa.push(&msg[i..i + 16]);
        }
        if typ == TYPE_TXT {
            has_txt = true;
            let mut rd = &msg[i..i + rdlen];
            while !rd.is_empty() {
                let n = rd[0] as usize;
                if 1 + n > rd.len() {
                    return Err(SoarError::Dns);
                }
                txt.extend_from_slice(&rd[1..1 + n]);
                rd = &rd[1 + n..];
            }
        }
        i += rdlen;
    }

    if !aaaa.is_empty() && !has_txt {
        let mut data = vec![0u8; aaaa.len() * AAAA_CHUNK];
        let mut seen = vec![false; aaaa.len()];
        for rr in &aaaa {
            let k = rr[0] as usize;
            if k >= aaaa.len() || seen[k] {
                return Err(SoarError::Dns);
            }
            seen[k] = true;
            data[k * AAAA_CHUNK..(k + 1) * AAAA_CHUNK].copy_from_slice(&rr[1..16]);
        }
        let n = u16::from_be_bytes([data[0], data[1]]) as usize;
        if 2 + n > data.len() {
            return Err(SoarError::Dns);
        }
        txt = data[2..2 + n].to_vec();
        has_txt = true;
    }

    Ok(ParsedAnswer {
        txn,
        tc,
        rcode,
        question_end,
        txt,
        has_txt,
    })
}

// --- Crypto (Truncated-tag ChaCha20-Poly1305 + PN Protection + Handshake) ---

#[inline]
pub fn cipher_nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut n = *iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= pn_be[i];
    }
    n
}

fn poly1305_tag8(poly_key: &[u8; 32], ad: &[u8], ct: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = Poly1305::new(poly_key.into());
    let pad = [0u8; 16];
    let mut buf = Vec::with_capacity(
        ((ad.len() + 15) & !15) + ((ct.len() + 15) & !15) + 16,
    );
    buf.extend_from_slice(ad);
    let ad_pad = (16 - (ad.len() % 16)) % 16;
    buf.extend_from_slice(&pad[..ad_pad]);
    buf.extend_from_slice(ct);
    let ct_pad = (16 - (ct.len() % 16)) % 16;
    buf.extend_from_slice(&pad[..ct_pad]);
    buf.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    mac.update_padded(&buf);
    let full = mac.finalize();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&full[..TAG_LEN]);
    out
}

pub fn cipher_seal(
    key: &[u8; 32],
    iv: &[u8; 12],
    ad: &[u8],
    plain: &[u8],
    pn: u64,
) -> Vec<u8> {
    let nonce = cipher_nonce(iv, pn);
    let mut stream = ChaCha20::new(key.into(), (&nonce).into());
    let mut block0 = [0u8; 64];
    stream.apply_keystream(&mut block0);

    let mut out = Vec::with_capacity(plain.len() + TAG_LEN);
    out.extend_from_slice(plain);
    stream.apply_keystream(&mut out);

    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    let tag = poly1305_tag8(&poly_key, ad, &out);
    out.extend_from_slice(&tag);
    out
}

pub fn cipher_open(
    key: &[u8; 32],
    iv: &[u8; 12],
    ad: &[u8],
    sealed: &[u8],
    pn: u64,
) -> Result<Vec<u8>, SoarError> {
    if sealed.len() < TAG_LEN {
        return Err(SoarError::Auth);
    }
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let nonce = cipher_nonce(iv, pn);
    let mut stream = ChaCha20::new(key.into(), (&nonce).into());
    let mut block0 = [0u8; 64];
    stream.apply_keystream(&mut block0);

    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    let expected = poly1305_tag8(&poly_key, ad, ct);
    if !bool::from(expected.ct_eq(tag)) {
        return Err(SoarError::Auth);
    }

    let mut plain = ct.to_vec();
    stream.apply_keystream(&mut plain);
    Ok(plain)
}

#[inline]
pub fn cipher_mask(hp: &[u8; 32], sample: &[u8]) -> Result<[u8; 2], SoarError> {
    if sample.len() < SAMPLE_LEN {
        return Err(SoarError::Auth);
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&sample[..SAMPLE_LEN]);
    let mut stream = ChaCha20::new(hp.into(), (&nonce).into());
    let mut m = [0u8; 2];
    stream.apply_keystream(&mut m);
    Ok(m)
}

#[inline]
pub fn down_ad(trunc: [u8; 2], up_pn: u64) -> [u8; 10] {
    let mut ad = [0u8; 10];
    ad[0] = trunc[0];
    ad[1] = trunc[1];
    ad[2..10].copy_from_slice(&up_pn.to_be_bytes());
    ad
}

pub fn cipher_seal_up(
    key: &[u8; 32],
    iv: &[u8; 12],
    hp: &[u8; 32],
    sid: u16,
    pn: u64,
    plain: &[u8],
) -> Vec<u8> {
    let mut hdr = [0u8; 4];
    hdr[0..2].copy_from_slice(&sid.to_be_bytes());
    hdr[2..4].copy_from_slice(&(pn as u16).to_be_bytes());
    let sealed = cipher_seal(key, iv, &hdr, plain, pn);
    let m = cipher_mask(hp, &sealed).unwrap_or([0, 0]);
    let mut p = Vec::with_capacity(4 + sealed.len());
    p.extend_from_slice(&[hdr[0], hdr[1], hdr[2] ^ m[0], hdr[3] ^ m[1]]);
    p.extend_from_slice(&sealed);
    p
}

pub fn cipher_seal_down(
    key: &[u8; 32],
    iv: &[u8; 12],
    hp: &[u8; 32],
    pn: u64,
    up_pn: u64,
    plain: &[u8],
) -> Vec<u8> {
    let hdr = (pn as u16).to_be_bytes();
    let ad = down_ad(hdr, up_pn);
    let sealed = cipher_seal(key, iv, &ad, plain, pn);
    let m = cipher_mask(hp, &sealed).unwrap_or([0, 0]);
    let mut p = Vec::with_capacity(2 + sealed.len());
    p.extend_from_slice(&[hdr[0] ^ m[0], hdr[1] ^ m[1]]);
    p.extend_from_slice(&sealed);
    p
}

fn derive_direction_cipher(hk: &Hkdf<Sha256>, dir: &str) -> Result<[u8; 76], SoarError> {
    let mut out = [0u8; 76];
    let key_info = format!("{KDF_LABEL}{dir} key");
    let iv_info = format!("{KDF_LABEL}{dir} iv");
    let hp_info = format!("{KDF_LABEL}{dir} hp");
    hk.expand(key_info.as_bytes(), &mut out[0..32])
        .map_err(|_| SoarError::Crypto)?;
    hk.expand(iv_info.as_bytes(), &mut out[32..44])
        .map_err(|_| SoarError::Crypto)?;
    hk.expand(hp_info.as_bytes(), &mut out[44..76])
        .map_err(|_| SoarError::Crypto)?;
    Ok(out)
}

/// Note: Go `crypto/hkdf.Extract(sha256.New, secret, salt)` has `(hash, secret=ee, salt=transcript)`!
pub fn session_ciphers(
    ee: &[u8],
    transcript: &[u8],
) -> Result<([u8; 76], [u8; 76]), SoarError> {
    let hk = Hkdf::<Sha256>::new(Some(transcript), ee);
    let up = derive_direction_cipher(&hk, "up")?;
    let down = derive_direction_cipher(&hk, "down")?;
    Ok((up, down))
}

pub fn unknown_session_msg(question: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(UNKNOWN_CONTEXT.len() + question.len());
    m.extend_from_slice(UNKNOWN_CONTEXT);
    for &b in question {
        m.push(if b.is_ascii_uppercase() {
            b + (b'a' - b'A')
        } else {
            b
        });
    }
    m
}

pub fn build_transcript(client_eph: &[u8], server_eph: &[u8], sid: u16) -> Vec<u8> {
    let mut t = Vec::with_capacity(SIG_CONTEXT.len() + client_eph.len() + server_eph.len() + 2);
    t.extend_from_slice(SIG_CONTEXT);
    t.extend_from_slice(client_eph);
    t.extend_from_slice(server_eph);
    t.extend_from_slice(&sid.to_be_bytes());
    t
}

fn x25519_public(priv_bytes: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*priv_bytes, x25519_dalek::X25519_BASEPOINT_BYTES)
}

fn x25519_ecdh(priv_bytes: &[u8; 32], peer_pub: &[u8]) -> Result<[u8; 32], SoarError> {
    if peer_pub.len() != 32 {
        return Err(SoarError::Crypto);
    }
    let mut pub_arr = [0u8; 32];
    pub_arr.copy_from_slice(peer_pub);
    let shared = x25519_dalek::x25519(*priv_bytes, pub_arr);
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(SoarError::Crypto);
    }
    Ok(shared)
}

pub type ServerHelloMaterial = (Vec<u8>, [u8; 76], [u8; 76]);

pub fn server_hello_with(
    ed_priv: &[u8],
    server_eph_priv: &[u8; 32],
    client_eph_pub: &[u8],
    sid: u16,
) -> Result<ServerHelloMaterial, SoarError> {
    if ed_priv.len() != 64 && ed_priv.len() != 32 {
        return Err(SoarError::Crypto);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&ed_priv[..32]);
    let signing_key = SigningKey::from_bytes(&seed);

    let ee = x25519_ecdh(server_eph_priv, client_eph_pub)?;
    let server_eph_pub = x25519_public(server_eph_priv);
    let tr = build_transcript(client_eph_pub, &server_eph_pub, sid);
    let (up, down) = session_ciphers(&ee, &tr)?;
    let sig = signing_key.sign(&tr);

    let mut reply = Vec::with_capacity(HELLO_REPLY_LEN);
    reply.extend_from_slice(&server_eph_pub);
    reply.extend_from_slice(&sid.to_be_bytes());
    reply.extend_from_slice(&sig.to_bytes());
    Ok((reply, up, down))
}

pub fn server_hello(
    ed_priv: &[u8],
    client_eph_pub: &[u8],
    sid: u16,
) -> Result<ServerHelloMaterial, SoarError> {
    if client_eph_pub.len() != 32 {
        return Err(SoarError::Crypto);
    }
    let mut eph = [0u8; 32];
    getrandom::getrandom(&mut eph).map_err(|_| SoarError::Crypto)?;
    server_hello_with(ed_priv, &eph, client_eph_pub, sid)
}

pub fn client_finish(
    ed_pub: &[u8],
    client_eph_priv: &[u8; 32],
    reply: &[u8],
) -> Result<(u16, [u8; 76], [u8; 76]), SoarError> {
    if reply.len() < HELLO_REPLY_LEN {
        return Err(SoarError::BadSignature);
    }
    if ed_pub.len() != 32 {
        return Err(SoarError::BadSignature);
    }
    let mut pub_arr = [0u8; 32];
    pub_arr.copy_from_slice(ed_pub);
    let verifying_key =
        VerifyingKey::from_bytes(&pub_arr).map_err(|_| SoarError::BadSignature)?;

    let seph = &reply[..PUB_LEN];
    let sid = u16::from_be_bytes([reply[PUB_LEN], reply[PUB_LEN + 1]]);
    let client_pub = x25519_public(client_eph_priv);
    let tr = build_transcript(&client_pub, seph, sid);

    let mut sig_arr = [0u8; SIG_LEN];
    sig_arr.copy_from_slice(&reply[PUB_LEN + 2..HELLO_REPLY_LEN]);
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(&tr, &sig)
        .map_err(|_| SoarError::BadSignature)?;

    let ee = x25519_ecdh(client_eph_priv, seph)?;
    let (up, down) = session_ciphers(&ee, &tr)?;
    Ok((sid, up, down))
}

// --- Frames ---

#[derive(Debug, Clone)]
pub struct ParsedFrameStep {
    pub is_padding_end: bool,
    pub typ: u8,
    pub id: u64,
    pub off: u64,
    pub data_offset: usize,
    pub data_len: usize,
    pub fin: bool,
    pub val: u64,
    pub ranges: Vec<(u64, u64)>,
    pub lost: Vec<u64>,
    pub consumed: usize,
}

struct SliceReader<'a> {
    b: &'a [u8],
    pos: usize,
    err: Option<SoarError>,
}

impl<'a> SliceReader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0, err: None }
    }

    fn read_byte(&mut self) -> u8 {
        if self.err.is_some() {
            return 0;
        }
        if self.pos >= self.b.len() {
            self.err = Some(SoarError::Short);
            return 0;
        }
        let c = self.b[self.pos];
        self.pos += 1;
        c
    }

    fn read_varint(&mut self) -> u64 {
        if self.err.is_some() {
            return 0;
        }
        match read_varint(&self.b[self.pos..]) {
            Ok((v, n)) => {
                self.pos += n;
                v
            }
            Err(e) => {
                self.err = Some(e);
                0
            }
        }
    }

    fn read_bytes_range(&mut self, n: u64) -> (usize, usize) {
        if self.err.is_some() {
            return (0, 0);
        }
        let rem = self.b.len() - self.pos;
        if (rem as u64) < n {
            self.err = Some(SoarError::Short);
            return (0, 0);
        }
        let n_usize = n as usize;
        let start = self.pos;
        self.pos += n_usize;
        (start, n_usize)
    }
}

pub fn parse_one_frame(b: &[u8]) -> Result<ParsedFrameStep, SoarError> {
    let mut r = SliceReader::new(b);
    let typ = r.read_byte();
    if let Some(e) = r.err {
        return Err(e);
    }

    let mut step = ParsedFrameStep {
        is_padding_end: false,
        typ,
        id: 0,
        off: 0,
        data_offset: 0,
        data_len: 0,
        fin: false,
        val: 0,
        ranges: Vec::new(),
        lost: Vec::new(),
        consumed: 0,
    };

    if typ == FR_PADDING {
        step.is_padding_end = true;
        step.consumed = b.len();
        return Ok(step);
    } else if typ == FR_PING {
        // No payload
    } else if typ == FR_ACK {
        let n = r.read_varint();
        if n == 0 || n > (MAX_ACK_RANGES * 4) as u64 {
            return Err(SoarError::Frame);
        }
        let mut lo = 0u64;
        for i in 0..n {
            let hi = if i == 0 {
                r.read_varint().wrapping_add(1)
            } else {
                let gap = r.read_varint();
                if gap.wrapping_add(1) >= lo {
                    return Err(SoarError::Frame);
                }
                lo - gap - 1
            };
            let ln = r.read_varint().wrapping_add(1);
            if ln > hi {
                return Err(SoarError::Frame);
            }
            lo = hi - ln;
            step.ranges.push((lo, hi));
        }
        step.ranges.reverse();
    } else if typ == FR_RESET || typ == FR_MAX_STREAM || typ == FR_OPENED {
        step.id = r.read_varint();
        step.val = r.read_varint();
    } else if typ == FR_CLOSE {
        step.val = r.read_varint();
    } else if typ == FR_LOST {
        let n = r.read_varint();
        if n > (MAX_LOST_PER_PKT * 4) as u64 {
            return Err(SoarError::Frame);
        }
        let mut prev = 0u64;
        for i in 0..n {
            let mut v = r.read_varint();
            if i > 0 {
                if v.wrapping_add(1) > prev {
                    return Err(SoarError::Frame);
                }
                v = prev - v - 1;
            }
            step.lost.push(v);
            prev = v;
        }
    } else if (typ & 0xF8) == FR_STREAM {
        step.id = r.read_varint();
        if (typ & STREAM_OFF) != 0 {
            step.off = r.read_varint();
        }
        let mut n = (b.len() - r.pos) as u64;
        if (typ & STREAM_LEN) != 0 {
            n = r.read_varint();
        }
        let (d_off, d_len) = r.read_bytes_range(n);
        step.data_offset = d_off;
        step.data_len = d_len;
        step.fin = (typ & STREAM_FIN) != 0;
    } else {
        return Err(SoarError::Frame);
    }

    if let Some(e) = r.err {
        return Err(e);
    }
    step.consumed = r.pos;
    Ok(step)
}

pub fn append_ack(rs: &[(u64, u64)]) -> Vec<u8> {
    let n = rs.len().min(MAX_ACK_RANGES);
    let mut b = Vec::with_capacity(2 + n * 4);
    b.push(FR_ACK);
    append_varint(&mut b, n as u64);
    let mut prev_lo = 0u64;
    for i in 0..n {
        let (lo, hi) = rs[rs.len() - 1 - i];
        if i == 0 {
            append_varint(&mut b, hi - 1);
        } else {
            append_varint(&mut b, prev_lo - hi - 1);
        }
        append_varint(&mut b, hi - lo - 1);
        prev_lo = lo;
    }
    b
}

pub fn ack_len(rs: &[(u64, u64)]) -> usize {
    append_ack(rs).len()
}

pub fn append_lost(pns: &[u64]) -> Vec<u8> {
    let mut b = Vec::with_capacity(2 + pns.len() * 2);
    b.push(FR_LOST);
    append_varint(&mut b, pns.len() as u64);
    for (i, &pn) in pns.iter().enumerate() {
        if i == 0 {
            append_varint(&mut b, pn);
        } else {
            append_varint(&mut b, pns[i - 1] - pn - 1);
        }
    }
    b
}

#[inline]
pub fn stream_header_len(id: u64, off: u64, n: usize) -> usize {
    let mut h = 1 + varint_len(id) + varint_len(n as u64);
    if off > 0 {
        h += varint_len(off);
    }
    h
}

pub fn append_stream(id: u64, off: u64, data: &[u8], fin: bool, last: bool) -> Vec<u8> {
    let mut t = FR_STREAM;
    if off > 0 {
        t |= STREAM_OFF;
    }
    if !last {
        t |= STREAM_LEN;
    }
    if fin {
        t |= STREAM_FIN;
    }
    let mut b = Vec::with_capacity(1 + 24 + data.len());
    b.push(t);
    append_varint(&mut b, id);
    if off > 0 {
        append_varint(&mut b, off);
    }
    if !last {
        append_varint(&mut b, data.len() as u64);
    }
    b.extend_from_slice(data);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_varint_roundtrip() {
        for v in [
            0,
            37,
            63,
            64,
            15293,
            16383,
            16384,
            494878333,
            (1 << 30) - 1,
            1 << 30,
            151288809941952652,
            MAX_VARINT,
        ] {
            let mut enc = Vec::new();
            append_varint(&mut enc, v);
            let (got, used) = read_varint(&enc).unwrap();
            assert_eq!(got, v);
            assert_eq!(used, enc.len());
        }
    }

    #[test]
    fn test_handshake_and_seal_open() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let client_eph: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
        let server_eph: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let client_pub = x25519_public(&client_eph);
        let signing = SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes();

        let (reply, up, down) =
            server_hello_with(&seed, &server_eph, &client_pub, 0x2a5c).unwrap();
        let (sid, cup, cdown) = client_finish(&pub_bytes, &client_eph, &reply).unwrap();
        assert_eq!(sid, 0x2a5c);
        assert_eq!(up, cup);
        assert_eq!(down, cdown);

        let key: [u8; 32] = up[0..32].try_into().unwrap();
        let iv: [u8; 12] = up[32..44].try_into().unwrap();
        let hp: [u8; 32] = up[44..76].try_into().unwrap();
        let pkt = cipher_seal_up(&key, &iv, &hp, 0x2a5c, 42, b"hello world");
        let m = cipher_mask(&hp, &pkt[4..]).unwrap();
        let hdr = [pkt[0], pkt[1], pkt[2] ^ m[0], pkt[3] ^ m[1]];
        let trunc = u16::from_be_bytes([hdr[2], hdr[3]]);
        assert_eq!(trunc, 42);
        let plain = cipher_open(&key, &iv, &hdr, &pkt[4..], 42).unwrap();
        assert_eq!(plain, b"hello world");
    }

    #[test]
    fn test_dns_roundtrip_txt_and_aaaa() {
        let (zwire, ztext) = parse_zone(b"t.example.com").unwrap();
        assert_eq!(ztext, "t.example.com");
        let qmsg = append_query(0x1234, b"tunnel-payload", &zwire, TYPE_AAAA, 1232);
        let q = parse_query(&qmsg, &zwire).unwrap();
        assert_eq!(q.payload.as_deref(), Some(&b"tunnel-payload"[..]));
        let question = &qmsg[HDR_LEN..q.question_end];
        let ans_msg = append_answer(
            q.txn,
            q.rd,
            q.qtype,
            q.has_opt,
            question,
            RCODE_OK,
            Some(&[0xAB; 40]),
        );
        let ans = parse_answer(&ans_msg).unwrap();
        assert!(ans.has_txt);
        assert_eq!(ans.txt, vec![0xAB; 40]);
    }
}
