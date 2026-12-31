// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! RFC 9001 QUIC v1 Initial packet protection, varints, QUIC frames, CRYPTO stream
//! reassembly, browser-shaped chaff, and Initial flight assembly (`quicinitial.go`,
//! `quicframes.go`, `chaff.go`, `quicassemble.go`).

use crate::mimic::chrome_templates::parse_client_hello;
use crate::mimic::MimicError;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Block};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, Nonce,
};
use hkdf::Hkdf;
use rand::seq::SliceRandom;
use rand::Rng;
use sha2::Sha256;
use std::collections::BTreeSet;

/// RFC 9001 §5.2 QUIC version 1 Initial salt.
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const AEAD_OVERHEAD: usize = 16;
const MAX_CRYPTO_STREAM: usize = 64 << 10;
const CHAFF_RESERVE: usize = 64;

pub const FRAME_PADDING: u64 = 0x00;
pub const FRAME_PING: u64 = 0x01;
pub const FRAME_ACK: u64 = 0x02;
pub const FRAME_ACK_ECN: u64 = 0x03;
pub const FRAME_CRYPTO: u64 = 0x06;
pub const FRAME_CONNECTION_CLOSE: u64 = 0x1c;

/// One direction's RFC 9001 Initial protection keys.
pub struct InitialKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

pub struct InitialSecrets {
    pub client: InitialKeys,
    pub server: InitialKeys,
}

fn expand_label(secret: &[u8], label: &str, length: usize) -> Result<Vec<u8>, MimicError> {
    let full_len = 6 + label.len();
    if full_len > 255 || length > 0xFFFF {
        return Err(MimicError::InvalidArg("HKDF label or length out of range".into()));
    }
    let mut info = Vec::with_capacity(2 + 1 + full_len + 1);
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let hk = Hkdf::<Sha256>::from_prk(secret)
        .map_err(|_| MimicError::InvalidArg("invalid HKDF PRK".into()))?;
    let mut out = vec![0u8; length];
    hk.expand(&info, &mut out)
        .map_err(|_| MimicError::InvalidArg("HKDF expand failed".into()))?;
    Ok(out)
}

#[cfg(test)]
pub(crate) fn initial_key_material(
    dcid: &[u8],
    label: &str,
) -> ([u8; 32], [u8; 16], [u8; 12], [u8; 16]) {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), dcid);
    let mut init_sec = [0u8; 32];
    init_sec.copy_from_slice(&prk);
    let dir = expand_label(&init_sec, label, 32).unwrap();
    let k = expand_label(&dir, "quic key", 16).unwrap();
    let iv = expand_label(&dir, "quic iv", 12).unwrap();
    let hp = expand_label(&dir, "quic hp", 16).unwrap();
    (
        init_sec,
        k.try_into().unwrap(),
        iv.try_into().unwrap(),
        hp.try_into().unwrap(),
    )
}

fn initial_keys_for(initial_secret: &[u8], label: &str) -> Result<InitialKeys, MimicError> {
    let dir_sec = expand_label(initial_secret, label, 32)?;
    let key_b = expand_label(&dir_sec, "quic key", 16)?;
    let iv_b = expand_label(&dir_sec, "quic iv", 12)?;
    let hp_b = expand_label(&dir_sec, "quic hp", 16)?;

    let aead = Aes128Gcm::new_from_slice(&key_b)
        .map_err(|_| MimicError::InvalidArg("AES-128-GCM key".into()))?;
    let hp = <Aes128 as AesKeyInit>::new_from_slice(&hp_b)
        .map_err(|_| MimicError::InvalidArg("AES-128 HP key".into()))?;
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_b);
    Ok(InitialKeys { aead, iv, hp })
}

pub fn derive_initial_secrets(dcid: &[u8]) -> Result<InitialSecrets, MimicError> {
    let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), dcid);
    let client = initial_keys_for(&initial_secret, "client in")?;
    let server = initial_keys_for(&initial_secret, "server in")?;
    Ok(InitialSecrets { client, server })
}

pub(crate) fn aes128_header_mask(hp: &Aes128, sample: &[u8]) -> [u8; 5] {
    let mut block = [0u8; 16];
    block.copy_from_slice(&sample[..16]);
    hp.encrypt_block(Block::from_mut_slice(&mut block));
    [block[0], block[1], block[2], block[3], block[4]]
}

impl InitialKeys {
    pub fn header_mask(&self, sample: &[u8]) -> [u8; 5] {
        aes128_header_mask(&self.hp, sample)
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        let pb = pn.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= pb[i];
        }
        n
    }

    pub fn seal(
        &self,
        hdr: &[u8],
        pn_len: usize,
        pn: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, MimicError> {
        if !(1..=4).contains(&pn_len) || hdr.len() < 1 + pn_len {
            return Err(MimicError::InvalidArg("bad packet number length".into()));
        }
        if pn_len + payload.len() + AEAD_OVERHEAD < 20 {
            return Err(MimicError::ShortPacket);
        }
        let nonce_bytes = self.nonce(pn);
        let ct = self
            .aead
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: payload,
                    aad: hdr,
                },
            )
            .map_err(|_| MimicError::Protection)?;
        let mut out = Vec::with_capacity(hdr.len() + ct.len());
        out.extend_from_slice(hdr);
        out.extend_from_slice(&ct);
        let pn_off = hdr.len() - pn_len;
        let mask = self.header_mask(&out[pn_off + 4..pn_off + 20]);
        if (out[0] & 0x80) != 0 {
            out[0] ^= mask[0] & 0x0f;
        } else {
            out[0] ^= mask[0] & 0x1f;
        }
        for i in 0..pn_len {
            out[pn_off + i] ^= mask[1 + i];
        }
        Ok(out)
    }

    pub fn open(
        &self,
        pkt: &[u8],
        pn_off: usize,
        largest: i64,
    ) -> Result<(Vec<u8>, u64, Vec<u8>), MimicError> {
        if pn_off < 1 || pkt.len() < pn_off + 20 {
            return Err(MimicError::ShortPacket);
        }
        let mask = self.header_mask(&pkt[pn_off + 4..pn_off + 20]);
        let mut first = pkt[0];
        if (first & 0x80) != 0 {
            first ^= mask[0] & 0x0f;
        } else {
            first ^= mask[0] & 0x1f;
        }
        let pn_len = ((first & 0x03) as usize) + 1;
        if pn_off + pn_len + AEAD_OVERHEAD > pkt.len() {
            return Err(MimicError::ShortPacket);
        }
        let mut hdr = pkt[..pn_off + pn_len].to_vec();
        hdr[0] = first;
        let mut truncated = 0u64;
        for i in 0..pn_len {
            hdr[pn_off + i] ^= mask[1 + i];
            truncated = (truncated << 8) | (hdr[pn_off + i] as u64);
        }
        let pn = decode_packet_number(largest, truncated, (pn_len * 8) as u32);
        let nonce_bytes = self.nonce(pn);
        let payload = self
            .aead
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &pkt[pn_off + pn_len..],
                    aad: &hdr,
                },
            )
            .map_err(|_| MimicError::Protection)?;
        Ok((hdr, pn, payload))
    }
}

/// RFC 9000 Appendix A.3 packet number reconstruction.
pub fn decode_packet_number(largest: i64, truncated: u64, bits: u32) -> u64 {
    let expected = (largest + 1) as u64;
    let win = 1u64 << bits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate.saturating_add(hwin) <= expected && candidate < (1u64 << 62) - win {
        return candidate + win;
    }
    if candidate > expected.saturating_add(hwin) && candidate >= win {
        return candidate - win;
    }
    candidate
}

#[derive(Debug, Clone)]
pub struct InitialHeader<'a> {
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub token: &'a [u8],
    pub pn_offset: usize,
    pub end: usize,
}

pub fn parse_initial_header(b: &[u8]) -> Result<InitialHeader<'_>, MimicError> {
    if b.len() < 7 {
        return Err(MimicError::ShortPacket);
    }
    if (b[0] & 0xf0) != 0xc0 || u32::from_be_bytes([b[1], b[2], b[3], b[4]]) != 1 {
        return Err(MimicError::NotInitial);
    }
    let mut p = 5usize;
    let dl = b[p] as usize;
    if dl > 20 {
        return Err(MimicError::NotInitial);
    }
    p += 1;
    if p + dl > b.len() {
        return Err(MimicError::ShortPacket);
    }
    let dcid = &b[p..p + dl];
    p += dl;
    if p >= b.len() {
        return Err(MimicError::ShortPacket);
    }
    let sl = b[p] as usize;
    if sl > 20 {
        return Err(MimicError::NotInitial);
    }
    p += 1;
    if p + sl > b.len() {
        return Err(MimicError::ShortPacket);
    }
    let scid = &b[p..p + sl];
    p += sl;
    let (tok_len, n) = read_varint(&b[p..]);
    if n == 0 || tok_len > (b.len() - p) as u64 {
        return Err(MimicError::ShortPacket);
    }
    p += n;
    let tok_len = tok_len as usize;
    if p + tok_len > b.len() {
        return Err(MimicError::ShortPacket);
    }
    let token = &b[p..p + tok_len];
    p += tok_len;
    let (length, n) = read_varint(&b[p..]);
    if n == 0 || length > (b.len() - p) as u64 {
        return Err(MimicError::ShortPacket);
    }
    p += n;
    let length = length as usize;
    let end = p + length;
    if end > b.len() || length < 20 {
        return Err(MimicError::ShortPacket);
    }
    Ok(InitialHeader {
        dcid,
        scid,
        token,
        pn_offset: p,
        end,
    })
}

pub fn read_varint(b: &[u8]) -> (u64, usize) {
    if b.is_empty() {
        return (0, 0);
    }
    let n = 1usize << (b[0] >> 6);
    if b.len() < n {
        return (0, 0);
    }
    let mut v = (b[0] & 0x3f) as u64;
    for &byte in &b[1..n] {
        v = (v << 8) | (byte as u64);
    }
    (v, n)
}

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

pub fn append_varint(out: &mut Vec<u8>, v: u64, size: usize) {
    let sz = if size == 0 { varint_len(v) } else { size };
    match sz {
        1 => out.push(v as u8),
        2 => {
            out.push(0x40 | ((v >> 8) as u8));
            out.push(v as u8);
        }
        4 => {
            out.push(0x80 | ((v >> 24) as u8));
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
        }
        _ => {
            out.push(0xc0 | ((v >> 56) as u8));
            out.push((v >> 48) as u8);
            out.push((v >> 40) as u8);
            out.push((v >> 32) as u8);
            out.push((v >> 24) as u8);
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
        }
    }
}

// MARK: - QUIC Frames & CryptoStream

#[derive(Debug, Clone)]
pub struct QuicFrame {
    pub frame_type: u64,
    pub start: usize,
    pub len: usize,
    pub offset: u64,
    pub data: Vec<u8>,
    pub largest: u64,
}

pub fn parse_frames(p: &[u8]) -> Result<Vec<QuicFrame>, MimicError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let take_varint = |idx: &mut usize| -> Option<u64> {
        let (v, n) = read_varint(&p[*idx..]);
        if n == 0 {
            return None;
        }
        *idx += n;
        Some(v)
    };
    while i < p.len() {
        let start = i;
        let t = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
        let mut f = QuicFrame {
            frame_type: t,
            start,
            len: 0,
            offset: 0,
            data: Vec::new(),
            largest: 0,
        };
        match t {
            FRAME_PADDING => {
                while i < p.len() && p[i] == 0 {
                    i += 1;
                }
            }
            FRAME_PING => {}
            FRAME_ACK | FRAME_ACK_ECN => {
                f.largest = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                let _delay = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                let count = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                if count > p.len() as u64 {
                    return Err(MimicError::BadFrame);
                }
                let _first_range = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                for _ in 0..count {
                    let _gap = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                    let _len = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                }
                if t == FRAME_ACK_ECN {
                    for _ in 0..3 {
                        let _ = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                    }
                }
            }
            FRAME_CRYPTO => {
                f.offset = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                let length = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                if length > (p.len() - i) as u64 {
                    return Err(MimicError::BadFrame);
                }
                let length = length as usize;
                f.data = p[i..i + length].to_vec();
                i += length;
            }
            FRAME_CONNECTION_CLOSE => {
                let _err = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                let _ft = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                let length = take_varint(&mut i).ok_or(MimicError::BadFrame)?;
                if length > (p.len() - i) as u64 {
                    return Err(MimicError::BadFrame);
                }
                i += length as usize;
            }
            _ => return Err(MimicError::BadFrame),
        }
        f.len = i - start;
        out.push(f);
    }
    Ok(out)
}

pub fn append_crypto_frame(
    out: &mut Vec<u8>,
    off: u64,
    data: &[u8],
    off_size: usize,
    len_size: usize,
) {
    out.push(FRAME_CRYPTO as u8);
    append_varint(out, off, off_size);
    append_varint(out, data.len() as u64, len_size);
    out.extend_from_slice(data);
}

/// Encodes an RFC 9000 multi-range ACK frame covering every received packet number (`quicassemble.go:ackFrame`).
///
/// Examples (verified against Go `v313.05`):
/// - `[1, 2]` -> `02 02 00 00 01`
/// - `[1, 3, 4]` -> `02 04 00 01 01 00 00`
pub fn ack_frame(numbers: &[u64]) -> Vec<u8> {
    if numbers.is_empty() {
        return vec![FRAME_ACK as u8, 0, 0, 0, 0];
    }
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    // Group contiguous runs in descending order: (lo, hi).
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut hi = *sorted.last().unwrap();
    let mut lo = hi;
    for &n in sorted[..sorted.len() - 1].iter().rev() {
        if n + 1 == lo {
            lo = n;
        } else {
            runs.push((lo, hi));
            hi = n;
            lo = n;
        }
    }
    runs.push((lo, hi));

    let mut out = Vec::with_capacity(5 + 2 * runs.len());
    out.push(FRAME_ACK as u8);
    append_varint(&mut out, runs[0].1, 0); // Largest Acknowledged
    append_varint(&mut out, 0, 0); // ACK Delay = 0
    append_varint(&mut out, (runs.len() - 1) as u64, 0); // ACK Range Count
    append_varint(&mut out, runs[0].1 - runs[0].0, 0); // First ACK Range
    let mut prev_lo = runs[0].0;
    for &(r_lo, r_hi) in &runs[1..] {
        let gap = prev_lo - r_hi - 2;
        let len = r_hi - r_lo;
        append_varint(&mut out, gap, 0);
        append_varint(&mut out, len, 0);
        prev_lo = r_lo;
    }
    out
}

/// Chrome 159 packet number length rule (`quicassemble.go:numberLen`): 2 bytes when `pn == 2`, else 1.
#[inline]
pub fn number_len(pn: u64) -> usize {
    if pn == 2 {
        2
    } else {
        1
    }
}

#[derive(Default)]
pub struct CryptoStream {
    parts: Vec<(u64, Vec<u8>)>,
}

impl CryptoStream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, off: u64, data: &[u8]) -> bool {
        if off > MAX_CRYPTO_STREAM as u64
            || (data.len() as u64) > (MAX_CRYPTO_STREAM as u64) - off
        {
            return false;
        }
        self.parts.push((off, data.to_vec()));
        true
    }

    pub fn contiguous(&mut self) -> Vec<u8> {
        self.parts.sort_by_key(|(off, _)| *off);
        let mut out = Vec::new();
        for (off, data) in &self.parts {
            if *off > out.len() as u64 {
                break;
            }
            let end = *off + (data.len() as u64);
            if end > out.len() as u64 {
                let start = (out.len() as u64 - *off) as usize;
                out.extend_from_slice(&data[start..]);
            }
        }
        out
    }
}

// MARK: - Chaff & Initial Flight Assembly (Chrome 159 layout, `chaff.go` + `quicassemble.go`)

#[inline]
pub fn chaff_share(room: usize) -> usize {
    room.saturating_sub(CHAFF_RESERVE)
}

/// Scatters one or more `(slice, stream_offset)` runs across `2..=10` shortest-varint CRYPTO
/// frames plus `2..=10` PING frames and random PADDING (`chaff.go:scatter`).
pub fn chaff_payload_runs(
    rng: &mut impl Rng,
    runs: &[(&[u8], usize)],
    room: usize,
) -> Vec<u8> {
    let total_len: usize = runs.iter().map(|(s, _)| s.len()).sum();
    assert!(
        total_len <= chaff_share(room),
        "mimic: more of the stream than a datagram's share"
    );
    let n_pings = rng.gen_range(2..=10usize);
    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(10 + n_pings);
    let mut used = 0usize;

    let run_count = runs.iter().filter(|(s, _)| !s.is_empty()).count().max(1);
    let target_total = rng.gen_range(2..=10usize).min(total_len.max(1));
    let mut rem_frames = target_total.max(run_count);

    for (idx, &(piece, off)) in runs.iter().enumerate() {
        if piece.is_empty() {
            continue;
        }
        let runs_left = runs[idx + 1..].iter().filter(|(s, _)| !s.is_empty()).count();
        let max_for_this = rem_frames.saturating_sub(runs_left).min(piece.len()).max(1);
        let n_frames = if runs_left == 0 {
            max_for_this
        } else {
            rng.gen_range(1..=max_for_this)
        };
        rem_frames = rem_frames.saturating_sub(n_frames);

        let mut cuts = BTreeSet::new();
        while cuts.len() + 1 < n_frames {
            cuts.insert(rng.gen_range(1..piece.len()));
        }
        let mut at = Vec::with_capacity(n_frames + 1);
        at.push(0usize);
        at.extend(cuts);
        at.push(piece.len());

        for i in 0..at.len() - 1 {
            if at[i] == at[i + 1] {
                continue;
            }
            let mut f = Vec::new();
            // Chrome 159: shortest-varint CRYPTO frame lengths (`len_size = 0`).
            append_crypto_frame(&mut f, (off + at[i]) as u64, &piece[at[i]..at[i + 1]], 0, 0);
            used += f.len();
            frames.push(f);
        }
    }
    for _ in 0..n_pings {
        frames.push(vec![FRAME_PING as u8]);
        used += 1;
    }
    frames.shuffle(rng);

    let mut payload = Vec::with_capacity(room);
    let mut pad_left = room.saturating_sub(used);
    for (i, f) in frames.into_iter().enumerate() {
        if pad_left > 0 && i > 0 && rng.gen_bool(0.5) {
            let run = rng.gen_range(0..=pad_left);
            payload.resize(payload.len() + run, 0);
            pad_left -= run;
        }
        payload.extend_from_slice(&f);
    }
    payload.resize(payload.len() + pad_left, 0);
    payload
}

pub fn chaff_payload(rng: &mut impl Rng, piece: &[u8], off: usize, room: usize) -> Vec<u8> {
    chaff_payload_runs(rng, &[(piece, off)], room)
}

pub struct FlightParams<'a> {
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub token: &'a [u8],
    pub datagram_size: usize,
    pub first_packet: u64,
    pub use_chaff: bool,
    /// Chrome 159 `front` split point (`55..=86`, fixed per handshake across resends; `0` = draw randomly).
    pub front: usize,
}

#[inline]
pub fn initial_header_overhead(dcid: &[u8], scid: &[u8]) -> usize {
    initial_header_overhead_with_token_pn(dcid, scid, &[], 1)
}

#[inline]
pub fn initial_header_overhead_with_token(dcid: &[u8], scid: &[u8], token: &[u8]) -> usize {
    initial_header_overhead_with_token_pn(dcid, scid, token, 1)
}

#[inline]
pub fn initial_header_overhead_with_token_pn(
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn_len: usize,
) -> usize {
    1 + 4
        + 1
        + dcid.len()
        + 1
        + scid.len()
        + varint_len(token.len() as u64)
        + token.len()
        + 2
        + pn_len
}

pub fn build_initial_header(dcid: &[u8], scid: &[u8], payload_len: usize, pn: u64) -> Vec<u8> {
    build_initial_header_with_token_pn(dcid, scid, &[], payload_len, pn, 1)
}

pub fn build_initial_header_with_token(
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    payload_len: usize,
    pn: u64,
) -> Vec<u8> {
    build_initial_header_with_token_pn(dcid, scid, token, payload_len, pn, 1)
}

pub fn build_initial_header_with_token_pn(
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    payload_len: usize,
    pn: u64,
    pn_len: usize,
) -> Vec<u8> {
    let pn_len = pn_len.clamp(1, 4);
    let mut h = Vec::with_capacity(initial_header_overhead_with_token_pn(
        dcid, scid, token, pn_len,
    ));
    h.push(0xc0 | ((pn_len - 1) as u8));
    h.extend_from_slice(&1u32.to_be_bytes());
    h.push(dcid.len() as u8);
    h.extend_from_slice(dcid);
    h.push(scid.len() as u8);
    h.extend_from_slice(scid);
    append_varint(&mut h, token.len() as u64, 0);
    h.extend_from_slice(token);
    append_varint(&mut h, payload_len as u64, 2);
    for shift in (0..pn_len).rev() {
        h.push((pn >> (8 * shift)) as u8);
    }
    h
}

pub fn assemble_client_initial(
    secrets: &InitialSecrets,
    hello: &[u8],
    p: &FlightParams<'_>,
) -> Result<Vec<Vec<u8>>, MimicError> {
    if p.datagram_size < 1200 {
        return Err(MimicError::InvalidArg("DatagramSize < 1200".into()));
    }
    if p.dcid.len() > 20 || p.scid.len() > 20 {
        return Err(MimicError::InvalidArg("CID > 20 bytes".into()));
    }
    let base_ovh = initial_header_overhead_with_token_pn(p.dcid, p.scid, p.token, 1);
    let base_room = p.datagram_size.saturating_sub(base_ovh + AEAD_OVERHEAD);
    if base_room < 64 {
        return Err(MimicError::InvalidArg("DatagramSize too small".into()));
    }
    if hello.len() > MAX_CRYPTO_STREAM {
        return Err(MimicError::InvalidArg("ClientHello exceeds bound".into()));
    }
    let mut rng = rand::thread_rng();

    // Chrome 159 head+tail / middle split (`chaff.go`):
    // Packet 0 carries `[0..front)` AND `[end..n)`; Packet 1+ carry `[front..end)`.
    if p.use_chaff {
        let mut out = Vec::new();
        let mut pn = p.first_packet;
        let room_for = |packet_num: u64| -> (usize, usize) {
            let pnl = number_len(packet_num);
            let ovh = initial_header_overhead_with_token_pn(p.dcid, p.scid, p.token, pnl);
            (pnl, p.datagram_size.saturating_sub(ovh + AEAD_OVERHEAD))
        };
        let (pnl0, room0) = room_for(pn);
        let share0 = chaff_share(room0);
        if hello.len() <= share0 {
            let frames = chaff_payload_runs(&mut rng, &[(hello, 0)], room0);
            let hdr = build_initial_header_with_token_pn(
                p.dcid,
                p.scid,
                p.token,
                pnl0 + frames.len() + AEAD_OVERHEAD,
                pn,
                pnl0,
            );
            let pkt = secrets.client.seal(&hdr, pnl0, pn, &frames)?;
            if pkt.len() != p.datagram_size {
                return Err(MimicError::InvalidArg("assembled datagram wrong size".into()));
            }
            return Ok(vec![pkt]);
        }

        let front = if p.front > 0 {
            p.front
        } else {
            rng.gen_range(55..=86usize)
        }
        .min(hello.len() - 1)
        .min(share0.saturating_sub(1));

        let (_, room1) = room_for(pn + 1);
        let share1 = chaff_share(room1);
        let tail_room0 = share0.saturating_sub(front);
        let end = if hello.len() <= share0 + share1 {
            let mid_take = (hello.len() - front).min(share1);
            let candidate = front + mid_take;
            if candidate == hello.len() && hello.len() - front > 1 {
                // Keep a non-empty tail on packet 0 when hello barely exceeds 1 packet.
                let min_tail = ((hello.len() - front) / 4).min(tail_room0).max(1);
                hello.len() - min_tail
            } else {
                candidate
            }
        } else {
            hello.len().saturating_sub(tail_room0)
        };

        // Packet 0: head [0..front) + tail [end..hello.len())
        let runs0 = [(&hello[..front], 0usize), (&hello[end..], end)];
        let frames0 = chaff_payload_runs(&mut rng, &runs0, room0);
        let hdr0 = build_initial_header_with_token_pn(
            p.dcid,
            p.scid,
            p.token,
            pnl0 + frames0.len() + AEAD_OVERHEAD,
            pn,
            pnl0,
        );
        let pkt0 = secrets.client.seal(&hdr0, pnl0, pn, &frames0)?;
        if pkt0.len() != p.datagram_size {
            return Err(MimicError::InvalidArg("assembled datagram wrong size".into()));
        }
        out.push(pkt0);
        pn += 1;

        // Packet 1..: middle [front..end)
        let mut off = front;
        while off < end {
            let (pnl, room) = room_for(pn);
            let take = chaff_share(room).min(end - off);
            let frames = chaff_payload_runs(&mut rng, &[(&hello[off..off + take], off)], room);
            let hdr = build_initial_header_with_token_pn(
                p.dcid,
                p.scid,
                p.token,
                pnl + frames.len() + AEAD_OVERHEAD,
                pn,
                pnl,
            );
            let pkt = secrets.client.seal(&hdr, pnl, pn, &frames)?;
            if pkt.len() != p.datagram_size {
                return Err(MimicError::InvalidArg("assembled datagram wrong size".into()));
            }
            out.push(pkt);
            off += take;
            pn += 1;
        }
        return Ok(out);
    }

    let max_datagrams = hello.len() / (base_room - 16) + 2;
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut pn = p.first_packet;
    let mut first = true;

    while first || off < hello.len() {
        first = false;
        if out.len() >= max_datagrams {
            return Err(MimicError::InvalidArg("flight exceeded max datagrams".into()));
        }
        let pnl = number_len(pn);
        let ovh = initial_header_overhead_with_token_pn(p.dcid, p.scid, p.token, pnl);
        let room = p.datagram_size.saturating_sub(ovh + AEAD_OVERHEAD);
        let mut f = Vec::with_capacity(room);
        let crypto_hdr = 1 + varint_len(off as u64) + 2;
        let take = room.saturating_sub(crypto_hdr).min(hello.len() - off);
        if take > 0 {
            append_crypto_frame(&mut f, off as u64, &hello[off..off + take], 0, 2);
            off += take;
        }
        if f.len() < room {
            f.resize(room, 0);
        }
        let hdr = build_initial_header_with_token_pn(
            p.dcid,
            p.scid,
            p.token,
            pnl + f.len() + AEAD_OVERHEAD,
            pn,
            pnl,
        );
        let pkt = secrets.client.seal(&hdr, pnl, pn, &f)?;
        if pkt.len() != p.datagram_size {
            return Err(MimicError::InvalidArg("assembled datagram wrong size".into()));
        }
        out.push(pkt);
        pn += 1;
    }
    Ok(out)
}

pub fn initial_packet(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    frames: &[u8],
    size: usize,
) -> Result<Vec<u8>, MimicError> {
    let pnl = number_len(pn);
    let overhead = initial_header_overhead_with_token_pn(dcid, scid, &[], pnl);
    if size < overhead + AEAD_OVERHEAD {
        return Err(MimicError::ShortPacket);
    }
    let room = size - overhead - AEAD_OVERHEAD;
    if room < frames.len() || room < 4 {
        return Err(MimicError::ShortPacket);
    }
    let mut padded = Vec::with_capacity(room);
    padded.extend_from_slice(frames);
    padded.resize(room, 0);
    let hdr = build_initial_header_with_token_pn(
        dcid,
        scid,
        &[],
        pnl + padded.len() + AEAD_OVERHEAD,
        pn,
        pnl,
    );
    let pkt = keys.seal(&hdr, pnl, pn, &padded)?;
    if pkt.len() != size {
        return Err(MimicError::InvalidArg("initial packet wrong size".into()));
    }
    Ok(pkt)
}

pub struct OpenedInitial {
    pub stream: Vec<u8>,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub largest_pn: u64,
    pub numbers: Vec<u64>,
}

pub fn open_initial(
    datagrams: &[&[u8]],
    dcid_override: Option<&[u8]>,
    server_dir: bool,
) -> Result<OpenedInitial, MimicError> {
    let mut cs = CryptoStream::new();
    let mut keys: Option<InitialKeys> = None;
    let mut hdr_dcid = Vec::new();
    let mut hdr_scid = Vec::new();
    let mut largest = 0u64;
    let mut numbers = Vec::new();

    for &d in datagrams {
        let mut off = 0usize;
        while off < d.len() {
            let h = parse_initial_header(&d[off..])?;
            if keys.is_none() {
                hdr_dcid = h.dcid.to_vec();
                hdr_scid = h.scid.to_vec();
                let from = dcid_override.unwrap_or(h.dcid);
                let secrets = derive_initial_secrets(from)?;
                keys = Some(if server_dir {
                    secrets.server
                } else {
                    secrets.client
                });
            }
            let k = keys.as_ref().unwrap();
            let (_, pn, payload) = k.open(&d[off..off + h.end], h.pn_offset, -1)?;
            largest = largest.max(pn);
            numbers.push(pn);
            let frames = parse_frames(&payload)?;
            for f in frames {
                if f.frame_type == FRAME_CRYPTO {
                    cs.add(f.offset, &f.data);
                }
            }
            off += h.end;
        }
    }
    Ok(OpenedInitial {
        stream: cs.contiguous(),
        dcid: hdr_dcid,
        scid: hdr_scid,
        largest_pn: largest,
        numbers,
    })
}

pub fn read_client_initial(datagrams: &[&[u8]]) -> Result<(Vec<u8>, Vec<u8>), MimicError> {
    let opened = open_initial(datagrams, None, false)?;
    let (_, n) = parse_client_hello(&opened.stream)?;
    Ok((opened.stream[..n].to_vec(), opened.scid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{decode_hex, encode_hex};

    #[test]
    fn rfc9001_appendix_a_exact_vectors() {
        let dcid = decode_hex("8394c8f03e515708").unwrap();
        let (init_sec, ck, civ, chp) = initial_key_material(&dcid, "client in");
        let (_, sk, siv, shp) = initial_key_material(&dcid, "server in");
        assert_eq!(
            encode_hex(&init_sec),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );
        assert_eq!(encode_hex(&ck), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(encode_hex(&civ), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(encode_hex(&chp), "9f50449e04a0e810283a1e9933adedd2");
        assert_eq!(encode_hex(&sk), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(encode_hex(&siv), "0ac1493ca1905853b0bba03e");
        assert_eq!(encode_hex(&shp), "c206b8d9b9f0f37644430b490eeaa314");

        let secrets = derive_initial_secrets(&dcid).unwrap();

        // Appendix A.3 Server Initial
        let srv_hdr = decode_hex("c1000000010008f067a5502a4262b50040750001").unwrap();
        let srv_frames = decode_hex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
             88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
             0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
             020304",
        )
        .unwrap();
        let expected_srv_pkt = decode_hex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
             5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
             dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
             022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
             2158407dd074ee",
        )
        .unwrap();
        let sealed_srv = secrets.server.seal(&srv_hdr, 2, 1, &srv_frames).unwrap();
        assert_eq!(sealed_srv, expected_srv_pkt);

        let ph = parse_initial_header(&sealed_srv).unwrap();
        assert_eq!(ph.end, sealed_srv.len());
        let (opened_hdr, pn, opened_frames) =
            secrets.server.open(&sealed_srv, ph.pn_offset, -1).unwrap();
        assert_eq!(opened_hdr, srv_hdr);
        assert_eq!(pn, 1);
        assert_eq!(opened_frames, srv_frames);

        // Appendix A.2 Client Initial header mask & sample
        let cli_sample = decode_hex("d1b1c98dd7689fb8ec11d242b123dc9b").unwrap();
        assert_eq!(
            encode_hex(&secrets.client.header_mask(&cli_sample)),
            "437b9aec36"
        );
        let cli_hdr = decode_hex("c300000001088394c8f03e5157080000449e00000002").unwrap();
        let mut cli_frames = decode_hex(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
             04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578\
             616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
             04616c706e000500050100000000003300260024001d00209370b2c9caa47fba\
             baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
             0d0010000e0403050306030203080408050806002d00020101001c0002400100\
             3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000\
             75300901100f088394c8f03e51570806048000ffff",
        )
        .unwrap();
        cli_frames.resize(1162, 0);
        let sealed_cli = secrets.client.seal(&cli_hdr, 4, 2, &cli_frames).unwrap();
        assert_eq!(sealed_cli.len(), 1200);
        assert_eq!(
            encode_hex(&sealed_cli[..32]),
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11"
        );
        let ch = parse_initial_header(&sealed_cli).unwrap();
        let (_, cpn, cframes) = secrets.client.open(&sealed_cli, ch.pn_offset, -1).unwrap();
        assert_eq!(cpn, 2);
        assert_eq!(cframes, cli_frames);
    }
}
