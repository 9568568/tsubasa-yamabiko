// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Interleaved / streaming UDP FEC (`CapAlong`, bit 17) matching Go `internal/fec/along.go`.
//!
//! Wire framing:
//! - `TypeSource (0x17)`: 24-bit source sequence number + raw inner frame.
//! - `TypeRepair (0x18)`: 16-bit `last` + 16-bit `how` (`v=[15:10] | thin=[9:7] | id=[6:0]`) + GF(256) coded symbol.
//!
//! Decoder (`AlongCame`) performs on-the-fly reduced row-echelon Gauss-Jordan elimination over
//! GF(256) with primitive polynomial `0x11D`.

use crate::fec::{
    gf_add_mul, gf_gen_coeffs_mixed, gf_inv, gf_scale, FECEncoder, SYM_LEN_HDR,
};
use std::time::{Duration, Instant};

pub const ALONG_NEWEST: usize = 32;
pub const ALONG_KEEP_MIN: usize = 64;
pub const ALONG_KEEP_MOST: usize = 4096;
pub const ALONG_KEEP_FOR: Duration = Duration::from_millis(400);
pub const ALONG_LACK_MOST: usize = 512;
pub const ALONG_MAX_REACH: usize = 960;

/// Encodes `(v, thin, id)` into the 16-bit `how` descriptor:
/// `v = [15:10]` (6 bits), `thin = [9:7]` (3 bits), `id = [6:0]` (7 bits).
#[inline]
pub const fn how_encode(v: u8, thin: u8, id: u8) -> u16 {
    (((v as u16) & 0x3F) << 10) | (((thin as u16) & 0x07) << 7) | ((id as u16) & 0x7F)
}

#[inline]
pub const fn how_v(how: u16) -> u8 {
    ((how >> 10) & 0x3F) as u8
}

#[inline]
pub const fn how_thin(how: u16) -> u8 {
    ((how >> 7) & 0x07) as u8
}

#[inline]
pub const fn how_id(how: u16) -> u8 {
    (how & 0x7F) as u8
}

/// Decodes the window reach (`0..=960`) from the 6-bit exponent/mantissa `v = how >> 10`.
/// - `v < 16`: `v`
/// - `v >= 16`: `(8 + (v & 7)) << ((v >> 3) - 1)`
#[inline]
pub const fn how_reach_v(v: u8) -> usize {
    let v = (v & 0x3F) as usize;
    if v < 16 {
        v
    } else {
        (8 + (v & 7)) << ((v >> 3) - 1)
    }
}

#[inline]
pub const fn how_reach(how: u16) -> usize {
    how_reach_v(how_v(how))
}

/// Picks the smallest 6-bit `v` whose `reach(v) >= k` (capped at `v = 63`, `reach = 960`),
/// and chooses `thin` so that `near + ((reach - near) >> thin)` does not exceed `reads`
/// (taking into account repair rate `share` when `share > 0`).
pub fn how_for(k: usize, share: f64, reads: usize, seed_id: u8) -> u16 {
    let target = k.min(ALONG_MAX_REACH);
    let mut v: u8 = 0;
    while v < 63 && how_reach_v(v) < target {
        v += 1;
    }
    let reach = how_reach_v(v);
    let near = reach.min(ALONG_NEWEST);
    let rest = reach.saturating_sub(near);
    let mut thin: u8 = 0;
    if rest > 0 && reads > 0 {
        // Each packet in the far window is read with probability `2^-thin` per repair;
        // also bound total symbols read per repair to keep CPU bounded.
        let budget = if share > 0.0 {
            ((reads as f64) / share).max(ALONG_NEWEST as f64)
        } else {
            reads as f64
        };
        while thin < 7 {
            let far = rest >> thin;
            if ((near + far) as f64) <= budget {
                break;
            }
            thin += 1;
        }
    }
    how_encode(v, thin, seed_id)
}

/// Computes the source offsets `back` (newest-first, `0 = last`) and GF(256) coefficients
/// for a `TypeRepair` frame with `(how, last)`, matching Go `internal/fec/along.go:picks.pick`
/// bit-for-bit.
pub fn along_pick(how: u16, last: u16) -> (Vec<usize>, Vec<u8>) {
    let reach = how_reach(how);
    if reach == 0 {
        return (Vec::new(), Vec::new());
    }
    let thin = how_thin(how) as usize;
    let near = reach.min(ALONG_NEWEST);
    let far = reach.saturating_sub(near) >> thin;
    let n = near + far;
    let seed = FECEncoder::repair_seed(last as u32, how as usize);
    let buf = gf_gen_coeffs_mixed(seed, n + far);
    let coeffs = buf[..n].to_vec();
    let mut back = Vec::with_capacity(n);
    for b in 0..near {
        back.push(b);
    }
    for i in 0..far {
        let which = buf[n + i] as usize;
        let offset = near + (i << thin) + (which >> (8 - thin));
        back.push(offset);
    }
    (back, coeffs)
}

/// Negative-binomial redundancy sizing (`fec.Enough(loss, clump, k, miss)`):
/// returns the smallest number of repair packets `r >= 0` needed so that the probability
/// of failing to recover `k` sources under loss rate `loss` and burstiness `clump >= 1`
/// does not exceed `miss`.
///
/// Distribution: `q = 1 - (1 - loss) / clump`, `shape = k * loss / (clump - 1 + loss)`,
/// `P(X = j) = C(shape + j - 1, j) * (1 - q)^shape * q^j`.
pub fn fec_enough(loss: f64, clump: f64, k: usize, miss: f64) -> usize {
    if k == 0 || loss <= 0.0 || miss >= 1.0 {
        return 0;
    }
    let loss = loss.clamp(0.0, 0.95);
    let clump = clump.max(1.0);
    let miss = miss.clamp(1e-12, 1.0);
    let q = (1.0 - (1.0 - loss) / clump).clamp(0.0, 0.999999);
    if q <= 0.0 {
        return 0;
    }
    let denom = clump - 1.0 + loss;
    if denom <= 0.0 {
        return 0;
    }
    let shape = (k as f64) * loss / denom;
    let target_cdf = 1.0 - miss;
    let log_p0 = shape * (-q).ln_1p();
    let max_r = ((k as f64 * 8.0 / (1.0 - loss).max(0.05)).ceil() as usize).clamp(32, 4096);

    if log_p0 > -700.0 {
        let mut p = log_p0.exp();
        let mut cdf = p;
        if cdf >= target_cdf {
            return 0;
        }
        for j in 1..=max_r {
            p *= ((shape + (j as f64) - 1.0) / (j as f64)) * q;
            cdf += p;
            if cdf >= target_cdf || p == 0.0 {
                return j;
            }
        }
        return max_r;
    }

    // Large-shape fallback: log-gamma PMF around the mode to prevent underflow.
    let mode = (((shape - 1.0).max(0.0)) * q / (1.0 - q)).floor() as usize;
    let log_q = q.ln();
    let log_1mq = (-q).ln_1p();
    let lg_shape = ln_gamma(shape);
    let mut cdf = 0.0f64;
    for j in 0..=max_r {
        let jf = j as f64;
        let lp = ln_gamma(shape + jf) - lg_shape - ln_gamma(jf + 1.0)
            + shape * log_1mq
            + jf * log_q;
        if lp > -745.0 {
            cdf += lp.exp();
        }
        if j >= mode && cdf >= target_cdf {
            return j;
        }
    }
    max_r
}

fn ln_gamma(x: f64) -> f64 {
    // Lanczos approximation (g = 7, n = 9) accurate to ~1e-13 for x > 0.
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        std::f64::consts::PI.ln() - (std::f64::consts::PI * x).sin().ln() - ln_gamma(1.0 - x)
    } else {
        let xm1 = x - 1.0;
        let mut a = COEFFS[0];
        for (i, &c) in COEFFS.iter().enumerate().skip(1) {
            a += c / (xm1 + i as f64);
        }
        let t = xm1 + 7.5;
        0.5 * (2.0 * std::f64::consts::PI).ln() + (xm1 + 0.5) * t.ln() - t + a.ln()
    }
}

#[derive(Clone, Default)]
struct SentSlot {
    num: u64,
    data: Vec<u8>,
    at: Option<Instant>,
    has: bool,
}

/// Interleaved streaming FEC sender ring (`fec.Sent`, `internal/fec/along.go`).
pub struct AlongSent {
    ring: Vec<SentSlot>,
    first: u64,
    next: u64,
    last_repair_at: u64,
    seed_id: u8,
    has_repaired: bool,
    last_add: Option<Instant>,
    coded_scratch: Vec<u8>,
}

impl Default for AlongSent {
    fn default() -> Self {
        Self::new()
    }
}

impl AlongSent {
    pub fn new() -> Self {
        Self {
            ring: Vec::new(),
            first: 0,
            next: 0,
            last_repair_at: 0,
            seed_id: 0,
            has_repaired: false,
            last_add: None,
            coded_scratch: Vec::new(),
        }
    }

    #[inline]
    pub fn first(&self) -> u64 {
        self.first
    }

    /// Advances the earliest repairable source sequence past `n` (`first = max(first, n + 1)`),
    /// skipping older oversized sources that exceed a shrunk path MTU (`PR #80/#81`).
    #[inline]
    pub fn pass(&mut self, n: u64) {
        let next_first = n.saturating_add(1);
        if next_first > self.first {
            self.first = next_first;
        }
    }

    #[inline]
    pub fn next_num(&self) -> u64 {
        self.next
    }

    #[inline]
    pub fn last_num(&self) -> Option<u64> {
        if self.next == 0 {
            None
        } else {
            Some(self.next - 1)
        }
    }

    #[inline]
    pub fn last_add(&self) -> Option<Instant> {
        self.last_add
    }

    fn ensure_capacity(&mut self, num: u64, now: Instant) {
        if self.ring.is_empty() {
            self.ring = vec![SentSlot::default(); ALONG_KEEP_MIN];
            return;
        }
        let mask = self.ring.len() - 1;
        let slot = &self.ring[(num as usize) & mask];
        if slot.has
            && self.ring.len() < ALONG_KEEP_MOST
            && slot
                .at
                .is_some_and(|at| now.saturating_duration_since(at) < ALONG_KEEP_FOR)
        {
            let new_len = (self.ring.len() * 2).min(ALONG_KEEP_MOST);
            let mut grown = vec![SentSlot::default(); new_len];
            let new_mask = new_len - 1;
            for old in self.ring.drain(..) {
                if old.has {
                    let idx = (old.num as usize) & new_mask;
                    grown[idx] = old;
                }
            }
            self.ring = grown;
        }
    }

    /// Stores a source packet and returns its monotonically increasing sequence number (starting at 0).
    pub fn add(&mut self, inner: &[u8], now: Instant) -> u64 {
        let num = self.next;
        self.next = self.next.wrapping_add(1);
        self.ensure_capacity(num, now);
        let mask = self.ring.len() - 1;
        self.ring[(num as usize) & mask] = SentSlot {
            num,
            data: inner.to_vec(),
            at: Some(now),
            has: true,
        };
        self.last_add = Some(now);
        num
    }

    /// Releases the ring buffer and scratch buffers after idle (`AlongSent.Forget`, PR #77).
    pub fn forget(&mut self) {
        self.ring.clear();
        self.ring.shrink_to_fit();
        self.coded_scratch.clear();
        self.coded_scratch.shrink_to_fit();
    }

    /// Counts how many newest consecutive sources (`>= first`) have timestamp `>= cutoff`.
    pub fn since(&self, cutoff: Instant) -> usize {
        if self.ring.is_empty() || self.next <= self.first {
            return 0;
        }
        let mask = self.ring.len() - 1;
        let max_scan = self
            .ring
            .len()
            .min((self.next - self.first) as usize)
            .min(ALONG_MAX_REACH);
        let mut count = 0usize;
        for back in 0..max_scan {
            let num = self.next - 1 - (back as u64);
            let slot = &self.ring[(num as usize) & mask];
            if !slot.has || slot.num != num {
                break;
            }
            if slot.at.is_some_and(|at| at >= cutoff) {
                count += 1;
            } else {
                break;
            }
        }
        count
    }

    /// Resolves a 16-bit `last` (from NACK) near the sender's newest sequence number.
    pub fn near_last16(&self, last16: u16) -> Option<u64> {
        let top = self.last_num()?;
        let diff = (last16.wrapping_sub(top as u16) as i16) as i64;
        let cand = (top as i64) + diff;
        if cand < 0 || (cand as u64) > top {
            return None;
        }
        Some(cand as u64)
    }

    /// Builds a `TypeRepair` coded symbol covering `k` sources ending at `last`.
    /// Returns `Some((how, coded))` or `None` if no sources are available.
    pub fn repair(
        &mut self,
        last: u64,
        k: usize,
        share: f64,
        reads: usize,
    ) -> Option<(u16, Vec<u8>)> {
        if self.ring.is_empty() || k == 0 || last < self.first {
            return None;
        }
        let avail = (last - self.first + 1).min(self.ring.len() as u64) as usize;
        let req_k = k.min(avail).min(ALONG_MAX_REACH);
        if req_k == 0 {
            return None;
        }
        if !self.has_repaired || self.last_repair_at != last {
            self.last_repair_at = last;
            self.seed_id = 0;
            self.has_repaired = true;
        }
        let id = self.seed_id;
        self.seed_id = self.seed_id.wrapping_add(1) & 0x7F;

        let how = how_for(req_k, share, reads, id);
        let (back, coeffs) = along_pick(how, last as u16);
        if back.is_empty() {
            return None;
        }

        let mask = self.ring.len() - 1;
        let mut max_e = 0usize;
        for &b in &back {
            if (b as u64) > last - self.first {
                return None;
            }
            let num = last - (b as u64);
            let slot = &self.ring[(num as usize) & mask];
            if !slot.has || slot.num != num {
                return None;
            }
            max_e = max_e.max(slot.data.len() + SYM_LEN_HDR);
        }
        if max_e < SYM_LEN_HDR {
            return None;
        }

        self.coded_scratch.clear();
        self.coded_scratch.resize(max_e, 0);
        for (&b, &c) in back.iter().zip(coeffs.iter()) {
            let num = last - (b as u64);
            let slot = &self.ring[(num as usize) & mask];
            let slen = slot.data.len();
            let hdr = (slen as u16).to_be_bytes();
            gf_add_mul(&mut self.coded_scratch[..SYM_LEN_HDR], &hdr, c);
            if slen > 0 {
                gf_add_mul(
                    &mut self.coded_scratch[SYM_LEN_HDR..SYM_LEN_HDR + slen],
                    &slot.data,
                    c,
                );
            }
        }
        Some((how, self.coded_scratch.clone()))
    }
}

/// Missing source entry tracked by `AlongCame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lacking {
    pub num: u64,
    pub since: Instant,
}

#[derive(Clone, Default)]
struct CameSlot {
    num: u64,
    data: Vec<u8>,
    at: Option<Instant>,
    has: bool,
}

struct AlongRow {
    /// Missing source sequence numbers sorted ascending; `of[0]` is the unique pivot (`c[0] == 1`).
    of: Vec<u64>,
    c: Vec<u8>,
    b: Vec<u8>,
}

/// Interleaved streaming FEC receiver & on-the-fly Gauss-Jordan decoder (`fec.Came`, `internal/fec/along.go`).
pub struct AlongCame {
    /// Internal sequence numbers are offset by `BASE = 1 << 24` so early wraparound never underflows `u64`.
    ring: Vec<CameSlot>,
    started: bool,
    top: u64,
    low: u64,
    lack: Vec<Lacking>,
    rows: Vec<AlongRow>,
    late_ema_ns: f64,
}

impl Default for AlongCame {
    fn default() -> Self {
        Self::new()
    }
}

impl AlongCame {
    const BASE: u64 = 1u64 << 24;

    pub fn new() -> Self {
        Self {
            ring: Vec::new(),
            started: false,
            top: Self::BASE - 1,
            low: Self::BASE,
            lack: Vec::new(),
            rows: Vec::new(),
            late_ema_ns: 0.0,
        }
    }

    #[inline]
    pub fn lacking(&self) -> &[Lacking] {
        &self.lack
    }

    #[inline]
    pub fn lack_len(&self) -> usize {
        self.lack.len()
    }

    /// Reordering holdback wait derived from observed late source arrivals (`link/along.go:late.wait`).
    #[inline]
    pub fn late_wait(&self) -> Duration {
        if self.late_ema_ns <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_nanos((self.late_ema_ns * 1.5).min(40_000_000.0) as u64)
        }
    }

    #[inline]
    pub fn wire_num(internal: u64) -> u64 {
        internal.wrapping_sub(Self::BASE)
    }

    fn near(&self, n: u32, bits: u32) -> u64 {
        let shift = 32 - bits;
        let top_low = Self::wire_num(self.top) as u32;
        let by = (((n.wrapping_sub(top_low)) << shift) as i32) >> shift;
        self.top.wrapping_add(by as i64 as u64)
    }

    fn ensure_ring(&mut self, at: u64, now: Instant) {
        if self.ring.is_empty() {
            self.ring = vec![CameSlot::default(); ALONG_KEEP_MIN];
            return;
        }
        let mask = self.ring.len() - 1;
        let slot = &self.ring[(at as usize) & mask];
        if slot.has
            && slot.num != at
            && self.ring.len() < ALONG_KEEP_MOST
            && slot
                .at
                .is_some_and(|t| now.saturating_duration_since(t) < ALONG_KEEP_FOR)
        {
            let new_len = (self.ring.len() * 2).min(ALONG_KEEP_MOST);
            let mut grown = vec![CameSlot::default(); new_len];
            let new_mask = new_len - 1;
            for old in self.ring.drain(..) {
                if old.has {
                    let idx = (old.num as usize) & new_mask;
                    grown[idx] = old;
                }
            }
            self.ring = grown;
        }
    }

    fn store_slot(&mut self, at: u64, payload: &[u8], now: Instant) {
        self.ensure_ring(at, now);
        let mask = self.ring.len() - 1;
        self.ring[(at as usize) & mask] = CameSlot {
            num: at,
            data: payload.to_vec(),
            at: Some(now),
            has: true,
        };
    }

    fn slot_of(&self, at: u64) -> Option<&CameSlot> {
        if self.ring.is_empty() {
            return None;
        }
        let s = &self.ring[(at as usize) & (self.ring.len() - 1)];
        if s.has && s.num == at {
            Some(s)
        } else {
            None
        }
    }

    fn up_to(&mut self, at: u64, now: Instant) {
        if !self.started {
            self.started = true;
            self.top = at;
            self.low = at;
            return;
        }
        if at <= self.top {
            return;
        }
        let gap = at - self.top;
        if gap > (ALONG_LACK_MOST as u64) {
            let skip = at - (ALONG_LACK_MOST as u64);
            self.settle(skip + 1);
            let from = self.top.max(skip);
            for n in (from + 1)..at {
                self.lack.push(Lacking { num: n, since: now });
            }
        } else {
            for n in (self.top + 1)..at {
                self.lack.push(Lacking { num: n, since: now });
            }
        }
        self.top = at;
        if self.lack.len() > ALONG_LACK_MOST {
            let drop_to = self.lack[self.lack.len() - ALONG_LACK_MOST].num;
            self.settle(drop_to);
        }
    }

    fn settle(&mut self, n: u64) {
        if n <= self.low {
            return;
        }
        self.low = n;
        let drop_l = self.lack.partition_point(|l| l.num < n);
        if drop_l > 0 {
            self.lack.drain(0..drop_l);
        }
        self.rows.retain(|r| r.of.first().is_some_and(|&p| p >= n));
    }

    /// Settles all missing entries older than `cutoff` (`now - 400ms`).
    pub fn give_up(&mut self, cutoff: Instant) {
        let mut to = self.low;
        for l in &self.lack {
            if l.since <= cutoff {
                to = l.num + 1;
            } else {
                break;
            }
        }
        if to > self.low {
            self.settle(to);
        }
    }

    /// Ingests a `TypeSource` (`0x17`) packet with 24-bit wire sequence `n24`.
    /// Returns `(is_first_arrival, lateness, recovered_sources)`.
    pub fn source(
        &mut self,
        n24: u32,
        payload: &[u8],
        now: Instant,
    ) -> (bool, Duration, Vec<(u64, Vec<u8>)>) {
        let at = if !self.started {
            Self::BASE + ((n24 & 0x00FF_FFFF) as u64)
        } else {
            self.near(n24 & 0x00FF_FFFF, 24)
        };
        if !self.started {
            self.started = true;
            self.top = at;
            self.low = at;
            self.store_slot(at, payload, now);
            return (true, Duration::ZERO, Vec::new());
        }
        if at > self.top {
            self.up_to(at, now);
            self.store_slot(at, payload, now);
            return (true, Duration::ZERO, Vec::new());
        }
        if self.slot_of(at).is_some() {
            return (false, Duration::ZERO, Vec::new());
        }
        // Check if it was waited on in `lack`
        let waited = self.lack.binary_search_by_key(&at, |l| l.num).ok();
        let late = match waited {
            Some(idx) => {
                let l = self.lack.remove(idx);
                let d = now.saturating_duration_since(l.since);
                let ns = d.as_nanos() as f64;
                if self.late_ema_ns <= 0.0 {
                    self.late_ema_ns = ns;
                } else {
                    self.late_ema_ns = self.late_ema_ns * 0.875 + ns * 0.125;
                }
                d
            }
            None => {
                // Evicted or already settled
                if at >= self.low {
                    self.store_slot(at, payload, now);
                }
                return (true, Duration::ZERO, Vec::new());
            }
        };
        self.store_slot(at, payload, now);
        self.substitute_known(at, payload);
        let recovered = self.found(now);
        (true, late, recovered)
    }

    /// Ingests a `TypeRepair` (`0x18`) packet with 16-bit `last16`, 16-bit `how`, and `coded`.
    /// Returns any newly reconstructed `(wire_num, inner_payload)` pairs in ascending order.
    pub fn repair(
        &mut self,
        last16: u16,
        how: u16,
        coded: &[u8],
        now: Instant,
    ) -> Vec<(u64, Vec<u8>)> {
        let reach = how_reach(how);
        if reach < 1 || coded.len() < SYM_LEN_HDR {
            return Vec::new();
        }
        let end = if !self.started {
            Self::BASE + (last16 as u64)
        } else {
            self.near(last16 as u32, 16)
        };
        if self.started && end > self.top + (ALONG_LACK_MOST as u64) {
            return Vec::new();
        }
        let was_top = self.top;
        let was_started = self.started;
        if !was_started {
            // Initialize around `end`, marking `end` itself as lacking too
            self.started = true;
            let start = end.saturating_sub((reach - 1) as u64);
            self.low = start;
            self.top = end;
            for n in start..=end {
                self.lack.push(Lacking { num: n, since: now });
            }
        } else if end > was_top {
            self.up_to(end, now);
            self.lack.push(Lacking {
                num: end,
                since: now,
            });
            if self.lack.len() > ALONG_LACK_MOST {
                let drop_to = self.lack[self.lack.len() - ALONG_LACK_MOST].num;
                self.settle(drop_to);
            }
        }

        let start = end + 1 - (reach as u64);
        let has_missing_in_span = self
            .lack
            .iter()
            .any(|l| l.num >= start && l.num <= end);
        if !has_missing_in_span {
            return Vec::new();
        }

        let (back, coeffs) = along_pick(how, last16);
        let mut rhs = coded.to_vec();
        let mut missing_of = Vec::new();
        let mut missing_c = Vec::new();

        for (&b, &c) in back.iter().zip(coeffs.iter()) {
            let Some(num) = end.checked_sub(b as u64) else {
                return Vec::new();
            };
            if let Some(slot) = self.slot_of(num) {
                let slen = slot.data.len();
                let need_len = SYM_LEN_HDR + slen;
                if rhs.len() < need_len {
                    rhs.resize(need_len, 0);
                }
                let hdr = (slen as u16).to_be_bytes();
                gf_add_mul(&mut rhs[..SYM_LEN_HDR], &hdr, c);
                if slen > 0 {
                    gf_add_mul(&mut rhs[SYM_LEN_HDR..need_len], &slot.data, c);
                }
            } else {
                if num < self.low {
                    return Vec::new(); // already settled / evicted while missing
                }
                // Check if truly lacking (vs evicted after arrival)
                if self.lack.binary_search_by_key(&num, |l| l.num).is_err() {
                    return Vec::new();
                }
                missing_of.push(num);
                missing_c.push(c);
            }
        }
        if missing_of.is_empty() {
            return Vec::new();
        }
        // `back` is ascending => `num = end - b` is descending; reverse to ascending order!
        missing_of.reverse();
        missing_c.reverse();

        self.put(AlongRow {
            of: missing_of,
            c: missing_c,
            b: rhs,
        });
        self.found(now)
    }

    fn substitute_known(&mut self, at: u64, payload: &[u8]) {
        let mut loose = Vec::new();
        let mut i = 0usize;
        while i < self.rows.len() {
            if let Ok(pos) = self.rows[i].of.binary_search(&at) {
                let coef = self.rows[i].c[pos];
                let need = SYM_LEN_HDR + payload.len();
                if self.rows[i].b.len() < need {
                    self.rows[i].b.resize(need, 0);
                }
                let hdr = (payload.len() as u16).to_be_bytes();
                gf_add_mul(&mut self.rows[i].b[..SYM_LEN_HDR], &hdr, coef);
                if !payload.is_empty() {
                    gf_add_mul(&mut self.rows[i].b[SYM_LEN_HDR..need], payload, coef);
                }
                self.rows[i].of.remove(pos);
                self.rows[i].c.remove(pos);
                if self.rows[i].of.is_empty() {
                    self.rows.swap_remove(i);
                    continue;
                }
                if pos == 0 {
                    let row = self.rows.swap_remove(i);
                    loose.push(row);
                    continue;
                }
            }
            i += 1;
        }
        for r in loose {
            self.put(r);
        }
    }

    /// Inserts `r` into reduced row-echelon `self.rows` (unique pivots `o.of[0]` with `o.c[0] == 1`).
    fn put(&mut self, mut r: AlongRow) {
        // 1. Eliminate every existing pivot present in `r`.
        for o in &self.rows {
            let piv = o.of[0];
            if let Ok(pos) = r.of.binary_search(&piv) {
                let f = r.c[pos];
                if f != 0 {
                    Self::row_sub(&mut r, o, f);
                    if r.of.is_empty() {
                        return;
                    }
                }
            }
        }
        if r.of.is_empty() {
            return;
        }
        // 2. Normalize leading coefficient to 1.
        let lead_c = r.c[0];
        if lead_c != 1 {
            let inv = gf_inv(lead_c);
            gf_scale(&mut r.c, inv);
            gf_scale(&mut r.b, inv);
        }
        let piv = r.of[0];
        // 3. Back-eliminate `piv` from every existing row containing it.
        for o in &mut self.rows {
            if let Ok(pos) = o.of.binary_search(&piv) {
                let f = o.c[pos];
                if f != 0 {
                    Self::row_sub(o, &r, f);
                }
            }
        }
        self.rows.push(r);
    }

    /// Performs `dst ^= f * src` on sparse sorted `(of, c)` vectors and dense `b` payload.
    fn row_sub(dst: &mut AlongRow, src: &AlongRow, f: u8) {
        if dst.b.len() < src.b.len() {
            dst.b.resize(src.b.len(), 0);
        }
        gf_add_mul(&mut dst.b[..src.b.len()], &src.b, f);

        let mut new_of = Vec::with_capacity(dst.of.len() + src.of.len());
        let mut new_c = Vec::with_capacity(dst.c.len() + src.c.len());
        let mut i = 0usize;
        let mut j = 0usize;
        let mul_byte = |a: u8, b: u8| -> u8 {
            let mut tmp = [0u8; 1];
            gf_add_mul(&mut tmp, &[a], b);
            tmp[0]
        };
        while i < dst.of.len() && j < src.of.len() {
            match dst.of[i].cmp(&src.of[j]) {
                std::cmp::Ordering::Less => {
                    new_of.push(dst.of[i]);
                    new_c.push(dst.c[i]);
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    let v = mul_byte(src.c[j], f);
                    if v != 0 {
                        new_of.push(src.of[j]);
                        new_c.push(v);
                    }
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    let v = dst.c[i] ^ mul_byte(src.c[j], f);
                    if v != 0 {
                        new_of.push(dst.of[i]);
                        new_c.push(v);
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < dst.of.len() {
            new_of.push(dst.of[i]);
            new_c.push(dst.c[i]);
            i += 1;
        }
        while j < src.of.len() {
            let v = mul_byte(src.c[j], f);
            if v != 0 {
                new_of.push(src.of[j]);
                new_c.push(v);
            }
            j += 1;
        }
        dst.of = new_of;
        dst.c = new_c;
    }

    fn found(&mut self, now: Instant) -> Vec<(u64, Vec<u8>)> {
        let mut solved = Vec::new();
        let mut i = 0usize;
        while i < self.rows.len() {
            if self.rows[i].of.len() == 1 {
                let row = self.rows.swap_remove(i);
                solved.push(row);
            } else {
                i += 1;
            }
        }
        if solved.is_empty() {
            return Vec::new();
        }
        solved.sort_by_key(|r| r.of[0]);
        let mut out = Vec::with_capacity(solved.len());
        for r in solved {
            let at = r.of[0];
            if r.b.len() < SYM_LEN_HDR {
                continue;
            }
            let n = u16::from_be_bytes([r.b[0], r.b[1]]) as usize;
            if SYM_LEN_HDR + n > r.b.len() {
                continue;
            }
            let payload = r.b[SYM_LEN_HDR..SYM_LEN_HDR + n].to_vec();
            self.store_slot(at, &payload, now);
            if let Ok(idx) = self.lack.binary_search_by_key(&at, |l| l.num) {
                self.lack.remove(idx);
            }
            out.push((Self::wire_num(at), payload));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{decode_hex, encode_hex};

    #[test]
    fn along_how_reach_boundaries_match_go_vectors() {
        for v in 0u8..16 {
            assert_eq!(how_reach_v(v), v as usize);
        }
        let cases = [
            (16u8, 16usize),
            (17, 18),
            (23, 30),
            (24, 32),
            (31, 60),
            (32, 64),
            (40, 128),
            (48, 256),
            (56, 512),
            (62, 896),
            (63, 960),
        ];
        for (v, expected) in cases {
            assert_eq!(how_reach_v(v), expected, "reach({v}) mismatch");
            assert_eq!(how_reach(how_encode(v, 0, 0)), expected);
        }
    }

    #[test]
    fn along_picks_and_end_to_end_repair_match_exact_go_v313_vectors() {
        // Vector 3a: last=0x0020, how=0x4000 (v=16, reach=16, thin=0, id=0)
        assert_eq!(FECEncoder::repair_seed(0x0020, 0x4000), 0x8e88_ed73);
        let (back_a, c_a) = along_pick(0x4000, 0x0020);
        assert_eq!(back_a.len(), 16);
        assert_eq!(back_a, (0..16).collect::<Vec<_>>());
        assert_eq!(&c_a[0..4], &[0xc1, 0x27, 0x6b, 0x0a]);
        assert_eq!(&c_a[12..16], &[0xb8, 0x6f, 0x63, 0x9b]);

        // Vector 3b: last=0x1234, how=0x8105 (v=32, reach=64, thin=2, id=5)
        assert_eq!(FECEncoder::repair_seed(0x1234, 0x8105), 0x7f64_dee9);
        let (back_b, c_b) = along_pick(0x8105, 0x1234);
        assert_eq!(back_b.len(), 40);
        assert_eq!(&back_b[0..4], &[0, 1, 2, 3]);
        assert_eq!(&back_b[36..40], &[49, 53, 59, 62]);
        assert_eq!(&c_b[0..4], &[0x09, 0x73, 0x0f, 0x46]);
        assert_eq!(&c_b[36..40], &[0xc1, 0x3d, 0x85, 0x6b]);

        // Vector 4: End-to-End TypeRepair encode/decode
        let now = Instant::now();
        let s0 = decode_hex("1400000068656c6c6f").unwrap();
        let s1 = decode_hex("14000001776f726c6421").unwrap();
        let mut sent = AlongSent::new();
        assert_eq!(sent.add(&s0, now), 0);
        assert_eq!(sent.add(&s1, now), 1);
        let (how, coded) = sent.repair(1, 2, 0.25, 32).expect("repair");
        assert_eq!(how, 0x0800);
        assert_eq!(encode_hex(&coded), "0005580000bb1c9ae6950d45");

        let mut came = AlongCame::new();
        let (first, _, rec0) = came.source(0, &s0, now);
        assert!(first);
        assert!(rec0.is_empty());
        let rec1 = came.repair(1, how, &coded, now);
        assert_eq!(rec1.len(), 1);
        assert_eq!(rec1[0].0, 1);
        assert_eq!(rec1[0].1, s1);
    }

    #[test]
    fn along_multi_loss_gauss_jordan_and_fec_enough() {
        let now = Instant::now();
        let mut sent = AlongSent::new();
        let mut came = AlongCame::new();
        let mut payloads = Vec::new();
        for i in 0..20usize {
            let p: Vec<u8> = (0..(50 + i * 3))
                .map(|j| ((i * 31 + j * 17 + 7) & 0xFF) as u8)
                .collect();
            let n = sent.add(&p, now);
            assert_eq!(n, i as u64);
            payloads.push(p);
        }
        // Deliver all except 3, 7, 11, 18
        let lost = [3usize, 7, 11, 18];
        for (i, p) in payloads.iter().enumerate() {
            if !lost.contains(&i) {
                let (first, _, rec) = came.source(i as u32, p, now);
                assert!(first);
                assert!(rec.is_empty());
            }
        }
        assert_eq!(came.lacking().len(), 4);

        // Emit 5 repairs covering the 20 packets -> should recover all 4 lost packets!
        let mut recovered = std::collections::HashMap::new();
        for _ in 0..5 {
            let (how, coded) = sent.repair(19, 20, 0.25, 32).unwrap();
            for (n, data) in came.repair(19, how, &coded, now) {
                recovered.insert(n as usize, data);
            }
        }
        for &idx in &lost {
            assert_eq!(recovered.get(&idx), Some(&payloads[idx]));
        }
        assert!(came.lacking().is_empty());

        // Negative binomial sizing sanity
        assert_eq!(fec_enough(0.0, 1.0, 16, 0.01), 0);
        assert!(fec_enough(0.10, 1.0, 1, 0.002) >= 2);
        assert!(fec_enough(0.10, 3.0, 16, 0.01) > fec_enough(0.10, 1.0, 16, 0.01));
    }
}
