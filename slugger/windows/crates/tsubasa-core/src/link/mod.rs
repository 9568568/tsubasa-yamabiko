// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod fates;
pub mod fields;
pub mod reach;

pub use crate::stream::bbr::{AckReport, LossTally, PacketKind, PathEstimator, PathView, StreamResume};
pub use fates::{came_has, came_mark, Fates, FatesEstimator, Weather};
pub use fields::{HopsProviderFn, LinkControl};
pub use reach::{
    PathReach, Reach, REACH_DOUBT, REACH_GUESS, REACH_MIN, REACH_NEAR, REACH_PROBES, REACH_ROOM,
    REACH_RUN, REACH_SOON, REACH_SOON_MS, REACH_SURE,
};

use crate::crypto::{
    DecapsulationKey768, EncapsulationKey768, TsubasaPacketHeader, TsubasaSession, CAP_312,
    CAP_ALONG, CAP_CARRY, CAP_CREDIT, CAP_PQ, CAP_PROBED, CIPHERTEXT_SIZE_768,
    ENCAPSULATION_KEY_SIZE_768, HS_PAD_MAX, HS_PAD_MIN, MAX_PATHS, OVERHEAD as CRYPTO_OVERHEAD,
};
use crate::fec::{
    fec_enough, AlongCame, AlongSent, FECDecoder, FECEncoder, FECMath, RepairMeta, MAX_GEN_K,
    SYM_OVERHEAD,
};
use crate::wire::{
    AckPayload, CreditEntry, DropWindow, FrameCodec, FrameError, FrameType, HopStatus, NackEntry,
    ParsedFrame, ProbeSpec, Reassembler, SizingChunk, SizingError, SizingParams, SizingPolicy,
    CARRY_ALONE, CARRY_FEW, FIELD_ADDRS4, FIELD_ADDRS6, FIELD_CARRY, FIELD_CREDIT, FIELD_DECL_HI,
    FIELD_DECL_LO, FIELD_EVERY, FIELD_FEC, FIELD_FROM, FIELD_HAVE, FIELD_HOPS, FIELD_PLACE,
    FIELD_PORTS, FIELD_REPORT, FIELD_SEEN, FIELD_SHAPE, FIELD_WANT_HOPS, FLAG_WANT,
    KEM_CIPHER_REPAIR, KEM_CIPHER_SOURCE, KEM_HAVE, KEM_KEY_REPAIR, KEM_KEY_SOURCE,
};
use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Mesh relay loss penalty (`link.WayLossCost = 100ms`, `v313_mesh_spec.md` §1.4.4).
pub const WAY_LOSS_COST_S: f64 = 0.100;
/// Mesh per-session MTU headroom reserved for `TypeVia` encapsulation (`wayRoom = 80B`).
pub const WAY_ROOM: usize = 80;
/// Wall-clock silence threshold (`link/paths.go:longSilence = 1m`) after which dead-path
/// probe threshold is capped to `need <= 2` for fast post-sleep reconnect.
pub const LONG_SILENCE: Duration = Duration::from_secs(60);

/// Post-quantum two-step `TypeKEM` exchange constants (`link/pq.go`, `relay/pq.go`).
pub const PQ_FRAME: usize = HS_PAD_MIN - CRYPTO_OVERHEAD; // 100
pub const PQ_FRAME_MAX: usize = HS_PAD_MAX - CRYPTO_OVERHEAD; // 252
pub const PQ_SYMBOL: usize = PQ_FRAME - FrameCodec::KEM_HDR - 2; // 89
pub const PQ_EXTRA: usize = 8;
pub const PQ_TIMEOUT: Duration = Duration::from_secs(8);

/// How long the initiator waits between `PQTick` retransmits: `clamp(rtt + rtt/4 + 20ms, 60ms, 1000ms)`.
pub fn pq_wait(rtt: Duration) -> Duration {
    (rtt + rtt / 4 + Duration::from_millis(20))
        .clamp(Duration::from_millis(60), Duration::from_secs(1))
}

fn pq_pad() -> usize {
    rand::thread_rng().gen_range(PQ_FRAME..=PQ_FRAME_MAX)
}

struct PQSender {
    frames: Vec<Vec<u8>>,
    n: usize,
    next: usize,
}

impl PQSender {
    fn new(blob: &[u8], source_kind: u8, repair_kind: u8) -> Self {
        let n = blob.len().div_ceil(PQ_SYMBOL);
        let mut padded = vec![0u8; n * PQ_SYMBOL];
        padded[..blob.len()].copy_from_slice(blob);
        let mut enc = FECEncoder::new(); // mixed = false, gen = 0
        let mut frames = Vec::with_capacity(2 * n + PQ_EXTRA);
        for i in 0..n {
            let src = &padded[i * PQ_SYMBOL..(i + 1) * PQ_SYMBOL];
            enc.add_source(src.to_vec());
            let f = FrameCodec::build_kem(source_kind, n as u8, i as u8, 0, src, pq_pad())
                .expect("pq source frame");
            frames.push(f);
        }
        let (metas, coded) = enc.seal(n + PQ_EXTRA);
        for (m, c) in metas.into_iter().zip(coded.into_iter()) {
            let f = FrameCodec::build_kem(repair_kind, n as u8, 0, m.seed, &c, pq_pad())
                .expect("pq repair frame");
            frames.push(f);
        }
        Self { frames, n, next: 0 }
    }

    fn take(&mut self, count: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let idx = self.next % self.frames.len();
            out.push(self.frames[idx].clone());
            self.next += 1;
        }
        out
    }
}

struct PQReceiver {
    n: usize,
    size: usize,
    source_kind: u8,
    repair_kind: u8,
    dec: FECDecoder,
    got: HashMap<usize, Vec<u8>>,
    seen_repairs: HashSet<u32>,
}

impl PQReceiver {
    fn new(size: usize, source_kind: u8, repair_kind: u8) -> Self {
        Self {
            n: size.div_ceil(PQ_SYMBOL),
            size,
            source_kind,
            repair_kind,
            dec: FECDecoder::new(1, 0),
            got: HashMap::new(),
            seen_repairs: HashSet::new(),
        }
    }

    fn add(&mut self, f: &ParsedFrame) -> bool {
        if (f.kem_n as usize) != self.n || self.got.len() == self.n {
            return self.got.len() == self.n;
        }
        let out = if f.kem_kind == self.source_kind {
            let idx = f.kem_idx as usize;
            if f.data.len() != PQ_SYMBOL || idx >= self.n || self.got.contains_key(&idx) {
                return false;
            }
            self.dec.add_source(0, idx, &f.data)
        } else if f.kem_kind == self.repair_kind {
            if f.data.len() != PQ_SYMBOL + 2 {
                return false;
            }
            self.seen_repairs.insert(f.kem_seed);
            self.dec.add_repair(
                RepairMeta {
                    gen: 0,
                    k: self.n as u16,
                    e: f.data.len() as u16,
                    seed: f.kem_seed,
                    r: 0,
                    mixed: false,
                },
                &f.data,
            )
        } else {
            return false;
        };
        for rec in out {
            if rec.idx < self.n && rec.payload.len() == PQ_SYMBOL {
                self.got.insert(rec.idx, rec.payload);
            }
        }
        self.got.len() == self.n
    }

    fn held(&self) -> usize {
        if self.got.len() == self.n {
            self.n
        } else {
            (self.got.len() + self.seen_repairs.len()).min(self.n - 1)
        }
    }

    fn blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.n * PQ_SYMBOL);
        for i in 0..self.n {
            if let Some(s) = self.got.get(&i) {
                out.extend_from_slice(s);
            }
        }
        out.truncate(self.size);
        out
    }
}

struct PQInner {
    initiator: bool,
    dk: Option<DecapsulationKey768>,
    key: Vec<u8>,
    try_num: u8,
    out: Option<PQSender>,
    in_recv: Option<PQReceiver>,
    answered: HashSet<u8>,
    failed: Option<String>,
    lossless: bool,
}

struct PQState {
    inner: Mutex<PQInner>,
    done: AtomicBool,
    confirmed: AtomicBool,
}

impl PQState {
    fn new() -> Self {
        Self {
            inner: Mutex::new(PQInner {
                initiator: false,
                dk: None,
                key: Vec::new(),
                try_num: 0,
                out: None,
                in_recv: None,
                answered: HashSet::new(),
                failed: None,
                lossless: false,
            }),
            done: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
        }
    }

    fn confirm(&self) {
        if self.confirmed.load(Ordering::Acquire) {
            return;
        }
        let mut p = self.inner.lock();
        if self.done.load(Ordering::Acquire) {
            p.out = None;
            p.answered.clear();
            self.confirmed.store(true, Ordering::Release);
        }
    }
}

/// `v310` ±30% uniform interval jitter (`relay/jitter.go: jitterSpread = 0.3`).
pub fn jittered_duration(d: Duration) -> Duration {
    if d.is_zero() {
        return d;
    }
    let spread = 0.3f64;
    let f = 1.0 - spread + 2.0 * spread * rand::thread_rng().gen::<f64>();
    Duration::from_secs_f64(d.as_secs_f64() * f)
}

/// How often an end that measures its paths asks the peer for a `FIELD_REPORT` (`link.ReportEvery`).
pub const REPORT_EVERY: Duration = Duration::from_millis(250);
/// Minimum wire bytes received since the last report on a path before emitting an earlier
/// report when `every < REPORT_EVERY` (`PROTOCOL.md §5.3`, `link/fields.go:worthTelling`).
pub const REPORT_WORTH_BYTES: u64 = 32 * 100;

/// Reports whether a periodic `FIELD_REPORT` is due on a path (`PROTOCOL.md §5.3`, `link/fields.go:worthTelling`):
/// at least `every` has elapsed since the previous report, AND either at least `3200` wire bytes
/// have arrived since or `REPORT_EVERY` (250ms) has elapsed.
#[inline]
pub fn worth_telling(since: Duration, every: Duration, came_bytes: u64) -> bool {
    !every.is_zero() && since >= every && (came_bytes >= REPORT_WORTH_BYTES || since >= REPORT_EVERY)
}

// MARK: - ReorderBuffer (Fixed power-of-2 ring, matching `internal/reorder/reorder.go`)

#[derive(Clone, Default)]
struct ReorderSlot {
    payload: Vec<u8>,
    at: Option<Instant>,
    full: bool,
}

/// Power-of-2 ring resequencing buffer (default 256 slots) with exact one-shot `deadline()`
/// that returns `None` whenever `held == 0` (0 Hz idle safe).
pub struct ReorderBuffer {
    start: u32,
    head: u32,
    ring: Vec<ReorderSlot>,
    mask: u32,
    held: usize,
    span: u32,
    since: Option<Instant>,
    hold: Duration,
    late_window: Duration,
    skipped: HashMap<u32, Instant>,
    skip_order: VecDeque<u32>,
}

impl ReorderBuffer {
    pub fn new(start: u32, depth: usize, hold: Duration) -> Self {
        let mut n = 8usize;
        while n < depth {
            n <<= 1;
        }
        Self {
            start,
            head: start,
            ring: vec![ReorderSlot::default(); n],
            mask: (n - 1) as u32,
            held: 0,
            span: 0,
            since: None,
            hold: hold.max(Duration::from_millis(1)),
            late_window: Duration::ZERO,
            skipped: HashMap::new(),
            skip_order: VecDeque::new(),
        }
    }

    pub fn accept_late(&mut self, window: Duration) {
        self.late_window = window;
        if window.is_zero() {
            self.skipped.clear();
            self.skip_order.clear();
        }
    }

    pub fn reset(&mut self) {
        self.head = self.start;
        self.held = 0;
        self.span = 0;
        self.since = None;
        for s in &mut self.ring {
            *s = ReorderSlot::default();
        }
        self.skipped.clear();
        self.skip_order.clear();
    }

    pub fn pending(&self) -> usize {
        self.held
    }

    /// Exact deadline when the missing packet at `head` will be given up; `None` when `held == 0`.
    pub fn deadline(&self) -> Option<Instant> {
        if self.held == 0 {
            return None;
        }
        self.since.map(|s| s + self.hold)
    }

    pub fn push(&mut self, seq: u32, payload: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.push_inner(seq, payload, now, &mut out);
        out
    }

    fn push_inner(&mut self, seq: u32, payload: Vec<u8>, now: Instant, out: &mut Vec<Vec<u8>>) {
        let d = seq.wrapping_sub(self.head);
        if d == 0 {
            out.push(payload);
            self.head = self.head.wrapping_add(1);
            if self.span > 0 {
                self.span -= 1;
            }
            self.retire(out);
            return;
        }
        if (d as i32) < 0 {
            if let Some(at) = self.skipped.remove(&seq) {
                if now.saturating_duration_since(at) <= self.late_window {
                    out.push(payload);
                }
            }
            return;
        }
        let ring_len = self.ring.len() as u32;
        if d >= ring_len {
            let target = seq.wrapping_sub(ring_len).wrapping_add(1);
            self.skip_to(target, now, out);
            self.push_inner(seq, payload, now, out);
            return;
        }
        let slot = &mut self.ring[(seq & self.mask) as usize];
        if slot.full {
            return;
        }
        *slot = ReorderSlot {
            payload,
            at: Some(now),
            full: true,
        };
        if self.held == 0 {
            self.since = Some(now);
        }
        self.held += 1;
        self.span = self.span.max(d + 1);
    }

    /// Releases any held packets whose wait deadline has expired (alias: `flush`).
    pub fn release(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while self.held > 0 {
            let Some(since) = self.since else { break };
            if now.saturating_duration_since(since) < self.hold {
                break;
            }
            let mut first = self.head;
            while !self.ring[(first & self.mask) as usize].full {
                first = first.wrapping_add(1);
            }
            self.skip_to(first, now, &mut out);
        }
        out
    }

    pub fn flush(&mut self, now: Instant) -> Vec<Vec<u8>> {
        self.release(now)
    }

    fn skip_to(&mut self, to: u32, now: Instant, out: &mut Vec<Vec<u8>>) {
        let mut gap = self.head;
        let walk = to.wrapping_sub(self.head).min(self.span);
        for i in 0..walk {
            let seq = self.head.wrapping_add(i);
            let idx = (seq & self.mask) as usize;
            if !self.ring[idx].full {
                continue;
            }
            self.note_skipped(gap, seq, now);
            let taken = std::mem::take(&mut self.ring[idx]);
            out.push(taken.payload);
            self.held -= 1;
            gap = seq.wrapping_add(1);
        }
        self.note_skipped(gap, to, now);
        self.span -= walk;
        self.head = to;
        self.retire(out);
    }

    fn retire(&mut self, out: &mut Vec<Vec<u8>>) {
        while self.span > 0 {
            let idx = (self.head & self.mask) as usize;
            if !self.ring[idx].full {
                break;
            }
            let taken = std::mem::take(&mut self.ring[idx]);
            out.push(taken.payload);
            self.held -= 1;
            self.head = self.head.wrapping_add(1);
            self.span -= 1;
        }
        if self.held == 0 {
            self.span = 0;
            self.since = None;
            return;
        }
        let mut oldest: Option<Instant> = None;
        for i in 0..self.span {
            let idx = (self.head.wrapping_add(i) & self.mask) as usize;
            if self.ring[idx].full {
                if let Some(at) = self.ring[idx].at {
                    oldest = Some(match oldest {
                        None => at,
                        Some(prev) => prev.min(at),
                    });
                }
            }
        }
        self.since = oldest;
    }

    fn note_skipped(&mut self, raw_from: u32, to: u32, now: Instant) {
        if self.late_window.is_zero() || raw_from == to {
            return;
        }
        let limit = (4 * self.ring.len()) as u32;
        let mut from = raw_from;
        if to.wrapping_sub(from) > limit {
            from = to.wrapping_sub(limit);
        }
        let mut s = from;
        while s != to {
            self.skipped.insert(s, now);
            self.skip_order.push_back(s);
            s = s.wrapping_add(1);
        }
        while let Some(&key) = self.skip_order.front() {
            let keep = self.skipped.get(&key).is_some_and(|&at| {
                self.skip_order.len() <= limit as usize
                    && now.saturating_duration_since(at) <= self.late_window
            });
            if keep {
                break;
            }
            self.skip_order.pop_front();
            self.skipped.remove(&key);
        }
    }
}

// MARK: - PathSet (Statistical 10^-6 Failover + Standby-Probe Idle Suppression)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PathStat {
    pub id: u8,
    pub active: bool,
    pub dead: bool,
    pub loss: Option<f64>,
    #[serde(rename = "rttMs")]
    pub rtt_ms: i32,
    pub sent: u64,
    pub received: u64,
}

/// Reports whether a loss of `la` measured on `na` packets is statistically lower than
/// `lb` on `nb` packets beyond half the absolute margin and two standard errors (`link/paths.go`).
pub fn less_loss(la: f64, na: f64, lb: f64, nb: f64) -> bool {
    lb - la
        > PathSet::LOSS_MARGIN_ABS / 2.0
            + 2.0 * (la * (1.0 - la) / na + lb * (1.0 - lb) / nb).sqrt()
}

pub fn answer_time(v: &PathView) -> Duration {
    (v.srtt + v.rttvar * 4).max(Duration::from_millis(20))
}

#[derive(Clone, Copy, Default)]
struct WayLoss {
    lost: f64,
    n: f64,
    others_lost: f64,
    others_n: f64,
}

impl WayLoss {
    fn add(&mut self, mine: bool, open: bool, lost: f64, n: f64) {
        if mine {
            self.lost = lost;
            self.n = n;
        } else if open {
            self.others_lost += lost;
            self.others_n += n;
        }
    }

    fn loss(self) -> f64 {
        let others = (self.others_lost + 1.0) / (self.others_n + 2.0);
        ((self.lost + 2.0 * others) / (self.n + 2.0)).max(1.0 / (self.n + self.others_n + 2.0))
    }
}

fn questions_to_death(out: WayLoss, back: WayLoss) -> usize {
    let miss = 1.0 - (1.0 - out.loss()) * (1.0 - back.loss());
    let capped = miss.min(PathSet::LOSS_IN_MOST).max(1e-9);
    (PathSet::DEAD_CHANCE.ln() / capped.ln()).ceil().max(1.0) as usize
}

fn late_to_death(late: u64, answers: u64) -> usize {
    let miss = ((late as f64) + 1.0) / ((answers as f64) + 2.0);
    let capped = miss.min(PathSet::LOSS_IN_MOST).max(1e-9);
    (PathSet::DEAD_CHANCE.ln() / capped.ln()).ceil().max(1.0) as usize
}

#[derive(Clone)]
struct PathSend {
    open: bool,
    judged: bool,
    probe_not_before: Option<Instant>,
    last_probe: Option<Instant>,
    asked: usize,
    asks: u64,
    asked_at: Option<Instant>,
    need: usize,
    wait: Duration,
    dead: bool,
    answers: u64,
    late: u64,
    on_trust: bool,
    promised: f64,
    sent: u64,
    bytes: u64,
    bytes_then: u64,
    last_send: Option<Instant>,
    unacked_since: Option<Instant>,
    reported_at: Option<Instant>,
    due_from: Option<Instant>,
}

impl Default for PathSend {
    fn default() -> Self {
        Self {
            open: false,
            judged: false,
            probe_not_before: None,
            last_probe: None,
            asked: 0,
            asks: 0,
            asked_at: None,
            need: 1,
            wait: Duration::from_millis(20),
            dead: false,
            answers: 0,
            late: 0,
            on_trust: false,
            promised: 0.0,
            sent: 0,
            bytes: 0,
            bytes_then: 0,
            last_send: None,
            unacked_since: None,
            reported_at: None,
            due_from: None,
        }
    }
}

struct PathSetState {
    send: Vec<PathSend>,
    active: Vec<u8>,
    steady: u8,
    turn: u32,
    multi: bool,
    carry: usize,
    judge_on: usize,
    heard: [bool; MAX_PATHS],
    every: Duration,
    last_eval: Option<Instant>,
    last_data: Option<Instant>,
    load: f64,
    load_rate: f64,
    rate: f64,
    rate_sent: u64,
    rate_at: Option<Instant>,
    lossless: bool,
    wait_most: Duration,
    via_mask: u32,
    between_nodes: bool,
}

struct PathSet {
    state: Mutex<PathSetState>,
}

impl PathSet {
    const LOSS_MARGIN_ABS: f64 = 0.02;
    const LOSS_MARGIN_REL: f64 = 0.25;
    const RTT_JOIN_S: f64 = 0.015;
    const RTT_STAY_S: f64 = 0.025;
    const DEAD_CHANCE: f64 = 1e-6;
    const LOSS_IN_MOST: f64 = 0.75;
    const PROBE_BUSY_S: f64 = 0.100;
    /// Standby-probe idle suppression: keep 30s (NO upstream 5s `probeIdle`) so idle stays 0 Hz.
    const PROBE_IDLE_S: f64 = 30.0;
    const PROBE_DEAD: Duration = Duration::from_secs(1);
    const PROBE_NEW_S: f64 = 0.050;
    const PROBE_SLACK: Duration = Duration::from_millis(3);
    const PROBE_SLACK_S: f64 = 0.003;
    const PROBE_STAGGER_MS: u64 = 50;
    const JOIN_SAMPLES: f64 = 60.0;
    const JUDGE_SAMPLES: f64 = 800.0;
    const JOIN_DOUBT: f64 = 1.5;
    const BUSY_FOR_S: f64 = 2.0;
    const EVAL_EVERY_S: f64 = 0.250;

    fn new() -> Self {
        let mut send = vec![PathSend::default(); MAX_PATHS];
        send[0].open = true;
        Self {
            state: Mutex::new(PathSetState {
                send,
                active: vec![0],
                steady: 0,
                turn: 0,
                multi: false,
                carry: 0,
                judge_on: 0,
                heard: [false; MAX_PATHS],
                every: Duration::ZERO,
                last_eval: None,
                last_data: None,
                load: 0.0,
                load_rate: 0.0,
                rate: 0.0,
                rate_sent: 0,
                rate_at: None,
                lossless: false,
                wait_most: Duration::from_secs(5),
                via_mask: 0,
                between_nodes: false,
            }),
        }
    }

    fn mark_path_via(&self, path: u8, is_via: bool) {
        if (path as usize) >= MAX_PATHS {
            return;
        }
        let mut st = self.state.lock();
        let bit = 1u32 << path;
        if is_via {
            st.via_mask |= bit;
        } else {
            st.via_mask &= !bit;
        }
    }

    fn set_between_nodes(&self) {
        self.state.lock().between_nodes = true;
    }

    /// Picks a direct (non-relayed) path for `TypeVia` forwarding (`link.pickDirect`),
    /// refusing to nest relays if only relayed paths are available.
    fn pick_direct(&self) -> Option<u8> {
        let mut st = self.state.lock();
        let via = st.via_mask;
        let direct_active: Vec<u8> = st
            .active
            .iter()
            .copied()
            .filter(|&p| (via & (1u32 << p)) == 0)
            .collect();
        if !direct_active.is_empty() {
            if direct_active.len() == 1 {
                return Some(direct_active[0]);
            }
            st.turn = st.turn.wrapping_add(1);
            return Some(direct_active[(st.turn as usize) % direct_active.len()]);
        }
        for (i, s) in st.send.iter().enumerate() {
            if s.open && !s.dead && (via & (1u32 << i)) == 0 {
                return Some(i as u8);
            }
        }
        None
    }

    fn judge_locked(st: &PathSetState) -> f64 {
        if st.judge_on > 0 {
            st.judge_on as f64
        } else {
            Self::JUDGE_SAMPLES
        }
    }

    fn several_locked(st: &mut PathSetState) {
        if st.multi {
            return;
        }
        for s in &mut st.send {
            s.unacked_since = None;
        }
        st.multi = true;
    }

    fn open_paths(&self, count: usize, now: Instant) {
        let n = count.min(MAX_PATHS);
        let mut st = self.state.lock();
        if n > 1 {
            for i in 1..n {
                st.send[i].open = true;
                st.send[i].probe_not_before =
                    Some(now + Duration::from_millis((i as u64) * Self::PROBE_STAGGER_MS));
            }
            Self::several_locked(&mut st);
        }
    }

    fn set_carry(&self, n: usize) {
        self.state.lock().carry = n;
    }

    fn set_every(&self, d: Duration) {
        self.state.lock().every = d;
    }

    fn set_lossless(&self, wait_most: Duration) {
        let mut st = self.state.lock();
        st.lossless = true;
        st.wait_most = if wait_most.is_zero() {
            Duration::from_secs(5)
        } else {
            wait_most
        };
    }

    fn lateness(&self) -> (u64, u64) {
        let st = self.state.lock();
        (st.send[0].late, st.send[0].answers)
    }

    fn seed_lateness(&self, late: u64, answers: u64) {
        let mut st = self.state.lock();
        st.send[0].late = late;
        st.send[0].answers = answers;
    }

    fn is_multipath(&self) -> bool {
        self.state.lock().multi
    }

    fn is_watched(&self) -> bool {
        let st = self.state.lock();
        st.multi || st.carry > 0
    }

    fn is_busy(&self, now: Instant) -> bool {
        self.state
            .lock()
            .last_data
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::BUSY_FOR_S)
    }

    fn pick(&self) -> u8 {
        let mut st = self.state.lock();
        if st.active.len() == 1 {
            return st.active[0];
        }
        st.turn = st.turn.wrapping_add(1);
        st.active[(st.turn as usize) % st.active.len()]
    }

    fn pick_steady(&self) -> u8 {
        self.state.lock().steady
    }

    fn active_ids(&self) -> Vec<u8> {
        self.state.lock().active.clone()
    }

    fn open_ids(&self) -> Vec<u8> {
        let st = self.state.lock();
        st.send
            .iter()
            .enumerate()
            .filter(|(_, s)| s.open)
            .map(|(i, _)| i as u8)
            .collect()
    }

    fn sent_at(&self) -> Option<Instant> {
        let st = self.state.lock();
        st.send.iter().filter_map(|s| s.last_send).max()
    }

    fn note_data_activity(&self, now: Instant) {
        self.state.lock().last_data = Some(now);
    }

    fn note_send(&self, path: u8, size: usize, now: Instant) {
        let mut st = self.state.lock();
        let every = st.every;
        let s = &mut st.send[path as usize];
        s.sent = s.sent.wrapping_add(1);
        s.bytes = s.bytes.wrapping_add(size as u64);
        let came = s.bytes.wrapping_sub(s.bytes_then);
        if s.due_from.is_none()
            && match s.reported_at {
                None => true,
                Some(r) => {
                    every.is_zero()
                        || worth_telling(now.saturating_duration_since(r), every, came)
                }
            }
        {
            s.due_from = Some(now);
        }
        let after_pause = s
            .last_send
            .is_some_and(|prev| now.saturating_duration_since(prev).as_secs_f64() > Self::BUSY_FOR_S);
        s.last_send = Some(now);
        if s.unacked_since.is_none() || after_pause {
            s.unacked_since = Some(now);
        }
    }

    fn path_heard(&self, path: u8) -> bool {
        if path == 0 || (path as usize) >= MAX_PATHS {
            return false;
        }
        let mut st = self.state.lock();
        if st.heard[path as usize] {
            return false;
        }
        st.heard[path as usize] = true;
        st.send[path as usize].open = true;
        Self::several_locked(&mut st);
        true
    }

    fn dead_locked(s: &mut PathSend, now: Instant) -> bool {
        if !s.dead
            && s.asked > 0
            && s.asked >= s.need
            && s.asked_at
                .is_some_and(|at| now.saturating_duration_since(at) >= s.wait)
        {
            s.dead = true;
        }
        s.dead
    }

    fn was_dead(&self, path: u8, now: Instant) -> bool {
        let mut st = self.state.lock();
        Self::dead_locked(&mut st.send[path as usize], now)
    }

    fn silent(&self, now: Instant) -> bool {
        let mut st = self.state.lock();
        let mut any_open = false;
        for s in &mut st.send {
            if !s.open {
                continue;
            }
            any_open = true;
            if !Self::dead_locked(s, now) {
                return false;
            }
        }
        any_open
    }

    fn is_asking(&self, timed: bool) -> bool {
        let st = self.state.lock();
        if timed {
            for s in &st.send {
                if s.due_from.is_some() {
                    return true;
                }
            }
        }
        for s in &st.send {
            if s.asked > 0 && !s.dead {
                return true;
            }
        }
        false
    }

    fn note_asked(&self, path: u8, need: usize, wait: Duration, now: Instant) {
        let mut st = self.state.lock();
        let lossless = st.lossless;
        let wait_most = st.wait_most;
        let s = &mut st.send[path as usize];
        if s.asked == 0 {
            s.need = need;
            s.wait = wait;
        } else if lossless {
            s.wait = (s.wait * 2).min(wait_most);
        }
        s.asked += 1;
        s.asks = s.asks.wrapping_add(1);
        s.asked_at = Some(now);
    }

    fn note_answered_untimed(&self, path: u8) {
        let mut st = self.state.lock();
        let s = &mut st.send[path as usize];
        s.asked = 0;
        s.dead = false;
    }

    fn note_lossless_rtt_sample(&self, path: u8, sampled_before: u64, last_rtt: Duration, by: Duration) {
        let mut st = self.state.lock();
        if !st.lossless {
            return;
        }
        let s = &mut st.send[path as usize];
        s.answers = s.answers.wrapping_add(1);
        if sampled_before > 0 && last_rtt > by {
            s.late = s.late.wrapping_add(1);
        }
    }

    fn path_acked(&self, path: u8, estimators: &[Arc<PathEstimator>], now: Instant) {
        let mut st = self.state.lock();
        let idx = path as usize;
        st.send[idx].asked = 0;
        st.send[idx].dead = false;
        st.send[idx].unacked_since = None;
        st.send[idx].reported_at = Some(now);
        st.send[idx].bytes_then = st.send[idx].bytes;
        st.send[idx].due_from = None;
        Self::evaluate_locked(&mut st, estimators, now);
    }

    fn due_standby_probes(
        &self,
        estimators: &[Arc<PathEstimator>],
        asked: &[u8],
        now: Instant,
    ) -> Vec<u8> {
        let mut st = self.state.lock();
        if !st.multi {
            return Vec::new();
        }
        Self::evaluate_locked(&mut st, estimators, now);
        let busy = st
            .last_data
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::BUSY_FOR_S);

        let mut due = Vec::new();
        let active = st.active.clone();
        let carry = st.carry;
        for i in 0..st.send.len() {
            let id = i as u8;
            if !st.send[i].open || Self::dead_locked(&mut st.send[i], now) || asked.contains(&id) {
                continue;
            }
            if st.send[i].probe_not_before.is_some_and(|t| now < t) {
                continue;
            }
            let on = active.contains(&id);
            let every = if busy
                && !on
                && (estimators[i].loss_samples() < Self::JOIN_SAMPLES
                    || (carry > 0 && !st.send[i].judged))
            {
                Self::PROBE_NEW_S
            } else if busy {
                Self::PROBE_BUSY_S
            } else {
                Self::PROBE_IDLE_S
            };

            let mut last = st.send[i].last_probe;
            if on {
                if let Some(ls) = st.send[i].last_send {
                    if last.is_none_or(|lp| ls > lp) {
                        last = Some(ls);
                    }
                }
            }
            if last.is_none_or(|t| {
                now.saturating_duration_since(t).as_secs_f64() >= every - Self::PROBE_SLACK_S
            }) {
                st.send[i].last_probe = Some(now);
                due.push(id);
            }
        }
        due
    }

    fn snapshot(
        &self,
        estimators: &[Arc<PathEstimator>],
        recv_counts: &[u64],
        now: Instant,
    ) -> Vec<PathStat> {
        let mut st = self.state.lock();
        let active = st.active.clone();
        let mut out = Vec::new();
        for (i, s) in st.send.iter_mut().enumerate() {
            if !s.open {
                continue;
            }
            let id = i as u8;
            let (loss, known) = estimators[i].loss();
            let rtt_ms = (estimators[i].min_rtt_s() * 1000.0).round() as i32;
            let dead = Self::dead_locked(s, now);
            out.push(PathStat {
                id,
                active: active.contains(&id),
                dead,
                loss: if known { Some(loss) } else { None },
                rtt_ms,
                sent: s.sent,
                received: recv_counts[i],
            });
        }
        out
    }

    fn clearly_better(a: &Cand, b: &Cand) -> bool {
        let (la, na, lb, nb) = if a.paired && b.paired {
            (
                a.since[b.id as usize].0,
                a.since[b.id as usize].1,
                b.since[a.id as usize].0,
                b.since[a.id as usize].1,
            )
        } else {
            (a.loss, a.n, b.loss, b.n)
        };
        if na < Self::JOIN_SAMPLES || nb < Self::JOIN_SAMPLES {
            return false;
        }
        if less_loss(la, na, lb, nb) {
            return true;
        }
        la <= lb + Self::LOSS_MARGIN_ABS / 2.0 && a.rtt + Self::RTT_JOIN_S < b.rtt
    }

    fn choose(cands: &[Cand], current: &[u8], carry: usize, load: f64) -> Vec<u8> {
        let mut measured: Vec<Cand> = cands
            .iter()
            .copied()
            .filter(|c| c.known && !c.dead)
            .collect();
        if measured.is_empty() {
            let keep: Vec<u8> = cands
                .iter()
                .filter(|c| !c.dead && current.contains(&c.id))
                .map(|c| c.id)
                .collect();
            if !keep.is_empty() {
                return keep;
            }
            if let Some(first) = cands.iter().find(|c| !c.dead) {
                return vec![first.id];
            }
            return current.to_vec();
        }
        measured.sort_by(|a, b| {
            a.loss
                .total_cmp(&b.loss)
                .then_with(|| a.rtt.total_cmp(&b.rtt))
                .then_with(|| a.id.cmp(&b.id))
        });
        let best = measured[0];
        let margin = Self::LOSS_MARGIN_ABS.max(Self::LOSS_MARGIN_REL * best.loss);
        if carry > 0 {
            let mut held = Vec::new();
            for c in cands {
                if !c.known && !c.dead && current.contains(&c.id) && held.len() < carry {
                    held.push(c.id);
                }
            }
            return Self::choose_few(&measured, &held, current, margin, carry, load);
        }
        let mut out = vec![best.id];
        for c in &measured[1..] {
            let is_cur = current.contains(&c.id);
            let loss_limit = if is_cur { 2.0 * margin } else { margin };
            let rtt_limit = if is_cur {
                Self::RTT_STAY_S
            } else {
                Self::RTT_JOIN_S
            };
            if c.at_best() <= best.loss + loss_limit && c.rtt <= best.rtt + rtt_limit {
                out.push(c.id);
            }
        }
        out.sort();
        out
    }

    fn choose_few(
        measured: &[Cand],
        held: &[u8],
        current: &[u8],
        margin: f64,
        carry: usize,
        load: f64,
    ) -> Vec<u8> {
        let slots = carry.saturating_sub(held.len());
        let mut kept: Vec<Cand> = Vec::new();
        let mut rest: Vec<Cand> = Vec::new();
        for &c in measured {
            if current.contains(&c.id) {
                kept.push(c);
            } else {
                rest.push(c);
            }
        }
        if kept.len() > slots {
            kept.truncate(slots);
        }
        for c in rest {
            if kept.len() < slots {
                if kept.is_empty()
                    || (c.at_best() <= kept[0].loss + margin
                        && c.rtt <= kept[0].rtt + Self::RTT_JOIN_S)
                {
                    kept.push(c);
                }
                continue;
            }
            if !c.judged || kept.is_empty() {
                continue;
            }
            let loaded = c.loaded(load);
            let mut out_idx: Option<usize> = None;
            for (i, k) in kept.iter().enumerate() {
                if !k.on_trust
                    && Self::clearly_better(&loaded, k)
                    && out_idx.is_none_or(|oi| {
                        k.loss > kept[oi].loss
                            || (k.loss == kept[oi].loss && k.rtt > kept[oi].rtt)
                    })
                {
                    out_idx = Some(i);
                }
            }
            if let Some(oi) = out_idx {
                kept[oi] = c;
            }
        }
        let mut out = held.to_vec();
        for c in kept {
            out.push(c.id);
        }
        out.sort();
        out
    }

    fn load_now(st: &PathSetState) -> f64 {
        if st.load_rate > 0.0 && st.rate < st.load_rate {
            st.load * st.rate / st.load_rate
        } else {
            st.load
        }
    }

    fn evaluate_locked(st: &mut PathSetState, estimators: &[Arc<PathEstimator>], now: Instant) {
        if !st.multi {
            return;
        }
        if !st
            .last_data
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::BUSY_FOR_S)
        {
            return;
        }
        if st
            .last_eval
            .is_some_and(|t| now.saturating_duration_since(t).as_secs_f64() < Self::EVAL_EVERY_S)
        {
            return;
        }
        st.last_eval = Some(now);

        let judge = Self::judge_locked(st);
        let open_flags: [bool; MAX_PATHS] = std::array::from_fn(|i| st.send[i].open);
        let mut cands = Vec::new();
        for (i, s) in st.send.iter_mut().enumerate() {
            if !s.open {
                continue;
            }
            let (loss, loss_known) = estimators[i].loss();
            let samples = estimators[i].loss_samples();
            if estimators[i].loss_counted() >= judge {
                s.judged = true;
            }
            let out_opt = estimators[i].out_micros();
            let rtt = out_opt
                .map(|us| (us as f64) / 1_000_000.0)
                .unwrap_or_else(|| estimators[i].min_rtt_s());
            let mut since = [(0.0f64, 0.0f64); MAX_PATHS];
            for j in 0..MAX_PATHS {
                if j != i && open_flags[j] {
                    since[j] = estimators[i].loss_since(j);
                }
            }
            cands.push(Cand {
                id: i as u8,
                loss,
                n: samples,
                known: loss_known && out_opt.is_some() && samples >= Self::JOIN_SAMPLES,
                rtt,
                dead: Self::dead_locked(s, now),
                judged: s.judged,
                on_trust: s.on_trust,
                paired: true,
                since,
            });
        }

        let sent: u64 = st.send.iter().map(|s| s.sent).sum();
        if let Some(ra) = st.rate_at {
            let dt = now.saturating_duration_since(ra).as_secs_f64();
            if dt > 0.0 {
                let cur_rate = (sent.saturating_sub(st.rate_sent) as f64) / dt;
                st.rate += (cur_rate - st.rate) / 4.0;
            }
        }
        st.rate_sent = sent;
        st.rate_at = Some(now);

        let current = st.active.clone();
        let next = Self::choose(&cands, &current, st.carry, Self::load_now(st));
        for c in &cands {
            let s = &mut st.send[c.id as usize];
            if !next.contains(&c.id) {
                s.on_trust = false;
            } else if !current.contains(&c.id) && c.known {
                s.on_trust = true;
                s.promised = c.loss;
                estimators[c.id as usize].mark(c.id as usize);
            } else if s.on_trust {
                let (with, n) = estimators[c.id as usize].loss_since(c.id as usize);
                if n >= judge {
                    st.load = (1.0 - (1.0 - with) / (1.0 - s.promised).max(1e-9)).max(0.0);
                    st.load_rate = st.rate;
                    s.on_trust = false;
                }
            }
        }
        st.active = next;
        Self::steady_locked(st, &cands);
    }

    fn steady_locked(st: &mut PathSetState, cands: &[Cand]) {
        if st.active.contains(&st.steady) {
            return;
        }
        let mut best = st.active[0];
        let mut best_cand: Option<&Cand> = None;
        for c in cands {
            if !st.active.contains(&c.id) || !c.known {
                continue;
            }
            let is_better = match best_cand {
                None => true,
                Some(bc) => c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt),
            };
            if is_better {
                best = c.id;
                best_cand = Some(c);
            }
        }
        st.steady = best;
    }
}

#[derive(Clone, Copy)]
struct Cand {
    id: u8,
    loss: f64,
    n: f64,
    known: bool,
    rtt: f64,
    dead: bool,
    judged: bool,
    on_trust: bool,
    paired: bool,
    since: [(f64, f64); MAX_PATHS],
}

impl Cand {
    fn at_best(&self) -> f64 {
        if self.n <= 0.0 {
            return self.loss;
        }
        self.loss - PathSet::JOIN_DOUBT * (self.loss * (1.0 - self.loss) / self.n).sqrt()
    }

    fn loaded(mut self, cost: f64) -> Self {
        if cost <= 0.0 {
            return self;
        }
        self.loss = 1.0 - (1.0 - self.loss) * (1.0 - cost);
        for s in &mut self.since {
            s.0 = 1.0 - (1.0 - s.0) * (1.0 - cost);
        }
        self
    }
}

// MARK: - TsubasaLink (Wire v2)

#[derive(Debug, Clone)]
pub enum LinkEvent {
    Data {
        payload: Vec<u8>,
        seq: u32,
        ordered: bool,
    },
    Stream {
        token: u32,
        data: Vec<u8>,
        path: u8,
    },
    ProbeReq {
        gen: u32,
        specs: Vec<ProbeSpec>,
    },
    Probe {
        gen: u32,
        size: usize,
    },
    ShapeCfg {
        win: DropWindow,
        max_wire: usize,
    },
    FecCfg {
        redundancy: usize,
        loss_ppm: usize,
    },
    Nack {
        entries: Vec<NackEntry>,
    },
    Carry {
        carry: usize,
        alone: bool,
        few: bool,
    },
    Ports {
        ports: Vec<u16>,
    },
    Hops {
        hops: Vec<HopStatus>,
    },
    Place {
        in_place_of: Vec<u8>,
    },
    Addrs {
        addrs: Vec<(IpAddr, u8)>,
        six: bool,
    },
    /// Datagrams to transmit immediately for the two-step post-quantum exchange (`EventReply`).
    Reply {
        datagrams: Vec<Vec<u8>>,
    },
    /// Peer asked for an immediate report or sent a fresh declaration; reply with `tell_on(path)`.
    Answer {
        path: u8,
    },
    Keepalive {
        moved_sid: u32,
        over: bool,
        anew: bool,
    },
    /// Mesh state-sync messages (`TypeMap = 0x11`).
    Map {
        messages: Vec<Vec<u8>>,
    },
    /// Mesh blind-relayed datagram (`TypeVia = 0x12`).
    Via {
        node: [u8; 8],
        how: u8,
        datagram: Vec<u8>,
    },
    /// Mesh gossip digest + talk token half (`FieldHave = 0x18`).
    Have {
        digest: [u8; 8],
        half: u32,
    },
    /// Responder-observed reflexive source endpoint (`FieldFrom = 0x19`).
    From {
        addr: SocketAddr,
    },
    /// Peer-declared per-path flow packet credit (`FieldCredit = 0x1a`, `CapCredit`).
    Credit {
        entries: Vec<CreditEntry>,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct HARQConfig {
    pub deadline: Duration,
    pub settle: Duration,
    pub tries: usize,
    pub keep_bytes: usize,
    pub decode_max_bytes: usize,
    pub share: f64,
}

impl Default for HARQConfig {
    fn default() -> Self {
        Self {
            deadline: Duration::from_millis(400),
            settle: Duration::from_millis(50),
            tries: 3,
            keep_bytes: 6 * 1024 * 1024,
            decode_max_bytes: 12 * 1024 * 1024,
            share: 0.5,
        }
    }
}

struct RepairItem {
    gen: u32,
    k: u16,
    e: u16,
    seed: u32,
    r: usize,
    coded: Vec<u8>,
}

struct NackState {
    try_num: usize,
    sent: usize,
    last: Instant,
}

#[derive(Clone)]
struct PathRecv {
    high: u64,
    high_num: u64,
    high_at: Instant,
    data_at: Option<Instant>,
    pkts: u64,
    bytes: u64,
    came: [u64; 2],
    coded: bool,
    told_at: Option<Instant>,
    told_pkts: u64,
    told_bytes: u64,
    in_tally: LossTally,
}

/// Interleaved streaming UDP FEC state (`CapAlong`, `link/along.go`).
struct AlongState {
    sent: AlongSent,
    came: AlongCame,
    fates: Fates,
    reports_asked: bool,
    credit: f64,
    share: f64,
    reads: usize,
    sized_at: Option<Instant>,
    sized_for: usize,
    open: bool,
    flush_due: Option<Instant>,
    later_due: Option<Instant>,
    last_send: Option<Instant>,
    send_gap: Duration,
    lot_seq: u16,
    answered_lot: u16,
    has_answered_lot: bool,
    prev_lots: Vec<NackEntry>,
    last_nack_at: Option<Instant>,
    asked_to: u64,
    round_at: Option<Instant>,
    symbols_since_ask: usize,
    harq_tokens: f64,
    burst_repairs: Vec<Instant>,
    n_sources: u64,
    n_repairs: u64,
    n_rebuilt: u64,
    n_answered: u64,
}

impl AlongState {
    fn new() -> Self {
        Self {
            sent: AlongSent::new(),
            came: AlongCame::new(),
            fates: Fates::new(),
            reports_asked: false,
            credit: 0.0,
            share: 0.0,
            reads: TsubasaLink::ALONG_READS,
            sized_at: None,
            sized_for: 0,
            open: false,
            flush_due: None,
            later_due: None,
            last_send: None,
            send_gap: Duration::ZERO,
            lot_seq: 0,
            answered_lot: 0,
            has_answered_lot: false,
            prev_lots: Vec::new(),
            last_nack_at: None,
            asked_to: 0,
            round_at: None,
            symbols_since_ask: 0,
            harq_tokens: TsubasaLink::HARQ_BURST,
            burst_repairs: Vec::new(),
            n_sources: 0,
            n_repairs: 0,
            n_rebuilt: 0,
            n_answered: 0,
        }
    }

    fn wait_duration(&self) -> Duration {
        if self.send_gap >= TsubasaLink::ALONG_SOON {
            TsubasaLink::ALONG_QUIET
        } else {
            let scaled = self.send_gap + self.send_gap / 4;
            scaled.clamp(TsubasaLink::ALONG_QUIET, TsubasaLink::ALONG_SOON)
        }
    }

    fn size_along(&mut self, w: Weather, now: Instant) {
        let run = self.sent.since(now.checked_sub(TsubasaLink::ALONG_SOON).unwrap_or(now));
        let should_recompute = self
            .sized_at
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(1))
            || (self.sized_for > 0 && (run as f64) >= 1.125 * (self.sized_for as f64));
        if !should_recompute {
            return;
        }
        self.sized_at = Some(now);
        self.sized_for = run;
        if w.loss <= 0.0 || run == 0 {
            self.share = 0.0;
            self.reads = TsubasaLink::ALONG_READS;
            return;
        }
        let clump = w.clump.max(1.0);
        // Target 1: fast recovery within alongSoon (8ms)
        let miss1 = (0.002 * (run as f64)).min(0.02);
        let r1 = fec_enough(w.loss, clump, run, miss1) as f64 / (run as f64);
        // Target 2: reorder-buffer deadline alongSure (40ms)
        let sure = self
            .sent
            .since(now.checked_sub(TsubasaLink::ALONG_SURE).unwrap_or(now))
            .max(run);
        let miss2 = (0.0001 * (sure as f64)).min(0.001);
        let r2 = fec_enough(w.loss, clump, sure, miss2) as f64 / (sure as f64);
        // Target 3: lone-loss low-latency when run > 16 && !w.full
        let r3 = if run > TsubasaLink::ALONG_FEW && !w.full {
            let lone = w.lone();
            fec_enough(lone, 1.0, TsubasaLink::ALONG_FEW, 0.01) as f64
                / (TsubasaLink::ALONG_FEW as f64)
        } else {
            0.0
        };
        let mut share = r1.max(r2).max(r3);
        let max_share = 1.0f64
            .max(16.0 / (run as f64))
            .max(2.0 * w.loss / (1.0 - w.loss).max(0.05));
        if share > max_share {
            share = max_share;
        }
        self.share = share;
        let cpu_reads = ((100_000.0 * 0.008) / (run as f64)).floor() as usize;
        self.reads = cpu_reads.clamp(1, TsubasaLink::ALONG_READS);
    }
}

struct RecvState {
    paths: Vec<PathRecv>,
    retold: u32,
}

#[derive(Clone, Copy)]
struct ParamsState {
    params: SizingParams,
    base_max_wire: usize,
    longest_wire: usize,
    short_cap: Option<usize>,
    fec_on: bool,
    obfs_overhead: usize,
}

#[derive(Clone, Copy, Default)]
struct PathFlowCredit {
    own_credit: u16,
    peer_credit: u16,
    begins_ctr: u64,
    begins_recv: u64,
}

struct FlowCreditState {
    paths: [PathFlowCredit; MAX_PATHS],
    ever_declared: bool,
}

impl Default for FlowCreditState {
    fn default() -> Self {
        Self {
            paths: [PathFlowCredit::default(); MAX_PATHS],
            ever_declared: false,
        }
    }
}

impl PathFlowCredit {
    #[inline]
    fn effective(&self) -> u16 {
        match (self.own_credit, self.peer_credit) {
            (0, 0) => 0,
            (a, 0) => a,
            (0, b) => b,
            (a, b) => a.min(b),
        }
    }
}

struct SendState {
    next_msg_id: u16,
    send_seq: u32,
    enc: Option<FECEncoder>,
    max_gen: usize,
    redundancy: usize,
    egress_ppm: usize,
    harq_on: bool,
    harq: HARQConfig,
    answered: HashMap<u32, usize>,
    harq_tokens: f64,
    n_gens_sealed: u64,
    n_sources_sealed: u64,
    n_repairs_made: u64,
    n_answered: u64,
    since_flush: usize,
    per_flush: f64,
}

struct DecodeState {
    reassembler: Reassembler,
    dec: Option<FECDecoder>,
    nacks: HashMap<u32, NackState>,
}

#[derive(Default)]
struct Counters {
    peer_harq: bool,
    peer_rest: bool,
    peer_wide: bool,
    n_delivered: u64,
    n_recovered: u64,
    n_rebuilt: u64,
    n_nacks: u64,
    symbols_in: u64,
    use_got: u64,
    use_of: u64,
}

pub type OnReportFn = Arc<dyn Fn() + Send + Sync>;

pub struct TsubasaLink {
    pub session: TsubasaSession,
    epoch: Instant,
    hs_rtt_ns: AtomicU64,
    timed: AtomicBool,
    ctl: LinkControl,
    estimators: Vec<Arc<PathEstimator>>,
    path_set: PathSet,
    params: Mutex<ParamsState>,
    short_stream: bool,
    said_tokens: Mutex<[u32; 8]>,
    heard_tokens: Mutex<[u32; 8]>,
    peer_sent: AtomicU64,
    vanished: AtomicUsize,
    gone: AtomicBool,
    anew: AtomicBool,
    last_recv_wall: Mutex<Option<SystemTime>>,
    along: Mutex<Option<AlongState>>,
    reach: Mutex<Reach>,
    flow_credit: Mutex<FlowCreditState>,
    send: Mutex<SendState>,
    decode: Mutex<DecodeState>,
    recv: Mutex<RecvState>,
    counters: Mutex<Counters>,
    on_report: Mutex<Vec<OnReportFn>>,
    pq: Option<PQState>,
}

fn planned(
    mut p: SizingParams,
    short_hdr: usize,
    n: usize,
) -> Result<(Vec<SizingChunk>, bool), SizingError> {
    let long = p.data_hdr;
    if short_hdr < long {
        p.data_hdr = short_hdr;
        let chunks = p.plan(n)?;
        if chunks.len() != 1 || chunks[0].is_frag || chunks[0].pad_to == short_hdr + n {
            return Ok((chunks, true));
        }
        p.data_hdr = long;
    }
    p.plan(n).map(|chunks| (chunks, false))
}

impl TsubasaLink {
    const HARQ_KEEP_GENS: usize = 1024;
    const HARQ_BURST: f64 = 256.0;
    const HARQ_SPARE_PPM: usize = 30000;
    const HARQ_COPY_GAP: Duration = Duration::from_millis(20);
    const HARQ_MIN_WAIT: Duration = Duration::from_millis(60);
    const NACK_SCAN_MAX: usize = 64;
    const NACK_PER_FRAME: usize = 32;
    const WIDE_GEN: usize = 128;
    const BUSY_AT: f64 = 16.0;

    // `CapAlong` streaming FEC constants (`link/along.go`)
    pub const ALONG_REPORTS: Duration = Duration::from_millis(20);
    pub const ALONG_SOON: Duration = Duration::from_millis(8);
    pub const ALONG_SURE: Duration = Duration::from_millis(40);
    pub const ALONG_WINDOW: Duration = Duration::from_millis(60);
    pub const ALONG_QUIET: Duration = Duration::from_millis(2);
    pub const ALONG_LATER: Duration = Duration::from_millis(25);
    pub const ALONG_KEEP: Duration = Duration::from_millis(400);
    pub const ALONG_ASKS: Duration = Duration::from_millis(12);
    pub const ALONG_FEW: usize = 16;
    pub const ALONG_READS: usize = 32;
    pub const ALONG_AT_ONCE: usize = 16;
    pub const ALONG_LOT: usize = 16;
    pub const ALONG_LONG: usize = 256;

    fn heads(&self) -> (usize, usize, usize) {
        if self.session.has_capability(CAP_312) {
            (
                FrameCodec::DATA_SHORT_HDR,
                FrameCodec::FEC_DATA_SHORT_HDR,
                FrameCodec::FEC_REPAIR_SHORT_HDR,
            )
        } else {
            (
                FrameCodec::DATA_HDR,
                FrameCodec::FEC_DATA_HDR,
                FrameCodec::FEC_REPAIR_HDR,
            )
        }
    }

    #[inline]
    pub fn along_active(&self) -> bool {
        self.along.lock().is_some()
    }

    fn fec_reserve(&self) -> usize {
        if self.along_active() || self.session.has_capability(CAP_ALONG) {
            return (FrameCodec::REPAIR_HDR - FrameCodec::SOURCE_HDR) + SYM_OVERHEAD; // 3B
        }
        let (_, src_hdr, rep_hdr) = self.heads();
        (rep_hdr - src_hdr) + SYM_OVERHEAD
    }

    fn around(&self, ps: ParamsState) -> usize {
        self.session.overhead() + ps.obfs_overhead
    }

    fn record_token(ring: &Mutex<[u32; 8]>, token: u32) {
        if token == 0 {
            return;
        }
        let mut r = ring.lock();
        if r.contains(&token) {
            return;
        }
        r.rotate_right(1);
        r[0] = token;
    }

    fn has_token(ring: &Mutex<[u32; 8]>, token: u32) -> bool {
        token != 0 && ring.lock().contains(&token)
    }

    fn ending_token(ring: &Mutex<[u32; 8]>, last: u8) -> Option<u32> {
        let r = ring.lock();
        for &t in r.iter() {
            if t != 0 && (t as u8) == last {
                return Some(t);
            }
        }
        None
    }

    pub fn new(
        session: TsubasaSession,
        win: DropWindow,
        max_wire: usize,
        policy: SizingPolicy,
    ) -> Result<Self, crate::wire::SizingError> {
        let p = SizingParams::new(
            session.overhead(),
            FrameCodec::DATA_HDR,
            FrameCodec::FRAG_HDR,
            max_wire,
            win,
            policy,
        );
        p.validate()?;
        let now = Instant::now();
        let estimators: Vec<Arc<PathEstimator>> = (0..MAX_PATHS)
            .map(|_| {
                let e = Arc::new(PathEstimator::new_at(now));
                e.sizes(max_wire);
                e
            })
            .collect();
        let pq = if session.has_capability(CAP_PQ) && !session.upgraded() {
            Some(PQState::new())
        } else {
            None
        };
        let short_stream =
            session.has_capability(CAP_312) && !session.has_capability(CAP_CARRY);
        Ok(Self {
            session,
            epoch: now,
            hs_rtt_ns: AtomicU64::new(0),
            timed: AtomicBool::new(false),
            ctl: LinkControl::new(),
            estimators,
            path_set: PathSet::new(),
            params: Mutex::new(ParamsState {
                params: p,
                base_max_wire: max_wire,
                longest_wire: max_wire,
                short_cap: None,
                fec_on: false,
                obfs_overhead: 0,
            }),
            short_stream,
            said_tokens: Mutex::new([0u32; 8]),
            heard_tokens: Mutex::new([0u32; 8]),
            peer_sent: AtomicU64::new(0),
            vanished: AtomicUsize::new(0),
            gone: AtomicBool::new(false),
            anew: AtomicBool::new(false),
            last_recv_wall: Mutex::new(None),
            along: Mutex::new(None),
            reach: Mutex::new(Reach::new(max_wire)),
            flow_credit: Mutex::new(FlowCreditState::default()),
            send: Mutex::new(SendState {
                next_msg_id: 0,
                send_seq: 0,
                enc: None,
                max_gen: 16,
                redundancy: 1,
                egress_ppm: 0,
                harq_on: false,
                harq: HARQConfig::default(),
                answered: HashMap::new(),
                harq_tokens: 0.0,
                n_gens_sealed: 0,
                n_sources_sealed: 0,
                n_repairs_made: 0,
                n_answered: 0,
                since_flush: 0,
                per_flush: 0.0,
            }),
            decode: Mutex::new(DecodeState {
                reassembler: Reassembler::new(512),
                dec: None,
                nacks: HashMap::new(),
            }),
            recv: Mutex::new(RecvState {
                paths: vec![
                    PathRecv {
                        high: 0,
                        high_num: 0,
                        high_at: now,
                        data_at: None,
                        pkts: 0,
                        bytes: 0,
                        came: [0, 0],
                        coded: false,
                        told_at: None,
                        told_pkts: 0,
                        told_bytes: 0,
                        in_tally: LossTally::default(),
                    };
                    MAX_PATHS
                ],
                retold: 0,
            }),
            counters: Mutex::new(Counters::default()),
            on_report: Mutex::new(Vec::new()),
            pq,
        })
    }

    pub fn id(&self) -> u32 {
        self.session.id
    }

    pub fn is_multipath(&self) -> bool {
        self.path_set.is_multipath()
    }

    pub fn is_busy(&self) -> bool {
        self.path_set.is_busy(Instant::now())
    }

    pub fn is_due(&self) -> bool {
        self.ctl.is_due()
    }

    pub fn is_asking(&self) -> bool {
        self.path_set.is_asking(self.timed.load(Ordering::Acquire))
    }

    pub fn gone(&self) -> bool {
        self.gone.load(Ordering::Acquire)
    }

    pub fn anew(&self) -> bool {
        self.anew.load(Ordering::Acquire)
    }

    pub fn silent(&self) -> bool {
        self.gone.load(Ordering::Acquire) || self.path_set.silent(Instant::now())
    }

    /// Reclaims idle CC ring buffers and streaming FEC memory (`link.Rest`).
    pub fn rest(&self, now: Instant) {
        for e in &self.estimators {
            e.rest(now);
        }
        if let Some(ref mut a) = *self.along.lock() {
            a.sent.forget();
            if let Some(cutoff) = now.checked_sub(Self::ALONG_KEEP) {
                a.came.give_up(cutoff);
            }
            a.fates.rest();
            a.burst_repairs.clear();
            a.burst_repairs.shrink_to_fit();
        }
    }

    // MARK: - Per-Path Flow Credit (`CapCredit`, `FIELD_CREDIT = 0x1a`, `v313.90`)

    /// Returns the effective packet credit limit for `path` (`0` = unlimited / normal healthy line).
    pub fn credit(&self, path: u8) -> u16 {
        let p = path as usize;
        if p >= MAX_PATHS {
            return 0;
        }
        self.flow_credit.lock().paths[p].effective()
    }

    /// Marks the start of a fresh network flow on `path` (`link.FlowBegins`): records the next
    /// outbound counter and current inbound count, and refreshes `PathEstimator::lend` if a
    /// packet credit is active on `path`.
    pub fn flow_begins(&self, path: u8) {
        let p = path as usize;
        if p >= MAX_PATHS {
            return;
        }
        let next_ctr = self.session.next_ctr(path);
        let recv_pkts = self.recv.lock().paths[p].pkts;
        let eff = {
            let mut fc = self.flow_credit.lock();
            fc.paths[p].begins_ctr = next_ctr;
            fc.paths[p].begins_recv = recv_pkts;
            fc.paths[p].effective()
        };
        if eff > 0 {
            self.estimators[p].lend(next_ctr, eff as i32);
        } else {
            self.estimators[p].lend(0, 0);
        }
    }

    /// Sets our desired packet credit limit on `path` (`0` clears limit), updates local
    /// `PathEstimator::lend`, and declares `FIELD_CREDIT` (`0x1a`) when `CAP_CREDIT` is negotiated.
    pub fn set_credit(&self, path: u8, packets: u16) -> bool {
        let p = path as usize;
        if p >= MAX_PATHS {
            return false;
        }
        let (begins_ctr, eff, should_declare, encoded) = {
            let mut fc = self.flow_credit.lock();
            fc.paths[p].own_credit = packets;
            let eff = fc.paths[p].effective();
            let begins = fc.paths[p].begins_ctr;
            let mut entries = Vec::new();
            for (i, slot) in fc.paths.iter().enumerate() {
                if slot.own_credit > 0 {
                    entries.push(CreditEntry {
                        path: i as u8,
                        packets: slot.own_credit,
                    });
                }
            }
            let declare = !entries.is_empty() || fc.ever_declared;
            if declare {
                fc.ever_declared = true;
            }
            (begins, eff, declare, FrameCodec::encode_credit(&entries))
        };
        if eff > 0 {
            self.estimators[p].lend(begins_ctr, eff as i32);
        } else {
            self.estimators[p].lend(0, 0);
        }
        if should_declare && self.session.has_capability(CAP_CREDIT) {
            self.ctl.declare(FIELD_CREDIT, &encoded)
        } else {
            false
        }
    }

    /// Applies an inbound `FIELD_CREDIT` (`0x1a`) declaration from the peer, updating per-path
    /// `peer_credit` and arming/clearing `PathEstimator::lend` for every path.
    pub fn on_field_credit(&self, entries: &[CreditEntry]) {
        let mut updates = [(0u64, 0u16); MAX_PATHS];
        {
            let mut fc = self.flow_credit.lock();
            for slot in &mut fc.paths {
                slot.peer_credit = 0;
            }
            for &e in entries {
                if (e.path as usize) < MAX_PATHS {
                    fc.paths[e.path as usize].peer_credit = e.packets;
                }
            }
            for (i, slot) in fc.paths.iter().enumerate() {
                updates[i] = (slot.begins_ctr, slot.effective());
            }
        }
        for (i, &(begins, eff)) in updates.iter().enumerate() {
            if eff > 0 {
                self.estimators[i].lend(begins, eff as i32);
            } else {
                self.estimators[i].lend(0, 0);
            }
        }
    }

    /// Reports whether our `FIELD_CREDIT` declaration for `path` has been acknowledged by the peer
    /// (or no own credit is set on `path`).
    pub fn flow_told(&self, path: u8) -> bool {
        let p = path as usize;
        if p >= MAX_PATHS {
            return true;
        }
        let own = self.flow_credit.lock().paths[p].own_credit;
        if own == 0 || !self.session.has_capability(CAP_CREDIT) {
            return true;
        }
        self.ctl.decl_seen(FIELD_CREDIT)
    }

    /// Total bidirectional datagrams carried by the current flow on `path` since `flow_begins`.
    pub fn carried(&self, path: u8) -> u64 {
        let p = path as usize;
        if p >= MAX_PATHS {
            return 0;
        }
        let (begins_ctr, begins_recv) = {
            let fc = self.flow_credit.lock();
            (fc.paths[p].begins_ctr, fc.paths[p].begins_recv)
        };
        let sent_now = self.session.next_ctr(path);
        let sent_delta = sent_now.saturating_sub(begins_ctr);
        let recv_delta = self.recv.lock().paths[p].pkts.saturating_sub(begins_recv);
        sent_delta.saturating_add(recv_delta)
    }

    /// Skips the most recent inbound loss gap on `path` (e.g. across a flow renewal).
    pub fn skip_inbound_loss(&self, path: u8) -> bool {
        let p = path as usize;
        if p >= MAX_PATHS {
            return false;
        }
        self.recv.lock().paths[p].in_tally.skip()
    }

    /// Post-handshake confirmation frame (`TypeNone` with optional `FLAG_WANT`, `link.Here`).
    pub fn here(&self, want: bool) -> Vec<u8> {
        let flags = if want { FLAG_WANT } else { 0 };
        self.seal_with(self.path_set.pick(), FrameCodec::build_none(1), flags, false)
    }

    /// Encodes a `KeepOver = 0x02` graceful session shutdown / reload frame.
    pub fn encode_keep_over(&self, anew: bool) -> Vec<u8> {
        self.seal_with(
            self.path_set.pick(),
            FrameCodec::build_keep_over(anew, 0),
            0,
            false,
        )
    }

    /// Marks `path` as a mesh blind-relay (`TypeVia`) path so `encode_via` never nests relays.
    pub fn mark_path_via(&self, path: u8, is_via: bool) {
        self.path_set.mark_path_via(path, is_via);
    }

    /// Marks this session as node-to-node mesh traffic (`WAY_LOSS_COST_S = 100ms`).
    pub fn set_between_nodes(&self) {
        self.path_set.set_between_nodes();
    }

    pub fn all_paths_dead(&self) -> bool {
        self.silent()
    }

    pub fn sent_at(&self) -> Option<Instant> {
        self.path_set.sent_at()
    }

    pub fn set_lossless(&self, wait_most: Duration) {
        if let Some(ref pq) = self.pq {
            pq.inner.lock().lossless = true;
        }
        self.path_set.set_lossless(wait_most);
    }

    /// Reports whether the session is protected by post-quantum phase-1 keys (`link.Link.Secured`).
    pub fn secured(&self) -> bool {
        self.session.upgraded()
    }

    /// Reports whether this link is waiting for the two-step post-quantum exchange to complete.
    pub fn pq_pending(&self) -> bool {
        self.pq
            .as_ref()
            .is_some_and(|pq| !pq.done.load(Ordering::Acquire))
    }

    /// Returns any fatal error that prevented the post-quantum exchange from completing.
    pub fn pq_err(&self) -> Option<String> {
        self.pq
            .as_ref()
            .and_then(|pq| pq.inner.lock().failed.clone())
    }

    /// Initiates the two-step `CapPQ` ML-KEM-768 exchange, returning the first flight of sealed
    /// phase-0 datagrams. Returns an empty Vec on sessions without `CapPQ` (or already upgraded).
    pub fn pq_initiate(&self) -> Result<Vec<Vec<u8>>, String> {
        let Some(ref pq) = self.pq else {
            return Ok(Vec::new());
        };
        let frames = {
            let mut p = pq.inner.lock();
            if p.initiator {
                return Err("link: the post-quantum exchange was begun already".into());
            }
            let dk = DecapsulationKey768::generate();
            let ek = dk.encapsulation_key_bytes();
            let mut sender = PQSender::new(&ek, KEM_KEY_SOURCE, KEM_KEY_REPAIR);
            p.initiator = true;
            p.dk = Some(dk);
            p.key = ek;
            p.in_recv = Some(PQReceiver::new(
                CIPHERTEXT_SIZE_768,
                KEM_CIPHER_SOURCE,
                KEM_CIPHER_REPAIR,
            ));
            let count = if p.lossless {
                sender.n
            } else {
                2 * sender.n + rand::thread_rng().gen_range(0..=(PQ_EXTRA / 2))
            };
            let take = sender.take(count);
            p.out = Some(sender);
            take
        };
        Ok(self.seal_initial_frames(&frames))
    }

    /// Initiator retransmit timer: emits additional key symbols (if no ciphertext symbols have
    /// arrived yet) plus a `KEM_HAVE` progress probe.
    pub fn pq_tick(&self) -> Vec<Vec<u8>> {
        let Some(ref pq) = self.pq else {
            return Vec::new();
        };
        let frames = {
            let mut p = pq.inner.lock();
            if !p.initiator || pq.done.load(Ordering::Acquire) {
                return Vec::new();
            }
            let held = p.in_recv.as_ref().map_or(0, |r| r.held());
            let mut out = Vec::new();
            if held == 0 {
                if let Some(ref mut sender) = p.out {
                    let count = sender.n.div_ceil(2);
                    out.extend(sender.take(count));
                }
            }
            p.try_num = p.try_num.wrapping_add(1);
            let have = FrameCodec::build_kem(KEM_HAVE, held as u8, p.try_num, 0, &[], pq_pad())
                .expect("KEM_HAVE frame");
            out.push(have);
            out
        };
        self.seal_initial_frames(&frames)
    }

    fn seal_initial_frames(&self, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        frames
            .iter()
            .map(|f| self.session.seal_initial(f))
            .collect()
    }

    fn pq_handle(&self, pq: &PQState, f: &ParsedFrame) -> Vec<Vec<u8>> {
        let mut p = pq.inner.lock();
        if p.failed.is_some() {
            return Vec::new();
        }
        match f.kem_kind {
            KEM_KEY_SOURCE | KEM_KEY_REPAIR => {
                if p.initiator || pq.done.load(Ordering::Acquire) {
                    return Vec::new();
                }
                let recv = p.in_recv.get_or_insert_with(|| {
                    PQReceiver::new(ENCAPSULATION_KEY_SIZE_768, KEM_KEY_SOURCE, KEM_KEY_REPAIR)
                });
                if !recv.add(f) {
                    return Vec::new();
                }
                let key = recv.blob();
                let ek = match EncapsulationKey768::from_bytes(&key) {
                    Ok(ek) => ek,
                    Err(e) => {
                        p.failed = Some(e.to_string());
                        return Vec::new();
                    }
                };
                let (shared, ct) = ek.encapsulate();
                let mut transcript = Vec::with_capacity(key.len() + ct.len());
                transcript.extend_from_slice(&key);
                transcript.extend_from_slice(&ct);
                if let Err(e) = self.session.upgrade(&shared, &transcript) {
                    p.failed = Some(e.to_string());
                    return Vec::new();
                }
                let mut sender = PQSender::new(&ct, KEM_CIPHER_SOURCE, KEM_CIPHER_REPAIR);
                p.in_recv = None;
                p.answered.clear();
                let count = if p.lossless {
                    sender.n
                } else {
                    2 * sender.n + rand::thread_rng().gen_range(0..=(PQ_EXTRA / 2))
                };
                let frames = sender.take(count);
                p.out = Some(sender);
                pq.done.store(true, Ordering::Release);
                drop(p);
                self.seal_initial_frames(&frames)
            }
            KEM_HAVE => {
                if p.initiator || !pq.done.load(Ordering::Acquire) {
                    return Vec::new();
                }
                if p.out.is_none() || p.answered.contains(&f.kem_idx) {
                    return Vec::new();
                }
                p.answered.insert(f.kem_idx);
                let frames = if let Some(ref mut sender) = p.out {
                    let missing = sender.n.saturating_sub(f.kem_n as usize);
                    if missing == 0 {
                        return Vec::new();
                    }
                    sender.take(missing + 2)
                } else {
                    return Vec::new();
                };
                drop(p);
                self.seal_initial_frames(&frames)
            }
            KEM_CIPHER_SOURCE | KEM_CIPHER_REPAIR => {
                if !p.initiator || pq.done.load(Ordering::Acquire) {
                    return Vec::new();
                }
                let Some(ref mut recv) = p.in_recv else {
                    return Vec::new();
                };
                if !recv.add(f) {
                    return Vec::new();
                }
                let ct = recv.blob();
                let Some(ref dk) = p.dk else {
                    return Vec::new();
                };
                let shared = match dk.decapsulate(&ct) {
                    Ok(s) => s,
                    Err(e) => {
                        p.failed = Some(e.to_string());
                        return Vec::new();
                    }
                };
                let mut transcript = Vec::with_capacity(p.key.len() + ct.len());
                transcript.extend_from_slice(&p.key);
                transcript.extend_from_slice(&ct);
                if let Err(e) = self.session.upgrade(&shared, &transcript) {
                    p.failed = Some(e.to_string());
                    return Vec::new();
                }
                p.dk = None;
                p.out = None;
                p.in_recv = None;
                pq.done.store(true, Ordering::Release);
                drop(p);
                // Emit 1 phase-1 empty frame (`TypeNone`, flags=0, traffic=false) so responder
                // confirms upgrade and releases its cached ciphertext.
                vec![self.seal_with(
                    self.path_set.pick(),
                    vec![FrameType::None as u8],
                    0,
                    false,
                )]
            }
            _ => Vec::new(),
        }
    }

    pub fn lateness(&self) -> (u64, u64) {
        self.path_set.lateness()
    }

    pub fn seed_lateness(&self, late: u64, answers: u64) {
        self.path_set.seed_lateness(late, answers);
    }

    pub fn set_handshake_rtt(&self, d: Duration) {
        self.hs_rtt_ns.store(d.as_nanos() as u64, Ordering::Release);
        self.estimators[0].seed(d);
    }

    pub fn handshake_rtt(&self) -> Duration {
        Duration::from_nanos(self.hs_rtt_ns.load(Ordering::Acquire))
    }

    pub fn has_capability(&self, cap: u64) -> bool {
        self.session.has_capability(cap)
    }

    pub fn peer_announced(&self, cap: u64) -> bool {
        self.session.peer_announced(cap)
    }

    pub fn spare_ports(&self) -> &[u16] {
        self.session.spare_ports()
    }

    pub fn set_carry(&self, n: usize) {
        self.path_set.set_carry(n);
    }

    pub fn steady(&self) -> Arc<PathEstimator> {
        Arc::clone(&self.estimators[self.path_set.pick_steady() as usize])
    }

    pub fn path_estimator(&self, path: u8) -> Arc<PathEstimator> {
        Arc::clone(&self.estimators[(path as usize).min(MAX_PATHS - 1)])
    }

    /// Declares `FIELD_EVERY` asking the peer for periodic `FIELD_REPORT`s at least every `d`.
    pub fn want_reports(&self, d: Duration) {
        let us = (d.as_micros() as u64).clamp(1, u32::MAX as u64);
        {
            let mut c = self.ctl.inner.lock();
            if c.want_us == 0 || us < c.want_us {
                c.want_us = us;
                let val = (us as u32).to_be_bytes();
                LinkControl::declare_locked(&mut c, &self.ctl.due, FIELD_EVERY, &val);
                self.path_set.set_every(Duration::from_micros(us));
            }
        }
        self.timed.store(true, Ordering::Release);
    }

    pub fn reports_every(&self) -> Duration {
        self.ctl.reports_every()
    }

    /// Registers a callback invoked whenever a non-stream-piggybacked `FIELD_REPORT` updates an estimator.
    pub fn on_report(&self, cb: OnReportFn) {
        self.on_report.lock().push(cb);
    }

    /// Marks `FIELD_REPORT` owed for paths that received packets since the last report (and if
    /// `again == true`, re-emits the previous batch of owed paths so a lost stream report recovers).
    pub fn report_now(&self, again: bool) {
        if self.ctl.every_ns.load(Ordering::Acquire) == 0 {
            return;
        }
        let news = {
            let mut r = self.recv.lock();
            let mut mask = 0u32;
            for (i, p) in r.paths.iter().enumerate() {
                if p.pkts != p.told_pkts {
                    mask |= 1u32 << i;
                }
            }
            if again {
                mask |= r.retold;
            } else {
                r.retold = mask;
            }
            mask
        };
        if news != 0 {
            self.ctl.owed.fetch_or(news, Ordering::AcqRel);
        }
    }

    pub fn arrived(&self) -> (u64, u64) {
        if self.path_set.is_watched() {
            let ct = self.counters.lock();
            if ct.use_of > 0 {
                return (ct.use_got, ct.use_of);
            }
        }
        self.session.arrived()
    }

    pub fn symbols_arrived(&self) -> u64 {
        self.counters.lock().symbols_in
    }

    pub fn rebuilt_count(&self) -> u64 {
        self.counters.lock().n_rebuilt
    }

    pub fn resting(&self) -> bool {
        self.counters.lock().peer_rest
    }

    pub fn has_pending_fec(&self) -> bool {
        if let Some(ref a) = *self.along.lock() {
            return a.open || a.later_due.is_some();
        }
        self.send
            .lock()
            .enc
            .as_ref()
            .is_some_and(|e| e.pending() > 0)
    }

    /// Next deadline for `CapAlong` tail flush / 25ms burst repair (`None` when idle).
    pub fn along_deadline(&self) -> Option<Instant> {
        let g = self.along.lock();
        let a = g.as_ref()?;
        match (a.flush_due, a.later_due) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        }
    }

    pub fn has_pending_harq(&self) -> bool {
        if let Some(ref a) = *self.along.lock() {
            return a.came.lack_len() > 0;
        }
        let harq_on = self.send.lock().harq_on;
        if !harq_on || !self.counters.lock().peer_harq {
            return false;
        }
        self.decode
            .lock()
            .dec
            .as_ref()
            .is_some_and(|d| !d.shortfalls(1).is_empty())
    }

    fn stream_params(&self) -> SizingParams {
        let ps = *self.params.lock();
        let mut p = ps.params;
        p.max_wire = ps.base_max_wire;
        p.overhead = self.around(ps);
        p.data_hdr = FrameCodec::STREAM_HDR;
        p
    }

    fn stream_hdr(&self, token: u32) -> usize {
        if self.short_stream && Self::has_token(&self.heard_tokens, token) {
            FrameCodec::STREAM_SHORT_HDR
        } else {
            FrameCodec::STREAM_HDR
        }
    }

    pub fn stream_overhead(&self) -> usize {
        let p = self.stream_params();
        let hdr = if self.short_stream {
            FrameCodec::STREAM_SHORT_HDR
        } else {
            FrameCodec::STREAM_HDR
        };
        p.overhead + hdr
    }

    fn most_in(&self, hdr: usize) -> usize {
        let p = self.stream_params();
        let mut top = p.max_wire;
        if p.win.is_active() && p.win.hi >= top {
            top = p.win.lo.saturating_sub(1);
        }
        top.saturating_sub(p.overhead + hdr)
    }

    /// Bytes owed for pending `FIELD_REPORT`s on the next send turn (`link.Owed`).
    /// Reserved ONLY on the first cuttable data packet in `StreamConn`, keeping
    /// `max_stream_payload()` and `max_datagram()` full-size (`v313` §5.3 #2).
    pub fn owed(&self) -> usize {
        let owed = self.ctl.owed.load(Ordering::Acquire);
        if owed == 0 {
            return 0;
        }
        let n_owed = owed.count_ones() as usize;
        let per = if self.along_active() || self.session.has_capability(CAP_PROBED) {
            2 + FrameCodec::ACK_CAME_LEN
        } else {
            2 + FrameCodec::ACK_LEN
        };
        per * n_owed + 2
    }

    /// Reports whether an application payload of `app_len` bytes fits whole in a single
    /// unfragmented tunnel datagram (`link.Whole`, used by QUIC PMTU guard `tooLong`).
    pub fn whole(&self, app_len: usize) -> bool {
        let ps = *self.params.lock();
        let (data_hdr_short, _, _) = self.heads();
        match planned(ps.params, data_hdr_short, app_len) {
            Ok((chunks, _)) => chunks.len() == 1 && !chunks[0].is_frag,
            Err(_) => false,
        }
    }

    /// Maximum stream payload size (full-size; tunnel report room is reserved via `owed()`).
    pub fn max_stream_payload(&self) -> usize {
        self.most_in(FrameCodec::STREAM_HDR)
    }

    /// Maximum stream payload size for `token`, accounting for `Cap312` short stream header.
    pub fn max_stream_payload_for(&self, token: u32) -> usize {
        self.most_in(self.stream_hdr(token))
    }

    /// Returns the paths a `Cap312` stream connection may stripe across, plus the carry limit.
    pub fn stream_paths(&self) -> (Vec<u8>, usize) {
        let steady = self.path_set.pick_steady();
        if !self.session.has_capability(CAP_312) || !self.path_set.is_multipath() {
            return (vec![steady], 1);
        }
        let now = Instant::now();
        let mut paths = Vec::new();
        let carry = {
            let mut st = self.path_set.state.lock();
            let mut timed_mask = 0u32;
            for i in 0..MAX_PATHS {
                if st.send[i].open
                    && !PathSet::dead_locked(&mut st.send[i], now)
                    && self.estimators[i].rtt_samples() > 0
                {
                    timed_mask |= 1u32 << i;
                }
            }
            if timed_mask != 0 && (timed_mask & (timed_mask - 1)) != 0 {
                let steady_timed = (timed_mask & (1u32 << steady)) != 0;
                let steady_dead = PathSet::dead_locked(&mut st.send[steady as usize], now);
                if steady_timed || steady_dead {
                    for i in 0..MAX_PATHS {
                        if (timed_mask & (1u32 << i)) != 0 {
                            paths.push(i as u8);
                        }
                    }
                }
            }
            st.carry
        };
        if paths.is_empty() {
            paths.push(steady);
        }
        let most = if carry > 0 { carry } else { paths.len() };
        (paths, most)
    }

    /// Seals a stream-layer packet onto a specific `path` (`Cap312` multi-path striping).
    /// Fallback (`v313.90`): if a pre-cut stream packet overflows a temporarily shrunken
    /// `base_max_wire` (e.g. a false 508B `Reach` probe), retries planning against `longest()`
    /// so streams never stall behind an MTU probe dip.
    pub fn encode_stream_on(
        &self,
        path: u8,
        token: u32,
        pkt: &[u8],
        filler: bool,
    ) -> Result<Vec<u8>, FrameError> {
        if self.pq_pending() {
            return Err(FrameError::NotReady);
        }
        let mut p = self.stream_params();
        let hdr = self.stream_hdr(token);
        let (chunks, short) = match planned(p, hdr, pkt.len()) {
            Ok((ch, sh)) if ch.len() == 1 && !ch[0].is_frag => (ch, sh),
            _ => {
                let longest = self.longest();
                if longest > p.max_wire {
                    p.max_wire = longest;
                    let (ch, sh) = planned(p, hdr, pkt.len()).map_err(|_| FrameError::OutOfBounds)?;
                    if ch.len() != 1 || ch[0].is_frag {
                        return Err(FrameError::OutOfBounds);
                    }
                    (ch, sh)
                } else {
                    return Err(FrameError::OutOfBounds);
                }
            }
        };
        Self::record_token(&self.said_tokens, token);
        let plain = if short {
            FrameCodec::build_stream_short(token, pkt)
        } else {
            FrameCodec::build_stream(token, pkt, chunks[0].pad_to)?
        };
        if !filler && self.path_set.is_watched() {
            self.path_set.note_data_activity(Instant::now());
        }
        Ok(self.seal_as(path, plain, 0, true, filler))
    }

    /// Seals a stream-layer packet onto the steady single path (`link/link.go:699`).
    /// `filler == true` marks control/report-only packets so they do not consume congestion window.
    pub fn encode_stream(
        &self,
        token: u32,
        pkt: &[u8],
        filler: bool,
    ) -> Result<Vec<u8>, FrameError> {
        self.encode_stream_on(self.path_set.pick_steady(), token, pkt, filler)
    }

    pub fn current_params(&self) -> SizingParams {
        self.params.lock().params
    }

    pub fn base_max_wire(&self) -> usize {
        self.params.lock().base_max_wire
    }

    /// Configured / unshrunk maximum wire length ceiling (`link.longest()`), preserved across
    /// temporary `Reach` probe dips so pre-cut stream packets can still be emitted cleanly.
    pub fn longest(&self) -> usize {
        let ps = *self.params.lock();
        match ps.short_cap {
            Some(cap) => ps.longest_wire.min(cap),
            None => ps.longest_wire,
        }
    }

    /// Permanent outgoing wire-length ceiling (`link/reach.go:Short`): under `look == "quic"`
    /// browser datagrams never exceed 1250B (`mimic::DEFAULT_SHAPE.datagram`). Subsequent
    /// `set_window` / `fits` / `reach` updates will never raise outgoing `max_wire` above `cap`.
    pub fn short(&self, max_wire: usize) -> Result<(), crate::wire::SizingError> {
        let cap = max_wire.max(REACH_MIN);
        let reserve = self.fec_reserve();
        let mut ps = self.params.lock();
        ps.short_cap = Some(cap);
        ps.longest_wire = ps.longest_wire.min(cap);
        let base = ps.base_max_wire.min(cap);
        let mut np = ps.params;
        np.max_wire = if ps.fec_on {
            base.saturating_sub(reserve)
        } else {
            base
        };
        np.validate()?;
        ps.base_max_wire = base;
        ps.params = np;
        drop(ps);
        for e in &self.estimators {
            e.sizes(base);
        }
        self.reach.lock().set_base(base);
        Ok(())
    }

    pub fn enable_fec(&self, raw_max_gen: usize, raw_redundancy: usize) {
        if self.session.has_capability(CAP_ALONG) {
            let reserve = (FrameCodec::REPAIR_HDR - FrameCodec::SOURCE_HDR) + SYM_OVERHEAD;
            {
                let mut ps = self.params.lock();
                ps.fec_on = true;
                ps.params.overhead = self.around(*ps) + FrameCodec::SOURCE_HDR;
                ps.params.max_wire = ps.base_max_wire.saturating_sub(reserve);
            }
            let mut ag = self.along.lock();
            if ag.is_none() {
                *ag = Some(AlongState::new());
            }
            return;
        }
        let mut mg = if raw_max_gen < 1 {
            8
        } else {
            raw_max_gen.min(MAX_GEN_K)
        };
        if self.session.has_capability(CAP_312) {
            mg = mg.min(256);
        }
        let red = raw_redundancy.min(mg);
        let (_, src_hdr, _) = self.heads();
        let reserve = self.fec_reserve();
        {
            let mut ps = self.params.lock();
            ps.fec_on = true;
            ps.params.overhead = self.around(*ps) + src_hdr;
            ps.params.max_wire = ps.base_max_wire.saturating_sub(reserve);
        }
        {
            let mut st = self.send.lock();
            st.enc = Some(FECEncoder::new());
            st.max_gen = mg;
            st.redundancy = red;
        }
        {
            let mut dst = self.decode.lock();
            dst.dec = Some(FECDecoder::new(64, 12 * 1024 * 1024));
        }
    }

    pub fn enable_harq(&self, cfg: HARQConfig) {
        let has_enc = {
            let mut st = self.send.lock();
            if let Some(enc) = st.enc.as_mut() {
                enc.set_retention(Self::HARQ_KEEP_GENS, cfg.keep_bytes, cfg.deadline * 2);
                st.harq_on = true;
                st.harq = cfg;
                st.answered.clear();
                st.harq_tokens = Self::HARQ_BURST;
                true
            } else {
                false
            }
        };
        if has_enc {
            let mut dst = self.decode.lock();
            if let Some(dec) = dst.dec.as_mut() {
                dec.set_retention(Self::HARQ_KEEP_GENS, cfg.deadline, Some(cfg.decode_max_bytes));
            }
            dst.nacks.clear();
        }
    }

    pub fn enable_obfs(&self, overhead: usize) {
        let mut ps = self.params.lock();
        ps.params.overhead = ps
            .params
            .overhead
            .saturating_sub(ps.obfs_overhead)
            .saturating_add(overhead);
        ps.obfs_overhead = overhead;
    }

    pub fn open_paths(&self, n: usize) {
        self.path_set.open_paths(n, Instant::now());
        if n > 1 {
            self.want_reports(REPORT_EVERY);
        }
    }

    pub fn set_window(
        &self,
        win: DropWindow,
        max_wire: usize,
    ) -> Result<(), crate::wire::SizingError> {
        let reserve = self.fec_reserve();
        let mut ps = self.params.lock();
        let mut base = if max_wire > 0 { max_wire } else { ps.base_max_wire };
        if let Some(cap) = ps.short_cap {
            base = base.min(cap);
        }
        let mut np = ps.params;
        np.win = win;
        np.max_wire = if ps.fec_on {
            base.saturating_sub(reserve)
        } else {
            base
        };
        np.validate()?;
        ps.base_max_wire = base;
        ps.longest_wire = base;
        ps.params = np;
        drop(ps);
        for e in &self.estimators {
            e.sizes(base);
        }
        self.reach.lock().set_base(base);
        Ok(())
    }

    /// Clamps outbound wire length to `max_wire` (never raising above current base ceiling),
    /// updates estimator `longest()` so oversized packets don't poison CC loss stats (`link.Fits`).
    pub fn fits(&self, max_wire: usize) -> Result<(), crate::wire::SizingError> {
        let clamped = max_wire.max(REACH_MIN);
        let reserve = self.fec_reserve();
        let mut ps = self.params.lock();
        let mut base = ps.base_max_wire.min(clamped);
        if let Some(cap) = ps.short_cap {
            base = base.min(cap);
        }
        let mut np = ps.params;
        np.max_wire = if ps.fec_on {
            base.saturating_sub(reserve)
        } else {
            base
        };
        np.validate()?;
        ps.base_max_wire = base;
        ps.longest_wire = ps.longest_wire.min(base);
        ps.params = np;
        drop(ps);
        for e in &self.estimators {
            e.sizes(base);
            e.longest(base);
        }
        self.reach.lock().set_base(base);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn apply_reach_ceiling_for_test(&self, fit: usize) {
        self.apply_reach_ceiling(fit);
    }

    fn apply_reach_ceiling(&self, fit: usize) {
        let clamped = fit.max(REACH_MIN);
        let reserve = self.fec_reserve();
        let mut ps = self.params.lock();
        let mut np = ps.params;
        let mut target = clamped.min(ps.longest_wire);
        if let Some(cap) = ps.short_cap {
            target = target.min(cap);
        }
        np.max_wire = if ps.fec_on {
            target.saturating_sub(reserve)
        } else {
            target
        };
        if np.validate().is_ok() {
            ps.base_max_wire = target;
            ps.params = np;
        }
        drop(ps);
        for e in &self.estimators {
            e.sizes(target);
            e.longest(target);
        }
    }

    /// Inherits discovered short-MTU ceiling from a previous session (`link.InheritReach`).
    pub fn inherit_reach(&self, old: &TsubasaLink) {
        let now = Instant::now();
        let old_reach = old.reach.lock();
        let mut cur = self.reach.lock();
        cur.inherit_from(&old_reach, now);
        let eff = cur.effective_max_wire();
        drop(cur);
        drop(old_reach);
        if eff > 0 && eff < self.params.lock().base_max_wire {
            self.apply_reach_ceiling(eff);
        }
    }

    /// Emits due active PMTU probes (`Gen = REACH_RUN = 0xFFFF_FFFF`, 10th probe sets `FLAG_WANT`)
    /// when `CapProbed` is negotiated (`link/reach.go`).
    pub fn reach_probes(&self) -> Vec<(u8, Vec<u8>)> {
        if !self.session.has_capability(CAP_PROBED) || self.pq_pending() {
            return Vec::new();
        }
        let now = Instant::now();
        let open = self.path_set.open_ids();
        let ps = *self.params.lock();
        let ovh = self.around(ps);
        let mut out = Vec::new();
        for path in open {
            let rtt = self.estimators[path as usize]
                .view()
                .srtt
                .max(self.handshake_rtt())
                .max(Duration::from_millis(20));
            let specs = self.reach.lock().due_probes(path, now, rtt);
            let Some(probes) = specs else {
                continue;
            };
            let mut emitted_path = false;
            for (target_wire, want) in probes {
                if target_wire < ovh + FrameCodec::PROBE_HDR {
                    continue;
                }
                let pad_to = target_wire - ovh;
                let plain = FrameCodec::build_probe(REACH_RUN, target_wire as u16, pad_to);
                let flags = if want { FLAG_WANT } else { 0 };
                let (wire, ctr) = self.seal_as_with_ctr(path, plain, flags, false, true);
                let num = TsubasaPacketHeader::parse(ctr).number;
                self.reach.lock().record_sent(path, num, wire.len(), now);
                out.push((path, wire));
                emitted_path = true;
            }
            if emitted_path {
                // Skip judging intentional oversize PMTU probes in Fates so probe drops don't inflate loss.
                if let Some(ref mut ag) = *self.along.lock() {
                    ag.fates.pass(path);
                }
            }
        }
        out
    }

    /// Triggers active `CapProbed` PMTU probing on `path` immediately (e.g., for testing or external hint).
    pub fn trigger_reach(&self, path: u8) -> Option<usize> {
        if !self.session.has_capability(CAP_PROBED) {
            return None;
        }
        let fit = self.reach.lock().trigger(path, Instant::now())?;
        self.apply_reach_ceiling(fit);
        Some(fit)
    }

    pub fn set_redundancy(&self, n: usize) {
        let mut st = self.send.lock();
        st.redundancy = n.min(st.max_gen);
    }

    pub fn set_egress_loss(&self, ppm: usize) {
        self.send.lock().egress_ppm = ppm;
    }

    pub fn inherit_rate(&self, old: &TsubasaLink) {
        let mut best: Option<StreamResume> = None;
        for e in &old.estimators {
            if let Some(r) = e.retained() {
                if best.is_none_or(|b| r.bandwidth > b.bandwidth) {
                    best = Some(r);
                }
            }
        }
        if let Some(r) = best {
            self.steady().resume(r);
        }
    }

    // MARK: - Piggybacked Fields (`link/fields.go`)

    fn room_behind(&self, plain_len: usize) -> usize {
        let ps = *self.params.lock();
        let ov = self.around(ps);
        let mut room = ps.base_max_wire.saturating_sub(ov + plain_len + 2);
        if ps.params.win.is_active() && ov + plain_len < ps.params.win.lo {
            let cap = ps
                .params
                .win
                .lo
                .saturating_sub(1)
                .saturating_sub(ov + plain_len + 2);
            room = room.min(cap);
        }
        room
    }

    fn gather(&self, path: u8, now: Instant, room: usize, alone: bool) -> Vec<u8> {
        let hs_rtt = self.handshake_rtt();
        let mut out = self.ctl.gather_control(now, room, alone, hs_rtt);
        while out.len() + 2 + FrameCodec::ACK_LEN <= room {
            let owed = self.ctl.owed.load(Ordering::Acquire);
            if owed == 0 {
                break;
            }
            let of = if ((owed >> path) & 1) != 0 {
                path
            } else {
                owed.trailing_zeros() as u8
            };
            if (of as usize) >= MAX_PATHS {
                break;
            }
            let bit = 1u32 << of;
            let mut r = self.recv.lock();
            let prev = self.ctl.owed.fetch_and(!bit, Ordering::AcqRel);
            let p = &mut r.paths[of as usize];
            if (prev & bit) != 0 && p.pkts > 0 {
                let told_at = Instant::now();
                p.told_at = Some(told_at);
                p.told_pkts = p.pkts;
                p.told_bytes = p.bytes;
                let held = told_at
                    .saturating_duration_since(p.high_at)
                    .as_micros()
                    .min(u32::MAX as u128) as u32;
                let recv_at = p.high_at.saturating_duration_since(self.epoch).as_micros() as u64;
                let payload = AckPayload {
                    path: of,
                    ctr: p.high,
                    packets: p.pkts,
                    bytes: p.bytes,
                    recv_at_micros: recv_at,
                    hold_micros: held,
                    came: p.came,
                };
                if p.coded && out.len() + 2 + FrameCodec::ACK_CAME_LEN <= room {
                    p.coded = false;
                    let ack = FrameCodec::encode_ack_with_came(payload);
                    let _ = FrameCodec::append_field(&mut out, FIELD_REPORT, &ack);
                } else {
                    let ack = FrameCodec::encode_ack(payload);
                    let _ = FrameCodec::append_field(&mut out, FIELD_REPORT, &ack);
                }
            }
        }
        out
    }

    /// Emits a standalone `FrameType::None` datagram carrying pending fields on `path`, or `None`.
    pub fn tell_on(&self, path: u8) -> Option<Vec<u8>> {
        if self.pq_pending() {
            return None;
        }
        let ps = *self.params.lock();
        let ov = self.around(ps);
        let room = ps.base_max_wire.saturating_sub(ov + 1 + 2);
        let fields = self.gather(path, Instant::now(), room, true);
        if fields.is_empty() {
            return None;
        }
        let n = ov + 1 + fields.len() + 2;
        let pad_len = if ps.params.win.is_active() && n >= ps.params.win.lo && n <= ps.params.win.hi
        {
            1 + ps.params.win.hi + 1 - n
        } else {
            1
        };
        let body = FrameCodec::build_none(pad_len);
        let joined = FrameCodec::join_fields(body, &fields).ok()?;
        Some(self.seal_with(path, joined, 0, false))
    }

    /// Emits standalone field datagrams for every owed path, or for ready control declarations.
    pub fn tell(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut owed = self.ctl.owed.load(Ordering::Acquire);
        let mut path = 0u8;
        while owed != 0 && (path as usize) < MAX_PATHS {
            if (owed & 1) != 0 {
                if let Some(w) = self.tell_on(path) {
                    out.push(w);
                }
            }
            owed >>= 1;
            path += 1;
        }
        if !out.is_empty() {
            return out;
        }
        if self.ctl.has_ready_non_owed_work(Instant::now()) {
            if let Some(w) = self.tell_on(self.path_set.pick()) {
                out.push(w);
            }
        }
        out
    }

    pub fn ask_fec(&self, redundancy: usize, loss_ppm: usize, mut flags: u8) -> bool {
        // Under CapAlong, legacy FieldFEC declarations are suppressed (v313 §2.5).
        if self.along_active() {
            return false;
        }
        if self.send.lock().harq_on {
            flags |= FrameCodec::FEC_CFG_HARQ;
        }
        let mut v = Vec::with_capacity(5);
        v.extend_from_slice(&(redundancy.min(0xFFFF) as u16).to_be_bytes());
        v.extend_from_slice(&Self::loss_ppm_to_q16(loss_ppm).to_be_bytes());
        v.push(flags);
        self.ctl.declare(FIELD_FEC, &v)
    }

    /// Declares mesh gossip digest & talk token half (`FieldHave = 0x18`, `v313_mesh_spec.md` §1.4.1).
    pub fn say_have(&self, digest: [u8; 8], half: u32) -> bool {
        let mut v = Vec::with_capacity(12);
        v.extend_from_slice(&digest);
        v.extend_from_slice(&half.to_be_bytes());
        self.ctl.declare(FIELD_HAVE, &v)
    }

    /// Declares responder-observed reflexive source IP:port (`FieldFrom = 0x19`, `v313_mesh_spec.md` §1.4.1).
    pub fn say_from(&self, addr: SocketAddr) -> bool {
        let mut v = Vec::with_capacity(19);
        match addr.ip() {
            IpAddr::V4(ip) => {
                v.push(4);
                v.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                if let Some(v4) = ip.to_ipv4_mapped() {
                    v.push(4);
                    v.extend_from_slice(&v4.octets());
                } else {
                    v.push(16);
                    v.extend_from_slice(&ip.octets());
                }
            }
        }
        v.extend_from_slice(&addr.port().to_be_bytes());
        self.ctl.declare(FIELD_FROM, &v)
    }

    /// Seals a `TypeMap (0x11)` frame carrying mesh certs/records/lists (capped at `MAP_ROOM = 1100B`).
    pub fn encode_map(&self, messages: &[&[u8]]) -> Result<Vec<u8>, FrameError> {
        if self.pq_pending() {
            return Err(FrameError::NotReady);
        }
        let plain = FrameCodec::build_map(messages, 0)?;
        Ok(self.seal_with(self.path_set.pick(), plain, 0, true))
    }

    /// Seals a `TypeVia (0x12)` blind-relay frame onto a direct (non-relayed) path.
    /// Returns `Err(FrameError::NotReady)` if no direct path exists (prevents multi-hop nesting).
    pub fn encode_via(
        &self,
        node: [u8; 8],
        how: u8,
        datagram: &[u8],
    ) -> Result<(u8, Vec<u8>), FrameError> {
        if self.pq_pending() {
            return Err(FrameError::NotReady);
        }
        let path = self.path_set.pick_direct().ok_or(FrameError::NotReady)?;
        let plain = FrameCodec::build_via(node, how, datagram)?;
        let wire = self.seal_as(path, plain, 0, true, false);
        Ok((path, wire))
    }

    pub fn ask_shape(&self, win: DropWindow, max_wire: usize) -> bool {
        let mut v = Vec::with_capacity(6);
        v.extend_from_slice(&(win.lo.min(0xFFFF) as u16).to_be_bytes());
        v.extend_from_slice(&(win.hi.min(0xFFFF) as u16).to_be_bytes());
        v.extend_from_slice(&(max_wire.min(0xFFFF) as u16).to_be_bytes());
        self.ctl.declare(FIELD_SHAPE, &v)
    }

    pub fn say_carry(&self, carry: usize) -> bool {
        self.ctl.declare(FIELD_CARRY, &[carry.min(255) as u8])
    }

    /// Declares `FIELD_CARRY` with `CARRY_ALONE` (`0x80`) / `CARRY_FEW` (`0x40`) flags (`v312`).
    pub fn say_carry_flags(&self, carry: usize, alone: bool, few: bool) -> bool {
        let mut b = (carry.min(0x3F)) as u8;
        if alone {
            b |= CARRY_ALONE;
        }
        if few {
            b |= CARRY_FEW;
        }
        self.ctl.declare(FIELD_CARRY, &[b])
    }

    pub fn say_ports(&self, ports: &[u16]) -> bool {
        let take = ports.len().min(FrameCodec::MAX_PORTS);
        let mut v = Vec::with_capacity(2 * take);
        for &p in &ports[..take] {
            v.extend_from_slice(&p.to_be_bytes());
        }
        self.ctl.declare(FIELD_PORTS, &v)
    }

    pub fn say_in_place_of(&self, old: &TsubasaLink) -> bool {
        let moved = old.seal_with(
            old.path_set.pick(),
            FrameCodec::build_keep_moved(self.id(), 0),
            0,
            false,
        );
        self.ctl.declare(FIELD_PLACE, &moved)
    }

    /// Declares the client's inner tunnel networks (`FieldAddrs4` / `FieldAddrs6`, `PROTOCOL.md §5.10`).
    pub fn say_addrs(&self, addrs: &[(IpAddr, u8)]) -> bool {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for &(ip, bits) in addrs {
            match ip {
                IpAddr::V4(a) => {
                    if v4.len() + 5 <= 250 {
                        v4.extend_from_slice(&a.octets());
                        v4.push(bits.min(32));
                    }
                }
                IpAddr::V6(a) => {
                    if let Some(mapped4) = a.to_ipv4_mapped() {
                        if v4.len() + 5 <= 250 {
                            v4.extend_from_slice(&mapped4.octets());
                            v4.push(bits.saturating_sub(96).min(32));
                        }
                    } else if v6.len() + 17 <= 238 {
                        v6.extend_from_slice(&a.octets());
                        v6.push(bits.min(128));
                    }
                }
            }
        }
        let c4 = self.ctl.declare(FIELD_ADDRS4, &v4);
        let c6 = self.ctl.declare(FIELD_ADDRS6, &v6);
        c4 || c6
    }

    pub fn ask_hops(&self) -> bool {
        let now = Instant::now();
        let now_ns = (now.saturating_duration_since(self.epoch).as_nanos() as u64).saturating_add(1);
        let prev = self.ctl.hops_at_ns.load(Ordering::Acquire);
        if prev != 0 {
            let elapsed = Duration::from_nanos(now_ns.saturating_sub(prev));
            if elapsed < self.ctl.retell_delay(1, self.handshake_rtt()) {
                return false;
            }
        }
        self.ctl.hops_at_ns.store(now_ns, Ordering::Release);
        self.ctl.due.fetch_or(fields::DUE_ASK, Ordering::AcqRel);
        true
    }

    pub fn hops_from(&self, f: HopsProviderFn) {
        self.ctl.inner.lock().hops_from = Some(f);
    }

    // MARK: - Sealing & Path Questions

    fn seal(&self, payload: Vec<u8>) -> Vec<u8> {
        self.seal_on(self.path_set.pick(), payload)
    }

    fn seal_on(&self, path: u8, payload: Vec<u8>) -> Vec<u8> {
        self.seal_with(path, payload, 0, true)
    }

    fn seal_with(&self, path: u8, payload: Vec<u8>, flags: u8, traffic: bool) -> Vec<u8> {
        let carries = payload
            .first()
            .and_then(|&b| FrameType::from_u8(b & crate::wire::TYPE_MASK))
            .is_some_and(|ft| {
                matches!(
                    ft,
                    FrameType::Data
                        | FrameType::DataShort
                        | FrameType::Frag
                        | FrameType::FecData
                        | FrameType::FecDataShort
                        | FrameType::FecRepair
                        | FrameType::FecRepairShort
                        | FrameType::Source
                        | FrameType::Repair
                        | FrameType::Stream
                        | FrameType::StreamShort
                        | FrameType::Via
                )
            });
        self.seal_as(path, payload, flags, traffic, !carries)
    }

    fn seal_as(
        &self,
        path: u8,
        payload: Vec<u8>,
        flags: u8,
        traffic: bool,
        filler: bool,
    ) -> Vec<u8> {
        self.seal_as_with_ctr(path, payload, flags, traffic, filler).0
    }

    fn seal_as_with_ctr(
        &self,
        path: u8,
        mut payload: Vec<u8>,
        flags: u8,
        traffic: bool,
        filler: bool,
    ) -> (Vec<u8>, u64) {
        let timed = self.timed.load(Ordering::Acquire);
        let now = if timed || (flags & FLAG_WANT) != 0 {
            Some(Instant::now())
        } else {
            None
        };
        if traffic
            && !self.pq_pending()
            && ((self.ctl.owed.load(Ordering::Acquire) & (1u32 << path)) != 0
                || self.ctl.due.load(Ordering::Acquire) != 0)
        {
            let at = now.unwrap_or_else(Instant::now);
            let room = self.room_behind(payload.len());
            if room > 0 {
                let fields = self.gather(path, at, room, false);
                if !fields.is_empty() {
                    if let Ok(joined) = FrameCodec::join_fields(payload.clone(), &fields) {
                        payload = joined;
                    }
                }
            }
        }
        if !payload.is_empty() {
            payload[0] |= flags;
        }
        let (wire, ctr) = self.session.seal_with_ctr(path, &payload);
        let now = now.unwrap_or_else(Instant::now);
        if let Some(ref mut a) = *self.along.lock() {
            let num = TsubasaPacketHeader::parse(ctr).number;
            a.fates.sent(path, num, now);
        }
        if !timed {
            if (flags & FLAG_WANT) != 0 {
                self.asked(path, now);
            }
            return (wire, ctr);
        }
        let kind = if filler {
            PacketKind::Filler
        } else {
            let is_stream = payload
                .first()
                .and_then(|&b| FrameType::from_u8(b & crate::wire::TYPE_MASK))
                .is_some_and(|ft| matches!(ft, FrameType::Stream | FrameType::StreamShort));
            if is_stream {
                PacketKind::Offered
            } else {
                PacketKind::Unsaid
            }
        };
        self.estimators[path as usize].on_send_kind(ctr, wire.len(), now, kind);
        if traffic {
            self.path_set.note_send(path, wire.len(), now);
        }
        if (flags & FLAG_WANT) != 0 {
            self.asked(path, now);
        }
        (wire, ctr)
    }

    fn asked(&self, path: u8, now: Instant) {
        let (need, wait) = self.question_terms(path as usize);
        self.path_set.note_asked(path, need, wait, now);
    }

    fn question_terms(&self, path_idx: usize) -> (usize, Duration) {
        let (open_flags, lossless, late, answers) = {
            let st = self.path_set.state.lock();
            let flags: [bool; MAX_PATHS] = std::array::from_fn(|j| st.send[j].open);
            (
                flags,
                st.lossless,
                st.send[path_idx].late,
                st.send[path_idx].answers,
            )
        };
        let mut out_w = WayLoss::default();
        for (j, est) in self.estimators.iter().enumerate() {
            let (loss, _) = est.loss();
            let n = est.loss_samples();
            out_w.add(j == path_idx, open_flags[j], loss * n, n);
        }
        let mut back_w = WayLoss::default();
        {
            let r = self.recv.lock();
            for (j, p) in r.paths.iter().enumerate() {
                let (loss, n, _) = p.in_tally.loss();
                back_w.add(j == path_idx, open_flags[j], loss * n, n);
            }
        }
        let mut need = if lossless {
            late_to_death(late, answers)
        } else if !self.timed.load(Ordering::Acquire) {
            questions_to_death(back_w, back_w)
        } else {
            questions_to_death(out_w, back_w)
        };
        // Wall-clock longSilence (1m): monotonic clocks pause during OS sleep, so after 1m of
        // wall-clock silence cap unanswered questions to need <= 2 for fast wake recovery.
        if let Some(last_wall) = *self.last_recv_wall.lock() {
            if SystemTime::now()
                .duration_since(last_wall)
                .is_ok_and(|d| d > LONG_SILENCE)
            {
                need = need.min(2);
            }
        }
        let v = self.estimators[path_idx].view();
        let wait = if !v.srtt.is_zero() {
            answer_time(&v)
        } else {
            self.ctl
                .retell_delay(1, self.handshake_rtt())
                .max(Duration::from_millis(20))
        };
        (need, wait)
    }

    pub fn answer_time(&self) -> Duration {
        let mut w = Duration::ZERO;
        for p in self.path_set.open_ids() {
            let (_, wi) = self.question_terms(p as usize);
            w = w.max(wi);
        }
        w
    }

    /// Sends a keepalive with `FLAG_WANT` (`0x43`) on `path`.
    pub fn keepalive_on(&self, path: u8) -> Vec<u8> {
        self.seal_with(path, FrameCodec::build_keepalive(1), FLAG_WANT, true)
    }

    pub fn keepalive(&self) -> Vec<u8> {
        self.keepalive_on(self.path_set.pick())
    }

    /// Sends a `Keepalive | FLAG_WANT` question on every open path.
    pub fn ask(&self) -> Vec<Vec<u8>> {
        self.path_set
            .open_ids()
            .into_iter()
            .map(|p| self.keepalive_on(p))
            .collect()
    }

    /// Emits active failover follow-up questions (`FLAG_WANT`) and multipath standby probes.
    pub fn path_probes(&self) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let timed = self.timed.load(Ordering::Acquire);
        let mut ask = Vec::new();
        {
            let mut st = self.path_set.state.lock();
            let every = st.every;
            for i in 0..MAX_PATHS {
                if !st.send[i].open {
                    continue;
                }
                let dead = PathSet::dead_locked(&mut st.send[i], now);
                let asked = st.send[i].asked;
                let asked_at = st.send[i].asked_at;
                let wait = st.send[i].wait;
                let due_from = st.send[i].due_from;
                if dead {
                    if timed
                        && asked_at.is_none_or(|t| {
                            now.saturating_duration_since(t)
                                >= PathSet::PROBE_DEAD.saturating_sub(PathSet::PROBE_SLACK)
                        })
                    {
                        ask.push(i as u8);
                    }
                } else if asked > 0 {
                    if asked_at.is_some_and(|t| now.saturating_duration_since(t) >= wait) {
                        ask.push(i as u8);
                    }
                } else if timed {
                    if let Some(df) = due_from {
                        let elapsed = now.saturating_duration_since(df);
                        if let Some(late) = elapsed.checked_sub(every) {
                            if late >= Duration::from_millis(20) {
                                drop(st);
                                let (_, w) = self.question_terms(i);
                                if late >= w {
                                    ask.push(i as u8);
                                }
                                st = self.path_set.state.lock();
                            }
                        }
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(ask.len());
        for &p in &ask {
            out.push(self.keepalive_on(p));
        }

        if !self.path_set.is_multipath() {
            return out;
        }
        let due = self.path_set.due_standby_probes(&self.estimators, &ask, now);
        for p in due {
            // Standby keepalive does NOT set FLAG_WANT (peer reports at its declared ReportEvery).
            out.push(self.seal_on(p, FrameCodec::build_keepalive(1)));
        }
        out
    }

    pub fn has_received(&self) -> bool {
        self.recv.lock().paths.iter().any(|p| p.pkts > 0)
    }

    pub fn min_rtt_s(&self) -> f64 {
        let mut m = 0.0;
        for id in self.path_set.active_ids() {
            let r = self.estimators[id as usize].min_rtt_s();
            if r > 0.0 && (m == 0.0 || r < m) {
                m = r;
            }
        }
        m
    }

    pub fn last_rtt_s(&self) -> f64 {
        self.path_set
            .active_ids()
            .first()
            .map(|&id| self.estimators[id as usize].last_rtt_s())
            .unwrap_or(0.0)
    }

    pub fn btl_bw_bps(&self) -> f64 {
        self.path_set
            .active_ids()
            .into_iter()
            .map(|id| self.estimators[id as usize].btl_bw_bps())
            .sum()
    }

    fn slowest_rtt_s(&self) -> f64 {
        self.path_set
            .active_ids()
            .into_iter()
            .map(|id| self.estimators[id as usize].min_rtt_s())
            .fold(0.0, f64::max)
    }

    pub fn inbound_loss(&self) -> f64 {
        self.decode.lock().dec.as_ref().map_or(0.0, |d| d.loss())
    }

    pub fn inbound_loss_sample(&self) -> (f64, usize) {
        self.decode
            .lock()
            .dec
            .as_ref()
            .map_or((0.0, 0), |d| d.loss_sample())
    }

    pub fn peer_generation_size(&self) -> f64 {
        self.decode
            .lock()
            .dec
            .as_ref()
            .map_or(0.0, |d| d.source_k())
    }

    pub fn delivery_stats(&self) -> (u64, u64) {
        let c = self.counters.lock();
        (c.n_delivered, c.n_recovered)
    }

    pub fn repair_stats(&self) -> (u64, u64, u64, usize, u64) {
        let st = self.send.lock();
        (
            st.n_gens_sealed,
            st.n_sources_sealed,
            st.n_repairs_made,
            st.redundancy,
            st.n_answered,
        )
    }

    pub fn nack_count(&self) -> u64 {
        self.counters.lock().n_nacks
    }

    pub fn paths_snapshot(&self) -> Vec<PathStat> {
        let recv_counts: Vec<u64> = self.recv.lock().paths.iter().map(|p| p.pkts).collect();
        self.path_set
            .snapshot(&self.estimators, &recv_counts, Instant::now())
    }

    /// PR #98 single-allocation fast path for unfragmented short data frames when `!fec_on`:
    /// builds `[wire_hdr][DataShort_hdr][app]` in one `Vec<u8>` and encrypts in place when no
    /// piggybacked control fields are queued.
    fn seal_data_short_fast(&self, path: u8, app: &[u8], seq: u32) -> Vec<u8> {
        let timed = self.timed.load(Ordering::Acquire);
        let needs_fields = !self.pq_pending()
            && ((self.ctl.owed.load(Ordering::Acquire) & (1u32 << path)) != 0
                || self.ctl.due.load(Ordering::Acquire) != 0);
        if needs_fields {
            return self.seal_as(path, FrameCodec::build_data_short(app, seq), 0, true, false);
        }
        let head = self.session.header_size();
        let mut wire = Vec::with_capacity(head + FrameCodec::DATA_SHORT_HDR + app.len() + 16);
        wire.resize(head, 0);
        wire.push(FrameType::DataShort as u8);
        wire.push((seq >> 16) as u8);
        wire.push((seq >> 8) as u8);
        wire.push(seq as u8);
        wire.extend_from_slice(app);
        let ctr = self.session.seal_in_place_with_ctr(path, &mut wire);
        let now = if timed || self.along_active() {
            Some(Instant::now())
        } else {
            None
        };
        if let Some(ref mut a) = *self.along.lock() {
            let num = TsubasaPacketHeader::parse(ctr).number;
            a.fates.sent(path, num, now.unwrap_or_else(Instant::now));
        }
        if timed {
            let at = now.unwrap_or_else(Instant::now);
            self.estimators[path as usize].on_send_kind(ctr, wire.len(), at, PacketKind::Unsaid);
            self.path_set.note_send(path, wire.len(), at);
        }
        wire
    }

    // MARK: - Data & FEC Encode/Flush (NEVER emits v1 0x0C FECDATAR)

    pub fn encode(&self, app: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        if app.len() > 0xFFFF {
            return Err(FrameError::OutOfBounds);
        }
        if self.pq_pending() {
            return Err(FrameError::NotReady);
        }
        if self.path_set.is_watched() {
            self.path_set.note_data_activity(Instant::now());
        }
        let ps = *self.params.lock();
        let (data_hdr_short, src_hdr, _) = self.heads();
        let (chunks, short) =
            planned(ps.params, data_hdr_short, app.len()).map_err(|_| FrameError::OutOfBounds)?;

        let (seq, msg_id) = {
            let mut st = self.send.lock();
            let s = st.send_seq;
            st.send_seq = st.send_seq.wrapping_add(1);
            let m = if chunks.len() > 1 || (chunks.len() == 1 && chunks[0].is_frag) {
                let cur = st.next_msg_id;
                st.next_msg_id = st.next_msg_id.wrapping_add(1);
                cur
            } else {
                0
            };
            (s, m)
        };

        // PR #98 (`link/link.go:727`): single-alloc in-place fast path when `!fec_on` and short unfragmented data.
        if !ps.fec_on && short && chunks.len() == 1 && !chunks[0].is_frag {
            let path = self.path_set.pick();
            return Ok(vec![self.seal_data_short_fast(path, app, seq)]);
        }

        let mut inners = Vec::with_capacity(chunks.len());
        if chunks.len() == 1 && !chunks[0].is_frag {
            if short {
                inners.push(FrameCodec::build_data_short(app, seq));
            } else {
                inners.push(FrameCodec::build_data(app, seq, chunks[0].pad_to)?);
            }
        } else {
            let total = app.len() as u16;
            for c in chunks {
                let slice = &app[c.offset..c.offset + c.length];
                inners.push(FrameCodec::build_frag(
                    msg_id,
                    seq,
                    c.offset as u16,
                    total,
                    slice,
                    c.pad_to,
                )?);
            }
        }

        if !ps.fec_on {
            return Ok(inners.into_iter().map(|f| self.seal(f)).collect());
        }

        // `CapAlong` interleaved streaming UDP FEC path (`link/along.go`).
        if self.along_active() {
            return Ok(self.encode_along(inners, ps));
        }

        let (peer_rest, peer_wide) = {
            let ct = self.counters.lock();
            (ct.peer_rest, ct.peer_wide)
        };

        let mut use_fec = true;
        let mut gen_limit = 0usize;
        {
            let mut st = self.send.lock();
            st.since_flush += inners.len();
            if peer_wide {
                if st.per_flush >= Self::BUSY_AT {
                    gen_limit = Self::WIDE_GEN.max(st.max_gen);
                } else if peer_rest {
                    use_fec = st.enc.as_ref().is_some_and(|e| e.pending() > 0);
                }
            }
        }
        if !use_fec {
            return Ok(inners.into_iter().map(|f| self.seal(f)).collect());
        }

        let plains = {
            let mut st = self.send.lock();
            let limit = if gen_limit == 0 { st.max_gen } else { gen_limit };
            let mut out = Vec::with_capacity(inners.len() + 1);
            for f in inners {
                let Some(enc) = st.enc.as_mut() else {
                    out.push(f);
                    continue;
                };
                let (gen, idx) = enc.add_source(f.clone());
                if src_hdr == FrameCodec::FEC_DATA_SHORT_HDR && idx <= 255 {
                    out.push(FrameCodec::build_fec_data_short(gen, idx as u8, &f));
                } else {
                    out.push(FrameCodec::build_fec_data(gen, idx as u16, &f));
                }
                let pending = st.enc.as_ref().map_or(0, |e| e.pending());
                if pending >= limit {
                    let items = Self::close_gen_locked(&mut st);
                    for it in items {
                        out.push(self.build_repair_plain(&it, ps));
                    }
                }
            }
            out
        };
        Ok(plains.into_iter().map(|p| self.seal(p)).collect())
    }

    fn encode_along(&self, inners: Vec<Vec<u8>>, ps: ParamsState) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let active = self.path_set.active_ids();
        let mut ask_reports = false;
        let plains = {
            let mut ag = self.along.lock();
            let Some(a) = ag.as_mut() else {
                return inners.into_iter().map(|f| self.seal(f)).collect();
            };
            if !a.reports_asked {
                a.reports_asked = true;
                ask_reports = true;
            }
            let w = a.fates.weather(&active, now);
            let mut out = Vec::with_capacity(inners.len() * 2);
            for inner in inners {
                if let Some(prev) = a.last_send {
                    let gap = now.saturating_duration_since(prev).min(fates::FATES_GAP_MAX);
                    if a.send_gap.is_zero() {
                        a.send_gap = gap;
                    } else if gap >= a.send_gap {
                        a.send_gap += (gap - a.send_gap) / 8;
                    } else {
                        a.send_gap -= (a.send_gap - gap) / 8;
                    }
                }
                a.last_send = Some(now);
                let n = a.sent.add(&inner, now);
                a.n_sources = a.n_sources.wrapping_add(1);
                a.harq_tokens = (a.harq_tokens + 0.5).min(Self::HARQ_BURST);
                out.push(FrameCodec::build_source(n as u32, &inner));

                a.size_along(w, now);
                a.credit += a.share;
                let k_win = a
                    .sent
                    .since(now.checked_sub(Self::ALONG_WINDOW).unwrap_or(now))
                    .max(1);
                let mut emitted = 0usize;
                while a.credit >= 1.0 && emitted < Self::ALONG_AT_ONCE {
                    a.credit -= 1.0;
                    if let Some(plain) = self.try_build_along_repair(a, n, k_win, ps, now) {
                        out.push(plain);
                        a.n_repairs = a.n_repairs.wrapping_add(1);
                        emitted += 1;
                    } else {
                        break;
                    }
                }
                a.open = true;
                a.flush_due = Some(now + a.wait_duration());
                a.later_due = None;
            }
            out
        };
        if ask_reports {
            self.want_reports(Self::ALONG_REPORTS);
        }
        plains.into_iter().map(|p| self.seal(p)).collect()
    }

    /// Builds a `CapAlong` `TypeRepair` frame, enforcing PR #80/#81 MTU ceiling (`arrives` =
    /// `ps.base_max_wire`): if the coded repair would exceed `base_max_wire`, calls
    /// `a.sent.pass(last)` and returns `None`. Also records burst-end repair timestamp ONLY when
    /// `last == next - 1` (PR #79).
    fn try_build_along_repair(
        &self,
        a: &mut AlongState,
        last: u64,
        k: usize,
        ps: ParamsState,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let (how, coded) = a.sent.repair(last, k, a.share, a.reads)?;
        let repair_wire = self.around(ps) + FrameCodec::REPAIR_HDR + coded.len();
        if repair_wire > ps.base_max_wire {
            a.sent.pass(last);
            return None;
        }
        if a.sent.next_num() > 0 && last == a.sent.next_num() - 1 {
            a.burst_repairs.push(now);
            if a.burst_repairs.len() > 64 {
                let drop_n = a.burst_repairs.len() - 32;
                a.burst_repairs.drain(0..drop_n);
            }
        }
        Some(self.build_along_repair_plain(last as u16, how, &coded, ps))
    }

    /// Exposes recorded burst-end repair timestamps (PR #79) for diagnostics and testing.
    #[cfg(test)]
    pub fn along_burst_repair_count(&self) -> usize {
        self.along
            .lock()
            .as_ref()
            .map_or(0, |a| a.burst_repairs.len())
    }

    /// Exposes `AlongSent::first()` for diagnostics and testing (PR #80/#81).
    #[cfg(test)]
    pub fn along_sent_first(&self) -> u64 {
        self.along.lock().as_ref().map_or(0, |a| a.sent.first())
    }

    fn build_along_repair_plain(
        &self,
        last: u16,
        how: u16,
        coded: &[u8],
        ps: ParamsState,
    ) -> Vec<u8> {
        let rp = SizingParams::new(
            self.around(ps),
            FrameCodec::REPAIR_HDR,
            FrameCodec::REPAIR_HDR,
            ps.base_max_wire,
            ps.params.win,
            SizingPolicy::PadUp,
        );
        let pad_to = match rp.plan(coded.len()) {
            Ok(plan) if plan.len() == 1 => plan[0].pad_to,
            _ => FrameCodec::REPAIR_HDR + coded.len(),
        };
        FrameCodec::build_repair(last, how, coded, pad_to)
    }

    /// Runs `CapAlong` run-end tail flush (`2ms`..`8ms`), `25ms` burst repair, and `400ms` idle forget.
    pub fn flush_along(&self) -> Vec<Vec<u8>> {
        self.flush_along_at(Instant::now())
    }

    /// Deterministic clock variant of `flush_along` (also used by unit tests).
    pub fn flush_along_at(&self, now: Instant) -> Vec<Vec<u8>> {
        let ps = *self.params.lock();
        let active = self.path_set.active_ids();
        let plains = {
            let mut ag = self.along.lock();
            let Some(a) = ag.as_mut() else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let w = a.fates.weather(&active, now);

            // 1. Run-end geometric tail flush (`a.open` at `flush_due`).
            if a.open && a.flush_due.is_some_and(|due| now >= due) {
                a.open = false;
                a.flush_due = None;
                let last_n = a.sent.next_num().saturating_sub(1);
                let max_k = a
                    .sent
                    .since(now.checked_sub(Self::ALONG_SOON).unwrap_or(now))
                    .max(1);
                if w.loss > 0.0 && a.sent.next_num() > 0 {
                    let mut j = 1usize;
                    let mut total_emitted = 0usize;
                    while j <= max_k && total_emitted < Self::ALONG_AT_ONCE {
                        let miss = (0.002 * (j as f64)).min(0.01);
                        let need = fec_enough(w.loss, w.clump.max(1.0), j, miss);
                        let extra = need.saturating_sub(total_emitted);
                        for _ in 0..extra {
                            if total_emitted >= Self::ALONG_AT_ONCE {
                                break;
                            }
                            if let Some(plain) = self.try_build_along_repair(a, last_n, j, ps, now)
                            {
                                out.push(plain);
                                a.n_repairs = a.n_repairs.wrapping_add(1);
                                total_emitted += 1;
                            } else {
                                break;
                            }
                        }
                        j = j.saturating_mul(2);
                    }
                    if total_emitted > 0
                        && last_n + 1 == a.sent.next_num()
                        && fec_enough(w.loss, w.clump.max(1.0), 1, 0.002) > 0
                    {
                        let base = a.last_send.unwrap_or(now);
                        a.later_due = Some(base + Self::ALONG_LATER);
                    }
                }
            }

            // 2. Delayed 25ms burst repair (`alongLater`, covers 20ms blackout bursts).
            if a.later_due.is_some_and(|due| now >= due) {
                a.later_due = None;
                if a.sent.next_num() > 0 && w.loss > 0.0 {
                    let last_n = a.sent.next_num().saturating_sub(1);
                    let k = a
                        .sent
                        .since(now.checked_sub(Self::ALONG_WINDOW).unwrap_or(now))
                        .max(1);
                    if let Some(plain) = self.try_build_along_repair(a, last_n, k, ps, now) {
                        out.push(plain);
                        a.n_repairs = a.n_repairs.wrapping_add(1);
                    }
                }
            }

            // 3. Reclaim ring after 400ms idle & settle aged missing sources.
            if a.last_send
                .is_some_and(|t| now.saturating_duration_since(t) >= Self::ALONG_KEEP)
            {
                a.sent.forget();
            }
            if let Some(cutoff) = now.checked_sub(Self::ALONG_KEEP) {
                a.came.give_up(cutoff);
            }
            out
        };
        plains.into_iter().map(|p| self.seal(p)).collect()
    }

    pub fn flush(&self) -> Vec<Vec<u8>> {
        if self.along_active() {
            return self.flush_along();
        }
        let ps = *self.params.lock();
        if !ps.fec_on {
            return Vec::new();
        }
        let plains = {
            let mut st = self.send.lock();
            st.per_flush += ((st.since_flush as f64) - st.per_flush) / 4.0;
            st.since_flush = 0;
            if st.enc.is_none() {
                return Vec::new();
            }
            if st.harq_on {
                if let Some(enc) = st.enc.as_mut() {
                    enc.expire();
                }
            }
            let mut out = Vec::new();
            if st.enc.as_ref().is_some_and(|e| e.pending() > 0) {
                let items = Self::close_gen_locked(&mut st);
                for it in items {
                    out.push(self.build_repair_plain(&it, ps));
                }
            }
            out
        };
        plains.into_iter().map(|p| self.seal(p)).collect()
    }

    pub fn encode_fec_cfg(&self, redundancy: usize, loss_ppm: usize) -> Option<Vec<u8>> {
        if !self.ask_fec(redundancy, loss_ppm, 0) {
            return None;
        }
        self.tell_on(self.path_set.pick())
    }

    pub fn encode_fec_wide(&self, redundancy: usize, loss_ppm: usize) -> Option<Vec<u8>> {
        if !self.ask_fec(redundancy, loss_ppm, FrameCodec::FEC_CFG_WIDE) {
            return None;
        }
        self.tell_on(self.path_set.pick())
    }

    pub fn encode_fec_rest(&self, redundancy: usize) -> Option<Vec<u8>> {
        if !self.ask_fec(redundancy, 0, FrameCodec::FEC_CFG_REST) {
            return None;
        }
        self.tell_on(self.path_set.pick())
    }

    pub fn encode_fec_keep(&self, least: usize, wide: bool) -> Option<Vec<u8>> {
        let mut flags = FrameCodec::FEC_CFG_KEEP;
        if wide {
            flags |= FrameCodec::FEC_CFG_WIDE;
        }
        if !self.ask_fec(least, 0, flags) {
            return None;
        }
        self.tell_on(self.path_set.pick())
    }

    pub fn encode_shape_cfg(&self, win: DropWindow, max_wire: usize) -> Option<Vec<u8>> {
        if !self.ask_shape(win, max_wire) {
            return None;
        }
        self.tell_on(self.path_set.pick())
    }

    pub fn encode_ports_ask(&self, carry: usize) -> Option<Vec<u8>> {
        if !self.say_carry(carry) {
            return None;
        }
        self.tell_on(self.path_set.pick())
    }

    pub fn encode_probe_req(
        &self,
        gen: u32,
        specs: &[ProbeSpec],
    ) -> Result<Vec<u8>, FrameError> {
        let plain = FrameCodec::build_probe_req(gen, specs, 0)?;
        Ok(self.seal(plain))
    }

    pub fn encode_probe(&self, gen: u32, target_wire: usize) -> Option<Vec<u8>> {
        let tw = target_wire.min(0xFFFF);
        let ps = *self.params.lock();
        let ovh = self.around(ps);
        if tw < ovh {
            return None;
        }
        let path = self.path_set.pick();
        let wire = self.seal_with(
            path,
            FrameCodec::build_probe(gen, tw as u16, tw - ovh),
            0,
            false,
        );
        if let Some(ref mut ag) = *self.along.lock() {
            ag.fates.pass(path);
        }
        Some(wire)
    }

    /// Emits a `Cap312` `PROBE` with round `0` signaling the peer to re-calibrate its drop window.
    pub fn encode_probe_recalibrate(&self, vanished_size: usize) -> Option<Vec<u8>> {
        if !self.session.has_capability(CAP_312) {
            return None;
        }
        let ps = *self.params.lock();
        let target = vanished_size.clamp(self.around(ps), ps.base_max_wire.min(0xFFFF));
        self.encode_probe(0, target)
    }

    /// Returns (and clears) the approximate wire length that passively vanished (`Lengths`), or `0`.
    pub fn take_vanished(&self) -> usize {
        self.vanished.swap(0, Ordering::AcqRel)
    }

    pub fn answer_nack(&self, entries: &[NackEntry]) -> Vec<Vec<u8>> {
        let ps = *self.params.lock();
        if self.along_active() {
            let active = self.path_set.active_ids();
            let now = Instant::now();
            let plains = {
                let mut ag = self.along.lock();
                let Some(a) = ag.as_mut() else {
                    return Vec::new();
                };
                let w = a.fates.weather(&active, now);
                let mut out = Vec::new();
                for e in entries {
                    let lot = (e.gen >> 16) as u16;
                    if a.has_answered_lot && (lot.wrapping_sub(a.answered_lot) as i16) <= 0 {
                        continue;
                    }
                    let last16 = (e.gen & 0xFFFF) as u16;
                    let Some(last) = a.sent.near_last16(last16) else {
                        continue;
                    };
                    let span = (e.have as usize).clamp(1, Self::ALONG_LONG);
                    let missing = (e.try_num as usize).clamp(1, Self::ALONG_LOT);
                    let extra = fec_enough(w.lone(), 1.0, missing, 0.05);
                    let want = (missing + extra).min(a.harq_tokens.max(0.0) as usize);
                    if want == 0 {
                        break;
                    }
                    a.answered_lot = lot;
                    a.has_answered_lot = true;
                    for _ in 0..want {
                        if let Some(plain) = self.try_build_along_repair(a, last, span, ps, now) {
                            out.push(plain);
                            a.harq_tokens -= 1.0;
                            a.n_answered = a.n_answered.wrapping_add(1);
                            a.n_repairs = a.n_repairs.wrapping_add(1);
                        } else {
                            break;
                        }
                    }
                }
                out
            };
            return plains.into_iter().map(|p| self.seal(p)).collect();
        }
        let plains = {
            let mut st = self.send.lock();
            if !st.harq_on || st.enc.is_none() {
                return Vec::new();
            }
            let spare = if st.egress_ppm >= Self::HARQ_SPARE_PPM { 1 } else { 0 };
            let mut out = Vec::new();
            for e in entries {
                if (e.try_num as usize) < *st.answered.get(&e.gen).unwrap_or(&0) {
                    continue;
                }
                let Some(k) = st.enc.as_ref().and_then(|enc| enc.kept_source_count(e.gen)) else {
                    continue;
                };
                let mut n = k.saturating_sub(e.have as usize) + spare;
                if e.try_num > 0 {
                    n += 1;
                }
                if n < 1 {
                    n = 1;
                }
                let budget = st.harq_tokens.max(0.0) as usize;
                n = n.min(budget);
                if n == 0 {
                    break;
                }
                let Some(enc) = st.enc.as_mut() else {
                    continue;
                };
                let (metas, coded) = enc.more_repairs(e.gen, n);
                if metas.is_empty() {
                    continue;
                }
                st.answered.insert(e.gen, (e.try_num as usize) + 1);
                st.harq_tokens -= metas.len() as f64;
                st.n_answered = st.n_answered.wrapping_add(metas.len() as u64);
                for (m, c) in metas.into_iter().zip(coded.into_iter()) {
                    let it = RepairItem {
                        gen: m.gen,
                        k: m.k,
                        e: m.e,
                        seed: m.seed,
                        r: m.r,
                        coded: c,
                    };
                    out.push(self.build_repair_plain(&it, ps));
                }
            }
            if st.answered.len() > Self::HARQ_KEEP_GENS {
                if let Some(enc) = st.enc.as_ref() {
                    let keep_keys: HashSet<u32> = st
                        .answered
                        .keys()
                        .copied()
                        .filter(|&g| enc.kept_source_count(g).is_some())
                        .collect();
                    st.answered.retain(|k, _| keep_keys.contains(k));
                } else {
                    st.answered.clear();
                }
            }
            out
        };
        plains.into_iter().map(|p| self.seal(p)).collect()
    }

    pub fn nack_scan(&self) -> Vec<Vec<u8>> {
        if self.along_active() {
            let now = Instant::now();
            let slowest_rtt = Duration::from_secs_f64(self.slowest_rtt_s().max(0.020));
            let entries: Vec<NackEntry> = {
                let mut ag = self.along.lock();
                let Some(a) = ag.as_mut() else {
                    return Vec::new();
                };
                if let Some(cutoff) = now.checked_sub(Self::ALONG_KEEP) {
                    a.came.give_up(cutoff);
                }
                if a.last_nack_at
                    .is_some_and(|t| now.saturating_duration_since(t) < Self::ALONG_ASKS)
                {
                    return Vec::new();
                }
                if a.round_at.is_some_and(|t| {
                    now.saturating_duration_since(t)
                        > slowest_rtt + Duration::from_millis(24)
                }) {
                    a.asked_to = 0;
                    a.round_at = None;
                }
                let wait = Self::ALONG_ASKS.max(a.came.late_wait());
                let max_ask = Self::ALONG_LOT.max(a.symbols_since_ask);
                let mut new_lots = Vec::new();
                let mut total_missing = 0usize;
                let mut idx = 0usize;
                let lack: Vec<(u64, Instant)> =
                    a.came.lacking().iter().map(|l| (l.num, l.since)).collect();
                while idx < lack.len() && total_missing < max_ask {
                    let (n0, since0) = lack[idx];
                    if n0 <= a.asked_to {
                        idx += 1;
                        continue;
                    }
                    if now.saturating_duration_since(since0) < wait {
                        break;
                    }
                    let first = n0;
                    let mut last = n0;
                    let mut count = 1usize;
                    idx += 1;
                    while idx < lack.len()
                        && count < Self::ALONG_LOT
                        && total_missing + count < max_ask
                    {
                        let (ni, si) = lack[idx];
                        if now.saturating_duration_since(si) < wait {
                            break;
                        }
                        if ni - first >= (Self::ALONG_LONG as u64) {
                            break;
                        }
                        last = ni;
                        count += 1;
                        idx += 1;
                    }
                    a.lot_seq = a.lot_seq.wrapping_add(1);
                    if a.lot_seq == 0 {
                        a.lot_seq = 1;
                    }
                    let gen = ((a.lot_seq as u32) << 16) | ((last as u32) & 0xFFFF);
                    let have = (last - first + 1).min(Self::ALONG_LONG as u64) as u16;
                    new_lots.push(NackEntry {
                        gen,
                        have,
                        try_num: count as u8,
                    });
                    a.asked_to = last;
                    if a.round_at.is_none() {
                        a.round_at = Some(now);
                    }
                    total_missing += count;
                }
                // Send every lot twice: concatenate previous lots with new lots (`link/along.go:292`).
                let mut send_list = std::mem::take(&mut a.prev_lots);
                if !new_lots.is_empty() {
                    a.prev_lots = new_lots.clone();
                    send_list.extend(new_lots);
                }
                if send_list.is_empty() {
                    return Vec::new();
                }
                a.last_nack_at = Some(now);
                a.symbols_since_ask = 0;
                send_list
            };
            {
                let mut c = self.counters.lock();
                c.n_nacks = c.n_nacks.wrapping_add(entries.len() as u64);
            }
            let ps = *self.params.lock();
            let mut out = Vec::new();
            for chunk in entries.chunks(Self::NACK_PER_FRAME) {
                if let Some(s) = self.seal_nack(chunk, ps) {
                    out.push(s);
                }
            }
            return out;
        }
        let (harq_on, settle_s, tries) = {
            let st = self.send.lock();
            (st.harq_on, st.harq.settle.as_secs_f64(), st.harq.tries)
        };
        if !harq_on || !self.counters.lock().peer_harq {
            return Vec::new();
        }
        let now = Instant::now();
        let wait_s = Self::HARQ_MIN_WAIT.as_secs_f64().max(2.0 * self.slowest_rtt_s());

        let entries: Vec<NackEntry> = {
            let mut dst = self.decode.lock();
            let Some(dec) = dst.dec.as_mut() else {
                return Vec::new();
            };
            dec.expire();
            let short = dec.shortfalls(Self::NACK_SCAN_MAX);
            let (newest, _) = dec.newest_gen();
            let mut live = HashSet::with_capacity(short.len());
            let mut list = Vec::new();

            for s in short {
                live.insert(s.gen);
                if newest.wrapping_sub(s.gen) < 2 && (s.unseen || s.idle < settle_s) {
                    continue;
                }
                let st = dst.nacks.entry(s.gen).or_insert(NackState {
                    try_num: 0,
                    sent: 0,
                    last: now,
                });
                if st.sent == 1 && now.saturating_duration_since(st.last) < Self::HARQ_COPY_GAP {
                    continue;
                } else if st.sent >= 2
                    && now.saturating_duration_since(st.last).as_secs_f64() < wait_s
                {
                    continue;
                } else if st.sent >= 2 {
                    st.try_num += 1;
                    st.sent = 0;
                }
                if st.try_num >= tries {
                    continue;
                }
                list.push(NackEntry {
                    gen: s.gen,
                    have: s.have.min(0xFFFF) as u16,
                    try_num: st.try_num as u8,
                });
                st.sent += 1;
                st.last = now;
            }
            dst.nacks.retain(|g, _| live.contains(g));
            list
        };

        if entries.is_empty() {
            return Vec::new();
        }
        {
            let mut c = self.counters.lock();
            c.n_nacks = c.n_nacks.wrapping_add(entries.len() as u64);
        }
        let ps = *self.params.lock();
        let mut out = Vec::new();
        for chunk in entries.chunks(Self::NACK_PER_FRAME) {
            if let Some(s) = self.seal_nack(chunk, ps) {
                out.push(s);
            }
        }
        out
    }

    // MARK: - Decode (Wire v2 flags + trailing TLV fields)

    pub fn decode(&self, wire: &[u8]) -> Result<Vec<LinkEvent>, FrameError> {
        let (plain, pk) = self
            .session
            .open_packet(wire)
            .map_err(|_| FrameError::Truncated)?;
        let split_res = FrameCodec::split_fields(&plain);
        let (frame_res, fields, want) = match split_res {
            Ok((bare, body, flds, w)) => {
                let parsed = match FrameCodec::parse_body(bare, body) {
                    Ok(mut f) => self.expand(&mut f).map(|()| f),
                    // v313.33 / PROTOCOL.md: an unknown frame type from a newer release is ignored
                    // as a no-op while still processing any trailing TLV fields and FLAG_WANT.
                    Err(FrameError::UnknownType(_)) => Ok(ParsedFrame::new(FrameType::None)),
                    Err(e) => Err(e),
                };
                (parsed, flds, w)
            }
            Err(e) => (Err(e), &[][..], false),
        };

        if let Ok(ref f) = frame_res {
            if f.frame_type == FrameType::Stream {
                Self::record_token(&self.heard_tokens, f.token);
            }
        }

        if let Some(ref pq) = self.pq {
            let is_kem = frame_res
                .as_ref()
                .ok()
                .is_some_and(|f| f.frame_type == FrameType::Kem);
            if is_kem != !pk.upgraded {
                return Err(FrameError::FirstKeys);
            }
            if is_kem {
                let frame = frame_res?;
                let reply = self.pq_handle(pq, &frame);
                if !reply.is_empty() {
                    return Ok(vec![LinkEvent::Reply { datagrams: reply }]);
                }
                return Ok(Vec::new());
            }
            pq.confirm();
        }

        if wire.len() >= self.session.header_size() {
            let ctr = pk.counter();
            let now = Instant::now();
            *self.last_recv_wall.lock() = Some(SystemTime::now());
            let frame_type = frame_res.as_ref().ok().map(|f| f.frame_type);
            let is_traffic = matches!(
                frame_type,
                Some(
                    FrameType::Data
                        | FrameType::Frag
                        | FrameType::FecData
                        | FrameType::FecRepair
                        | FrameType::Source
                        | FrameType::Repair
                        | FrameType::Stream
                        | FrameType::Via
                )
            );
            let marks_coded = matches!(frame_type, Some(FrameType::Source | FrameType::Repair))
                || (frame_type == Some(FrameType::Probe)
                    && self.session.has_capability(CAP_PROBED));
            let multi = self.path_set.is_watched();
            let mut count_traffic_path = false;
            let mut ahead = 0u64;
            {
                let mut r = self.recv.lock();
                let p = &mut r.paths[pk.path as usize];
                let pk_num = TsubasaPacketHeader::parse(ctr).number;
                let had_any = p.pkts > 0;
                came_mark(&mut p.came, &mut p.high_num, had_any, pk_num);
                if marks_coded {
                    p.coded = true;
                }
                if p.pkts == 0 || ctr > p.high {
                    ahead = if p.pkts > 0 {
                        pk_num.saturating_sub(TsubasaPacketHeader::parse(p.high).number)
                    } else {
                        1
                    };
                    p.high = ctr;
                    p.high_at = now;
                }
                p.pkts = p.pkts.wrapping_add(1);
                p.bytes = p.bytes.wrapping_add(wire.len() as u64);

                let every = self.ctl.reports_every();
                // FrameType::None (0x00) NEVER triggers periodic reports (prevents idle echo loop).
                // v313.33 PROTOCOL.md §5.3: when `every < REPORT_EVERY` (250ms), defer until at
                // least `3200` wire bytes have arrived since the last report or `250ms` has elapsed.
                let periodic_due = !every.is_zero()
                    && frame_type.is_some_and(|ft| ft != FrameType::None)
                    && match p.told_at {
                        None => true,
                        Some(t) => worth_telling(
                            now.saturating_duration_since(t),
                            every,
                            p.bytes.saturating_sub(p.told_bytes),
                        ),
                    };
                if want || periodic_due {
                    self.ctl.owed.fetch_or(1u32 << pk.path, Ordering::AcqRel);
                }

                let high_num = TsubasaPacketHeader::parse(p.high).number;
                p.in_tally.add(high_num, p.pkts, now);

                if multi {
                    if is_traffic {
                        p.data_at = Some(now);
                    }
                    if p.data_at.is_some_and(|t| {
                        now.saturating_duration_since(t).as_secs_f64() < PathSet::BUSY_FOR_S
                    }) {
                        count_traffic_path = true;
                    }
                }
            }
            if count_traffic_path {
                let mut ct = self.counters.lock();
                ct.use_got = ct.use_got.wrapping_add(1);
                ct.use_of = ct.use_of.wrapping_add(ahead);
            }
            if self.path_set.path_heard(pk.path) {
                self.want_reports(REPORT_EVERY);
            }
            if is_traffic && multi {
                self.path_set.note_data_activity(now);
            }
        }

        let frame = frame_res?;
        let ftype = frame.frame_type;
        let mut evs = self.route(frame, pk.path);
        if !fields.is_empty() || want {
            let (more, fresh, repeat) =
                self.told(fields, pk.path, Instant::now(), ftype != FrameType::Stream);
            evs.extend(more);
            if want || fresh || (repeat && ftype == FrameType::None) {
                evs.push(LinkEvent::Answer { path: pk.path });
            }
        }
        Ok(evs)
    }

    fn told(
        &self,
        mut fields: &[u8],
        _path: u8,
        now: Instant,
        wake: bool,
    ) -> (Vec<LinkEvent>, bool, bool) {
        let mut evs = Vec::new();
        let mut fresh = false;
        let mut repeat = false;
        while !fields.is_empty() {
            let Ok(Some((tag, val, rest))) = FrameCodec::next_field(fields) else {
                break;
            };
            fields = rest;
            match tag {
                FIELD_REPORT => {
                    if let Ok(ack) = FrameCodec::parse_ack(val) {
                        self.reported(ack, now, wake);
                    }
                }
                FIELD_WANT_HOPS => {
                    let provider = self.ctl.inner.lock().hops_from.clone();
                    let hops = provider.map(|f| f()).unwrap_or_default();
                    self.ctl.set_hops_reply(&hops);
                    fresh = true;
                }
                FIELD_HOPS => {
                    self.ctl.hops_at_ns.store(0, Ordering::Release);
                    if let Ok(hops) = FrameCodec::parse_hops(val) {
                        evs.push(LinkEvent::Hops { hops });
                    }
                }
                FIELD_SEEN => {
                    self.ctl.on_seen(val, now);
                }
                FIELD_DECL_LO..=FIELD_DECL_HI if val.len() >= 2 => {
                    let ver = u16::from_be_bytes([val[0], val[1]]);
                    if self.ctl.on_peer_decl(tag, ver) {
                        fresh = true;
                        evs.extend(self.declared(tag, &val[2..]));
                    } else {
                        repeat = true;
                    }
                }
                _ => {}
            }
        }
        (evs, fresh, repeat)
    }

    fn declared(&self, tag: u8, v: &[u8]) -> Vec<LinkEvent> {
        match tag {
            FIELD_FEC => {
                if v.len() < 5 {
                    return Vec::new();
                }
                let redundancy = u16::from_be_bytes([v[0], v[1]]) as usize;
                let loss_q16 = u16::from_be_bytes([v[2], v[3]]);
                let flags = v[4];
                {
                    let mut ct = self.counters.lock();
                    ct.peer_harq = (flags & FrameCodec::FEC_CFG_HARQ) != 0;
                    ct.peer_rest = (flags & FrameCodec::FEC_CFG_REST) != 0;
                    ct.peer_wide =
                        (flags & (FrameCodec::FEC_CFG_REST | FrameCodec::FEC_CFG_WIDE)) != 0;
                }
                if (flags & FrameCodec::FEC_CFG_KEEP) != 0 {
                    let mut st = self.send.lock();
                    let least = redundancy.min(st.max_gen);
                    if st.redundancy < least {
                        st.redundancy = least;
                    }
                    return Vec::new();
                }
                vec![LinkEvent::FecCfg {
                    redundancy,
                    loss_ppm: Self::loss_q16_to_ppm(loss_q16),
                }]
            }
            FIELD_SHAPE => {
                if v.len() < 6 {
                    return Vec::new();
                }
                let lo = u16::from_be_bytes([v[0], v[1]]) as usize;
                let hi = u16::from_be_bytes([v[2], v[3]]) as usize;
                let max_wire = u16::from_be_bytes([v[4], v[5]]) as usize;
                vec![LinkEvent::ShapeCfg {
                    win: DropWindow::new(lo, hi),
                    max_wire,
                }]
            }
            FIELD_CARRY => {
                if v.is_empty() {
                    return Vec::new();
                }
                let raw = v[0];
                vec![LinkEvent::Carry {
                    carry: (raw & 0x3F) as usize,
                    alone: (raw & CARRY_ALONE) != 0,
                    few: (raw & CARRY_FEW) != 0,
                }]
            }
            FIELD_PORTS => {
                let mut ports = Vec::with_capacity((v.len() / 2).min(FrameCodec::MAX_PORTS));
                let mut i = 0usize;
                while i + 2 <= v.len() && ports.len() < FrameCodec::MAX_PORTS {
                    ports.push(u16::from_be_bytes([v[i], v[i + 1]]));
                    i += 2;
                }
                vec![LinkEvent::Ports { ports }]
            }
            FIELD_PLACE => vec![LinkEvent::Place {
                in_place_of: v.to_vec(),
            }],
            FIELD_EVERY => {
                if v.len() >= 4 {
                    let us = u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as u64;
                    self.ctl
                        .every_ns
                        .store(us.saturating_mul(1000), Ordering::Release);
                }
                Vec::new()
            }
            FIELD_ADDRS4 => {
                let mut addrs = Vec::with_capacity(v.len() / 5);
                let mut i = 0usize;
                while i + 5 <= v.len() {
                    let ip = Ipv4Addr::new(v[i], v[i + 1], v[i + 2], v[i + 3]);
                    let bits = v[i + 4];
                    if bits <= 32 {
                        addrs.push((IpAddr::V4(ip), bits));
                    }
                    i += 5;
                }
                vec![LinkEvent::Addrs { addrs, six: false }]
            }
            FIELD_ADDRS6 => {
                let mut addrs = Vec::with_capacity(v.len() / 17);
                let mut i = 0usize;
                while i + 17 <= v.len() {
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&v[i..i + 16]);
                    let bits = v[i + 16];
                    if bits <= 128 {
                        addrs.push((IpAddr::V6(Ipv6Addr::from(oct)), bits));
                    }
                    i += 17;
                }
                vec![LinkEvent::Addrs { addrs, six: true }]
            }
            FIELD_HAVE => {
                if v.len() < 12 {
                    return Vec::new();
                }
                let mut digest = [0u8; 8];
                digest.copy_from_slice(&v[0..8]);
                let half = u32::from_be_bytes([v[8], v[9], v[10], v[11]]);
                vec![LinkEvent::Have { digest, half }]
            }
            FIELD_FROM => {
                if v.is_empty() {
                    return Vec::new();
                }
                let alen = v[0] as usize;
                if alen == 4 && v.len() >= 7 {
                    let ip = IpAddr::V4(Ipv4Addr::new(v[1], v[2], v[3], v[4]));
                    let port = u16::from_be_bytes([v[5], v[6]]);
                    vec![LinkEvent::From {
                        addr: SocketAddr::new(ip, port),
                    }]
                } else if alen == 16 && v.len() >= 19 {
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&v[1..17]);
                    let ip = IpAddr::V6(Ipv6Addr::from(oct));
                    let port = u16::from_be_bytes([v[17], v[18]]);
                    vec![LinkEvent::From {
                        addr: SocketAddr::new(ip, port),
                    }]
                } else {
                    Vec::new()
                }
            }
            FIELD_CREDIT => {
                if let Ok(entries) = FrameCodec::parse_credit(v) {
                    self.on_field_credit(&entries);
                    vec![LinkEvent::Credit { entries }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn reported(&self, a: AckPayload, now: Instant, wake: bool) {
        if (a.path as usize) >= MAX_PATHS {
            return;
        }
        if !self.timed.load(Ordering::Acquire) {
            self.path_set.note_answered_untimed(a.path);
            return;
        }
        let est = &self.estimators[a.path as usize];
        if self.path_set.was_dead(a.path, now) {
            est.skip_outage();
        }
        let by = answer_time(&est.view());
        let sampled_before = est.rtt_samples();
        let num = TsubasaPacketHeader::parse(a.ctr).number;
        let sample = est.on_ack(
            AckReport {
                ctr: a.ctr,
                number: num,
                packets: a.packets,
                bytes: a.bytes,
                recv_at_micros: a.recv_at_micros,
                hold_micros: a.hold_micros,
            },
            now,
        );
        if sample.vanished > 0 {
            self.vanished.store(sample.vanished, Ordering::Release);
        }
        // Feed 16B Came bitmap into CapAlong weather estimator & CapProbed PMTU reach.
        if a.came != [0, 0] {
            if let Some(ref mut ag) = *self.along.lock() {
                ag.fates.report(a.path, num, a.came, sample.queue, now);
            }
        }
        if self.session.has_capability(CAP_PROBED) {
            if a.came != [0, 0] {
                let (est_loss, _) = est.loss();
                let fates_loss = self
                    .along
                    .lock()
                    .as_ref()
                    .map_or(0.0, |ag| ag.fates.weather(&[a.path], now).loss);
                let path_loss = est_loss.max(fates_loss);
                if let Some(fit) =
                    self.reach
                        .lock()
                        .answer_with_loss(a.path, num, a.came, path_loss, now)
                {
                    self.apply_reach_ceiling(fit);
                }
            }
            if sample.suspect > 0 || sample.drops > 0 {
                if let Some(fit) = self.reach.lock().trigger(a.path, now) {
                    self.apply_reach_ceiling(fit);
                }
            }
        } else if sample.drops > 0 {
            let obfs_ovh = self.params.lock().obfs_overhead;
            let cap = REACH_SURE.min(sample.drops.saturating_add(obfs_ovh).saturating_sub(1));
            self.apply_reach_ceiling(cap);
        }
        if est.rtt_samples() > sampled_before {
            self.path_set
                .note_lossless_rtt_sample(a.path, sampled_before, est.last_rtt(), by);
        }
        self.path_set.path_acked(a.path, &self.estimators, now);
        if wake {
            let cbs = self.on_report.lock().clone();
            for cb in cbs {
                cb();
            }
        }
    }

    fn expand(&self, f: &mut ParsedFrame) -> Result<(), FrameError> {
        if !f.short {
            return Ok(());
        }
        let dec_newest = if matches!(f.frame_type, FrameType::FecData | FrameType::FecRepair) {
            self.decode.lock().dec.as_ref().map(|d| d.newest_gen().0)
        } else {
            None
        };
        self.expand_with_newest(f, dec_newest)
    }

    fn expand_with_newest(
        &self,
        f: &mut ParsedFrame,
        dec_newest: Option<u32>,
    ) -> Result<(), FrameError> {
        if !f.short {
            return Ok(());
        }
        #[inline]
        fn near_u32(at: u32, last: u32, bits: u32) -> u32 {
            let shift = 32 - bits;
            let diff = ((last.wrapping_sub(at) << shift) as i32) >> shift;
            at.wrapping_add(diff as u32)
        }
        match f.frame_type {
            FrameType::Stream => {
                let Some(tok) = Self::ending_token(&self.said_tokens, f.token as u8) else {
                    return Err(FrameError::UnknownType(0x13));
                };
                f.token = tok;
            }
            FrameType::Data => {
                let at = self.peer_sent.load(Ordering::Acquire) as u32;
                f.seq = near_u32(at, f.seq, 24);
            }
            FrameType::FecData | FrameType::FecRepair => {
                if let Some(newest) = dec_newest {
                    f.fec_gen = near_u32(newest, f.fec_gen, 16);
                    f.fec_seed = FECEncoder::repair_seed(f.fec_gen, f.fec_idx as usize);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn came(&self, seq: u32) {
        let mut cur = self.peer_sent.load(Ordering::Acquire);
        loop {
            let delta = seq.wrapping_add(1).wrapping_sub(cur as u32) as i32;
            if delta <= 0 {
                return;
            }
            let next = cur.wrapping_add(delta as u64);
            match self.peer_sent.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(v) => cur = v,
            }
        }
    }

    fn route(&self, f: ParsedFrame, path: u8) -> Vec<LinkEvent> {
        match f.frame_type {
            FrameType::None => Vec::new(),
            FrameType::Data | FrameType::Frag => {
                let mut dst = self.decode.lock();
                let evs = Self::route_data(&f, &mut dst.reassembler);
                self.tally(&evs, false);
                evs
            }
            FrameType::ProbeReq => vec![LinkEvent::ProbeReq {
                gen: f.gen,
                specs: f.specs,
            }],
            FrameType::Probe => vec![LinkEvent::Probe {
                gen: f.gen,
                size: f.probe_size as usize,
            }],
            FrameType::Nack => vec![LinkEvent::Nack { entries: f.nacks }],
            FrameType::Keepalive => {
                if f.keep_over {
                    self.gone.store(true, Ordering::Release);
                    if f.keep_anew {
                        self.anew.store(true, Ordering::Release);
                    }
                }
                vec![LinkEvent::Keepalive {
                    moved_sid: f.moved_sid,
                    over: f.keep_over,
                    anew: f.keep_anew,
                }]
            }
            FrameType::Map => vec![LinkEvent::Map {
                messages: f.map_msgs,
            }],
            FrameType::Via => vec![LinkEvent::Via {
                node: f.via_node,
                how: f.via_how,
                datagram: f.data,
            }],
            FrameType::Source => {
                let now = Instant::now();
                let (first, recovered) = {
                    let mut ag = self.along.lock();
                    if let Some(a) = ag.as_mut() {
                        a.symbols_since_ask += 1;
                        let (first, _late, rec) = a.came.source(f.along_num, &f.data, now);
                        if !rec.is_empty() {
                            a.n_rebuilt = a.n_rebuilt.wrapping_add(rec.len() as u64);
                        }
                        (first, rec)
                    } else {
                        (true, Vec::new())
                    }
                };
                self.counters.lock().symbols_in += 1;
                let mut dst = self.decode.lock();
                let mut out = Vec::new();
                if first {
                    let evs = self.route_inner(&f.data, None, &mut dst.reassembler);
                    self.tally(&evs, false);
                    out.extend(evs);
                }
                if !recovered.is_empty() {
                    self.counters.lock().n_rebuilt += recovered.len() as u64;
                    for (_num, raw) in recovered {
                        let evs = self.route_inner(&raw, None, &mut dst.reassembler);
                        self.tally(&evs, true);
                        out.extend(evs);
                    }
                }
                out
            }
            FrameType::Repair => {
                let now = Instant::now();
                let recovered = {
                    let mut ag = self.along.lock();
                    if let Some(a) = ag.as_mut() {
                        a.symbols_since_ask += 1;
                        let rec = a.came.repair(f.along_last, f.along_how, &f.data, now);
                        if !rec.is_empty() {
                            a.n_rebuilt = a.n_rebuilt.wrapping_add(rec.len() as u64);
                        }
                        rec
                    } else {
                        Vec::new()
                    }
                };
                self.counters.lock().symbols_in += 1;
                if recovered.is_empty() {
                    return Vec::new();
                }
                self.counters.lock().n_rebuilt += recovered.len() as u64;
                let mut dst = self.decode.lock();
                let mut out = Vec::new();
                for (_num, raw) in recovered {
                    let evs = self.route_inner(&raw, None, &mut dst.reassembler);
                    self.tally(&evs, true);
                    out.extend(evs);
                }
                out
            }
            FrameType::FecData => {
                let mut dst = self.decode.lock();
                if dst.dec.is_none() {
                    let evs = self.route_inner(&f.data, None, &mut dst.reassembler);
                    self.tally(&evs, false);
                    return evs;
                }
                if (f.fec_idx as usize) >= MAX_GEN_K {
                    return Vec::new();
                }
                self.counters.lock().symbols_in += 1;
                let (syms, newest) = {
                    let dec = dst.dec.as_mut().unwrap();
                    let syms = dec.add_source(f.fec_gen, f.fec_idx as usize, &f.data);
                    let newest = Some(dec.newest_gen().0);
                    (syms, newest)
                };
                let mut out = Vec::new();
                let mut rebuilt_n = 0u64;
                for r in syms {
                    if r.reconstructed {
                        rebuilt_n += 1;
                    }
                    let evs = self.route_inner(&r.payload, newest, &mut dst.reassembler);
                    self.tally(&evs, r.reconstructed);
                    out.extend(evs);
                }
                if rebuilt_n > 0 {
                    self.counters.lock().n_rebuilt += rebuilt_n;
                }
                out
            }
            FrameType::FecRepair => {
                let mut dst = self.decode.lock();
                if dst.dec.is_none() || (f.fec_k as usize) > MAX_GEN_K {
                    return Vec::new();
                }
                self.counters.lock().symbols_in += 1;
                let meta = RepairMeta {
                    gen: f.fec_gen,
                    k: f.fec_k,
                    e: f.fec_e,
                    seed: f.fec_seed,
                    r: f.fec_idx as usize,
                    mixed: false,
                };
                let (syms, newest) = {
                    let dec = dst.dec.as_mut().unwrap();
                    let syms = dec.add_repair(meta, &f.data);
                    let newest = Some(dec.newest_gen().0);
                    (syms, newest)
                };
                let mut out = Vec::new();
                let mut rebuilt_n = 0u64;
                for r in syms {
                    if r.reconstructed {
                        rebuilt_n += 1;
                    }
                    let evs = self.route_inner(&r.payload, newest, &mut dst.reassembler);
                    self.tally(&evs, r.reconstructed);
                    out.extend(evs);
                }
                if rebuilt_n > 0 {
                    self.counters.lock().n_rebuilt += rebuilt_n;
                }
                out
            }
            FrameType::Stream => {
                // Auto-enable periodic reports on first TypeStream arrival (`link/link.go:1741`),
                // placed inside route() AFTER record_recv so the very first reply packet is not
                // inflated before REPORT_EVERY elapses unless stream calls report_now().
                let _ = self.ctl.every_ns.compare_exchange(
                    0,
                    REPORT_EVERY.as_nanos() as u64,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                vec![LinkEvent::Stream {
                    token: f.token,
                    data: f.data,
                    path,
                }]
            }
            FrameType::Kem
            | FrameType::StreamShort
            | FrameType::DataShort
            | FrameType::FecDataShort
            | FrameType::FecRepairShort => Vec::new(),
        }
    }

    fn route_data(f: &ParsedFrame, reassembler: &mut Reassembler) -> Vec<LinkEvent> {
        match f.frame_type {
            FrameType::Data => vec![LinkEvent::Data {
                payload: f.data.clone(),
                seq: f.seq,
                ordered: true,
            }],
            FrameType::Frag => {
                if let Some(msg) = reassembler.push(f) {
                    vec![LinkEvent::Data {
                        payload: msg,
                        seq: f.seq,
                        ordered: true,
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn route_inner(
        &self,
        inner: &[u8],
        dec_newest: Option<u32>,
        reassembler: &mut Reassembler,
    ) -> Vec<LinkEvent> {
        match FrameCodec::parse(inner) {
            Ok(mut f) => {
                if self.expand_with_newest(&mut f, dec_newest).is_err() {
                    return Vec::new();
                }
                Self::route_data(&f, reassembler)
            }
            Err(_) => Vec::new(),
        }
    }

    fn tally(&self, evs: &[LinkEvent], reconstructed: bool) {
        let mut del = 0u64;
        for e in evs {
            if let LinkEvent::Data { seq, .. } = *e {
                self.came(seq);
                del += 1;
            }
        }
        if del == 0 {
            return;
        }
        let mut ct = self.counters.lock();
        ct.n_delivered = ct.n_delivered.wrapping_add(del);
        if reconstructed {
            ct.n_recovered = ct.n_recovered.wrapping_add(del);
        }
    }

    fn close_gen_locked(st: &mut SendState) -> Vec<RepairItem> {
        let Some(enc) = st.enc.as_mut() else {
            return Vec::new();
        };
        let k = enc.pending();
        let (metas, coded) = enc.seal(st.redundancy);
        if st.harq_on {
            st.harq_tokens = Self::HARQ_BURST.min(st.harq_tokens + st.harq.share * (k as f64));
        }
        if metas.is_empty() {
            return Vec::new();
        }
        st.n_gens_sealed = st.n_gens_sealed.wrapping_add(1);
        st.n_sources_sealed = st.n_sources_sealed.wrapping_add(k as u64);
        st.n_repairs_made = st.n_repairs_made.wrapping_add(metas.len() as u64);
        metas
            .into_iter()
            .zip(coded.into_iter())
            .map(|(m, c)| RepairItem {
                gen: m.gen,
                k: m.k,
                e: m.e,
                seed: m.seed,
                r: m.r,
                coded: c,
            })
            .collect()
    }

    fn build_repair_plain(&self, it: &RepairItem, ps: ParamsState) -> Vec<u8> {
        let rp = SizingParams::new(
            self.around(ps),
            FrameCodec::FEC_REPAIR_HDR,
            FrameCodec::FEC_REPAIR_HDR,
            ps.base_max_wire,
            ps.params.win,
            SizingPolicy::PadUp,
        );
        let (_, _, rep_hdr) = self.heads();
        let hdr = if it.r <= 255 {
            rep_hdr
        } else {
            FrameCodec::FEC_REPAIR_HDR
        };
        if let Ok((plan, short)) = planned(rp, hdr, it.e as usize) {
            if short {
                return FrameCodec::build_fec_repair_short(it.gen, it.k, it.r as u8, &it.coded);
            }
            let pad_to = if plan.len() == 1 {
                plan[0].pad_to
            } else {
                FrameCodec::FEC_REPAIR_HDR + it.e as usize
            };
            return FrameCodec::build_fec_repair(it.gen, it.k, it.e, it.seed, &it.coded, pad_to);
        }
        FrameCodec::build_fec_repair(
            it.gen,
            it.k,
            it.e,
            it.seed,
            &it.coded,
            FrameCodec::FEC_REPAIR_HDR + it.e as usize,
        )
    }

    fn seal_nack(&self, entries: &[NackEntry], ps: ParamsState) -> Option<Vec<u8>> {
        let payload_len = FrameCodec::NACK_ENTRY_LEN * entries.len();
        let rp = SizingParams::new(
            self.around(ps),
            FrameCodec::NACK_HDR,
            FrameCodec::NACK_HDR,
            ps.base_max_wire,
            ps.params.win,
            SizingPolicy::PadUp,
        );
        let mut pad_to = FrameCodec::NACK_HDR + payload_len;
        if let Ok(plan) = rp.plan(payload_len) {
            if plan.len() == 1 {
                pad_to = plan[0].pad_to;
            }
        }
        let pl = FrameCodec::build_nack(entries, pad_to).ok()?;
        Some(self.seal(pl))
    }

    fn loss_ppm_to_q16(ppm: usize) -> u16 {
        if ppm == 0 {
            return 0;
        }
        if ppm >= 1_000_000 {
            return 0xFFFF;
        }
        (((ppm as u64) * 0xFFFF + 500_000) / 1_000_000) as u16
    }

    fn loss_q16_to_ppm(q: u16) -> usize {
        (((q as u64) * 1_000_000 + 0x7FFF) / 0xFFFF) as usize
    }

    pub fn adapt_redundancy(
        &self,
        fec_gen: usize,
        fec_min: usize,
        fec_max: usize,
        fec_target: f64,
    ) -> (usize, f64, usize, usize) {
        let (loss, symbols) = self.inbound_loss_sample();
        let peer_k = (self.peer_generation_size() + 0.5) as usize;
        let k = if peer_k >= 1 {
            peer_k.min(MAX_GEN_K)
        } else {
            fec_gen
        };
        let r = if symbols < 8 {
            fec_min
        } else if symbols < 32 {
            FECMath::repairs_for(loss, k, fec_target, fec_min, fec_max.min(2))
        } else {
            let p = FECMath::wilson_upper(loss, symbols, 1.645);
            FECMath::repairs_for(p, k, fec_target, fec_min, fec_max)
        };
        (r, loss, symbols, k)
    }
}

// MARK: - SizeWindowCalibrator (async cooperative tokio task)

struct CalibState {
    stopped: bool,
    gen: u32,
    pending: HashMap<u32, HashMap<usize, usize>>,
}

pub struct SizeWindowCalibrator {
    sizes: Vec<usize>,
    max_wire: usize,
    round_timeout: Duration,
    state: Arc<Mutex<CalibState>>,
    stop_notify: Arc<tokio::sync::Notify>,
    wake_notify: Arc<tokio::sync::Notify>,
}

impl SizeWindowCalibrator {
    const REPEAT_COUNT: u8 = 3;
    const ROUND_TIMEOUT: Duration = Duration::from_millis(600);
    const INITIAL_DELAY: Duration = Duration::from_millis(300);
    const INTERVAL: Duration = Duration::from_secs(300);
    const RETRY_AFTER: Duration = Duration::from_secs(15);
    const ASK_ATTEMPTS: usize = 8;
    const ASK_ROUNDS: usize = 24;
    const DROP_DOUBT: f64 = 1e-6;
    const MAX_ASK: usize = 16;
    const MIN_WIRE: usize = 48;

    pub fn new(max_wire: usize) -> Self {
        let ceiling = max_wire.clamp(Self::MIN_WIRE, 0xFFFF);
        let raw = [64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1360];
        let mut seen = HashSet::new();
        let mut sizes = Vec::new();
        for s in raw {
            let c = s.clamp(Self::MIN_WIRE, ceiling);
            if seen.insert(c) {
                sizes.push(c);
            }
        }
        sizes.sort();
        if sizes.is_empty() {
            sizes.push(Self::MIN_WIRE);
        }
        Self {
            sizes,
            max_wire: ceiling,
            round_timeout: Self::ROUND_TIMEOUT,
            state: Arc::new(Mutex::new(CalibState {
                stopped: false,
                gen: 0,
                pending: HashMap::new(),
            })),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            wake_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Triggers an immediate recalibration round (e.g. on `Cap312` `PROBE` round 0 or passive `Lengths` drop).
    pub fn recalibrate_now(&self) {
        self.wake_notify.notify_one();
    }

    pub fn on_probe(&self, gen: u32, size: usize) {
        let mut st = self.state.lock();
        if st.stopped {
            return;
        }
        if let Some(m) = st.pending.get_mut(&gen) {
            *m.entry(size).or_insert(0) += 1;
        }
    }

    pub fn stop(&self) {
        let mut st = self.state.lock();
        st.stopped = true;
        st.pending.clear();
        self.stop_notify.notify_waiters();
    }

    pub fn spawn(
        self: Arc<Self>,
        rt: &tokio::runtime::Handle,
        send_req: Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
        on_result: Arc<dyn Fn(DropWindow, usize) + Send + Sync>,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) {
        rt.spawn(async move {
            if !self.sleep_or_stop(jittered_duration(Self::INITIAL_DELAY)).await {
                return;
            }
            let mut retry = Self::RETRY_AFTER;
            while !self.state.lock().stopped {
                let mut wait = Self::INTERVAL;
                if let Some(win) = self.calibrate_once(&send_req, &log).await {
                    retry = Self::RETRY_AFTER;
                    on_result(win, self.max_wire);
                } else {
                    if self.state.lock().stopped {
                        return;
                    }
                    wait = retry.min(wait);
                    retry = (retry * 2).min(Self::INTERVAL);
                }
                if !self.wait_between_rounds(jittered_duration(wait)).await {
                    return;
                }
            }
        });
    }

    async fn wait_between_rounds(&self, d: Duration) -> bool {
        if self.state.lock().stopped {
            return false;
        }
        if d.is_zero() {
            return true;
        }
        tokio::select! {
            _ = tokio::time::sleep(d) => !self.state.lock().stopped,
            _ = self.wake_notify.notified() => !self.state.lock().stopped,
            _ = self.stop_notify.notified() => false,
        }
    }

    async fn sleep_or_stop(&self, d: Duration) -> bool {
        if self.state.lock().stopped {
            return false;
        }
        if d.is_zero() {
            return true;
        }
        tokio::select! {
            _ = tokio::time::sleep(d) => !self.state.lock().stopped,
            _ = self.stop_notify.notified() => false,
        }
    }

    async fn request(
        &self,
        specs: Vec<ProbeSpec>,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<HashMap<usize, usize>> {
        let gen = {
            let mut st = self.state.lock();
            if st.stopped {
                return None;
            }
            st.gen = st.gen.wrapping_add(1);
            let g = st.gen;
            st.pending.insert(g, HashMap::new());
            g
        };
        let _ = send_req(gen, specs);
        if !self.sleep_or_stop(self.round_timeout).await {
            self.state.lock().pending.remove(&gen);
            return None;
        }
        let mut st = self.state.lock();
        let res = st.pending.remove(&gen).unwrap_or_default();
        if st.stopped { None } else { Some(res) }
    }

    async fn run_round(
        &self,
        sizes: &[usize],
        canary: usize,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<HashMap<usize, usize>> {
        let mut specs = Vec::with_capacity(sizes.len() + 1);
        let mut asked_canary = false;
        for &sz in sizes {
            specs.push(ProbeSpec {
                size: sz as u16,
                count: Self::REPEAT_COUNT,
            });
            if sz == canary {
                asked_canary = true;
            }
        }
        if canary != 0 && !asked_canary {
            specs.push(ProbeSpec {
                size: canary as u16,
                count: Self::REPEAT_COUNT,
            });
        }
        self.request(specs, send_req).await
    }

    async fn ask(
        &self,
        size: usize,
        canary: usize,
        count: usize,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<HashMap<usize, usize>> {
        let cnt = count.min(0xFF) as u8;
        let mut specs = Vec::with_capacity(2);
        specs.push(ProbeSpec {
            size: size as u16,
            count: cnt,
        });
        if canary != 0 && size != canary {
            specs.push(ProbeSpec {
                size: canary as u16,
                count: cnt,
            });
        }
        self.request(specs, send_req).await
    }

    async fn check_dropped(
        &self,
        size: usize,
        canary: usize,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
    ) -> Option<bool> {
        let mut lost = 0usize;
        let mut canary_sent = 0usize;
        let mut canary_got = 0usize;
        let mut count = Self::REPEAT_COUNT as usize;
        let mut empty = 0usize;
        let mut rounds = 0usize;
        while empty < Self::ASK_ATTEMPTS && rounds < Self::ASK_ROUNDS {
            rounds += 1;
            let counts = self.ask(size, canary, count, send_req).await?;
            if *counts.get(&size).unwrap_or(&0) > 0 {
                return Some(false);
            }
            let got_canary = *counts.get(&canary).unwrap_or(&0);
            if size != canary && got_canary > 0 {
                empty = 0;
                lost += count;
                canary_sent += count;
                canary_got += got_canary.min(count);
                let loss = ((canary_sent - canary_got + 1) as f64) / ((canary_sent + 2) as f64);
                let need = (Self::DROP_DOUBT.ln() / loss.ln()).ceil() as usize;
                if lost >= need {
                    return Some(true);
                }
                count = need
                    .saturating_sub(lost)
                    .max(Self::REPEAT_COUNT as usize)
                    .min(Self::MAX_ASK);
            } else {
                empty += 1;
            }
        }
        None
    }

    async fn calibrate_once(
        &self,
        send_req: &Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync>,
        log: &Arc<dyn Fn(String) + Send + Sync>,
    ) -> Option<DropWindow> {
        let mut passed: HashMap<usize, bool> = HashMap::new();
        let mut any_pass = false;
        for _ in 0..Self::ASK_ATTEMPTS {
            if any_pass {
                break;
            }
            let counts = self.run_round(&self.sizes, 0, send_req).await?;
            for &sz in &self.sizes {
                if *counts.get(&sz).unwrap_or(&0) > 0 {
                    passed.insert(sz, true);
                    any_pass = true;
                }
            }
        }
        if !any_pass {
            log(format!(
                "calibrate: no probe response; keeping maxWire={}",
                self.max_wire
            ));
            return None;
        }
        let canary = self
            .sizes
            .iter()
            .copied()
            .find(|sz| passed.get(sz) == Some(&true))
            .unwrap_or(0);
        for &sz in &self.sizes {
            if passed.get(&sz) == Some(&true) {
                continue;
            }
            let dropped = self.check_dropped(sz, canary, send_req).await?;
            passed.insert(sz, !dropped);
        }

        let n = self.sizes.len();
        let lo_idx = (0..n.saturating_sub(1)).find(|&i| {
            passed.get(&self.sizes[i]) == Some(&true)
                && passed.get(&self.sizes[i + 1]) != Some(&true)
        });
        let Some(lo_idx) = lo_idx else {
            log(format!(
                "calibrate: no drop window detected (all probed sizes <= {} pass)",
                self.max_wire
            ));
            return Some(DropWindow::default());
        };
        let hi_idx = ((lo_idx + 1)..n.saturating_sub(1)).find(|&j| {
            passed.get(&self.sizes[j]) != Some(&true)
                && passed.get(&self.sizes[j + 1]) == Some(&true)
        });

        let mut lo = self.sizes[lo_idx].max(Self::MIN_WIRE);
        let mut hi = self.sizes[lo_idx + 1];
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if self.check_dropped(mid, canary, send_req).await? {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let lo_edge = hi;

        let mut hi_edge = self.max_wire;
        if let Some(hi_i) = hi_idx {
            let mut rlo = self.sizes[hi_i];
            let mut rhi = self.sizes[hi_i + 1];
            while rhi - rlo > 1 {
                let mid = (rlo + rhi) / 2;
                if self.check_dropped(mid, canary, send_req).await? {
                    rlo = mid;
                } else {
                    rhi = mid;
                }
            }
            hi_edge = rlo;
        }
        if hi_edge < lo_edge {
            hi_edge = lo_edge;
        }
        log(format!(
            "calibrate: drop window wire [{},{}] maxWire={}",
            lo_edge, hi_edge, self.max_wire
        ));
        Some(DropWindow::new(lo_edge, hi_edge))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{TsubasaInitiator, TsubasaResponder, CAP_DATAGRAM, CAP_STREAM, PSK_SIZE};
    use std::sync::atomic::AtomicUsize;

    fn make_link_pair() -> (TsubasaLink, TsubasaLink) {
        let psk = [0x33u8; PSK_SIZE];
        let init = TsubasaInitiator::new(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
        let resp = TsubasaResponder::new(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
        let hello = init.make_hello().unwrap();
        let (rwire, ssess) = resp.accept(&hello).unwrap();
        let csess = init.finish(&rwire).unwrap();
        let cl = TsubasaLink::new(csess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
        let sv = TsubasaLink::new(ssess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
        (cl, sv)
    }

    #[test]
    fn reorder_buffer_256_ring_and_zero_hz_deadline() {
        let mut rb = ReorderBuffer::new(0, 256, Duration::from_millis(50));
        assert_eq!(rb.ring.len(), 256);
        let t0 = Instant::now();
        assert_eq!(rb.deadline(), None);

        // In-order passes straight through, deadline stays None.
        assert_eq!(rb.push(0, b"p0".to_vec(), t0), vec![b"p0".to_vec()]);
        assert_eq!(rb.deadline(), None);
        assert_eq!(rb.pending(), 0);

        // Out-of-order holds packet 2 and arms exact one-shot deadline at t0 + 50ms.
        assert!(rb.push(2, b"p2".to_vec(), t0).is_empty());
        assert_eq!(rb.pending(), 1);
        assert_eq!(rb.deadline(), Some(t0 + Duration::from_millis(50)));

        // Arriving 1 retires both 1 and 2 and disarms deadline back to None.
        assert_eq!(
            rb.push(1, b"p1".to_vec(), t0 + Duration::from_millis(5)),
            vec![b"p1".to_vec(), b"p2".to_vec()]
        );
        assert_eq!(rb.pending(), 0);
        assert_eq!(rb.deadline(), None);

        // Release at deadline skips missing 3 and delivers 4, disarming deadline.
        rb.accept_late(Duration::from_millis(200));
        assert!(rb.push(4, b"p4".to_vec(), t0 + Duration::from_millis(10)).is_empty());
        assert!(rb.release(t0 + Duration::from_millis(59)).is_empty());
        assert_eq!(rb.release(t0 + Duration::from_millis(60)), vec![b"p4".to_vec()]);
        assert_eq!(rb.deadline(), None);
        // Late packet 3 within 200ms window is still delivered once.
        assert_eq!(
            rb.push(3, b"p3".to_vec(), t0 + Duration::from_millis(100)),
            vec![b"p3".to_vec()]
        );
        assert!(rb
            .push(3, b"p3".to_vec(), t0 + Duration::from_millis(105))
            .is_empty());
    }

    #[test]
    fn link_v2_fields_declarations_none_never_triggers_reports_and_4_contracts() {
        let (cl, sv) = make_link_pair();
        let wake_hits = Arc::new(AtomicUsize::new(0));
        let wh = Arc::clone(&wake_hits);
        cl.on_report(Arc::new(move || {
            wh.fetch_add(1, Ordering::Relaxed);
        }));

        // Contract 1: want_reports(250ms) declares FIELD_EVERY and sets timed=true.
        cl.want_reports(REPORT_EVERY);
        assert!(cl.is_due());
        let decl_pkts = cl.tell();
        assert_eq!(decl_pkts.len(), 1);

        // Server receives FIELD_EVERY declaration, emits Event::Answer, and learns every=250ms.
        let evs = sv.decode(&decl_pkts[0]).unwrap();
        assert!(evs.iter().any(|e| matches!(e, LinkEvent::Answer { path: 0 })));
        assert_eq!(sv.reports_every(), REPORT_EVERY);

        // Server replies via tell_on(0) with FIELD_SEEN (no FIELD_REPORT because TypeNone never triggers reports!).
        assert_eq!(sv.ctl.owed.load(Ordering::Acquire), 0);
        let seen_wire = sv.tell_on(0).expect("must send FIELD_SEEN");
        let cl_evs = cl.decode(&seen_wire).unwrap();
        assert!(cl_evs.is_empty(), "FIELD_SEEN on TypeNone must not trigger Answer loop");
        assert!(!cl.is_due(), "declaration must stop immediately once FIELD_SEEN arrives");

        // Contract 2 & 3: Stream-piggybacked FIELD_REPORT has wake=false; standalone FIELD_REPORT has wake=true.
        // v313 §5.3 #2: owed() reports pending FIELD_REPORT bytes while max_stream_payload() stays full-size.
        let s_wire = cl.encode_stream(1, b"hello-stream", false).unwrap();
        let _ = sv.decode(&s_wire).unwrap();
        sv.report_now(false);
        assert!(sv.owed() >= 41);
        assert_eq!(sv.max_stream_payload(), 1360 - 28 - 7);

        // Piggyback FIELD_REPORT on a Stream packet from sv -> cl: wake MUST be false (0 on_report calls).
        let back_stream = sv.encode_stream(1, b"reply", false).unwrap();
        let _ = cl.decode(&back_stream).unwrap();
        assert_eq!(
            wake_hits.load(Ordering::Relaxed),
            0,
            "Stream-piggybacked FieldReport must set wake=false"
        );
        assert!(cl.steady().rtt_samples() >= 1);

        // Now send a Keepalive|FLAG_WANT -> sv answers with standalone TypeNone+FieldReport -> wake MUST be true!
        let ka = cl.keepalive_on(0);
        let evs_ka = sv.decode(&ka).unwrap();
        assert!(evs_ka.iter().any(|e| matches!(e, LinkEvent::Answer { path: 0 })));
        let ans = sv.tell_on(0).expect("must answer FLAG_WANT with FieldReport");
        let _ = cl.decode(&ans).unwrap();
        assert_eq!(
            wake_hits.load(Ordering::Relaxed),
            1,
            "Non-stream FieldReport must invoke on_report callback (wake=true)"
        );

        // Contract 4: filler=true packet must NOT add to InFlight.
        let before_inflight = cl.steady().view().in_flight;
        let _filler = cl.encode_stream(1, b"report-only", true).unwrap();
        assert_eq!(
            cl.steady().view().in_flight,
            before_inflight,
            "filler=true stream packet must not consume congestion window"
        );
    }

    #[test]
    fn path_estimator_ring_lookup_16384() {
        let base = Instant::now();
        let est = PathEstimator::new_at(base);
        let sends = 3 * PathEstimator::SEND_RING as u64;
        for c in 1..=sends {
            est.on_send(c, 1000, base + Duration::from_millis(c), false);
        }
        assert_eq!(est.ring_len(), PathEstimator::SEND_RING);

        // Evicted counter returns ZERO RTT.
        let evicted = sends - PathEstimator::SEND_RING as u64;
        let evicted_sample = est.on_ack(
            AckReport {
                ctr: evicted,
                number: evicted,
                packets: 1,
                bytes: 1000,
                recv_at_micros: (evicted + 20) * 1000,
                hold_micros: 0,
            },
            base + Duration::from_millis(evicted + 50),
        );
        assert!(evicted_sample.rtt.is_zero());

        let mut found = 0usize;
        let mut pkts = 1u64;
        for c in (sends - PathEstimator::SEND_RING as u64 + 1)..=sends {
            pkts += 1;
            let s = est.on_ack(
                AckReport {
                    ctr: c,
                    number: c,
                    packets: pkts,
                    bytes: pkts * 1000,
                    recv_at_micros: (c + 20) * 1000,
                    hold_micros: 0,
                },
                base + Duration::from_millis(c + 50),
            );
            assert_eq!(s.rtt, Duration::from_millis(50));
            found += 1;
        }
        assert_eq!(found, PathEstimator::SEND_RING);
    }

    #[test]
    fn choose_active_paths_matches_upstream() {
        let mk = |id: u8, loss: f64, n: f64, known: bool, rtt_ms: f64, dead: bool, judged: bool| Cand {
            id,
            loss,
            n,
            known,
            rtt: rtt_ms / 1000.0,
            dead,
            judged,
            on_trust: false,
            paired: false,
            since: [(0.0, 0.0); MAX_PATHS],
        };
        let k = |id: u8, loss: f64, rtt_ms: f64| mk(id, loss, 1e9, true, rtt_ms, false, true);
        let few = |id: u8, loss: f64, rtt_ms: f64| mk(id, loss, 200.0, true, rtt_ms, false, false);
        let unmeas = |id: u8, dead: bool| mk(id, 0.0, 0.0, false, 50.0, dead, false);

        assert_eq!(
            PathSet::choose(&[unmeas(0, false), unmeas(1, false)], &[0], 0, 0.0),
            vec![0]
        );
        assert_eq!(
            PathSet::choose(&[unmeas(0, true), unmeas(1, false)], &[0], 0, 0.0),
            vec![1]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.150, 50.0), k(1, 0.155, 52.0), k(2, 0.160, 49.0)], &[0], 0, 0.0),
            vec![0, 1, 2]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), few(1, 0.14, 50.0)], &[0], 0, 0.0),
            vec![0, 1]
        );
        assert_eq!(
            PathSet::choose(&[k(0, 0.10, 50.0), k(1, 0.14, 50.0)], &[0], 0, 0.0),
            vec![0]
        );
    }

    #[test]
    fn path_set_idle_probes_follow_30s_interval() {
        let ps = PathSet::new();
        let ests: Vec<Arc<PathEstimator>> = (0..MAX_PATHS)
            .map(|_| Arc::new(PathEstimator::new()))
            .collect();
        let t0 = Instant::now();
        ps.open_paths(2, t0);
        ps.note_data_activity(t0);

        let busy_t = t0 + Duration::from_millis(200);
        assert_eq!(ps.due_standby_probes(&ests, &[], busy_t), vec![0, 1]);

        // Once idle (>2s since last data), NO standby probes for < 30s (NO 5s probeIdle!).
        assert!(ps
            .due_standby_probes(&ests, &[], busy_t + Duration::from_secs(10))
            .is_empty());
        assert!(ps
            .due_standby_probes(&ests, &[], busy_t + Duration::from_secs(29))
            .is_empty());
        assert_eq!(
            ps.due_standby_probes(&ests, &[], busy_t + Duration::from_secs(30)),
            vec![0, 1]
        );
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_f64(&mut self) -> f64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            ((z >> 11) as f64) / ((1u64 << 53) as f64)
        }
    }

    #[tokio::test]
    async fn calibrator_high_loss_laplace_check_dropped() {
        let lo = 340usize;
        let hi = 560usize;
        let max_seen_count = Arc::new(AtomicUsize::new(0));
        for loss in [0.20f64, 0.30f64] {
            let mut wrong = 0usize;
            let mut answered = 0usize;
            let runs = 50usize;
            for seed in 1..=(runs as u64) {
                let mut cal = SizeWindowCalibrator::new(1360);
                cal.round_timeout = Duration::ZERO;
                let cal = Arc::new(cal);
                let rng = Arc::new(Mutex::new(SplitMix64(
                    seed * 0x1234_5678 + (loss * 100.0) as u64,
                )));
                let cal_cb = Arc::clone(&cal);
                let mc_cb = Arc::clone(&max_seen_count);
                let send_req: Arc<dyn Fn(u32, Vec<ProbeSpec>) -> bool + Send + Sync> =
                    Arc::new(move |gen, specs| {
                        let mut r = rng.lock();
                        if r.next_f64() < loss {
                            return true;
                        }
                        for sp in specs {
                            mc_cb.fetch_max(sp.count as usize, Ordering::Relaxed);
                            for _ in 0..sp.count {
                                let sz = sp.size as usize;
                                if (sz < lo || sz > hi) && r.next_f64() >= loss {
                                    cal_cb.on_probe(gen, sz);
                                }
                            }
                        }
                        true
                    });
                let noop_log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
                if let Some(win) = cal.calibrate_once(&send_req, &noop_log).await {
                    answered += 1;
                    if win.lo != lo || win.hi != hi {
                        wrong += 1;
                    }
                }
            }
            assert_eq!(wrong, 0);
            assert!(answered >= runs * 9 / 10);
        }
    }

    #[test]
    fn cap312_short_header_and_short_frames_roundtrip() {
        let psk = [0x44u8; PSK_SIZE];
        let caps = CAP_STREAM | CAP_DATAGRAM | CAP_312;
        let init = TsubasaInitiator::new(&psk, caps).unwrap();
        let resp = TsubasaResponder::new(&psk, caps).unwrap();
        let hello = init.make_hello().unwrap();
        let (rwire, ssess) = resp.accept(&hello).unwrap();
        let csess = init.finish(&rwire).unwrap();

        let cl = TsubasaLink::new(csess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
        let sv = TsubasaLink::new(ssess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();

        // DataShort (no FEC): 24B crypto overhead + 4B DataShort header + payload.
        let wires = cl.encode(b"hello-cap312").unwrap();
        assert_eq!(wires.len(), 1);
        assert_eq!(wires[0].len(), 24 + FrameCodec::DATA_SHORT_HDR + 12);
        let evs = sv.decode(&wires[0]).unwrap();
        assert!(evs.iter().any(|e| matches!(e, LinkEvent::Data { payload, seq: 0, .. } if payload == b"hello-cap312")));

        // Stream: first packet uses long header (token not yet heard from peer),
        // peer replies with StreamShort (token heard), then client uses StreamShort too!
        let s1 = cl.encode_stream(0x1122_3344, b"ping", false).unwrap();
        assert_eq!(s1.len(), 24 + FrameCodec::STREAM_HDR + 4);
        let evs1 = sv.decode(&s1).unwrap();
        assert!(evs1.iter().any(|e| matches!(e, LinkEvent::Stream { token: 0x1122_3344, data, path: 0 } if data == b"ping")));

        let s2 = sv.encode_stream(0x1122_3344, b"pong", false).unwrap();
        assert_eq!(s2.len(), 24 + FrameCodec::STREAM_SHORT_HDR + 4);
        let evs2 = cl.decode(&s2).unwrap();
        assert!(evs2.iter().any(|e| matches!(e, LinkEvent::Stream { token: 0x1122_3344, data, path: 0 } if data == b"pong")));

        let s3 = cl.encode_stream(0x1122_3344, b"again", false).unwrap();
        assert_eq!(s3.len(), 24 + FrameCodec::STREAM_SHORT_HDR + 5);
        let evs3 = sv.decode(&s3).unwrap();
        assert!(evs3.iter().any(|e| matches!(e, LinkEvent::Stream { token: 0x1122_3344, data, path: 0 } if data == b"again")));

        // FEC short frames: FecDataShort + FecRepairShort recover a dropped packet!
        cl.enable_fec(4, 1);
        sv.enable_fec(4, 1);
        let w0 = cl.encode(b"pkt-0").unwrap();
        let _w1_lost = cl.encode(b"pkt-1-lost").unwrap();
        let w2 = cl.encode(b"pkt-2").unwrap();
        let w3 = cl.encode(b"pkt-3").unwrap(); // closes gen 0 and emits FecRepairShort
        assert_eq!(w3.len(), 2);
        let mut recovered = Vec::new();
        for w in w0.into_iter().chain(w2).chain(w3) {
            for ev in sv.decode(&w).unwrap() {
                if let LinkEvent::Data { payload, .. } = ev {
                    recovered.push(payload);
                }
            }
        }
        assert!(recovered.contains(&b"pkt-1-lost".to_vec()));

        // PROBE round 0 recalibration signal on Cap312.
        let p0 = cl.encode_probe_recalibrate(512).unwrap();
        let evp = sv.decode(&p0).unwrap();
        assert!(evp.iter().any(|e| matches!(e, LinkEvent::Probe { gen: 0, size: 512 })));
    }
}
