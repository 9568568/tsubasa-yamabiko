// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::fec::FECBlock;
pub use crate::stream::bbr::binom_row;
use crate::stream::bbr::{too_few, too_many, PathView, START_GAIN};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

// MARK: - Stripe Constants (100% aligned with `internal/stream/stripe.go`)

pub const STRIPE_MIN: usize = 64;
pub const STRIPE_MAX: usize = 256;
pub const MAX_STRIPE_SPAN: u64 = 4 * (STRIPE_MAX as u64); // 1024
pub const STRIPE_QUIET: Duration = Duration::from_millis(2);
pub const BRIEF_SPAN: Duration = Duration::from_millis(8);
pub const DATAGRAM_LIFE: Duration = Duration::from_secs(1);
pub const SPELL_SPAN: Duration = Duration::from_secs(10);
pub const BULK: f64 = 0.5;
pub const SURE: f64 = 0.97;
pub const DOUBT: f64 = 1.0 - SURE;
pub const SMALL_STRIPE_BYTES: usize = 512;
pub const CERTAIN: f64 = 0.999;
pub const MAX_LOSS: f64 = 0.8;
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3; // 22 bytes max
pub const MEMBER_ROOM: usize = 1 + 2 + 3; // 6 bytes max
pub const REPORT_REPEAT: usize = 3;
pub const REPORT_MOST: usize = 16;
pub const MARK_DELAY: Duration = Duration::from_secs(1);
pub const MAX_RECV_SPAN: u64 = 1 << 18;
pub const MAX_RECV_SETS: usize = 1 << 12;

pub const LOSS_SPAN: usize = 512;
pub const LOSS_RECENT: usize = 64;
pub const LOSS_HINT: usize = 64;

// MARK: - Adaptive Loss Estimator with Exact Binomial Regime-Shift Reset (`lossShare`)

#[derive(Debug, Clone, Copy, Default)]
pub struct LossShare {
    pub share: f64,
    pub seen: usize,
    pub recent: u64,
    pub filled: usize,
    pub settle: usize,
}

impl LossShare {
    pub fn fates(&mut self, n: usize, lost: usize) {
        let n64 = n as u64;
        let lost64 = lost as u64;
        for i in 0..n64 {
            let is_lost = lost64 > 0 && ((i + 1) * lost64 / n64 > i * lost64 / n64);
            self.fate(is_lost);
        }
    }

    pub fn fate(&mut self, lost: bool) {
        let x = if lost { 1.0 } else { 0.0 };
        if self.seen < LOSS_SPAN {
            self.seen += 1;
        }
        self.share += (x - self.share) / (self.seen as f64);
        self.recent <<= 1;
        if lost {
            self.recent |= 1;
        }
        if self.filled < LOSS_RECENT {
            self.filled += 1;
        }
        if self.filled < LOSS_RECENT {
            return;
        }
        let k = self.recent.count_ones() as usize;
        if self.settle > 0 {
            self.settle -= 1;
            if self.settle == 0 {
                self.share = (k as f64) / (LOSS_RECENT as f64);
                self.seen = LOSS_RECENT;
            }
            return;
        }
        if self.seen > LOSS_RECENT {
            let min_p = 1.0 / (LOSS_SPAN as f64);
            let p = self.share.clamp(min_p, 1.0 - min_p);
            if too_few(LOSS_RECENT, k, p) || too_many(LOSS_RECENT, k, p) {
                self.share = (k as f64) / (LOSS_RECENT as f64);
                self.seen = LOSS_RECENT;
                self.settle = LOSS_RECENT;
            }
        }
    }

    pub fn remember(&mut self, loss: f64) {
        if loss > 0.0 && self.seen == 0 {
            self.share = loss.min(1.0);
            self.seen = LOSS_HINT;
        }
    }

    pub fn sized(&self, margin: bool) -> f64 {
        let mut p = self.share;
        if margin && self.seen > 0 && p > 0.0 && p < 1.0 {
            p += (p * (1.0 - p) / (self.seen as f64)).sqrt();
        }
        p.min(MAX_LOSS)
    }
}

// MARK: - Binomial Tail Coverage (`covered`, `coveredCut`, `coveredSpells`)

pub fn covered_cut(p: f64, cut: usize, need: isize, srcs: usize, reps: usize) -> f64 {
    if need <= 0 && srcs == 0 {
        return 1.0;
    }
    if p <= 0.0 {
        return if (reps as isize) >= need { 1.0 } else { 0.0 };
    }
    if p >= 1.0 {
        return if need <= 0 && srcs == 0 { 1.0 } else { 0.0 };
    }
    if (reps as isize) < need {
        return 0.0;
    }
    if cut <= 1 && srcs > 0 {
        return covered_cut(p, 1, need + (srcs as isize), 0, reps + srcs);
    }
    let mut at_least = binom_row(reps, 1.0 - p);
    let mut sum = 0.0;
    for m in (0..=reps).rev() {
        sum += at_least[m];
        at_least[m] = sum;
    }
    let at = |m: isize| -> f64 {
        if m <= 0 {
            1.0
        } else if (m as usize) > reps {
            0.0
        } else {
            at_least[m as usize]
        }
    };
    if srcs == 0 {
        return at(need);
    }
    let c = cut.max(1) as isize;
    let mut chance = 0.0;
    for (y, py) in binom_row(srcs, p).into_iter().enumerate() {
        if py > 0.0 {
            chance += py * at(need + c * (y as isize));
        }
    }
    chance
}

pub fn covered(p: f64, need: isize, srcs: usize, reps: usize) -> f64 {
    covered_cut(p, 2, need, srcs, reps)
}

/// Spell-aware binomial coverage (`brief.go:coveredSpells`): `p` is long-run loss, `q` is conditional loss during spells.
pub fn covered_spells(p: f64, q: f64, cut: usize, need: isize, srcs: usize, reps: usize) -> f64 {
    if need > 0 || q <= 0.0 {
        return covered_cut(q.max(p), cut, need, srcs, reps);
    }
    let eff_q = q.max(p);
    1.0 - (p / eff_q) * (1.0 - covered_cut(eff_q, cut, 0, srcs, reps))
}

/// Decaying 10-second spell-loss estimator (`brief.go:spells`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Spells {
    pub n: f64,
    pub lost: f64,
    pub at: Option<Instant>,
}

impl Spells {
    pub fn add(&mut self, n: f64, lost: f64, now: Instant) {
        if let Some(prev) = self.at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            let k = (-dt / SPELL_SPAN.as_secs_f64()).exp();
            self.n *= k;
            self.lost *= k;
        }
        self.n += n;
        self.lost += lost;
        self.at = Some(now);
    }

    pub fn share(&self) -> f64 {
        if self.n <= 0.0 {
            0.0
        } else {
            (self.lost / self.n).min(MAX_LOSS)
        }
    }
}

// MARK: - Haste Burst Pacing (`internal/stream/haste.go`)

#[derive(Debug, Clone, Copy)]
struct FaredBurst {
    speed: f64,
    lost: f64,
    bytes: usize,
}

#[derive(Debug, Clone)]
pub struct Haste {
    pub rate: f64,
    held: bool,
    after: usize,
    well: usize,
    ill: usize,
    again: f64,
    past: Vec<FaredBurst>,

    pub on: bool,
    over: bool,
    more: bool,
    pub pace: f64,
    at: Option<Instant>,
    last: Option<Instant>,
    n: usize,
    bytes: usize,
    trail: usize,
    behind: usize,
    told: usize,
    gone: f64,
    queue: Option<Duration>,
}

impl Default for Haste {
    fn default() -> Self {
        Self::new()
    }
}

impl Haste {
    pub const FIRST_BURST: usize = 256 << 10;
    const HASTE_MORE: f64 = 1.25;
    const HASTE_WHOLE: f64 = 1.0 / Self::HASTE_MORE;
    const HASTE_PACKETS: usize = 10;
    const HASTE_BRIEF: u32 = 32;
    const HASTE_BURSTS: usize = 16;

    pub fn new() -> Self {
        Self {
            rate: 0.0,
            held: false,
            after: 0,
            well: 0,
            ill: 0,
            again: 0.0,
            past: Vec::new(),
            on: false,
            over: false,
            more: false,
            pace: 0.0,
            at: None,
            last: None,
            n: 0,
            bytes: 0,
            trail: 0,
            behind: 0,
            told: 0,
            gone: 0.0,
            queue: None,
        }
    }

    pub fn begin(&mut self, rate: f64, first: f64, now: Instant) {
        self.on = true;
        self.over = false;
        self.more = false;
        self.at = Some(now);
        self.last = Some(now);
        self.n = 0;
        self.bytes = 0;
        self.trail = 0;
        self.behind = 0;
        self.told = 0;
        self.gone = 0.0;
        self.queue = None;

        self.pace = self.rate;
        if self.rate == 0.0 {
            self.pace = rate.max(first);
        } else if self.again > 0.0 {
            self.pace = self.again;
            self.more = true;
        } else if !self.held {
            self.pace = rate.max(START_GAIN * self.rate);
            self.more = true;
        } else if self.well >= self.after {
            self.pace = Self::HASTE_MORE * self.rate;
            self.more = true;
        }
    }

    pub fn sent(&mut self, size: usize, data: bool, now: Instant) {
        if !self.on {
            return;
        }
        self.trail += 1;
        self.behind += size;
        if data {
            self.n += self.trail;
            self.bytes += self.behind;
            self.last = Some(now);
            self.trail = 0;
            self.behind = 0;
        }
    }

    pub fn fates(&mut self, n: usize, lost: usize, v: &PathView) {
        if !self.on || self.told >= self.n || n == 0 {
            return;
        }
        if self.queue.is_none() {
            self.queue = Some(v.queue);
        }
        let of = n.min(self.n - self.told);
        self.told += of;
        self.gone += (lost as f64) * (of as f64) / (n as f64);
        self.judge(v);
    }

    pub fn end(&mut self, v: &PathView) {
        if self.on && !self.over {
            self.over = true;
            self.judge(v);
        }
    }

    fn judge(&mut self, v: &PathView) {
        if !self.on || !self.over || self.told < self.n {
            return;
        }
        self.on = false;
        let n_f = (self.n.max(1)) as f64;
        let came_bytes = (self.bytes as f64) * (n_f - self.gone) / n_f;
        if came_bytes < (Self::HASTE_PACKETS * v.mss.max(1200)) as f64 {
            return;
        }
        let dt = self
            .last
            .zip(self.at)
            .map_or(Duration::ZERO, |(l, a)| l.saturating_duration_since(a));
        let pace_dur = if self.pace > 0.0 {
            Duration::from_secs_f64((self.bytes as f64) / self.pace)
        } else {
            Duration::from_millis(1)
        };
        let took = dt.max(pace_dur).max(Duration::from_micros(1));
        let went = (self.bytes as f64) / took.as_secs_f64();
        let share = self.gone / n_f;
        let own = self.own(went, share);
        self.past.push(FaredBurst {
            speed: went,
            lost: share,
            bytes: self.bytes,
        });
        if self.past.len() > Self::HASTE_BURSTS {
            self.past.remove(0);
        }
        let q0 = self.queue.unwrap_or(Duration::ZERO);
        let raw_grew = v.queue.saturating_sub(q0);
        let grew = if raw_grew < Duration::from_millis(1).max(took / 4) {
            Duration::ZERO
        } else {
            raw_grew
        };
        let through = ((1.0 - share) / (1.0 - own.min(MAX_LOSS)).max(1e-6)).min(1.0)
            * (took.as_secs_f64() / (took + grew).as_secs_f64());
        let came = (went * through).max(v.bandwidth);
        let whole = through >= Self::HASTE_WHOLE;
        let brief = !v.srtt.is_zero() && took < v.srtt / Self::HASTE_BRIEF;
        if whole && went < Self::HASTE_WHOLE * self.pace {
            return;
        }
        if whole {
            self.ill = 0;
        } else {
            self.ill += 1;
        }
        if !self.held && whole {
            self.again = 0.0;
            if !brief {
                self.rate = came;
            } else if self.rate == 0.0 {
                self.rate = came / START_GAIN;
            }
        } else if !self.held && self.ill < 2 {
            self.again = self.pace;
        } else if !self.held {
            self.held = true;
            self.after = 1;
            self.set_rate(came);
        } else if self.more && whole && came > self.rate * (1.0 + Self::HASTE_MORE) / 2.0 {
            self.after = 1;
            self.set_rate(came);
        } else if self.more {
            self.after = (2 * self.after).min(64);
            self.well = 0;
            self.ill = 0;
        } else if self.ill > 2 || (self.ill > 1 && self.well == 0) {
            self.set_rate(came);
        } else if whole && !brief {
            self.well += 1;
        }
    }

    fn set_rate(&mut self, rate: f64) {
        self.rate = rate;
        self.again = 0.0;
        self.well = 0;
        self.ill = 0;
    }

    fn own(&self, speed: f64, share: f64) -> f64 {
        let mut slower = 1.0f64;
        let mut faster = 1.0f64;
        for b in &self.past {
            if b.speed * Self::HASTE_MORE <= speed {
                slower = slower.min(b.lost);
            } else if b.speed >= speed * Self::HASTE_MORE && b.bytes >= self.bytes {
                faster = faster.min(b.lost);
            }
        }
        if faster < 1.0 && share >= Self::HASTE_WHOLE * faster {
            return share;
        }
        if slower < 1.0 {
            return slower;
        }
        0.0
    }
}

// MARK: - Sender Stripe Record (`stripe.go:300`)

#[derive(Clone, Copy)]
pub struct AckableFrame {
    pub frame_type: u8,
    pub id: u64,
    pub len: u64,
    pub fin: bool,
}

pub struct StripeMember {
    pub pn: u64,
    pub b: Option<Vec<u8>>, // packet's ownPart bytes, cleared once laid out in `block` or `done`
    pub frames: Vec<AckableFrame>,
    pub in_far: bool,
}

pub struct Stripe {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub on_path: u8,
    pub brief: bool,
    pub uncut: bool,
    pub began: Instant,
    pub longest: usize,
    pub ride_by: Option<Instant>,
    pub crowded: bool,
    pub members: Vec<StripeMember>,
    pub size: usize,
    pub reps: Vec<u64>, // packet numbers of repairs sent for this stripe, in ascending order
    pub rep_paths: Vec<u8>,
    pub heard: usize,
    pub closed: bool,
    pub done: bool,
    pub touched: bool,

    pub block: Option<FECBlock>,
    pub next_r: usize,

    pub fly: usize,
    pub must: usize,
    pub rep_fly: usize,
    pub got: usize,
    pub rep_got: usize,

    pub aim: f64,
    pub ahead: bool,
    pub poke: usize,
    pub queued: bool,
    pub tail: bool,

    pub burst_rate: f64,
}

impl Stripe {
    pub fn new(first: u64) -> Self {
        Self::new_on(first, 0, false, Instant::now())
    }

    pub fn new_on(first: u64, on_path: u8, brief: bool, now: Instant) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            on_path,
            brief,
            uncut: false,
            began: now,
            longest: 0,
            ride_by: None,
            crowded: false,
            members: Vec::new(),
            size: 0,
            reps: Vec::new(),
            rep_paths: Vec::new(),
            heard: 0,
            closed: false,
            done: false,
            touched: false,
            block: None,
            next_r: 0,
            fly: 0,
            must: 0,
            rep_fly: 0,
            got: 0,
            rep_got: 0,
            aim: 0.0,
            ahead: false,
            poke: 0,
            queued: false,
            tail: false,
            burst_rate: 0.0,
        }
    }

    #[inline]
    pub fn cut(&self) -> usize {
        if self.uncut {
            1
        } else {
            2
        }
    }

    #[inline]
    pub fn missing(&self) -> usize {
        self.k.saturating_sub(self.fly + self.got)
    }

    #[inline]
    pub fn need(&self) -> isize {
        (self.cut() as isize) * (self.missing() as isize) - (self.rep_got as isize)
    }

    #[inline]
    pub fn settled(&self) -> bool {
        if !self.closed || self.fly > 0 {
            return false;
        }
        if self.missing() == 0 {
            return true;
        }
        self.must == 0 && self.rep_fly == 0 && self.aim == 0.0 && self.poke == 0
    }

    #[inline]
    pub fn sure_conf(&self) -> f64 {
        if self.size <= SMALL_STRIPE_BYTES {
            CERTAIN
        } else {
            SURE
        }
    }
}

// MARK: - 64-Entry Block Receiver Store & Stripe Repair Sets (`v313.71`, `internal/stream/store.go`)

pub const IN_BLOCK: usize = 64;
const IN_SHIFT: u32 = 6;
const IN_MASK: usize = IN_BLOCK - 1;

#[derive(Default)]
pub struct RecvSlot {
    pub got: bool,
    pub b: Option<Vec<u8>>,
    pub first: u64,
    pub index: usize,
}

pub type StreamRecvSlot = RecvSlot;

pub struct RecvBlock {
    pub slots: [RecvSlot; IN_BLOCK],
    pub n: u8,
    pub kept: u8,
}

impl Default for RecvBlock {
    fn default() -> Self {
        Self::new()
    }
}

impl RecvBlock {
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| RecvSlot::default()),
            n: 0,
            kept: 0,
        }
    }

    pub fn clear(&mut self) {
        for s in &mut self.slots {
            s.got = false;
            s.b = None;
            s.first = 0;
            s.index = 0;
        }
        self.n = 0;
        self.kept = 0;
    }
}

pub enum BlockEntry {
    /// No packets recorded in this 64-packet block yet.
    Empty,
    /// All 64 packets arrived and no payload bytes remain held (`n == 64 && kept == 0`).
    AllHere,
    /// Partially filled block or completed block still holding payload bytes for FEC rebuild.
    Partial(Box<RecvBlock>),
}

/// 64-entry block-indexed receiver store (`v313.71`): O(1) `(pn >> 6)` & `(pn & 63)` indexing,
/// zero-byte `AllHere` sentinel collapse, and single reusable `spare` block to eliminate
/// multi-MB Vec doubling spikes behind gaps.
#[derive(Default)]
pub struct RecvStore {
    pub base: u64,
    block_base: u64,
    blocks: VecDeque<BlockEntry>,
    spare: Option<Box<RecvBlock>>,
    pub held: usize,
}

pub type StreamRecvStore = RecvStore;

impl RecvStore {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn recycle(&mut self, mut blk: Box<RecvBlock>) {
        if self.spare.is_none() {
            blk.clear();
            self.spare = Some(blk);
        }
    }

    #[inline]
    fn take_block(&mut self) -> Box<RecvBlock> {
        self.spare
            .take()
            .unwrap_or_else(|| Box::new(RecvBlock::new()))
    }

    fn trim_trailing_empty(&mut self) {
        while matches!(self.blocks.back(), Some(BlockEntry::Empty)) {
            self.blocks.pop_back();
        }
    }

    /// Unsigned block index for `pn >= self.base` (`tsubasa v314.03`: avoids signed/usize wrap
    /// before checking against `self.blocks.len() as u64`).
    #[inline]
    pub fn block(&self, pn: u64) -> u64 {
        (pn >> IN_SHIFT) - self.block_base
    }

    pub fn advance(&mut self, w: u64) {
        if w <= self.base {
            return;
        }
        let new_block_base = w >> IN_SHIFT;
        let drop_blocks = new_block_base.saturating_sub(self.block_base);
        let pop_n = drop_blocks.min(self.blocks.len() as u64) as usize;
        for _ in 0..pop_n {
            if let Some(BlockEntry::Partial(mut blk)) = self.blocks.pop_front() {
                for s in &mut blk.slots {
                    if let Some(b) = s.b.take() {
                        self.held = self.held.saturating_sub(b.len());
                    }
                }
                self.recycle(blk);
            }
        }
        self.block_base = new_block_base;
        self.base = w;

        // Mark prefix slots `< (w & 63)` in the new leading block as permanently received and
        // release any kept payload bytes below `w`, collapsing to `AllHere` if now complete.
        let lead_off = (w as usize) & IN_MASK;
        if lead_off > 0 && !self.blocks.is_empty() {
            let mut collapse = false;
            if let BlockEntry::Partial(ref mut blk) = self.blocks[0] {
                for s in &mut blk.slots[..lead_off] {
                    if let Some(b) = s.b.take() {
                        self.held = self.held.saturating_sub(b.len());
                        blk.kept = blk.kept.saturating_sub(1);
                    }
                    if !s.got {
                        s.got = true;
                        blk.n += 1;
                    }
                }
                if (blk.n as usize) == IN_BLOCK && blk.kept == 0 {
                    collapse = true;
                }
            }
            if collapse {
                if let BlockEntry::Partial(blk) =
                    std::mem::replace(&mut self.blocks[0], BlockEntry::AllHere)
                {
                    self.recycle(blk);
                }
            }
        }
    }

    #[inline]
    pub fn got(&self, pn: u64) -> bool {
        if pn < self.base {
            return true;
        }
        let bi_u64 = self.block(pn);
        if bi_u64 >= self.blocks.len() as u64 {
            return false;
        }
        match self.blocks.get(bi_u64 as usize) {
            None | Some(BlockEntry::Empty) => false,
            Some(BlockEntry::AllHere) => true,
            Some(BlockEntry::Partial(blk)) => blk.slots[(pn as usize) & IN_MASK].got,
        }
    }

    pub fn put(&mut self, pn: u64, b: Option<Vec<u8>>, first: u64, index: usize) -> bool {
        if pn < self.base {
            return true;
        }
        if pn - self.base >= MAX_RECV_SPAN {
            return false;
        }
        let bi = self.block(pn) as usize;
        while self.blocks.len() <= bi {
            self.blocks.push_back(BlockEntry::Empty);
        }
        match self.blocks[bi] {
            BlockEntry::AllHere => return true,
            BlockEntry::Empty => {
                let mut blk = self.take_block();
                if bi == 0 {
                    let lead = (self.base as usize) & IN_MASK;
                    for s in &mut blk.slots[..lead] {
                        s.got = true;
                    }
                    blk.n = lead as u8;
                }
                self.blocks[bi] = BlockEntry::Partial(blk);
            }
            BlockEntry::Partial(_) => {}
        }

        let mut collapse = false;
        if let BlockEntry::Partial(ref mut blk) = self.blocks[bi] {
            let si = (pn as usize) & IN_MASK;
            if !blk.slots[si].got {
                let blen = b.as_ref().map_or(0, |v| v.len());
                let has_b = b.is_some();
                blk.slots[si] = RecvSlot {
                    got: true,
                    b,
                    first,
                    index,
                };
                blk.n += 1;
                if has_b {
                    blk.kept += 1;
                    self.held += blen;
                }
                if (blk.n as usize) == IN_BLOCK && blk.kept == 0 {
                    collapse = true;
                }
            }
        }
        if collapse {
            if let BlockEntry::Partial(blk) =
                std::mem::replace(&mut self.blocks[bi], BlockEntry::AllHere)
            {
                self.recycle(blk);
            }
        }
        true
    }

    /// Releases kept payload bytes belonging to stripe `set_first` across `set_first..=last`
    /// and collapses any block whose 64 entries are all present with zero held bytes to `AllHere`.
    pub fn whole(&mut self, set_first: u64, last: u64) {
        let start = set_first.max(self.base);
        let end = last.min(set_first.saturating_add(MAX_STRIPE_SPAN));
        if start > end || self.blocks.is_empty() {
            return;
        }
        let b_start_u64 = self.block(start);
        if b_start_u64 >= self.blocks.len() as u64 {
            return;
        }
        let b_start = b_start_u64 as usize;
        let b_end = self
            .block(end)
            .min((self.blocks.len() - 1) as u64) as usize;
        for bi in b_start..=b_end {
            let block_pn0 = (self.block_base + (bi as u64)) << IN_SHIFT;
            let lo = start.saturating_sub(block_pn0) as usize;
            let hi = (end - block_pn0).min(IN_MASK as u64) as usize;
            let mut collapse = false;
            if let BlockEntry::Partial(ref mut blk) = self.blocks[bi] {
                for s in &mut blk.slots[lo..=hi] {
                    if s.first == set_first {
                        if let Some(b) = s.b.take() {
                            self.held = self.held.saturating_sub(b.len());
                            blk.kept = blk.kept.saturating_sub(1);
                        }
                    }
                }
                if (blk.n as usize) == IN_BLOCK && blk.kept == 0 {
                    collapse = true;
                }
            }
            if collapse {
                if let BlockEntry::Partial(blk) =
                    std::mem::replace(&mut self.blocks[bi], BlockEntry::AllHere)
                {
                    self.recycle(blk);
                }
            }
        }
    }

    #[inline]
    pub fn slot(&self, pn: u64) -> Option<&RecvSlot> {
        if pn < self.base {
            return None;
        }
        let bi_u64 = self.block(pn);
        if bi_u64 >= self.blocks.len() as u64 {
            return None;
        }
        match self.blocks.get(bi_u64 as usize) {
            Some(BlockEntry::Partial(blk)) => Some(&blk.slots[(pn as usize) & IN_MASK]),
            _ => None,
        }
    }

    /// Reports whether the 64-entry block containing `pn` has collapsed to the zero-byte `AllHere` sentinel.
    #[inline]
    pub fn is_block_all_here(&self, pn: u64) -> bool {
        if pn < self.base {
            return true;
        }
        let bi_u64 = self.block(pn);
        if bi_u64 >= self.blocks.len() as u64 {
            return false;
        }
        matches!(self.blocks.get(bi_u64 as usize), Some(BlockEntry::AllHere))
    }

    #[inline]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    #[inline]
    pub fn partial_block_count(&self) -> usize {
        self.blocks
            .iter()
            .filter(|e| matches!(e, BlockEntry::Partial(_)))
            .count()
    }

    #[inline]
    pub fn has_spare(&self) -> bool {
        self.spare.is_some()
    }

    #[inline]
    pub fn needs_rest(&self) -> bool {
        self.spare.is_some()
            || self.blocks.capacity() > 16
            || (self.blocks.len() == 1
                && self.held == 0
                && match self.blocks.front() {
                    Some(BlockEntry::Empty) => true,
                    Some(BlockEntry::Partial(blk)) => {
                        blk.kept == 0 && (blk.n as usize) <= ((self.base as usize) & IN_MASK)
                    }
                    _ => false,
                })
    }

    /// Releases the reusable `spare` block, drops any empty/below-base leading block, and
    /// trims/shrinks the outer block deque after idle.
    pub fn rest(&mut self) {
        self.spare = None;
        self.trim_trailing_empty();
        if self.blocks.len() == 1 && self.held == 0 {
            let drop_lead = match self.blocks.front() {
                Some(BlockEntry::Empty) => true,
                Some(BlockEntry::Partial(blk)) => {
                    blk.kept == 0 && (blk.n as usize) <= ((self.base as usize) & IN_MASK)
                }
                _ => false,
            };
            if drop_lead {
                self.blocks.clear();
            }
        }
        self.blocks.shrink_to_fit();
    }
}

#[derive(Clone)]
pub struct RecvRepair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

pub struct RecvSet {
    pub first: u64,
    pub span: u64,
    /// Highest packet number seen for this stripe on its primary path (`v314.03` PR #91/#92).
    pub last: u64,
    /// First packet number of the following stripe on the same path (`v314.03` PR #91/#92).
    pub end: u64,
    pub k: usize,
    pub e: usize,
    pub got: usize,
    pub next: usize,
    pub path: u8,
    pub whole: bool,
    pub bare: bool,
    pub brief: bool,
    pub uncut: bool,
    pub repairs: Vec<RecvRepair>,
}

impl RecvSet {
    pub fn new(first: u64) -> Self {
        Self {
            first,
            span: 0,
            last: 0,
            end: 0,
            k: 0,
            e: 0,
            got: 0,
            next: 0,
            path: 0,
            whole: false,
            bare: false,
            brief: false,
            uncut: false,
            repairs: Vec::new(),
        }
    }

    #[inline]
    pub fn cut(&self) -> usize {
        if self.uncut {
            1
        } else {
            2
        }
    }
}
