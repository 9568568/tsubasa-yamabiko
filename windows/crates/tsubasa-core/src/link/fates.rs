// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Per-path packet loss & clumpiness weather estimator (`link/fates.go`) for `CapAlong`.
//!
//! Uses the 16-byte `Came` arrival bitmask in `FieldReport` (53B) together with per-path
//! "sent-after-pause" tracking to distinguish intrinsic link loss from self-inflicted
//! congestion/shaper loss, and computes a one-sided 95% Wilson upper bound for streaming FEC.

use crate::crypto::MAX_PATHS;
use std::time::{Duration, Instant};

pub const FATES_RING: usize = 32768;
pub const FATES_KEEP: Duration = Duration::from_secs(2);
pub const FATES_GAP_MAX: Duration = Duration::from_millis(20);
pub const FATES_REORDER_HOLD: Duration = Duration::from_millis(3);
pub const FATES_QUEUE: Duration = Duration::from_millis(3);
pub const FATES_QUEUE_REPORTS: usize = 4;
pub const WILSON_Z: f64 = 1.645; // one-sided 95% upper bound

/// Updates the 128-bit `came` arrival bitmap when wire counter `num` arrives on a path.
///
/// Bit layout (`v313_proto_spec.md` §2.1):
/// - `came[0]` bit 0 = packet `high_num` (always 1 once any packet arrived)
/// - `came[0]` bit `d` (`0 <= d < 64`) = packet `high_num - d`
/// - `came[1]` bit `d - 64` (`64 <= d < 128`) = packet `high_num - d`
pub fn came_mark(came: &mut [u64; 2], high_num: &mut u64, has_any: bool, num: u64) {
    if !has_any {
        *high_num = num;
        *came = [1, 0];
        return;
    }
    if num > *high_num {
        let shift = num - *high_num;
        if shift >= 128 {
            *came = [1, 0];
        } else if shift >= 64 {
            let s = shift - 64;
            came[1] = came[0] << s;
            came[0] = 1;
        } else {
            let s = shift as u32;
            came[1] = (came[1] << s) | (came[0] >> (64 - s));
            came[0] = (came[0] << s) | 1;
        }
        *high_num = num;
    } else {
        let d = *high_num - num;
        if d < 64 {
            came[0] |= 1u64 << d;
        } else if d < 128 {
            came[1] |= 1u64 << (d - 64);
        }
    }
}

/// Queries whether packet `num` is marked as arrived in `came` anchored at `high_num`.
/// Returns `None` if `num` lies outside the 128-packet window `[high_num - 127 ..= high_num]`.
#[inline]
pub fn came_has(came: [u64; 2], high_num: u64, num: u64) -> Option<bool> {
    if num > high_num {
        return None;
    }
    let d = high_num - num;
    if d < 64 {
        Some(((came[0] >> d) & 1) != 0)
    } else if d < 128 {
        Some(((came[1] >> (d - 64)) & 1) != 0)
    } else {
        None
    }
}

/// Aggregated link weather estimate used by `sizeAlong` (`link/fates.go`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Weather {
    /// Bounded loss probability (Wilson 95% upper bound, clamped `<= 0.6`).
    pub loss: f64,
    /// Average contiguous burst length (`>= 1.0`).
    pub clump: f64,
    /// `true` when standing queue or pause-vs-burst contrast indicates congestion drops.
    pub full: bool,
}

impl Weather {
    /// Lone-loss rate (rate of distinct loss events / holes): `loss / clump`.
    #[inline]
    pub fn lone(&self) -> f64 {
        if self.clump.is_finite() && self.clump > 1.0 {
            self.loss / self.clump
        } else {
            self.loss
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct FateTally {
    n: f64,
    lost: f64,
    holes: f64,
    in_hole: bool,
}

impl FateTally {
    fn decay(&mut self, factor: f64) {
        self.n *= factor;
        self.lost *= factor;
        self.holes *= factor;
    }

    fn add(&mut self, lost: bool) {
        self.n += 1.0;
        if lost {
            self.lost += 1.0;
            if !self.in_hole {
                self.holes += 1.0;
                self.in_hole = true;
            }
        } else {
            self.in_hole = false;
        }
    }

    #[inline]
    fn loss(&self) -> f64 {
        if self.n > 0.0 {
            (self.lost / self.n).clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    #[inline]
    fn clump(&self) -> f64 {
        // v313.70 (`link/fates.go`): under 100% loss (p >= 1) loss does not vary, and decayed
        // subnormal `holes` must never yield NaN/Inf.
        if self.n <= 0.0 || self.lost < 0.01 || self.lost >= self.n || self.holes <= 0.0 {
            return 1.0;
        }
        let c = self.lost / self.holes;
        if c.is_finite() {
            c.max(1.0)
        } else {
            1.0
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

#[derive(Default)]
struct PathFates {
    rested: Vec<u64>,
    gap_ema: Duration,
    last_send: Option<Instant>,
    sent_num: u64,
    has_sent: bool,
    judged: u64,
    have_judged: bool,
    at: Option<Instant>,
    all: FateTally,
    after: FateTally,
    queue_base: Duration,
    queue_over: usize,
}

impl PathFates {
    fn set_rested(&mut self, num: u64, is_rested: bool) {
        if self.rested.is_empty() {
            if !is_rested {
                return;
            }
            self.rested.resize(FATES_RING / 64, 0);
        }
        let bit = (num as usize) & (FATES_RING - 1);
        let word = bit >> 6;
        let mask = 1u64 << (bit & 63);
        if is_rested {
            self.rested[word] |= mask;
        } else {
            self.rested[word] &= !mask;
        }
    }

    fn is_rested(&self, num: u64) -> bool {
        if self.rested.is_empty() {
            return false;
        }
        let bit = (num as usize) & (FATES_RING - 1);
        ((self.rested[bit >> 6] >> (bit & 63)) & 1) != 0
    }

    fn sent(&mut self, num: u64, now: Instant) {
        let mut is_rested = false;
        if let Some(prev) = self.last_send {
            let gap = now.saturating_duration_since(prev).min(FATES_GAP_MAX);
            if self.gap_ema.is_zero() {
                self.gap_ema = gap;
            } else {
                is_rested = gap > self.gap_ema;
                if gap >= self.gap_ema {
                    self.gap_ema += (gap - self.gap_ema) / 32;
                } else {
                    self.gap_ema -= (self.gap_ema - gap) / 32;
                }
            }
        }
        self.last_send = Some(now);
        if self.has_sent {
            self.sent_num = self.sent_num.max(num);
        } else {
            self.sent_num = num;
            self.has_sent = true;
        }
        self.set_rested(num, is_rested);
    }

    /// Skips judging packets sent up to now (`judged = sent`), e.g. after emitting intentional
    /// oversize PMTU probes so probe drops do not inflate streaming FEC loss.
    fn pass(&mut self) {
        if self.has_sent && (!self.have_judged || self.sent_num > self.judged) {
            self.judged = self.sent_num;
            self.have_judged = true;
        }
    }

    fn report(&mut self, high_num: u64, came: [u64; 2], queue: Duration, now: Instant) {
        if came == [0, 0] || high_num == 0 {
            return;
        }
        // Track 4-report standing-queue window (`fatesQueue = 3ms`).
        if self.queue_over == 0 {
            self.queue_base = queue;
            if queue > FATES_QUEUE {
                self.queue_over = 1;
            }
        } else if queue > self.queue_base + FATES_QUEUE {
            self.queue_over += 1;
        } else {
            self.queue_base = queue;
            self.queue_over = 0;
        }

        let from = if self.have_judged {
            (self.judged + 1).max(high_num.saturating_sub(127))
        } else {
            high_num.saturating_sub(127).max(1)
        };
        if from > high_num {
            return;
        }
        let span = high_num - from + 1;
        let hold = if !self.gap_ema.is_zero() {
            let gap_s = self.gap_ema.as_secs_f64().max(1e-6);
            ((FATES_REORDER_HOLD.as_secs_f64() / gap_s).floor() as u64)
                .min(span / 2)
                .min(64)
        } else {
            0
        };
        let to = high_num.saturating_sub(hold);
        if to < from || (self.have_judged && to <= self.judged) {
            return;
        }

        if let Some(prev) = self.at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            let decay = (-dt / FATES_KEEP.as_secs_f64()).exp();
            self.all.decay(decay);
            self.after.decay(decay);
        }
        self.at = Some(now);

        // Count newly observed holes in [from..=to] to detect sudden loss-regime spikes.
        let batch_n = (to - from + 1) as f64;
        let mut batch_holes = 0.0f64;
        let mut prev_lost = false;
        for k in from..=to {
            let lost = matches!(came_has(came, high_num, k), Some(false));
            if lost && !prev_lost {
                batch_holes += 1.0;
            }
            prev_lost = lost;
        }
        if self.all.n >= 16.0 {
            let usual = batch_n * (self.all.holes / self.all.n);
            if batch_holes > usual + 4.0 * usual.sqrt() + 1.0 {
                self.all.reset();
                self.after.reset();
            }
        }

        for k in from..=to {
            let lost = matches!(came_has(came, high_num, k), Some(false));
            self.all.add(lost);
            if self.is_rested(k) {
                self.after.add(lost);
            }
        }
        self.judged = to;
        self.have_judged = true;
    }

    fn rest(&mut self) {
        self.rested = Vec::new();
    }
}

/// Multi-path streaming FEC weather estimator (`link/fates.go`).
pub struct Fates {
    paths: Vec<PathFates>,
}

pub type FatesEstimator = Fates;

impl Default for Fates {
    fn default() -> Self {
        Self::new()
    }
}

impl Fates {
    pub fn new() -> Self {
        Self {
            paths: (0..MAX_PATHS).map(|_| PathFates::default()).collect(),
        }
    }

    pub fn sent(&mut self, path: u8, num: u64, now: Instant) {
        if let Some(p) = self.paths.get_mut(path as usize) {
            p.sent(num, now);
        }
    }

    /// Advances `judged = sent` on `path` so intentional oversize PMTU probes don't inflate loss.
    pub fn pass(&mut self, path: u8) {
        if let Some(p) = self.paths.get_mut(path as usize) {
            p.pass();
        }
    }

    pub fn report(
        &mut self,
        path: u8,
        high_num: u64,
        came: [u64; 2],
        queue: Duration,
        now: Instant,
    ) {
        if let Some(p) = self.paths.get_mut(path as usize) {
            p.report(high_num, came, queue, now);
        }
    }

    pub fn rest(&mut self) {
        for p in &mut self.paths {
            p.rest();
        }
    }

    /// Aggregates active paths and returns the Wilson-95% bounded weather estimate.
    pub fn weather(&self, active_paths: &[u8], now: Instant) -> Weather {
        let mut all = FateTally::default();
        let mut after = FateTally::default();
        let mut queue_full = false;
        for &pid in active_paths {
            let Some(p) = self.paths.get(pid as usize) else {
                continue;
            };
            let decay = p.at.map_or(1.0, |prev| {
                let dt = now.saturating_duration_since(prev).as_secs_f64();
                (-dt / FATES_KEEP.as_secs_f64()).exp()
            });
            all.n += p.all.n * decay;
            all.lost += p.all.lost * decay;
            all.holes += p.all.holes * decay;
            after.n += p.after.n * decay;
            after.lost += p.after.lost * decay;
            after.holes += p.after.holes * decay;
            if p.queue_over >= FATES_QUEUE_REPORTS {
                queue_full = true;
            }
        }
        if all.n < 1.0 {
            return Weather {
                loss: 0.0,
                clump: 1.0,
                full: queue_full,
            };
        }

        let all_loss = all.loss();
        let after_loss = after.loss();
        let after_clump = after.clump();
        let use_after = after.n >= 8.0
            && (after_loss
                + 2.0 * (all_loss * (1.0 - all_loss) * after_clump / after.n).max(0.0).sqrt()
                < all_loss
                || (queue_full && after_loss < all_loss));

        let (chosen, full) = if use_after {
            (after, true)
        } else {
            (all, queue_full)
        };
        let raw_loss = chosen.loss();
        let clump = if raw_loss >= 1.0 {
            1.0
        } else {
            let c = chosen.clump();
            if c.is_finite() { c.max(1.0) } else { 1.0 }
        };
        if raw_loss <= 0.0 {
            return Weather {
                loss: 0.0,
                clump: 1.0,
                full,
            };
        }
        let n_eff = (chosen.n / clump).max(1.0);
        let z2 = WILSON_Z * WILSON_Z;
        let denom = 1.0 + z2 / n_eff;
        let center = raw_loss + z2 / (2.0 * n_eff);
        let radius = WILSON_Z * ((raw_loss * (1.0 - raw_loss) + z2 / (4.0 * n_eff)) / n_eff).sqrt();
        let wilson = (center + radius) / denom;
        let capped = wilson.min(0.1f64.max(1.5 * raw_loss)).min(0.6);
        Weather {
            loss: capped,
            clump,
            full,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn came_bitmap_tracks_128_packet_window() {
        let mut came = [0u64; 2];
        let mut high = 0u64;
        came_mark(&mut came, &mut high, false, 10);
        assert_eq!(high, 10);
        assert_eq!(came, [1, 0]);
        assert_eq!(came_has(came, high, 10), Some(true));

        // Skip 11 (lost), arrive 12
        came_mark(&mut came, &mut high, true, 12);
        assert_eq!(high, 12);
        assert_eq!(came_has(came, high, 12), Some(true));
        assert_eq!(came_has(came, high, 11), Some(false));
        assert_eq!(came_has(came, high, 10), Some(true));

        // Late arrival of 11 fills the bit
        came_mark(&mut came, &mut high, true, 11);
        assert_eq!(came_has(came, high, 11), Some(true));

        // Advance across 64-bit boundary (12 + 70 = 82)
        came_mark(&mut came, &mut high, true, 82);
        assert_eq!(came_has(came, high, 82), Some(true));
        assert_eq!(came_has(came, high, 12), Some(true)); // d = 70 -> came[1] bit 6
        assert_eq!(came_has(came, high, 10), Some(true)); // d = 72 -> came[1] bit 8
        assert_eq!(came_has(came, high, 50), Some(false));
        assert_eq!(came_has(came, high, 0), Some(false)); // d = 82
    }

    #[test]
    fn fates_estimates_loss_clump_and_congestion_separation() {
        let mut fates = Fates::new();
        let t0 = Instant::now();
        let mut came = [0u64; 2];
        let mut high = 0u64;

        // 100 packets with 10% uniform loss (every 10th packet lost), uniform spacing 5ms.
        for n in 1..=100u64 {
            let at = t0 + Duration::from_millis(n * 5);
            fates.sent(0, n, at);
            if n % 10 != 0 {
                came_mark(&mut came, &mut high, n > 1, n);
            }
        }
        fates.report(0, high, came, Duration::ZERO, t0 + Duration::from_millis(550));
        let w = fates.weather(&[0], t0 + Duration::from_millis(550));
        assert!(w.loss >= 0.08 && w.loss <= 0.25, "loss={}", w.loss);
        assert!(w.clump >= 1.0 && w.clump <= 1.5, "clump={}", w.clump);
        assert!(!w.full);

        // Sudden 50% burst spike triggers immediate jump reset!
        for n in 101..=160u64 {
            let at = t0 + Duration::from_millis(n * 5);
            fates.sent(0, n, at);
            if (n / 4) % 2 == 0 {
                came_mark(&mut came, &mut high, true, n);
            }
        }
        fates.report(0, high, came, Duration::ZERO, t0 + Duration::from_millis(850));
        let w2 = fates.weather(&[0], t0 + Duration::from_millis(850));
        assert!(w2.loss > 0.30, "expected spike reset >0.30, got {}", w2.loss);
        assert!(w2.clump > 2.0, "expected burst clump >2.0, got {}", w2.clump);
    }

    #[test]
    fn fates_guards_clump_against_nan_and_inf_under_total_loss() {
        let mut fates = Fates::new();
        let t0 = Instant::now();

        // Simulate prolonged 100% loss across 400s (so `holes` decays to subnormal/zero while `lost == n`).
        // Space packets 1ms apart so FATES_REORDER_HOLD (3ms) holds back `high` itself and the
        // judged span [from..=to] has 100% loss (all lost, 0 arrived).
        for round in 0..200u64 {
            let base = round * 20;
            let at = t0 + Duration::from_secs(round * 2);
            for k in 1..=20u64 {
                fates.sent(0, base + k, at + Duration::from_millis(k));
            }
            let high = base + 20;
            fates.report(0, high, [1, 0], Duration::ZERO, at + Duration::from_millis(25));
            let w = fates.weather(&[0], at + Duration::from_millis(25));
            assert!(w.loss.is_finite() && w.loss >= 0.0 && w.loss <= 0.6, "round={round} loss={}", w.loss);
            assert!(w.clump.is_finite() && w.clump == 1.0, "round={round} clump={}", w.clump);
            assert!(w.lone().is_finite(), "round={round} lone={}", w.lone());
        }

        // Direct FateTally edge cases: 100% loss and tiny subnormal holes
        let t_full = FateTally { n: 100.0, lost: 100.0, holes: 1e-320, in_hole: true };
        assert_eq!(t_full.clump(), 1.0);
        let t_inf = FateTally { n: 100.0, lost: 50.0, holes: f64::MIN_POSITIVE, in_hole: false };
        assert!(t_inf.clump().is_finite() && t_inf.clump() >= 1.0);
    }
}
