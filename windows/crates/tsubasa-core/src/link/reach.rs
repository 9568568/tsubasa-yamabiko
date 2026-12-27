// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Active binary-search Path MTU discovery (`link/reach.go`) gated by `CapProbed` (bit 21).
//!
//! When passive `Lengths` detects suspicious large-packet drops (or after inheriting a
//! shortened MTU across session hops), `Reach` immediately throttles the path to
//! `under = base_max_wire / 2 + 48`, emits 10 `TypeProbe` (`Gen = 0xFFFF_FFFF`) packets
//! with the 10th setting `FLAG_WANT`, and binary-narrows `[under, over]` via the 16-byte
//! `Came` arrival bitmap in `FieldReport` until `over - under <= 8B`.

use crate::crypto::MAX_PATHS;
use crate::link::fates::came_has;
use rand::seq::SliceRandom;
use std::time::{Duration, Instant};

pub const REACH_RUN: u32 = 0xFFFF_FFFF;
pub const REACH_ROOM: usize = 48;
pub const REACH_NEAR: usize = 8;
pub const REACH_SURE: usize = 1220;
pub const REACH_AGAIN: Duration = Duration::from_secs(30);
pub const REACH_MOST: Duration = Duration::from_secs(600);
pub const REACH_REST: Duration = Duration::from_secs(1);
pub const REACH_MIN: usize = 508;
pub const REACH_PROBES: usize = 10;

#[derive(Clone)]
struct ReachPath {
    longest: usize,
    under: usize,
    over: usize,
    fit: usize,
    probing: bool,
    whole: bool,
    in_flight: Vec<(u64, usize)>,
    sent_at: Option<Instant>,
    again_at: Option<Instant>,
    again_wait: Duration,
}

impl ReachPath {
    fn new(base: usize) -> Self {
        let longest = base.max(REACH_MIN);
        Self {
            longest,
            under: longest,
            over: longest,
            fit: 0,
            probing: false,
            whole: false,
            in_flight: Vec::new(),
            sent_at: None,
            again_at: None,
            again_wait: REACH_AGAIN,
        }
    }

    fn set_base(&mut self, base: usize) {
        let b = base.max(REACH_MIN);
        self.longest = b;
        self.over = self.over.min(b);
        self.under = self.under.min(b);
        if self.fit > b {
            self.fit = b;
        }
    }

    fn trigger(&mut self, now: Instant) -> usize {
        if self.probing {
            return self.fit.max(self.under);
        }
        let under = (self.longest / 2 + REACH_ROOM).clamp(REACH_MIN, self.longest);
        self.under = under;
        self.over = self.longest;
        self.fit = under;
        self.probing = true;
        self.whole = false;
        self.in_flight.clear();
        self.sent_at = None;
        self.again_at = Some(now + self.again_wait);
        under
    }

    fn due_probes(&mut self, now: Instant, rtt: Duration) -> Option<Vec<(usize, bool)>> {
        if !self.probing {
            if self.fit > 0
                && self.fit < self.longest
                && self.again_at.is_some_and(|t| now >= t)
            {
                self.probing = true;
                self.whole = true;
                self.in_flight.clear();
                self.sent_at = None;
            } else {
                return None;
            }
        }
        let timeout = (rtt * 2).max(Duration::from_millis(250));
        if !self.in_flight.is_empty()
            && self
                .sent_at
                .is_some_and(|t| now.saturating_duration_since(t) < timeout)
        {
            return None;
        }
        self.in_flight.clear();

        if self.whole {
            let low = self.fit.clamp(REACH_MIN, self.longest);
            return Some(vec![(low, false), (self.longest, true)]);
        }

        // 10 probes: [under, shuffled 8 steps across (under..=over], under] with FLAG_WANT on #10.
        let under = self.under.clamp(REACH_MIN, self.longest);
        let over = self.over.clamp(under, self.longest);
        let mut mid = Vec::with_capacity(8);
        for k in 0..8usize {
            let sz = under + (over - under) * (k + 1) / 8;
            mid.push(sz.clamp(REACH_MIN, self.longest));
        }
        mid.shuffle(&mut rand::thread_rng());
        let mut out = Vec::with_capacity(REACH_PROBES);
        out.push((under, false));
        for sz in mid {
            out.push((sz, false));
        }
        out.push((under, true));
        Some(out)
    }

    fn record_sent(&mut self, num: u64, size: usize, now: Instant) {
        self.in_flight.push((num, size));
        self.sent_at = Some(now);
    }

    fn answer(&mut self, high_num: u64, came: [u64; 2], now: Instant) -> Option<usize> {
        if !self.probing || self.in_flight.is_empty() || came == [0, 0] {
            return None;
        }
        // Wait until the peer's report actually covers at least the last sent probe (or high_num >= last).
        let last_probe_num = self.in_flight.last().map_or(0, |&(n, _)| n);
        if high_num < last_probe_num {
            return None;
        }

        let mut most = 0usize;
        let mut fail_over = usize::MAX;
        for &(num, sz) in &self.in_flight {
            match came_has(came, high_num, num) {
                Some(true) => {
                    if sz > most {
                        most = sz;
                    }
                }
                Some(false) | None => {
                    if sz < fail_over {
                        fail_over = sz;
                    }
                }
            }
        }
        // Only consider failures strictly above `most`.
        let mut over_fail = 0usize;
        for &(num, sz) in &self.in_flight {
            if sz > most && !matches!(came_has(came, high_num, num), Some(true)) {
                over_fail = if over_fail == 0 {
                    sz
                } else {
                    over_fail.min(sz)
                };
            }
        }
        self.in_flight.clear();

        if self.whole {
            self.whole = false;
            self.probing = false;
            if most >= self.longest {
                self.fit = 0;
                self.under = self.longest;
                self.over = self.longest;
                self.again_wait = REACH_AGAIN;
                self.again_at = Some(now + REACH_REST);
                return Some(self.longest);
            }
            if most > 0 {
                self.fit = most.clamp(REACH_MIN, self.longest);
                self.under = self.fit;
            }
            self.again_at = Some(now + self.again_wait);
            self.again_wait = (self.again_wait * 2).min(REACH_MOST);
            return Some(self.fit.max(REACH_MIN));
        }

        if most == 0 {
            if self.under > REACH_MIN {
                let next_under = (self.under / 2).max(REACH_MIN);
                self.over = self.under;
                self.under = next_under;
                self.fit = next_under;
                return Some(self.fit);
            }
            self.fit = REACH_MIN;
            self.probing = false;
            self.again_at = Some(now + self.again_wait);
            self.again_wait = (self.again_wait * 2).min(REACH_MOST);
            return Some(self.fit);
        }

        self.under = most.clamp(REACH_MIN, self.longest);
        if over_fail > 0 {
            self.over = self.over.min(over_fail);
        } else if most >= self.over {
            self.over = most;
        }
        self.fit = self.under;
        if self.over.saturating_sub(self.under) <= REACH_NEAR {
            self.whole = true;
        }
        Some(self.fit)
    }
}

/// Active PMTU state across all paths (`link/reach.go`).
pub struct Reach {
    base: usize,
    paths: Vec<ReachPath>,
}

impl Reach {
    pub fn new(base_max_wire: usize) -> Self {
        let base = base_max_wire.max(REACH_MIN);
        Self {
            base,
            paths: (0..MAX_PATHS).map(|_| ReachPath::new(base)).collect(),
        }
    }

    pub fn set_base(&mut self, base_max_wire: usize) {
        self.base = base_max_wire.max(REACH_MIN);
        for p in &mut self.paths {
            p.set_base(self.base);
        }
    }

    pub fn trigger(&mut self, path: u8, now: Instant) -> Option<usize> {
        self.paths.get_mut(path as usize).map(|p| p.trigger(now))
    }

    pub fn due_probes(
        &mut self,
        path: u8,
        now: Instant,
        rtt: Duration,
    ) -> Option<Vec<(usize, bool)>> {
        self.paths
            .get_mut(path as usize)
            .and_then(|p| p.due_probes(now, rtt))
    }

    pub fn record_sent(&mut self, path: u8, num: u64, size: usize, now: Instant) {
        if let Some(p) = self.paths.get_mut(path as usize) {
            p.record_sent(num, size, now);
        }
    }

    pub fn answer(
        &mut self,
        path: u8,
        high_num: u64,
        came: [u64; 2],
        now: Instant,
    ) -> Option<usize> {
        self.paths
            .get_mut(path as usize)
            .and_then(|p| p.answer(high_num, came, now))
    }

    pub fn is_probing(&self, path: u8) -> bool {
        self.paths
            .get(path as usize)
            .is_some_and(|p| p.probing)
    }

    pub fn fit_of(&self, path: u8) -> usize {
        self.paths.get(path as usize).map_or(0, |p| p.fit)
    }

    pub fn effective_max_wire(&self) -> usize {
        let mut best = self.base;
        for p in &self.paths {
            if p.fit > 0 && p.fit < best {
                best = p.fit;
            }
        }
        best
    }

    pub fn inherit_from(&mut self, old: &Reach, now: Instant) {
        let prev = old.effective_max_wire();
        if prev > 0 && prev < self.base {
            for p in &mut self.paths {
                p.fit = prev.clamp(REACH_MIN, p.longest);
                p.under = p.fit;
                p.over = p.longest;
                p.probing = true;
                p.whole = true;
                p.in_flight.clear();
                p.sent_at = None;
                p.again_at = Some(now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::fates::came_mark;

    #[test]
    fn reach_binary_narrows_short_mtu_1280_within_8_bytes() {
        let t0 = Instant::now();
        let mut reach = Reach::new(1400);
        let throttle = reach.trigger(0, t0).unwrap();
        assert_eq!(throttle, 1400 / 2 + REACH_ROOM); // 748

        let true_mtu = 1280usize;
        let mut ctr = 1u64;
        let mut now = t0;
        let mut discovered = 0usize;

        for _round in 0..8 {
            let Some(probes) = reach.due_probes(0, now, Duration::from_millis(50)) else {
                break;
            };
            if probes.len() == REACH_PROBES {
                assert!(probes.last().unwrap().1, "10th probe must set FLAG_WANT");
                assert!(!probes[0].1);
            }
            let mut came = [0u64; 2];
            let mut high = 0u64;
            let mut any = false;
            for &(sz, _want) in &probes {
                ctr += 1;
                reach.record_sent(0, ctr, sz, now);
                if sz <= true_mtu {
                    came_mark(&mut came, &mut high, any, ctr);
                    any = true;
                }
            }
            // Deliver a trailing small packet so high >= last probe num even if last dropped
            ctr += 1;
            came_mark(&mut came, &mut high, any, ctr);
            now += Duration::from_millis(60);
            if let Some(fit) = reach.answer(0, high, came, now) {
                discovered = fit;
            }
        }

        assert!(
            discovered <= true_mtu && discovered + REACH_NEAR >= true_mtu,
            "expected discovered within 8B of {true_mtu}, got {discovered}"
        );
        assert!(!reach.is_probing(0), "probing should settle after confirmation burst");
    }

    #[test]
    fn reach_halves_under_when_all_probes_drop() {
        let t0 = Instant::now();
        let mut reach = Reach::new(1400);
        let first_under = reach.trigger(0, t0).unwrap();
        assert_eq!(first_under, 748);
        let probes = reach.due_probes(0, t0, Duration::from_millis(50)).unwrap();
        assert_eq!(probes.len(), REACH_PROBES);
        let mut ctr = 10u64;
        for &(sz, _) in &probes {
            ctr += 1;
            reach.record_sent(0, ctr, sz, t0);
        }
        // Only a tiny control packet arrives after the burst (none of the 10 probes arrive).
        let mut came = [0u64; 2];
        let mut high = 0u64;
        came_mark(&mut came, &mut high, false, ctr + 1);
        let fit = reach
            .answer(0, high, came, t0 + Duration::from_millis(50))
            .unwrap();
        assert_eq!(fit, REACH_MIN, "748/2 = 374 clamped to REACH_MIN=508");
        assert!(reach.is_probing(0));
    }
}
