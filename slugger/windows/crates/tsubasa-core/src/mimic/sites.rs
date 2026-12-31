// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! 29-site Akamai HTTP/3 SNI pool & blocked-SNI rotation matching Go `relay/sites.go` & `relay/dialports.go`
//! (`tsubasa v313.70`, `CapElsewhere = 1 << 22`, `PROTOCOL.md §8.8`).

use crate::wire::spends;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};

type HmacSha256 = Hmac<Sha256>;

/// Exact upstream 29-site Akamai HTTP/3 pool (`relay/sites.go:siteNames`, `tsubasa v313.70`).
pub const SITE_NAMES: [&str; 29] = [
    "www.balenciaga.com",
    "www.beneteau.com",
    "www.bottegaveneta.com",
    "www.choicehotels.com",
    "www.concur.com",
    "www.dell.com",
    "www.etam.com",
    "www.frenchbee.com",
    "www.fullertonhotels.com",
    "www.hansgrohe.com",
    "www.hitachi-hightech.com",
    "www.intervalworld.com",
    "www.keurigdrpepper.com",
    "www.lacoste.com",
    "www.loewe.com",
    "www.maersk.com",
    "www.maxongroup.com",
    "www.moet.com",
    "www.parkhotelgroup.com",
    "www.repsol.com",
    "www.scalemates.com",
    "www.sephora.fr",
    "www.siriusxm.com",
    "www.statsperform.com",
    "www.swarovski.com",
    "www.trivago.com",
    "www.trivago.hk",
    "www.trivago.jp",
    "www.weatherford.com",
];

/// How long a cut-off SNI name is avoided (24 hours, `relay/sites.go:siteCutFor`).
pub const SITE_CUT_FOR: Duration = Duration::from_secs(24 * 3600);
/// Maximum delay between hello and start of SNI cut (`relay/sites.go:siteBehind`).
pub const SITE_BEHIND: Duration = Duration::from_secs(1);
/// Unanswered consecutive hellos in user-given `look_name` before rotating to the 29-site pool (`relay/sites.go:siteTries`).
pub const SITE_TRIES: usize = 3;
/// How long sent hellos are remembered for silence attribution (`relay/sites.go:siteKept`).
pub const SITE_KEPT: Duration = Duration::from_secs(5 * 60);
/// Silence duration behind an answered hello treated as non-accidental (`relay/sites.go:siteLong`).
pub const SITE_LONG: Duration = Duration::from_secs(30);

/// Flow lifetime threshold (in datagrams) above which a flow is considered uncut (`tsubasa v313.90`).
pub const FLOW_GOES_ON: u16 = 800;
/// Minimum datagrams carried by a flow before an early death counts as a middlebox flow-cut (`tsubasa v313.90`).
pub const FLOW_LEAST: u16 = 8;
/// Minimum number of early-cut samples before `Far::far()` reports a learned cut limit (`tsubasa v313.90`).
pub const CUTS_BELIEVED: usize = 2;
/// Rolling window size of recent early-cut datagram counts kept per flow kind (`tsubasa v313.90`).
pub const CUTS_KEPT: usize = 5;
/// Maximum new look flows opened per second when a low-latency server stops answering (`v314.03`).
pub const MAX_LOOK_FLOWS_PER_SEC: usize = 12;

/// Keys a cover site name with the target port (`relay/sites.go:atPort`, `v314.03`).
/// A network may allow a name at 443 and 8443 while cutting it at every other port.
pub fn at_port(name: &str, port: u16) -> String {
    format!("{}:{port}", name.trim().trim_matches('.').to_ascii_lowercase())
}

/// Sliding-window rate limiter capping look new-flow openings at `MAX_LOOK_FLOWS_PER_SEC` (~12/s)
/// to prevent socket storms when a low-latency server stops answering (`tsubasa v314.03`).
pub struct LookFlowLimiter {
    max_per_sec: usize,
    window: Duration,
    stamps: Mutex<VecDeque<Instant>>,
}

impl Default for LookFlowLimiter {
    fn default() -> Self {
        Self::new(MAX_LOOK_FLOWS_PER_SEC)
    }
}

impl LookFlowLimiter {
    pub fn new(max_per_sec: usize) -> Self {
        Self {
            max_per_sec: max_per_sec.max(1),
            window: Duration::from_secs(1),
            stamps: Mutex::new(VecDeque::with_capacity(max_per_sec.max(1))),
        }
    }

    /// Returns `true` if a new look flow may open right now, recording the opening.
    pub fn allow(&self) -> bool {
        self.allow_at(Instant::now())
    }

    /// Deterministic testable variant of [`Self::allow`].
    pub fn allow_at(&self, now: Instant) -> bool {
        let mut q = self.stamps.lock();
        while let Some(&front) = q.front() {
            if now.saturating_duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_per_sec {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Splits a comma- and/or whitespace-separated `look_name` string into normalized,
/// deduplicated SNI hostnames in input order (`tsubasa v313.90`).
pub fn given_names(given: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in given.split(|c: char| c == ',' || c.is_whitespace()) {
        let norm = raw.trim().trim_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if !out.iter().any(|s| s == &norm) {
            out.push(norm);
        }
    }
    out
}

/// Redacts any user-supplied cover site name in logs as `"(given site)"`,
/// while keeping built-in 29-site pool names readable (`tsubasa v313.90`).
pub fn said(name: &str, given: &str) -> String {
    let norm = name.trim().trim_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return String::new();
    }
    if given_names(given).iter().any(|g| g == &norm) {
        return "(given site)".to_string();
    }
    norm
}

/// Per-flow-kind rolling tracker for early flow-cut limits and per-port site status
/// (`tsubasa v313.90` + `v314.03` `atPort` & `odd` guard band).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Far {
    cuts: Vec<u16>,
    at: Option<SystemTime>,
    /// Site names whose flows went on past the cut limit, keyed by `at_port(name, port)`.
    pub on: HashMap<String, SystemTime>,
    /// Site names whose flows were cut within the guard band, keyed by `at_port(name, port)`.
    pub off: HashMap<String, SystemTime>,
}

impl Far {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `(median_cut, is_rule)` where `is_rule == (cuts.len() >= CUTS_BELIEVED)`
    /// (`relay/sites.go:Far.count`).
    pub fn count(&self) -> (u16, bool) {
        if self.cuts.is_empty() {
            return (0, false);
        }
        let mut sorted = self.cuts.clone();
        sorted.sort_unstable();
        (sorted[(sorted.len() - 1) / 2], self.cuts.len() >= CUTS_BELIEVED)
    }

    /// Records a flow that went silent early after carrying `n` datagrams.
    pub fn cut(&mut self, n: u16) {
        if !(FLOW_LEAST..FLOW_GOES_ON).contains(&n) {
            return;
        }
        if self.cuts.len() >= CUTS_KEPT {
            self.cuts.remove(0);
        }
        self.cuts.push(n);
    }

    /// Records a flow that survived at least `FLOW_GOES_ON` datagrams, clearing early-cut memory.
    pub fn goes_on(&mut self, n: u16) {
        if n >= FLOW_GOES_ON {
            self.cuts.clear();
        }
    }

    /// Returns the learned early-cut datagram limit, or `0` when fewer than `CUTS_BELIEVED` cuts
    /// have been observed (normal / healthy line).
    pub fn far(&self) -> u16 {
        let (usual, rule) = self.count();
        if rule {
            usual
        } else {
            0
        }
    }

    pub fn sample_count(&self) -> usize {
        self.cuts.len()
    }

    fn purge_expired(&mut self, now: SystemTime) {
        let keep = |at: &mut SystemTime| {
            now.duration_since(*at)
                .map_or(true, |elapsed| elapsed <= SITE_CUT_FOR)
        };
        self.on.retain(|_, v| keep(v));
        self.off.retain(|_, v| keep(v));
    }
}

/// Splits a `FIELD_PORTS` port list on the `0` sentinel into `(own_ports, spare_ports)`
/// (`PROTOCOL.md §8.8`, `relay/dialports.go:portsOf`).
pub fn split_ports_with_spare(said: &[u16]) -> (Vec<u16>, Vec<u16>) {
    if let Some(i) = said.iter().position(|&p| p == 0) {
        (said[..i].to_vec(), said[i + 1..].to_vec())
    } else {
        (said.to_vec(), Vec::new())
    }
}

/// Computes the deterministic HMAC-SHA256 sort key matching Go `relay/sites.go:draw`:
/// `HMAC-SHA256(key = psk, msg = "site " + server + " " + name)`.
pub fn site_draw_key(psk: &[u8], server: &str, name: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(psk).expect("HMAC-SHA256 accepts any key length");
    mac.update(b"site ");
    mac.update(server.as_bytes());
    mac.update(b" ");
    mac.update(name.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

/// Returns the deterministic 29-site ordering for `(psk, server)`, prepending any user-given
/// comma/whitespace-separated names (deduplicated) if non-empty.
pub fn ordered_site_names(given: &str, psk: &[u8], server: &str) -> Vec<String> {
    let mut keyed: Vec<([u8; 32], &'static str)> = SITE_NAMES
        .iter()
        .map(|&name| (site_draw_key(psk, server, name), name))
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));

    let givens = given_names(given);
    let mut all = Vec::with_capacity(SITE_NAMES.len() + givens.len());
    for g in &givens {
        all.push(g.clone());
    }
    for (_, name) in keyed {
        if !givens.iter().any(|g| g == name) {
            all.push(name.to_string());
        }
    }
    all
}

#[derive(Debug, Clone)]
struct SiteHello {
    to: SocketAddr,
    name: String,
    at: Instant,
    answered: bool,
}

#[derive(Debug, Default)]
struct SitePoolState {
    cut: HashMap<String, SystemTime>,
    doubt: Option<String>,
    once: HashMap<String, SystemTime>,
    hellos: Vec<SiteHello>,
    /// Per-server known ports (own + spare), with last-answered port first.
    ports: HashMap<String, Vec<u16>>,
    /// Per-server spare ports announced via `FIELD_SPARE` or `FIELD_PORTS` behind `0`.
    spare: HashMap<String, Vec<u16>>,
    /// Per-server consecutive unanswered handshake count for `SITE_TRIES` rotation.
    unanswered: HashMap<String, usize>,
    /// Per-server alternate-port rotation cursor (`dialPlan.turn`).
    turn: HashMap<String, usize>,
    /// Per-flow-kind (e.g. `"quic"`, `"tls"`) early flow-cut tracking (`tsubasa v313.90` + `v314.03`).
    fars: HashMap<String, Far>,
    /// Per `(kind, at_port(name, port))` guard-band timestamp for odd/early cuts (`relay/sites.go:odd`).
    odd: HashMap<String, SystemTime>,
}

/// Thread-safe 29-site SNI pool, 24h cut-off tracker, flow-cut `Far` tracker, and spare-port planner.
#[derive(Default)]
pub struct SitePool {
    state: Mutex<SitePoolState>,
}

/// Upstream-aligned alias for [`SitePool`].
pub type SiteChooser = SitePool;

impl SitePool {
    pub fn new() -> Self {
        Self::default()
    }

    fn purge_expired(map: &mut HashMap<String, SystemTime>, now: SystemTime) {
        map.retain(|_, &mut at| {
            now.duration_since(at)
                .map_or(true, |elapsed| elapsed <= SITE_CUT_FOR)
        });
    }

    /// Returns currently active (non-expired) cut-off SNI names and timestamps.
    pub fn cut_names(&self) -> HashMap<String, SystemTime> {
        self.cut_names_at(SystemTime::now())
    }

    pub fn cut_names_at(&self, now: SystemTime) -> HashMap<String, SystemTime> {
        let mut st = self.state.lock();
        Self::purge_expired(&mut st.cut, now);
        st.cut.clone()
    }

    pub fn is_cut(&self, name: &str) -> bool {
        self.is_cut_at(name, SystemTime::now())
    }

    pub fn is_cut_at(&self, name: &str, now: SystemTime) -> bool {
        let mut st = self.state.lock();
        Self::purge_expired(&mut st.cut, now);
        st.cut.contains_key(name)
    }

    /// Returns candidate SNI names in priority order matching Go `Sites.names`.
    /// - When `given` is non-empty, not cut/doubted, and `unanswered < SITE_TRIES`, returns `[given]`.
    /// - Otherwise returns the deterministic HMAC-SHA256 ordering (with `given` prepended if set),
    ///   filtering out 24h cut-off and doubted names (falling back to the full list if all are cut).
    pub fn names(&self, given: &str, psk: &[u8], server: &str, unanswered: usize) -> Vec<String> {
        self.names_at(given, psk, server, unanswered, SystemTime::now())
    }

    pub fn names_at(
        &self,
        given: &str,
        psk: &[u8],
        server: &str,
        unanswered: usize,
        now: SystemTime,
    ) -> Vec<String> {
        let (cut, doubt) = {
            let mut st = self.state.lock();
            Self::purge_expired(&mut st.cut, now);
            (st.cut.clone(), st.doubt.clone())
        };
        let is_off = |name: &str| cut.contains_key(name) || doubt.as_deref() == Some(name);
        let givens = given_names(given);
        if !givens.is_empty() && unanswered < SITE_TRIES.saturating_mul(givens.len()).max(SITE_TRIES) {
            let active_given: Vec<String> = givens.into_iter().filter(|n| !is_off(n)).collect();
            if !active_given.is_empty() {
                return active_given;
            }
        }
        let all = ordered_site_names(given, psk, server);
        let on: Vec<String> = all.iter().filter(|n| !is_off(n)).cloned().collect();
        if !on.is_empty() {
            on
        } else {
            all
        }
    }

    /// Redacts user-given site names for log output (`tsubasa v313.90`).
    pub fn said(&self, name: &str, given: &str) -> String {
        said(name, given)
    }

    /// Records that a flow of `kind` (e.g. `"quic"` or `"tls"`) died early after carrying `n` datagrams.
    pub fn cut(&self, kind: &str, n: u16) {
        let mut st = self.state.lock();
        st.fars.entry(kind.to_ascii_lowercase()).or_default().cut(n);
    }

    /// Port-aware flow-cut attribution with `odd` guard band (`relay/sites.go:cut`, `v314.03`).
    ///
    /// - Keys `Far.on` / `Far.off` by `at_port(name, port)`.
    /// - `early = rule && n < 2 * spends(usual)` (used/reused port cut far before normal)
    /// - `past = rule && n >= 2 * usual` (unrelated later outage)
    /// - A single odd/early cut or first cut of a known-working (`on`) site records `odd` and
    ///   retries immediately instead of blacklisting the site for 24 hours.
    #[allow(clippy::too_many_arguments)]
    pub fn cut_at_port(
        &self,
        kind: &str,
        name: &str,
        port: u16,
        n: u16,
        begun: SystemTime,
        fell: SystemTime,
    ) {
        let kind_k = kind.to_ascii_lowercase();
        let norm_name = name.trim().trim_matches('.').to_ascii_lowercase();
        let at = at_port(&norm_name, port);
        let odd_key = format!("{kind_k}\0{at}");

        let mut st = self.state.lock();
        let odd_since = st.odd.get(&odd_key).copied();
        let f = st.fars.entry(kind_k).or_default();
        f.purge_expired(fell);
        if f.at.is_some_and(|prev| prev > begun) {
            return;
        }
        f.at = Some(fell);
        let (usual, rule) = f.count();
        let early = rule && (n as u32) < 2u32.saturating_mul(spends(usual) as u32);
        let past = rule && (n as u32) >= 2u32.saturating_mul(usual as u32);
        if n > 0 && !past && (!early || norm_name.is_empty()) {
            if f.cuts.len() >= CUTS_KEPT {
                f.cuts.remove(0);
            }
            f.cuts.push(n);
        }
        let on = f.on.contains_key(&at);
        if norm_name.is_empty() || n >= FLOW_GOES_ON || past {
            return;
        }
        if odd_since.is_none() && (early || on) {
            st.odd.insert(odd_key, fell);
            return;
        }
        f.on.remove(&at);
        if early {
            let since = odd_since.unwrap_or(fell);
            let span = fell.duration_since(since).unwrap_or(Duration::ZERO);
            let off_at = if span >= SITE_CUT_FOR {
                fell
            } else {
                fell.checked_sub(SITE_CUT_FOR - span).unwrap_or(SystemTime::UNIX_EPOCH)
            };
            f.off.insert(at, off_at);
        } else {
            f.off.insert(at, fell);
            st.odd.remove(&odd_key);
        }
    }

    /// Records that a flow of `kind` survived at least `FLOW_GOES_ON` datagrams, clearing cut memory.
    pub fn goes_on(&self, kind: &str, n: u16) {
        let mut st = self.state.lock();
        if let Some(f) = st.fars.get_mut(&kind.to_ascii_lowercase()) {
            f.goes_on(n);
        }
    }

    /// Port-aware flow survival attribution (`relay/sites.go:goesOn`, `v314.03`).
    /// Returns whether early-cut rule was active (`rule == true`).
    pub fn goes_on_at_port(&self, kind: &str, name: &str, port: u16) -> bool {
        self.goes_on_at_port_at(kind, name, port, SystemTime::now())
    }

    pub fn goes_on_at_port_at(
        &self,
        kind: &str,
        name: &str,
        port: u16,
        now: SystemTime,
    ) -> bool {
        let kind_k = kind.to_ascii_lowercase();
        let norm_name = name.trim().trim_matches('.').to_ascii_lowercase();
        let at = at_port(&norm_name, port);
        let odd_key = format!("{kind_k}\0{at}");
        let mut st = self.state.lock();
        let f = st.fars.entry(kind_k).or_default();
        f.purge_expired(now);
        let (_, rule) = f.count();
        if !rule {
            f.cuts.clear();
        }
        if !norm_name.is_empty() {
            f.on.insert(at.clone(), now);
            f.off.remove(&at);
        }
        st.odd.remove(&odd_key);
        rule
    }

    /// Returns whether `name` is recorded as working (`on`) for `(kind, port)` within 24h.
    pub fn is_on_at_port(&self, kind: &str, name: &str, port: u16, now: SystemTime) -> bool {
        let at = at_port(name, port);
        let mut st = self.state.lock();
        let Some(f) = st.fars.get_mut(&kind.to_ascii_lowercase()) else {
            return false;
        };
        f.purge_expired(now);
        f.on.contains_key(&at)
    }

    /// Returns whether `name` is currently avoided (`off`) for `(kind, port)` within 24h.
    pub fn is_off_at_port(&self, kind: &str, name: &str, port: u16, now: SystemTime) -> bool {
        let at = at_port(name, port);
        let mut st = self.state.lock();
        let Some(f) = st.fars.get_mut(&kind.to_ascii_lowercase()) else {
            return false;
        };
        f.purge_expired(now);
        f.off.contains_key(&at)
    }

    /// Port-aware candidate SNI selection (`relay/flows.go:knows`, `v313.91` + `v314.03`):
    /// - Immediately prioritizes newly supplied `given` names not marked `off` at `port`, even when
    ///   previous names were all cut off under an active early-cut rule.
    /// - Prefers known-good (`on`) sites at `port`, then fresh/given sites, avoiding `off` at `port`.
    pub fn names_for_port(
        &self,
        kind: &str,
        given: &str,
        port: u16,
        psk: &[u8],
        server: &str,
        unanswered: usize,
    ) -> Vec<String> {
        self.names_for_port_at(kind, given, port, psk, server, unanswered, SystemTime::now())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn names_for_port_at(
        &self,
        kind: &str,
        given: &str,
        port: u16,
        psk: &[u8],
        server: &str,
        unanswered: usize,
        now: SystemTime,
    ) -> Vec<String> {
        let (cut, doubt, far) = {
            let mut st = self.state.lock();
            Self::purge_expired(&mut st.cut, now);
            let far = {
                let f = st
                    .fars
                    .entry(kind.to_ascii_lowercase())
                    .or_default();
                f.purge_expired(now);
                f.clone()
            };
            (st.cut.clone(), st.doubt.clone(), far)
        };
        let is_cut = |n: &str| cut.contains_key(n) || doubt.as_deref() == Some(n);
        let (_, rule) = far.count();
        let givens = given_names(given);
        // v313.91: any newly given name not marked off at this port is tried at once!
        let fresh_given: Vec<String> = givens
            .iter()
            .filter(|n| !is_cut(n) && !far.off.contains_key(&at_port(n, port)))
            .cloned()
            .collect();
        let eff_unanswered = if rule && fresh_given.is_empty() {
            unanswered.max(SITE_TRIES.saturating_mul(givens.len()))
        } else {
            unanswered
        };

        let base = self.names_at(given, psk, server, eff_unanswered, now);
        let mut on_list = Vec::new();
        let mut fresh_list = Vec::new();
        let mut off_list = Vec::new();
        for name in base {
            let key = at_port(&name, port);
            if far.on.contains_key(&key) {
                on_list.push(name);
            } else if far.off.contains_key(&key) {
                off_list.push(name);
            } else {
                fresh_list.push(name);
            }
        }
        // If user supplied a newly given name that is fresh at this port, try it immediately
        // ahead of older off entries (or alongside on entries).
        if !fresh_given.is_empty() && on_list.is_empty() {
            return fresh_given;
        }
        let mut out = on_list;
        out.extend(fresh_list);
        if out.is_empty() {
            out = off_list;
        }
        out
    }

    /// Returns the learned early-cut datagram limit for `kind`, or `0` on healthy lines.
    pub fn far(&self, kind: &str) -> u16 {
        let st = self.state.lock();
        st.fars
            .get(&kind.to_ascii_lowercase())
            .map_or(0, Far::far)
    }

    /// Selects the SNI for a handshake attempt (`nth` = consecutive unanswered attempt index).
    pub fn pick_site(&self, given: &str, psk: &[u8], server: &str, nth: usize) -> String {
        let list = self.names(given, psk, server, nth);
        list[nth % list.len()].clone()
    }

    /// Selects the SNI for a path's flow (`relay/sites.go:siteOf`).
    /// - Keeps `current_site` if non-empty and not cut off.
    /// - When `peer_elsewhere` (`CAP_ELSEWHERE`) is true, each path `0..N` selects its own
    ///   distinct site from the pool (`names[(nth + path) % len]`); otherwise all paths share path 0's site.
    #[allow(clippy::too_many_arguments)]
    pub fn site_for_path(
        &self,
        given: &str,
        psk: &[u8],
        server: &str,
        current_site: &str,
        nth: usize,
        path: u8,
        peer_elsewhere: bool,
    ) -> String {
        let list = self.names(given, psk, server, 0);
        let cur = current_site.trim();
        if !cur.is_empty() && list.iter().any(|n| n == cur) {
            return cur.to_string();
        }
        let eff_path = if peer_elsewhere { path as usize } else { 0 };
        list[(nth + eff_path) % list.len()].clone()
    }

    /// Records a sent hello for later silence attribution (`relay/sites.go:went`).
    pub fn note_hello_sent(&self, to: SocketAddr, name: &str) {
        self.note_hello_sent_at(to, name, Instant::now());
    }

    pub fn note_hello_sent_at(&self, to: SocketAddr, name: &str, now: Instant) {
        let mut st = self.state.lock();
        st.hellos
            .retain(|h| now.saturating_duration_since(h.at) <= SITE_KEPT);
        st.hellos.push(SiteHello {
            to,
            name: name.to_string(),
            at: now,
            answered: false,
        });
    }

    /// Marks the most recent matching hello as answered (`relay/sites.go:answered`).
    pub fn note_hello_answered(&self, to: SocketAddr, name: &str) {
        let mut st = self.state.lock();
        for h in st.hellos.iter_mut().rev() {
            if h.to == to && h.name == name {
                h.answered = true;
                return;
            }
        }
    }

    /// Returns the SNI whose hello went to `to` just before silence started at `since`
    /// (and whether that hello itself was answered), matching `relay/sites.go:behind`.
    pub fn behind(
        &self,
        to: SocketAddr,
        arrived: Option<Instant>,
        since: Instant,
    ) -> Option<(String, bool)> {
        let st = self.state.lock();
        let lower_bound = arrived.and_then(|a| a.checked_sub(SITE_BEHIND));
        let mut found: Option<(String, bool)> = None;
        for h in &st.hellos {
            if h.to != to || h.at > since {
                continue;
            }
            if let Some(lb) = lower_bound {
                if h.at < lb {
                    continue;
                }
            }
            if h.answered || found.is_none() {
                found = Some((h.name.clone(), h.answered));
            }
        }
        found
    }

    /// Temporarily excludes `name` while probing an alternate port (`relay/sites.go:doubts`).
    pub fn set_doubt(&self, name: Option<&str>) {
        self.state.lock().doubt = name.filter(|s| !s.is_empty()).map(str::to_string);
    }

    /// Reports whether `name` caused an unanswered-hello silence for a second time within 24h (`relay/sites.go:again`).
    pub fn note_again(&self, name: &str) -> bool {
        self.note_again_at(name, SystemTime::now())
    }

    pub fn note_again_at(&self, name: &str, now: SystemTime) -> bool {
        let mut st = self.state.lock();
        Self::purge_expired(&mut st.once, now);
        if st.once.contains_key(name) {
            return true;
        }
        st.once.insert(name.to_string(), now);
        false
    }

    /// Marks `name` as cut off for 24 hours (`relay/sites.go:refuse`).
    pub fn refuse(&self, name: &str) {
        self.refuse_at(name, SystemTime::now());
    }

    pub fn refuse_at(&self, name: &str, now: SystemTime) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let mut st = self.state.lock();
        st.cut.insert(name.to_string(), now);
        Self::purge_expired(&mut st.cut, now);
    }

    /// Records the server's own listening ports and spare ports (`FIELD_SPARE` / `FIELD_PORTS`).
    pub fn learn_ports(&self, server: &str, own_ports: &[u16], spare_ports: &[u16]) {
        let mut st = self.state.lock();
        if st.ports.len() > 256 {
            st.ports.clear();
            st.spare.clear();
        }
        if !spare_ports.is_empty() {
            let entry = st.spare.entry(server.to_string()).or_default();
            entry.clear();
            for &p in spare_ports {
                if p > 0 && !entry.contains(&p) {
                    entry.push(p);
                }
            }
        }
        let mut combined = st.ports.get(server).cloned().unwrap_or_default();
        for &p in own_ports.iter().chain(spare_ports.iter()) {
            if p > 0 && !combined.contains(&p) {
                combined.push(p);
            }
        }
        if !combined.is_empty() {
            st.ports.insert(server.to_string(), combined);
        }
    }

    /// Records that `port` answered for `server`, promoting it to the front of known ports.
    pub fn note_answered_port(&self, server: &str, port: u16) {
        if port == 0 {
            return;
        }
        let mut st = self.state.lock();
        let entry = st.ports.entry(server.to_string()).or_default();
        entry.retain(|&p| p != port);
        entry.insert(0, port);
    }

    /// Returns spare ports learned for `server` from `FIELD_SPARE` / `FIELD_PORTS`.
    pub fn spare_ports_for(&self, server: &str) -> Vec<u16> {
        self.state
            .lock()
            .spare
            .get(server)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns all known ports (own + spare) for `server`.
    pub fn known_ports_for(&self, server: &str) -> Vec<u16> {
        self.state
            .lock()
            .ports
            .get(server)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns the next alternate port for `server` distinct from `avoid_port` (`relay/dialports.go:beside`).
    pub fn next_alt_port(&self, server: &str, avoid_port: u16) -> Option<u16> {
        let mut st = self.state.lock();
        let mut candidates = Vec::new();
        if let Some(sp) = st.spare.get(server) {
            for &p in sp {
                if p != 0 && p != avoid_port && !candidates.contains(&p) {
                    candidates.push(p);
                }
            }
        }
        if let Some(known) = st.ports.get(server) {
            for &p in known {
                if p != 0 && p != avoid_port && !candidates.contains(&p) {
                    candidates.push(p);
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }
        let turn = st.turn.entry(server.to_string()).or_insert(0);
        let picked = candidates[*turn % candidates.len()];
        *turn = turn.wrapping_add(1);
        Some(picked)
    }

    /// Returns consecutive unanswered handshake count for `server`.
    pub fn unanswered_for(&self, server: &str) -> usize {
        self.state
            .lock()
            .unanswered
            .get(server)
            .copied()
            .unwrap_or(0)
    }

    /// Increments and returns the consecutive unanswered handshake count for `server`.
    pub fn note_unanswered(&self, server: &str) -> usize {
        let mut st = self.state.lock();
        let c = st.unanswered.entry(server.to_string()).or_insert(0);
        *c = c.saturating_add(1);
        *c
    }

    /// Resets the consecutive unanswered handshake counter for `server` after a reply.
    pub fn reset_unanswered(&self, server: &str) {
        self.state.lock().unanswered.remove(server);
    }
}
