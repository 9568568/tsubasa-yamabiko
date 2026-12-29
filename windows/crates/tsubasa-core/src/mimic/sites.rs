// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! 29-site Akamai HTTP/3 SNI pool & blocked-SNI rotation matching Go `relay/sites.go` & `relay/dialports.go`
//! (`tsubasa v313.70`, `CapElsewhere = 1 << 22`, `PROTOCOL.md §8.8`).

use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::Sha256;
use std::collections::HashMap;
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

/// Returns the deterministic 29-site ordering for `(psk, server)`, prepending `given`
/// (deduplicated) if non-empty. Matches Go `relay/sites.go:names` byte-for-byte.
pub fn ordered_site_names(given: &str, psk: &[u8], server: &str) -> Vec<String> {
    let mut keyed: Vec<([u8; 32], &'static str)> = SITE_NAMES
        .iter()
        .map(|&name| (site_draw_key(psk, server, name), name))
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));

    let given = given.trim();
    let mut all = Vec::with_capacity(SITE_NAMES.len() + usize::from(!given.is_empty()));
    if !given.is_empty() {
        all.push(given.to_string());
    }
    for (_, name) in keyed {
        if name != given {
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
}

/// Thread-safe 29-site SNI pool, 24h cut-off tracker, and spare-port planner (`relay/sites.go`).
#[derive(Default)]
pub struct SitePool {
    state: Mutex<SitePoolState>,
}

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
        let given = given.trim();
        if !given.is_empty() && !is_off(given) && unanswered < SITE_TRIES {
            return vec![given.to_string()];
        }
        let all = ordered_site_names(given, psk, server);
        let on: Vec<String> = all.iter().filter(|n| !is_off(n)).cloned().collect();
        if !on.is_empty() {
            on
        } else {
            all
        }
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
