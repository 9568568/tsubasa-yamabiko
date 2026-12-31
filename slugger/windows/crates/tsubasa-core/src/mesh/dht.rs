// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Read-only BitTorrent DHT client (BEP 5 / BEP 43 / BEP 44) for serverless NAT rendezvous
//! (`third_party/tsubasa/internal/dht/{bencode,dht}.go`).

use crate::crypto::{dht_sha1_target, mesh_ed25519_sign, mesh_ed25519_verify};
use ed25519_dalek::SigningKey;
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const DHT_ENTRIES: &[&str] = &[
    "router.bittorrent.com:6881",
    "router.utorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
];

/// Direct IPv4 fallback seeds for the 4 official BitTorrent DHT bootstrap routers.
pub const DHT_FALLBACK_IPS: &[&str] = &[
    "87.98.162.88:6881",
    "212.129.33.59:6881",
    "185.157.221.247:25401",
    "52.72.53.129:6881",
    "52.72.45.48:6881",
];

pub const DHT_MOST_BYTES: usize = 996;
const COPIES: usize = 8;
const WIDE: usize = 12;
const SLOW: Duration = Duration::from_millis(300);
const LATE: Duration = Duration::from_millis(600);
const MOST_QUERIES: usize = 100 - COPIES; // 92
const WITHIN: Duration = Duration::from_secs(8);
const KEEPS: usize = 100;
const FEW: usize = 4; // of the copies are asked by Again (`dht.go:few`)
const MUTE: usize = 3; // silent polls in a row before dropping keeper (`dht.go:mute`)

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DhtError {
    #[error("dht: no node answers")]
    Alone,
    #[error("dht: nothing is there")]
    NoneFound,
    #[error("dht: what is there is newer")]
    Newer,
    #[error("dht: {0}")]
    Invalid(String),
}

// MARK: - Minimal Zero-Alloc-Friendly Bencode Parser (`bencode.go`)

pub fn bencode_cut(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut i = 0usize;
    let mut deep = 0isize;
    while i < b.len() {
        match b[i] {
            b'd' | b'l' => {
                deep += 1;
                i += 1;
            }
            b'e' => {
                deep -= 1;
                if deep < 0 {
                    return None;
                }
                i += 1;
            }
            b'i' => {
                let end = b[i..].iter().position(|&c| c == b'e')?;
                i += end + 1;
            }
            _ => {
                let (_, n) = bencode_head(&b[i..])?;
                if n == 0 {
                    return None;
                }
                i += n;
            }
        }
        if deep == 0 {
            return Some((&b[..i], &b[i..]));
        }
    }
    None
}

pub fn bencode_head(b: &[u8]) -> Option<(&[u8], usize)> {
    let cap = b.len().min(6);
    let colon = b[..cap].iter().position(|&c| c == b':')?;
    if colon < 1 {
        return None;
    }
    let size: usize = std::str::from_utf8(&b[..colon]).ok()?.parse::<u16>().ok()? as usize;
    let total = colon + 1 + size;
    if total > b.len() {
        return None;
    }
    Some((&b[colon + 1..total], total))
}

pub fn bencode_text(b: &[u8]) -> Option<&[u8]> {
    let (s, n) = bencode_head(b)?;
    if n > 0 && n == b.len() {
        Some(s)
    } else {
        None
    }
}

pub fn bencode_number(b: &[u8]) -> Option<i64> {
    if b.len() < 3 || b[0] != b'i' || b[b.len() - 1] != b'e' {
        return None;
    }
    std::str::from_utf8(&b[1..b.len() - 1]).ok()?.parse().ok()
}

pub fn bencode_dict(b: &[u8]) -> Option<HashMap<String, Vec<u8>>> {
    if b.is_empty() || b[0] != b'd' {
        return None;
    }
    let mut rest = &b[1..];
    let mut map = HashMap::new();
    while !rest.is_empty() && rest[0] != b'e' {
        let (name, n) = bencode_head(rest)?;
        let (val, after) = bencode_cut(&rest[n..])?;
        let key = std::str::from_utf8(name).ok()?.to_string();
        map.insert(key, val.to_vec());
        rest = after;
    }
    if rest.is_empty() {
        return None;
    }
    Some(map)
}

pub fn compact_addr_v4(b: &[u8]) -> Option<SocketAddrV4> {
    if b.len() < 6 {
        return None;
    }
    let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    let port = u16::from_be_bytes([b[4], b[5]]);
    Some(SocketAddrV4::new(ip, port))
}

fn plain_v4(sa: SocketAddr) -> Option<SocketAddrV4> {
    match sa.ip() {
        IpAddr::V4(v4) => Some(SocketAddrV4::new(v4, sa.port())),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| SocketAddrV4::new(v4, sa.port())),
    }
}

/// Exact parity with `internal/dht/bencode.go:public`.
pub fn is_public_dht_addr(sa: SocketAddrV4) -> bool {
    let ip = *sa.ip();
    if sa.port() == 0
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
    {
        return false;
    }
    let o = ip.octets();
    // 0.0.0.0/8, 100.64.0.0/10, 198.18.0.0/15, 240.0.0.0/4
    if o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        || o[0] >= 240
    {
        return false;
    }
    true
}

/// Canonical BEP 44 signed buffer: `3:seqi<seq>e1:v<bencoded_v>`.
pub fn bep44_signed_payload(seq: i64, encoded_v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + encoded_v.len());
    out.extend_from_slice(format!("3:seqi{seq}e1:v").as_bytes());
    out.extend_from_slice(encoded_v);
    out
}

/// Verifies a BEP 44 mutable item inside a KRPC `r` dictionary.
pub fn verify_bep44_item(says: &HashMap<String, Vec<u8>>, pub_key: &[u8; 32]) -> Option<(Vec<u8>, i64)> {
    let k = bencode_text(says.get("k")?)?;
    let sig = bencode_text(says.get("sig")?)?;
    let seq = bencode_number(says.get("seq")?)?;
    let raw_v_benc = says.get("v")?;
    let v = bencode_text(raw_v_benc)?;
    if k != pub_key || sig.len() != 64 {
        return None;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig);
    let msg = bep44_signed_payload(seq, raw_v_benc);
    if mesh_ed25519_verify(pub_key, &msg, &sig_arr) {
        Some((v.to_vec(), seq))
    } else {
        None
    }
}

/// Builds a read-only BEP 43 KRPC query (`ro=1`).
pub fn build_ro_query(self_id: &[u8; 20], tx: &[u8; 4], verb: &str, args_rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + args_rest.len());
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(self_id);
    out.extend_from_slice(args_rest);
    out.extend_from_slice(format!("e1:q{}:{verb}2:roi1e1:t4:", verb.len()).as_bytes());
    out.extend_from_slice(tx);
    out.extend_from_slice(b"1:y1:qe");
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct QuestionKey {
    to: SocketAddrV4,
    tx: [u8; 4],
}

#[derive(Clone, Copy)]
struct Host {
    at: SocketAddrV4,
    id: [u8; 20],
}

struct Asked {
    at: Instant,
    tx: mpsc::UnboundedSender<Answer>,
}

struct Answer {
    from: SocketAddrV4,
    says: Option<HashMap<String, Vec<u8>>>,
}

#[derive(Clone, Copy)]
struct Keeper {
    at: SocketAddrV4,
    silent: usize,
}

struct Inner {
    out: HashMap<QuestionKey, Asked>,
    known: Vec<Host>,
    seen: Vec<SocketAddrV4>,
    near: HashMap<[u8; 20], Vec<Keeper>>,
}

pub type DhtSendFn = Arc<dyn Fn(SocketAddr, &[u8]) + Send + Sync>;

/// Read-only BEP 5 / BEP 43 / BEP 44 DHT node sharing the caller's UDP door socket.
pub struct DhtNode {
    send: DhtSendFn,
    id: [u8; 20],
    inner: Mutex<Inner>,
}

impl DhtNode {
    pub fn new(send: DhtSendFn, initial_known: &[SocketAddr]) -> Arc<Self> {
        let mut id = [0u8; 20];
        OsRng.fill_bytes(&mut id);
        let mut known = Vec::new();
        for &sa in initial_known {
            if let Some(v4) = plain_v4(sa) {
                if is_public_dht_addr(v4) {
                    known.push(Host {
                        at: v4,
                        id: [0u8; 20],
                    });
                }
            }
        }
        Arc::new(Self {
            send,
            id,
            inner: Mutex::new(Inner {
                out: HashMap::new(),
                known,
                seen: Vec::new(),
                near: HashMap::new(),
            }),
        })
    }

    pub fn known(&self) -> Vec<SocketAddr> {
        self.inner
            .lock()
            .known
            .iter()
            .map(|h| SocketAddr::V4(h.at))
            .collect()
    }

    /// Returns the reflexive addresses reported by answering DHT nodes, most recent first (`dht.Node.Seen`).
    pub fn seen_addresses(&self) -> Vec<SocketAddr> {
        self.inner
            .lock()
            .seen
            .iter()
            .map(|&a| SocketAddr::V4(a))
            .collect()
    }

    /// Opportunistic STUN consensus from BEP 5 compact `ip` reflection fields (`dht.Node.Seen`).
    pub fn seen(&self) -> Option<SocketAddrV4> {
        let guard = self.inner.lock();
        if guard.seen.is_empty() {
            return None;
        }
        let mut votes: HashMap<SocketAddrV4, usize> = HashMap::new();
        let mut best: Option<(SocketAddrV4, usize)> = None;
        for &a in &guard.seen {
            let c = votes.entry(a).or_insert(0);
            *c += 1;
            if best.is_none_or(|(_, bc)| *c > bc) {
                best = Some((a, *c));
            }
        }
        let (addr, count) = best?;
        if count > 2 && 2 * count > guard.seen.len() {
            Some(addr)
        } else {
            None
        }
    }

    /// Consumes a UDP packet if it is a DHT KRPC packet.
    /// Incoming queries (`y == "q"`) are silently dropped (BEP 43 read-only).
    pub fn take(&self, from: SocketAddr, pkt: &[u8]) -> bool {
        if pkt.is_empty() || pkt[0] != b'd' {
            return false;
        }
        let Some(d) = bencode_dict(pkt) else {
            return false;
        };
        if let Some(y) = d.get("y").and_then(|v| bencode_text(v)) {
            if y == b"q" {
                return true; // BEP 43: silently ignore incoming queries
            }
        }
        let Some(t) = d.get("t").and_then(|v| bencode_text(v)) else {
            return false;
        };
        if t.len() != 4 {
            return false;
        }
        let Some(from_v4) = plain_v4(from) else {
            return false;
        };
        let mut tx_arr = [0u8; 4];
        tx_arr.copy_from_slice(t);
        let qk = QuestionKey {
            to: from_v4,
            tx: tx_arr,
        };

        let mut guard = self.inner.lock();
        let Some(asked) = guard.out.remove(&qk) else {
            return false;
        };
        let says = d.get("r").and_then(|v| bencode_dict(v));
        if let Some(ref r) = says {
            if let Some(own) = r.get("id").and_then(|v| bencode_text(v)) {
                if own.len() == 20 {
                    let mut own_id = [0u8; 20];
                    own_id.copy_from_slice(own);
                    guard.known.retain(|h| h.at != from_v4);
                    guard.known.insert(0, Host { at: from_v4, id: own_id });
                    guard.known.truncate(KEEPS);
                }
            }
        }
        if let Some(ip_b) = d.get("ip").and_then(|v| bencode_text(v)) {
            if let Some(reflected) = compact_addr_v4(ip_b) {
                guard.seen.insert(0, reflected);
                guard.seen.truncate(2 * COPIES);
            }
        }
        let _ = asked.tx.send(Answer { from: from_v4, says });
        true
    }

    fn ask(
        &self,
        to: SocketAddrV4,
        ans_tx: mpsc::UnboundedSender<Answer>,
        verb: &str,
        rest: &[u8],
    ) {
        let mut tx = [0u8; 4];
        OsRng.fill_bytes(&mut tx);
        let qk = QuestionKey { to, tx };
        self.inner.lock().out.insert(
            qk,
            Asked {
                at: Instant::now(),
                tx: ans_tx,
            },
        );
        let pkt = build_ro_query(&self.id, &tx, verb, rest);
        (self.send)(SocketAddr::V4(to), &pkt);
    }

    /// Fetches the newest valid BEP 44 mutable item signed by `pub_key` and caches
    /// the nearest keepers for lightweight `again()` polling (`dht.Node.Get`).
    pub async fn get(&self, pub_key: &[u8; 32]) -> Result<(Vec<u8>, i64), DhtError> {
        let place = self.look(pub_key).await?;
        let target = dht_sha1_target(&[pub_key]);
        let near: Vec<Keeper> = place
            .near
            .iter()
            .map(|s| Keeper {
                at: s.at,
                silent: 0,
            })
            .collect();
        {
            let mut guard = self.inner.lock();
            if guard.near.len() > KEEPS {
                guard.near.clear();
            }
            guard.near.insert(target, near);
        }
        match place.v {
            Some(v) => Ok((v, place.seq)),
            None => Err(DhtError::NoneFound),
        }
    }

    /// Polls up to `FEW` (4) cached nearest keepers for `pub_key` in round-robin order (`dht.Node.Again`),
    /// dropping keepers silent for `MUTE` (3) consecutive polls. Returns `DhtError::Alone` if none
    /// answered or no cached keepers remain (caller should fall back to `get`).
    pub async fn again(&self, pub_key: &[u8; 32]) -> Result<(Vec<u8>, i64), DhtError> {
        let target = dht_sha1_target(&[pub_key]);
        let ask: Vec<Keeper> = {
            let mut guard = self.inner.lock();
            let Some(near) = guard.near.get_mut(&target) else {
                return Err(DhtError::Alone);
            };
            let take = FEW.min(near.len());
            if take == 0 {
                return Err(DhtError::Alone);
            }
            near.drain(..take).collect()
        };

        let (ans_tx, mut ans_rx) = mpsc::unbounded_channel();
        let mut rest = Vec::with_capacity(11 + 20);
        rest.extend_from_slice(b"6:target20:");
        rest.extend_from_slice(&target);
        for k in &ask {
            self.ask(k.at, ans_tx.clone(), "get", &rest);
        }

        let mut told = HashSet::new();
        let mut best_v: Option<Vec<u8>> = None;
        let mut best_seq = 0i64;
        let deadline = tokio::time::Instant::now() + LATE;
        for _ in 0..ask.len() {
            match tokio::time::timeout_at(deadline, ans_rx.recv()).await {
                Ok(Some(a)) => {
                    told.insert(a.from);
                    if let Some(ref says) = a.says {
                        if let Some((w, at)) = verify_bep44_item(says, pub_key) {
                            if best_v.is_none() || at > best_seq {
                                best_v = Some(w);
                                best_seq = at;
                            }
                        }
                    }
                }
                _ => break,
            }
        }

        {
            let mut guard = self.inner.lock();
            let entry = guard.near.entry(target).or_default();
            for mut k in ask {
                if told.contains(&k.at) {
                    k.silent = 0;
                } else {
                    k.silent += 1;
                }
                if k.silent < MUTE {
                    entry.push(k);
                }
            }
        }

        if let Some(v) = best_v {
            Ok((v, best_seq))
        } else if told.is_empty() {
            Err(DhtError::Alone)
        } else {
            Err(DhtError::NoneFound)
        }
    }

    /// Stores a BEP 44 mutable item signed by `ed_seed` on up to `COPIES` (8) closest nodes.
    pub async fn put<F>(&self, ed_seed: &[u8; 32], say: F) -> Result<usize, DhtError>
    where
        F: FnOnce() -> Option<(i64, Vec<u8>)>,
    {
        let pub_key = SigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
        let place = self.look(&pub_key).await?;
        let Some((seq, val)) = say() else {
            return Ok(0);
        };
        if val.len() > DHT_MOST_BYTES {
            return Err(DhtError::Invalid(format!(
                "{} bytes do not fit (max {DHT_MOST_BYTES})",
                val.len()
            )));
        }
        if let Some(ref existing) = place.v {
            if place.seq > seq || (place.seq == seq && existing != &val) {
                return Err(DhtError::Newer);
            }
        }

        let mut benc_v = Vec::with_capacity(16 + val.len());
        benc_v.extend_from_slice(format!("{}:", val.len()).as_bytes());
        benc_v.extend_from_slice(&val);
        let sig = mesh_ed25519_sign(ed_seed, &bep44_signed_payload(seq, &benc_v));

        let (ans_tx, mut ans_rx) = mpsc::unbounded_channel();
        for s in &place.near {
            let mut rest = Vec::with_capacity(160 + s.token.len() + benc_v.len());
            rest.extend_from_slice(b"1:k32:");
            rest.extend_from_slice(&pub_key);
            rest.extend_from_slice(format!("3:seqi{seq}e3:sig64:").as_bytes());
            rest.extend_from_slice(&sig);
            rest.extend_from_slice(format!("5:token{}:", s.token.len()).as_bytes());
            rest.extend_from_slice(&s.token);
            rest.extend_from_slice(b"1:v");
            rest.extend_from_slice(&benc_v);
            self.ask(s.at, ans_tx.clone(), "put", &rest);
        }

        let mut kept = 0usize;
        let deadline = tokio::time::Instant::now() + LATE;
        for _ in 0..place.near.len() {
            match tokio::time::timeout_at(deadline, ans_rx.recv()).await {
                Ok(Some(a)) => {
                    if a.says.is_some() {
                        kept += 1;
                    }
                }
                _ => break,
            }
        }
        if kept == 0 {
            Err(DhtError::Alone)
        } else {
            Ok(kept)
        }
    }

    async fn look(&self, pub_key: &[u8; 32]) -> Result<LookPlace, DhtError> {
        let target = dht_sha1_target(&[pub_key]);
        let mut spots: Vec<Spot> = Vec::new();
        let mut by_slash24: HashMap<[u8; 3], usize> = HashMap::new();

        let slash24 = |sa: SocketAddrV4| -> [u8; 3] {
            let o = sa.ip().octets();
            [o[0], o[1], o[2]]
        };

        let add_host = |spots: &mut Vec<Spot>,
                        by_slash24: &mut HashMap<[u8; 3], usize>,
                        h: Host| {
            if !is_public_dht_addr(h.at) {
                return;
            }
            let net = slash24(h.at);
            if let Some(&idx) = by_slash24.get(&net) {
                let s = &mut spots[idx];
                if s.host.at == h.at && s.host.id == [0u8; 20] && s.asked.is_none() {
                    s.host.id = h.id;
                }
            } else {
                let idx = spots.len();
                spots.push(Spot {
                    host: h,
                    asked: None,
                    told: false,
                    token: None,
                });
                by_slash24.insert(net, idx);
            }
        };

        {
            let mut guard = self.inner.lock();
            guard.out.retain(|_, a| a.at.elapsed() <= WITHIN);
            for &h in &guard.known {
                add_host(&mut spots, &mut by_slash24, h);
            }
        }

        let sort_spots = |spots: &mut Vec<Spot>, by_slash24: &mut HashMap<[u8; 3], usize>| {
            spots.sort_by(|a, b| {
                let a_zero = a.host.id == [0u8; 20];
                let b_zero = b.host.id == [0u8; 20];
                if a_zero || b_zero {
                    return b.host.id.cmp(&a.host.id);
                }
                xor20(a.host.id, target).cmp(&xor20(b.host.id, target))
            });
            by_slash24.clear();
            for (i, s) in spots.iter().enumerate() {
                by_slash24.insert(slash24(s.host.at), i);
            }
        };
        sort_spots(&mut spots, &mut by_slash24);

        let (ans_tx, mut ans_rx) = mpsc::unbounded_channel();
        let mut alone = true;
        let mut best_v: Option<Vec<u8>> = None;
        let mut best_seq = 0i64;
        let overall_deadline = Instant::now() + WITHIN;
        let mut sent = 0usize;

        loop {
            let now = Instant::now();
            if now >= overall_deadline {
                sent = MOST_QUERIES;
            }
            let mut next_idx: Option<usize> = None;
            let mut silent_idxs: Vec<usize> = Vec::new();
            let mut near_idxs: Vec<usize> = Vec::new();
            let mut busy = 0usize;
            let mut waits = 0usize;
            let mut soon = LATE;

            for (idx, s) in spots.iter().enumerate() {
                if let Some(asked_at) = s.asked {
                    if s.token.is_some() {
                        near_idxs.push(idx);
                    } else if s.told {
                        // answered without token
                    } else {
                        let since = now.saturating_duration_since(asked_at);
                        if since < SLOW {
                            busy += 1;
                            waits += 1;
                            soon = soon.min(SLOW - since);
                        } else if since < LATE {
                            waits += 1;
                            soon = soon.min(LATE - since);
                        } else {
                            silent_idxs.push(idx);
                        }
                    }
                } else if next_idx.is_none() {
                    next_idx = Some(idx);
                }
                if near_idxs.len() == COPIES {
                    break;
                }
            }

            if let (Some(idx), true) = (next_idx, busy < WIDE && sent < MOST_QUERIES) {
                let verb = if spots[idx].host.id == [0u8; 20] {
                    "find_node"
                } else {
                    "get"
                };
                spots[idx].asked = Some(Instant::now());
                let mut rest = Vec::with_capacity(11 + 20);
                rest.extend_from_slice(b"6:target20:");
                rest.extend_from_slice(&target);
                self.ask(spots[idx].host.at, ans_tx.clone(), verb, &rest);
                sent += 1;
                continue;
            }
            if waits == 0 {
                if near_idxs.len() < COPIES && !silent_idxs.is_empty() && sent < MOST_QUERIES {
                    for idx in silent_idxs {
                        spots[idx].asked = None;
                    }
                    continue;
                }
                if alone {
                    return Err(DhtError::Alone);
                }
                let near = near_idxs
                    .into_iter()
                    .filter_map(|i| {
                        let s = &spots[i];
                        Some(NearSpot {
                            at: s.host.at,
                            token: s.token.clone()?,
                        })
                    })
                    .collect();
                return Ok(LookPlace {
                    near,
                    v: best_v,
                    seq: best_seq,
                });
            }

            let wait_for = soon.min(overall_deadline.saturating_duration_since(Instant::now()));
            match tokio::time::timeout(wait_for, ans_rx.recv()).await {
                Ok(Some(a)) => {
                    let net = slash24(a.from);
                    if let Some(&idx) = by_slash24.get(&net) {
                        spots[idx].told = true;
                        alone = false;
                        if let Some(ref says) = a.says {
                            if let Some(own) = says.get("id").and_then(|v| bencode_text(v)) {
                                if own.len() == 20 {
                                    let mut own_id = [0u8; 20];
                                    own_id.copy_from_slice(own);
                                    if spots[idx].host.id == [0u8; 20] {
                                        spots[idx].asked = None;
                                        spots[idx].told = false;
                                    }
                                    spots[idx].host.id = own_id;
                                    spots[idx].token = says
                                        .get("token")
                                        .and_then(|v| bencode_text(v))
                                        .map(|t| t.to_vec());
                                    if let Some((v, seq)) = verify_bep44_item(says, pub_key) {
                                        if best_v.is_none() || seq > best_seq {
                                            best_v = Some(v);
                                            best_seq = seq;
                                        }
                                    }
                                    if let Some(mut nodes) =
                                        says.get("nodes").and_then(|v| bencode_text(v))
                                    {
                                        while nodes.len() >= 26 {
                                            let mut nid = [0u8; 20];
                                            nid.copy_from_slice(&nodes[..20]);
                                            if let Some(addr) = compact_addr_v4(&nodes[20..26]) {
                                                add_host(
                                                    &mut spots,
                                                    &mut by_slash24,
                                                    Host { at: addr, id: nid },
                                                );
                                            }
                                            nodes = &nodes[26..];
                                        }
                                    }
                                    sort_spots(&mut spots, &mut by_slash24);
                                }
                            }
                        }
                    }
                }
                Ok(None) => return Err(DhtError::Alone),
                Err(_) => {}
            }
        }
    }
}

fn xor20(mut a: [u8; 20], b: [u8; 20]) -> [u8; 20] {
    for i in 0..20 {
        a[i] ^= b[i];
    }
    a
}

struct Spot {
    host: Host,
    asked: Option<Instant>,
    told: bool,
    token: Option<Vec<u8>>,
}

struct NearSpot {
    at: SocketAddrV4,
    token: Vec<u8>,
}

struct LookPlace {
    near: Vec<NearSpot>,
    v: Option<Vec<u8>>,
    seq: i64,
}
