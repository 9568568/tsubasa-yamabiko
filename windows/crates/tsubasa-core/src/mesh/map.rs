// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Pure deterministic Mesh CRDT state machine (`Map`), rank-ordered `settle()`,
//! 24h 1-machine invitations, scoped guest shares (`Cert.Only`, max 2 relays),
//! deterministic `10.a.b.c` Inside IPv4 synthesis, daily-rotating DHT Whereabouts AEAD,
//! `Ask`/`Do` mutations, and atomic `MeshDir` disk storage.
//!
//! 100% wire-compatible with `third_party/tsubasa/mesh/*.go`.

use crate::mesh::identity::{
    decode_line, encode_line, MeshError, MeshPublic, Network, NodeId, NodeKey, Owner,
    INVITE_LINE_PREFIX, SHARE_LINE_PREFIX,
};
use crate::mesh::wire::{
    append_addr, append_places, good_name, good_what, is_join_line, is_share_line, unmap_ip,
    unmap_sockaddr, Cert, Grant, IpPrefix, LinkStat, Place, Record, Rights, WireReader, ANYWHERE,
    CERT_LABEL, KIND_CERT, KIND_LIST, KIND_RECORD, RECORD_LABEL,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LINE_LEN: usize = 2 * 8 + 2 * 4; // 24 bytes
pub const MAX_PAST: usize = 64;
pub const GUEST_RELAYS: usize = 2;
pub const INVITE_SECRET_LEN: usize = 16;
pub const INVITE_CALLS: usize = 3;
pub const OUT_FOR: Duration = Duration::from_secs(60 * 24 * 3600);
pub const OUT_MOST: usize = 100;

pub const SAY_WHO: Duration = Duration::from_secs(1);
pub const SAY_HOW: Duration = Duration::from_secs(30);
pub const RTT_UNKNOWN: Duration = Duration::from_millis(200);
pub const LEAST_WAIT: Duration = Duration::from_millis(50);
pub const MOST_WAIT: Duration = Duration::from_secs(60);

/// 8-byte state digest (`mesh.Digest`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Digest(pub [u8; 8]);

impl Digest {
    pub fn to_hex(self) -> String {
        let mut s = String::with_capacity(16);
        for b in self.0 {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Default, Debug)]
struct Said {
    raw: Vec<u8>,
    n: u32,
    check: u32,
}

impl Said {
    fn hashed(raw: Vec<u8>, n: u32) -> Self {
        let h = Sha256::digest(&raw);
        let check = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        Self { raw, n, check }
    }

    fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    fn after(&self, other: &Self) -> bool {
        (self.n, self.check) > (other.n, other.check)
    }

    fn same_as(&self, other: &Self) -> bool {
        self.n == other.n && self.check == other.check
    }
}

#[derive(Clone, Debug)]
struct Word {
    said: Said,
    cert: Cert,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Entry {
    pub of: NodeId,
    pub by: NodeId,
}

#[derive(Clone, Debug)]
struct Change {
    was: Digest,
    what: Entry,
}

#[derive(Clone, Debug)]
struct NodeState {
    id: NodeId,
    by: HashMap<NodeId, Word>,
    cert: Cert,
    in_net: bool,
    hint: bool,
    rec: Record,
    rec_raw: Said,
    shared: Option<[u8; 32]>,
}

impl NodeState {
    fn new(id: NodeId) -> Self {
        Self {
            id,
            by: HashMap::new(),
            cert: Cert::default(),
            in_net: false,
            hint: false,
            rec: Record::default(),
            rec_raw: Said::default(),
            shared: None,
        }
    }

    fn is_guest(&self) -> bool {
        self.in_net && self.cert.can.without(Rights::INVITED) == Rights::NONE
    }

    fn reached(&self) -> Option<SocketAddr> {
        if let Some(&first) = self.cert.at.first() {
            return Some(first);
        }
        let mut best: Option<SocketAddr> = None;
        for p in &self.rec.at {
            if !p.seen
                && !p.near
                && crate::mesh::runtime::is_open_ip(p.addr.ip())
                && (best.is_none() || p.addr.is_ipv4())
            {
                best = Some(p.addr);
            }
        }
        best
    }
}

#[derive(Clone, Debug)]
struct Neighbour {
    link: LinkStat,
    have: Digest,
    told: bool,
    owes: HashSet<Entry>,
    shows: HashSet<Entry>,
    due: Option<SystemTime>,
    tries: usize,
}

impl Neighbour {
    fn new(to: NodeId) -> Self {
        Self {
            link: LinkStat {
                to,
                rtt: Duration::ZERO,
                loss: 0.0,
                rate: 0.0,
                via: false,
            },
            have: Digest::default(),
            told: false,
            owes: HashSet::new(),
            shows: HashSet::new(),
            due: None,
            tries: 0,
        }
    }

    fn rtt(&self) -> Duration {
        if self.link.rtt.is_zero() {
            RTT_UNKNOWN
        } else {
            self.link.rtt
        }
    }

    fn wait(&mut self, now: SystemTime) {
        let base = (self.rtt().saturating_mul(2)).max(LEAST_WAIT);
        let shift = self.tries.saturating_sub(4).min(10) as u32;
        let delay = base.saturating_mul(1u32 << shift).min(MOST_WAIT);
        self.due = Some(now + delay);
        self.tries += 1;
    }
}

#[derive(Clone, Debug)]
struct Door {
    key: NodeKey,
    rank: u32,
}

#[derive(Clone, Default)]
struct InsideCache {
    of: HashMap<NodeId, Ipv4Addr>,
    is: HashMap<Ipv4Addr, NodeId>,
}

/// Public snapshot of a node in the Mesh map (`mesh.Node`).
#[derive(Clone, Debug)]
pub struct MeshNode {
    pub id: NodeId,
    pub cert: Cert,
    pub said: Record,
    pub inside_ip: Option<Ipv4Addr>,
}

/// Access kind checked by `Map::may` / `Map::has` (`mesh.Kind`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessKind {
    ItsOwn,
    BehindIt,
    OutOfIt,
    ItsKeeper,
}

/// Outbound map sync packet batch (`mesh.Out`).
#[derive(Clone, Debug)]
pub struct MapOut {
    pub to: NodeId,
    /// Individual raw messages (certs, records, lists) packed to fit within `room`.
    pub msgs: Vec<Vec<u8>>,
}

/// Decrypted DHT whereabouts payload (`mesh.Whereabouts`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Whereabouts {
    pub at: Vec<Place>,
    pub when: SystemTime,
}

/// User/API mutation request (`mesh.Ask`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ask {
    #[serde(rename = "do")]
    pub action: String,
    #[serde(default)]
    pub who: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub can: String,
    #[serde(default)]
    pub behind: Option<Vec<String>>,
    #[serde(default)]
    pub at: Option<Vec<String>>,
    #[serde(default)]
    pub only: Option<Vec<Given>>,
    #[serde(default)]
    pub stay: Vec<String>,
    #[serde(default)]
    pub key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Given {
    pub of: String,
    pub what: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MachineRef {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Answer {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub line: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub with: Vec<MachineRef>,
}

pub type TakenFn = Arc<dyn Fn(Ipv4Addr, NodeId) -> bool + Send + Sync>;

/// Pure deterministic Mesh map (`mesh.Map`).
pub struct MeshMap {
    net: Network,
    key: NodeKey,
    self_id: NodeId,
    nodes: HashMap<NodeId, NodeState>,
    sum: Digest,
    past: Vec<Change>,
    near: HashMap<NodeId, Neighbour>,
    places: Option<InsideCache>,
    taken: Option<TakenFn>,
    door: Option<Door>,
    finds: bool,

    at: Vec<Place>,
    wants: Vec<NodeId>,
    runs: String,
    said: Record,
    spoke: bool,
    over: bool,
    said_at: Option<SystemTime>,
    say_at: Option<SystemTime>,
    clock: SystemTime,
    signed: usize,
}

fn unix_secs(t: SystemTime) -> u32 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn unix_millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn secret_to_key(secret: &[u8]) -> Result<NodeKey, MeshError> {
    let mut h = Sha256::new();
    h.update(b"tsubasa invitation 1|");
    h.update(secret);
    let out = h.finalize();
    NodeKey::from_slice(&out)
}

/// Deterministic `10.a.b.c` address calculation (`mesh/inside.go:addressOf`).
pub fn address_of(k: &MeshPublic, try_idx: u8) -> (Ipv4Addr, bool) {
    let mut h = Sha256::new();
    h.update(b"tsubasa node address 1|");
    h.update(k.sign);
    h.update([try_idx]);
    let sum = h.finalize();
    let ip = Ipv4Addr::new(10, sum[0], sum[1], sum[2]);
    let good = sum[0] != 9 && sum[2] != 0 && sum[2] != 255;
    (ip, good)
}

/// Daily DHT Ed25519 seed + AES-256-GCM key derivation (`mesh/whereabouts.go:spot`).
pub fn whereabouts_spot(shared: &[u8; 32], of: NodeId, day: i64) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(of.as_bytes()), shared);
    let info = format!("tsubasa node whereabouts 1|{day}");
    let mut material = [0u8; 64];
    let _ = hk.expand(info.as_bytes(), &mut material);
    let mut ed_seed = [0u8; 32];
    let mut aead_key = [0u8; 32];
    ed_seed.copy_from_slice(&material[..32]);
    aead_key.copy_from_slice(&material[32..]);
    (ed_seed, aead_key)
}

pub fn day_of(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(0)
}

pub fn days_of(now: SystemTime) -> Vec<i64> {
    let today = day_of(now);
    let two_h_ago = now.checked_sub(Duration::from_secs(7200)).unwrap_or(UNIX_EPOCH);
    if day_of(two_h_ago) != today {
        vec![today, today - 1]
    } else {
        vec![today]
    }
}

impl MeshMap {
    pub fn new_empty(net: Network, key: NodeKey) -> Self {
        let self_id = key.id();
        Self {
            net,
            key,
            self_id,
            nodes: HashMap::new(),
            sum: Digest::default(),
            past: Vec::new(),
            near: HashMap::new(),
            places: None,
            taken: None,
            door: None,
            finds: false,
            at: Vec::new(),
            wants: Vec::new(),
            runs: String::new(),
            said: Record::default(),
            spoke: false,
            over: false,
            said_at: None,
            say_at: None,
            clock: UNIX_EPOCH,
            signed: 0,
        }
    }

    pub fn new(net: Network, key: NodeKey, certs: &[Vec<u8>]) -> Result<Self, MeshError> {
        let mut m = Self::new_empty(net, key);
        m.load(certs, UNIX_EPOCH)?;
        let ok = m
            .nodes
            .get(&m.self_id)
            .is_some_and(|n| n.in_net && !n.cert.can.intersects(Rights::INVITED));
        if !ok {
            return Err(MeshError::InvalidInput(
                "no certificate that holds is this node's".into(),
            ));
        }
        Ok(m)
    }

    pub fn from_invitation(line: &str, key: NodeKey) -> Result<Self, MeshError> {
        let prefix = if is_share_line(line) {
            SHARE_LINE_PREFIX
        } else {
            INVITE_LINE_PREFIX
        };
        let b = decode_line(prefix, line)?;
        let mut r = WireReader::new(&b);
        let owner = r.bytes32();
        let secret = r.take(INVITE_SECRET_LEN).to_vec();
        let inv_rank = r.u32();
        if r.bad {
            return Err(MeshError::InvalidInput("the invitation is cut short".into()));
        }
        let inv_key = secret_to_key(&secret)?;
        let mut m = Self::new_empty(Network::new(owner), key);
        m.door = Some(Door {
            key: inv_key,
            rank: inv_rank,
        });
        while !r.b.is_empty() {
            let id = NodeId(r.bytes8());
            let agree = r.bytes32();
            let mut n = NodeState::new(id);
            n.hint = true;
            n.cert.key.agree = agree;
            n.cert.name = id.to_hex();
            if !r.b.is_empty() && r.b[0] == 0 {
                let _ = r.u8();
            } else {
                let a = r.addr();
                let port = r.u16();
                n.cert.at = vec![SocketAddr::new(a, port)];
            }
            let replace = m
                .nodes
                .get(&id)
                .is_none_or(|was| was.cert.at.is_empty());
            if replace {
                m.nodes.insert(id, n);
            }
        }
        if r.bad {
            return Err(MeshError::InvalidInput("the invitation is cut short".into()));
        }
        Ok(m)
    }

    pub fn arrive(&mut self, name: &str, now: SystemTime) -> Result<(), MeshError> {
        let door = self
            .door
            .as_ref()
            .ok_or_else(|| MeshError::InvalidInput("not invited".into()))?;
        let c = Cert {
            rank: door.rank + 1,
            serial: unix_secs(now),
            can: Rights::OWN | Rights::SERVES,
            key: self.key.public(),
            by: door.key.id(),
            name: name.to_string(),
            behind: Vec::new(),
            at: Vec::new(),
            only: Vec::new(),
        };
        let raw = c.sign_with_seed(self.net, door.key.sign_seed())?;
        let mut me = NodeState::new(self.self_id);
        me.by
            .insert(c.by, Word { said: Said::hashed(raw, c.serial), cert: c.clone() });
        me.cert = c;
        self.nodes.insert(self.self_id, me);
        self.settle();
        self.sum = self.digest_with(|_| true);
        Ok(())
    }

    pub fn load(&mut self, msgs: &[Vec<u8>], now: SystemTime) -> Result<(), MeshError> {
        let mut last_err: Option<MeshError> = None;
        for _ in 0..=msgs.len() {
            let mut more = false;
            last_err = None;
            for raw in msgs {
                match self.add(raw, now) {
                    Ok(changed) => more |= changed,
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
            if !more {
                break;
            }
        }
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn self_id(&self) -> NodeId {
        self.self_id
    }

    pub fn key(&self) -> &NodeKey {
        &self.key
    }

    pub fn network(&self) -> Network {
        self.net
    }

    pub fn digest(&self) -> Digest {
        self.sum
    }

    pub fn signed_count(&self) -> usize {
        self.signed
    }

    pub fn is_in(&self) -> bool {
        self.door.is_none()
    }

    pub fn as_id(&self) -> NodeId {
        self.door
            .as_ref()
            .map(|d| d.key.id())
            .unwrap_or(self.self_id)
    }

    pub fn set_finds(&mut self, enabled: bool) {
        self.finds = enabled;
    }

    pub fn finds_enabled(&self) -> bool {
        self.finds
    }

    pub fn set_taken(&mut self, f: Option<TakenFn>) {
        self.taken = f;
        self.places = None;
    }

    fn tick(&mut self, now: SystemTime) {
        if now > self.clock {
            self.clock = now;
        } else if now != UNIX_EPOCH {
            if let Ok(back) = self.clock.duration_since(now) {
                if back > Duration::from_secs(60) {
                    self.clock = now;
                }
            }
        }
    }

    fn clone_nodes_only(&self) -> HashMap<NodeId, NodeState> {
        self.nodes.clone()
    }

    /// Exact rank-ordered deterministic CRDT settlement (`mesh/order.go:settle`).
    pub fn settle(&mut self) {
        let mut all: Vec<Word> = Vec::new();
        for n in self.nodes.values_mut() {
            n.in_net = false;
            all.extend(n.by.values().cloned());
        }
        all.sort_by(|a, b| {
            let x = a.cert.key.id();
            let y = b.cert.key.id();
            (a.cert.rank, x.0, a.cert.by.0).cmp(&(b.cert.rank, y.0, b.cert.by.0))
        });

        #[derive(Clone, Copy)]
        struct SignerInfo {
            rank: u32,
            can: Rights,
        }

        let mut signers: HashMap<NodeId, SignerInfo> = HashMap::new();
        signers.insert(
            NodeId::ZERO,
            SignerInfo {
                rank: 0,
                can: Rights::ALL,
            },
        );
        let mut names: HashSet<String> = HashSet::new();
        let mut invites: Vec<NodeId> = Vec::new();
        let mut brought: HashMap<NodeId, Option<Word>> = HashMap::new();

        let counts = |signers: &HashMap<NodeId, SignerInfo>, w: &Word, rank: u32| -> bool {
            signers
                .get(&w.cert.by)
                .is_some_and(|s| s.rank < rank.min(w.cert.rank))
        };

        let stand = |nodes: &mut HashMap<NodeId, NodeState>,
                     signers: &mut HashMap<NodeId, SignerInfo>,
                     names: &mut HashSet<String>,
                     invites: &mut Vec<NodeId>,
                     nid: NodeId,
                     holds: &Word,
                     mut c: Cert| {
            let n = nodes.get_mut(&nid).expect("node exists");
            if !c.can.intersects(Rights::REVOKED | Rights::INVITED) {
                if let Some(own) = n.by.get(&nid) {
                    if own.said.after(&holds.said) {
                        c.name = own.cert.name.clone();
                        c.at = own.cert.at.clone();
                    }
                }
                let base_name = c.name.clone();
                let mut idx = 2usize;
                while names.contains(&c.name) {
                    let end = format!("-{idx}");
                    let cut = base_name.len().min(63 - end.len());
                    c.name = format!("{}{}", &base_name[..cut], end);
                    idx += 1;
                }
                names.insert(c.name.clone());
            }
            if c.can.intersects(Rights::REVOKED) {
                // revoked
            } else if c.can.intersects(Rights::INVITED) {
                invites.push(nid);
            } else if c.can.intersects(Rights::ADMIT) {
                signers.insert(
                    nid,
                    SignerInfo {
                        rank: c.rank,
                        can: c.can,
                    },
                );
            }
            n.cert = c;
            n.in_net = true;
        };

        loop {
            // Pass A: regular signers in ascending rank order
            for w in &all {
                let nid = w.cert.key.id();
                let rank = w.cert.rank;
                if self.nodes[&nid].in_net || !counts(&signers, w, rank) {
                    continue;
                }
                let mut last: Option<Word> = None;
                for cand in self.nodes[&nid].by.values() {
                    if counts(&signers, cand, rank)
                        && last.as_ref().is_none_or(|l| cand.said.after(&l.said))
                    {
                        last = Some(cand.clone());
                    }
                }
                if let Some(last) = last {
                    let s = signers[&last.cert.by];
                    let mut c = last.cert.clone();
                    c.rank = rank;
                    c.can &= s.can | Rights::RELAY | Rights::EXIT | Rights::INVITED | Rights::REVOKED;
                    c.only.retain(|g| {
                        s.can.intersects(Rights::OPEN)
                            && (g.what != ANYWHERE || s.can.intersects(Rights::LEAVE))
                    });
                    stand(&mut self.nodes, &mut signers, &mut names, &mut invites, nid, &last, c);
                }
            }

            // Pass B: 1-machine invitations (earliest claim wins)
            let mut more = false;
            let invites_snapshot = invites.clone();
            for iid in invites_snapshot {
                if brought.contains_key(&iid) {
                    continue;
                }
                let i_cert = self.nodes[&iid].cert.clone();
                let mut first: Option<Word> = None;
                for w in &all {
                    let target_id = w.cert.key.id();
                    let target = &self.nodes[&target_id];
                    if w.cert.by == iid
                        && !w.cert.can.intersects(Rights::REVOKED | Rights::INVITED)
                        && i_cert.rank < w.cert.rank
                        && (!target.in_net || i_cert.rank < target.cert.rank)
                        && first.as_ref().is_none_or(|f| f.said.after(&w.said))
                    {
                        first = Some(w.clone());
                    }
                }
                brought.insert(iid, first.clone());
                if let Some(first_w) = first {
                    let target_id = first_w.cert.key.id();
                    if !self.nodes[&target_id].in_net {
                        let mut c = first_w.cert.clone();
                        c.can &= i_cert.can.without(Rights::INVITED);
                        c.only = i_cert.only.clone();
                        stand(
                            &mut self.nodes,
                            &mut signers,
                            &mut names,
                            &mut invites,
                            target_id,
                            &first_w,
                            c,
                        );
                        more = true;
                        break;
                    }
                }
            }
            if !more {
                break;
            }
        }

        let self_id = self.self_id;
        for (&id, n) in self.nodes.iter_mut() {
            let n_in = n.in_net;
            let n_rank = n.cert.rank;
            let n_can = n.cert.can;
            n.by.retain(|&by, w| {
                let invited_match = brought
                    .get(&by)
                    .and_then(|opt| opt.as_ref())
                    .is_some_and(|iw| iw.said.same_as(&w.said));
                let own = by == id && !n_can.intersects(Rights::REVOKED | Rights::INVITED);
                if !n_in {
                    id == self_id
                } else {
                    counts(&signers, w, n_rank) || invited_match || own
                }
            });
            if n.in_net {
                n.hint = false;
            } else if n.hint {
                // keep hint
            } else if id == self_id {
                n.cert.can = Rights::NONE;
            } else {
                n.cert.can = Rights::REVOKED;
            }
            if !n.in_net || n.cert.can.intersects(Rights::REVOKED | Rights::INVITED) {
                n.rec = Record::default();
                n.rec_raw = Said::default();
            }
        }
        self.places = None;
    }

    fn better(&self, e: Entry, a: &Said, b: &Said) -> bool {
        if let Some(n) = self.nodes.get(&e.by) {
            if n.cert.can.intersects(Rights::INVITED) && !a.is_empty() && b.n != 0 {
                return b.after(a);
            }
        }
        a.after(b)
    }

    fn signer_of(&self, c: &Cert) -> Option<[u8; 32]> {
        if c.by.is_zero() {
            return Some(self.net.owner);
        }
        let n = self.nodes.get(&c.by)?;
        if !n.in_net || n.cert.can.intersects(Rights::REVOKED) {
            return None;
        }
        let own = c.by == c.key.id() && !n.cert.can.intersects(Rights::INVITED);
        if own || (n.cert.can.intersects(Rights::ADMIT | Rights::INVITED) && n.cert.rank < c.rank) {
            return Some(n.cert.key.sign);
        }
        None
    }

    fn ended(&self, id: NodeId, now: SystemTime) -> bool {
        let Some(i) = self.nodes.get(&id) else {
            return false;
        };
        if !i.cert.can.intersects(Rights::INVITED) {
            return false;
        }
        if i.cert.can.intersects(Rights::REVOKED) {
            return true;
        }
        for n in self.nodes.values() {
            if n.by.contains_key(&id)
                && (!n.rec_raw.is_empty() || n.cert.can.intersects(Rights::REVOKED))
            {
                return true;
            }
        }
        now > i.cert.until()
    }

    pub fn is_late(&self, now: SystemTime) -> bool {
        let Some(door) = &self.door else {
            return false;
        };
        let Some(me) = self.nodes.get(&self.self_id) else {
            return false;
        };
        if me.in_net {
            return false;
        }
        let Some(i) = self.nodes.get(&door.key.id()) else {
            return false;
        };
        i.in_net && (i.cert.can.intersects(Rights::REVOKED) || now > i.cert.until())
    }

    fn member(&self) -> bool {
        self.door.is_none()
            && self
                .nodes
                .get(&self.self_id)
                .is_some_and(|me| self.whole(me))
    }

    fn whole(&self, n: &NodeState) -> bool {
        !n.is_guest() && !n.cert.can.intersects(Rights::REVOKED) && !self.ended(n.id, self.clock)
    }

    fn calls(&self, guest: &NodeState, n: &NodeState) -> bool {
        if guest.cert.only.iter().any(|g| g.of == n.id) {
            return true;
        }
        let is_relay = |x: &NodeState| -> bool {
            x.in_net
                && (x.cert.can & (Rights::RELAY | Rights::INVITED | Rights::REVOKED))
                    == Rights::RELAY
                && (guest.id == self.self_id || x.reached().is_some())
        };
        if !is_relay(n) {
            return false;
        }
        if guest.id == self.self_id {
            return true;
        }
        let mut better_count = 0usize;
        for x in self.nodes.values() {
            if is_relay(x) && (x.cert.rank, x.id.0) < (n.cert.rank, n.id.0) {
                better_count += 1;
            }
        }
        better_count < GUEST_RELAYS
    }

    fn deal_nodes(&self, a: &NodeState, b: &NodeState) -> bool {
        match (a.is_guest(), b.is_guest()) {
            (true, true) => false,
            (true, false) => self.calls(a, b),
            (false, true) => self.calls(b, a),
            (false, false) => true,
        }
    }

    pub fn deal(&self, a: NodeId, b: NodeId) -> bool {
        match (self.nodes.get(&a), self.nodes.get(&b)) {
            (Some(x), Some(y)) => self.deal_nodes(x, y),
            _ => false,
        }
    }

    fn shown_set(&self, to: NodeId) -> ShownFilter {
        if let Some(me) = self.nodes.get(&self.self_id) {
            if !self.whole(me) || self.is_late(self.clock) {
                let shows = self
                    .near
                    .get(&to)
                    .map(|n| n.shows.clone())
                    .unwrap_or_default();
                return ShownFilter::GuestSelf {
                    self_id: self.self_id,
                    me_in: me.in_net,
                    me_by: me.cert.by,
                    shows,
                };
            }
        }
        let Some(g) = self.nodes.get(&to) else {
            return ShownFilter::All;
        };
        if self.whole(g) {
            return ShownFilter::All;
        }
        let mut with: HashMap<NodeId, bool> = HashMap::new();
        fn add_chain(
            nodes: &HashMap<NodeId, NodeState>,
            with: &mut HashMap<NodeId, bool>,
            id: NodeId,
            says: bool,
        ) {
            let Some(n) = nodes.get(&id) else {
                return;
            };
            let seen = with.contains_key(&id);
            let cur = with.get(&id).copied().unwrap_or(false);
            with.insert(id, cur || says);
            if !seen {
                for &by in n.by.keys() {
                    add_chain(nodes, with, by, false);
                }
            }
        }
        add_chain(&self.nodes, &mut with, g.id, true);
        let over = self.ended(g.id, self.clock);
        for (&id, n) in &self.nodes {
            let its = n.by.contains_key(&g.id);
            let keep = (its && (!over || n.cert.can.intersects(Rights::REVOKED)))
                || (g.is_guest()
                    && !over
                    && n.in_net
                    && !n.cert.can.intersects(Rights::INVITED | Rights::REVOKED)
                    && id != g.id
                    && self.deal_nodes(g, n));
            if keep {
                add_chain(&self.nodes, &mut with, id, true);
            }
        }
        ShownFilter::Scoped(with)
    }

    fn entries_with<F: Fn(Entry) -> bool>(&self, pred: F) -> Vec<Entry> {
        let mut out = Vec::new();
        for n in self.nodes.values() {
            for &by in n.by.keys() {
                let e = Entry { of: n.id, by };
                if pred(e) {
                    out.push(e);
                }
            }
            if !n.rec_raw.is_empty() {
                let e = Entry {
                    of: n.id,
                    by: NodeId::OF_RECORD,
                };
                if pred(e) {
                    out.push(e);
                }
            }
        }
        out.sort();
        out
    }

    fn held(&self, e: Entry) -> Said {
        let Some(n) = self.nodes.get(&e.of) else {
            return Said::default();
        };
        if e.by == NodeId::OF_RECORD {
            n.rec_raw.clone()
        } else {
            n.by.get(&e.by).map(|w| w.said.clone()).unwrap_or_default()
        }
    }

    fn append_entry_line(&self, out: &mut Vec<u8>, e: Entry) {
        let s = self.held(e);
        out.extend_from_slice(e.of.as_bytes());
        out.extend_from_slice(e.by.as_bytes());
        out.extend_from_slice(&s.n.to_be_bytes());
        out.extend_from_slice(&s.check.to_be_bytes());
    }

    fn digest_with<F: Fn(Entry) -> bool>(&self, pred: F) -> Digest {
        let mut h = Sha256::new();
        let mut line = Vec::with_capacity(LINE_LEN);
        for e in self.entries_with(pred) {
            line.clear();
            self.append_entry_line(&mut line, e);
            h.update(&line);
        }
        let sum = h.finalize();
        let mut d = [0u8; 8];
        d.copy_from_slice(&sum[..8]);
        Digest(d)
    }

    pub fn digest_for(&self, to: NodeId) -> Digest {
        let self_whole = self.nodes.get(&self.self_id).is_some_and(|n| self.whole(n));
        let peer_whole = self.nodes.get(&to).is_some_and(|n| self.whole(n));
        if self_whole && peer_whole && !self.is_late(self.clock) {
            return self.sum;
        }
        let filter = self.shown_set(to);
        self.digest_with(|e| filter.allows(e))
    }

    fn changed(&mut self, what: Entry, now: SystemTime) {
        self.past.push(Change {
            was: self.sum,
            what,
        });
        if self.past.len() > MAX_PAST {
            let drain = self.past.len() - MAX_PAST;
            self.past.drain(..drain);
        }
        self.sum = self.digest_with(|_| true);
        let peer_ids: Vec<NodeId> = self.near.keys().copied().collect();
        for pid in peer_ids {
            let rtt = self.near[&pid].rtt();
            if let Some(n) = self.near.get_mut(&pid) {
                n.tries = 0;
            }
            self.differs(pid, now + rtt);
        }
        self.enter(now);
    }

    fn differs(&mut self, id: NodeId, at: SystemTime) {
        let target_digest = self.digest_for(id);
        let Some(n) = self.near.get_mut(&id) else {
            return;
        };
        if n.told && n.have == target_digest {
            n.due = None;
            n.tries = 0;
        } else if n.told && n.due.is_none_or(|cur| at < cur) {
            n.due = Some(at);
        }
    }

    fn enter(&mut self, now: SystemTime) {
        let Some(door) = &self.door else {
            return;
        };
        let Some(me) = self.nodes.get(&self.self_id) else {
            return;
        };
        if !me.in_net {
            return;
        }
        let mut known = me.cert.by != door.key.id();
        if !known {
            for (&pid, n) in &self.near {
                if n.told && n.have == self.digest_for(pid) {
                    known = true;
                    break;
                }
            }
        }
        if known {
            self.door = None;
            for n in self.nodes.values_mut() {
                n.shared = None;
            }
            self.weigh(now);
        }
    }

    pub fn up(&mut self, id: NodeId, now: SystemTime) {
        if id == self.self_id {
            return;
        }
        let mut n = Neighbour::new(id);
        if let Some(was) = self.near.get(&id) {
            n.link = was.link;
        }
        self.near.insert(id, n);
        self.weigh(now);
    }

    pub fn down(&mut self, id: NodeId, now: SystemTime) {
        if self.near.remove(&id).is_some() {
            self.weigh(now);
        }
    }

    pub fn measured(&mut self, l: LinkStat, now: SystemTime) {
        if let Some(n) = self.near.get_mut(&l.to) {
            n.link = l;
            self.weigh(now);
        }
    }

    pub fn set_runs(&mut self, what: String, now: SystemTime) {
        self.runs = what;
        self.weigh(now);
    }

    pub fn set_reached(&mut self, at: Vec<Place>, now: SystemTime) {
        self.at = at;
        self.weigh(now);
    }

    pub fn set_wants(&mut self, ids: Vec<NodeId>, now: SystemTime) {
        self.wants = ids;
        self.weigh(now);
    }

    pub fn have(&mut self, from: NodeId, d: Digest, now: SystemTime) {
        self.tick(now);
        let Some(n) = self.near.get_mut(&from) else {
            return;
        };
        if n.told && n.have == d {
            return;
        }
        let at = if n.told { now + n.rtt() } else { now };
        n.have = d;
        n.told = true;
        n.tries = 0;
        self.differs(from, at);
        self.enter(now);
    }

    /// Processes decoded messages received inside a `TypeMap (0x11)` frame from `from`.
    pub fn hear_messages(
        &mut self,
        from: NodeId,
        messages: &[Vec<u8>],
        now: SystemTime,
    ) -> (bool, Option<MeshError>) {
        self.tick(now);
        let over = self.ended(from, now);
        let mut changed = false;
        let mut first_err: Option<MeshError> = None;

        for msg in messages {
            if msg.is_empty() {
                continue;
            }
            if msg[0] == KIND_LIST {
                if let Err(e) = self.hear_list(from, &msg[1..]) {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                continue;
            }
            if over {
                if first_err.is_none() {
                    first_err = Some(MeshError::Denied(
                        "an invitation is used that is good no longer".into(),
                    ));
                }
                continue;
            }
            if !self.member() {
                if let Some(e) = about_entry(msg) {
                    if let Some(n) = self.near.get_mut(&from) {
                        n.shows.insert(e);
                    }
                }
            }
            match self.add(msg, now) {
                Ok(is) => changed |= is,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if !self.member() {
            if let Some(rtt) = self.near.get(&from).map(|n| n.rtt()) {
                self.differs(from, now + rtt);
                self.enter(now);
            }
        }
        (changed, first_err)
    }

    /// Processes a raw length-prefixed `TypeMap` payload (`u16 len | msg ...`).
    pub fn hear_raw(
        &mut self,
        from: NodeId,
        mut msgs: &[u8],
        now: SystemTime,
    ) -> (bool, Option<MeshError>) {
        let mut list = Vec::new();
        while msgs.len() >= 2 {
            let n = u16::from_be_bytes([msgs[0], msgs[1]]) as usize;
            if n == 0 {
                break;
            }
            if n > msgs.len() - 2 {
                let (c, e) = self.hear_messages(from, &list, now);
                return (c, e.or(Some(MeshError::CutShort)));
            }
            list.push(msgs[2..2 + n].to_vec());
            msgs = &msgs[2 + n..];
        }
        self.hear_messages(from, &list, now)
    }

    pub fn add(&mut self, msg: &[u8], now: SystemTime) -> Result<bool, MeshError> {
        if msg.is_empty() {
            return Err(MeshError::CutShort);
        }
        match msg[0] {
            KIND_CERT => self.add_cert(msg, now),
            KIND_RECORD => self.add_record(msg, now),
            _ => Ok(false),
        }
    }

    fn add_cert(&mut self, raw: &[u8], now: SystemTime) -> Result<bool, MeshError> {
        let c = Cert::parse(raw)?;
        let id = c.key.id();
        let s = Said::hashed(raw.to_vec(), c.serial);
        let Some(by_pub) = self.signer_of(&c) else {
            return Ok(false);
        };
        if let Some(existing) = self.nodes.get(&id).and_then(|n| n.by.get(&c.by)) {
            if !self.better(Entry { of: id, by: c.by }, &s, &existing.said) {
                return Ok(false);
            }
        }
        if !self.net.signed(CERT_LABEL, raw, &by_pub) {
            return Err(MeshError::BadSignature(format!(
                "certificate for {:?} not signed by claimed signer",
                c.name
            )));
        }

        let mut trial = Self::new_empty(self.net, self.key.clone());
        trial.nodes = self.clone_nodes_only();
        trial.clock = self.clock;
        let entry_node = trial.nodes.entry(id).or_insert_with(|| NodeState::new(id));
        entry_node.by.insert(
            c.by,
            Word {
                said: s.clone(),
                cert: c.clone(),
            },
        );
        trial.settle();
        let kept = trial
            .nodes
            .get(&id)
            .and_then(|n| n.by.get(&c.by))
            .is_some_and(|w| w.said.same_as(&s));
        if !kept {
            return Ok(false);
        }

        self.nodes = trial.nodes;
        self.places = None;
        let self_id = self.self_id;
        let near_keys: HashSet<NodeId> = self.near.keys().copied().collect();
        self.nodes.retain(|&nid, n| {
            n.shared = None;
            n.in_net || n.hint || nid == self_id || near_keys.contains(&nid)
        });

        let e = Entry { of: id, by: c.by };
        let peer_ids: Vec<NodeId> = self.near.keys().copied().collect();
        for pid in peer_ids {
            let revoke_or_no_deal = match (self.nodes.get(&self.self_id), self.nodes.get(&pid)) {
                (_, None) => None,
                (Some(me), Some(pn)) => {
                    Some(pn.cert.can.intersects(Rights::REVOKED) || !self.deal_nodes(me, pn))
                }
                (None, Some(pn)) => Some(pn.cert.can.intersects(Rights::REVOKED)),
            };
            match revoke_or_no_deal {
                None => {
                    if let Some(at) = self.near.get_mut(&pid) {
                        at.owes.insert(e);
                    }
                }
                Some(true) => {
                    let filter = self.shown_set(pid);
                    let entries = self.entries_with(|en| filter.allows(en));
                    if let Some(at) = self.near.get_mut(&pid) {
                        at.owes.extend(entries);
                    }
                }
                Some(false) => {}
            }
        }

        self.signed += 1;
        self.changed(e, now);
        self.weigh(now);
        Ok(true)
    }

    fn add_record(&mut self, raw: &[u8], now: SystemTime) -> Result<bool, MeshError> {
        let r = Record::parse(raw)?;
        let Some(n) = self.nodes.get(&r.node) else {
            return Ok(false);
        };
        if !n.in_net || n.cert.can.intersects(Rights::REVOKED | Rights::INVITED) {
            return Ok(false);
        }
        let s = Said::hashed(raw.to_vec(), r.version);
        if !s.after(&n.rec_raw) {
            return Ok(false);
        }
        if !self.net.signed(RECORD_LABEL, raw, &n.cert.key.sign) {
            return Err(MeshError::BadSignature(
                "record was not signed by its node".into(),
            ));
        }
        let is_self = r.node == self.self_id;
        let node_id = r.node;
        if let Some(n) = self.nodes.get_mut(&node_id) {
            n.rec = r;
            n.rec_raw = s;
        }
        self.changed(
            Entry {
                of: node_id,
                by: NodeId::OF_RECORD,
            },
            now,
        );
        if is_self {
            self.over = true;
            self.weigh(now);
        }
        Ok(true)
    }

    fn hear_list(&mut self, from: NodeId, b: &[u8]) -> Result<(), MeshError> {
        if !self.near.contains_key(&from) {
            return Ok(());
        }
        if b.len() < 32 || !(b.len() - 32).is_multiple_of(LINE_LEN) {
            return Err(MeshError::CutShort);
        }
        let parse_entry = |sl: &[u8]| -> Entry {
            let mut of = [0u8; 8];
            let mut by = [0u8; 8];
            of.copy_from_slice(&sl[0..8]);
            by.copy_from_slice(&sl[8..16]);
            Entry {
                of: NodeId(of),
                by: NodeId(by),
            }
        };
        let lo = parse_entry(&b[0..16]);
        let hi = parse_entry(&b[16..32]);
        let mut has: HashMap<Entry, Said> = HashMap::new();
        let mut rest = &b[32..];
        while !rest.is_empty() {
            let e = parse_entry(&rest[0..16]);
            let n = u32::from_be_bytes([rest[16], rest[17], rest[18], rest[19]]);
            let check = u32::from_be_bytes([rest[20], rest[21], rest[22], rest[23]]);
            has.insert(
                e,
                Said {
                    raw: Vec::new(),
                    n,
                    check,
                },
            );
            rest = &rest[LINE_LEN..];
        }
        if !self.member() {
            if let Some(n) = self.near.get_mut(&from) {
                n.shows.retain(|&e| !(e >= lo && e <= hi));
                n.shows.extend(has.keys().copied());
            }
        }
        let filter = self.shown_set(from);
        let entries = self.entries_with(|e| filter.allows(e));
        let mut owed = Vec::new();
        for e in entries {
            if e >= lo && e <= hi {
                let mine = self.held(e);
                let theirs = has.get(&e).cloned().unwrap_or_default();
                if self.better(e, &mine, &theirs) {
                    owed.push(e);
                }
            }
        }
        if let Some(n) = self.near.get_mut(&from) {
            n.owes.extend(owed);
        }
        Ok(())
    }

    fn weigh(&mut self, now: SystemTime) {
        let r = self.own_record();
        let (who, how) = r.same(&self.said);
        let me_ok = self.nodes.get(&self.self_id).is_some_and(|me| {
            me.in_net && !me.cert.can.intersects(Rights::REVOKED) && self.door.is_none()
        });
        if !me_ok {
            self.say_at = None;
        } else if !self.spoke {
            self.say_at = Some(now);
        } else if !who || self.over {
            self.say_at = Some(self.said_at.unwrap_or(now) + SAY_WHO);
        } else if !how {
            self.say_at = Some(self.said_at.unwrap_or(now) + SAY_HOW);
        } else {
            self.say_at = None;
        }
    }

    fn own_record(&self) -> Record {
        let mut links = Vec::new();
        for (&id, n) in &self.near {
            if let Some(x) = self.nodes.get(&id) {
                if x.in_net && !x.cert.can.intersects(Rights::INVITED | Rights::REVOKED) {
                    links.push(n.link);
                }
            }
        }
        links.sort_by_key(|l| l.to.0);
        Record {
            node: self.self_id,
            version: 0,
            at: self.at.clone(),
            links,
            wants: self.wants.clone(),
            runs: self.runs.clone(),
        }
    }

    pub fn links(&self) -> Vec<LinkStat> {
        self.own_record().links
    }

    fn say(&mut self, now: SystemTime) {
        let prev_ver = self
            .nodes
            .get(&self.self_id)
            .map(|me| me.rec_raw.n)
            .unwrap_or(0);
        let mut rec = self.own_record();
        rec.version = prev_ver + 1;
        let raw = rec.sign(self.net, &self.key);
        let parsed = Record::parse(&raw).unwrap_or_else(|_| rec.clone());
        let ver = rec.version;
        self.said = rec;
        self.spoke = true;
        self.over = false;
        self.said_at = Some(now);
        self.say_at = None;
        if let Some(me) = self.nodes.get_mut(&self.self_id) {
            me.rec = parsed;
            me.rec_raw = Said::hashed(raw, ver);
        }
        let e = Entry {
            of: self.self_id,
            by: NodeId::OF_RECORD,
        };
        self.changed(e, now);
        for n in self.near.values_mut() {
            if n.told {
                n.owes.insert(e);
                n.wait(now);
            }
        }
    }

    pub fn tidy(&mut self, now: SystemTime) {
        let Some(me) = self.nodes.get(&self.self_id).cloned() else {
            return;
        };
        if !me.in_net || !me.cert.can.intersects(Rights::ADMIT) {
            return;
        }
        let is_first = self.nodes.values().all(|n| {
            (n.cert.can & (Rights::ADMIT | Rights::INVITED | Rights::REVOKED)) != Rights::ADMIT
                || n.cert.rank >= me.cert.rank
        });
        let sorted_ids = self.sorted_ids();
        for iid in sorted_ids.clone() {
            let Some(i) = self.nodes.get(&iid).cloned() else {
                continue;
            };
            if (i.cert.can & (Rights::INVITED | Rights::REVOKED)) != Rights::INVITED
                || i.cert.rank <= me.cert.rank
                || (i.cert.by != self.self_id && !(is_first && i.cert.by.is_zero()))
            {
                continue;
            }
            for nid in &sorted_ids {
                let Some(n) = self.nodes.get(nid).cloned() else {
                    continue;
                };
                if let Some(w) = n.by.get(&iid) {
                    if n.in_net && n.cert.by == iid {
                        let mut c = n.cert.clone();
                        c.can = w.cert.can & i.cert.can.without(Rights::INVITED);
                        if c.at.is_empty() {
                            c.at = i.cert.at.clone();
                        }
                        let _ = self.change(c, None, now);
                    }
                }
            }
            if self.ended(iid, now) {
                let _ = self.change(
                    Cert {
                        key: i.cert.key,
                        name: i.cert.name.clone(),
                        can: Rights::INVITED | Rights::REVOKED,
                        ..Cert::default()
                    },
                    None,
                    now,
                );
            }
        }
    }

    pub fn good_invitations_count(&self, now: SystemTime) -> usize {
        self.nodes
            .iter()
            .filter(|(&id, n)| n.cert.can.intersects(Rights::INVITED) && !self.ended(id, now))
            .count()
    }

    pub fn next_due(&self, now: SystemTime) -> Option<SystemTime> {
        let mut at = self.say_at;
        for n in self.near.values() {
            if !n.owes.is_empty() {
                return Some(now);
            }
            if let Some(due) = n.due {
                if at.is_none_or(|cur| due < cur) {
                    at = Some(due);
                }
            }
        }
        for (&id, i) in &self.nodes {
            if i.cert.can.intersects(Rights::INVITED) && !self.ended(id, now) {
                let end = i.cert.until() + Duration::from_secs(1);
                if at.is_none_or(|cur| end < cur) {
                    at = Some(end);
                }
            }
        }
        at
    }

    /// Produces map gossip packets due for neighbors, each fitting within `room_to(peer)`.
    pub fn due<F: Fn(NodeId) -> usize>(&mut self, now: SystemTime, room_to: F) -> Vec<MapOut> {
        self.tick(now);
        self.tidy(now);
        if self.say_at.is_some_and(|t| now >= t) {
            self.say(now);
        }
        let mut out = Vec::new();
        let peer_ids: Vec<NodeId> = self.near.keys().copied().collect();
        for id in peer_ids {
            let (is_due, has_owes, peer_have) = {
                let n = &self.near[&id];
                let d = n.due.is_some_and(|t| now >= t);
                (d, !n.owes.is_empty(), n.have)
            };
            if !is_due && !has_owes {
                continue;
            }
            let room = room_to(id).max(128);
            let filter = self.shown_set(id);
            let mut batch: Vec<Vec<u8>> = Vec::new();
            let mut batch_bytes = 0usize;

            let push_msg = |msg: Vec<u8>,
                            batch: &mut Vec<Vec<u8>>,
                            batch_bytes: &mut usize,
                            out: &mut Vec<MapOut>| {
                if !batch.is_empty() && *batch_bytes + 2 + msg.len() > room {
                    out.push(MapOut {
                        to: id,
                        msgs: std::mem::take(batch),
                    });
                    *batch_bytes = 0;
                }
                *batch_bytes += 2 + msg.len();
                batch.push(msg);
            };

            if is_due {
                if let Some(pos) = self.past.iter().position(|c| c.was == peer_have) {
                    let changes: Vec<Entry> = self.past[pos..].iter().map(|c| c.what).collect();
                    if let Some(n) = self.near.get_mut(&id) {
                        n.owes.extend(changes);
                    }
                } else {
                    let lists = self.build_lists(room.saturating_sub(2), &filter);
                    for l in lists {
                        push_msg(l, &mut batch, &mut batch_bytes, &mut out);
                    }
                }
                if let Some(n) = self.near.get_mut(&id) {
                    n.wait(now);
                }
            }

            let owed_entries: Vec<Entry> = {
                let n = self.near.get_mut(&id).unwrap();
                n.owes.retain(|&e| filter.allows(e));
                n.owes.drain().collect()
            };
            for raw in self.ordered_messages(owed_entries) {
                push_msg(raw, &mut batch, &mut batch_bytes, &mut out);
            }
            if !batch.is_empty() {
                out.push(MapOut {
                    to: id,
                    msgs: batch,
                });
            }
        }
        out
    }

    fn ordered_messages(&self, mut of: Vec<Entry>) -> Vec<Vec<u8>> {
        of.retain(|&e| !self.held(e).is_empty());
        of.sort_by(|&a, &b| {
            let rec_a = u8::from(a.by == NodeId::OF_RECORD);
            let rec_b = u8::from(b.by == NodeId::OF_RECORD);
            let rank_a = self.nodes.get(&a.of).map(|n| n.cert.rank).unwrap_or(0);
            let rank_b = self.nodes.get(&b.of).map(|n| n.cert.rank).unwrap_or(0);
            (rec_a, rank_a, a).cmp(&(rec_b, rank_b, b))
        });
        of.into_iter().map(|e| self.held(e).raw).collect()
    }

    pub fn all_messages(&self) -> Vec<Vec<u8>> {
        let entries = self.entries_with(|_| true);
        self.ordered_messages(entries)
    }

    fn build_lists(&self, room: usize, filter: &ShownFilter) -> Vec<Vec<u8>> {
        let mut all = self.entries_with(|e| filter.allows(e));
        let most = (room.saturating_sub(1 + 32) / LINE_LEN).max(2);
        let mut lo = Entry {
            of: NodeId::ZERO,
            by: NodeId::ZERO,
        };
        let mut out = Vec::new();
        loop {
            let n = all.len().min(most);
            let hi = if n < all.len() {
                all[n - 1]
            } else {
                Entry {
                    of: NodeId::OF_RECORD,
                    by: NodeId::OF_RECORD,
                }
            };
            let mut b = Vec::with_capacity(1 + 32 + n * LINE_LEN);
            b.push(KIND_LIST);
            b.extend_from_slice(lo.of.as_bytes());
            b.extend_from_slice(lo.by.as_bytes());
            b.extend_from_slice(hi.of.as_bytes());
            b.extend_from_slice(hi.by.as_bytes());
            for &e in &all[..n] {
                self.append_entry_line(&mut b, e);
            }
            out.push(b);
            if n == all.len() {
                return out;
            }
            all = all[n - 1..].to_vec();
            lo = hi;
        }
    }

    // MARK: - Certificate Changes, Invitations & Revocation

    fn prepare_sign(
        &self,
        c: &mut Cert,
        as_owner: Option<&Owner>,
        now: SystemTime,
    ) -> Result<[u8; 32], MeshError> {
        let me = self
            .nodes
            .get(&self.self_id)
            .ok_or(MeshError::NoNetwork)?;
        let id = c.key.id();
        let (s_rank, s_can, sign_seed) = if let Some(owner) = as_owner {
            if owner.net().owner != self.net.owner {
                return Err(MeshError::InvalidInput(
                    "that is another network's key".into(),
                ));
            }
            c.by = NodeId::ZERO;
            (0u32, Rights::ALL, *owner.seed())
        } else {
            c.by = self.self_id;
            (me.cert.rank, me.cert.can, *self.key.sign_seed())
        };

        let own = as_owner.is_none() && id == self.self_id;
        if own
            && (c.can != me.cert.can || c.behind != me.cert.behind || c.only != me.cert.only)
        {
            return Err(MeshError::Denied(
                "what this machine may do, and what is behind it, is for one that came before it to say"
                    .into(),
            ));
        }
        if (as_owner.is_none() && !me.in_net) || (!own && !s_can.intersects(Rights::ADMIT)) {
            return Err(MeshError::Denied(
                "this machine may not say who is in the network, or as what".into(),
            ));
        }

        c.serial = unix_secs(now);
        if let Some(n) = self.nodes.get(&id).filter(|n| n.in_net) {
            c.rank = n.cert.rank;
            if c.rank <= s_rank && !own {
                return Err(MeshError::Denied(format!(
                    "{} came before this machine, and is not its to change",
                    n.cert.name
                )));
            }
            for w in n.by.values() {
                c.serial = c.serial.max(w.said.n.saturating_add(1));
            }
        } else {
            let mut next_rank = 0u32;
            for n in self.nodes.values() {
                next_rank = next_rank.max(n.cert.rank.saturating_add(1));
            }
            c.rank = next_rank;
        }
        if own {
            *c = Cert {
                rank: 0,
                serial: c.serial,
                can: Rights::NONE,
                key: c.key,
                by: self.self_id,
                name: c.name.clone(),
                behind: Vec::new(),
                at: c.at.clone(),
                only: Vec::new(),
            };
        }
        Ok(sign_seed)
    }

    pub fn change(
        &mut self,
        mut c: Cert,
        as_owner: Option<&Owner>,
        now: SystemTime,
    ) -> Result<(), MeshError> {
        let sign_seed = self.prepare_sign(&mut c, as_owner, now)?;
        let raw = c.sign_with_seed(self.net, &sign_seed)?;
        let changed = self.add(&raw, now)?;
        if !changed {
            return Err(MeshError::Denied(format!(
                "what was signed of {} does not hold: there is a later word",
                c.name
            )));
        }
        Ok(())
    }

    fn validate_grants(&self, c: &Cert, as_owner: Option<&Owner>) -> Result<(), MeshError> {
        for g in &c.only {
            good_what(&g.what)?;
            let may = if g.what == ANYWHERE {
                Rights::LEAVE
            } else {
                Rights::OPEN
            };
            let Some(of) = self.nodes.get(&g.of) else {
                return Err(MeshError::InvalidInput(format!(
                    "the network has no machine {} to have something of",
                    g.of
                )));
            };
            if !of.in_net
                || of.is_guest()
                || of.cert.can.intersects(Rights::INVITED | Rights::REVOKED)
            {
                return Err(MeshError::InvalidInput(format!(
                    "the network has no machine {} to have something of",
                    g.of
                )));
            }
            if g.what == ANYWHERE && !of.cert.can.intersects(Rights::EXIT) {
                return Err(MeshError::Denied(format!(
                    "{} takes nobody's traffic out",
                    of.cert.name
                )));
            }
            if as_owner.is_none()
                && !self
                    .nodes
                    .get(&self.self_id)
                    .is_some_and(|me| me.cert.can.intersects(may))
            {
                return Err(MeshError::Denied(
                    "this machine may not have that itself, and so not give it".into(),
                ));
            }
            let target_str = g.what.strip_prefix("udp:").unwrap_or(&g.what);
            if let Ok(sa) = target_str.parse::<SocketAddr>() {
                if !of.cert.behind.iter().any(|p| p.contains(sa.ip())) {
                    return Err(MeshError::InvalidInput(format!(
                        "{} is on no network that is said to be behind {}",
                        sa.ip(),
                        of.cert.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Creates a 24-hour 1-machine `tsubasa-join:` or `tsubasa-share:` invitation line.
    pub fn invite(
        &mut self,
        can: Rights,
        only: Vec<Grant>,
        at: Vec<SocketAddr>,
        as_owner: Option<&Owner>,
        now: SystemTime,
    ) -> Result<String, MeshError> {
        if !at.is_empty() && as_owner.is_some() {
            return Err(MeshError::InvalidInput(
                "a machine is called by the one that signs its invitation, not by the owner key"
                    .into(),
            ));
        }
        if can == Rights::NONE && (only.is_empty() || !at.is_empty()) {
            return Err(MeshError::InvalidInput(
                "a guest is given something, and calls by itself".into(),
            ));
        }
        let mut inv_cert = Cert {
            name: "invitation".into(),
            can: Rights::INVITED | can,
            only: only.clone(),
            at: at.clone(),
            ..Cert::default()
        };
        self.validate_grants(&inv_cert, as_owner)?;

        let mut secret = [0u8; INVITE_SECRET_LEN];
        OsRng.fill_bytes(&mut secret);
        let inv_key = secret_to_key(&secret)?;

        let mut calls = Vec::new();
        let mut count = 0usize;
        let push_call = |calls: &mut Vec<u8>, count: &mut usize, n: &NodeState, addr: Option<SocketAddr>| {
            calls.extend_from_slice(n.id.as_bytes());
            calls.extend_from_slice(&n.cert.key.agree);
            *count += 1;
            match addr {
                None => calls.push(0),
                Some(sa) => {
                    append_addr(calls, sa.ip());
                    calls.extend_from_slice(&sa.port().to_be_bytes());
                }
            }
        };

        if !at.is_empty() {
            if let Some(me) = self.nodes.get(&self.self_id) {
                push_call(&mut calls, &mut count, me, None);
            }
        }

        let probe_guest = NodeState {
            in_net: true,
            cert: inv_cert.clone(),
            ..NodeState::new(NodeId::ZERO)
        };
        let sorted_ids = self.sorted_ids();
        for want_near in [true, false] {
            for &nid in &sorted_ids {
                if count >= INVITE_CALLS {
                    break;
                }
                let n = &self.nodes[&nid];
                let is_near = nid == self.self_id || self.near.contains_key(&nid);
                if let Some(addr) = n.reached() {
                    if want_near == is_near
                        && !n.cert.can.intersects(Rights::REVOKED | Rights::INVITED)
                        && self.deal_nodes(&probe_guest, n)
                    {
                        push_call(&mut calls, &mut count, n, Some(addr));
                    }
                }
            }
        }
        if count == 0 && self.finds {
            for &nid in &sorted_ids {
                if count >= INVITE_CALLS {
                    break;
                }
                let has_grant = only.iter().any(|g| g.of == nid);
                if (can != Rights::NONE && nid == self.self_id)
                    || (can == Rights::NONE && has_grant)
                {
                    push_call(&mut calls, &mut count, &self.nodes[&nid], None);
                }
            }
        }
        if count == 0 {
            return Err(MeshError::NobodyReachable);
        }

        inv_cert.key = inv_key.public();
        self.change(inv_cert, as_owner, now)?;
        let rank = self.nodes[&inv_key.id()].cert.rank;

        let mut payload = Vec::with_capacity(32 + INVITE_SECRET_LEN + 4 + calls.len());
        payload.extend_from_slice(&self.net.owner);
        payload.extend_from_slice(&secret);
        payload.extend_from_slice(&rank.to_be_bytes());
        payload.extend_from_slice(&calls);

        let prefix = if can == Rights::NONE {
            SHARE_LINE_PREFIX
        } else {
            INVITE_LINE_PREFIX
        };
        Ok(encode_line(prefix, &payload))
    }

    pub fn came_by(&self, line: &str) -> bool {
        let Ok(inv) = Self::from_invitation(line, self.key.clone()) else {
            return false;
        };
        let Some(inv_door) = inv.door else {
            return false;
        };
        let Some(me) = self.nodes.get(&self.self_id) else {
            return false;
        };
        me.by.contains_key(&inv_door.key.id())
            || self
                .door
                .as_ref()
                .is_some_and(|d| d.key.public() == inv_door.key.public())
    }

    /// Machines that would lose membership if `id` is revoked (`mesh/order.go:With`).
    pub fn with_node(&self, id: NodeId) -> Vec<MeshNode> {
        self.along(id)
            .into_iter()
            .filter(|n| !n.cert.can.intersects(Rights::INVITED))
            .collect()
    }

    fn along(&self, id: NodeId) -> Vec<MeshNode> {
        let mut without = Self::new_empty(self.net, self.key.clone());
        without.nodes = self.clone_nodes_only();
        for n in without.nodes.values_mut() {
            n.by.remove(&id);
        }
        without.settle();
        self.those(|n| {
            n.in_net
                && n.id != id
                && !n.cert.can.intersects(Rights::REVOKED)
                && !without.nodes.get(&n.id).is_some_and(|w| w.in_net)
        })
    }

    /// Revokes `id`, rescuing machines in `stay` and tombstoning all other downstream nodes (`mesh/order.go:PutOut`).
    pub fn put_out(
        &mut self,
        id: NodeId,
        stay: &[NodeId],
        as_owner: Option<&Owner>,
        now: SystemTime,
    ) -> Result<(), MeshError> {
        let n = self
            .nodes
            .get(&id)
            .filter(|n| n.in_net)
            .cloned()
            .ok_or_else(|| MeshError::InvalidInput(format!("the network has no machine {id}")))?;
        let mut out = Cert {
            key: n.cert.key,
            name: n.cert.name.clone(),
            can: Rights::REVOKED,
            ..Cert::default()
        };
        self.prepare_sign(&mut out, as_owner, now)?;
        let mut with = self.along(id);
        with.sort_by(|a, b| b.cert.rank.cmp(&a.cert.rank));
        for x in with {
            let c = if stay.contains(&x.id) {
                x.cert
            } else {
                Cert {
                    key: x.cert.key,
                    name: x.cert.name,
                    can: Rights::REVOKED | (x.cert.can & Rights::INVITED),
                    ..Cert::default()
                }
            };
            self.change(c, as_owner, now)?;
        }
        self.change(out, as_owner, now)
    }

    // MARK: - Inside IPv4, Permissions, Pairwise PSKs, Whereabouts

    fn ensure_inside(&mut self) -> &InsideCache {
        if self.places.is_none() {
            let mut active: Vec<&NodeState> = self
                .nodes
                .values()
                .filter(|n| n.in_net && !n.cert.can.intersects(Rights::REVOKED | Rights::INVITED))
                .collect();
            active.sort_by(|a, b| (a.cert.rank, a.id.0).cmp(&(b.cert.rank, b.id.0)));
            let mut cache = InsideCache::default();
            for n in active {
                for try_idx in 0u8..255 {
                    let (ip, good) = address_of(&n.cert.key, try_idx);
                    if good
                        && !cache.is.contains_key(&ip)
                        && self.taken.as_ref().is_none_or(|f| !f(ip, n.id))
                    {
                        cache.of.insert(n.id, ip);
                        cache.is.insert(ip, n.id);
                        break;
                    }
                }
            }
            self.places = Some(cache);
        }
        self.places.as_ref().unwrap()
    }

    pub fn inside(&mut self, id: NodeId) -> Option<Ipv4Addr> {
        self.ensure_inside().of.get(&id).copied()
    }

    pub fn inside_snapshot(&self) -> HashMap<NodeId, Ipv4Addr> {
        if let Some(p) = &self.places {
            return p.of.clone();
        }
        let mut active: Vec<&NodeState> = self
            .nodes
            .values()
            .filter(|n| n.in_net && !n.cert.can.intersects(Rights::REVOKED | Rights::INVITED))
            .collect();
        active.sort_by(|a, b| (a.cert.rank, a.id.0).cmp(&(b.cert.rank, b.id.0)));
        let mut of = HashMap::new();
        let mut is = HashSet::new();
        for n in active {
            for try_idx in 0u8..255 {
                let (ip, good) = address_of(&n.cert.key, try_idx);
                if good
                    && !is.contains(&ip)
                    && self.taken.as_ref().is_none_or(|f| !f(ip, n.id))
                {
                    of.insert(n.id, ip);
                    is.insert(ip);
                    break;
                }
            }
        }
        of
    }

    pub fn at_addr(&mut self, addr: IpAddr) -> (Vec<NodeId>, bool) {
        let addr = unmap_ip(addr);
        if let IpAddr::V4(v4) = addr {
            if let Some(&id) = self.ensure_inside().is.get(&v4) {
                return (vec![id], false);
            }
        }
        let mut best_bits: i16 = -1;
        let mut ids = Vec::new();
        for nid in self.sorted_ids() {
            let n = &self.nodes[&nid];
            if !n.in_net || n.cert.can.intersects(Rights::REVOKED | Rights::INVITED) {
                continue;
            }
            for p in &n.cert.behind {
                if !p.contains(addr) || (p.bits as i16) < best_bits {
                    continue;
                }
                if (p.bits as i16) > best_bits {
                    ids.clear();
                    best_bits = p.bits as i16;
                }
                ids.push(nid);
            }
        }
        let behind = !ids.is_empty();
        (ids, behind)
    }

    pub fn may(&self, from: NodeId, kind: AccessKind, what: &str) -> bool {
        Self::may_nodes(self.nodes.get(&from), self.nodes.get(&self.self_id), kind, what)
    }

    pub fn has(&self, of: NodeId, kind: AccessKind, what: &str) -> bool {
        Self::may_nodes(self.nodes.get(&self.self_id), self.nodes.get(&of), kind, what)
    }

    fn may_nodes(n: Option<&NodeState>, of: Option<&NodeState>, k: AccessKind, what: &str) -> bool {
        let (Some(n), Some(of)) = (n, of) else {
            return false;
        };
        if !n.in_net
            || !of.in_net
            || (n.cert.can | of.cert.can).intersects(Rights::REVOKED | Rights::INVITED)
            || of.is_guest()
        {
            return false;
        }
        match k {
            AccessKind::OutOfIt => {
                of.cert.can.intersects(Rights::EXIT)
                    && (n.cert.can.intersects(Rights::LEAVE)
                        || n.cert
                            .only
                            .iter()
                            .any(|g| g.of == of.id && g.what == ANYWHERE))
            }
            AccessKind::ItsKeeper => n.cert.can.intersects(Rights::MANAGE),
            AccessKind::ItsOwn | AccessKind::BehindIt => {
                n.cert.can.intersects(Rights::OPEN)
                    || (what != ANYWHERE
                        && n.cert.only.iter().any(|g| g.of == of.id && g.what == what))
            }
        }
    }

    pub fn way(&self, from: NodeId, to: NodeId) -> Option<LinkStat> {
        let mut l = self.word_link(from, to)?;
        if l.rtt.is_zero() {
            if let Some(back) = self.word_link(to, from) {
                l.rtt = back.rtt;
            }
        }
        Some(l)
    }

    fn word_link(&self, from: NodeId, to: NodeId) -> Option<LinkStat> {
        self.nodes
            .get(&from)?
            .rec
            .links
            .iter()
            .find(|l| l.to == to)
            .copied()
    }

    pub fn name(&self, id: NodeId) -> String {
        self.nodes
            .get(&id)
            .map(|n| n.cert.name.clone())
            .unwrap_or_else(|| id.to_hex())
    }

    pub fn knows(&self, id: NodeId) -> bool {
        let (Some(n), Some(me)) = (self.nodes.get(&id), self.nodes.get(&self.self_id)) else {
            return false;
        };
        self.door.is_none()
            && !n.cert.can.intersects(Rights::INVITED | Rights::REVOKED)
            && !me.cert.can.intersects(Rights::REVOKED)
            && self.deal_nodes(me, n)
    }

    pub fn shared(&mut self, id: NodeId) -> Option<[u8; 32]> {
        let can_deal = {
            let n = self.nodes.get(&id)?;
            if n.cert.can.intersects(Rights::REVOKED) {
                return None;
            }
            if self.door.is_none() {
                let me = self.nodes.get(&self.self_id)?;
                self.deal_nodes(me, n)
            } else {
                true
            }
        };
        if !can_deal {
            return None;
        }
        self.pair(id)
    }

    fn pair(&mut self, id: NodeId) -> Option<[u8; 32]> {
        if let Some(cached) = self.nodes.get(&id).and_then(|n| n.shared) {
            return Some(cached);
        }
        let agree = self.nodes.get(&id)?.cert.key.agree;
        let k = self
            .door
            .as_ref()
            .map(|d| &d.key)
            .unwrap_or(&self.key);
        let psk = k.shared_raw(self.net, id, &agree);
        if let Some(n) = self.nodes.get_mut(&id) {
            n.shared = Some(psk);
        }
        Some(psk)
    }

    /// Tombstone keys for up to 100 recently revoked / re-scoped / expired peers (`mesh/map.go:Outs`).
    pub fn outs(&mut self, now: SystemTime) -> BTreeMap<NodeId, [u8; 32]> {
        let mut out = BTreeMap::new();
        if self.door.is_some() {
            return out;
        }
        let me = self.nodes.get(&self.self_id).cloned();
        let mut candidates: Vec<(u32, NodeId)> = Vec::new();
        for (&id, n) in &self.nodes {
            if id == self.self_id {
                continue;
            }
            let elsewhere = n.is_guest()
                && !n.cert.can.intersects(Rights::INVITED)
                && me.as_ref().is_some_and(|m| !self.deal_nodes(m, n));
            let serial_time = UNIX_EPOCH + Duration::from_secs(n.cert.serial as u64);
            let within = now
                .duration_since(serial_time)
                .map(|d| d < OUT_FOR)
                .unwrap_or(true);
            if within && (n.cert.can.intersects(Rights::REVOKED) || elsewhere || self.ended(id, now))
            {
                candidates.push((n.cert.serial, id));
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
        for (_, id) in candidates.into_iter().take(OUT_MOST) {
            if let Some(psk) = self.pair(id) {
                out.insert(id, psk);
            }
        }
        out
    }

    /// Encrypts this node's whereabouts for `to` into today's rotating BEP 44 slot (`mesh/whereabouts.go:Leave`).
    pub fn leave_whereabouts(
        &mut self,
        to: NodeId,
        at: &[Place],
        now: SystemTime,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let shared = self.shared(to)?;
        let (ed_seed, aead_key) = whereabouts_spot(&shared, self.as_id(), day_of(now));
        let mut plain = Vec::with_capacity(8 + 1 + at.len() * 20);
        plain.extend_from_slice(&unix_millis(now).to_be_bytes());
        append_places(&mut plain, at);

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(&aead_key).ok()?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_slice())
            .ok()?;
        let mut word = Vec::with_capacity(12 + ct.len());
        word.extend_from_slice(&nonce_bytes);
        word.extend_from_slice(&ct);
        Some((ed_seed, word))
    }

    /// Returns the 32-byte Ed25519 public key(s) where `of` may have stored its DHT whereabouts (`mesh/whereabouts.go:Spots`).
    pub fn whereabouts_spots(&mut self, of: NodeId, now: SystemTime) -> Vec<[u8; 32]> {
        let Some(shared) = self.shared(of) else {
            return Vec::new();
        };
        days_of(now)
            .into_iter()
            .map(|day| {
                let (seed, _) = whereabouts_spot(&shared, of, day);
                SigningKey::from_bytes(&seed).verifying_key().to_bytes()
            })
            .collect()
    }

    /// Decrypts a BEP 44 value fetched from one of `of`'s DHT spots (`mesh/whereabouts.go:Found`).
    pub fn found_whereabouts(
        &mut self,
        of: NodeId,
        word: &[u8],
        now: SystemTime,
    ) -> Result<Whereabouts, MeshError> {
        let Some(shared) = self.shared(of) else {
            return Err(MeshError::NoWhereabouts);
        };
        if word.len() < 12 {
            return Err(MeshError::NoWhereabouts);
        }
        for day in days_of(now) {
            let (_, aead_key) = whereabouts_spot(&shared, of, day);
            let Ok(cipher) = Aes256Gcm::new_from_slice(&aead_key) else {
                continue;
            };
            let Ok(plain) = cipher.decrypt(Nonce::from_slice(&word[..12]), &word[12..]) else {
                continue;
            };
            let mut r = WireReader::new(&plain);
            let ms = r.u64();
            let at = r.places();
            if !r.bad {
                return Ok(Whereabouts {
                    at,
                    when: UNIX_EPOCH + Duration::from_millis(ms),
                });
            }
        }
        Err(MeshError::NoWhereabouts)
    }

    // MARK: - Queries & Ask/Do

    fn sorted_ids(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        ids.sort_by_key(|id| id.0);
        ids
    }

    pub fn node(&self, id: NodeId) -> MeshNode {
        let inside_map = self.inside_snapshot();
        match self.nodes.get(&id) {
            Some(n) => MeshNode {
                id,
                cert: n.cert.clone(),
                said: n.rec.clone(),
                inside_ip: inside_map.get(&id).copied(),
            },
            None => MeshNode {
                id,
                cert: Cert::default(),
                said: Record::default(),
                inside_ip: None,
            },
        }
    }

    fn those<F: Fn(&NodeState) -> bool>(&self, pred: F) -> Vec<MeshNode> {
        let inside_map = self.inside_snapshot();
        let mut out: Vec<MeshNode> = self
            .nodes
            .values()
            .filter(|n| pred(n))
            .map(|n| MeshNode {
                id: n.id,
                cert: n.cert.clone(),
                said: n.rec.clone(),
                inside_ip: inside_map.get(&n.id).copied(),
            })
            .collect();
        out.sort_by(|a, b| {
            a.cert
                .name
                .cmp(&b.cert.name)
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        out
    }

    pub fn nodes(&self) -> Vec<MeshNode> {
        self.those(|n| !n.cert.can.intersects(Rights::INVITED))
    }

    pub fn invitations(&self, now: SystemTime) -> Vec<MeshNode> {
        self.those(|n| {
            (n.cert.can & (Rights::INVITED | Rights::REVOKED)) == Rights::INVITED
                && !self.ended(n.id, now)
        })
    }

    pub fn find_node(&self, who: &str) -> Result<NodeId, MeshError> {
        let who = who.trim();
        for id in self.sorted_ids() {
            let n = &self.nodes[&id];
            if id.to_hex() == who
                || (n.in_net
                    && n.cert.name == who
                    && !n.cert.can.intersects(Rights::REVOKED | Rights::INVITED))
            {
                return Ok(id);
            }
        }
        Err(MeshError::InvalidInput(format!(
            "the network has no machine {who:?}"
        )))
    }

    /// Executes an interactive `Ask` mutation (`mesh/ask.go:Map.Do`).
    pub fn do_ask(&mut self, a: Ask, now: SystemTime) -> Result<Answer, MeshError> {
        let owner = if a.key.trim().is_empty() {
            None
        } else {
            Some(Owner::parse_line(&a.key)?)
        };
        let can = Rights::parse_str(&a.can)?;
        let at_parsed: Option<Vec<SocketAddr>> = match &a.at {
            Some(list) => {
                let mut v = Vec::with_capacity(list.len());
                for s in list {
                    let sa: SocketAddr = s
                        .trim()
                        .parse()
                        .map_err(|_| MeshError::InvalidInput(format!("invalid address: {s}")))?;
                    v.push(unmap_sockaddr(sa));
                }
                Some(v)
            }
            None => None,
        };
        let only_parsed: Option<Vec<Grant>> = match &a.only {
            Some(list) => {
                let mut v = Vec::with_capacity(list.len());
                for g in list {
                    let target = self.find_node(&g.of)?;
                    v.push(Grant {
                        of: target,
                        what: g.what.clone(),
                    });
                }
                Some(v)
            }
            None => None,
        };

        let mut ans = Answer::default();
        match a.action.as_str() {
            "invite" => {
                let rights = if can == Rights::NONE {
                    Rights::SERVES
                } else {
                    can
                };
                ans.line = self.invite(
                    rights,
                    only_parsed.unwrap_or_default(),
                    at_parsed.unwrap_or_default(),
                    owner.as_ref(),
                    now,
                )?;
                return Ok(ans);
            }
            "share" => {
                ans.line = self.invite(
                    Rights::NONE,
                    only_parsed.unwrap_or_default(),
                    Vec::new(),
                    owner.as_ref(),
                    now,
                )?;
                return Ok(ans);
            }
            _ => {}
        }

        let target_id = self.find_node(&a.who)?;
        match a.action.as_str() {
            "change" => {
                let mut c = self.nodes[&target_id].cert.clone();
                if !a.can.trim().is_empty() {
                    c.can = can;
                }
                if !a.name.trim().is_empty() && a.name.trim() != c.name {
                    if self.find_node(&a.name).is_ok() {
                        return Err(MeshError::DuplicateName);
                    }
                    c.name = a.name.trim().to_string();
                }
                if let Some(behind) = a.behind {
                    let mut prefs = Vec::with_capacity(behind.len());
                    for s in behind {
                        prefs.push(s.parse::<IpPrefix>()?);
                    }
                    c.behind = prefs;
                }
                if let Some(at) = at_parsed {
                    c.at = at;
                }
                if let Some(only) = only_parsed {
                    c.only = only;
                    self.validate_grants(&c, owner.as_ref())?;
                }
                self.change(c, owner.as_ref(), now)?;
                Ok(ans)
            }
            "out" | "with" => {
                let mut stay_ids = Vec::new();
                for x in self.with_node(target_id) {
                    let hex = x.id.to_hex();
                    if a.stay.iter().any(|s| s == &hex || s == &x.cert.name) {
                        stay_ids.push(x.id);
                    } else {
                        ans.with.push(MachineRef {
                            id: hex,
                            name: x.cert.name,
                        });
                    }
                }
                if a.action == "with" {
                    return Ok(ans);
                }
                self.put_out(target_id, &stay_ids, owner.as_ref(), now)?;
                Ok(ans)
            }
            _ => Err(MeshError::InvalidInput(
                "action must be invite, share, change, out, or with".into(),
            )),
        }
    }
}

enum ShownFilter {
    All,
    GuestSelf {
        self_id: NodeId,
        me_in: bool,
        me_by: NodeId,
        shows: HashSet<Entry>,
    },
    Scoped(HashMap<NodeId, bool>),
}

impl ShownFilter {
    fn allows(&self, e: Entry) -> bool {
        match self {
            Self::All => true,
            Self::GuestSelf {
                self_id,
                me_in,
                me_by,
                shows,
            } => {
                (*me_in
                    && e.of == *self_id
                    && (e.by == NodeId::OF_RECORD || e.by == *self_id || e.by == *me_by))
                    || shows.contains(&e)
            }
            Self::Scoped(with) => with
                .get(&e.of)
                .is_some_and(|&says| says || e.by != NodeId::OF_RECORD),
        }
    }
}

fn about_entry(msg: &[u8]) -> Option<Entry> {
    if let Ok(c) = Cert::parse(msg) {
        return Some(Entry {
            of: c.key.id(),
            by: c.by,
        });
    }
    if let Ok(r) = Record::parse(msg) {
        return Some(Entry {
            of: r.node,
            by: NodeId::OF_RECORD,
        });
    }
    None
}

// MARK: - Atomic Mesh Directory Storage (`mesh/dir.go`)

/// Persistent Mesh directory (`key`, `network`, `map`, `table`).
#[derive(Clone, Debug)]
pub struct MeshDir(pub PathBuf);

impl MeshDir {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn is_in(&self) -> bool {
        self.file("network").exists()
    }

    pub fn key(&self) -> Result<NodeKey, MeshError> {
        let p = self.file("key");
        match std::fs::read_to_string(&p) {
            Ok(raw) => {
                let seed = URL_SAFE_NO_PAD
                    .decode(raw.trim())
                    .map_err(|e| MeshError::InvalidInput(format!("corrupt key file: {e}")))?;
                NodeKey::from_slice(&seed)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let k = NodeKey::generate();
                self.write_atomic("key", &format!("{}\n", URL_SAFE_NO_PAD.encode(k.seed())))?;
                Ok(k)
            }
            Err(e) => Err(MeshError::Io(e.to_string())),
        }
    }

    /// Creates a brand new network with this machine as Rank 1 (`Dir.Found`).
    pub fn found(
        &self,
        name: &str,
        can: Rights,
        now: SystemTime,
    ) -> Result<Owner, MeshError> {
        if self.is_in() {
            return Err(MeshError::InvalidInput(format!(
                "this machine has a network already, in {}",
                self.0.display()
            )));
        }
        let name = if name.trim().is_empty() {
            sanitize_hostname()
        } else {
            name.trim().to_string()
        };
        if !good_name(&name) {
            return Err(MeshError::InvalidInput(format!("invalid machine name: {name}")));
        }
        let k = self.key()?;
        let owner = Owner::generate();
        let raw = Cert {
            rank: 1,
            serial: unix_secs(now),
            can,
            key: k.public(),
            by: NodeId::ZERO,
            name,
            behind: Vec::new(),
            at: Vec::new(),
            only: Vec::new(),
        }
        .sign_by_owner(&owner)?;
        self.write_atomic("map", &format!("{}\n", URL_SAFE_NO_PAD.encode(&raw)))?;
        self.write_atomic("network", &format!("{}\n", owner.net().to_line()))?;
        Ok(owner)
    }

    /// Configures this directory to join via a `tsubasa-join:` or `tsubasa-share:` line (`Dir.Join`).
    pub fn join(&self, invitation: &str, name: &str) -> Result<(), MeshError> {
        if self.is_in() {
            return Err(MeshError::InvalidInput(format!(
                "this machine has a network already, in {}",
                self.0.display()
            )));
        }
        let name = if name.trim().is_empty() {
            sanitize_hostname()
        } else {
            name.trim().to_string()
        };
        if !good_name(&name) {
            return Err(MeshError::InvalidInput(format!("invalid machine name: {name}")));
        }
        let k = self.key()?;
        let _ = MeshMap::from_invitation(invitation, k)?;
        let _ = std::fs::remove_file(self.file("map"));
        self.write_atomic("network", &format!("{} {name}\n", invitation.trim()))
    }

    /// Loads the persisted `MeshMap` (`Dir.Open`).
    pub fn open(&self, now: SystemTime) -> Result<MeshMap, MeshError> {
        let text = match std::fs::read_to_string(self.file("network")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(MeshError::NoNetwork),
            Err(e) => return Err(MeshError::Io(e.to_string())),
        };
        let k = self.key()?;
        let trimmed = text.trim();
        let (of, name) = trimmed
            .split_once(' ')
            .map(|(a, b)| (a.trim(), b.trim()))
            .unwrap_or((trimmed, ""));
        let mut m = if is_join_line(of) || is_share_line(of) {
            MeshMap::from_invitation(of, k)?
        } else {
            let net = Network::parse_line(of)?;
            MeshMap::new_empty(net, k)
        };

        if let Ok(map_text) = std::fs::read_to_string(self.file("map")) {
            let mut kept = Vec::new();
            for line in map_text.lines() {
                let s = line.trim();
                if s.is_empty() || s.starts_with('#') {
                    continue;
                }
                if let Ok(raw) = URL_SAFE_NO_PAD.decode(s) {
                    kept.push(raw);
                }
            }
            let _ = m.load(&kept, now);
        }

        let me_in = m.nodes.get(&m.self_id).is_some_and(|me| me.in_net);
        if me_in {
            m.door = None;
        } else if m.door.is_some() {
            let use_name = if name.is_empty() {
                sanitize_hostname()
            } else {
                name.to_string()
            };
            m.arrive(&use_name, now)?;
        } else if !m.nodes.contains_key(&m.self_id) {
            return Err(MeshError::NoNetwork);
        }
        Ok(m)
    }

    /// Atomically persists the map and network file (`Dir.Keep`).
    pub fn keep(&self, m: &MeshMap) -> Result<(), MeshError> {
        let mut s = String::new();
        for raw in m.all_messages() {
            s.push_str(&URL_SAFE_NO_PAD.encode(&raw));
            s.push('\n');
        }
        self.write_atomic("map", &s)?;
        if m.door.is_none() {
            self.write_atomic("network", &format!("{}\n", m.net.to_line()))?;
        }
        Ok(())
    }

    pub fn table(&self) -> Vec<SocketAddr> {
        let Ok(raw) = std::fs::read_to_string(self.file("table")) else {
            return Vec::new();
        };
        raw.lines()
            .filter_map(|l| l.trim().parse::<SocketAddr>().ok())
            .collect()
    }

    pub fn keep_table(&self, addrs: &[SocketAddr]) {
        let mut s = String::new();
        for a in addrs {
            s.push_str(&a.to_string());
            s.push('\n');
        }
        let _ = self.write_atomic("table", &s);
    }

    fn write_atomic(&self, name: &str, text: &str) -> Result<(), MeshError> {
        std::fs::create_dir_all(&self.0).map_err(|e| MeshError::Io(e.to_string()))?;
        let tmp = self
            .0
            .join(format!("{name}.tmp.{}.{}", std::process::id(), rand::random::<u32>()));
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| MeshError::Io(e.to_string()))?;
        let dst = self.file(name);
        #[cfg(windows)]
        {
            let _ = std::fs::remove_file(&dst);
        }
        if let Err(e) = std::fs::rename(&tmp, &dst) {
            let _ = std::fs::remove_file(&tmp);
            return Err(MeshError::Io(e.to_string()));
        }
        Ok(())
    }
}

/// Sanitizes the local OS hostname into a valid Mesh DNS label (`mesh/dir.go:hostName`).
pub fn sanitize_hostname() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "windows".into());
    sanitize_label(&raw)
}

pub fn sanitize_label(raw: &str) -> String {
    let first = raw.split('.').next().unwrap_or(raw);
    let mapped: String = first
        .chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = mapped[..mapped.len().min(63)].trim_matches('-');
    if trimmed.is_empty() {
        "machine".into()
    } else {
        trimmed.to_string()
    }
}
