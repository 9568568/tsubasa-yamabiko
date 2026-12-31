// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Exact wire codecs for Mesh certificates (`kindCert = 0x01`), node records (`kindRecord = 0x02`),
//! range lists (`kindList = 0x03`), rights bitmasks, grants, behind-prefixes, and raw-base64url
//! line formats (`third_party/tsubasa/mesh/{cert,record,text,guest,inside}.go`).

use crate::crypto::mesh_ed25519_sign;
use crate::mesh::identity::{
    decode_line, encode_line, MeshError, MeshPublic, Network, NodeId, NodeKey, Owner,
    CERT_LINE_PREFIX, INVITE_LINE_PREFIX, SHARE_LINE_PREFIX,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const KIND_CERT: u8 = 1;
pub const KIND_RECORD: u8 = 2;
pub const KIND_LIST: u8 = 3;

pub const CERT_LABEL: &str = "tsubasa node certificate 1|";
pub const RECORD_LABEL: &str = "tsubasa node record 1|";

pub const MAX_BEHIND: usize = 8;
pub const MAX_PLACES: usize = 8;
pub const MAX_GRANTS: usize = 16;
pub const MAX_WHAT: usize = 64;
pub const MAX_LINKS: usize = 48;
pub const MAX_WANTS: usize = 8;
pub const MAX_RUNS: usize = 40;

pub const ANYWHERE: &str = "*";
pub const INVITED_FOR: Duration = Duration::from_secs(24 * 3600);

/// Permission bitmask (`uint16`, `mesh/cert.go`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Rights(pub u16);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const RELAY: Self = Self(1 << 0);
    pub const EXIT: Self = Self(1 << 1);
    pub const OPEN: Self = Self(1 << 2);
    pub const LEAVE: Self = Self(1 << 3);
    pub const MANAGE: Self = Self(1 << 4);
    pub const ADMIT: Self = Self(1 << 5);
    pub const INVITED: Self = Self(1 << 14);
    pub const REVOKED: Self = Self(1 << 15);
    pub const ALL: Self = Self(u16::MAX);

    /// Personal workstation / phone rights (`Open | Leave | Manage | Admit`).
    pub const OWN: Self = Self(Self::OPEN.0 | Self::LEAVE.0 | Self::MANAGE.0 | Self::ADMIT.0);
    /// VPS server rights (`Relay | Exit | Leave`).
    pub const SERVES: Self = Self(Self::RELAY.0 | Self::EXIT.0 | Self::LEAVE.0);

    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    #[inline]
    pub const fn has(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub fn parse_str(s: &str) -> Result<Self, MeshError> {
        let mut r = Self::NONE;
        for tok in s.split(|c: char| c == ',' || c == ' ') {
            if tok.is_empty() {
                continue;
            }
            let flag = match tok {
                "relay" => Self::RELAY,
                "exit" => Self::EXIT,
                "open" => Self::OPEN,
                "leave" => Self::LEAVE,
                "manage" => Self::MANAGE,
                "admit" => Self::ADMIT,
                "own" => Self::OWN,
                "server" => Self::SERVES,
                other => {
                    return Err(MeshError::InvalidInput(format!(
                        "{other:?} is no right of a machine's"
                    )));
                }
            };
            r = r.union(flag);
        }
        Ok(r)
    }
}

impl std::ops::BitOr for Rights {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitAnd for Rights {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl std::ops::BitOrAssign for Rights {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitAndAssign for Rights {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.intersects(Self::REVOKED) {
            return f.write_str("out");
        }
        let table = [
            (Self::RELAY, "relay"),
            (Self::EXIT, "exit"),
            (Self::OPEN, "open"),
            (Self::LEAVE, "leave"),
            (Self::MANAGE, "manage"),
            (Self::ADMIT, "admit"),
        ];
        let mut first = true;
        for (bit, name) in table {
            if self.intersects(bit) {
                if !first {
                    f.write_str(",")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rights(0x{:04x}: {})", self.0, self)
    }
}

/// IP prefix (`netip.Prefix` equivalent) for `Cert.Behind`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl IpPrefix {
    pub fn new(addr: IpAddr, bits: u8) -> Self {
        Self {
            addr: unmap_ip(addr),
            bits,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self.addr {
            IpAddr::V4(_) => self.bits <= 32,
            IpAddr::V6(_) => self.bits <= 128,
        }
    }

    pub fn masked(&self) -> Self {
        match self.addr {
            IpAddr::V4(v4) => {
                let b = self.bits.min(32);
                let mask = if b == 0 { 0u32 } else { !0u32 << (32 - b) };
                Self {
                    addr: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)),
                    bits: b,
                }
            }
            IpAddr::V6(v6) => {
                let b = self.bits.min(128);
                let mask = if b == 0 { 0u128 } else { !0u128 << (128 - b) };
                Self {
                    addr: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)),
                    bits: b,
                }
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if !self.is_valid() {
            return false;
        }
        let ip = unmap_ip(ip);
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.bits == 0 {
                    0u32
                } else {
                    !0u32 << (32 - self.bits)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if self.bits == 0 {
                    0u128
                } else {
                    !0u128 << (128 - self.bits)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    }

    /// Exact parity with `mesh/inside.go:goodBehind`.
    pub fn is_good_behind(&self) -> bool {
        if !self.is_valid() || *self != self.masked() || self.bits < 8 {
            return false;
        }
        match self.addr {
            IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_multicast() && !v4.is_link_local(),
            IpAddr::V6(v6) => {
                !v6.is_loopback()
                    && !v6.is_multicast()
                    && !((v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl fmt::Debug for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl FromStr for IpPrefix {
    type Err = MeshError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_s, bits_s) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| MeshError::InvalidInput(format!("invalid prefix: {s}")))?;
        let addr: IpAddr = ip_s
            .parse()
            .map_err(|_| MeshError::InvalidInput(format!("invalid prefix ip: {s}")))?;
        let bits: u8 = bits_s
            .parse()
            .map_err(|_| MeshError::InvalidInput(format!("invalid prefix bits: {s}")))?;
        let p = Self::new(addr, bits);
        if !p.is_valid() {
            return Err(MeshError::InvalidInput(format!("prefix out of range: {s}")));
        }
        Ok(p)
    }
}

impl Serialize for IpPrefix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpPrefix {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Scoped guest grant (`mesh.Grant`).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct Grant {
    pub of: NodeId,
    pub what: String,
}

/// Validates a DNS label name (`mesh.GoodName`: `[a-z0-9-]`, 1..=63, no leading/trailing `-`).
pub fn good_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Validates a scoped guest grant target (`mesh/guest.go:goodWhat`).
pub fn good_what(s: &str) -> Result<(), MeshError> {
    if s == ANYWHERE {
        return Ok(());
    }
    let stripped = s.strip_prefix("udp:").unwrap_or(s);
    let (host, port) = if s.contains('[') {
        if let Some(idx) = s.rfind(':') {
            let h = s[..idx].strip_prefix("udp:").unwrap_or(&s[..idx]);
            (h, &s[idx + 1..])
        } else {
            ("", "")
        }
    } else if let Some((h, p)) = stripped.split_once(':') {
        (h, p)
    } else {
        ("", "")
    };
    let port_num: u16 = port.parse().map_err(|_| bad_what_err(s))?;
    if port_num == 0 || port_num.to_string() != port {
        return Err(bad_what_err(s));
    }
    if !host.is_empty() {
        let combined = format!("{host}:{port}");
        let parsed: SocketAddr = combined.parse().map_err(|_| bad_what_err(s))?;
        if parsed.to_string() != combined {
            return Err(bad_what_err(s));
        }
    }
    Ok(())
}

fn bad_what_err(s: &str) -> MeshError {
    MeshError::InvalidInput(format!(
        "{s:?} is nothing to be given: :PORT, udp::PORT, ADDRESS:PORT behind the machine, or {ANYWHERE}"
    ))
}

#[inline]
pub fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

#[inline]
pub fn unmap_sockaddr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(unmap_ip(sa.ip()), sa.port())
}

/// Signed node certificate (`mesh.Cert`, `kindCert = 0x01`).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Cert {
    pub rank: u32,
    pub serial: u32,
    pub can: Rights,
    pub key: MeshPublic,
    pub by: NodeId,
    pub name: String,
    pub behind: Vec<IpPrefix>,
    pub at: Vec<SocketAddr>,
    pub only: Vec<Grant>,
}

impl Cert {
    /// Expiration time of an invitation certificate (`Serial + 24h`).
    pub fn until(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.serial as u64) + INVITED_FOR
    }

    /// True if certificate represents a scoped guest or guest invitation (`Can &^ Invited == 0 && !Only.is_empty()`).
    pub fn is_guest(&self) -> bool {
        self.can.without(Rights::INVITED) == Rights::NONE && !self.only.is_empty()
    }

    /// Encodes and signs the certificate with `ed25519_seed` under `net`.
    pub fn sign_with_seed(&self, net: Network, ed25519_seed: &[u8; 32]) -> Result<Vec<u8>, MeshError> {
        if !good_name(&self.name) {
            return Err(MeshError::InvalidInput(format!(
                "{:?} is no name for a machine: a to z, 0 to 9 and -, 63 at most",
                self.name
            )));
        }
        if self.behind.len() > MAX_BEHIND
            || self.at.len() > MAX_PLACES
            || self.only.len() > MAX_GRANTS
        {
            return Err(MeshError::InvalidInput(format!(
                "more than {MAX_BEHIND} behind networks, {MAX_PLACES} external addresses, or {MAX_GRANTS} grants"
            )));
        }
        let mut b = Vec::with_capacity(128 + 64);
        b.push(KIND_CERT);
        b.extend_from_slice(&self.rank.to_be_bytes());
        b.extend_from_slice(&self.serial.to_be_bytes());
        b.extend_from_slice(&self.can.bits().to_be_bytes());
        b.extend_from_slice(&self.key.sign);
        b.extend_from_slice(&self.key.agree);
        b.extend_from_slice(self.by.as_bytes());
        b.push(self.name.len() as u8);
        b.extend_from_slice(self.name.as_bytes());
        b.push(self.behind.len() as u8);
        for p in &self.behind {
            if !p.is_good_behind() {
                return Err(MeshError::InvalidInput(format!(
                    "{p} is no network to have behind a node"
                )));
            }
            append_addr(&mut b, p.addr);
            b.push(p.bits);
        }
        b.push(self.at.len() as u8);
        for a in &self.at {
            append_addr(&mut b, a.ip());
            b.extend_from_slice(&a.port().to_be_bytes());
        }
        b.push(self.only.len() as u8);
        for g in &self.only {
            if g.what.len() > MAX_WHAT {
                return Err(MeshError::InvalidInput(format!("{:?} is too long", g.what)));
            }
            b.extend_from_slice(g.of.as_bytes());
            b.push(g.what.len() as u8);
            b.extend_from_slice(g.what.as_bytes());
        }
        let msg = net.over(CERT_LABEL, &b);
        let sig = mesh_ed25519_sign(ed25519_seed, &msg);
        b.extend_from_slice(&sig);
        Ok(b)
    }

    pub fn sign_by_owner(&self, owner: &Owner) -> Result<Vec<u8>, MeshError> {
        let mut c = self.clone();
        c.by = NodeId::ZERO;
        c.sign_with_seed(owner.net(), owner.seed())
    }

    /// Parses a raw certificate without verifying the Ed25519 signature (`Network::signed` verifies).
    pub fn parse(raw: &[u8]) -> Result<Self, MeshError> {
        if raw.len() < 1 + 64 || raw[0] != KIND_CERT {
            return Err(MeshError::CutShort);
        }
        let mut r = WireReader::new(&raw[1..raw.len() - 64]);
        let rank = r.u32();
        let serial = r.u32();
        let can = Rights(r.u16());
        let sign = r.bytes32();
        let agree = r.bytes32();
        let by = NodeId(r.bytes8());
        let name_len = r.u8() as usize;
        let name_bytes = r.take(name_len);
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| MeshError::CutShort)?
            .to_string();

        let behind_n = r.count(MAX_BEHIND);
        let mut behind = Vec::with_capacity(behind_n);
        for _ in 0..behind_n {
            let a = r.addr();
            let bits = r.u8();
            behind.push(IpPrefix::new(a, bits));
        }

        let at_n = r.count(MAX_PLACES);
        let mut at = Vec::with_capacity(at_n);
        for _ in 0..at_n {
            let a = r.addr();
            let port = r.u16();
            at.push(SocketAddr::new(a, port));
        }

        let only_n = r.count(MAX_GRANTS);
        let mut only = Vec::with_capacity(only_n);
        for _ in 0..only_n {
            let of = NodeId(r.bytes8());
            let wlen = r.u8() as usize;
            let wbytes = r.take(wlen);
            let what = std::str::from_utf8(wbytes)
                .map_err(|_| MeshError::CutShort)?
                .to_string();
            only.push(Grant { of, what });
        }

        if r.bad || !good_name(&name) || behind.iter().any(|p| !p.is_good_behind()) {
            return Err(MeshError::CutShort);
        }
        Ok(Self {
            rank,
            serial,
            can,
            key: MeshPublic { sign, agree },
            by,
            name,
            behind,
            at,
            only,
        })
    }
}

/// Reachable address advertised in a node `Record` or DHT `Whereabouts`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Place {
    pub addr: SocketAddr,
    /// Reflexive NAT address observed by peers (`FieldFrom`) or global IPv6.
    pub seen: bool,
    /// Private LAN address behind the same router.
    pub near: bool,
    /// Router changes the external port per peer (symmetric NAT, wire bit 2 = `0x04`).
    pub moves: bool,
}

/// Quantized link metric advertised in a node `Record`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LinkStat {
    pub to: NodeId,
    pub rtt: Duration,
    pub loss: f64,
    pub rate: f64, // bytes/sec
    pub via: bool,
}

impl LinkStat {
    /// Exact Go `Link.coarse()` quantization (`mesh/record.go`).
    pub fn coarse(&self) -> (u16, u8, u8) {
        let rtt_100us = (self.rtt.as_micros() / 100).min(u16::MAX as u128) as u16;
        let loss = (255.0 * self.loss.clamp(0.0, 1.0)).round() as u8;
        let k = self.rate * 8.0 / 1000.0;
        let rate = if k > 1.0 {
            (8.0 * k.log2()).round().min(255.0) as u8
        } else {
            0
        };
        (rtt_100us, loss, rate)
    }

    /// Exact Go `fine()` inverse quantization (`mesh/record.go`).
    pub fn fine(to: NodeId, rtt: u16, loss: u8, rate: u8, via: bool) -> Self {
        let rate_bps = if rate > 0 {
            2.0f64.powf(rate as f64 / 8.0) * 1000.0 / 8.0
        } else {
            0.0
        };
        Self {
            to,
            rtt: Duration::from_micros(rtt as u64 * 100),
            loss: loss as f64 / 255.0,
            rate: rate_bps,
            via,
        }
    }

    /// Exact Go `Link.moved()` significance test (`mesh/record.go`).
    pub fn moved(&self, was: &Self) -> bool {
        let d = self.rtt.abs_diff(was.rtt);
        let hi = self.rate.max(was.rate);
        let lo = self.rate.min(was.rate);
        (d >= Duration::from_millis(5) && d.saturating_mul(10) >= was.rtt)
            || (self.loss - was.loss).abs() >= 0.02
            || hi > 1.25 * lo
    }
}

/// Self-signed node presence & link record (`mesh.Record`, `kindRecord = 0x02`).
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Record {
    pub node: NodeId,
    pub version: u32,
    pub at: Vec<Place>,
    pub links: Vec<LinkStat>,
    pub wants: Vec<NodeId>,
    pub runs: String,
}

impl Record {
    pub fn sign(&self, net: Network, key: &NodeKey) -> Vec<u8> {
        let mut b = Vec::with_capacity(128 + 64);
        b.push(KIND_RECORD);
        b.extend_from_slice(self.node.as_bytes());
        b.extend_from_slice(&self.version.to_be_bytes());
        append_places(&mut b, &self.at);
        let links = &self.links[..self.links.len().min(MAX_LINKS)];
        b.push(links.len() as u8);
        for l in links {
            let (rtt, loss, rate) = l.coarse();
            b.extend_from_slice(l.to.as_bytes());
            b.extend_from_slice(&rtt.to_be_bytes());
            b.push(loss);
            b.push(rate);
            b.push(u8::from(l.via));
        }
        let wants = &self.wants[..self.wants.len().min(MAX_WANTS)];
        b.push(wants.len() as u8);
        for w in wants {
            b.extend_from_slice(w.as_bytes());
        }
        let runs_bytes = self.runs.as_bytes();
        let runs_len = runs_bytes.len().min(MAX_RUNS);
        b.push(runs_len as u8);
        b.extend_from_slice(&runs_bytes[..runs_len]);

        let msg = net.over(RECORD_LABEL, &b);
        let sig = key.sign(&msg);
        b.extend_from_slice(&sig);
        b
    }

    pub fn parse(raw: &[u8]) -> Result<Self, MeshError> {
        if raw.len() < 1 + 64 || raw[0] != KIND_RECORD {
            return Err(MeshError::CutShort);
        }
        let mut d = WireReader::new(&raw[1..raw.len() - 64]);
        let node = NodeId(d.bytes8());
        let version = d.u32();
        let at = d.places();
        let links_n = d.count(MAX_LINKS);
        let mut links = Vec::with_capacity(links_n);
        for _ in 0..links_n {
            let to = NodeId(d.bytes8());
            let rtt = d.u16();
            let loss = d.u8();
            let rate = d.u8();
            let via = (d.u8() & 1) != 0;
            links.push(LinkStat::fine(to, rtt, loss, rate, via));
        }
        let wants_n = d.count(MAX_WANTS);
        let mut wants = Vec::with_capacity(wants_n);
        for _ in 0..wants_n {
            wants.push(NodeId(d.bytes8()));
        }
        let runs_len = d.u8() as usize;
        let runs_bytes = d.take(runs_len);
        let runs = String::from_utf8_lossy(runs_bytes).into_owned();
        if d.bad {
            return Err(MeshError::CutShort);
        }
        Ok(Self {
            node,
            version,
            at,
            links,
            wants,
            runs,
        })
    }

    /// Returns `(topology_same, figures_same)` matching `mesh/record.go:Record.same`.
    pub fn same(&self, was: &Self) -> (bool, bool) {
        let topo = self.at == was.at
            && self.wants == was.wants
            && self.runs == was.runs
            && self.links.len() == was.links.len()
            && self
                .links
                .iter()
                .zip(was.links.iter())
                .all(|(a, b)| a.to == b.to && a.via == b.via);
        let figs = topo
            && !self.links.iter().any(|l| {
                was.links
                    .iter()
                    .find(|x| x.to == l.to)
                    .is_none_or(|old| l.moved(old))
            });
        (topo, figs)
    }
}

pub fn cert_line(raw: &[u8]) -> String {
    encode_line(CERT_LINE_PREFIX, raw)
}

pub fn parse_cert_line(s: &str) -> Result<Vec<u8>, MeshError> {
    decode_line(CERT_LINE_PREFIX, s)
}

pub fn is_share_line(s: &str) -> bool {
    s.trim().starts_with(SHARE_LINE_PREFIX)
}

pub fn is_join_line(s: &str) -> bool {
    s.trim().starts_with(INVITE_LINE_PREFIX)
}

pub(crate) fn append_addr(b: &mut Vec<u8>, ip: IpAddr) {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            b.push(4);
            b.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            b.push(16);
            b.extend_from_slice(&v6.octets());
        }
    }
}

pub(crate) fn append_places(b: &mut Vec<u8>, at: &[Place]) {
    let take = at.len().min(MAX_PLACES);
    b.push(take as u8);
    for p in &at[..take] {
        append_addr(b, p.addr.ip());
        b.extend_from_slice(&p.addr.port().to_be_bytes());
        let flags = u8::from(p.seen) | (u8::from(p.near) << 1) | (u8::from(p.moves) << 2);
        b.push(flags);
    }
}

pub(crate) struct WireReader<'a> {
    pub b: &'a [u8],
    pub bad: bool,
}

impl<'a> WireReader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, bad: false }
    }

    pub fn take(&mut self, n: usize) -> &'a [u8] {
        if n > self.b.len() {
            self.bad = true;
            self.b = &[];
            return &[];
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        head
    }

    pub fn u8(&mut self) -> u8 {
        self.take(1).first().copied().unwrap_or(0)
    }

    pub fn u16(&mut self) -> u16 {
        let s = self.take(2);
        if s.len() == 2 {
            u16::from_be_bytes([s[0], s[1]])
        } else {
            0
        }
    }

    pub fn u32(&mut self) -> u32 {
        let s = self.take(4);
        if s.len() == 4 {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        } else {
            0
        }
    }

    pub fn u64(&mut self) -> u64 {
        let hi = self.u32() as u64;
        let lo = self.u32() as u64;
        (hi << 32) | lo
    }

    pub fn bytes8(&mut self) -> [u8; 8] {
        let mut out = [0u8; 8];
        let s = self.take(8);
        if s.len() == 8 {
            out.copy_from_slice(s);
        }
        out
    }

    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let s = self.take(32);
        if s.len() == 32 {
            out.copy_from_slice(s);
        }
        out
    }

    pub fn count(&mut self, most: usize) -> usize {
        let n = self.u8() as usize;
        if n > most {
            self.bad = true;
            return 0;
        }
        n
    }

    pub fn addr(&mut self) -> IpAddr {
        let n = self.u8() as usize;
        match n {
            4 => {
                let s = self.take(4);
                if s.len() == 4 {
                    IpAddr::V4(Ipv4Addr::new(s[0], s[1], s[2], s[3]))
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                }
            }
            16 => {
                let s = self.take(16);
                if s.len() == 16 {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(s);
                    IpAddr::V6(Ipv6Addr::from(arr))
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                }
            }
            _ => {
                self.bad = true;
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            }
        }
    }

    pub fn places(&mut self) -> Vec<Place> {
        let n = self.count(MAX_PLACES);
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let a = self.addr();
            let port = self.u16();
            let how = self.u8();
            // `tsubasa v314.03` (`mesh/whereabouts.go:123`): drop port 0 and non-unicast
            // addresses (unspecified, multicast, broadcast, link-local) so nobody is dialed there.
            if port != 0 && is_global_unicast_or_loopback(a) {
                out.push(Place {
                    addr: SocketAddr::new(a, port),
                    seen: (how & 1) != 0,
                    near: (how & 2) != 0,
                    moves: (how & 4) != 0,
                });
            }
        }
        out
    }
}

/// Exact parity with Go `a.IsGlobalUnicast() || a.IsLoopback()` (`mesh/whereabouts.go:123`).
pub(crate) fn is_global_unicast_or_loopback(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}
