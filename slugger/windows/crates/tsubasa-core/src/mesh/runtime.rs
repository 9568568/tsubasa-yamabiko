// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Live native Rust Mesh runtime (`M4` + `M5`/`M6` hooks):
//! - Single lazy UDP `MeshDoor` socket + 8..16B random UDP `knock()` every 10s (`openEvery = 10s`)
//! - `FieldHave (0x18)` / `FieldFrom (0x19)` reflexive NAT consensus (`agreed_reflexive`)
//! - `TypeMap (0x11)` gossip synchronization
//! - `TypeVia (0x12)` strict 1-hop blind relay (`VIA_TO_MAKER = 1`, `VIA_PASSED_ON = 2`,
//!   `WAY_ROOM = 80`, `WAY_LOSS_COST_S = 100ms`, `by_way` / `way_of` synthetic IPv6 paths)
//! - Bidirectional streams-only `MeshTalk` over `StreamConn` (`is_client = self < peer`,
//!   `accept()` handling `:port`, `:`, `behind:port`, `host:port`, `tsubasa:`, `ip:`, `udp:`,
//!   denying unauthorized targets with `RESET_NOT_GIVEN = 5`)
//! - `MeshNodeExit` supporting `NAME.internal` & `BY>NAME.internal` (dedicated `beside` talk)
//! - Read-only BEP 5/43/44 BitTorrent DHT rendezvous (`find` toggleable, default enabled)
//! - Multi-network `MeshManager` (owner network + unlimited isolated guest shares).

use crate::crypto::{
    TsubasaCryptoError, TsubasaInitiator, TsubasaResponder, CAPABILITIES, CAP_312, CAP_DATAGRAM,
    CAP_DATAGRAM_PACKET, CAP_STREAM,
};
use crate::link::{LinkEvent, TsubasaLink, WAY_LOSS_COST_S, WAY_ROOM};
use crate::mesh::dht::{DhtError, DhtNode, DHT_ENTRIES};
use crate::mesh::identity::{
    MeshError, NodeId, Owner, INVITE_LINE_PREFIX, SHARE_LINE_PREFIX,
};
use crate::mesh::map::{AccessKind, Ask, Answer, Digest, MeshDir, MeshMap, MeshNode, Whereabouts};
use crate::mesh::remote::{
    http_over_stream, things_over_stream, try_afar_trial, MeshHttpResponse, MeshThing,
    RemoteAbout, RemoteTrialResult, RemoteUpdateCheck, STREAM_TARGET_IP, STREAM_TARGET_KEEPER,
    STREAM_TARGET_THINGS,
};
use crate::mesh::wire::{is_share_line, unmap_ip, unmap_sockaddr, Place, Rights};
use crate::mimic::WireShaper;
use crate::obfs::{ObfsError, ObfsMode, Obfuscator, ShortObfuscator};
use crate::stream::{
    parse_datagram_packet, MeshDatagramCodec, MeshDatagramReassembler, StreamConfig, StreamConn,
    TsubasaStream, RESET_NOT_GIVEN,
};
use crate::wire::{
    DropWindow, SizingPolicy, VIA_PASSED_ON, VIA_TO_MAKER,
};
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

pub const MESH_RUNS_LABEL: &str = "yamabiko 314.03";
/// Exact upstream error text returned (`403 Forbidden`) when a remote `manage` peer tries to
/// mutate mesh membership (`/v1/map`, `/v1/ask`, or `POST /v1/run` mesh write commands) (`v314.03`).
pub const REMOTE_MUTATION_FORBIDDEN_ERROR: &str =
    "who is in the network, and as what, is said at a machine that may (admit), and not by way of another";
pub const NODE_KEEPALIVE: Duration = Duration::from_secs(10);
pub const NODE_QUIET: Duration = Duration::from_secs(25);
pub const NODE_DEAD_SILENT: Duration = Duration::from_secs(30);
pub const PQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
pub const KEEP_AFTER: Duration = Duration::from_secs(60);
pub const MAP_ROOM: usize = 1100;
pub const OPEN_EVERY: Duration = Duration::from_secs(10);
pub const MAX_WAYS: usize = 2;
pub const A_TALK: u32 = 1 << 31;
pub const BESIDE_IT: u32 = 1 << 30;
pub const MESH_DEFAULT_MAX_WIRE: usize = 1350 - WAY_ROOM;

// DHT rendezvous & lost diagnostics (`relay/find.go`, `tsubasa v313.70`)
pub const MISSED_FOR: Duration = Duration::from_secs(3);
pub const LOOK_LEAST: Duration = Duration::from_secs(5);
pub const LOOK_MOST: Duration = Duration::from_secs(10 * 60);
pub const LOOK_SOON: Duration = Duration::from_secs(10);
pub const LOOK_AGAIN: Duration = Duration::from_secs(30);
pub const WORD_FOR: Duration = Duration::from_secs(50 * 60);
pub const LOST_AFTER: Duration = Duration::from_secs(15);
pub const LOST_NETWORK: &str = "network";
pub const LOST_OTHER: &str = "other";
pub const LOST_ROUTERS: &str = "routers";
const LOOKS_AT: usize = 3;

// MARK: - Synthetic Relay Path Addressing (`relay/via.go`)

/// Synthetic IPv6 address standing for a 1-hop blind-relay path through `relay` (`[fd 76 69 61 00 00 00 00 || relay]:1`).
pub fn by_way(relay: NodeId) -> SocketAddr {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(b"\xfdvia");
    b[8..16].copy_from_slice(relay.as_bytes());
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(b)), 1)
}

/// Extracts the relay `NodeId` if `addr` is a synthetic `by_way` address.
pub fn way_of(addr: SocketAddr) -> Option<NodeId> {
    let IpAddr::V6(v6) = addr.ip() else {
        return None;
    };
    let o = v6.octets();
    if &o[0..8] == b"\xfdvia\x00\x00\x00\x00" {
        let mut id = [0u8; 8];
        id.copy_from_slice(&o[8..16]);
        Some(NodeId(id))
    } else {
        None
    }
}

#[inline]
pub fn is_way(addr: SocketAddr) -> bool {
    way_of(addr).is_some()
}

// MARK: - Talk Token Derivation (`relay/talk.go`)

/// Normalizes bits into a valid talk token (bit 31 set, bit 30 clear, low byte in `1..=255`).
#[inline]
pub const fn token_of(bits: u32) -> u32 {
    A_TALK | (bits & !(A_TALK | BESIDE_IT | 0xFF)) | (1 + (bits & 0xFF) % 255)
}

/// Computes the deterministic main talk token from both nodes' random halves
/// (first the half of the lexicographically lower `NodeId`).
pub fn named_talk_token(lower_half: u32, higher_half: u32) -> u32 {
    let mut h = Sha256::new();
    h.update(lower_half.to_be_bytes());
    h.update(higher_half.to_be_bytes());
    let sum = h.finalize();
    token_of(u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]]))
}

/// Computes a `beside` talk token for forced 2-hop relay exits (`BY>NAME.internal`).
pub fn beside_talk_token(my_half: u32) -> u32 {
    let rand_low = draw_half() & 0xFFFF;
    token_of(((my_half & 0x3FFF) << 16) | rand_low) | BESIDE_IT
}

#[inline]
pub const fn is_beside_of(token: u32, half: u32) -> bool {
    ((token >> 16) & 0x3FFF) == (half & 0x3FFF)
}

pub fn draw_half() -> u32 {
    let mut b = [0u8; 4];
    OsRng.fill_bytes(&mut b);
    u32::from_be_bytes(b)
}

// MARK: - Reflexive Consensus, Knock Packets, Relay Selection, Join Token Extraction

fn addr_cmp(a: SocketAddr, b: SocketAddr) -> std::cmp::Ordering {
    match (a.ip(), b.ip()) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.octets().cmp(&vb.octets()).then_with(|| a.port().cmp(&b.port())),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.octets().cmp(&vb.octets()).then_with(|| a.port().cmp(&b.port())),
        (IpAddr::V4(_), IpAddr::V6(_)) => std::cmp::Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => std::cmp::Ordering::Greater,
    }
}

/// Exact Go `relay/door.go:agreed`: returns `(best_addr, host_votes, exact_addr_port_votes)`.
/// A symmetric NAT reports the same external IP at a different port per peer (`says > 1 && port == 1`).
pub fn agreed(all: &[SocketAddr]) -> Option<(SocketAddr, usize, usize)> {
    if all.is_empty() {
        return None;
    }
    let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
    let mut ports: HashMap<SocketAddr, usize> = HashMap::new();
    for &raw in all {
        let a = unmap_sockaddr(raw);
        *hosts.entry(a.ip()).or_insert(0) += 1;
        *ports.entry(a).or_insert(0) += 1;
    }
    let mut best: Option<(SocketAddr, usize, usize)> = None;
    for (a, n) in ports {
        let h = hosts[&a.ip()];
        let better = match best {
            None => true,
            Some((ba, bs, bp)) => {
                h > bs || (h == bs && (n > bp || (n == bp && addr_cmp(a, ba).is_lt())))
            }
        };
        if better {
            best = Some((a, h, n));
        }
    }
    best
}

/// Extracts a `tsubasa-join:...` or `tsubasa-share:...` token from raw user input,
/// stripping surrounding CLI invocations (e.g. `tsubasa-tun mesh join /etc/tsubasa/mesh <token>`),
/// quotes, and whitespace.
pub fn extract_join_or_share(raw: &str) -> String {
    let strip_punct = |c: char| {
        matches!(
            c,
            '\'' | '"' | '`' | ',' | ';' | ')' | '(' | '<' | '>' | '[' | ']'
        )
    };
    for tok in raw.split_whitespace() {
        let cleaned = tok.trim_matches(strip_punct);
        if cleaned.starts_with(INVITE_LINE_PREFIX) || cleaned.starts_with(SHARE_LINE_PREFIX) {
            return cleaned.to_string();
        }
    }
    for prefix in [INVITE_LINE_PREFIX, SHARE_LINE_PREFIX] {
        if let Some(idx) = raw.find(prefix) {
            let rest = &raw[idx..];
            let end = rest
                .find(|c: char| c.is_whitespace() || strip_punct(c))
                .unwrap_or(rest.len());
            return rest[..end].to_string();
        }
    }
    raw.trim().to_string()
}

/// Exact non-symmetric consensus across peer-reported `FieldFrom` endpoints.
pub fn agreed_reflexive(seen: &HashMap<NodeId, SocketAddr>) -> Option<SocketAddr> {
    if seen.is_empty() {
        return None;
    }
    let has_public = seen.values().any(|a| is_open_ip(a.ip()));
    let filtered: Vec<SocketAddr> = seen
        .values()
        .copied()
        .filter(|a| is_open_ip(a.ip()) || !has_public)
        .collect();
    let (at, _says, port) = agreed(&filtered)?;
    if port > 1 || filtered.len() == 1 {
        Some(at)
    } else {
        None
    }
}

/// Cloud host metadata / link-local IMDS addresses (`relay/forhost.go:hostsOwn`, `tsubasa v314.03`):
/// never reachable by clients or accepted as self-reported mesh endpoints.
pub fn is_hosts_own(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [169, 254, 169, 254] // AWS / GCP / Azure / DigitalOcean / etc.
                | [169, 254, 170, 2] // AWS ECS task metadata
                | [169, 254, 170, 23] // AWS EKS pod identity
                | [169, 254, 0, 23] // Tencent Cloud
                | [100, 100, 100, 200] // Alibaba Cloud
                | [168, 63, 129, 16] // Azure WireServer
                | [192, 0, 0, 192] // Oracle Cloud IMDS
        ),
        IpAddr::V6(v6) => matches!(
            v6.segments(),
            [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] // AWS IPv6 IMDS fd00:ec2::254
                | [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023] // AWS fd00:ec2::23
                | [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254] // GCP fd20:ce::254
                | [0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 0x0001] // Akamai fd00:a9fe:a9fe::1
        ),
    }
}

pub fn is_open_ip(ip: IpAddr) -> bool {
    let ip = unmap_ip(ip);
    if is_hosts_own(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xfe00) != 0xfc00
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Returns external addresses where `node` is reachable (`relay/mesh.go:reachedAt`, `tsubasa v314.03`):
/// owner-signed `node.cert.at` plus self-reported `node.said.at` filtered strictly by `is_open_ip`
/// (rejecting private, CGNAT, link-local, loopback, and cloud metadata `hosts_own` addresses).
pub fn reached_at(node: &MeshNode) -> Vec<SocketAddr> {
    let mut to: Vec<SocketAddr> = node.cert.at.iter().copied().map(unmap_sockaddr).collect();
    for p in &node.said.at {
        let addr = unmap_sockaddr(p.addr);
        if !p.seen && !p.near && is_open_ip(addr.ip()) && !to.contains(&addr) {
            to.push(addr);
        }
    }
    to
}

/// Reports whether a remote `manage` peer HTTP request over `tsubasa:` attempts to mutate mesh
/// membership (`/v1/map`, `/v1/ask`, or `POST /v1/run` with `mesh` subcommands other than `show`)
/// (`tsubasa v314.03`: `cmd/tsubasa-tun/control.go` & `settings.go`).
pub fn is_forbidden_remote_keeper_request(method: &str, path: &str, body: &[u8]) -> bool {
    let clean_path = path.split('?').next().unwrap_or(path);
    if method.eq_ignore_ascii_case("POST")
        && (clean_path == "/v1/map" || clean_path == "/v1/ask")
    {
        return true;
    }
    if method.eq_ignore_ascii_case("POST") && clean_path == "/v1/run" {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
            if let Some(args) = val.get("args").and_then(|v| v.as_array()) {
                let first = args.first().and_then(|v| v.as_str()).unwrap_or("");
                let second = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
                if first == "mesh" && second != "show" {
                    return true;
                }
            }
        }
    }
    false
}

/// Builds an 8..=16 byte cryptographically random UDP knock packet (`relay/door.go:knock`).
pub fn build_knock_packet() -> Vec<u8> {
    let mut len_b = [0u8; 1];
    OsRng.fill_bytes(&mut len_b);
    let len = 8 + (len_b[0] as usize % 9); // 8..=16 bytes
    let mut pkt = vec![0u8; len];
    OsRng.fill_bytes(&mut pkt);
    pkt
}

/// Selects up to `MAX_WAYS` (2) best 1-hop blind relays ranked by
/// `RTT(self, R) + RTT(R, to) + (Loss(self, R) + Loss(R, to)) * 100ms` (`relay/via.go:ways`).
pub fn select_best_relays(
    map: &MeshMap,
    to: NodeId,
    direct_peers: &HashSet<NodeId>,
) -> Vec<(NodeId, Duration)> {
    let self_id = map.self_id();
    let mut candidates: Vec<(NodeId, Duration)> = Vec::new();
    for n in map.nodes() {
        if n.id == to
            || n.id == self_id
            || !n.cert.can.intersects(Rights::RELAY)
            || n.cert.can.intersects(Rights::REVOKED)
            || !direct_peers.contains(&n.id)
        {
            continue;
        }
        let (Some(there), Some(on)) = (map.way(self_id, n.id), map.way(n.id, to)) else {
            continue;
        };
        if there.via || on.via {
            continue;
        }
        let loss_pen = Duration::from_secs_f64((there.loss + on.loss) * WAY_LOSS_COST_S);
        let cost = there.rtt + on.rtt + loss_pen;
        candidates.push((n.id, cost));
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.0.cmp(&b.0.0)));
    candidates.truncate(MAX_WAYS);
    candidates
}

/// Parses an exit specification (`NAME.internal` or `BY>NAME.internal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMeshExit {
    pub relay_name: Option<String>,
    pub exit_name: String,
}

pub fn parse_mesh_exit_spec(raw: &str) -> Option<ParsedMeshExit> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let (relay_name, target) = if let Some((by, to)) = trimmed.split_once('>') {
        let by = by.trim().trim_end_matches(".internal");
        if by.is_empty() {
            return None;
        }
        (Some(by.to_string()), to.trim())
    } else {
        (None, trimmed.as_str())
    };
    let exit_name = target.strip_suffix(".internal")?;
    if exit_name.is_empty() || exit_name.contains('.') {
        return None;
    }
    Some(ParsedMeshExit {
        relay_name,
        exit_name: exit_name.to_string(),
    })
}

// MARK: - Single Lazy UDP Door (`relay/door.go`)

/// Single lazily opened UDP socket shared by outbound mesh sessions, inbound sessions,
/// random 8-16B NAT knocks, and read-only DHT queries.
pub struct MeshDoor {
    sock: Mutex<Option<Arc<UdpSocket>>>,
    static_port: Mutex<u16>,
    generation: AtomicU64,
}

impl MeshDoor {
    pub fn new(static_port: u16) -> Arc<Self> {
        Arc::new(Self {
            sock: Mutex::new(None),
            static_port: Mutex::new(static_port),
            generation: AtomicU64::new(0),
        })
    }

    pub fn is_open(&self) -> bool {
        self.sock.lock().is_some()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.sock.lock().as_ref().and_then(|s| s.local_addr().ok())
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Lazily binds the UDP door socket on first use (never binds before a mesh exists).
    pub async fn ensure_open(&self) -> Result<Arc<UdpSocket>, String> {
        if let Some(existing) = self.sock.lock().clone() {
            return Ok(existing);
        }
        let port = *self.static_port.lock();
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let sock = UdpSocket::bind(bind_addr)
            .await
            .or_else(|_| {
                std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
                    s.set_nonblocking(true)?;
                    UdpSocket::from_std(s)
                })
            })
            .map_err(|e| format!("mesh door bind failed: {e}"))?;
        let arc = Arc::new(sock);
        *self.sock.lock() = Some(Arc::clone(&arc));
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(arc)
    }

    /// Rebinds the door socket after a physical network/gateway change (`lateDoor.follows`).
    pub async fn rebind(&self) -> Result<Arc<UdpSocket>, String> {
        *self.sock.lock() = None;
        self.ensure_open().await
    }

    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> Result<usize, String> {
        let sock = self.ensure_open().await?;
        sock.send_to(data, target)
            .await
            .map_err(|e| format!("mesh door send failed: {e}"))
    }

    pub async fn send_knock(&self, target: SocketAddr) -> Result<(), String> {
        let pkt = build_knock_packet();
        let _ = self.send_to(&pkt, target).await?;
        Ok(())
    }

    pub fn close(&self) {
        *self.sock.lock() = None;
    }
}

// MARK: - Peer Session & Bidirectional Talk (`relay/mesh.go`, `relay/talk.go`)

enum SessionShaper {
    None,
    Long(Obfuscator),
    Short(ShortObfuscator),
}

impl SessionShaper {
    fn for_session(psk: &[u8; 32], direct: bool, cap_312: bool) -> Self {
        if !direct {
            Self::None
        } else if cap_312 {
            Self::Short(ShortObfuscator::new(psk, ObfsMode::Plain))
        } else {
            Self::Long(Obfuscator::new(psk, ObfsMode::Plain))
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Long(o) => WireShaper::overhead(o),
            Self::Short(s) => s.overhead_bytes(),
        }
    }

    fn wrap(&self, bare: &[u8]) -> Vec<u8> {
        match self {
            Self::None => bare.to_vec(),
            Self::Long(o) => o.wrap(bare),
            Self::Short(s) => s.wrap(bare),
        }
    }

    fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>, ObfsError> {
        match self {
            Self::None => Ok(pkt.to_vec()),
            Self::Long(o) => o.unwrap(pkt),
            Self::Short(s) => s.unwrap(pkt),
        }
    }

    fn peek_sid(&self, pkt: &[u8]) -> Option<u32> {
        match self {
            Self::None => {
                if pkt.len() < 4 {
                    None
                } else {
                    Some(u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]))
                }
            }
            Self::Long(o) => WireShaper::peek_sid(o, pkt),
            Self::Short(s) => s.peek_sid(pkt),
        }
    }
}

struct PeerSession {
    peer_id: NodeId,
    mine: bool,
    psk: [u8; 32],
    remote_addr: Mutex<SocketAddr>,
    via_relay: Option<NodeId>,
    link: Arc<TsubasaLink>,
    shaper: SessionShaper,
    created_at: Instant,
    ready_flushed: AtomicBool,
    last_rx: Mutex<Instant>,
    last_tx: Mutex<Instant>,
    last_knock: Mutex<Instant>,
    peer_half: Mutex<Option<u32>>,
}

impl PeerSession {
    fn is_direct(&self) -> bool {
        self.via_relay.is_none()
    }

    fn is_quiet(&self) -> bool {
        self.last_rx.lock().elapsed() > NODE_QUIET
    }

    fn is_dead_silent(&self) -> bool {
        self.last_rx.lock().elapsed() > NODE_DEAD_SILENT
    }

    fn seal_wire(&self, bare: &[u8]) -> Vec<u8> {
        self.shaper.wrap(bare)
    }

    fn unwrap_wire(&self, pkt: &[u8]) -> Result<Vec<u8>, ObfsError> {
        self.shaper.unwrap(pkt)
    }

    fn peek_sid(&self, pkt: &[u8]) -> Option<u32> {
        self.shaper.peek_sid(pkt)
    }
}

fn default_system_label() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}/{arch}")
}

pub struct MeshTalk {
    pub peer_id: NodeId,
    pub token: u32,
    pub is_beside: bool,
    pub via_relay: Option<NodeId>,
    pub conn: Arc<StreamConn>,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
}

/// Handler invoked when a remote peer opens a `tsubasa:` control stream to this node.
pub type LocalKeeperHandler = Arc<dyn Fn(NodeId, TsubasaStream) + Send + Sync>;

#[derive(Clone, Debug)]
struct MissedPeer {
    since: SystemTime,
    next: SystemTime,
    again: SystemTime,
    near: bool,
    whereabouts: Option<Whereabouts>,
    left: Vec<Place>,
    until: Option<SystemTime>,
}

/// Live Mesh network runtime for a single Mesh directory (either primary owner network or a guest share).
pub struct MeshRuntime {
    dir: MeshDir,
    rt: tokio::runtime::Handle,
    map: Arc<Mutex<MeshMap>>,
    door: Arc<MeshDoor>,
    dht: Mutex<Option<Arc<DhtNode>>>,
    dht_busy: AtomicBool,
    dht_alone: AtomicBool,
    dht_seen: Mutex<Option<Place>>,
    my_places: Mutex<Vec<Place>>,
    find_enabled: AtomicBool,
    runs_label: String,
    began_iso: String,
    sessions: Arc<Mutex<HashMap<NodeId, Arc<PeerSession>>>>,
    pending_dials: Arc<Mutex<HashMap<NodeId, (TsubasaInitiator, [u8; 32], Vec<SocketAddr>)>>>,
    responders: Arc<Mutex<HashMap<(NodeId, [u8; 32]), Arc<TsubasaResponder>>>>,
    talks: Arc<Mutex<HashMap<(NodeId, u32), Arc<MeshTalk>>>>,
    halves: Arc<Mutex<HashMap<NodeId, u32>>>,
    seen_from: Arc<Mutex<HashMap<NodeId, SocketAddr>>>,
    from_ips: Arc<Mutex<HashMap<NodeId, IpAddr>>>,
    whereabouts: Arc<Mutex<HashMap<NodeId, Whereabouts>>>,
    missed: Mutex<HashMap<NodeId, MissedPeer>>,
    handed_on_bytes: Arc<AtomicU64>,
    map_datagrams_sent: Arc<AtomicU64>,
    keeper_handler: Mutex<Option<LocalKeeperHandler>>,
    local_things: Arc<Mutex<Vec<MeshThing>>>,
    wake: Arc<Notify>,
    dial_now: AtomicBool,
    stopped: Arc<AtomicBool>,
}

impl MeshRuntime {
    pub fn start(
        dir: MeshDir,
        rt: tokio::runtime::Handle,
        runs_label: String,
        find_enabled: bool,
    ) -> Result<Arc<Self>, MeshError> {
        let runs_label = if runs_label.trim().is_empty() {
            MESH_RUNS_LABEL.to_string()
        } else {
            runs_label
        };
        let now = SystemTime::now();
        let mut m = dir.open(now)?;
        m.set_runs(runs_label.clone(), now);
        m.set_finds(find_enabled);
        let static_port = m
            .node(m.self_id())
            .cert
            .at
            .first()
            .map(|a| a.port())
            .unwrap_or(0);

        let runtime = Arc::new(Self {
            dir,
            rt: rt.clone(),
            map: Arc::new(Mutex::new(m)),
            door: MeshDoor::new(static_port),
            dht: Mutex::new(None),
            dht_busy: AtomicBool::new(false),
            dht_alone: AtomicBool::new(false),
            dht_seen: Mutex::new(None),
            my_places: Mutex::new(Vec::new()),
            find_enabled: AtomicBool::new(find_enabled),
            runs_label,
            began_iso: chrono::Utc::now().to_rfc3339(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_dials: Arc::new(Mutex::new(HashMap::new())),
            responders: Arc::new(Mutex::new(HashMap::new())),
            talks: Arc::new(Mutex::new(HashMap::new())),
            halves: Arc::new(Mutex::new(HashMap::new())),
            seen_from: Arc::new(Mutex::new(HashMap::new())),
            from_ips: Arc::new(Mutex::new(HashMap::new())),
            whereabouts: Arc::new(Mutex::new(HashMap::new())),
            missed: Mutex::new(HashMap::new()),
            handed_on_bytes: Arc::new(AtomicU64::new(0)),
            map_datagrams_sent: Arc::new(AtomicU64::new(0)),
            keeper_handler: Mutex::new(None),
            local_things: Arc::new(Mutex::new(Vec::new())),
            wake: Arc::new(Notify::new()),
            dial_now: AtomicBool::new(false),
            stopped: Arc::new(AtomicBool::new(false)),
        });

        let me_loop = Arc::clone(&runtime);
        rt.spawn(async move {
            me_loop.run_event_loop().await;
        });

        Ok(runtime)
    }

    pub fn set_keeper_handler(&self, handler: Option<LocalKeeperHandler>) {
        *self.keeper_handler.lock() = handler;
    }

    pub fn set_local_things(&self, things: Vec<MeshThing>) {
        *self.local_things.lock() = things;
    }

    pub fn set_find_enabled(&self, enabled: bool) {
        self.find_enabled.store(enabled, Ordering::Release);
        self.map.lock().set_finds(enabled);
        self.wake.notify_waiters();
    }

    pub fn find_enabled(&self) -> bool {
        self.find_enabled.load(Ordering::Acquire)
    }

    pub fn dir(&self) -> &MeshDir {
        &self.dir
    }

    pub fn runs_label(&self) -> &str {
        &self.runs_label
    }

    pub fn map(&self) -> &Arc<Mutex<MeshMap>> {
        &self.map
    }

    pub fn handed_on_bytes(&self) -> u64 {
        self.handed_on_bytes.load(Ordering::Relaxed)
    }

    pub fn map_datagrams_sent(&self) -> u64 {
        self.map_datagrams_sent.load(Ordering::Relaxed)
    }

    pub fn persist_now(&self) -> Result<(), MeshError> {
        let m = self.map.lock();
        self.dir.keep(&m)
    }

    pub fn do_ask(&self, ask: Ask) -> Result<Answer, MeshError> {
        let ans = {
            let mut m = self.map.lock();
            let res = m.do_ask(ask, SystemTime::now())?;
            let _ = self.dir.keep(&m);
            res
        };
        self.wake.notify_waiters();
        Ok(ans)
    }

    pub fn handle_network_change(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let _ = me.door.rebind().await;
            me.seen_from.lock().clear();
            me.from_ips.lock().clear();
            *me.dht_seen.lock() = None;
            let now = SystemTime::now();
            for m in me.missed.lock().values_mut() {
                m.since = now;
                m.next = now;
                m.again = now;
                m.until = Some(now);
            }
            me.reach(now);
            me.wake.notify_waiters();
        });
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.persist_now();
        let talks: Vec<Arc<MeshTalk>> = self.talks.lock().drain().map(|(_, t)| t).collect();
        for t in talks {
            t.conn.close();
        }
        self.sessions.lock().clear();
        self.door.close();
        self.wake.notify_waiters();
    }

    fn my_half_for(&self, peer: NodeId) -> u32 {
        let mut h = self.halves.lock();
        *h.entry(peer).or_insert_with(draw_half)
    }

    /// Returns whether we currently have an active direct (non-relayed) session with `peer`.
    pub fn has_direct_session(&self, peer: NodeId) -> bool {
        self.sessions
            .lock()
            .get(&peer)
            .is_some_and(|s| s.is_direct() && !s.link.pq_pending() && !s.is_quiet())
    }

    /// Returns `(online, direct, via_relay_id, rtt_ms)` for `peer`.
    pub fn peer_status(&self, peer: NodeId) -> (bool, bool, Option<NodeId>, Option<u64>) {
        let guard = self.sessions.lock();
        if let Some(s) = guard.get(&peer) {
            if !s.link.pq_pending() && !s.is_quiet() {
                let paths = s.link.paths_snapshot();
                let rtt_ms = paths.first().map(|p| p.rtt_ms.max(1) as u64);
                return (true, s.is_direct(), s.via_relay, rtt_ms);
            }
        }
        (false, false, None, None)
    }

    /// Sends a bare datagram to `to` through 1-hop blind relay `relay` (`TypeVia = 0x12`).
    pub async fn hand_via(
        &self,
        relay: NodeId,
        to: NodeId,
        how: u8,
        datagram: &[u8],
    ) -> Result<usize, String> {
        let sess = self
            .sessions
            .lock()
            .get(&relay)
            .cloned()
            .ok_or_else(|| "no direct session to relay".to_string())?;
        if !sess.is_direct() {
            return Err("cannot nest TypeVia over relayed session".into());
        }
        let (_path, bare) = sess
            .link
            .encode_via(to.0, how, datagram)
            .map_err(|e| format!("encode_via failed: {e}"))?;
        let wire = sess.seal_wire(&bare);
        let target = *sess.remote_addr.lock();
        self.door.send_to(&wire, target).await?;
        Ok(datagram.len())
    }

    /// Processes an incoming `TypeVia (0x12)` event from `from`, enforcing strict 1-hop limit
    /// (`VIA_PASSED_ON`) and guest ACL (`Map::deal`), matching `relay/via.go:came`.
    pub async fn handle_via_event(&self, from: NodeId, node: NodeId, how: u8, datagram: Vec<u8>) {
        if (how & VIA_PASSED_ON) == 0 {
            // Relay forwarding role: check our `Relay` right + `Map::deal(from, node)`.
            let allowed = {
                let m = self.map.lock();
                let me = m.node(m.self_id());
                me.cert.can.intersects(Rights::RELAY)
                    && !me.cert.can.intersects(Rights::REVOKED)
                    && m.deal(from, node)
            };
            if !allowed {
                return;
            }
            if let Ok(n) = self
                .hand_via(node, from, how | VIA_PASSED_ON, &datagram)
                .await
            {
                self.handed_on_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            return;
        }
        // Final destination (`VIA_PASSED_ON` set): deliver bare inner packet to session `from` (via `from`, peer `node`).
        let via_addr = by_way(from);
        let to_maker = (how & VIA_TO_MAKER) != 0;
        let _ = self
            .process_inner_mesh_packet(node, Some(from), via_addr, to_maker, &datagram)
            .await;
    }

    async fn process_inner_mesh_packet(
        &self,
        peer_id: NodeId,
        via_relay: Option<NodeId>,
        remote_addr: SocketAddr,
        _to_maker: bool,
        bare: &[u8],
    ) -> bool {
        // Check existing session for `peer_id` first (non-zero SID data/control/PQ packets).
        if bare.len() >= 4 && bare[0..4] != [0, 0, 0, 0] {
            let existing = self.sessions.lock().get(&peer_id).cloned();
            if let Some(sess) = existing {
                if let Ok(events) = sess.link.decode(bare) {
                    *sess.last_rx.lock() = Instant::now();
                    self.handle_link_events(peer_id, &sess, events).await;
                    return true;
                }
            }
        }
        // Otherwise attempt responder handshake (including multi-piece `accept_pieces` from
        // Android/Go/Swift `inPieces()`) using a persistent per-(peer, psk) `TsubasaResponder`.
        let psk = {
            let mut m = self.map.lock();
            m.shared(peer_id)
                .or_else(|| m.outs(SystemTime::now()).remove(&peer_id))
        };
        let Some(psk) = psk else {
            return false;
        };
        let resp = {
            let mut resps = self.responders.lock();
            if let Some(r) = resps.get(&(peer_id, psk)) {
                Arc::clone(r)
            } else {
                let caps =
                    CAPABILITIES | CAP_STREAM | CAP_312 | CAP_DATAGRAM | CAP_DATAGRAM_PACKET;
                let Ok(r) = TsubasaResponder::new(&psk, caps) else {
                    return false;
                };
                let arc = Arc::new(r);
                resps.insert((peer_id, psk), Arc::clone(&arc));
                arc
            }
        };
        let (replies, maybe_sess) = match resp.accept_pieces(bare, remote_addr.ip()) {
            Ok(res) => res,
            Err(TsubasaCryptoError::More | TsubasaCryptoError::Replay) => return true,
            Err(_) => return false,
        };

        // Handshake replies are ALWAYS wrapped with long `Obfuscator` on direct UDP (bare via relay),
        // even when `CAP_312` is negotiated (ShortObfuscator begins on post-handshake packets).
        let long_obfs = if via_relay.is_none() {
            Some(Obfuscator::new(&psk, ObfsMode::Plain))
        } else {
            None
        };
        for reply_wire in replies {
            if let Some(relay) = via_relay {
                let _ = self
                    .hand_via(relay, peer_id, VIA_TO_MAKER, &reply_wire)
                    .await;
            } else if let Some(ref o) = long_obfs {
                let wire = o.wrap(&reply_wire);
                let _ = self.door.send_to(&wire, remote_addr).await;
            }
        }

        let Some(tsubasa_sess) = maybe_sess else {
            return true;
        };
        let cap_312 = tsubasa_sess.has_capability(CAP_312);
        let shaper = SessionShaper::for_session(&psk, via_relay.is_none(), cap_312);
        let Ok(link) = TsubasaLink::new(
            tsubasa_sess,
            DropWindow::default(),
            MESH_DEFAULT_MAX_WIRE,
            SizingPolicy::Auto,
        ) else {
            return true;
        };
        let link = Arc::new(link);
        link.enable_obfs(shaper.overhead());
        link.set_between_nodes();
        if via_relay.is_some() {
            link.mark_path_via(0, true);
        } else {
            link.say_from(remote_addr);
        }
        let now_inst = Instant::now();
        let sess = Arc::new(PeerSession {
            peer_id,
            mine: false,
            psk,
            remote_addr: Mutex::new(remote_addr),
            via_relay,
            link: Arc::clone(&link),
            shaper,
            created_at: now_inst,
            ready_flushed: AtomicBool::new(false),
            last_rx: Mutex::new(now_inst),
            last_tx: Mutex::new(now_inst),
            last_knock: Mutex::new(now_inst),
            peer_half: Mutex::new(None),
        });

        self.install_session(peer_id, sess).await;
        true
    }

    fn close_talks_for(&self, peer_id: NodeId) {
        let mut talks = self.talks.lock();
        let keys: Vec<(NodeId, u32)> = talks
            .keys()
            .copied()
            .filter(|&(p, _)| p == peer_id)
            .collect();
        for k in keys {
            if let Some(t) = talks.remove(&k) {
                t.conn.close();
            }
        }
    }

    async fn install_session(&self, peer_id: NodeId, sess: Arc<PeerSession>) {
        // Close stale talks from any prior session and rotate our talk half for the fresh link.
        self.close_talks_for(peer_id);
        self.halves.lock().insert(peer_id, draw_half());
        self.sessions.lock().insert(peer_id, Arc::clone(&sess));

        // Queue `FieldHave` inside `LinkControl` right away so it ships as soon as PQ completes.
        let digest = self.map.lock().digest_for(peer_id);
        let my_half = self.my_half_for(peer_id);
        sess.link.say_have(digest.0, my_half);

        if sess.link.pq_pending() {
            if sess.mine {
                if let Ok(frames) = sess.link.pq_initiate() {
                    for f in frames {
                        self.send_on_session(&sess, &f).await;
                    }
                }
            }
            self.wake.notify_waiters();
        } else {
            self.on_session_ready(peer_id, &sess).await;
        }
    }

    /// Runs exactly once per session when the link is ready for phase-1 traffic (immediately for
    /// non-PQ / 1-RTT `accept_pieces` links, or right after 2-step `CapPQ` completes).
    async fn on_session_ready(&self, peer_id: NodeId, sess: &Arc<PeerSession>) {
        if sess.ready_flushed.swap(true, Ordering::AcqRel) {
            return;
        }
        let now = SystemTime::now();
        let digest = {
            let mut m = self.map.lock();
            m.up(peer_id, now);
            m.digest_for(peer_id)
        };
        let my_half = self.my_half_for(peer_id);
        sess.link.say_have(digest.0, my_half);
        for pkt in sess.link.ask() {
            self.send_on_session(sess, &pkt).await;
        }
        for pkt in sess.link.tell() {
            self.send_on_session(sess, &pkt).await;
        }
        if !sess.mine {
            let ka = sess.link.keepalive();
            self.send_on_session(sess, &ka).await;
        }
        self.wake.notify_waiters();
    }

    async fn send_on_session(&self, sess: &PeerSession, bare: &[u8]) {
        *sess.last_tx.lock() = Instant::now();
        if let Some(relay) = sess.via_relay {
            let how = if sess.mine { 0 } else { VIA_TO_MAKER };
            let _ = self.hand_via(relay, sess.peer_id, how, bare).await;
        } else {
            let wire = sess.seal_wire(bare);
            let target = *sess.remote_addr.lock();
            let _ = self.door.send_to(&wire, target).await;
        }
    }

    /// `v313.43` invitation-PSK isolation guard (`relay/mesh.go:418`):
    /// Talk streams may ONLY open/accept once this node is a full member (`map.is_in()`)
    /// AND the session is authenticated with the permanent pairwise PSK (`sess.psk == map.shared(peer_id)`),
    /// never on a session established under an invitation PSK.
    fn session_allows_talk(&self, peer_id: NodeId, sess: &PeerSession) -> bool {
        let mut m = self.map.lock();
        m.is_in() && m.shared(peer_id) == Some(sess.psk)
    }

    /// Drops sessions whose PSK no longer matches the current pairwise PSK (e.g. after graduating
    /// from an invitation PSK into the network so we immediately re-dial with our own key).
    fn drop_stale_psk_sessions(&self) {
        let stale_ids: Vec<NodeId> = {
            let mut m = self.map.lock();
            self.sessions
                .lock()
                .iter()
                .filter(|(&pid, sess)| m.shared(pid) != Some(sess.psk))
                .map(|(&pid, _)| pid)
                .collect()
        };
        if stale_ids.is_empty() {
            return;
        }
        let mut sessions = self.sessions.lock();
        let mut talks = self.talks.lock();
        for pid in stale_ids {
            sessions.remove(&pid);
            let removed: Vec<(NodeId, u32)> = talks
                .keys()
                .copied()
                .filter(|&(p, _)| p == pid)
                .collect();
            for k in removed {
                if let Some(t) = talks.remove(&k) {
                    t.conn.close();
                }
            }
        }
        self.dial_now.store(true, Ordering::Release);
    }

    async fn handle_link_events(
        &self,
        peer_id: NodeId,
        sess: &Arc<PeerSession>,
        events: Vec<LinkEvent>,
    ) {
        let now = SystemTime::now();
        for ev in events {
            match ev {
                LinkEvent::Reply { datagrams } => {
                    for pkt in datagrams {
                        self.send_on_session(sess, &pkt).await;
                    }
                    if !sess.link.pq_pending() {
                        self.on_session_ready(peer_id, sess).await;
                    }
                }
                LinkEvent::Answer { path } => {
                    if !sess.link.pq_pending() {
                        if let Some(pkt) = sess.link.tell_on(path) {
                            self.send_on_session(sess, &pkt).await;
                        } else {
                            for pkt in sess.link.tell() {
                                self.send_on_session(sess, &pkt).await;
                            }
                        }
                    }
                }
                LinkEvent::Have { digest, half } => {
                    *sess.peer_half.lock() = Some(half);
                    let (was_in, now_in) = {
                        let mut m = self.map.lock();
                        let was = m.is_in();
                        m.have(peer_id, Digest(digest), now);
                        (was, m.is_in())
                    };
                    if !was_in && now_in {
                        let _ = self.persist_now();
                        self.drop_stale_psk_sessions();
                        self.wake.notify_waiters();
                        continue;
                    }
                    if self.session_allows_talk(peer_id, sess) {
                        self.ensure_main_talk(peer_id, half, Arc::clone(sess));
                    }
                    self.wake.notify_waiters();
                }
                LinkEvent::From { addr } => {
                    let unmapped = unmap_sockaddr(addr);
                    if unmapped.is_ipv4() {
                        self.from_ips.lock().insert(peer_id, unmapped.ip());
                        if sess.is_direct() {
                            let changed = {
                                let mut sf = self.seen_from.lock();
                                let prev = sf.insert(peer_id, unmapped);
                                prev != Some(unmapped)
                            };
                            if changed {
                                self.reach(now);
                            }
                        }
                    }
                }
                LinkEvent::Map { messages } => {
                    let (was_in, changed, now_in) = {
                        let mut m = self.map.lock();
                        let was = m.is_in();
                        let (ch, _) = m.hear_messages(peer_id, &messages, now);
                        (was, ch, m.is_in())
                    };
                    if changed {
                        let _ = self.persist_now();
                        if !was_in && now_in {
                            self.drop_stale_psk_sessions();
                        }
                        self.wake.notify_waiters();
                    }
                }
                LinkEvent::Via {
                    node,
                    how,
                    datagram,
                } => {
                    Box::pin(self.handle_via_event(peer_id, NodeId(node), how, datagram)).await;
                }
                LinkEvent::Stream { path, token, data } => {
                    if !self.session_allows_talk(peer_id, sess) {
                        continue;
                    }
                    let talk = self
                        .talks
                        .lock()
                        .get(&(peer_id, token))
                        .cloned()
                        .or_else(|| {
                            if (token & BESIDE_IT) != 0 && self.map.lock().knows(peer_id) {
                                Some(self.create_talk(
                                    peer_id,
                                    token,
                                    false,
                                    true,
                                    sess.via_relay,
                                    Arc::clone(sess),
                                ))
                            } else {
                                None
                            }
                        });
                    if let Some(t) = talk {
                        t.bytes_down.fetch_add(data.len() as u64, Ordering::Relaxed);
                        t.conn.receive_on(path, data);
                    }
                }
                LinkEvent::Data { payload, .. } => {
                    if !self.session_allows_talk(peer_id, sess) {
                        continue;
                    }
                    if let Some((token, stream_id, dgram)) = parse_datagram_packet(&payload) {
                        if let Some(t) = self.talks.lock().get(&(peer_id, token)).cloned() {
                            t.bytes_down
                                .fetch_add(dgram.len() as u64, Ordering::Relaxed);
                            t.conn.deliver_datagram(stream_id, dgram.to_vec());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn ensure_main_talk(&self, peer_id: NodeId, peer_half: u32, sess: Arc<PeerSession>) {
        let (allowed, self_id) = {
            let mut m = self.map.lock();
            let ok = m.is_in() && m.knows(peer_id) && m.shared(peer_id) == Some(sess.psk);
            (ok, m.self_id())
        };
        if !allowed {
            return;
        }
        let my_half = self.my_half_for(peer_id);
        let is_client = self_id.0 < peer_id.0;
        let token = if is_client {
            named_talk_token(my_half, peer_half)
        } else {
            named_talk_token(peer_half, my_half)
        };
        if self.talks.lock().contains_key(&(peer_id, token)) {
            return;
        }
        let _ = self.create_talk(peer_id, token, is_client, false, sess.via_relay, sess);
    }

    /// Creates a bidirectional streams-only `StreamConn` talk (`is_client` controls odd/even stream IDs)
    /// and spawns its inbound `accept()` dispatcher.
    fn create_talk(
        &self,
        peer_id: NodeId,
        token: u32,
        is_client: bool,
        is_beside: bool,
        via_relay: Option<NodeId>,
        sess: Arc<PeerSession>,
    ) -> Arc<MeshTalk> {
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let sess_send = Arc::clone(&sess);
        let door_send = Arc::clone(&self.door);
        let up_send = Arc::clone(&bytes_up);
        let rt_send = self.rt.clone();
        let sessions_ref = Arc::clone(&self.sessions);

        let send_fn: crate::stream::SendPacketFn = Arc::new(move |pkt: &[u8], filler: bool| {
            let Ok(bare) = sess_send.link.encode_stream(token, pkt, filler) else {
                return false;
            };
            up_send.fetch_add(pkt.len() as u64, Ordering::Relaxed);
            if let Some(relay) = sess_send.via_relay {
                let how = if sess_send.mine { 0 } else { VIA_TO_MAKER };
                let relay_sess = sessions_ref.lock().get(&relay).cloned();
                if let Some(rs) = relay_sess {
                    if let Ok((_, via_bare)) = rs.link.encode_via(sess_send.peer_id.0, how, &bare) {
                        let wire = rs.seal_wire(&via_bare);
                        let target = *rs.remote_addr.lock();
                        let door = Arc::clone(&door_send);
                        rt_send.spawn(async move {
                            let _ = door.send_to(&wire, target).await;
                        });
                    }
                }
            } else {
                let wire = sess_send.seal_wire(&bare);
                let target = *sess_send.remote_addr.lock();
                let door = Arc::clone(&door_send);
                rt_send.spawn(async move {
                    let _ = door.send_to(&wire, target).await;
                });
            }
            true
        });

        let sess_mp = Arc::clone(&sess);
        let max_pkt: crate::stream::MaxPacketFn =
            Arc::new(move || sess_mp.link.max_stream_payload_for(token).max(900));

        let mut cfg = StreamConfig::new(send_fn, max_pkt);
        cfg.client = is_client;
        cfg.reads_312 = Some(Arc::new(|| true));
        cfg.overhead = sess.link.stream_overhead();
        let conn = StreamConn::new(cfg, &self.rt);

        let talk = Arc::new(MeshTalk {
            peer_id,
            token,
            is_beside,
            via_relay,
            conn: Arc::clone(&conn),
            bytes_up,
            bytes_down,
        });
        self.talks.lock().insert((peer_id, token), Arc::clone(&talk));

        // Spawn bidirectional inbound stream acceptor (`relay/asked.go`).
        let map_acc = Arc::clone(&self.map);
        let keeper_acc = self.keeper_handler.lock().clone();
        let things_acc = Arc::clone(&self.local_things);
        let began_acc = self.began_iso.clone();
        let rt_acc = self.rt.clone();
        self.rt.spawn(async move {
            loop {
                match conn.accept(None).await {
                    Ok(stream) => {
                        let map_s = Arc::clone(&map_acc);
                        let keeper_s = keeper_acc.clone();
                        let things_s = Arc::clone(&things_acc);
                        let began_s = began_acc.clone();
                        rt_acc.spawn(async move {
                            handle_inbound_mesh_stream(
                                peer_id, stream, map_s, keeper_s, things_s, began_s,
                            )
                            .await;
                        });
                    }
                    Err(_) => break,
                }
            }
        });

        talk
    }

    /// Opens a bidirectional stream to `peer_id` for `target` (`:port`, `:`, `host:port`, `udp:...`, `tsubasa:`, `ip:`).
    pub fn open_stream(&self, peer_id: NodeId, target: &str) -> Result<TsubasaStream, String> {
        let sess = self
            .sessions
            .lock()
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| format!("no active mesh session with {}", self.map.lock().name(peer_id)))?;
        if !self.session_allows_talk(peer_id, &sess) {
            return Err("mesh session is not yet authenticated with permanent peer key".into());
        }
        let talk = {
            let talks = self.talks.lock();
            talks
                .values()
                .find(|t| t.peer_id == peer_id && !t.is_beside)
                .cloned()
        }
        .ok_or_else(|| format!("no active mesh talk with {}", self.map.lock().name(peer_id)))?;
        talk.conn
            .open(target)
            .map_err(|e| format!("open mesh stream {target} failed: {e}"))
    }

    /// Opens a stream on a dedicated `beside` talk pinned through `relay_id` (`BY>NAME.internal`).
    pub fn open_beside_stream(
        &self,
        exit_id: NodeId,
        relay_id: NodeId,
        target: &str,
    ) -> Result<TsubasaStream, String> {
        // Check rights first (`NodeExit` parity).
        {
            let m = self.map.lock();
            let exit_node = m.node(exit_id);
            if (exit_node.cert.can & (Rights::EXIT | Rights::REVOKED)) != Rights::EXIT {
                return Err(format!("node {} is not an exit", exit_node.cert.name));
            }
            if !m.has(exit_id, AccessKind::OutOfIt, "") {
                return Err("this node is not allowed to leave via that exit".into());
            }
            let relay_node = m.node(relay_id);
            if (relay_node.cert.can & (Rights::RELAY | Rights::REVOKED)) != Rights::RELAY
                || !m.deal(m.self_id(), relay_id)
            {
                return Err(format!("node {} cannot relay sessions", relay_node.cert.name));
            }
        }
        let sess = self
            .sessions
            .lock()
            .get(&exit_id)
            .cloned()
            .ok_or_else(|| "no active mesh session to exit node".to_string())?;
        if !self.session_allows_talk(exit_id, &sess) {
            return Err("mesh session is not yet authenticated with permanent peer key".into());
        }
        let existing = {
            let talks = self.talks.lock();
            talks
                .values()
                .find(|t| t.peer_id == exit_id && t.is_beside && t.via_relay == Some(relay_id))
                .cloned()
        };
        let talk = if let Some(t) = existing {
            t
        } else {
            let token = beside_talk_token(self.my_half_for(exit_id));
            self.create_talk(exit_id, token, true, true, Some(relay_id), sess)
        };
        talk.conn
            .open(target)
            .map_err(|e| format!("open beside stream {target} failed: {e}"))
    }

    // MARK: - Remote Management Helpers (`/at/NAME/...` over `tsubasa:`)

    pub async fn remote_http(
        &self,
        peer_id: NodeId,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
        timeout: Duration,
    ) -> Result<MeshHttpResponse, String> {
        let stream = self.open_stream(peer_id, STREAM_TARGET_KEEPER)?;
        http_over_stream(&stream, method, path, content_type, body, timeout).await
    }

    pub async fn remote_about(&self, peer_id: NodeId) -> Result<RemoteAbout, String> {
        let resp = self
            .remote_http(peer_id, "GET", "/v1/about", None, &[], Duration::from_secs(10))
            .await?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}: {}", resp.status, resp.body_text()));
        }
        resp.json()
    }

    pub async fn remote_things(&self, peer_id: NodeId) -> Result<Vec<MeshThing>, String> {
        if peer_id == self.map.lock().self_id() {
            return Ok(self.local_things.lock().clone());
        }
        let stream = self.open_stream(peer_id, STREAM_TARGET_THINGS)?;
        things_over_stream(&stream, Duration::from_secs(10)).await
    }

    pub async fn remote_check_update(&self, peer_id: NodeId) -> Result<RemoteUpdateCheck, String> {
        let resp = self
            .remote_http(peer_id, "GET", "/v1/update", None, &[], Duration::from_secs(15))
            .await?;
        if resp.status >= 400 {
            return Err(format!("HTTP {}: {}", resp.status, resp.body_text()));
        }
        resp.json()
    }

    pub async fn remote_try_set(
        self: &Arc<Self>,
        peer_id: NodeId,
        settings_json: &[u8],
    ) -> Result<RemoteTrialResult, String> {
        let me = Arc::clone(self);
        let me_dir = Arc::clone(self);
        try_afar_trial(
            move || {
                let m = Arc::clone(&me);
                async move { m.open_stream(peer_id, STREAM_TARGET_KEEPER) }
            },
            "/v1/settings",
            settings_json,
            move || me_dir.has_direct_session(peer_id),
        )
        .await
    }

    pub async fn remote_try_update(
        self: &Arc<Self>,
        peer_id: NodeId,
    ) -> Result<RemoteTrialResult, String> {
        let me = Arc::clone(self);
        let me_dir = Arc::clone(self);
        try_afar_trial(
            move || {
                let m = Arc::clone(&me);
                async move { m.open_stream(peer_id, STREAM_TARGET_KEEPER) }
            },
            "/v1/update",
            b"{}",
            move || me_dir.has_direct_session(peer_id),
        )
        .await
    }

    // MARK: - Background Mesh Event Loop (Gossip, Knocks, Dials, DHT Rendezvous)

    async fn run_event_loop(self: Arc<Self>) {
        let mut last_keep = Instant::now();
        let mut last_kept_digest = self.map.lock().digest();
        let mut last_kept_signed = self.map.lock().signed_count();
        let mut last_dial = Instant::now() - Duration::from_secs(30);
        let mut rx_buf = vec![0u8; 2048];
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        while !self.stopped.load(Ordering::Acquire) {
            let now_check = SystemTime::now();
            let has_peers = {
                let m = self.map.lock();
                m.nodes().len() > 1 || !m.invitations(now_check).is_empty() || !m.is_in()
            };
            if has_peers && !self.door.is_open() {
                if self.door.ensure_open().await.is_ok() {
                    self.reach(now_check);
                }
            }

            let sock_opt = self.door.sock.lock().clone();
            if let Some(sock) = sock_opt {
                tokio::select! {
                    biased;
                    res = sock.recv_from(&mut rx_buf) => {
                        if let Ok((n, from)) = res {
                            let pkt = rx_buf[..n].to_vec();
                            self.handle_door_udp(unmap_sockaddr(from), &pkt).await;
                        }
                    }
                    _ = self.wake.notified() => {}
                    _ = tick.tick() => {}
                }
            } else {
                tokio::select! {
                    _ = self.wake.notified() => {}
                    _ = tick.tick() => {}
                }
            }

            if self.stopped.load(Ordering::Acquire) {
                break;
            }

            let now_sys = SystemTime::now();
            let now_inst = Instant::now();

            // 1. Flush due `TypeMap` gossip frames to PQ-ready sessions.
            let outs = {
                let mut m = self.map.lock();
                m.due(now_sys, |_| MAP_ROOM)
            };
            for o in outs {
                let sess_opt = self.sessions.lock().get(&o.to).cloned();
                if let Some(sess) = sess_opt {
                    if !sess.link.pq_pending() {
                        let slices: Vec<&[u8]> = o.msgs.iter().map(Vec::as_slice).collect();
                        if let Ok(bare) = sess.link.encode_map(&slices) {
                            self.send_on_session(&sess, &bare).await;
                            self.map_datagrams_sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }

            // 2. Drive PQ ticks (and 8s PQ timeout), flush `tell()` declarations/reports,
            //    send 10s keepalives, prune dead sessions silent > 30s, and knock relayed peers.
            let active_sessions: Vec<Arc<PeerSession>> =
                self.sessions.lock().values().cloned().collect();
            let mut dead_sessions: Vec<(NodeId, Arc<PeerSession>)> = Vec::new();
            for sess in active_sessions {
                if sess.link.pq_pending() {
                    if sess.created_at.elapsed() > PQ_HANDSHAKE_TIMEOUT
                        || sess.link.pq_err().is_some()
                    {
                        dead_sessions.push((sess.peer_id, sess));
                    } else if sess.mine {
                        for pkt in sess.link.pq_tick() {
                            self.send_on_session(&sess, &pkt).await;
                        }
                    }
                    continue;
                }
                if !sess.ready_flushed.load(Ordering::Acquire) {
                    self.on_session_ready(sess.peer_id, &sess).await;
                }
                if sess.is_dead_silent() {
                    dead_sessions.push((sess.peer_id, sess));
                    continue;
                }
                for pkt in sess.link.tell() {
                    self.send_on_session(&sess, &pkt).await;
                }
                if sess.last_tx.lock().elapsed() >= NODE_KEEPALIVE {
                    let ka = sess.link.keepalive();
                    self.send_on_session(&sess, &ka).await;
                }
                if !sess.is_direct() && sess.last_knock.lock().elapsed() >= OPEN_EVERY {
                    *sess.last_knock.lock() = now_inst;
                    let targets = self.meet_addresses(sess.peer_id);
                    for a in targets {
                        let _ = self.door.send_knock(a).await;
                    }
                }
            }
            if !dead_sessions.is_empty() {
                for (pid, dead_sess) in dead_sessions {
                    let removed = {
                        let mut map = self.sessions.lock();
                        if map.get(&pid).is_some_and(|cur| Arc::ptr_eq(cur, &dead_sess)) {
                            map.remove(&pid);
                            true
                        } else {
                            false
                        }
                    };
                    if removed {
                        self.close_talks_for(pid);
                        self.map.lock().down(pid, now_sys);
                    }
                }
            }

            // 3. Dial missing peers periodically (fast 2s cadence when whereabouts exist,
            //    or immediately after graduating from an invitation PSK).
            let dial_interval = if !self.whereabouts.lock().is_empty() {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(5)
            };
            if self.dial_now.swap(false, Ordering::AcqRel)
                || now_inst.duration_since(last_dial) >= dial_interval
            {
                last_dial = now_inst;
                self.dial_missing_peers().await;
            }

            // 4. Read-only DHT rendezvous (`misses` + 30s `again` polling) spawned concurrently so
            //    `sock.recv_from` continues feeding `dht.take()` while `get`/`again`/`put` wait!
            if self.find_enabled.load(Ordering::Acquire)
                && !self.dht_busy.load(Ordering::Acquire)
            {
                let (look, again, leave, _next) = self.misses(now_sys);
                if !look.is_empty() || !again.is_empty() || !leave.is_empty() {
                    if self.door.ensure_open().await.is_ok() {
                        self.reach(now_sys);
                        if self
                            .dht_busy
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            let me = Arc::clone(&self);
                            self.rt.spawn(async move {
                                me.run_dht_round(look, again, leave, now_sys).await;
                                me.dht_busy.store(false, Ordering::Release);
                                me.wake.notify_waiters();
                            });
                        }
                    }
                }
            }

            // 5. Persist map immediately on cert change, or debounced every 60s.
            let (cur_digest, cur_signed) = {
                let m = self.map.lock();
                (m.digest(), m.signed_count())
            };
            if cur_signed != last_kept_signed
                || (cur_digest != last_kept_digest && last_keep.elapsed() >= KEEP_AFTER)
            {
                if self.persist_now().is_ok() {
                    last_kept_digest = cur_digest;
                    last_kept_signed = cur_signed;
                    last_keep = now_inst;
                }
            }
        }
    }

    async fn handle_door_udp(&self, from: SocketAddr, pkt: &[u8]) {
        // 8..=16 byte packets are NAT knock doorbells — ignore silently.
        if pkt.len() <= 16 {
            return;
        }
        // Check DHT KRPC packets first (`b'd'`).
        if pkt[0] == b'd' {
            if let Some(dht) = self.dht.lock().clone() {
                if dht.take(from, pkt) {
                    self.sees(&dht);
                    return;
                }
            }
        }
        // Try active direct sessions: matching `from` first, then all remaining direct sessions
        // so roaming peers (new NAT port or IP) continue seamlessly without dropping the link.
        let direct_sessions: Vec<Arc<PeerSession>> = {
            let guard = self.sessions.lock();
            let mut same_addr = Vec::new();
            let mut other_addr = Vec::new();
            for s in guard.values() {
                if !s.is_direct() {
                    continue;
                }
                if *s.remote_addr.lock() == from {
                    same_addr.push(Arc::clone(s));
                } else {
                    other_addr.push(Arc::clone(s));
                }
            }
            same_addr.extend(other_addr);
            same_addr
        };
        for sess in direct_sessions {
            if sess.peek_sid(pkt) != Some(sess.link.id()) {
                continue;
            }
            let Ok(bare) = sess.unwrap_wire(pkt) else {
                continue;
            };
            if let Ok(events) = sess.link.decode(&bare) {
                *sess.last_rx.lock() = Instant::now();
                let roamed = {
                    let mut ra = sess.remote_addr.lock();
                    if *ra != from {
                        *ra = from;
                        true
                    } else {
                        false
                    }
                };
                if roamed {
                    sess.link.say_from(from);
                }
                self.handle_link_events(sess.peer_id, &sess, events).await;
                return;
            }
        }
        // Check pending outbound initiator dials waiting for responder reply (prefer matching dialed
        // addr, then allow reply from a roamed NAT port because `init.finish` authenticates PSK+ECDH).
        let completed_dial = {
            let mut pd = self.pending_dials.lock();
            let mut found: Option<(NodeId, [u8; 32], SocketAddr, crate::crypto::TsubasaSession)> =
                None;
            for pass in 0..2 {
                for (&pid, (init, psk, addrs)) in pd.iter() {
                    let addr_match = addrs.contains(&from);
                    if (pass == 0 && !addr_match) || (pass == 1 && addr_match) {
                        continue;
                    }
                    let obfs = Obfuscator::new(psk, ObfsMode::Plain);
                    let bare = obfs.unwrap(pkt).unwrap_or_else(|_| pkt.to_vec());
                    if let Ok(ts_sess) = init.finish(&bare) {
                        found = Some((pid, *psk, from, ts_sess));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            if let Some((pid, _, _, _)) = &found {
                pd.remove(pid);
            }
            found
        };
        if let Some((peer_id, psk, remote_addr, ts_sess)) = completed_dial {
            let cap_312 = ts_sess.has_capability(CAP_312);
            let shaper = SessionShaper::for_session(&psk, true, cap_312);
            if let Ok(link) = TsubasaLink::new(
                ts_sess,
                DropWindow::default(),
                MESH_DEFAULT_MAX_WIRE,
                SizingPolicy::Auto,
            ) {
                let link = Arc::new(link);
                link.enable_obfs(shaper.overhead());
                link.set_between_nodes();
                let now_inst = Instant::now();
                let sess = Arc::new(PeerSession {
                    peer_id,
                    mine: true,
                    psk,
                    remote_addr: Mutex::new(remote_addr),
                    via_relay: None,
                    link,
                    shaper,
                    created_at: now_inst,
                    ready_flushed: AtomicBool::new(false),
                    last_rx: Mutex::new(now_inst),
                    last_tx: Mutex::new(now_inst),
                    last_knock: Mutex::new(now_inst),
                    peer_half: Mutex::new(None),
                });
                self.install_session(peer_id, sess).await;
                return;
            }
        }
        // Try responder handshake (including multi-piece `accept_pieces`) against all known peers' PSKs.
        let candidates: Vec<(NodeId, [u8; 32])> = {
            let mut m = self.map.lock();
            let now = SystemTime::now();
            let ids: Vec<NodeId> = m
                .nodes()
                .into_iter()
                .chain(m.invitations(now))
                .map(|n| n.id)
                .filter(|&id| id != m.self_id())
                .collect();
            let mut out = Vec::new();
            for id in ids {
                if let Some(psk) = m.shared(id) {
                    out.push((id, psk));
                }
            }
            for (id, psk) in m.outs(now) {
                out.push((id, psk));
            }
            out
        };
        for (peer_id, psk) in candidates {
            let obfs = Obfuscator::new(&psk, ObfsMode::Plain);
            let bare = obfs.unwrap(pkt).unwrap_or_else(|_| pkt.to_vec());
            if bare.len() >= 4
                && bare[0..4] == [0, 0, 0, 0]
                && self
                    .process_inner_mesh_packet(peer_id, None, from, false, &bare)
                    .await
            {
                return;
            }
        }
    }

    /// Exact Go `relay/door.go:doorAt`: resolves how other peers (or the DHT table) see our door,
    /// flagging `moves: true` when a symmetric NAT assigns a different port per peer.
    pub fn door_at(&self) -> Option<Place> {
        let mut all: Vec<SocketAddr> = self.seen_from.lock().values().copied().collect();
        if all.iter().any(|a| is_open_ip(a.ip())) {
            all.retain(|a| is_open_ip(a.ip()));
        }
        if all.is_empty() {
            return *self.dht_seen.lock();
        }
        let (a, says, port) = agreed(&all)?;
        if says > 1 || says == all.len() {
            Some(Place {
                addr: a,
                seen: true,
                near: false,
                moves: says > 1 && port == 1,
            })
        } else {
            None
        }
    }

    /// Exact Go `relay/find.go:sees`: ingests DHT `seen_addresses()`, detecting symmetric NAT
    /// (`moves: !most(port)`) and updating `dht_seen` + advertised `Place` list via `reach()`.
    pub fn sees(&self, dht: &DhtNode) {
        let all = dht.seen_addresses();
        let Some((at, says, port)) = agreed(&all) else {
            return;
        };
        let most = |n: usize| n > 2 && 2 * n > all.len();
        if !most(says) {
            return;
        }
        let is = Place {
            addr: at,
            seen: true,
            near: false,
            moves: !most(port),
        };
        {
            let mut cur = self.dht_seen.lock();
            if let Some(prev) = *cur {
                if prev == is || (is.moves && prev.moves && at.ip() == prev.addr.ip()) {
                    return;
                }
            }
            *cur = Some(is);
        }
        self.reach(SystemTime::now());
    }

    /// Exact Go `relay/door.go:reach`: computes our advertised `Place` list (reflexive door
    /// including `moves: true` for symmetric NAT + private `Near` LAN IP + global IPv6).
    fn reach(&self, now: SystemTime) {
        let has_cert_at = {
            let m = self.map.lock();
            !m.node(m.self_id()).cert.at.is_empty()
        };
        let mut places = Vec::new();
        let near = self.local_lan_place();
        if !has_cert_at {
            if let Some(seen) = self.door_at() {
                places.push(seen);
                if let Some(lan) = near {
                    if lan.addr.ip() != seen.addr.ip() {
                        places.push(lan);
                    }
                }
            } else if let Some(lan) = near {
                // Publish LAN address even before external reflexive address is confirmed
                places.push(lan);
            }
            if let Some(v6) = self.local_v6_place() {
                if !places.iter().any(|p| p.addr == v6.addr) {
                    places.push(v6);
                }
            }
        } else if let Some(lan) = near {
            if !is_open_ip(lan.addr.ip()) && !lan.addr.ip().is_loopback() {
                places.push(lan);
            }
        }

        let changed = {
            let mut cur = self.my_places.lock();
            if *cur == places {
                false
            } else {
                *cur = places.clone();
                true
            }
        };
        if changed {
            self.map.lock().set_reached(places, now);
        }
    }

    fn outside_ips_of(n: &MeshNode) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for a in &n.cert.at {
            let ip = unmap_ip(a.ip());
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        for p in &n.said.at {
            if !p.near {
                let ip = unmap_ip(p.addr.ip());
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    fn my_outside_ips(&self) -> Vec<IpAddr> {
        let mut mine = {
            let m = self.map.lock();
            Self::outside_ips_of(&m.node(m.self_id()))
        };
        for &ip in self.from_ips.lock().values() {
            if !mine.contains(&ip) {
                mine.push(ip);
            }
        }
        if let Some(ds) = *self.dht_seen.lock() {
            let ip = unmap_ip(ds.addr.ip());
            if !mine.contains(&ip) {
                mine.push(ip);
            }
        }
        for p in self.my_places.lock().iter() {
            if !p.near {
                let ip = unmap_ip(p.addr.ip());
                if !mine.contains(&ip) {
                    mine.push(ip);
                }
            }
        }
        mine
    }

    fn behind_one(at: &[Place], mine: &[IpAddr]) -> bool {
        at.iter()
            .any(|p| !p.near && mine.contains(&unmap_ip(p.addr.ip())))
    }

    fn is_same_lan_subnet(&self, peer_ip: IpAddr) -> bool {
        let IpAddr::V4(peer_v4) = unmap_ip(peer_ip) else {
            return false;
        };
        if peer_v4.is_loopback() {
            return true;
        }
        let local_lan = self.local_lan_place().or_else(|| {
            self.my_places
                .lock()
                .iter()
                .find(|p| p.near)
                .copied()
        });
        let Some(lan) = local_lan else {
            return false;
        };
        let IpAddr::V4(local_v4) = unmap_ip(lan.addr.ip()) else {
            return false;
        };
        local_v4.octets()[0..3] == peer_v4.octets()[0..3]
    }

    fn meet_addresses(&self, peer_id: NodeId) -> Vec<SocketAddr> {
        let mut near_addrs = Vec::new();
        let mut direct_addrs = Vec::new();
        let mut seen_addrs = Vec::new();
        let push_uniq = |dst: &mut Vec<SocketAddr>, a: SocketAddr| {
            let u = unmap_sockaddr(a);
            if !dst.contains(&u) {
                dst.push(u);
            }
        };

        let node = self.map.lock().node(peer_id);
        let reached_list = reached_at(&node);
        let reached = !reached_list.is_empty();
        let mine = self.my_outside_ips();
        let peer_outside = Self::outside_ips_of(&node);
        let same = peer_outside.iter().any(|ip| mine.contains(ip));
        let both_unknown_outside = mine.is_empty() && peer_outside.is_empty();

        for a in reached_list {
            push_uniq(&mut direct_addrs, a);
        }
        for p in &node.said.at {
            if p.near {
                if same || both_unknown_outside || self.is_same_lan_subnet(p.addr.ip()) {
                    push_uniq(&mut near_addrs, p.addr);
                }
            } else if p.seen && !reached && !is_hosts_own(p.addr.ip()) {
                push_uniq(&mut seen_addrs, p.addr);
            }
        }
        if let Some(wb) = self.whereabouts.lock().get(&peer_id) {
            let same_wb = Self::behind_one(&wb.at, &mine);
            let wb_has_outside = wb.at.iter().any(|p| !p.near);
            let wb_both_unknown = mine.is_empty() && !wb_has_outside;
            for p in &wb.at {
                if p.near {
                    if same_wb || wb_both_unknown || self.is_same_lan_subnet(p.addr.ip()) {
                        push_uniq(&mut near_addrs, p.addr);
                    }
                } else if !is_hosts_own(p.addr.ip()) {
                    push_uniq(&mut seen_addrs, p.addr);
                }
            }
        }

        // Order: LAN `Near` addresses FIRST (sub-millisecond same-LAN connect), then static/cert
        // endpoints, then reflexive public `Seen` endpoints.
        let mut addrs = Vec::with_capacity(near_addrs.len() + direct_addrs.len() + seen_addrs.len());
        for a in near_addrs
            .into_iter()
            .chain(direct_addrs)
            .chain(seen_addrs)
        {
            if !addrs.contains(&a) {
                addrs.push(a);
            }
        }
        addrs
    }

    fn local_lan_place(&self) -> Option<Place> {
        let port = self.door.local_addr()?.port();
        if port == 0 {
            return None;
        }
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        probe.connect("192.0.2.1:9").ok()?;
        let ip = unmap_ip(probe.local_addr().ok()?.ip());
        if ip.is_unspecified() || ip.is_loopback() {
            return None;
        }
        Some(Place {
            addr: SocketAddr::new(ip, port),
            seen: false,
            near: true,
            moves: false,
        })
    }

    fn local_v6_place(&self) -> Option<Place> {
        let port = self.door.local_addr()?.port();
        if port == 0 {
            return None;
        }
        let probe = std::net::UdpSocket::bind("[::]:0").ok()?;
        probe.connect("[2001:db8::1]:9").ok()?;
        let ip = unmap_ip(probe.local_addr().ok()?.ip());
        if !ip.is_ipv6() || !is_open_ip(ip) {
            return None;
        }
        Some(Place {
            addr: SocketAddr::new(ip, port),
            seen: true,
            near: false,
            moves: false,
        })
    }

    /// Exact Go `relay/find.go:misses`: computes `(look, again, leave, next_wakeup)` for missed
    /// peers and pending invitations, driving 30s lightweight `dht.again()` polling in between full
    /// `get()` lookups.
    pub fn misses(
        &self,
        now: SystemTime,
    ) -> (Vec<NodeId>, Vec<NodeId>, Vec<NodeId>, Option<SystemTime>) {
        let mut look = Vec::new();
        let mut again = Vec::new();
        let mut leave = Vec::new();
        let mut next: Option<SystemTime> = None;

        let (gone, may, invited_set) = {
            let mut m = self.map.lock();
            let sessions = self.sessions.lock();
            let self_id = m.self_id();
            let self_node = m.node(self_id);
            let stopped = self.stopped.load(Ordering::Acquire);
            let out = self_node.cert.can.intersects(Rights::REVOKED);
            let late = m.is_late(now);

            let online_ids: Vec<NodeId> = sessions
                .iter()
                .filter(|(_, s)| !s.is_quiet())
                .map(|(&id, _)| id)
                .collect();
            let meets = |map: &MeshMap, id: NodeId| !map.node(id).cert.at.is_empty();
            let mut there =
                stopped || out || late || (!online_ids.is_empty() && meets(&m, self_id));
            for &id in &online_ids {
                if meets(&m, id) {
                    there = true;
                    break;
                }
            }
            let nodes = m.nodes();
            let may = nodes.iter().any(|n| !n.cert.at.is_empty());
            let mut gone: HashSet<NodeId> = HashSet::new();
            let mut invited_set: HashSet<NodeId> = HashSet::new();

            if !there {
                for n in &nodes {
                    if n.id == self_id
                        || n.cert.can.intersects(Rights::REVOKED)
                        || online_ids.contains(&n.id)
                    {
                        continue;
                    }
                    if m.shared(n.id).is_some() {
                        gone.insert(n.id);
                    }
                }
                for inv in m.invitations(now) {
                    invited_set.insert(inv.id);
                    if online_ids.contains(&inv.id) {
                        continue;
                    }
                    let should_find = inv.cert.by == self_id
                        || inv.cert.by.is_zero()
                        || (inv.cert.is_guest() && m.deal(self_id, inv.id));
                    if should_find && m.shared(inv.id).is_some() {
                        gone.insert(inv.id);
                    }
                }
                // Remove peers reachable via an already-online neighbor (`m.way(other, id)`).
                let candidates: Vec<NodeId> = gone.iter().copied().collect();
                for id in candidates {
                    if online_ids.iter().any(|&other| m.way(other, id).is_some()) {
                        gone.remove(&id);
                    }
                }
            }
            (gone, may, invited_set)
        };

        let my_place = self.my_places.lock().clone();
        let mut missed = self.missed.lock();
        missed.retain(|id, _| gone.contains(id));

        let mut gone_sorted: Vec<NodeId> = gone.into_iter().collect();
        gone_sorted.sort_by_key(|id| id.0);

        for id in gone_sorted {
            let entry = missed.entry(id).or_insert_with(|| {
                let has_addr = !self.meet_addresses(id).is_empty();
                let first_next = if may || has_addr {
                    now + MISSED_FOR
                } else {
                    now
                };
                let wb = self.whereabouts.lock().get(&id).cloned();
                MissedPeer {
                    since: now,
                    next: first_next,
                    again: first_next,
                    near: false,
                    whereabouts: wb,
                    left: Vec::new(),
                    until: None,
                }
            });

            // Guard against wall-clock jumps (`find.go:134`).
            let next_too_far = entry
                .next
                .duration_since(now)
                .is_ok_and(|d| d > LOOK_MOST);
            let again_too_far = entry
                .again
                .duration_since(now)
                .is_ok_and(|d| d > LOOK_MOST);
            let until_too_far = entry
                .until
                .and_then(|u| u.duration_since(now).ok())
                .is_some_and(|d| d > WORD_FOR);
            if next_too_far || again_too_far || until_too_far {
                entry.since = now;
                entry.next = now;
                entry.again = now;
                entry.until = Some(now);
            }

            let elapsed = now.duration_since(entry.since).unwrap_or_default();
            let between = entry.near;
            let due = now >= entry.next;
            if due || (between && now >= entry.again) {
                let again_step = (elapsed / 1000).clamp(LOOK_AGAIN, LOOK_MOST);
                entry.again = now + again_step;
                if !due {
                    again.push(id);
                }
            }
            if due {
                let most = if invited_set.contains(&id) && elapsed < LOOK_MOST {
                    LOOK_SOON
                } else {
                    LOOK_MOST
                };
                let step = (elapsed / 4).clamp(LOOK_LEAST, most);
                entry.next = now + step;
                look.push(id);
            }
            let need_leave = (due || entry.until.is_some())
                && (entry.until.is_none_or(|u| now >= u) || entry.left != my_place);
            if need_leave {
                entry.left = my_place.clone();
                entry.until = Some(now + WORD_FOR);
                leave.push(id);
            }

            let mut at = entry.next;
            if let Some(u) = entry.until {
                if u < at {
                    at = u;
                }
            }
            if between && entry.again < at {
                at = entry.again;
            }
            if next.is_none_or(|prev| at < prev) {
                next = Some(at);
            }
        }

        (look, again, leave, next)
    }

    /// Exact Go `relay/find.go:losses`: classifies why missed peers / invitations are unreachable
    /// after `LOST_AFTER` (15s) as `"network"` | `"routers"` | `"other"`.
    pub fn losses(&self, now: SystemTime) -> HashMap<NodeId, String> {
        let mut out = HashMap::new();
        let my_places = self.my_places.lock().clone();
        let alone = self.dht_alone.load(Ordering::Acquire);
        let missed = self.missed.lock();
        let has_six = |ps: &[Place]| ps.iter().any(|p| p.addr.is_ipv6());
        let has_moves = |ps: &[Place]| ps.iter().any(|p| p.moves);

        for (&id, m) in missed.iter() {
            let elapsed = now.duration_since(m.since).unwrap_or_default();
            if elapsed < LOST_AFTER {
                continue;
            }
            if alone {
                out.insert(id, LOST_NETWORK.to_string());
            } else if let Some(ref wb) = m.whereabouts {
                if !wb.at.is_empty()
                    && (has_moves(&my_places) || has_moves(&wb.at))
                    && !(has_six(&my_places) && has_six(&wb.at))
                {
                    out.insert(id, LOST_ROUTERS.to_string());
                } else {
                    out.insert(id, LOST_OTHER.to_string());
                }
            } else {
                out.insert(id, LOST_OTHER.to_string());
            }
        }
        out
    }

    async fn dial_missing_peers(&self) {
        let now = SystemTime::now();
        let peer_psks: Vec<(NodeId, [u8; 32])> = {
            let mut m = self.map.lock();
            let self_id = m.self_id();
            let active: HashSet<NodeId> = self
                .sessions
                .lock()
                .iter()
                .filter(|(_, s)| !s.is_quiet())
                .map(|(&id, _)| id)
                .collect();
            let mut candidates = m.nodes();
            candidates.extend(m.invitations(now));
            let mut out = Vec::new();
            for n in candidates {
                if n.id == self_id
                    || active.contains(&n.id)
                    || n.cert.can.intersects(Rights::REVOKED)
                {
                    continue;
                }
                if let Some(psk) = m.shared(n.id) {
                    out.push((n.id, psk));
                }
            }
            out
        };
        let mut targets: Vec<(NodeId, [u8; 32], Vec<SocketAddr>)> = Vec::new();
        for (peer_id, psk) in peer_psks {
            let addrs = self.meet_addresses(peer_id);
            if !addrs.is_empty() {
                targets.push((peer_id, psk, addrs));
            }
        }

        for (peer_id, psk, addrs) in targets {
            let caps = CAPABILITIES | CAP_STREAM | CAP_312 | CAP_DATAGRAM | CAP_DATAGRAM_PACKET;
            let Ok(init) = TsubasaInitiator::new(&psk, caps) else {
                continue;
            };
            let Ok(hello) = init.make_hello() else {
                continue;
            };
            let obfs = Obfuscator::new(&psk, ObfsMode::Plain);
            let wire = obfs.wrap(&hello);
            let dial_addrs: Vec<SocketAddr> = addrs.into_iter().take(6).collect();
            self.pending_dials
                .lock()
                .insert(peer_id, (init, psk, dial_addrs.clone()));
            for addr in dial_addrs {
                let _ = self.door.send_to(&wire, addr).await;
            }
        }
    }

    async fn run_dht_round(
        &self,
        look: Vec<NodeId>,
        again: Vec<NodeId>,
        leave: Vec<NodeId>,
        now: SystemTime,
    ) {
        let dht = self.ensure_dht().await;
        let mut any_alone = false;
        let mut found_new_whereabouts = false;

        // 1. Full DHT `get()` lookups for `look` peers (capped to LOOKS_AT per round).
        for peer_id in look.into_iter().take(LOOKS_AT) {
            let res = self.dht_look_peer(&dht, peer_id, false, now).await;
            match res {
                Ok(updated) => {
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.near = true;
                    }
                    found_new_whereabouts |= updated;
                }
                Err(DhtError::Alone) => {
                    any_alone = true;
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.near = false;
                    }
                }
                Err(_) => {
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.near = true;
                    }
                }
            }
        }

        // 2. Lightweight 30s `again()` polls for `again` peers, falling back to `get()` on `Alone`.
        for peer_id in again.into_iter().take(LOOKS_AT) {
            let res = match self.dht_look_peer(&dht, peer_id, true, now).await {
                Err(DhtError::Alone) => self.dht_look_peer(&dht, peer_id, false, now).await,
                other => other,
            };
            match res {
                Ok(updated) => {
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.near = true;
                    }
                    found_new_whereabouts |= updated;
                }
                Err(DhtError::Alone) => {
                    any_alone = true;
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.near = false;
                    }
                }
                Err(_) => {
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.near = true;
                    }
                }
            }
        }

        // 3. Publish our whereabouts (`leave`) via `dht.put()`, refreshing `sees()` inside callback.
        for peer_id in leave.into_iter().take(LOOKS_AT) {
            let seed_opt = self
                .map
                .lock()
                .leave_whereabouts(peer_id, &[], now)
                .map(|(seed, _)| seed);
            let Some(ed_seed) = seed_opt else {
                continue;
            };
            let put_res = dht
                .put(&ed_seed, || {
                    self.sees(&dht);
                    let places = self.my_places.lock().clone();
                    if places.is_empty() {
                        return None;
                    }
                    let put_now = SystemTime::now();
                    if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                        m.left = places.clone();
                    }
                    let mut map = self.map.lock();
                    let (_, word) = map.leave_whereabouts(peer_id, &places, put_now)?;
                    let seq = put_now
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    Some((seq, word))
                })
                .await;
            if let Err(err) = put_res {
                if matches!(err, DhtError::Alone) {
                    any_alone = true;
                }
                if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                    m.until = Some(m.next);
                }
            }
        }

        self.sees(&dht);
        self.dht_alone.store(any_alone, Ordering::Release);
        let known = dht.known();
        if !known.is_empty() {
            self.dir.keep_table(&known);
        }
        if any_alone {
            *self.dht.lock() = None;
        }
        if found_new_whereabouts {
            self.dial_missing_peers().await;
        }
    }

    async fn dht_look_peer(
        &self,
        dht: &DhtNode,
        peer_id: NodeId,
        use_again: bool,
        now: SystemTime,
    ) -> Result<bool, DhtError> {
        let spots = self.map.lock().whereabouts_spots(peer_id, now);
        let mut updated = false;
        for pub_key in spots {
            let res = if use_again {
                dht.again(&pub_key).await
            } else {
                dht.get(&pub_key).await
            };
            match res {
                Ok((val, _seq)) => {
                    if let Ok(wb) = self.map.lock().found_whereabouts(peer_id, &val, now) {
                        let is_newer = self
                            .whereabouts
                            .lock()
                            .get(&peer_id)
                            .is_none_or(|old| wb.when > old.when);
                        if is_newer {
                            self.whereabouts.lock().insert(peer_id, wb.clone());
                            if let Some(m) = self.missed.lock().get_mut(&peer_id) {
                                m.whereabouts = Some(wb);
                            }
                            updated = true;
                        }
                        return Ok(updated);
                    }
                }
                Err(DhtError::NoneFound) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(updated)
    }

    async fn ensure_dht(&self) -> Arc<DhtNode> {
        if let Some(existing) = self.dht.lock().clone() {
            return existing;
        }
        let mut known = self.dir.table();
        for fb in crate::mesh::dht::DHT_FALLBACK_IPS {
            if let Ok(sa) = fb.parse::<SocketAddr>() {
                if !known.contains(&sa) {
                    known.push(sa);
                }
            }
        }
        for entry in DHT_ENTRIES {
            if let Ok(Ok(addrs)) =
                tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(entry)).await
            {
                for sa in addrs {
                    if sa.is_ipv4() && !known.contains(&sa) {
                        known.push(sa);
                    }
                }
            }
        }
        let door = Arc::clone(&self.door);
        let rt = self.rt.clone();
        let send_fn: crate::mesh::dht::DhtSendFn = Arc::new(move |to, pkt| {
            let d = Arc::clone(&door);
            let data = pkt.to_vec();
            rt.spawn(async move {
                let _ = d.send_to(&data, to).await;
            });
        });
        let node = DhtNode::new(send_fn, &known);
        *self.dht.lock() = Some(Arc::clone(&node));
        node
    }
}

/// Dispatches an accepted inbound Mesh `TsubasaStream` (`relay/asked.go`), enforcing
/// `Map::may()` ACLs and resetting denied requests with `RESET_NOT_GIVEN = 5`.
pub async fn handle_inbound_mesh_stream(
    from: NodeId,
    stream: TsubasaStream,
    map: Arc<Mutex<MeshMap>>,
    keeper_handler: Option<LocalKeeperHandler>,
    local_things: Arc<Mutex<Vec<MeshThing>>>,
    began_iso: String,
) {
    let what = stream.addr();

    if what == STREAM_TARGET_IP {
        let allowed = {
            let m = map.lock();
            m.may(from, AccessKind::ItsOwn, &what)
                || m.may(from, AccessKind::BehindIt, &what)
                || m.may(from, AccessKind::OutOfIt, &what)
        };
        if !allowed {
            stream.reset(RESET_NOT_GIVEN);
            return;
        }
        let mut reasm = MeshDatagramReassembler::new();
        while let Ok(chunk) = stream.read_datagram(Some(Duration::from_secs(120))).await {
            if chunk.is_empty() {
                break;
            }
            let _ = reasm.push(&chunk);
        }
        stream.close();
        return;
    }

    if what == STREAM_TARGET_KEEPER {
        let allowed = map.lock().may(from, AccessKind::ItsKeeper, &what);
        if !allowed {
            let resp = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 55\r\nConnection: close\r\n\r\nthe machine that asks is not one that may see to this one";
            let _ = stream.write(resp).await;
            stream.close_write();
            return;
        }
        if let Some(h) = keeper_handler {
            h(from, stream);
        } else {
            handle_default_keeper_stream(stream, &began_iso).await;
        }
        return;
    }

    if what == STREAM_TARGET_THINGS {
        let filtered: Vec<MeshThing> = {
            let m = map.lock();
            local_things
                .lock()
                .iter()
                .filter(|t| m.may(from, AccessKind::ItsOwn, &format!(":{}", t.port)))
                .cloned()
                .collect()
        };
        if let Ok(json) = serde_json::to_vec(&filtered) {
            let _ = stream.write(&json).await;
        }
        stream.close_write();
        return;
    }

    let (is_udp, target) = match what.strip_prefix("udp:") {
        Some(rest) => (true, rest),
        None => (false, what.as_str()),
    };

    let Some((host, port_str)) = target.rsplit_once(':') else {
        stream.reset(RESET_NOT_GIVEN);
        return;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        stream.reset(RESET_NOT_GIVEN);
        return;
    };
    if port == 0 {
        stream.reset(RESET_NOT_GIVEN);
        return;
    }

    if host.is_empty() {
        // `:port` or `udp::port` — local machine port
        if !map.lock().may(from, AccessKind::ItsOwn, &what) {
            stream.reset(RESET_NOT_GIVEN);
            return;
        }
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        if is_udp {
            bridge_udp_datagram_stream(stream, dst).await;
        } else {
            bridge_tcp_stream(stream, dst).await;
        }
        return;
    }

    // `behind:port` or `host:port`
    let host_clean = host.trim_matches(|c| c == '[' || c == ']');
    let resolved: Vec<SocketAddr> = match tokio::net::lookup_host((host_clean, port)).await {
        Ok(it) => it.collect(),
        Err(_) => {
            stream.reset(1);
            return;
        }
    };
    let Some(dst) = resolved.into_iter().next() else {
        stream.reset(1);
        return;
    };
    if is_hosts_own(dst.ip()) {
        stream.reset(RESET_NOT_GIVEN);
        return;
    }
    let allowed = {
        let m = map.lock();
        let me = m.node(m.self_id());
        let is_behind = me.cert.behind.iter().any(|p| p.contains(dst.ip()));
        if is_behind {
            m.may(from, AccessKind::BehindIt, &what)
        } else if is_open_ip(dst.ip()) {
            m.may(from, AccessKind::OutOfIt, &what)
        } else {
            false
        }
    };
    if !allowed {
        stream.reset(RESET_NOT_GIVEN);
        return;
    }
    if is_udp {
        bridge_udp_datagram_stream(stream, dst).await;
    } else {
        bridge_tcp_stream(stream, dst).await;
    }
}

async fn handle_default_keeper_stream(stream: TsubasaStream, began_iso: &str) {
    let mut req = Vec::with_capacity(512);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;
    while req.len() < 8192 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match stream.read(4096, Some(rem)).await {
            Ok(chunk) if !chunk.is_empty() => {
                req.extend_from_slice(&chunk);
                if header_end.is_none() {
                    if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        header_end = Some(end);
                        let hdr_txt = String::from_utf8_lossy(&req[..pos]);
                        for line in hdr_txt.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0).min(8192);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if req.len() >= end + content_len {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    let req_str = String::from_utf8_lossy(&req);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let body = req
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| &req[p + 4..])
        .unwrap_or(&[]);

    // `tsubasa v314.03`: block remote `manage` peers from mutating mesh membership via
    // `/v1/map`, `/v1/ask`, or `POST /v1/run` mesh write commands (`403 Forbidden`).
    if is_forbidden_remote_keeper_request(method, path, body) {
        let err_body = serde_json::json!({ "error": REMOTE_MUTATION_FORBIDDEN_ERROR }).to_string();
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
            err_body.len()
        );
        let _ = stream.write(resp.as_bytes()).await;
        stream.close_write();
        return;
    }

    if method.eq_ignore_ascii_case("GET")
        && (path == "/v1/about" || path.starts_with("/v1/about?"))
    {
        let about = RemoteAbout {
            program: "yamabiko".into(),
            version: MESH_RUNS_LABEL.into(),
            system: default_system_label(),
            began: began_iso.to_string(),
            on_trial: false,
            out: String::new(),
            out_is_there: false,
        };
        if let Ok(body) = serde_json::to_vec(&about) {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut resp = Vec::with_capacity(head.len() + body.len());
            resp.extend_from_slice(head.as_bytes());
            resp.extend_from_slice(&body);
            let _ = stream.write(&resp).await;
            stream.close_write();
            return;
        }
    }
    let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write(resp).await;
    stream.close_write();
}

async fn bridge_tcp_stream(stream: TsubasaStream, dst: SocketAddr) {
    let Ok(Ok(tcp)) =
        tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(dst)).await
    else {
        stream.reset(1);
        return;
    };
    let _ = tcp.set_nodelay(true);
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let st_r = stream.clone();
    let st_w = stream;

    let up = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok(chunk) = st_r.read(16384, None).await {
            if chunk.is_empty() {
                break;
            }
            if tcp_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = tcp_w.shutdown().await;
    });
    let down = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 16384];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if st_w.write(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        st_w.close_write();
    });
    let _ = tokio::join!(up, down);
}

async fn bridge_udp_datagram_stream(stream: TsubasaStream, dst: SocketAddr) {
    let bind_ip = if dst.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
        stream.reset(1);
        return;
    };
    if sock.connect(dst).await.is_err() {
        stream.reset(1);
        return;
    }
    let sock = Arc::new(sock);
    let sock_r = Arc::clone(&sock);
    let st_r = stream.clone();
    let st_w = stream;

    let up = tokio::spawn(async move {
        let mut reasm = MeshDatagramReassembler::new();
        while let Ok(dg) = st_r.read_datagram(Some(Duration::from_secs(120))).await {
            if dg.is_empty() {
                break;
            }
            if let Some(full) = reasm.push(&dg) {
                if sock.send(&full).await.is_err() {
                    break;
                }
            }
        }
    });
    let down = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut seq = 1u8;
        loop {
            match tokio::time::timeout(Duration::from_secs(120), sock_r.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    if let Some(frames) = MeshDatagramCodec::encode(&mut seq, &buf[..n], 1100) {
                        for f in frames {
                            if st_w.send_datagram(&f).is_err() {
                                return;
                            }
                        }
                    }
                }
                _ => break,
            }
        }
        st_w.close_write();
    });
    let _ = tokio::join!(up, down);
}

// MARK: - Multi-Network MeshManager & JSON Status View

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshPeerView {
    pub id: String,
    pub name: String,
    pub fqdn: String,
    pub inside_ip: String,
    pub is_self: bool,
    pub online: bool,
    pub direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    pub rank: u32,
    pub rights: String,
    pub can_relay: bool,
    pub can_exit: bool,
    pub can_manage: bool,
    pub can_admit: bool,
    pub is_guest: bool,
    pub runs: String,
    pub behind: Vec<String>,
    pub at: Vec<String>,
    #[serde(default)]
    pub grants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshInvitationView {
    pub id: String,
    pub rights: String,
    pub is_guest: bool,
    pub expires_unix: u64,
    pub grants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshSharedNetworkView {
    pub id: String,
    pub state: String,
    pub self_name: String,
    pub nodes: Vec<MeshPeerView>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshStatusView {
    /// `"off"` | `"coming"` | `"in"` | `"out"` | `"late"`
    pub state: String,
    pub network: String,
    pub digest: String,
    pub self_id: String,
    pub self_name: String,
    pub self_inside_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_lost: Option<String>,
    pub find_enabled: bool,
    pub active_exit: String,
    pub handed_on_bytes: u64,
    pub map_sent: u64,
    pub nodes: Vec<MeshPeerView>,
    pub invitations: Vec<MeshInvitationView>,
    pub shared: Vec<MeshSharedNetworkView>,
}

/// Alias matching cross-platform naming (`MeshSnapshot` == `MeshStatusView`).
pub type MeshSnapshot = MeshStatusView;

/// Manages one primary owner Mesh network (`<base>/mesh`) plus unlimited isolated guest shares
/// (`<base>/shared/<id>`), computing unified `.internal` DNS hosts & `10.a.b.c` inside routes.
pub struct MeshManager {
    base_dir: PathBuf,
    rt: tokio::runtime::Handle,
    runs_label: String,
    owner: Mutex<Option<Arc<MeshRuntime>>>,
    shared: Mutex<HashMap<String, Arc<MeshRuntime>>>,
    active_exit: Mutex<String>,
    find_enabled: AtomicBool,
    on_topology_change: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl MeshManager {
    pub fn new(base_dir: impl Into<PathBuf>, rt: tokio::runtime::Handle, runs_label: String) -> Arc<Self> {
        let mgr = Arc::new(Self {
            base_dir: base_dir.into(),
            rt,
            runs_label,
            owner: Mutex::new(None),
            shared: Mutex::new(HashMap::new()),
            active_exit: Mutex::new(String::new()),
            find_enabled: AtomicBool::new(true),
            on_topology_change: Mutex::new(None),
        });
        mgr.load_existing();
        mgr
    }

    pub fn set_on_topology_change(&self, cb: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.on_topology_change.lock() = cb;
    }

    fn notify_topology_change(&self) {
        if let Some(cb) = self.on_topology_change.lock().clone() {
            cb();
        }
    }

    fn owner_dir(&self) -> MeshDir {
        MeshDir::new(self.base_dir.join("mesh"))
    }

    fn shared_root(&self) -> PathBuf {
        self.base_dir.join("shared")
    }

    fn load_existing(&self) {
        let find = self.find_enabled.load(Ordering::Acquire);
        let odir = self.owner_dir();
        if odir.is_in() {
            if let Ok(rt) = MeshRuntime::start(odir, self.rt.clone(), self.runs_label.clone(), find) {
                *self.owner.lock() = Some(rt);
            }
        }
        let sroot = self.shared_root();
        if let Ok(entries) = std::fs::read_dir(&sroot) {
            let mut map = self.shared.lock();
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let id = entry.file_name().to_string_lossy().into_owned();
                    let sdir = MeshDir::new(p);
                    if sdir.is_in() {
                        if let Ok(rt) =
                            MeshRuntime::start(sdir, self.rt.clone(), self.runs_label.clone(), find)
                        {
                            map.insert(id, rt);
                        }
                    }
                }
            }
        }
    }

    /// Creates a brand new owner Mesh network (`POST /mesh/new`), returning the one-time `tsubasa-owner:...` line.
    pub fn create_network(&self, name: &str) -> Result<(Owner, MeshStatusView), MeshError> {
        let dir = self.owner_dir();
        let owner = dir.found(name, Rights::OWN, SystemTime::now())?;
        let find = self.find_enabled.load(Ordering::Acquire);
        let runtime = MeshRuntime::start(dir, self.rt.clone(), self.runs_label.clone(), find)?;
        if let Some(old) = self.owner.lock().replace(runtime) {
            old.stop();
        }
        self.notify_topology_change();
        Ok((owner, self.status_view()))
    }

    /// Joins via `tsubasa-join:` (primary owner network) or `tsubasa-share:` (isolated guest share directory).
    pub fn join_line(&self, line: &str, name: &str) -> Result<MeshStatusView, MeshError> {
        let extracted = extract_join_or_share(line);
        let find = self.find_enabled.load(Ordering::Acquire);
        if is_share_line(&extracted) {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let rand_suffix: u16 = rand::random();
            let id = format!("{ts:08x}{rand_suffix:04x}");
            let sdir = MeshDir::new(self.shared_root().join(&id));
            sdir.join(&extracted, name)?;
            let runtime = MeshRuntime::start(sdir, self.rt.clone(), self.runs_label.clone(), find)?;
            self.shared.lock().insert(id, runtime);
        } else {
            let dir = self.owner_dir();
            dir.join(&extracted, name)?;
            let runtime = MeshRuntime::start(dir, self.rt.clone(), self.runs_label.clone(), find)?;
            if let Some(old) = self.owner.lock().replace(runtime) {
                old.stop();
            }
        }
        self.notify_topology_change();
        Ok(self.status_view())
    }

    /// Leaves the primary network (archiving `mesh` -> `mesh.left-<ts>`) or drops a specific guest share.
    pub fn leave(&self, shared_id: Option<&str>) -> Result<MeshStatusView, MeshError> {
        if let Some(sid) = shared_id.filter(|s| !s.trim().is_empty()) {
            if let Some(old) = self.shared.lock().remove(sid) {
                old.stop();
            }
            let dir = self.shared_root().join(sid);
            if dir.exists() {
                let _ = std::fs::remove_dir_all(&dir);
            }
        } else {
            if let Some(old) = self.owner.lock().take() {
                old.stop();
            }
            let src = self.base_dir.join("mesh");
            if src.exists() {
                let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
                let dst = self.base_dir.join(format!("mesh.left-{stamp}"));
                let _ = std::fs::rename(&src, &dst);
            }
            self.active_exit.lock().clear();
        }
        self.notify_topology_change();
        Ok(self.status_view())
    }

    pub fn do_ask(&self, ask: Ask) -> Result<Answer, MeshError> {
        let runtime = self.owner.lock().clone().ok_or(MeshError::NoNetwork)?;
        let ans = runtime.do_ask(ask)?;
        self.notify_topology_change();
        Ok(ans)
    }

    pub fn set_find_enabled(&self, enabled: bool) {
        self.find_enabled.store(enabled, Ordering::Release);
        if let Some(o) = self.owner.lock().clone() {
            o.set_find_enabled(enabled);
        }
        for s in self.shared.lock().values() {
            s.set_find_enabled(enabled);
        }
    }

    pub fn set_active_exit(&self, exit_spec: &str) -> Result<String, String> {
        let trimmed = exit_spec.trim();
        if trimmed.is_empty() {
            self.active_exit.lock().clear();
            self.notify_topology_change();
            return Ok(String::new());
        }
        let parsed = parse_mesh_exit_spec(trimmed)
            .ok_or_else(|| format!("无效的 Mesh 出口格式（应为 NAME.internal 或 BY>NAME.internal）: {trimmed}"))?;
        // Validate exit (and optional relay) exists in owner or shared network.
        let (rt, exit_id) = self
            .resolve_peer_by_name(&parsed.exit_name)
            .ok_or_else(|| format!("未找到 Mesh 节点: {}.internal", parsed.exit_name))?;
        {
            let m = rt.map().lock();
            if !m.has(exit_id, AccessKind::OutOfIt, "") {
                return Err(format!("节点 {}.internal 未开启出口权限或无权使用", parsed.exit_name));
            }
            if let Some(ref relay_name) = parsed.relay_name {
                let relay_id = m
                    .find_node(relay_name)
                    .map_err(|_| format!("未找到中继节点: {relay_name}"))?;
                let rn = m.node(relay_id);
                if (rn.cert.can & (Rights::RELAY | Rights::REVOKED)) != Rights::RELAY {
                    return Err(format!("节点 {relay_name} 未开启 Relay 中继权限"));
                }
            }
        }
        let normalized = match parsed.relay_name {
            Some(by) => format!("{by}>{}.internal", parsed.exit_name),
            None => format!("{}.internal", parsed.exit_name),
        };
        *self.active_exit.lock() = normalized.clone();
        self.notify_topology_change();
        Ok(normalized)
    }

    pub fn active_exit(&self) -> String {
        self.active_exit.lock().clone()
    }

    pub fn has_any_network(&self) -> bool {
        self.owner.lock().is_some() || !self.shared.lock().is_empty()
    }

    pub fn handle_network_change(&self) {
        if let Some(o) = self.owner.lock().clone() {
            o.handle_network_change();
        }
        for s in self.shared.lock().values() {
            s.handle_network_change();
        }
    }

    /// Computes unified `NAME` (without suffix) -> `Ipv4Addr` map for `.internal` DNS synthesis.
    pub fn internal_dns_hosts(&self, self_tun_ip: Option<Ipv4Addr>) -> HashMap<String, Ipv4Addr> {
        let mut hosts = HashMap::new();
        if let Some(o) = self.owner.lock().clone() {
            let m = o.map().lock();
            let self_id = m.self_id();
            for n in m.nodes() {
                if n.cert.can.intersects(Rights::REVOKED) {
                    continue;
                }
                let ip = if n.id == self_id {
                    self_tun_ip.or(n.inside_ip)
                } else {
                    n.inside_ip
                };
                if let Some(ip) = ip {
                    hosts.insert(n.cert.name.to_ascii_lowercase(), ip);
                }
            }
        }
        for rt in self.shared.lock().values() {
            let m = rt.map().lock();
            let self_id = m.self_id();
            for n in m.nodes() {
                if n.id == self_id || n.cert.can.intersects(Rights::REVOKED) {
                    continue;
                }
                if let Some(ip) = n.inside_ip {
                    let base = n.cert.name.to_ascii_lowercase();
                    let mut name = base.clone();
                    let mut idx = 2usize;
                    while hosts.contains_key(&name) {
                        name = format!("{base}-{idx}");
                        idx += 1;
                    }
                    hosts.insert(name, ip);
                }
            }
        }
        hosts
    }

    /// Computes IPv4 `(prefix, prefix_len)` routes (`10.a.b.c/32` + `Behind` IPv4 CIDRs) to route into WinTun.
    pub fn inside_ipv4_routes(&self) -> Vec<(Ipv4Addr, u8)> {
        let mut routes: Vec<(Ipv4Addr, u8)> = Vec::new();
        let mut collect = |rt: &Arc<MeshRuntime>| {
            let m = rt.map().lock();
            let self_id = m.self_id();
            for n in m.nodes() {
                if n.id == self_id || n.cert.can.intersects(Rights::REVOKED) {
                    continue;
                }
                if let Some(ip) = n.inside_ip {
                    if !routes.contains(&(ip, 32)) {
                        routes.push((ip, 32));
                    }
                }
                for p in &n.cert.behind {
                    if let IpAddr::V4(v4) = p.addr {
                        if !routes.contains(&(v4, p.bits)) {
                            routes.push((v4, p.bits));
                        }
                    }
                }
            }
        };
        if let Some(o) = self.owner.lock().clone() {
            collect(&o);
        }
        for s in self.shared.lock().values() {
            collect(s);
        }
        routes
    }

    pub fn resolve_peer_by_name(&self, target: &str) -> Option<(Arc<MeshRuntime>, NodeId)> {
        let clean = target
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches(".internal")
            .to_string();
        if let Some(o) = self.owner.lock().clone() {
            let found = o.map().lock().find_node(&clean).ok();
            if let Some(id) = found {
                return Some((o, id));
            }
        }
        let shared_list: Vec<Arc<MeshRuntime>> = self.shared.lock().values().cloned().collect();
        for rt in shared_list {
            let found = rt.map().lock().find_node(&clean).ok();
            if let Some(id) = found {
                return Some((rt, id));
            }
        }
        None
    }

    /// Opens a TCP or UDP stream through the currently selected Mesh exit (`NAME.internal` or `BY>NAME.internal`).
    pub fn open_active_exit_stream(&self, target: &str) -> Result<TsubasaStream, String> {
        let spec = self.active_exit();
        let parsed = parse_mesh_exit_spec(&spec)
            .ok_or_else(|| "no active mesh exit configured".to_string())?;
        let (rt, exit_id) = self
            .resolve_peer_by_name(&parsed.exit_name)
            .ok_or_else(|| format!("mesh exit {}.internal not found", parsed.exit_name))?;
        if let Some(relay_name) = parsed.relay_name {
            let relay_id = rt
                .map()
                .lock()
                .find_node(&relay_name)
                .map_err(|_| format!("mesh relay {relay_name} not found"))?;
            rt.open_beside_stream(exit_id, relay_id, target)
        } else {
            rt.open_stream(exit_id, target)
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn status_view(&self) -> MeshStatusView {
        let now = SystemTime::now();
        let find_enabled = self.find_enabled.load(Ordering::Acquire);
        let active_exit = self.active_exit.lock().clone();

        let mut view = MeshStatusView {
            state: "off".into(),
            find_enabled,
            active_exit,
            ..MeshStatusView::default()
        };

        if let Some(o) = self.owner.lock().clone() {
            let (state, net, digest, self_id, self_name, self_ip, self_lost, nodes, invitations) =
                build_runtime_views(&o, None, now);
            view.state = state;
            view.network = net;
            view.digest = digest;
            view.self_id = self_id;
            view.self_name = self_name;
            view.self_inside_ip = self_ip;
            view.self_lost = self_lost;
            view.handed_on_bytes = o.handed_on_bytes();
            view.map_sent = o.map_datagrams_sent();
            view.nodes = nodes;
            view.invitations = invitations;
        }

        let mut shared_views = Vec::new();
        for (sid, srt) in self.shared.lock().iter() {
            let (state, _, _, _, self_name, _, _, nodes, _) =
                build_runtime_views(srt, Some(sid.as_str()), now);
            shared_views.push(MeshSharedNetworkView {
                id: sid.clone(),
                state,
                self_name,
                nodes,
            });
        }
        shared_views.sort_by(|a, b| a.id.cmp(&b.id));
        view.shared = shared_views;
        view
    }

    pub fn stop_all(&self) {
        if let Some(o) = self.owner.lock().take() {
            o.stop();
        }
        for (_, s) in self.shared.lock().drain() {
            s.stop();
        }
    }
}

fn build_runtime_views(
    rt: &Arc<MeshRuntime>,
    shared_id: Option<&str>,
    now: SystemTime,
) -> (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Vec<MeshPeerView>,
    Vec<MeshInvitationView>,
) {
    let losses = rt.losses(now);
    let m = rt.map().lock();
    let self_id = m.self_id();
    let self_node = m.node(self_id);
    let state = if m.is_late(now) {
        "late"
    } else if !m.is_in() {
        "coming"
    } else if self_node.cert.can.intersects(Rights::REVOKED) {
        "out"
    } else {
        "in"
    }
    .to_string();

    let self_lost = if let Some(l) = losses.get(&self_id) {
        Some(l.clone())
    } else if losses.values().any(|v| v == LOST_NETWORK) {
        Some(LOST_NETWORK.to_string())
    } else if state == "coming" {
        if losses.values().any(|v| v == LOST_ROUTERS) {
            Some(LOST_ROUTERS.to_string())
        } else if losses.values().any(|v| v == LOST_OTHER) {
            Some(LOST_OTHER.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let name_lookup: HashMap<NodeId, String> = m
        .nodes()
        .into_iter()
        .map(|n| (n.id, n.cert.name))
        .collect();

    let nodes: Vec<MeshPeerView> = m
        .nodes()
        .into_iter()
        .filter(|n| !n.cert.can.intersects(Rights::REVOKED))
        .map(|n: MeshNode| {
            let is_self = n.id == self_id;
            let (online, direct, via_id, rtt_ms) = if is_self {
                (true, true, None, Some(0))
            } else {
                rt.peer_status(n.id)
            };
            let via_name = via_id.and_then(|vid| name_lookup.get(&vid).cloned());
            let grants: Vec<String> = n
                .cert
                .only
                .iter()
                .map(|g| {
                    let target_name = name_lookup
                        .get(&g.of)
                        .cloned()
                        .unwrap_or_else(|| g.of.to_hex());
                    format!("{target_name} {}", g.what)
                })
                .collect();
            let lost = if is_self || online {
                None
            } else {
                losses.get(&n.id).cloned()
            };
            MeshPeerView {
                id: n.id.to_hex(),
                fqdn: format!("{}.internal", n.cert.name),
                name: n.cert.name.clone(),
                inside_ip: n.inside_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                is_self,
                online,
                direct,
                via_name,
                rtt_ms,
                rank: n.cert.rank,
                rights: n.cert.can.to_string(),
                can_relay: n.cert.can.intersects(Rights::RELAY),
                can_exit: n.cert.can.intersects(Rights::EXIT),
                can_manage: n.cert.can.intersects(Rights::MANAGE),
                can_admit: n.cert.can.intersects(Rights::ADMIT),
                is_guest: n.cert.is_guest(),
                runs: n.said.runs.clone(),
                behind: n.cert.behind.iter().map(ToString::to_string).collect(),
                at: n.cert.at.iter().map(ToString::to_string).collect(),
                grants,
                shared_id: shared_id.map(str::to_string),
                lost,
            }
        })
        .collect();

    let invitations: Vec<MeshInvitationView> = m
        .invitations(now)
        .into_iter()
        .map(|inv| MeshInvitationView {
            id: inv.id.to_hex(),
            rights: inv.cert.can.without(Rights::INVITED).to_string(),
            is_guest: inv.cert.is_guest(),
            expires_unix: inv
                .cert
                .until()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            grants: inv
                .cert
                .only
                .iter()
                .map(|g| {
                    let target_name = name_lookup
                        .get(&g.of)
                        .cloned()
                        .unwrap_or_else(|| g.of.to_hex());
                    format!("{target_name} {}", g.what)
                })
                .collect(),
            lost: losses.get(&inv.id).cloned(),
        })
        .collect();

    (
        state,
        m.network().to_line(),
        m.digest().to_hex(),
        self_id.to_hex(),
        self_node.cert.name,
        self_node
            .inside_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        self_lost,
        nodes,
        invitations,
    )
}

#[cfg(test)]
mod v31370_runtime_tests {
    use super::*;
    use crate::mesh::identity::NodeKey;
    use crate::mesh::wire::Cert;

    #[test]
    fn runtime_v31370_losses_misses_door_at_and_invite_psk_guard() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let tmp = std::env::temp_dir().join(format!(
                "yamabiko-mesh-rt-v31370-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp);
            let dir = MeshDir::new(tmp.join("mesh"));
            let _owner = dir
                .found("desk", Rights::OWN, SystemTime::now())
                .expect("found mesh");

            let runtime = MeshRuntime::start(
                dir,
                tokio::runtime::Handle::current(),
                String::new(),
                false, // drive misses/losses deterministically in test without hitting public DHT
            )
            .expect("start runtime");
            assert_eq!(runtime.runs_label(), "yamabiko 314.03");
            // Enable map-level `finds` flag so `invite` is allowed without a static cert.at anchor.
            runtime.map().lock().set_finds(true);

            // Create a 24h invitation so there is a missed target (no static-addr anchor online).
            let t0 = SystemTime::now();
            let ans = runtime
                .do_ask(Ask {
                    action: "invite".into(),
                    can: "own".into(),
                    ..Ask::default()
                })
                .expect("invite");
            assert!(ans.line.starts_with(INVITE_LINE_PREFIX));

            let inv_id = {
                let m = runtime.map().lock();
                m.invitations(t0)[0].id
            };

            // 1. `misses()` immediately schedules `look` and `leave`, then after setting `near = true`
            //    schedules lightweight `again` at +30s (`LOOK_AGAIN`) before next full `look`!
            let (look0, again0, leave0, _) = runtime.misses(t0);
            assert!(look0.contains(&inv_id), "initial misses() must look for invitation");
            assert!(again0.is_empty());
            assert!(leave0.contains(&inv_id));

            // Add a normal member peer (longer backoff) to test 30s `again` polling between full looks.
            let peer_key = NodeKey::from_seed([0x61; 32]);
            let peer_id = peer_key.id();
            {
                let mut m = runtime.map().lock();
                m.change(
                    Cert {
                        can: Rights::OWN,
                        key: peer_key.public(),
                        name: "laptop".into(),
                        ..Cert::default()
                    },
                    None,
                    t0 + Duration::from_secs(1),
                )
                .unwrap();
            }
            let t1 = t0 + Duration::from_secs(2);
            let (look1, _, _, _) = runtime.misses(t1);
            assert!(look1.contains(&peer_id));
            // Simulate peer having been missed for 4 minutes with cached keepers (`near = true`):
            // next full look is +60s, while `again` triggers at +30s!
            {
                let mut missed = runtime.missed.lock();
                let mp = missed.get_mut(&peer_id).unwrap();
                mp.since = t1 - Duration::from_secs(240);
                mp.near = true;
                mp.next = t1 + Duration::from_secs(60);
                mp.again = t1 + LOOK_AGAIN;
            }
            let (look_30, again_30, _, _) = runtime.misses(t1 + LOOK_AGAIN);
            assert!(!look_30.contains(&peer_id));
            assert!(
                again_30.contains(&peer_id),
                "misses() must schedule 30s `again` poll while next full look is 60s away"
            );

            // 2. `losses()` classification after 15s (`LOST_AFTER`):
            //    - < 15s: none
            {
                let mut missed = runtime.missed.lock();
                let mp = missed.get_mut(&peer_id).unwrap();
                mp.since = t1;
                mp.whereabouts = None;
            }
            assert!(!runtime.losses(t1 + Duration::from_secs(10)).contains_key(&peer_id));
            //    - >= 15s, no whereabouts, not alone -> "other"
            assert_eq!(
                runtime.losses(t1 + Duration::from_secs(16)).get(&peer_id).map(String::as_str),
                Some(LOST_OTHER)
            );
            //    - >= 15s, symmetric NAT `moves: true` without dual IPv6 -> "routers"
            {
                let mut missed = runtime.missed.lock();
                let mp = missed.get_mut(&peer_id).unwrap();
                mp.whereabouts = Some(Whereabouts {
                    at: vec![Place {
                        addr: "198.51.100.55:44444".parse().unwrap(),
                        seen: true,
                        near: false,
                        moves: true,
                    }],
                    when: t1,
                });
            }
            assert_eq!(
                runtime.losses(t1 + Duration::from_secs(16)).get(&peer_id).map(String::as_str),
                Some(LOST_ROUTERS)
            );
            //    - >= 15s, `dht_alone = true` -> "network"
            runtime.dht_alone.store(true, Ordering::Release);
            assert_eq!(
                runtime.losses(t1 + Duration::from_secs(16)).get(&peer_id).map(String::as_str),
                Some(LOST_NETWORK)
            );
            runtime.dht_alone.store(false, Ordering::Release);

            // 3. `door_at()` marks `moves: true` when peers report same external IP on different ports!
            {
                let mut sf = runtime.seen_from.lock();
                sf.insert(NodeId([1; 8]), "198.51.100.9:50001".parse().unwrap());
                sf.insert(NodeId([2; 8]), "198.51.100.9:50002".parse().unwrap());
            }
            let door = runtime.door_at().expect("door_at with symmetric NAT");
            assert_eq!(door.addr.ip(), "198.51.100.9".parse::<IpAddr>().unwrap());
            assert!(door.seen);
            assert!(door.moves, "door_at() must flag moves=true under symmetric NAT");

            // 4. `v313.43` invitation-PSK isolation guard:
            //    A session authenticated with a stale/invitation PSK MUST NOT be allowed to open/accept Talk streams!
            let real_psk = runtime.map().lock().shared(peer_id).unwrap();
            let stale_inv_psk = [0xEEu8; 32];
            assert_ne!(real_psk, stale_inv_psk);
            let caps = CAPABILITIES | CAP_STREAM | CAP_312;
            let init = TsubasaInitiator::new(&stale_inv_psk, caps).unwrap();
            let resp = TsubasaResponder::new(&stale_inv_psk, caps).unwrap();
            let (reply, _) = resp.accept(&init.make_hello().unwrap()).unwrap();
            let link = Arc::new(
                TsubasaLink::new(
                    init.finish(&reply).unwrap(),
                    DropWindow::default(),
                    MESH_DEFAULT_MAX_WIRE,
                    SizingPolicy::Auto,
                )
                .unwrap(),
            );
            let now_inst = Instant::now();
            let inv_sess = PeerSession {
                peer_id,
                mine: true,
                psk: stale_inv_psk,
                remote_addr: Mutex::new("127.0.0.1:40000".parse().unwrap()),
                via_relay: None,
                link: Arc::clone(&link),
                shaper: SessionShaper::None,
                created_at: now_inst,
                ready_flushed: AtomicBool::new(true),
                last_rx: Mutex::new(now_inst),
                last_tx: Mutex::new(now_inst),
                last_knock: Mutex::new(now_inst),
                peer_half: Mutex::new(None),
            };
            assert!(
                !runtime.session_allows_talk(peer_id, &inv_sess),
                "v313.43 guard: invitation-PSK session must be rejected for Talk streams"
            );
            let real_sess = PeerSession {
                peer_id,
                mine: true,
                psk: real_psk,
                remote_addr: Mutex::new("127.0.0.1:40000".parse().unwrap()),
                via_relay: None,
                link,
                shaper: SessionShaper::None,
                created_at: now_inst,
                ready_flushed: AtomicBool::new(true),
                last_rx: Mutex::new(now_inst),
                last_tx: Mutex::new(now_inst),
                last_knock: Mutex::new(now_inst),
                peer_half: Mutex::new(None),
            };
            assert!(
                runtime.session_allows_talk(peer_id, &real_sess),
                "permanent pairwise-PSK session for in-mesh member must be allowed for Talk streams"
            );

            runtime.stop();
            let _ = std::fs::remove_dir_all(&tmp);
        });
    }

    #[test]
    fn runtime_live_cap_pq_cap312_short_obfs_stream_about_pieces_and_lan_near() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let tmp = std::env::temp_dir().join(format!(
                "yamabiko-mesh-live-pq-312-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp);
            let now = SystemTime::now();

            // 1. Found network on Node A (with Manage + Own rights) and invite Node B.
            let dir_a = MeshDir::new(tmp.join("node-a"));
            let _owner = dir_a.found("alpha", Rights::OWN, now).expect("found A");
            let rt_a = MeshRuntime::start(
                dir_a,
                tokio::runtime::Handle::current(),
                MESH_RUNS_LABEL.into(),
                false,
            )
            .expect("start A");
            // Open Node A's UDP door explicitly and register its loopback endpoint on Node A's cert
            // so the invitation line naturally carries Node A's dialable address (matching server invite).
            rt_a.door.ensure_open().await.expect("open A door");
            let a_port = rt_a.door.local_addr().expect("A addr").port();
            let a_addr: SocketAddr = format!("127.0.0.1:{a_port}").parse().unwrap();
            rt_a.do_ask(Ask {
                action: "change".into(),
                who: "alpha".into(),
                at: Some(vec![a_addr.to_string()]),
                ..Ask::default()
            })
            .expect("set A static addr");

            // Invite Node B (no self-loop `at` on B; B receives A's `a_addr` hint in the join line).
            let inv_ans = rt_a
                .do_ask(Ask {
                    action: "invite".into(),
                    can: "own".into(),
                    ..Ask::default()
                })
                .expect("invite B");

            // 2. Join Node B with the invitation line & start Node B.
            let dir_b = MeshDir::new(tmp.join("node-b"));
            dir_b.join(&inv_ans.line, "beta").expect("join B");
            let rt_b = MeshRuntime::start(
                dir_b,
                tokio::runtime::Handle::current(),
                MESH_RUNS_LABEL.into(),
                false,
            )
            .expect("start B");
            rt_b.door.ensure_open().await.expect("open B door");
            let b_port = rt_b.door.local_addr().expect("B addr").port();
            let b_addr: SocketAddr = format!("127.0.0.1:{b_port}").parse().unwrap();

            let id_a = rt_a.map().lock().self_id();
            let id_b = rt_b.map().lock().self_id();

            // 3. Wait for B -> A invitation handshake + 2-step CAP_PQ + CAP_312 ShortObfuscator +
            //    TypeMap graduation -> permanent pairwise PSK reconnect + FieldHave + MeshTalk!
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut connected = false;
            while Instant::now() < deadline {
                let a_knows_b = rt_a.map().lock().knows(id_b);
                let b_is_in = rt_b.map().lock().is_in();
                let (a_on, a_dir, _, _) = rt_a.peer_status(id_b);
                let (b_on, b_dir, _, _) = rt_b.peer_status(id_a);
                let a_talk = rt_a.talks.lock().keys().any(|&(p, _)| p == id_b);
                let b_talk = rt_b.talks.lock().keys().any(|&(p, _)| p == id_a);
                if a_knows_b && b_is_in && a_on && a_dir && b_on && b_dir && a_talk && b_talk {
                    // Also confirm permanent pairwise PSK session is installed (not invite PSK)
                    let perm_ok = {
                        let s_b = rt_b.sessions.lock().get(&id_a).cloned();
                        s_b.is_some_and(|s| rt_b.session_allows_talk(id_a, &s))
                    };
                    if perm_ok {
                        connected = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !connected {
                let a_knows_b = rt_a.map().lock().knows(id_b);
                let b_is_in = rt_b.map().lock().is_in();
                let a_sess: Vec<_> = rt_a
                    .sessions
                    .lock()
                    .iter()
                    .map(|(k, s)| (k.to_hex(), s.link.pq_pending(), s.link.secured(), *s.remote_addr.lock()))
                    .collect();
                let b_sess: Vec<_> = rt_b
                    .sessions
                    .lock()
                    .iter()
                    .map(|(k, s)| (k.to_hex(), s.link.pq_pending(), s.link.secured(), *s.remote_addr.lock()))
                    .collect();
                let a_talks: Vec<_> = rt_a.talks.lock().keys().map(|(p, t)| (p.to_hex(), *t)).collect();
                let b_talks: Vec<_> = rt_b.talks.lock().keys().map(|(p, t)| (p.to_hex(), *t)).collect();
                let b_meet_a = rt_b.meet_addresses(id_a);
                let a_meet_b = rt_a.meet_addresses(id_b);
                panic!(
                    "DIAG: id_a={} id_b={} a_knows_b={} b_is_in={} a_sess={:?} b_sess={:?} a_talks={:?} b_talks={:?} b_meet_a={:?} a_meet_b={:?}",
                    id_a.to_hex(),
                    id_b.to_hex(),
                    a_knows_b,
                    b_is_in,
                    a_sess,
                    b_sess,
                    a_talks,
                    b_talks,
                    b_meet_a,
                    a_meet_b
                );
            }

            // Verify both sessions negotiated CAP_312 (0B ShortObfuscator) AND completed ML-KEM-768 PQ!
            {
                let sa = rt_a.sessions.lock().get(&id_b).cloned().unwrap();
                let sb = rt_b.sessions.lock().get(&id_a).cloned().unwrap();
                assert!(sa.link.has_capability(CAP_312));
                assert!(sb.link.has_capability(CAP_312));
                assert_eq!(sa.shaper.overhead(), 0, "CAP_312 Plain must use 0B ShortObfuscator");
                assert_eq!(sb.shaper.overhead(), 0, "CAP_312 Plain must use 0B ShortObfuscator");
                assert!(!sa.link.pq_pending() && sa.link.secured(), "A must finish ML-KEM-768 PQ");
                assert!(!sb.link.pq_pending() && sb.link.secured(), "B must finish ML-KEM-768 PQ");
            }

            // 4. Test default built-in `local_keeper_handler` via bidirectional `TsubasaStream` (`GET /v1/about`)!
            let about_b = rt_a
                .remote_about(id_b)
                .await
                .expect("A -> B remote_about over tsubasa: stream");
            assert_eq!(about_b.program, "yamabiko");
            assert_eq!(about_b.version, MESH_RUNS_LABEL);
            assert!(!about_b.system.is_empty());
            assert!(!about_b.on_trial);

            let about_a = rt_b
                .remote_about(id_a)
                .await
                .expect("B -> A remote_about over tsubasa: stream");
            assert_eq!(about_a.program, "yamabiko");
            assert_eq!(about_a.version, MESH_RUNS_LABEL);

            // 5. Verify `meet_addresses()` includes LAN `Near` addresses BEFORE public `Seen` addresses
            //    even when outside IPs are empty or mismatched on the same LAN /24!
            {
                let peer_c = NodeKey::from_seed([0x77; 32]).id();
                rt_a.whereabouts.lock().insert(
                    peer_c,
                    Whereabouts {
                        at: vec![
                            Place {
                                addr: "203.0.113.50:41234".parse().unwrap(),
                                seen: true,
                                near: false,
                                moves: true,
                            },
                            Place {
                                addr: b_addr, // loopback / same LAN
                                seen: false,
                                near: true,
                                moves: false,
                            },
                        ],
                        when: SystemTime::now(),
                    },
                );
                let addrs = rt_a.meet_addresses(peer_c);
                assert_eq!(
                    addrs.first().copied(),
                    Some(b_addr),
                    "LAN Near address must be dialed BEFORE public Seen address: {addrs:?}"
                );
            }

            // 6. Verify persistent responder handles multi-piece (`in_pieces`) 1-RTT PQ handshake!
            {
                let psk_c = rt_a.map().lock().shared(id_b).unwrap();
                let caps = CAPABILITIES | CAP_STREAM | CAP_312 | CAP_DATAGRAM | CAP_DATAGRAM_PACKET;
                let mut init = TsubasaInitiator::new(&psk_c, caps).unwrap();
                init.in_pieces();
                let count = init.pieces_count();
                assert!(count >= 2, "TsubasaInitiator::in_pieces must emit multi-piece handshake");
                let fake_peer = NodeKey::from_seed([0x88; 32]).id();
                let test_resp = Arc::new(TsubasaResponder::new(&psk_c, caps).unwrap());
                rt_a.responders.lock().insert((fake_peer, psk_c), Arc::clone(&test_resp));
                let mut got_sess = false;
                for _ in 0..(count + 2) {
                    let piece = init.make_hello().unwrap();
                    match test_resp.accept_pieces(&piece, IpAddr::V4(Ipv4Addr::LOCALHOST)) {
                        Err(TsubasaCryptoError::More) => {}
                        Ok((replies, Some(sess))) => {
                            assert!(!replies.is_empty());
                            assert!(sess.upgraded(), "1-RTT pieces handshake must complete PQ");
                            got_sess = true;
                            break;
                        }
                        Ok((_, None)) => {}
                        Err(e) => panic!("unexpected accept_pieces error: {e:?}"),
                    }
                }
                assert!(got_sess, "persistent responder must assemble multi-piece handshake");
            }

            rt_b.stop();
            rt_a.stop();
            let _ = std::fs::remove_dir_all(&tmp);
        });
    }
}
