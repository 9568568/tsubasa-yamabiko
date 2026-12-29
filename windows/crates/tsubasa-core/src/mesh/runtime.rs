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
    TsubasaInitiator, TsubasaResponder, CAPABILITIES, CAP_312, CAP_DATAGRAM, CAP_DATAGRAM_PACKET,
    CAP_STREAM,
};
use crate::link::{LinkEvent, TsubasaLink, WAY_LOSS_COST_S, WAY_ROOM};
use crate::mesh::dht::{DhtNode, DHT_ENTRIES};
use crate::mesh::identity::{MeshError, NodeId, Owner};
use crate::mesh::map::{AccessKind, Ask, Answer, Digest, MeshDir, MeshMap, MeshNode, Whereabouts};
use crate::mesh::remote::{
    http_over_stream, things_over_stream, try_afar_trial, MeshHttpResponse, MeshThing,
    RemoteAbout, RemoteTrialResult, RemoteUpdateCheck, STREAM_TARGET_IP, STREAM_TARGET_KEEPER,
    STREAM_TARGET_THINGS,
};
use crate::mesh::wire::{is_share_line, unmap_ip, Place, Rights};
use crate::obfs::{ObfsMode, Obfuscator};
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

pub const NODE_KEEPALIVE: Duration = Duration::from_secs(10);
pub const NODE_QUIET: Duration = Duration::from_secs(25);
pub const KEEP_AFTER: Duration = Duration::from_secs(60);
pub const MAP_ROOM: usize = 1100;
pub const OPEN_EVERY: Duration = Duration::from_secs(10);
pub const MAX_WAYS: usize = 2;
pub const A_TALK: u32 = 1 << 31;
pub const BESIDE_IT: u32 = 1 << 30;
pub const MESH_DEFAULT_MAX_WIRE: usize = 1350 - WAY_ROOM;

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

// MARK: - Reflexive Consensus, Knock Packets, Relay Selection

/// Exact Go `relay/door.go:agreed` consensus across peer-reported `FieldFrom` endpoints.
pub fn agreed_reflexive(seen: &HashMap<NodeId, SocketAddr>) -> Option<SocketAddr> {
    if seen.is_empty() {
        return None;
    }
    let has_public = seen.values().any(|a| is_open_ip(a.ip()));
    let mut counts: HashMap<SocketAddr, usize> = HashMap::new();
    for &a in seen.values() {
        if is_open_ip(a.ip()) || !has_public {
            *counts.entry(a).or_insert(0) += 1;
        }
    }
    let mut best: Option<(SocketAddr, usize)> = None;
    for (addr, n) in &counts {
        if best.is_none_or(|(ba, bn)| *n > bn || (*n == bn && addr.to_string() < ba.to_string())) {
            best = Some((*addr, *n));
        }
    }
    let (at, votes) = best?;
    if votes > 1 || counts.len() == 1 {
        Some(at)
    } else {
        None
    }
}

pub fn is_open_ip(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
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

struct PeerSession {
    peer_id: NodeId,
    mine: bool,
    remote_addr: SocketAddr,
    via_relay: Option<NodeId>,
    link: Arc<TsubasaLink>,
    obfs: Option<Arc<Obfuscator>>,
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

    fn seal_wire(&self, bare: &[u8]) -> Vec<u8> {
        if let Some(ref o) = self.obfs {
            o.wrap(bare)
        } else {
            bare.to_vec()
        }
    }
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

/// Live Mesh network runtime for a single Mesh directory (either primary owner network or a guest share).
pub struct MeshRuntime {
    dir: MeshDir,
    rt: tokio::runtime::Handle,
    map: Arc<Mutex<MeshMap>>,
    door: Arc<MeshDoor>,
    dht: Mutex<Option<Arc<DhtNode>>>,
    find_enabled: AtomicBool,
    runs_label: String,
    sessions: Arc<Mutex<HashMap<NodeId, Arc<PeerSession>>>>,
    pending_dials: Arc<Mutex<HashMap<NodeId, (TsubasaInitiator, [u8; 32], SocketAddr)>>>,
    talks: Arc<Mutex<HashMap<(NodeId, u32), Arc<MeshTalk>>>>,
    halves: Arc<Mutex<HashMap<NodeId, u32>>>,
    seen_from: Arc<Mutex<HashMap<NodeId, SocketAddr>>>,
    whereabouts: Arc<Mutex<HashMap<NodeId, Whereabouts>>>,
    handed_on_bytes: Arc<AtomicU64>,
    map_datagrams_sent: Arc<AtomicU64>,
    keeper_handler: Mutex<Option<LocalKeeperHandler>>,
    local_things: Arc<Mutex<Vec<MeshThing>>>,
    wake: Arc<Notify>,
    stopped: Arc<AtomicBool>,
}

impl MeshRuntime {
    pub fn start(
        dir: MeshDir,
        rt: tokio::runtime::Handle,
        runs_label: String,
        find_enabled: bool,
    ) -> Result<Arc<Self>, MeshError> {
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
            find_enabled: AtomicBool::new(find_enabled),
            runs_label,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_dials: Arc::new(Mutex::new(HashMap::new())),
            talks: Arc::new(Mutex::new(HashMap::new())),
            halves: Arc::new(Mutex::new(HashMap::new())),
            seen_from: Arc::new(Mutex::new(HashMap::new())),
            whereabouts: Arc::new(Mutex::new(HashMap::new())),
            handed_on_bytes: Arc::new(AtomicU64::new(0)),
            map_datagrams_sent: Arc::new(AtomicU64::new(0)),
            keeper_handler: Mutex::new(None),
            local_things: Arc::new(Mutex::new(Vec::new())),
            wake: Arc::new(Notify::new()),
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
            .is_some_and(|s| s.is_direct() && !s.is_quiet())
    }

    /// Returns `(online, direct, via_relay_id, rtt_ms)` for `peer`.
    pub fn peer_status(&self, peer: NodeId) -> (bool, bool, Option<NodeId>, Option<u64>) {
        let guard = self.sessions.lock();
        if let Some(s) = guard.get(&peer) {
            if !s.is_quiet() {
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
        self.door.send_to(&wire, sess.remote_addr).await?;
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
        self.process_inner_mesh_packet(node, Some(from), via_addr, to_maker, &datagram)
            .await;
    }

    async fn process_inner_mesh_packet(
        &self,
        peer_id: NodeId,
        via_relay: Option<NodeId>,
        remote_addr: SocketAddr,
        _to_maker: bool,
        bare: &[u8],
    ) {
        // Check existing session for `peer_id` first.
        let existing = self.sessions.lock().get(&peer_id).cloned();
        if let Some(sess) = existing {
            if let Ok(events) = sess.link.decode(bare) {
                *sess.last_rx.lock() = Instant::now();
                self.handle_link_events(peer_id, &sess, events).await;
                return;
            }
        }
        // Otherwise attempt responder handshake under pairwise PSK (`Map::shared` or `Map::outs`).
        let psk = {
            let mut m = self.map.lock();
            m.shared(peer_id)
                .or_else(|| m.outs(SystemTime::now()).remove(&peer_id))
        };
        let Some(psk) = psk else {
            return;
        };
        let caps = CAPABILITIES | CAP_STREAM | CAP_312 | CAP_DATAGRAM | CAP_DATAGRAM_PACKET;
        let Ok(resp) = TsubasaResponder::new(&psk, caps) else {
            return;
        };
        let Ok((reply_wire, tsubasa_sess)) = resp.accept(bare) else {
            return;
        };
        let Ok(link) = TsubasaLink::new(
            tsubasa_sess,
            DropWindow::default(),
            MESH_DEFAULT_MAX_WIRE,
            SizingPolicy::Auto,
        ) else {
            return;
        };
        let link = Arc::new(link);
        link.set_between_nodes();
        if via_relay.is_some() {
            link.mark_path_via(0, true);
        } else {
            link.say_from(remote_addr);
        }
        let obfs = if via_relay.is_none() {
            Some(Arc::new(Obfuscator::new(&psk, ObfsMode::Plain)))
        } else {
            None
        };
        let now_inst = Instant::now();
        let sess = Arc::new(PeerSession {
            peer_id,
            mine: false,
            remote_addr,
            via_relay,
            link: Arc::clone(&link),
            obfs,
            last_rx: Mutex::new(now_inst),
            last_tx: Mutex::new(now_inst),
            last_knock: Mutex::new(now_inst),
            peer_half: Mutex::new(None),
        });

        // Send handshake reply (via relay or direct door).
        if let Some(relay) = via_relay {
            let _ = self
                .hand_via(relay, peer_id, VIA_TO_MAKER, &reply_wire)
                .await;
        } else {
            let wire = sess.seal_wire(&reply_wire);
            let _ = self.door.send_to(&wire, remote_addr).await;
        }

        self.install_session(peer_id, sess).await;
    }

    async fn install_session(&self, peer_id: NodeId, sess: Arc<PeerSession>) {
        self.sessions.lock().insert(peer_id, Arc::clone(&sess));
        let now = SystemTime::now();
        let digest = {
            let mut m = self.map.lock();
            m.up(peer_id, now);
            m.digest_for(peer_id)
        };
        let my_half = self.my_half_for(peer_id);
        sess.link.say_have(digest.0, my_half);
        for pkt in sess.link.ask() {
            self.send_on_session(&sess, &pkt).await;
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
            let _ = self.door.send_to(&wire, sess.remote_addr).await;
        }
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
                LinkEvent::Have { digest, half } => {
                    *sess.peer_half.lock() = Some(half);
                    self.map.lock().have(peer_id, Digest(digest), now);
                    self.ensure_main_talk(peer_id, half, Arc::clone(sess));
                    self.wake.notify_waiters();
                }
                LinkEvent::From { addr } => {
                    if sess.is_direct() {
                        let mut sf = self.seen_from.lock();
                        sf.insert(peer_id, addr);
                        if let Some(agreed) = agreed_reflexive(&sf) {
                            let place = Place {
                                addr: agreed,
                                seen: true,
                                near: false,
                            };
                            self.map.lock().set_reached(vec![place], now);
                        }
                    }
                }
                LinkEvent::Map { messages } => {
                    let (changed, _) = self.map.lock().hear_messages(peer_id, &messages, now);
                    if changed {
                        let _ = self.persist_now();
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
        let (knows, self_id) = {
            let m = self.map.lock();
            (m.knows(peer_id), m.self_id())
        };
        if !knows {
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
                        let target = rs.remote_addr;
                        let door = Arc::clone(&door_send);
                        rt_send.spawn(async move {
                            let _ = door.send_to(&wire, target).await;
                        });
                    }
                }
            } else {
                let wire = sess_send.seal_wire(&bare);
                let target = sess_send.remote_addr;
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
        let rt_acc = self.rt.clone();
        self.rt.spawn(async move {
            loop {
                match conn.accept(None).await {
                    Ok(stream) => {
                        let map_s = Arc::clone(&map_acc);
                        let keeper_s = keeper_acc.clone();
                        let things_s = Arc::clone(&things_acc);
                        rt_acc.spawn(async move {
                            handle_inbound_mesh_stream(peer_id, stream, map_s, keeper_s, things_s)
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
            let sess = self
                .sessions
                .lock()
                .get(&exit_id)
                .cloned()
                .ok_or_else(|| "no active mesh session to exit node".to_string())?;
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
        let mut last_dht = Instant::now() - Duration::from_secs(60);
        let mut rx_buf = vec![0u8; 2048];
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        while !self.stopped.load(Ordering::Acquire) {
            let has_peers = {
                let m = self.map.lock();
                m.nodes().len() > 1 || !m.is_in()
            };
            if has_peers && !self.door.is_open() {
                let _ = self.door.ensure_open().await;
            }

            let sock_opt = self.door.sock.lock().clone();
            if let Some(sock) = sock_opt {
                tokio::select! {
                    biased;
                    res = sock.recv_from(&mut rx_buf) => {
                        if let Ok((n, from)) = res {
                            let pkt = rx_buf[..n].to_vec();
                            self.handle_door_udp(from, &pkt).await;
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

            // 1. Flush due `TypeMap` gossip frames & `FieldHave` declarations.
            let outs = {
                let mut m = self.map.lock();
                m.due(now_sys, |_| MAP_ROOM)
            };
            for o in outs {
                let sess_opt = self.sessions.lock().get(&o.to).cloned();
                if let Some(sess) = sess_opt {
                    let slices: Vec<&[u8]> = o.msgs.iter().map(Vec::as_slice).collect();
                    if let Ok(bare) = sess.link.encode_map(&slices) {
                        self.send_on_session(&sess, &bare).await;
                        self.map_datagrams_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            // 2. Keepalives & 10s NAT hole-punching knocks for relayed-only sessions.
            let active_sessions: Vec<Arc<PeerSession>> =
                self.sessions.lock().values().cloned().collect();
            for sess in active_sessions {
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

            // 3. Dial missing peers periodically.
            if now_inst.duration_since(last_dial) >= Duration::from_secs(5) {
                last_dial = now_inst;
                self.dial_missing_peers().await;
            }

            // 4. Read-only DHT rendezvous when peers are unreachable and `find` is enabled.
            if self.find_enabled.load(Ordering::Acquire)
                && now_inst.duration_since(last_dht) >= Duration::from_secs(20)
            {
                last_dht = now_inst;
                self.run_dht_step(now_sys).await;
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
                    if let Some(seen) = dht.seen() {
                        self.map.lock().set_reached(
                            vec![Place {
                                addr: SocketAddr::V4(seen),
                                seen: true,
                                near: false,
                            }],
                            SystemTime::now(),
                        );
                    }
                    return;
                }
            }
        }
        // Try active direct sessions matching `from`.
        let matched = self
            .sessions
            .lock()
            .values()
            .find(|s| s.is_direct() && s.remote_addr == from)
            .cloned();
        if let Some(sess) = matched {
            let bare = if let Some(ref obfs) = sess.obfs {
                obfs.unwrap(pkt).unwrap_or_else(|_| pkt.to_vec())
            } else {
                pkt.to_vec()
            };
            if let Ok(events) = sess.link.decode(&bare) {
                *sess.last_rx.lock() = Instant::now();
                self.handle_link_events(sess.peer_id, &sess, events).await;
                return;
            }
        }
        // Check pending outbound initiator dials waiting for responder reply.
        let completed_dial = {
            let mut pd = self.pending_dials.lock();
            let mut found: Option<(NodeId, [u8; 32], SocketAddr, crate::crypto::TsubasaSession)> = None;
            for (&pid, (init, psk, addr)) in pd.iter() {
                if *addr != from {
                    continue;
                }
                let obfs = Obfuscator::new(psk, ObfsMode::Plain);
                let bare = obfs.unwrap(pkt).unwrap_or_else(|_| pkt.to_vec());
                if let Ok(ts_sess) = init.finish(&bare) {
                    found = Some((pid, *psk, from, ts_sess));
                    break;
                }
            }
            if let Some((pid, _, _, _)) = &found {
                pd.remove(pid);
            }
            found
        };
        if let Some((peer_id, psk, remote_addr, ts_sess)) = completed_dial {
            if let Ok(link) = TsubasaLink::new(
                ts_sess,
                DropWindow::default(),
                MESH_DEFAULT_MAX_WIRE,
                SizingPolicy::Auto,
            ) {
                let link = Arc::new(link);
                link.set_between_nodes();
                let now_inst = Instant::now();
                let sess = Arc::new(PeerSession {
                    peer_id,
                    mine: true,
                    remote_addr,
                    via_relay: None,
                    link,
                    obfs: Some(Arc::new(Obfuscator::new(&psk, ObfsMode::Plain))),
                    last_rx: Mutex::new(now_inst),
                    last_tx: Mutex::new(now_inst),
                    last_knock: Mutex::new(now_inst),
                    peer_half: Mutex::new(None),
                });
                self.install_session(peer_id, sess).await;
                return;
            }
        }
        // Try responder handshake against all known active/revoked peers' pairwise PSKs.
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
            if bare.len() >= 4 && bare[0..4] == [0, 0, 0, 0] {
                self.process_inner_mesh_packet(peer_id, None, from, false, &bare)
                    .await;
                return;
            }
        }
    }

    fn meet_addresses(&self, peer_id: NodeId) -> Vec<SocketAddr> {
        let mut addrs = Vec::new();
        let node = self.map.lock().node(peer_id);
        for a in node.cert.at {
            if !addrs.contains(&a) {
                addrs.push(a);
            }
        }
        for p in node.said.at {
            if !addrs.contains(&p.addr) {
                addrs.push(p.addr);
            }
        }
        if let Some(wb) = self.whereabouts.lock().get(&peer_id) {
            for p in &wb.at {
                if !addrs.contains(&p.addr) {
                    addrs.push(p.addr);
                }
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
        let ip = probe.local_addr().ok()?.ip();
        if ip.is_unspecified() || ip.is_loopback() {
            return None;
        }
        Some(Place {
            addr: SocketAddr::new(ip, port),
            seen: false,
            near: true,
        })
    }

    async fn dial_missing_peers(&self) {
        let now = SystemTime::now();
        let targets: Vec<(NodeId, [u8; 32], Vec<SocketAddr>)> = {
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
                    let mut addrs = n.cert.at.clone();
                    for p in &n.said.at {
                        if !addrs.contains(&p.addr) {
                            addrs.push(p.addr);
                        }
                    }
                    if let Some(wb) = self.whereabouts.lock().get(&n.id) {
                        for p in &wb.at {
                            if !addrs.contains(&p.addr) {
                                addrs.push(p.addr);
                            }
                        }
                    }
                    if !addrs.is_empty() {
                        out.push((n.id, psk, addrs));
                    }
                }
            }
            out
        };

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
            if let Some(&first_addr) = addrs.first() {
                self.pending_dials
                    .lock()
                    .insert(peer_id, (init, psk, first_addr));
            }
            for addr in addrs.into_iter().take(4) {
                let _ = self.door.send_to(&wire, addr).await;
            }
        }
    }

    async fn run_dht_step(&self, now: SystemTime) {
        // Activate DHT for missed peers AND active invitations whenever no static-address anchor is online (`relay/find.go`).
        let (need_dht, missing_peers) = {
            let mut m = self.map.lock();
            let sessions = self.sessions.lock();
            let self_id = m.self_id();
            let has_online_anchor = sessions.iter().any(|(&id, s)| {
                !s.is_quiet() && !m.node(id).cert.at.is_empty()
            });
            if has_online_anchor || m.node(self_id).cert.can.intersects(Rights::REVOKED) {
                (false, Vec::new())
            } else {
                let mut miss: Vec<NodeId> = Vec::new();
                for n in m.nodes().into_iter().chain(m.invitations(now)) {
                    if n.id == self_id
                        || n.cert.can.intersects(Rights::REVOKED)
                        || sessions.get(&n.id).is_some_and(|s| !s.is_quiet())
                        || m.shared(n.id).is_none()
                    {
                        continue;
                    }
                    if !miss.contains(&n.id) {
                        miss.push(n.id);
                    }
                    if miss.len() >= 3 {
                        break;
                    }
                }
                (!miss.is_empty(), miss)
            }
        };
        if !need_dht {
            return;
        }
        let dht = self.ensure_dht().await;
        for &peer_id in &missing_peers {
            let spots = self.map.lock().whereabouts_spots(peer_id, now);
            for pub_key in spots {
                if let Ok((val, _seq)) = dht.get(&pub_key).await {
                    if let Ok(wb) = self.map.lock().found_whereabouts(peer_id, &val, now) {
                        self.whereabouts.lock().insert(peer_id, wb);
                        break;
                    }
                }
            }
        }
        let lan_place = self.local_lan_place();
        for &peer_id in &missing_peers {
            let seed_opt = self
                .map
                .lock()
                .leave_whereabouts(peer_id, &[], now)
                .map(|(seed, _)| seed);
            let Some(ed_seed) = seed_opt else {
                continue;
            };
            let _ = dht
                .put(&ed_seed, || {
                    let mut places = Vec::new();
                    if let Some(seen) = dht.seen() {
                        places.push(Place {
                            addr: SocketAddr::V4(seen),
                            seen: true,
                            near: false,
                        });
                    }
                    if let Some(lan) = lan_place {
                        if !places.iter().any(|p| p.addr.ip() == lan.addr.ip()) {
                            places.push(lan);
                        }
                    }
                    if places.is_empty() {
                        return None;
                    }
                    let mut m = self.map.lock();
                    m.set_reached(places.clone(), now);
                    let (_, word) = m.leave_whereabouts(peer_id, &places, now)?;
                    let seq = now
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    Some((seq, word))
                })
                .await;
        }
        let known = dht.known();
        if !known.is_empty() {
            self.dir.keep_table(&known);
        } else {
            *self.dht.lock() = None;
        }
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
            let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write(resp).await;
            stream.close_write();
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshInvitationView {
    pub id: String,
    pub rights: String,
    pub is_guest: bool,
    pub expires_unix: u64,
    pub grants: Vec<String>,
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
    pub find_enabled: bool,
    pub active_exit: String,
    pub handed_on_bytes: u64,
    pub map_sent: u64,
    pub nodes: Vec<MeshPeerView>,
    pub invitations: Vec<MeshInvitationView>,
    pub shared: Vec<MeshSharedNetworkView>,
}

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
        let find = self.find_enabled.load(Ordering::Acquire);
        if is_share_line(line) {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let rand_suffix: u16 = rand::random();
            let id = format!("{ts:08x}{rand_suffix:04x}");
            let sdir = MeshDir::new(self.shared_root().join(&id));
            sdir.join(line, name)?;
            let runtime = MeshRuntime::start(sdir, self.rt.clone(), self.runs_label.clone(), find)?;
            self.shared.lock().insert(id, runtime);
        } else {
            let dir = self.owner_dir();
            dir.join(line, name)?;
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
            let (state, net, digest, self_id, self_name, self_ip, nodes, invitations) =
                build_runtime_views(&o, None, now);
            view.state = state;
            view.network = net;
            view.digest = digest;
            view.self_id = self_id;
            view.self_name = self_name;
            view.self_inside_ip = self_ip;
            view.handed_on_bytes = o.handed_on_bytes();
            view.map_sent = o.map_datagrams_sent();
            view.nodes = nodes;
            view.invitations = invitations;
        }

        let mut shared_views = Vec::new();
        for (sid, srt) in self.shared.lock().iter() {
            let (state, _, _, _, self_name, _, nodes, _) =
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
    Vec<MeshPeerView>,
    Vec<MeshInvitationView>,
) {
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
        nodes,
        invitations,
    )
}
