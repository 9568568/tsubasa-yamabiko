// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::crypto::{
    packet_path, PathJoin, TsubasaCryptoError, TsubasaInitiator, TsubasaSession, CAP_310, CAP_312,
    CAP_ALONG, CAP_ANY_CUT, CAP_BACK, CAP_CREDIT, CAP_DATAGRAM, CAP_DATAGRAM_PACKET, CAP_ELSEWHERE,
    CAP_PQ, CAP_PROBED, CAP_STREAM, CAP_TWO_KEYS, CAP_WAITS,
};
use crate::link::{pq_wait, LinkEvent, TsubasaLink, PQ_TIMEOUT};
use crate::mimic::{
    LookFlowLimiter, MimicClientHandshake, MimicDataShaper, MimicError, SitePool, WireShaper,
    DATA_OVERHEAD_CLIENT, DEFAULT_SHAPE, EARLY_OVERHEAD, SITE_TRIES,
};
use crate::transport::{
    resolve_endpoint_cached, HostIpCache, RingLogger, ServerEndpoint, TsubasaEngineError,
};
use parking_lot::Mutex;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

/// `CapBack` QUIC browser-lifecycle timing constants (`relay/rest.go`).
pub const CAP_BACK_FLOW_SAYS: Duration = Duration::from_secs(27);
pub const CAP_BACK_FLOW_OVER: Duration = Duration::from_secs(29);
pub const CAP_BACK_KEPT_FOR: Duration = Duration::from_secs(24 * 3600);
pub const LOOK_DEFAULT_HOP_S: f64 = 15.0 * 60.0;

/// 4-port 1-RTT PQ racing constants (`relay/askports.go`, `relay/relay.go`).
pub const ASKS_FROM: usize = 4;
pub const ASKS_MOST: usize = 8;
pub const ASK_GAP: Duration = Duration::from_millis(4);
pub const HANDSHAKE_RETRY: Duration = Duration::from_millis(250);

/// Returns true when an I/O error is OS `EMSGSIZE` / `WSAEMSGSIZE` (PMTU DF violation).
#[inline]
pub fn is_emsgsize(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(40 | 90 | 10040))
}

#[cfg(windows)]
mod plat_sock {
    use std::os::windows::io::AsRawSocket;

    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_DONTFRAGMENT: i32 = 14;
    const IP_MTU_DISCOVER: i32 = 71;
    const IP_MTU: i32 = 73;
    const IPV6_DONTFRAG: i32 = 14;
    const IPV6_MTU_DISCOVER: i32 = 71;
    const IPV6_MTU: i32 = 72;
    const IP_PMTUDISC_PROBE: i32 = 3;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32) -> i32;
    }

    pub fn set_df<S: AsRawSocket>(sock: &S, is_v6: bool) {
        let raw = sock.as_raw_socket() as usize;
        let probe: i32 = IP_PMTUDISC_PROBE;
        let one: i32 = 1;
        unsafe {
            if is_v6 {
                if setsockopt(raw, IPPROTO_IPV6, IPV6_MTU_DISCOVER, (&probe as *const i32).cast(), 4) != 0 {
                    let _ = setsockopt(raw, IPPROTO_IPV6, IPV6_DONTFRAG, (&one as *const i32).cast(), 4);
                }
            } else if setsockopt(raw, IPPROTO_IP, IP_MTU_DISCOVER, (&probe as *const i32).cast(), 4) != 0 {
                let _ = setsockopt(raw, IPPROTO_IP, IP_DONTFRAGMENT, (&one as *const i32).cast(), 4);
            }
        }
    }

    pub fn route_mtu<S: AsRawSocket>(sock: &S, is_v6: bool) -> Option<usize> {
        let raw = sock.as_raw_socket() as usize;
        let mut mtu: i32 = 0;
        let mut len: i32 = 4;
        let rc = unsafe {
            if is_v6 {
                getsockopt(raw, IPPROTO_IPV6, IPV6_MTU, (&mut mtu as *mut i32).cast(), &mut len)
            } else {
                getsockopt(raw, IPPROTO_IP, IP_MTU, (&mut mtu as *mut i32).cast(), &mut len)
            }
        };
        if rc == 0 && (576..=65535).contains(&mtu) {
            Some(mtu as usize)
        } else {
            None
        }
    }

    pub fn set_buffers<S: AsRawSocket>(sock: &S) {
        let raw = sock.as_raw_socket() as usize;
        for &sz in &[4 * 1024 * 1024i32, 2 * 1024 * 1024i32] {
            let r = unsafe { setsockopt(raw, SOL_SOCKET, SO_RCVBUF, (&sz as *const i32).cast(), 4) };
            let s = unsafe { setsockopt(raw, SOL_SOCKET, SO_SNDBUF, (&sz as *const i32).cast(), 4) };
            if r == 0 && s == 0 {
                break;
            }
        }
    }
}

#[cfg(unix)]
mod plat_sock {
    use std::os::fd::AsRawFd;

    pub fn set_df<S: AsRawFd>(sock: &S, is_v6: bool) {
        let fd = sock.as_raw_fd();
        #[cfg(target_os = "linux")]
        unsafe {
            let probe: libc::c_int = libc::IP_PMTUDISC_PROBE;
            let do_df: libc::c_int = libc::IP_PMTUDISC_DO;
            if is_v6 {
                if libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    (&probe as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) != 0
                {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_MTU_DISCOVER,
                        (&do_df as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            } else if libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                (&probe as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) != 0
            {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    (&do_df as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        unsafe {
            let one: libc::c_int = 1;
            if is_v6 {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_DONTFRAG,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_DONTFRAG,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }

    pub fn route_mtu<S: AsRawFd>(sock: &S, is_v6: bool) -> Option<usize> {
        #[cfg(target_os = "linux")]
        {
            let fd = sock.as_raw_fd();
            let mut mtu: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe {
                if is_v6 {
                    libc::getsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_MTU,
                        (&mut mtu as *mut libc::c_int).cast(),
                        &mut len,
                    )
                } else {
                    libc::getsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_MTU,
                        (&mut mtu as *mut libc::c_int).cast(),
                        &mut len,
                    )
                }
            };
            if rc == 0 && (576..=65535).contains(&mtu) {
                return Some(mtu as usize);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (sock, is_v6);
        }
        None
    }

    pub fn set_buffers<S: AsRawFd>(sock: &S) {
        let fd = sock.as_raw_fd();
        for &sz in &[4 * 1024 * 1024 as libc::c_int, 2 * 1024 * 1024 as libc::c_int] {
            let r = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&sz as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            let s = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&sz as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if r == 0 && s == 0 {
                break;
            }
        }
    }
}

/// Sets IP "Don't Fragment" (`IP_DONTFRAG` / `IP_PMTUDISC_PROBE`) on a UDP socket (`relay/uncut_*.go`).
pub fn set_udp_df(sock: &UdpSocket, is_v6: bool) {
    plat_sock::set_df(sock, is_v6);
}

/// Queries OS route MTU for a connected UDP socket (`relay/mtu_*.go`), returning `None` if unsupported.
pub fn route_mtu(sock: &UdpSocket, is_v6: bool) -> Option<usize> {
    plat_sock::route_mtu(sock, is_v6)
}

/// Best-effort `SO_RCVBUF`/`SO_SNDBUF` sizing (4 MiB fallback 2 MiB, matching `relay/listen_*.go`).
pub fn set_udp_buffers(sock: &UdpSocket) {
    plat_sock::set_buffers(sock);
}

fn try_send_udp(sock: &UdpSocket, data: &[u8]) -> bool {
    for _ in 0..4 {
        match sock.try_send(data) {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
            Err(e) if is_emsgsize(&e) => continue,
            Err(_) => return false,
        }
    }
    true
}

async fn send_udp_async(sock: &UdpSocket, data: &[u8]) -> bool {
    for _ in 0..4 {
        match sock.send(data).await {
            Ok(_) => return true,
            Err(e) if is_emsgsize(&e) => continue,
            Err(_) => return false,
        }
    }
    true
}

#[inline]
fn v313_udp_caps(
    enable_pq: bool,
    allow_cap312: bool,
    allow_cap_back: bool,
    allow_cap_along: bool,
) -> u64 {
    let mut caps = (if enable_pq { CAP_PQ } else { 0 })
        | CAP_STREAM
        | CAP_DATAGRAM
        | CAP_310
        | (if allow_cap312 { CAP_312 } else { 0 })
        | (if allow_cap_back { CAP_BACK } else { 0 })
        | CAP_TWO_KEYS
        | CAP_WAITS
        | CAP_DATAGRAM_PACKET
        | CAP_ANY_CUT
        | CAP_PROBED
        | CAP_ELSEWHERE
        | CAP_CREDIT;
    if allow_cap_along {
        caps |= CAP_ALONG;
    }
    caps
}

#[inline]
fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| (d.as_nanos() as u64).max(1))
}

struct PendingBackHello {
    hs: MimicClientHandshake,
    data_shaper: MimicDataShaper,
    site_name: String,
    held: Vec<Vec<u8>>,
    tries: usize,
}

struct Slot {
    sock: Mutex<Option<Arc<UdpSocket>>>,
    remote_ip: IpAddr,
    port: AtomicU16,
    shaper: Mutex<Option<Arc<dyn WireShaper>>>,
    site_name: Mutex<String>,
    last_activity_ns: AtomicU64,
    waiting: AtomicBool,
    pending: Mutex<Option<PendingBackHello>>,
    closed: Arc<AtomicBool>,
    stop: Mutex<Arc<tokio::sync::Notify>>,
}

impl Slot {
    fn new(
        sock: Arc<UdpSocket>,
        remote_ip: IpAddr,
        port: u16,
        shaper: Option<Arc<dyn WireShaper>>,
        site_name: String,
    ) -> Self {
        Self {
            sock: Mutex::new(Some(sock)),
            remote_ip,
            port: AtomicU16::new(port),
            shaper: Mutex::new(shaper),
            site_name: Mutex::new(site_name),
            last_activity_ns: AtomicU64::new(unix_now_ns()),
            waiting: AtomicBool::new(false),
            pending: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
            stop: Mutex::new(Arc::new(tokio::sync::Notify::new())),
        }
    }

    #[inline]
    fn current_port(&self) -> u16 {
        self.port.load(Ordering::Acquire)
    }

    #[inline]
    fn touch_now(&self) {
        self.last_activity_ns.store(unix_now_ns(), Ordering::Release);
    }

    fn left(&self) -> Duration {
        let last = self.last_activity_ns.load(Ordering::Acquire);
        if last == 0 {
            return Duration::ZERO;
        }
        let now = unix_now_ns();
        if now < last {
            return Duration::ZERO;
        }
        let silent = Duration::from_nanos(now - last);
        CAP_BACK_FLOW_OVER.saturating_sub(silent)
    }

    #[inline]
    fn is_over(&self) -> bool {
        self.left().is_zero() || self.sock.lock().is_none()
    }

    fn current_sock(&self) -> Option<Arc<UdpSocket>> {
        self.sock.lock().clone()
    }

    fn current_shaper(&self) -> Option<Arc<dyn WireShaper>> {
        self.shaper.lock().clone()
    }

    fn retire_socket(&self) {
        self.last_activity_ns.store(0, Ordering::Release);
        self.waiting.store(false, Ordering::Release);
        *self.pending.lock() = None;
        *self.sock.lock() = None;
        self.stop.lock().notify_waiters();
    }
}

struct MultiPathState {
    slots: Vec<Arc<Slot>>,
    draining: Vec<Arc<Slot>>,
    closed: bool,
}

struct RaceSock {
    sock: Arc<UdpSocket>,
    host_idx: usize,
    ip: IpAddr,
    port: u16,
    heard: usize,
}

struct RaceTry {
    host_idx: usize,
    init: TsubasaInitiator,
    sent_at: Instant,
    n: usize,
}

struct PartialState {
    try_idx: usize,
    host_idx: usize,
    rtt: Duration,
    due: Instant,
    began: Instant,
}

/// Socket & endpoint metadata from path-0 handshake, passed to `start_multipath`
/// after the session is moved into `TsubasaLink` and upgraded.
pub struct Path0Socket {
    pub sock: Arc<UdpSocket>,
    pub first_port: u16,
    pub base_ip: IpAddr,
    pub base_port: u16,
    pub hs_rtt: Duration,
    /// Promoted runner-up sockets from 4-port 1-RTT PQ racing (`relay/askports.go:keep`).
    pub extra_socks: Vec<(Arc<UdpSocket>, IpAddr, u16)>,
    /// OS route MTU reported for path-0 connected socket, if available.
    pub route_mtu: Option<usize>,
    /// Whether `CAP_ALONG` was announced on this handshake.
    pub allow_cap_along: bool,
    /// Whether legacy duplicate-X25519 `one_key` mode was used for look handshakes.
    pub one_key: bool,
    /// Canonical `SocketAddr` key (`ip:port`) of the configured server for 16-site HMAC ordering.
    pub server_key: String,
    /// Effective SNI sent in path-0 look handshake (from user `look_name` or 16-site pool).
    pub used_site: String,
    /// Rotation index (`nth`) used for path-0 look handshake.
    pub nth: usize,
    /// True if a spare/alternate port answered in place of the primary port during blocked-SNI rotation.
    pub moved_to_spare: bool,
}

/// Multi-path async UDP wire with zero-drop make-before-break background port hopping,
/// polymorphic `WireShaper` (`Obfuscator` / `ShortObfuscator` / `MimicDataShaper` / `.short()`),
/// `also=` extra remote addresses, `CapBack` 29s idle flow retirement + 0-RTT `0xd0` early-data
/// resume, 1-RTT PQ `InPieces` 4-port racing, synchronous path-0 `CapPQ` fallback upgrade,
/// and `-look quic` Chrome 159 1-RTT hybrid handshakes with `CapElsewhere` 16-site rotation.
pub struct UDPMultiPath {
    base_ip: IpAddr,
    base_port: u16,
    server_ports: Vec<u16>,
    server_key: String,
    hop_range: Option<(u16, u16)>,
    shaper: Option<Arc<dyn WireShaper>>,
    look_quic: bool,
    look_name: String,
    sites: Arc<SitePool>,
    flow_limiter: Arc<LookFlowLimiter>,
    peer_elsewhere: bool,
    nth: usize,
    renew_cursor: AtomicUsize,
    cap_312: bool,
    cap_back: bool,
    allow_cap_along: bool,
    one_key: bool,
    psk: Vec<u8>,
    session_id: u32,
    hs_rtt: Duration,
    rt: tokio::runtime::Handle,
    on_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    on_session_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    state: Arc<Mutex<MultiPathState>>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl UDPMultiPath {
    const LOOK_RESEND: Duration = Duration::from_millis(300);

    pub async fn resolve_endpoint(ep: &ServerEndpoint) -> Result<SocketAddr, TsubasaEngineError> {
        Self::resolve_endpoint_with_ips(ep, &[]).await
    }

    pub async fn resolve_endpoint_with_ips(
        ep: &ServerEndpoint,
        pre_resolved: &[IpAddr],
    ) -> Result<SocketAddr, TsubasaEngineError> {
        resolve_endpoint_cached(ep, pre_resolved).await
    }

    async fn bind_connected(
        remote: SocketAddr,
        set_df_now: bool,
    ) -> Result<Arc<UdpSocket>, TsubasaEngineError> {
        let bind_addr = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| TsubasaEngineError::SocketFailed(format!("UDP bind: {e}")))?;
        set_udp_buffers(&sock);
        if set_df_now {
            set_udp_df(&sock, remote.is_ipv6());
        }
        sock.connect(remote)
            .await
            .map_err(|e| TsubasaEngineError::SocketFailed(format!("UDP connect: {e}")))?;
        Ok(Arc::new(sock))
    }

    /// Resolves `endpoint`, opens path-0 UDP socket, and completes either the `-look quic`
    /// Chrome 159 1-RTT hybrid handshake or the standard X25519+PSK handshake.
    /// Kept backwards-compatible for `yamabiko-daemon` node probing (`Probe()`).
    #[allow(clippy::too_many_arguments)]
    pub async fn dial_path0(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        enable_pq: bool,
        allow_cap312: bool,
        allow_cap_back: bool,
        look_quic: bool,
        look_name: &str,
        timeout_s: f64,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Path0Socket), TsubasaEngineError> {
        Self::dial_path0_v313(
            endpoint,
            psk,
            shaper,
            hop_range,
            enable_pq,
            allow_cap312,
            allow_cap_back,
            false,
            true,
            1,
            &[],
            false,
            look_quic,
            look_name,
            timeout_s,
            cancel_check,
        )
        .await
    }

    /// Full `v313.33` UDP path-0 dialer supporting `CapTwoKeys` (`one_key`), `CapAlong`,
    /// `CapWaits`, `CapDatagramPacket`, `CapAnyCut`, `CapProbed`, `CapElsewhere` (16-site SNI pool
    /// + spare-port blocked-SNI rotation), IP DF + route MTU, and 4-port 1-RTT PQ `InPieces` racing.
    #[allow(clippy::too_many_arguments)]
    pub async fn dial_path0_v313(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        enable_pq: bool,
        allow_cap312: bool,
        allow_cap_back: bool,
        allow_cap_along: bool,
        one_key: bool,
        max_paths: usize,
        also_addrs: &[SocketAddr],
        race_pieces: bool,
        look_quic: bool,
        look_name: &str,
        timeout_s: f64,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Path0Socket), TsubasaEngineError> {
        Self::dial_path0_v313_with_sites(
            endpoint,
            psk,
            shaper,
            hop_range,
            enable_pq,
            allow_cap312,
            allow_cap_back,
            allow_cap_along,
            one_key,
            max_paths,
            also_addrs,
            race_pieces,
            look_quic,
            look_name,
            Arc::new(SitePool::new()),
            false,
            timeout_s,
            cancel_check,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn dial_path0_v313_with_sites(
        endpoint: &ServerEndpoint,
        psk: &[u8],
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        enable_pq: bool,
        allow_cap312: bool,
        allow_cap_back: bool,
        allow_cap_along: bool,
        one_key: bool,
        max_paths: usize,
        also_addrs: &[SocketAddr],
        race_pieces: bool,
        look_quic: bool,
        look_name: &str,
        sites: Arc<SitePool>,
        doubting: bool,
        timeout_s: f64,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Path0Socket), TsubasaEngineError> {
        Self::dial_path0_v314_with_sites(
            endpoint,
            &[],
            &[],
            psk,
            shaper,
            hop_range,
            enable_pq,
            allow_cap312,
            allow_cap_back,
            allow_cap_along,
            one_key,
            max_paths,
            also_addrs,
            race_pieces,
            look_quic,
            look_name,
            sites,
            doubting,
            timeout_s,
            cancel_check,
        )
        .await
    }

    /// Full `v314.03` UDP path-0 dialer supporting pre-resolved server IPs (zero TUN DNS deadlock),
    /// cached-IP reconnect fallback, explicit multi-port `server_ports` (`ports=443,8443`),
    /// port-aware `SiteChooser` (`at_port` + `odd` guard band), and 4-port 1-RTT PQ racing.
    #[allow(clippy::too_many_arguments)]
    pub async fn dial_path0_v314_with_sites(
        endpoint: &ServerEndpoint,
        pre_resolved_ips: &[IpAddr],
        server_ports: &[u16],
        psk: &[u8],
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        enable_pq: bool,
        allow_cap312: bool,
        allow_cap_back: bool,
        allow_cap_along: bool,
        one_key: bool,
        max_paths: usize,
        also_addrs: &[SocketAddr],
        race_pieces: bool,
        look_quic: bool,
        look_name: &str,
        sites: Arc<SitePool>,
        doubting: bool,
        timeout_s: f64,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Path0Socket), TsubasaEngineError> {
        let resolved = Self::resolve_endpoint_with_ips(endpoint, pre_resolved_ips).await?;
        let base_ip = resolved.ip();
        let base_port = server_ports.first().copied().unwrap_or(resolved.port());
        let server_key = SocketAddr::new(base_ip, resolved.port()).to_string();
        let within = Duration::from_secs_f64(timeout_s.max(1.0));
        let eff_hop = if server_ports.is_empty() {
            hop_range
        } else {
            None
        };

        if look_quic {
            let unanswered = sites.unanswered_for(&server_key);
            // `v313.91` + `v314.03`: when `server_ports` lists multiple UDP ports, race ALL of
            // them concurrently (`relay/relay.go:dialServer` `goesTo`) so a closed port holds nothing up.
            if server_ports.len() > 1 {
                let mut race_targets: Vec<(u16, String, usize, Arc<UdpSocket>)> =
                    Vec::with_capacity(server_ports.len());
                for (i, &port) in server_ports.iter().enumerate() {
                    let list = sites.names_for_port(
                        "quic",
                        look_name,
                        port,
                        psk,
                        &server_key,
                        unanswered + i,
                    );
                    let site = list[(unanswered + i) % list.len()].clone();
                    if let Ok(sock) =
                        Self::bind_connected(SocketAddr::new(base_ip, port), !base_ip.is_ipv6())
                            .await
                    {
                        sites.note_hello_sent(SocketAddr::new(base_ip, port), &site);
                        race_targets.push((port, site, unanswered + i, sock));
                    }
                }
                if race_targets.is_empty() {
                    return Err(TsubasaEngineError::SocketFailed(
                        "UDP bind: unable to open any server_ports socket".into(),
                    ));
                }
                let (tx, mut rx) = tokio::sync::mpsc::channel(race_targets.len());
                let mut handles = Vec::with_capacity(race_targets.len());
                for (idx, (port, site, nth_i, sock)) in race_targets.into_iter().enumerate() {
                    let psk_c = psk.to_vec();
                    let cancel_c = Arc::clone(&cancel_check);
                    let tx_c = tx.clone();
                    handles.push(tokio::spawn(async move {
                        let res = Self::perform_look_quic_handshake(
                            &sock,
                            &psk_c,
                            &site,
                            None,
                            allow_cap312,
                            allow_cap_back,
                            allow_cap_along,
                            one_key,
                            within,
                            &cancel_c,
                        )
                        .await;
                        let _ = tx_c.send((idx > 0, port, site, nth_i, sock, res)).await;
                    }));
                }
                drop(tx);

                let mut last_err = TsubasaEngineError::HandshakeTimeout;
                let mut winner = None;
                while let Some(item) = rx.recv().await {
                    match item.5 {
                        Ok((sess, rtt)) => {
                            winner = Some((item.0, item.1, item.2, item.3, item.4, sess, rtt));
                            break;
                        }
                        Err(e) => last_err = e,
                    }
                }
                for h in handles {
                    h.abort();
                }
                let Some((moved_to_spare, used_port, used_site, used_nth, used_sock, session, hs_rtt)) = winner else {
                    sites.note_unanswered(&server_key);
                    return Err(last_err);
                };
                if base_ip.is_ipv6() {
                    set_udp_df(&used_sock, true);
                }
                HostIpCache::shared()
                    .remember_addr(&endpoint.host, SocketAddr::new(base_ip, used_port));
                sites.note_hello_answered(SocketAddr::new(base_ip, used_port), &used_site);
                sites.note_answered_port(&server_key, used_port);
                sites.reset_unanswered(&server_key);
                let r_mtu = route_mtu(&used_sock, base_ip.is_ipv6());
                return Ok((
                    session,
                    Path0Socket {
                        sock: used_sock,
                        first_port: used_port,
                        base_ip,
                        base_port,
                        hs_rtt: hs_rtt.max(Duration::from_millis(1)),
                        extra_socks: Vec::new(),
                        route_mtu: r_mtu,
                        allow_cap_along,
                        one_key,
                        server_key,
                        used_site,
                        nth: used_nth,
                        moved_to_spare,
                    },
                ));
            }

            let first_port = Self::pick_initial_port(base_port, eff_hop);
            let primary_list = sites.names_for_port(
                "quic",
                look_name,
                first_port,
                psk,
                &server_key,
                unanswered,
            );
            let primary_site = primary_list[unanswered % primary_list.len()].clone();
            let alt_port = if server_ports.is_empty() && (doubting || unanswered >= SITE_TRIES) {
                sites.next_alt_port(&server_key, first_port)
            } else {
                None
            };

            // When doubting a possibly cut-off SNI and the server announced spare ports
            // (`CAP_ELSEWHERE`), race primary port + spare port with a different SNI (`relay/relay.go:dialServer`).
            if let Some(spare_port) = alt_port {
                let alt_list = sites.names_for_port(
                    "quic",
                    look_name,
                    spare_port,
                    psk,
                    &server_key,
                    unanswered + 1,
                );
                let alt_site = alt_list[(unanswered + 1) % alt_list.len()].clone();
                let sock0 =
                    Self::bind_connected(SocketAddr::new(base_ip, first_port), !base_ip.is_ipv6())
                        .await?;
                let sock1 =
                    Self::bind_connected(SocketAddr::new(base_ip, spare_port), !base_ip.is_ipv6())
                        .await?;
                let to0 = SocketAddr::new(base_ip, first_port);
                let to1 = SocketAddr::new(base_ip, spare_port);
                sites.note_hello_sent(to0, &primary_site);
                sites.note_hello_sent(to1, &alt_site);

                let (tx, mut rx) = tokio::sync::mpsc::channel(2);
                let psk0 = psk.to_vec();
                let psk1 = psk.to_vec();
                let s0_name = primary_site.clone();
                let s1_name = alt_site.clone();
                let sock0_c = Arc::clone(&sock0);
                let sock1_c = Arc::clone(&sock1);
                let cancel0 = Arc::clone(&cancel_check);
                let cancel1 = Arc::clone(&cancel_check);
                let tx0 = tx.clone();
                let tx1 = tx;

                let h0 = tokio::spawn(async move {
                    let res = Self::perform_look_quic_handshake(
                        &sock0_c,
                        &psk0,
                        &s0_name,
                        None,
                        allow_cap312,
                        allow_cap_back,
                        allow_cap_along,
                        one_key,
                        within,
                        &cancel0,
                    )
                    .await;
                    let _ = tx0.send((false, first_port, s0_name, unanswered, sock0_c, res)).await;
                });
                let h1 = tokio::spawn(async move {
                    let res = Self::perform_look_quic_handshake(
                        &sock1_c,
                        &psk1,
                        &s1_name,
                        None,
                        allow_cap312,
                        allow_cap_back,
                        allow_cap_along,
                        one_key,
                        within,
                        &cancel1,
                    )
                    .await;
                    let _ = tx1.send((true, spare_port, s1_name, unanswered + 1, sock1_c, res)).await;
                });

                let mut last_err = TsubasaEngineError::HandshakeTimeout;
                let mut winner = None;
                for _ in 0..2 {
                    let Some(item) = rx.recv().await else {
                        break;
                    };
                    match item.5 {
                        Ok((sess, rtt)) => {
                            winner = Some((item.0, item.1, item.2, item.3, item.4, sess, rtt));
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                        }
                    }
                }
                h0.abort();
                h1.abort();

                let Some((moved_to_spare, used_port, used_site, used_nth, used_sock, session, hs_rtt)) = winner else {
                    sites.note_unanswered(&server_key);
                    return Err(last_err);
                };
                if base_ip.is_ipv6() {
                    set_udp_df(&used_sock, true);
                }
                HostIpCache::shared()
                    .remember_addr(&endpoint.host, SocketAddr::new(base_ip, used_port));
                sites.note_hello_answered(SocketAddr::new(base_ip, used_port), &used_site);
                sites.note_answered_port(&server_key, used_port);
                sites.reset_unanswered(&server_key);
                if !session.spare_ports().is_empty() {
                    sites.learn_ports(&server_key, &[base_port], session.spare_ports());
                }
                let r_mtu = route_mtu(&used_sock, base_ip.is_ipv6());
                return Ok((
                    session,
                    Path0Socket {
                        sock: used_sock,
                        first_port: used_port,
                        base_ip,
                        base_port,
                        hs_rtt: hs_rtt.max(Duration::from_millis(1)),
                        extra_socks: Vec::new(),
                        route_mtu: r_mtu,
                        allow_cap_along,
                        one_key,
                        server_key,
                        used_site,
                        nth: used_nth,
                        moved_to_spare,
                    },
                ));
            }

            // Set IPv4 DF immediately; defer IPv6 DF until after the 1250B look handshake.
            let first_sock =
                Self::bind_connected(SocketAddr::new(base_ip, first_port), !base_ip.is_ipv6())
                    .await?;
            sites.note_hello_sent(SocketAddr::new(base_ip, first_port), &primary_site);
            let (session, hs_rtt) = match Self::perform_look_quic_handshake(
                &first_sock,
                psk,
                &primary_site,
                None,
                allow_cap312,
                allow_cap_back,
                allow_cap_along,
                one_key,
                within,
                &cancel_check,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    sites.note_unanswered(&server_key);
                    return Err(e);
                }
            };
            if base_ip.is_ipv6() {
                set_udp_df(&first_sock, true);
            }
            HostIpCache::shared()
                .remember_addr(&endpoint.host, SocketAddr::new(base_ip, first_port));
            sites.note_hello_answered(SocketAddr::new(base_ip, first_port), &primary_site);
            sites.note_answered_port(&server_key, first_port);
            sites.reset_unanswered(&server_key);
            if server_ports.is_empty() && !session.spare_ports().is_empty() {
                sites.learn_ports(&server_key, &[base_port], session.spare_ports());
            }
            let r_mtu = route_mtu(&first_sock, base_ip.is_ipv6());
            return Ok((
                session,
                Path0Socket {
                    sock: first_sock,
                    first_port,
                    base_ip,
                    base_port,
                    hs_rtt: hs_rtt.max(Duration::from_millis(1)),
                    extra_socks: Vec::new(),
                    route_mtu: r_mtu,
                    allow_cap_along,
                    one_key,
                    server_key,
                    used_site: primary_site,
                    nth: unanswered,
                    moved_to_spare: false,
                },
            ));
        }

        if race_pieces && enable_pq && allow_cap312 {
            let res = Self::perform_pieces_racing_handshake(
                base_ip,
                base_port,
                server_ports,
                also_addrs,
                psk,
                shaper.as_deref(),
                eff_hop,
                allow_cap_along,
                one_key,
                max_paths.clamp(1, 8),
                within,
                &cancel_check,
            )
            .await?;
            HostIpCache::shared()
                .remember_addr(&endpoint.host, SocketAddr::new(res.1.base_ip, res.1.first_port));
            return Ok(res);
        }

        let first_port = Self::pick_initial_port(base_port, eff_hop);
        let first_sock = Self::bind_connected(SocketAddr::new(base_ip, first_port), true).await?;
        let (session, hs_rtt) = Self::perform_plain_handshake(
            &first_sock,
            psk,
            shaper.as_deref(),
            enable_pq,
            allow_cap312,
            allow_cap_along,
            within,
            &cancel_check,
        )
        .await?;
        HostIpCache::shared()
            .remember_addr(&endpoint.host, SocketAddr::new(base_ip, first_port));
        let r_mtu = route_mtu(&first_sock, base_ip.is_ipv6());

        Ok((
            session,
            Path0Socket {
                sock: first_sock,
                first_port,
                base_ip,
                base_port,
                hs_rtt: hs_rtt.max(Duration::from_millis(1)),
                extra_socks: Vec::new(),
                route_mtu: r_mtu,
                allow_cap_along,
                one_key,
                server_key,
                used_site: String::new(),
                nth: 0,
                moved_to_spare: false,
            },
        ))
    }

    /// 1-RTT PQ `InPieces` handshake with 4-port racing (`asksFrom=4`, `asksMost=8`,
    /// `askGap=4ms`, runner-up promotion to paths `1..N-1`, and seamless 2-RTT fallback
    /// against `<=312.25` responders).
    #[allow(clippy::too_many_arguments)]
    async fn perform_pieces_racing_handshake(
        base_ip: IpAddr,
        base_port: u16,
        server_ports: &[u16],
        also_addrs: &[SocketAddr],
        psk: &[u8],
        shaper: Option<&dyn WireShaper>,
        hop_range: Option<(u16, u16)>,
        allow_cap_along: bool,
        one_key: bool,
        max_paths: usize,
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Path0Socket), TsubasaEngineError> {
        struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                for h in &self.0 {
                    h.abort();
                }
            }
        }

        // Gather unique destination hosts (primary / `server_ports` first, followed by distinct `also=` endpoints).
        let mut hosts: Vec<(IpAddr, u16)> = if server_ports.is_empty() {
            vec![(base_ip, base_port)]
        } else {
            server_ports.iter().map(|&p| (base_ip, p)).collect()
        };
        for a in also_addrs {
            if !hosts.iter().any(|(ip, p)| *ip == a.ip() && *p == a.port()) {
                hosts.push((a.ip(), a.port()));
            }
        }
        let target_total = (ASKS_FROM * hosts.len()).min(ASKS_MOST);
        let mut race_socks: Vec<RaceSock> = Vec::with_capacity(target_total);
        for k in 0..target_total {
            let host_idx = k % hosts.len();
            let (ip, hport) = hosts[host_idx];
            let port = if server_ports.is_empty() && host_idx == 0 {
                if k == 0 {
                    Self::pick_initial_port(hport, hop_range)
                } else {
                    Self::pick_port(hport, hop_range, None)
                }
            } else {
                hport
            };
            if let Ok(sock) = Self::bind_connected(SocketAddr::new(ip, port), true).await {
                race_socks.push(RaceSock {
                    sock,
                    host_idx,
                    ip,
                    port,
                    heard: 0,
                });
            }
        }
        if race_socks.is_empty() {
            return Err(TsubasaEngineError::SocketFailed(
                "UDP bind: unable to open handshake socket".into(),
            ));
        }

        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(256);
        let mut handles = Vec::with_capacity(race_socks.len());
        for (idx, rs) in race_socks.iter().enumerate() {
            let s = Arc::clone(&rs.sock);
            let tx = rx_tx.clone();
            handles.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match s.recv(&mut buf).await {
                        Ok(n) if n > 0 => {
                            if tx.send((idx, buf[..n].to_vec())).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => continue,
                        Err(e) if is_emsgsize(&e) => continue,
                        Err(_) => break,
                    }
                }
            }));
        }
        drop(rx_tx);
        let _guard = AbortOnDrop(handles);

        let caps = v313_udp_caps(true, true, false, allow_cap_along);
        let deadline = Instant::now() + within;
        let mut retry_delay = HANDSHAKE_RETRY;
        let mut tries: Vec<RaceTry> = Vec::new();
        let mut part: Option<PartialState> = None;
        let mut any_heard = false;

        let launch_round = |tries: &mut Vec<RaceTry>,
                            race_socks: &[RaceSock],
                            any_heard: bool|
         -> Result<Vec<(usize, Vec<Vec<u8>>, Duration)>, TsubasaEngineError> {
            let mut host_try: Vec<Option<usize>> = vec![None; hosts.len()];
            let now = Instant::now();
            for h_idx in 0..hosts.len() {
                if !race_socks.iter().any(|rs| rs.host_idx == h_idx) {
                    continue;
                }
                let mut init = TsubasaInitiator::new(psk, caps)
                    .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
                init.in_pieces();
                let n = init.pieces_count().max(1);
                if tries.len() >= 16 {
                    tries.remove(0);
                }
                let t_idx = tries.len();
                tries.push(RaceTry {
                    host_idx: h_idx,
                    init,
                    sent_at: now,
                    n,
                });
                host_try[h_idx] = Some(t_idx);
            }
            let mut plan = Vec::with_capacity(race_socks.len());
            for (s_idx, rs) in race_socks.iter().enumerate() {
                let Some(t_idx) = host_try[rs.host_idx] else {
                    continue;
                };
                let tr = &mut tries[t_idx];
                let count = if race_socks.len() == 1 {
                    2 * tr.n + rand::thread_rng().gen_range(0..=4usize)
                } else {
                    tr.n
                };
                let mut pkts = Vec::with_capacity(count);
                for _ in 0..count {
                    let hello = tr
                        .init
                        .make_hello()
                        .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
                    let wire = match shaper {
                        Some(s) => s.wrap(&hello),
                        None => hello,
                    };
                    pkts.push(wire);
                }
                let stagger = if s_idx == 0 || any_heard {
                    Duration::ZERO
                } else {
                    Duration::from_micros(
                        rand::thread_rng().gen_range(0..=(ASK_GAP.as_micros() as u64)),
                    )
                };
                plan.push((s_idx, pkts, stagger));
            }
            Ok(plan)
        };

        let mut next_retry = Instant::now();
        let mut pending_sends: Vec<(usize, Vec<Vec<u8>>, Duration)> = Vec::new();

        loop {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(TsubasaEngineError::HandshakeTimeout);
            }

            // Expire stalled partial response after PQ_TIMEOUT.
            if let Some(ref p) = part {
                if now.saturating_duration_since(p.began) > PQ_TIMEOUT {
                    part = None;
                }
            }

            // Send more init pieces when waiting on a partial 1-RTT response (`part.due`).
            if let Some(ref mut p) = part {
                if now >= p.due {
                    let best_sock = race_socks
                        .iter()
                        .enumerate()
                        .filter(|(_, rs)| rs.host_idx == p.host_idx)
                        .max_by_key(|(idx, rs)| (rs.heard, usize::MAX - *idx))
                        .map(|(idx, _)| idx);
                    if let (Some(s_idx), Some(tr)) = (best_sock, tries.get_mut(p.try_idx)) {
                        for _ in 0..tr.n {
                            if let Ok(hello) = tr.init.make_hello() {
                                let wire = match shaper {
                                    Some(s) => s.wrap(&hello),
                                    None => hello,
                                };
                                let _ = send_udp_async(&race_socks[s_idx].sock, &wire).await;
                            }
                        }
                    }
                    p.due = Instant::now() + pq_wait(p.rtt);
                }
            } else if now >= next_retry && pending_sends.is_empty() {
                pending_sends = launch_round(&mut tries, &race_socks, any_heard)?;
                next_retry = Instant::now() + retry_delay;
                retry_delay = (retry_delay * 2).min(Duration::from_secs(2));
            }

            // Emit queued ports one by one, stopping stagger early as soon as any packet arrives.
            if !pending_sends.is_empty() {
                let (s_idx, pkts, stagger) = pending_sends.remove(0);
                if !stagger.is_zero() && !any_heard {
                    let _ = tokio::time::sleep(stagger).await;
                }
                if !any_heard || s_idx == 0 {
                    for pkt in pkts {
                        let _ = send_udp_async(&race_socks[s_idx].sock, &pkt).await;
                    }
                }
                if !pending_sends.is_empty() && !any_heard {
                    // Drain any already-arrived responses before staggering next port.
                    while let Ok((r_idx, raw)) = rx_rx.try_recv() {
                        if let Some((sess, rtt)) = Self::process_race_reply(
                            r_idx,
                            &raw,
                            shaper,
                            &mut race_socks,
                            &mut tries,
                            &mut part,
                            &mut any_heard,
                        )? {
                            return Ok(Self::build_race_result(
                                sess,
                                rtt,
                                r_idx,
                                race_socks,
                                base_port,
                                max_paths,
                                allow_cap_along,
                                one_key,
                            ));
                        }
                    }
                    if any_heard {
                        pending_sends.clear();
                    }
                    continue;
                }
            }

            let mut wake_at = deadline;
            if let Some(ref p) = part {
                wake_at = wake_at.min(p.due);
            } else {
                wake_at = wake_at.min(next_retry);
            }
            let wait = wake_at.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                continue;
            }
            match tokio::time::timeout(wait, rx_rx.recv()).await {
                Ok(Some((r_idx, raw))) => {
                    if let Some((sess, rtt)) = Self::process_race_reply(
                        r_idx,
                        &raw,
                        shaper,
                        &mut race_socks,
                        &mut tries,
                        &mut part,
                        &mut any_heard,
                    )? {
                        return Ok(Self::build_race_result(
                            sess,
                            rtt,
                            r_idx,
                            race_socks,
                            base_port,
                            max_paths,
                            allow_cap_along,
                            one_key,
                        ));
                    }
                    if any_heard {
                        pending_sends.clear();
                    }
                }
                Ok(None) => return Err(TsubasaEngineError::HandshakeTimeout),
                Err(_) => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_race_reply(
        sock_idx: usize,
        raw: &[u8],
        shaper: Option<&dyn WireShaper>,
        race_socks: &mut [RaceSock],
        tries: &mut [RaceTry],
        part: &mut Option<PartialState>,
        any_heard: &mut bool,
    ) -> Result<Option<(TsubasaSession, Duration)>, TsubasaEngineError> {
        let inner = match shaper {
            Some(s) => match s.unwrap(raw) {
                Ok(u) => u,
                Err(_) => return Ok(None),
            },
            None => raw.to_vec(),
        };
        let Some(rs) = race_socks.get_mut(sock_idx) else {
            return Ok(None);
        };
        let host_idx = rs.host_idx;
        let now = Instant::now();
        for t_idx in (0..tries.len()).rev() {
            if tries[t_idx].host_idx != host_idx {
                continue;
            }
            match tries[t_idx].init.finish(&inner) {
                Ok(sess) => {
                    rs.heard = rs.heard.saturating_add(1);
                    *any_heard = true;
                    let rtt = now
                        .saturating_duration_since(tries[t_idx].sent_at)
                        .max(Duration::from_millis(1));
                    return Ok(Some((sess, rtt)));
                }
                Err(TsubasaCryptoError::More) => {
                    rs.heard = rs.heard.saturating_add(1);
                    *any_heard = true;
                    let rtt = now
                        .saturating_duration_since(tries[t_idx].sent_at)
                        .max(Duration::from_millis(1));
                    if part.as_ref().is_none_or(|p| p.try_idx < t_idx) {
                        *part = Some(PartialState {
                            try_idx: t_idx,
                            host_idx,
                            rtt,
                            due: now + pq_wait(rtt),
                            began: now,
                        });
                    }
                    return Ok(None);
                }
                Err(TsubasaCryptoError::UnsupportedVersion {
                    peer_min,
                    peer_max,
                }) => {
                    return Err(TsubasaEngineError::UnsupportedVersion {
                        peer_min,
                        peer_max,
                    });
                }
                Err(_) => {}
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_race_result(
        sess: TsubasaSession,
        hs_rtt: Duration,
        winner_idx: usize,
        mut race_socks: Vec<RaceSock>,
        base_port: u16,
        max_paths: usize,
        allow_cap_along: bool,
        one_key: bool,
    ) -> (TsubasaSession, Path0Socket) {
        let win_host = race_socks[winner_idx].host_idx;
        let winner = race_socks.remove(winner_idx);
        let mut same_host: Vec<RaceSock> = race_socks
            .into_iter()
            .filter(|rs| rs.host_idx == win_host)
            .collect();
        same_host.sort_by(|a, b| b.heard.cmp(&a.heard));
        let keep_extra = max_paths.saturating_sub(1);
        let extra_socks: Vec<(Arc<UdpSocket>, IpAddr, u16)> = same_host
            .into_iter()
            .take(keep_extra)
            .map(|rs| (rs.sock, rs.ip, rs.port))
            .collect();
        let r_mtu = route_mtu(&winner.sock, winner.ip.is_ipv6());
        let server_key = SocketAddr::new(winner.ip, base_port).to_string();
        (
            sess,
            Path0Socket {
                sock: winner.sock,
                first_port: winner.port,
                base_ip: winner.ip,
                base_port,
                hs_rtt,
                extra_socks,
                route_mtu: r_mtu,
                allow_cap_along,
                one_key,
                server_key,
                used_site: String::new(),
                nth: 0,
                moved_to_spare: false,
            },
        )
    }

    async fn perform_plain_handshake(
        sock: &UdpSocket,
        psk: &[u8],
        shaper: Option<&dyn WireShaper>,
        enable_pq: bool,
        allow_cap312: bool,
        allow_cap_along: bool,
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Duration), TsubasaEngineError> {
        let caps = v313_udp_caps(enable_pq, allow_cap312, false, allow_cap_along);
        let deadline = Instant::now() + within;
        let mut buf = vec![0u8; 4096];
        let mut attempts: Vec<(TsubasaInitiator, Instant)> = Vec::new();
        let mut completed: Option<(TsubasaSession, Duration)> = None;

        while Instant::now() < deadline {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            let initiator = TsubasaInitiator::new(psk, caps)
                .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
            let hello = initiator
                .make_hello()
                .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
            let wire = match shaper {
                Some(s) => s.wrap(&hello),
                None => hello,
            };
            let attempt_start = Instant::now();
            attempts.push((initiator, attempt_start));
            let _ = send_udp_async(sock, &wire).await;

            let attempt_end = (attempt_start + Duration::from_millis(500)).min(deadline);
            while Instant::now() < attempt_end {
                let wait = attempt_end.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    break;
                }
                match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        let inner = match shaper {
                            Some(s) => match s.unwrap(&buf[..n]) {
                                Ok(u) => u,
                                Err(_) => continue,
                            },
                            None => buf[..n].to_vec(),
                        };
                        let recv_now = Instant::now();
                        for (init, sent_at) in attempts.iter().rev() {
                            match init.finish(&inner) {
                                Ok(sess) => {
                                    completed = Some((
                                        sess,
                                        recv_now.saturating_duration_since(*sent_at),
                                    ));
                                    break;
                                }
                                Err(TsubasaCryptoError::UnsupportedVersion {
                                    peer_min,
                                    peer_max,
                                }) => {
                                    return Err(TsubasaEngineError::UnsupportedVersion {
                                        peer_min,
                                        peer_max,
                                    });
                                }
                                Err(_) => {}
                            }
                        }
                        if completed.is_some() {
                            break;
                        }
                    }
                    Ok(Err(e)) if is_emsgsize(&e) => continue,
                    _ => break,
                }
            }
            if completed.is_some() {
                break;
            }
        }

        completed.ok_or(TsubasaEngineError::HandshakeTimeout)
    }

    /// Chrome 159 QUIC Initial 1-RTT hybrid handshake with `300/600/1200/2400ms` resend backoff
    /// and cosmetic `SecondFlight` (`relay/look.go:lookHandshake`).
    #[allow(clippy::too_many_arguments)]
    async fn perform_look_quic_handshake(
        sock: &UdpSocket,
        psk: &[u8],
        look_name: &str,
        path: Option<PathJoin>,
        allow_cap312: bool,
        allow_cap_back: bool,
        allow_cap_along: bool,
        one_key: bool,
        within: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(TsubasaSession, Duration), TsubasaEngineError> {
        let name = look_name.trim();
        if name.is_empty() {
            return Err(TsubasaEngineError::InvalidConfig(
                "QUIC 拟态模式需要配置伪装域名 (sni / look_name)".into(),
            ));
        }
        let caps = v313_udp_caps(true, allow_cap312, allow_cap_back, allow_cap_along);
        let returns = path.as_ref().is_some_and(|p| p.back);
        let (mut hs, flight) = MimicClientHandshake::start_with_options(
            psk,
            name,
            caps,
            DEFAULT_SHAPE,
            path,
            returns,
            one_key,
        )
        .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;

        let start = Instant::now();
        let mut last_send = start;
        let end = start + within;
        for d in &flight {
            let _ = send_udp_async(sock, d).await;
        }

        let mut wait = Self::LOOK_RESEND;
        let mut next = start + wait;
        let mut buf = vec![0u8; 4096];

        loop {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            let now = Instant::now();
            if now >= end {
                return Err(TsubasaEngineError::HandshakeTimeout);
            }
            let until = next.min(end);
            let rem = until.saturating_duration_since(now);
            match tokio::time::timeout(rem, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => match hs.receive(&buf[..n]) {
                    Ok(Some(sess)) => {
                        let took = last_send.elapsed();
                        if let Ok(second) = hs.second_flight() {
                            for d in &second {
                                let _ = send_udp_async(sock, d).await;
                            }
                        }
                        return Ok((sess, took));
                    }
                    Ok(None) => {}
                    Err(MimicError::Crypto(TsubasaCryptoError::UnsupportedVersion {
                        peer_min,
                        peer_max,
                    })) => {
                        return Err(TsubasaEngineError::UnsupportedVersion {
                            peer_min,
                            peer_max,
                        });
                    }
                    Err(e) => {
                        return Err(TsubasaEngineError::HandshakeFailed(e.to_string()));
                    }
                },
                Ok(Ok(_)) => {}
                Ok(Err(e)) if is_emsgsize(&e) => {}
                Ok(Err(e)) => {
                    return Err(TsubasaEngineError::SocketFailed(format!("UDP recv: {e}")));
                }
                Err(_) => {
                    if Instant::now() >= end {
                        return Err(TsubasaEngineError::HandshakeTimeout);
                    }
                    let resend_flight = hs
                        .resend()
                        .map_err(|e| TsubasaEngineError::HandshakeFailed(e.to_string()))?;
                    last_send = Instant::now();
                    for d in &resend_flight {
                        let _ = send_udp_async(sock, d).await;
                    }
                    wait = (wait * 2).min(Duration::from_secs(4));
                    next = last_send + wait;
                }
            }
        }
    }

    /// Runs the synchronous path-0 two-step `CapPQ` ML-KEM-768 upgrade BEFORE extra paths open
    /// and BEFORE async reader loops spawn (`relay/pq.go:upgradeLink`).
    pub async fn upgrade_link_udp(
        sock: &UdpSocket,
        link: &TsubasaLink,
        shaper: Option<&dyn WireShaper>,
        hs_rtt: Duration,
        cancel_check: &Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(), TsubasaEngineError> {
        let first = link
            .pq_initiate()
            .map_err(TsubasaEngineError::HandshakeFailed)?;
        if !link.pq_pending() {
            return Ok(());
        }
        let send_all = |wires: Vec<Vec<u8>>| async move {
            for w in wires {
                let pkt = match shaper {
                    Some(s) => s.wrap(&w),
                    None => w,
                };
                let _ = send_udp_async(sock, &pkt).await;
            }
        };
        send_all(first).await;

        let wait = pq_wait(hs_rtt);
        let end = Instant::now() + PQ_TIMEOUT;
        let mut next = Instant::now() + wait;
        let mut buf = vec![0u8; 4096];

        while link.pq_pending() {
            if cancel_check() {
                return Err(TsubasaEngineError::Cancelled);
            }
            if let Some(err) = link.pq_err() {
                return Err(TsubasaEngineError::HandshakeFailed(format!(
                    "post-quantum exchange: {err}"
                )));
            }
            let now = Instant::now();
            if now >= end {
                return Err(TsubasaEngineError::HandshakeFailed(
                    "post-quantum exchange: no answer in time".into(),
                ));
            }
            if now >= next {
                send_all(link.pq_tick()).await;
                next = now + wait;
            }
            let until = next.min(end);
            let rem = until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    let inner = match shaper {
                        Some(s) => match s.unwrap(&buf[..n]) {
                            Ok(u) => u,
                            Err(_) => continue,
                        },
                        None => buf[..n].to_vec(),
                    };
                    if let Ok(evs) = link.decode(&inner) {
                        for ev in evs {
                            if let LinkEvent::Reply { datagrams } = ev {
                                send_all(datagrams).await;
                            }
                        }
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) if is_emsgsize(&e) => {}
                Ok(Err(e)) => {
                    return Err(TsubasaEngineError::SocketFailed(format!(
                        "post-quantum recv: {e}"
                    )));
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// Opens extra paths `1..N-1` (distributing across `also_addrs` when configured and running
    /// parallel `PathJoin` handshakes when `look_quic`), spawns async readers for all paths, and
    /// starts the background port-hopping loop.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_multipath(
        hs: Path0Socket,
        session_id: u32,
        paths: usize,
        also_addrs: Vec<SocketAddr>,
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        hop_interval_s: f64,
        look_quic: bool,
        look_name: String,
        sites: Arc<SitePool>,
        peer_elsewhere: bool,
        cap_312: bool,
        cap_back: bool,
        psk: Vec<u8>,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
        rt: &tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_datagram_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
        on_session_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        Self::start_multipath_v314(
            hs,
            session_id,
            paths,
            Vec::new(),
            also_addrs,
            shaper,
            hop_range,
            hop_interval_s,
            look_quic,
            look_name,
            sites,
            peer_elsewhere,
            cap_312,
            cap_back,
            psk,
            cancel_check,
            rt,
            logger,
            on_datagram_batch,
            on_session_gone,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_multipath_v314(
        hs: Path0Socket,
        session_id: u32,
        paths: usize,
        server_ports: Vec<u16>,
        also_addrs: Vec<SocketAddr>,
        shaper: Option<Arc<dyn WireShaper>>,
        hop_range: Option<(u16, u16)>,
        hop_interval_s: f64,
        look_quic: bool,
        look_name: String,
        sites: Arc<SitePool>,
        peer_elsewhere: bool,
        cap_312: bool,
        cap_back: bool,
        psk: Vec<u8>,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
        rt: &tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_datagram_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
        on_session_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let extra_port_targets: Vec<u16> = server_ports
            .iter()
            .copied()
            .filter(|&p| p != hs.first_port)
            .collect();
        let min_paths = paths
            .max(1 + extra_port_targets.len() + also_addrs.len())
            .clamp(1, 8);
        let n_paths = min_paths;
        let eff_hop = if server_ports.is_empty() {
            hop_range
        } else {
            None
        };
        let server_key = hs.server_key.clone();
        let nth = hs.nth;
        let mut slots = Vec::with_capacity(n_paths);
        slots.push(Arc::new(Slot::new(
            hs.sock,
            hs.base_ip,
            hs.first_port,
            shaper.clone(),
            hs.used_site.clone(),
        )));

        let allow_cap_along = hs.allow_cap_along;
        let one_key = hs.one_key;
        let mut extra_socks: Vec<(usize, Arc<UdpSocket>, IpAddr, u16)> = Vec::new();
        // Promote winning runner-up sockets from 4-port racing first (zero extra dial delay).
        let mut next_idx = 1usize;
        for (sock, remote_ip, p) in hs.extra_socks {
            if next_idx >= n_paths {
                break;
            }
            extra_socks.push((next_idx, sock, remote_ip, p));
            next_idx += 1;
        }
        // Build remaining deterministic targets: other explicit `server_ports`, then `also_addrs`.
        let mut planned_targets: Vec<(IpAddr, u16)> = Vec::new();
        for p in &extra_port_targets {
            if !extra_socks
                .iter()
                .any(|(_, _, ip, ep)| *ip == hs.base_ip && *ep == *p)
            {
                planned_targets.push((hs.base_ip, *p));
            }
        }
        for a in &also_addrs {
            if !extra_socks
                .iter()
                .any(|(_, _, ip, ep)| *ip == a.ip() && *ep == a.port())
            {
                planned_targets.push((a.ip(), a.port()));
            }
        }
        let mut target_cursor = 0usize;
        for idx in next_idx..n_paths {
            let (remote_ip, p) = if target_cursor < planned_targets.len() {
                let t = planned_targets[target_cursor];
                target_cursor += 1;
                t
            } else if !server_ports.is_empty() {
                (hs.base_ip, server_ports[idx % server_ports.len()])
            } else if !also_addrs.is_empty() {
                let extra = also_addrs[(idx - 1) % also_addrs.len()];
                (extra.ip(), extra.port())
            } else {
                (hs.base_ip, Self::pick_port(hs.base_port, eff_hop, None))
            };
            let set_df_now = !look_quic || !remote_ip.is_ipv6();
            if let Ok(sock) =
                Self::bind_connected(SocketAddr::new(remote_ip, p), set_df_now).await
            {
                extra_socks.push((idx, sock, remote_ip, p));
            }
        }

        if look_quic && !extra_socks.is_empty() {
            let pj_timeout = (hs.hs_rtt.max(Duration::from_millis(1)) * 2 + Duration::from_millis(300))
                .clamp(Duration::from_millis(300), Duration::from_millis(2500));
            let mut handles = Vec::with_capacity(extra_socks.len());
            for (idx, sock, remote_ip, port) in extra_socks {
                let psk_c = psk.clone();
                let list = sites.names_for_port("quic", &look_name, port, &psk, &server_key, 0);
                let eff_path = if peer_elsewhere { idx } else { 0 };
                let name_c = list[(nth + eff_path) % list.len()].clone();
                let sites_c = Arc::clone(&sites);
                let cancel_c = Arc::clone(&cancel_check);
                handles.push(rt.spawn(async move {
                    let to = SocketAddr::new(remote_ip, port);
                    sites_c.note_hello_sent(to, &name_c);
                    if Self::perform_look_quic_handshake(
                        &sock,
                        &psk_c,
                        &name_c,
                        Some(PathJoin {
                            sid: session_id,
                            path: idx as u8,
                            back: false,
                        }),
                        cap_312,
                        cap_back,
                        allow_cap_along,
                        one_key,
                        pj_timeout,
                        &cancel_c,
                    )
                    .await
                    .is_ok()
                    {
                        sites_c.note_hello_answered(to, &name_c);
                    }
                    if remote_ip.is_ipv6() {
                        set_udp_df(&sock, true);
                    }
                    (sock, remote_ip, port, name_c)
                }));
            }
            for h in handles {
                if let Ok((sock, remote_ip, port, site_name)) = h.await {
                    slots.push(Arc::new(Slot::new(
                        sock,
                        remote_ip,
                        port,
                        shaper.clone(),
                        site_name,
                    )));
                }
            }
        } else {
            for (_, sock, remote_ip, port) in extra_socks {
                slots.push(Arc::new(Slot::new(
                    sock,
                    remote_ip,
                    port,
                    shaper.clone(),
                    String::new(),
                )));
            }
        }

        let state = Arc::new(Mutex::new(MultiPathState {
            slots: slots.clone(),
            draining: Vec::new(),
            closed: false,
        }));
        let stop_notify = Arc::new(tokio::sync::Notify::new());

        let mp = Arc::new(Self {
            base_ip: hs.base_ip,
            base_port: hs.base_port,
            server_ports,
            server_key,
            hop_range: eff_hop,
            shaper,
            look_quic,
            look_name,
            sites: Arc::clone(&sites),
            flow_limiter: Arc::new(LookFlowLimiter::default()),
            peer_elsewhere,
            nth,
            renew_cursor: AtomicUsize::new(nth.wrapping_add(1)),
            cap_312,
            cap_back,
            allow_cap_along,
            one_key,
            psk,
            session_id,
            hs_rtt: hs.hs_rtt.max(Duration::from_millis(1)),
            rt: rt.clone(),
            on_batch: Arc::clone(&on_datagram_batch),
            on_session_gone: on_session_gone.clone(),
            state,
            stop_notify,
        });

        for slot in &slots {
            Self::spawn_reader(
                rt,
                Arc::clone(slot),
                Arc::clone(&sites),
                Arc::clone(&on_datagram_batch),
                on_session_gone.clone(),
            );
        }

        if eff_hop.is_some() && hop_interval_s >= 5.0 {
            let mp_bg = Arc::clone(&mp);
            let on_rx = Arc::clone(&on_datagram_batch);
            let rt_handle = rt.clone();
            rt.spawn(async move {
                mp_bg.hop_loop(hop_interval_s, rt_handle, logger, on_rx).await;
            });
        }

        mp
    }

    pub fn path_count(&self) -> usize {
        self.state.lock().slots.len()
    }

    pub fn slot_port(&self, path: u8) -> u16 {
        let st = self.state.lock();
        st.slots
            .get(path as usize)
            .map_or(self.base_port, |s| s.current_port())
    }

    pub fn slot_site(&self, path: u8) -> String {
        let st = self.state.lock();
        st.slots
            .get(path as usize)
            .map(|s| s.site_name.lock().clone())
            .unwrap_or_default()
    }

    #[inline]
    pub fn cap_back_active(&self) -> bool {
        self.cap_back
    }

    /// Reports whether every slot has retired/timed out under `CapBack` (no live browser flow).
    pub fn is_resting(&self) -> bool {
        if !self.cap_back {
            return false;
        }
        let st = self.state.lock();
        !st.slots.is_empty() && st.slots.iter().all(|s| s.is_over())
    }

    /// Reports whether outbound packets will go behind a returning `CapBack` hello (less MTU room).
    pub fn is_behind_hello(&self) -> bool {
        if !self.cap_back {
            return false;
        }
        let st = self.state.lock();
        if st.slots.is_empty() {
            return false;
        }
        let mut over = 0usize;
        for s in &st.slots {
            if s.waiting.load(Ordering::Acquire) {
                return true;
            }
            if s.is_over() {
                over += 1;
            }
        }
        over == st.slots.len()
    }

    /// Closes any UDP flow idle for >= `CAP_BACK_FLOW_OVER` (29s) while preserving the session
    /// for 0-RTT resume (`CapBack`, up to 24h). Returns `true` if at least one flow retired.
    pub fn retire_idle_flows(&self) -> bool {
        if !self.cap_back {
            return false;
        }
        let slots: Vec<Arc<Slot>> = self.state.lock().slots.clone();
        let mut retired = false;
        for s in slots {
            if s.left().is_zero() && s.sock.lock().is_some() {
                s.retire_socket();
                retired = true;
            }
        }
        retired
    }

    fn bind_connected_std(remote: SocketAddr) -> Option<std::net::UdpSocket> {
        let bind_addr = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
        sock.connect(remote).ok()?;
        sock.set_nonblocking(true).ok()?;
        Some(sock)
    }

    /// Seamlessly renews a QUIC look flow on `path` with a fresh ephemeral local UDP socket and
    /// rotated SNI (`tsubasa v313.90` `renew_flows`) without tearing down `StreamConn`.
    /// Returns `true` when renewal was initiated.
    pub fn renew_path(&self, path: u8, new_site: Option<String>) -> bool {
        if !self.look_quic {
            return false;
        }
        let idx = path as usize;
        let slot = {
            let st = self.state.lock();
            if st.closed || idx >= st.slots.len() {
                return false;
            }
            Arc::clone(&st.slots[idx])
        };
        if slot.closed.load(Ordering::Acquire) {
            return false;
        }
        // `tsubasa v314.03`: rate-limit new look flows (~12/s) to prevent socket storms on LAN/low-RTT drops.
        if !self.flow_limiter.allow() {
            return false;
        }
        let step = self.renew_cursor.fetch_add(1, Ordering::Relaxed);
        let target_port = if !self.server_ports.is_empty() && slot.remote_ip == self.base_ip {
            self.server_ports[step % self.server_ports.len()]
        } else {
            slot.current_port()
        };
        let picked_site = new_site.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            let list = self.sites.names_for_port(
                "quic",
                &self.look_name,
                target_port,
                &self.psk,
                &self.server_key,
                0,
            );
            let eff_path = if self.peer_elsewhere { path as usize } else { 0 };
            list[(step + eff_path) % list.len()].clone()
        });
        if self.cap_back {
            return self.come_back_with_site_port(&slot, path, Some(picked_site), Some(target_port));
        }

        // Non-CapBack QUIC look fallback: make-before-break path-join on a fresh UDP socket,
        // keeping the old slot draining for 2s so in-flight packets arrive cleanly.
        let remote = SocketAddr::new(slot.remote_ip, target_port);
        let Some(std_sock) = Self::bind_connected_std(remote) else {
            return false;
        };
        let new_sock = {
            let _guard = self.rt.enter();
            match UdpSocket::from_std(std_sock) {
                Ok(s) => {
                    set_udp_buffers(&s);
                    if !remote.is_ipv6() {
                        set_udp_df(&s, false);
                    }
                    Arc::new(s)
                }
                Err(_) => return false,
            }
        };
        let psk = self.psk.clone();
        let sites = Arc::clone(&self.sites);
        let shaper = self.shaper.clone();
        let state = Arc::clone(&self.state);
        let on_batch = Arc::clone(&self.on_batch);
        let on_gone = self.on_session_gone.clone();
        let rt = self.rt.clone();
        let sid = self.session_id;
        let cap_312 = self.cap_312;
        let allow_along = self.allow_cap_along;
        let one_key = self.one_key;
        let hs_rtt = self.hs_rtt;
        self.rt.spawn(async move {
            let pj_timeout = (hs_rtt * 2 + Duration::from_millis(300))
                .clamp(Duration::from_millis(300), Duration::from_millis(2500));
            let state_c = Arc::clone(&state);
            let cancel_fn: Arc<dyn Fn() -> bool + Send + Sync> =
                Arc::new(move || state_c.lock().closed);
            sites.note_hello_sent(remote, &picked_site);
            if Self::perform_look_quic_handshake(
                &new_sock,
                &psk,
                &picked_site,
                Some(PathJoin {
                    sid,
                    path,
                    back: false,
                }),
                cap_312,
                false,
                allow_along,
                one_key,
                pj_timeout,
                &cancel_fn,
            )
            .await
            .is_ok()
            {
                sites.note_hello_answered(remote, &picked_site);
            }
            if remote.is_ipv6() {
                set_udp_df(&new_sock, true);
            }
            let new_slot = Arc::new(Slot::new(
                new_sock,
                remote.ip(),
                remote.port(),
                shaper,
                picked_site,
            ));
            Self::spawn_reader(
                &rt,
                Arc::clone(&new_slot),
                Arc::clone(&sites),
                on_batch,
                on_gone,
            );
            let swapped_old = {
                let mut st = state.lock();
                if st.closed || idx >= st.slots.len() {
                    new_slot.closed.store(true, Ordering::Release);
                    new_slot.retire_socket();
                    return;
                }
                let prev = std::mem::replace(&mut st.slots[idx], new_slot);
                st.draining.push(Arc::clone(&prev));
                prev
            };
            tokio::time::sleep(Duration::from_secs(2)).await;
            swapped_old.closed.store(true, Ordering::Release);
            swapped_old.retire_socket();
            state
                .lock()
                .draining
                .retain(|s| !Arc::ptr_eq(s, &swapped_old));
        });
        true
    }

    /// Opens a fresh returning QUIC flow with fake PSK/early_data hello and per-flow CID (`CapBack`).
    fn come_back(&self, slot: &Arc<Slot>, path: u8) -> bool {
        if !self.flow_limiter.allow() {
            return false;
        }
        self.come_back_with_site_port(slot, path, None, None)
    }

    fn come_back_with_site_port(
        &self,
        slot: &Arc<Slot>,
        path: u8,
        override_site: Option<String>,
        override_port: Option<u16>,
    ) -> bool {
        if !self.cap_back || !self.look_quic || slot.closed.load(Ordering::Acquire) {
            return false;
        }
        let target_port = override_port.unwrap_or_else(|| slot.current_port());
        let remote = SocketAddr::new(slot.remote_ip, target_port);
        let Some(std_sock) = Self::bind_connected_std(remote) else {
            return false;
        };
        let new_sock = {
            let _guard = self.rt.enter();
            match UdpSocket::from_std(std_sock) {
                Ok(s) => {
                    set_udp_buffers(&s);
                    if !remote.is_ipv6() {
                        set_udp_df(&s, false);
                    }
                    Arc::new(s)
                }
                Err(_) => return false,
            }
        };
        let flow_site = if let Some(s) = override_site.filter(|s| !s.trim().is_empty()) {
            s
        } else {
            let cur_site = slot.site_name.lock().clone();
            let list = self.sites.names_for_port(
                "quic",
                &self.look_name,
                target_port,
                &self.psk,
                &self.server_key,
                0,
            );
            if !cur_site.trim().is_empty() && list.iter().any(|n| n == &cur_site) {
                cur_site
            } else {
                let eff_path = if self.peer_elsewhere { path as usize } else { 0 };
                list[(self.nth + eff_path) % list.len()].clone()
            }
        };
        let caps = v313_udp_caps(true, self.cap_312, true, self.allow_cap_along);
        let Ok((hs, flight)) = MimicClientHandshake::start_with_options(
            &self.psk,
            &flow_site,
            caps,
            DEFAULT_SHAPE,
            Some(PathJoin {
                sid: self.session_id,
                path,
                back: true,
            }),
            true,
            self.one_key,
        ) else {
            return false;
        };
        let mut ds = hs.shaper();
        if self.cap_312 {
            ds = ds.short();
        }
        self.sites.note_hello_sent(remote, &flow_site);
        for d in &flight {
            let _ = try_send_udp(&new_sock, d);
        }
        {
            let mut stop_g = slot.stop.lock();
            stop_g.notify_waiters();
            *stop_g = Arc::new(tokio::sync::Notify::new());
        }
        slot.port.store(target_port, Ordering::Release);
        *slot.site_name.lock() = flow_site.clone();
        *slot.sock.lock() = Some(Arc::clone(&new_sock));
        *slot.shaper.lock() = Some(Arc::new(ds.clone()));
        *slot.pending.lock() = Some(PendingBackHello {
            hs,
            data_shaper: ds,
            site_name: flow_site,
            held: Vec::new(),
            tries: 0,
        });
        slot.waiting.store(true, Ordering::Release);
        slot.touch_now();

        Self::spawn_reader(
            &self.rt,
            Arc::clone(slot),
            Arc::clone(&self.sites),
            Arc::clone(&self.on_batch),
            self.on_session_gone.clone(),
        );
        Self::spawn_back_resend(&self.rt, Arc::clone(slot), Arc::clone(&new_sock));
        true
    }

    fn spawn_back_resend(
        rt: &tokio::runtime::Handle,
        slot: Arc<Slot>,
        expected_sock: Arc<UdpSocket>,
    ) {
        rt.spawn(async move {
            let mut wait = Self::LOOK_RESEND;
            for _ in 0..4 {
                tokio::time::sleep(wait).await;
                if slot.closed.load(Ordering::Acquire) || !slot.waiting.load(Ordering::Acquire) {
                    return;
                }
                let still_same = slot
                    .current_sock()
                    .is_some_and(|cur| Arc::ptr_eq(&cur, &expected_sock));
                if !still_same {
                    return;
                }
                let action = {
                    let mut pg = slot.pending.lock();
                    let Some(ref mut p) = *pg else {
                        return;
                    };
                    p.tries += 1;
                    if p.tries > 3 {
                        let held = std::mem::take(&mut p.held);
                        *pg = None;
                        slot.waiting.store(false, Ordering::Release);
                        (None, Some(held))
                    } else {
                        (p.hs.resend().ok(), None)
                    }
                };
                if let Some(flight) = action.0 {
                    for d in &flight {
                        let _ = expected_sock.try_send(d);
                    }
                }
                if let Some(held) = action.1 {
                    let shaper = slot.current_shaper();
                    for pkt in held {
                        let wire = match &shaper {
                            Some(s) => s.wrap(&pkt),
                            None => pkt,
                        };
                        let _ = expected_sock.try_send(&wire);
                    }
                    return;
                }
                wait = (wait * 2).min(Duration::from_secs(4));
            }
        });
    }

    pub fn send(&self, sealed: &[u8]) -> bool {
        let (slot, idx) = {
            let st = self.state.lock();
            if st.closed || st.slots.is_empty() {
                return false;
            }
            let path = if sealed.len() >= 8 {
                packet_path(sealed) as usize
            } else {
                0
            };
            let idx = if path < st.slots.len() { path } else { 0 };
            (Arc::clone(&st.slots[idx]), idx)
        };

        if slot.closed.load(Ordering::Relaxed) {
            return false;
        }
        if self.cap_back && slot.is_over() && !self.come_back(&slot, idx as u8) {
            return false;
        }
        let Some(sock) = slot.current_sock() else {
            return false;
        };

        if slot.waiting.load(Ordering::Acquire) {
            let early_wire = {
                let mut pg = slot.pending.lock();
                if let Some(ref mut p) = *pg {
                    if sealed.len() + DATA_OVERHEAD_CLIENT + EARLY_OVERHEAD
                        <= DEFAULT_SHAPE.datagram
                    {
                        Some(p.hs.early(&p.data_shaper, sealed))
                    } else {
                        if p.held.len() < 64 {
                            p.held.push(sealed.to_vec());
                        }
                        return true;
                    }
                } else {
                    None
                }
            };
            if let Some(wire) = early_wire {
                slot.touch_now();
                return try_send_udp(&sock, &wire);
            }
        }

        slot.touch_now();
        let shaper = slot.current_shaper();
        let wire = match &shaper {
            Some(s) => s.wrap(sealed),
            None => sealed.to_vec(),
        };
        try_send_udp(&sock, &wire)
    }

    pub fn close(&self) {
        let mut st = self.state.lock();
        if st.closed {
            return;
        }
        st.closed = true;
        for s in st.slots.drain(..) {
            s.closed.store(true, Ordering::Release);
            s.retire_socket();
        }
        for s in st.draining.drain(..) {
            s.closed.store(true, Ordering::Release);
            s.retire_socket();
        }
        self.stop_notify.notify_waiters();
    }

    fn handle_back_hello_reply(
        slot: &Arc<Slot>,
        sites: &Arc<SitePool>,
        sock: &Arc<UdpSocket>,
        raw: &[u8],
        on_gone: &Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        let (second, held, gone, answered_site) = {
            let mut pg = slot.pending.lock();
            let Some(ref mut p) = *pg else {
                return;
            };
            let res = p.hs.receive(raw);
            match res {
                Ok(None) => return,
                Ok(Some(_)) => {
                    let second = p.hs.second_flight().ok();
                    let gone = p.hs.gone();
                    let answered_site = Some(p.site_name.clone());
                    let held = std::mem::take(&mut p.held);
                    *pg = None;
                    slot.waiting.store(false, Ordering::Release);
                    (second, held, gone, answered_site)
                }
                Err(_) => {
                    let held = std::mem::take(&mut p.held);
                    *pg = None;
                    slot.waiting.store(false, Ordering::Release);
                    (None, held, true, None)
                }
            }
        };
        if let Some(site_name) = answered_site {
            sites.note_hello_answered(
                SocketAddr::new(slot.remote_ip, slot.current_port()),
                &site_name,
            );
        }
        if let Some(flight) = second {
            for d in &flight {
                let _ = sock.try_send(d);
            }
        }
        if !held.is_empty() {
            let shaper = slot.current_shaper();
            for pkt in held {
                let wire = match &shaper {
                    Some(s) => s.wrap(&pkt),
                    None => pkt,
                };
                let _ = sock.try_send(&wire);
            }
        }
        if gone {
            if let Some(ref cb) = on_gone {
                cb();
            }
        }
    }

    fn spawn_reader(
        rt: &tokio::runtime::Handle,
        slot: Arc<Slot>,
        sites: Arc<SitePool>,
        on_batch: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
        on_gone: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        let Some(sock) = slot.current_sock() else {
            return;
        };
        let stop = Arc::clone(&slot.stop.lock());
        rt.spawn(async move {
            let mut buf = vec![0u8; 4096];
            while !slot.closed.load(Ordering::Acquire) {
                let n = tokio::select! {
                    biased;
                    _ = stop.notified() => break,
                    res = sock.recv(&mut buf) => match res {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(e) if is_emsgsize(&e) => continue,
                        Err(_) => {
                            if slot.closed.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::select! {
                                _ = stop.notified() => break,
                                _ = tokio::time::sleep(Duration::from_millis(5)) => continue,
                            }
                        }
                    }
                };
                slot.touch_now();
                let mut batch = Vec::with_capacity(16);
                let shaper = slot.current_shaper();
                if (buf[0] & 0x80) != 0 && slot.waiting.load(Ordering::Acquire) {
                    Self::handle_back_hello_reply(&slot, &sites, &sock, &buf[..n], &on_gone);
                } else if let Some(pkt) = Self::unwrap_pkt(&buf[..n], shaper.as_deref()) {
                    batch.push(pkt);
                }
                for _ in 0..63 {
                    match sock.try_recv(&mut buf) {
                        Ok(m) if m > 0 => {
                            if (buf[0] & 0x80) != 0 && slot.waiting.load(Ordering::Acquire) {
                                Self::handle_back_hello_reply(
                                    &slot,
                                    &sites,
                                    &sock,
                                    &buf[..m],
                                    &on_gone,
                                );
                            } else if let Some(pkt) = Self::unwrap_pkt(&buf[..m], shaper.as_deref())
                            {
                                batch.push(pkt);
                            }
                        }
                        _ => break,
                    }
                }
                if !batch.is_empty() {
                    on_batch(batch);
                }
            }
        });
    }

    fn unwrap_pkt(raw: &[u8], shaper: Option<&dyn WireShaper>) -> Option<Vec<u8>> {
        match shaper {
            Some(s) => s.unwrap(raw).ok(),
            None => Some(raw.to_vec()),
        }
    }

    async fn hop_loop(
        self: Arc<Self>,
        interval_s: f64,
        rt: tokio::runtime::Handle,
        logger: Arc<RingLogger>,
        on_rx: Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
    ) {
        let period = Duration::from_secs_f64(interval_s.max(5.0));
        let mut cursor = 0usize;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(period) => {},
                _ = self.stop_notify.notified() => return,
            }
            let (old_slot, count) = {
                let st = self.state.lock();
                if st.closed || st.slots.is_empty() {
                    return;
                }
                let idx = cursor % st.slots.len();
                (Arc::clone(&st.slots[idx]), st.slots.len())
            };
            let idx = cursor % count;
            cursor = cursor.wrapping_add(1);

            let next_port = if old_slot.remote_ip == self.base_ip {
                Self::pick_port(self.base_port, self.hop_range, Some(old_slot.current_port()))
            } else {
                old_slot.current_port()
            };
            let set_df_now = !self.look_quic || !old_slot.remote_ip.is_ipv6();
            let Ok(new_sock) =
                Self::bind_connected(SocketAddr::new(old_slot.remote_ip, next_port), set_df_now)
                    .await
            else {
                continue;
            };

            let mut hop_site = String::new();
            if self.look_quic {
                let cur_site = old_slot.site_name.lock().clone();
                hop_site = self.sites.site_for_path(
                    &self.look_name,
                    &self.psk,
                    &self.server_key,
                    &cur_site,
                    self.nth,
                    idx as u8,
                    self.peer_elsewhere,
                );
                let pj_timeout = (self.hs_rtt * 2 + Duration::from_millis(300))
                    .clamp(Duration::from_millis(300), Duration::from_millis(2500));
                let state_c = Arc::clone(&self.state);
                let cancel_fn: Arc<dyn Fn() -> bool + Send + Sync> =
                    Arc::new(move || state_c.lock().closed);
                let to = SocketAddr::new(old_slot.remote_ip, next_port);
                self.sites.note_hello_sent(to, &hop_site);
                if Self::perform_look_quic_handshake(
                    &new_sock,
                    &self.psk,
                    &hop_site,
                    Some(PathJoin {
                        sid: self.session_id,
                        path: idx as u8,
                        back: false,
                    }),
                    self.cap_312,
                    self.cap_back,
                    self.allow_cap_along,
                    self.one_key,
                    pj_timeout,
                    &cancel_fn,
                )
                .await
                .is_ok()
                {
                    self.sites.note_hello_answered(to, &hop_site);
                }
                if old_slot.remote_ip.is_ipv6() {
                    set_udp_df(&new_sock, true);
                }
            }

            let new_slot = Arc::new(Slot::new(
                new_sock,
                old_slot.remote_ip,
                next_port,
                self.shaper.clone(),
                hop_site,
            ));
            Self::spawn_reader(
                &rt,
                Arc::clone(&new_slot),
                Arc::clone(&self.sites),
                Arc::clone(&on_rx),
                self.on_session_gone.clone(),
            );

            let swapped_old = {
                let mut st = self.state.lock();
                if st.closed || idx >= st.slots.len() {
                    new_slot.closed.store(true, Ordering::Release);
                    new_slot.retire_socket();
                    return;
                }
                let prev = std::mem::replace(&mut st.slots[idx], new_slot);
                st.draining.push(Arc::clone(&prev));
                prev
            };
            logger.log(format!(
                "port-hop: path #{idx} {} -> {next_port}",
                swapped_old.current_port()
            ));

            let state_ref = Arc::clone(&self.state);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                swapped_old.closed.store(true, Ordering::Release);
                swapped_old.retire_socket();
                state_ref
                    .lock()
                    .draining
                    .retain(|s| !Arc::ptr_eq(s, &swapped_old));
            });
        }
    }

    fn pick_initial_port(base_port: u16, range: Option<(u16, u16)>) -> u16 {
        match range {
            Some((lo, hi)) if hi > lo => rand::thread_rng().gen_range(lo..=hi),
            Some((lo, _)) => lo,
            None => base_port,
        }
    }

    fn pick_port(base_port: u16, range: Option<(u16, u16)>, avoid: Option<u16>) -> u16 {
        let Some((lo, hi)) = range else {
            return base_port;
        };
        if hi <= lo {
            return lo;
        }
        let mut rng = rand::thread_rng();
        for _ in 0..8 {
            let cand = rng.gen_range(lo..=hi);
            if Some(cand) != avoid {
                return cand;
            }
        }
        lo
    }
}
