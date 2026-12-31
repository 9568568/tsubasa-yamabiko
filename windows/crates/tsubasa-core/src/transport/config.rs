// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use crate::link::PathStat;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::Duration;
use thiserror::Error;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct TunnelConfig {
    #[serde(default)]
    pub name: String,
    pub server: String,
    pub psk_hex: String,
    #[serde(default = "default_tun_addr")]
    pub tun_addr: String,
    #[serde(default)]
    pub tun_addr6: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: usize,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub tcp_sni: String,
    #[serde(default)]
    pub tcp_insecure: bool,
    #[serde(default)]
    pub port_hop: String,
    #[serde(default = "default_hop_interval")]
    pub port_hop_interval: String,
    #[serde(default = "default_paths")]
    pub paths: usize,
    #[serde(default = "default_true")]
    pub obfs_enabled: bool,
    #[serde(default = "default_obfs_prefix")]
    pub obfs_prefix: String,
    #[serde(default = "default_true")]
    pub fec_enabled: bool,
    #[serde(default = "default_fec_gen")]
    pub fec_gen: usize,
    #[serde(default = "default_fec_min")]
    pub fec_min: usize,
    #[serde(default = "default_fec_max")]
    pub fec_max: usize,
    #[serde(default = "default_fec_target")]
    pub fec_target: f64,
    #[serde(default = "default_true")]
    pub fec_harq: bool,
    #[serde(default = "default_true")]
    pub reorder: bool,
    #[serde(default = "default_keepalive")]
    pub keepalive: String,
    #[serde(default = "default_dns")]
    pub dns: Vec<String>,
    #[serde(default = "default_max_wire")]
    pub max_wire: usize,
    #[serde(default = "default_routing_policy")]
    pub routing_policy: String,
    #[serde(default)]
    pub look: String,
    #[serde(default)]
    pub look_name: String,
    #[serde(default = "default_true")]
    pub renew_flows: bool,
    #[serde(default = "default_true")]
    pub enable_pq: bool,
    #[serde(default)]
    pub fake_tcp_port: u16,
    #[serde(default)]
    pub also: String,
    /// Configured UDP server ports (`ports=443,8443`, `v313.91` + `v314.03`, max 8 unique ports).
    #[serde(default)]
    pub server_ports: Vec<u16>,
    /// Pre-resolved server IPv4/IPv6 addresses resolved BEFORE TUN/DNS hijack (`v3.5.8`),
    /// while `server` preserves the original domain hostname for TLS SNI, logging, and re-resolution.
    #[serde(default)]
    pub resolved_server_ips: Vec<IpAddr>,
    /// Pre-resolved `also=` endpoints (including resolved domain `also=` entries) (`v3.5.8`).
    #[serde(default)]
    pub resolved_also_addrs: Vec<SocketAddr>,
    #[serde(default)]
    pub allow_http3: bool,
    #[serde(default)]
    pub hello_browser: bool,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub custom_direct_domains: Vec<String>,
    #[serde(default)]
    pub custom_proxy_domains: Vec<String>,
}

fn default_tun_addr() -> String { "10.9.0.42/24".into() }
fn default_tun_mtu() -> usize { 1280 }
fn default_transport() -> String { "auto".into() }
fn default_hop_interval() -> String { "120s".into() }
fn default_paths() -> usize { 4 }
fn default_true() -> bool { true }
fn default_obfs_prefix() -> String { "quic".into() }
fn default_fec_gen() -> usize { 16 }
fn default_fec_min() -> usize { 0 }
fn default_fec_max() -> usize { 4 }
fn default_fec_target() -> f64 { 0.001 }
fn default_keepalive() -> String { "25s".into() }
fn default_dns() -> Vec<String> { vec!["1.1.1.1".into(), "8.8.8.8".into()] }
fn default_max_wire() -> usize { 1360 }
fn default_routing_policy() -> String { "rule".into() }

impl fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("psk_hex", &"[REDACTED]")
            .field("tun_addr", &self.tun_addr)
            .field("tun_addr6", &self.tun_addr6)
            .field("tun_mtu", &self.tun_mtu)
            .field("transport", &self.transport)
            .field("tcp_sni", &self.tcp_sni)
            .field("tcp_insecure", &self.tcp_insecure)
            .field("port_hop", &self.port_hop)
            .field("port_hop_interval", &self.port_hop_interval)
            .field("paths", &self.paths)
            .field("obfs_enabled", &self.obfs_enabled)
            .field("obfs_prefix", &self.obfs_prefix)
            .field("fec_enabled", &self.fec_enabled)
            .field("fec_gen", &self.fec_gen)
            .field("fec_min", &self.fec_min)
            .field("fec_max", &self.fec_max)
            .field("fec_target", &self.fec_target)
            .field("fec_harq", &self.fec_harq)
            .field("reorder", &self.reorder)
            .field("keepalive", &self.keepalive)
            .field("dns", &self.dns)
            .field("max_wire", &self.max_wire)
            .field("routing_policy", &self.routing_policy)
            .field("look", &self.look)
            .field("look_name", &self.look_name)
            .field("renew_flows", &self.renew_flows)
            .field("enable_pq", &self.enable_pq)
            .field("fake_tcp_port", &self.fake_tcp_port)
            .field("also", &self.also)
            .field("server_ports", &self.server_ports)
            .field("resolved_server_ips", &self.resolved_server_ips)
            .field("resolved_also_addrs", &self.resolved_also_addrs)
            .field("allow_http3", &self.allow_http3)
            .field("hello_browser", &self.hello_browser)
            .field("custom_rules", &self.custom_rules.len())
            .finish()
    }
}

impl TunnelConfig {
    pub fn is_rule_mode(&self) -> bool {
        !self.routing_policy.eq_ignore_ascii_case("global")
    }

    pub fn is_look_quic(&self) -> bool {
        self.look.trim().eq_ignore_ascii_case("quic")
    }

    pub fn is_look_tls(&self) -> bool {
        !self.look.trim().is_empty()
    }

    pub fn effective_look_name(&self) -> &str {
        let ln = self.look_name.trim();
        if !ln.is_empty() {
            ln
        } else {
            self.tcp_sni.trim()
        }
    }

    pub fn normalized(&self) -> Self {
        let mut c = self.clone();
        if c.tun_mtu < 576 || c.tun_mtu > 1500 {
            c.tun_mtu = 1280;
        }
        c.paths = c.paths.clamp(1, 8);
        if c.fec_gen < 1 {
            c.fec_gen = 16;
        }
        if c.fec_max < c.fec_min {
            c.fec_max = c.fec_min.max(4);
        }
        if c.fec_target <= 0.0 || c.fec_target >= 1.0 {
            c.fec_target = 0.001;
        }
        if c.max_wire < 512 || c.max_wire > 65507 {
            c.max_wire = 1360;
        }
        c
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoint {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for ServerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl ServerEndpoint {
    /// Returns `Some(SocketAddr)` if `host` is an IPv4/IPv6 literal, `None` for a domain hostname.
    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        let bare = self
            .host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(self.host.trim());
        bare.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    #[inline]
    pub fn is_ip_literal(&self) -> bool {
        self.to_socket_addr().is_some()
    }
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port_str = after.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            return Some(Self {
                host: host.to_string(),
                port,
            });
        }
        let (host, port_str) = s.rsplit_once(':')?;
        // Reject unbracketed IPv6 literals (multiple colons) so "2001:db8::2" isn't split into ("2001:db8:", 2).
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(Self {
            host: host.to_string(),
            port,
        })
    }

    /// Parses either `host:port`, `[ipv6]:port`, or a portless `host` / `ipv6` / `[ipv6]`
    /// entry (matching upstream `also=` syntax) using `default_port` when no port is given.
    pub fn parse_with_default_port(raw: &str, default_port: u16) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(ep) = Self::parse(s) {
            return Some(ep);
        }
        if default_port == 0 {
            return None;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let host = rest.strip_suffix(']')?.trim();
            if host.is_empty() || host.contains('[') || host.contains(']') {
                return None;
            }
            return Some(Self {
                host: host.to_string(),
                port: default_port,
            });
        }
        if s.contains('[') || s.contains(']') {
            return None;
        }
        // Single colon without a valid port (e.g. "1.2.3.4:99999" or "host:0") is malformed;
        // bare IPv6 literals always contain >= 2 colons.
        let colon_count = s.bytes().filter(|&b| b == b':').count();
        if colon_count == 1 {
            return None;
        }
        Some(Self {
            host: s.to_string(),
            port: default_port,
        })
    }
}

/// Thread-safe last-known-good IP cache per hostname (`v3.5.8`).
///
/// Prioritizes pre-resolved IPs on initial connect and provides instant cached-IP fallback
/// during reconnect/failover if system DNS fails while the TUN interface is active.
#[derive(Default)]
pub struct HostIpCache {
    entries: Mutex<HashMap<String, Vec<IpAddr>>>,
}

impl HostIpCache {
    const MAX_HOSTS: usize = 256;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn shared() -> &'static Self {
        static GLOBAL: OnceLock<HostIpCache> = OnceLock::new();
        GLOBAL.get_or_init(HostIpCache::new)
    }

    #[inline]
    fn norm_host(host: &str) -> String {
        host.trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    /// Deduplicates `ips` with IPv4 addresses first, followed by IPv6 addresses.
    pub fn order_dedup_ips(ips: &[IpAddr]) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(ips.len());
        for &ip in ips {
            if ip.is_ipv4() && !out.contains(&ip) {
                out.push(ip);
            }
        }
        for &ip in ips {
            if ip.is_ipv6() && !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    /// Picks the preferred `SocketAddr` (IPv4 first, else IPv6) from `ips`.
    pub fn pick_preferred(ips: &[IpAddr], port: u16) -> Option<SocketAddr> {
        ips.iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| ips.first().copied())
            .map(|ip| SocketAddr::new(ip, port))
    }

    pub fn remember(&self, host: &str, ips: &[IpAddr]) {
        let key = Self::norm_host(host);
        if key.is_empty() || key.parse::<IpAddr>().is_ok() || ips.is_empty() {
            return;
        }
        let ordered = Self::order_dedup_ips(ips);
        if ordered.is_empty() {
            return;
        }
        let mut map = self.entries.lock();
        if map.len() >= Self::MAX_HOSTS && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, ordered);
    }

    /// Promotes a last-known-good `addr` to the front of the cached IP list for `host`.
    pub fn remember_addr(&self, host: &str, addr: SocketAddr) {
        let key = Self::norm_host(host);
        if key.is_empty() || key.parse::<IpAddr>().is_ok() {
            return;
        }
        let mut map = self.entries.lock();
        if map.len() >= Self::MAX_HOSTS && !map.contains_key(&key) {
            map.clear();
        }
        let list = map.entry(key).or_default();
        list.retain(|&ip| ip != addr.ip());
        list.insert(0, addr.ip());
    }

    pub fn lookup(&self, host: &str) -> Vec<IpAddr> {
        let key = Self::norm_host(host);
        if key.is_empty() {
            return Vec::new();
        }
        self.entries.lock().get(&key).cloned().unwrap_or_default()
    }

    /// Resolves `ep` without performing DNS: IP literal -> `pre_resolved` -> cached last-known-good IP.
    pub fn resolve_offline(&self, ep: &ServerEndpoint, pre_resolved: &[IpAddr]) -> Option<SocketAddr> {
        if let Some(sa) = ep.to_socket_addr() {
            return Some(sa);
        }
        if !pre_resolved.is_empty() {
            self.remember(&ep.host, pre_resolved);
            if let Some(sa) = Self::pick_preferred(pre_resolved, ep.port) {
                return Some(sa);
            }
        }
        let cached = self.lookup(&ep.host);
        Self::pick_preferred(&cached, ep.port)
    }

    /// Async endpoint resolution with pre-resolved IP priority + cached-IP reconnect fallback.
    pub async fn resolve_endpoint(
        &self,
        ep: &ServerEndpoint,
        pre_resolved: &[IpAddr],
    ) -> Result<SocketAddr, TsubasaEngineError> {
        if let Some(sa) = ep.to_socket_addr() {
            return Ok(sa);
        }
        if !pre_resolved.is_empty() {
            self.remember(&ep.host, pre_resolved);
            if let Some(sa) = Self::pick_preferred(pre_resolved, ep.port) {
                return Ok(sa);
            }
        }
        let lookup = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((ep.host.as_str(), ep.port)),
        )
        .await;
        match lookup {
            Ok(Ok(addrs)) => {
                let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                let ordered = Self::order_dedup_ips(&ips);
                if let Some(sa) = Self::pick_preferred(&ordered, ep.port) {
                    self.remember(&ep.host, &ordered);
                    return Ok(sa);
                }
            }
            Ok(Err(e)) => {
                let cached = self.lookup(&ep.host);
                if let Some(sa) = Self::pick_preferred(&cached, ep.port) {
                    return Ok(sa);
                }
                return Err(TsubasaEngineError::DnsFailed(format!(
                    "{}:{}: {e}",
                    ep.host, ep.port
                )));
            }
            Err(_) => {
                let cached = self.lookup(&ep.host);
                if let Some(sa) = Self::pick_preferred(&cached, ep.port) {
                    return Ok(sa);
                }
                return Err(TsubasaEngineError::DnsFailed(format!(
                    "{}:{}: DNS 解析超时",
                    ep.host, ep.port
                )));
            }
        }
        let cached = self.lookup(&ep.host);
        if let Some(sa) = Self::pick_preferred(&cached, ep.port) {
            return Ok(sa);
        }
        Err(TsubasaEngineError::DnsFailed(format!(
            "{}:{} 无解析结果",
            ep.host, ep.port
        )))
    }

    /// Blocking endpoint resolution with pre-resolved IP priority + cached-IP reconnect fallback.
    pub fn resolve_endpoint_sync(
        &self,
        ep: &ServerEndpoint,
        pre_resolved: &[IpAddr],
    ) -> Result<SocketAddr, TsubasaEngineError> {
        if let Some(sa) = ep.to_socket_addr() {
            return Ok(sa);
        }
        if !pre_resolved.is_empty() {
            self.remember(&ep.host, pre_resolved);
            if let Some(sa) = Self::pick_preferred(pre_resolved, ep.port) {
                return Ok(sa);
            }
        }
        match (ep.host.as_str(), ep.port).to_socket_addrs() {
            Ok(addrs) => {
                let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                let ordered = Self::order_dedup_ips(&ips);
                if let Some(sa) = Self::pick_preferred(&ordered, ep.port) {
                    self.remember(&ep.host, &ordered);
                    return Ok(sa);
                }
                let cached = self.lookup(&ep.host);
                if let Some(sa) = Self::pick_preferred(&cached, ep.port) {
                    return Ok(sa);
                }
                Err(TsubasaEngineError::DnsFailed(format!(
                    "{}:{} 无解析结果",
                    ep.host, ep.port
                )))
            }
            Err(e) => {
                let cached = self.lookup(&ep.host);
                if let Some(sa) = Self::pick_preferred(&cached, ep.port) {
                    return Ok(sa);
                }
                Err(TsubasaEngineError::DnsFailed(format!(
                    "{}:{}: {e}",
                    ep.host, ep.port
                )))
            }
        }
    }
}

/// Async helper resolving `ep` via the shared [`HostIpCache`].
pub async fn resolve_endpoint_cached(
    ep: &ServerEndpoint,
    pre_resolved: &[IpAddr],
) -> Result<SocketAddr, TsubasaEngineError> {
    HostIpCache::shared().resolve_endpoint(ep, pre_resolved).await
}

/// Sync helper resolving `ep` via the shared [`HostIpCache`].
pub fn resolve_endpoint_cached_sync(
    ep: &ServerEndpoint,
    pre_resolved: &[IpAddr],
) -> Result<SocketAddr, TsubasaEngineError> {
    HostIpCache::shared().resolve_endpoint_sync(ep, pre_resolved)
}

pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn encode_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_port_range(raw: &str) -> Result<Option<(u16, u16)>, TsubasaEngineError> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let (a, b) = s
        .split_once('-')
        .ok_or_else(|| TsubasaEngineError::InvalidConfig("端口跳跃范围格式应为 起始端口-结束端口（如 15000-15999）".into()))?;
    let lo: u16 = a
        .trim()
        .parse()
        .map_err(|_| TsubasaEngineError::InvalidConfig("端口跳跃起始端口无效".into()))?;
    let hi: u16 = b
        .trim()
        .parse()
        .map_err(|_| TsubasaEngineError::InvalidConfig("端口跳跃结束端口无效".into()))?;
    if lo == 0 || hi < lo {
        return Err(TsubasaEngineError::InvalidConfig(
            "端口跳跃范围必须满足 0 < 起始 <= 结束".into(),
        ));
    }
    Ok(Some((lo, hi)))
}

/// Parses single- or dual-stack `ip=` / `tun=` CIDR strings such as
/// `"10.9.0.0/24,fd09::/64"` or `"10.9.0.2/24,fd09::2/64"` into `(ipv4_cidr, ipv6_cidr)`
/// (`tsubasa v313.90`).
///
/// When a network prefix with all-zero host bits is provided (e.g. `10.9.0.0/24` or
/// `fd09::/64`), a valid random host address within that prefix is selected (never `.0`/`.1`
/// or broadcast). Explicit host CIDRs (e.g. `10.9.0.2/24`, `fd09::2/64`) are preserved verbatim.
pub fn parse_dual_stack_tun_addrs(raw: &str) -> (String, String) {
    let mut v4 = String::new();
    let mut v6 = String::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let Some((ip_str, pref_str)) = item.split_once('/') else {
            continue;
        };
        let ip_str = ip_str.trim();
        let Ok(pref) = pref_str.trim().parse::<u8>() else {
            continue;
        };
        if v4.is_empty() {
            if let Ok(addr4) = ip_str.parse::<std::net::Ipv4Addr>() {
                if pref <= 32 {
                    let ip_u32 = u32::from(addr4);
                    if (8..=29).contains(&pref) {
                        let mask = !0u32 << (32 - pref);
                        if (ip_u32 & !mask) == 0 {
                            let size: u32 = 1u32 << (32 - pref);
                            let from = 64u32.min(size / 2).max(2);
                            let span = size.saturating_sub(1).saturating_sub(from).max(1);
                            let offset = from + (rand::random::<u32>() % span);
                            let picked = std::net::Ipv4Addr::from(ip_u32 + offset);
                            v4 = format!("{picked}/{pref}");
                            continue;
                        }
                    }
                    v4 = format!("{addr4}/{pref}");
                    continue;
                }
            }
        }
        if v6.is_empty() {
            if let Ok(addr6) = ip_str.parse::<std::net::Ipv6Addr>() {
                if pref <= 128 {
                    let ip_u128 = u128::from(addr6);
                    if pref <= 120 {
                        let host_bits = 128 - (pref as u32);
                        let host_mask: u128 = if host_bits >= 128 {
                            u128::MAX
                        } else {
                            (1u128 << host_bits) - 1
                        };
                        if (ip_u128 & host_mask) == 0 {
                            let mut rnd = (rand::random::<u128>() & host_mask) | 2u128;
                            if (rnd & host_mask) == host_mask {
                                rnd &= !1u128;
                            }
                            let picked = std::net::Ipv6Addr::from(ip_u128 | (rnd & host_mask));
                            v6 = format!("{picked}/{pref}");
                            continue;
                        }
                    }
                    v6 = format!("{addr6}/{pref}");
                }
            }
        }
    }
    (v4, v6)
}

pub fn parse_duration_seconds(raw: &str, default_secs: f64) -> f64 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return default_secs;
    }
    if let Some(v) = s.strip_suffix("ms") {
        if let Ok(n) = v.parse::<f64>() {
            return n / 1000.0;
        }
    } else if let Some(v) = s.strip_suffix('s') {
        if let Ok(n) = v.parse::<f64>() {
            return n;
        }
    } else if let Some(v) = s.strip_suffix('m') {
        if let Ok(n) = v.parse::<f64>() {
            return n * 60.0;
        }
    } else if let Some(v) = s.strip_suffix('h') {
        if let Ok(n) = v.parse::<f64>() {
            return n * 3600.0;
        }
    } else if let Ok(n) = s.parse::<f64>() {
        return n;
    }
    default_secs
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TunnelStatsSnapshot {
    pub rtt_ms: f64,
    pub min_rtt_ms: f64,
    pub btlbw_mbps: f64,
    pub loss_pct: f64,
    pub max_wire: usize,
    pub delivered: u64,
    pub recovered: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub harq_nacks: u64,
    pub harq_answered: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TelemetrySnapshot {
    pub running: bool,
    pub active: String,
    pub transport: String,
    pub uptime_s: u64,
    pub version: String,
    #[serde(default)]
    pub pq_secured: bool,
    pub mem_headroom_mb: f64,
    pub stats: TunnelStatsSnapshot,
    pub paths: Vec<PathStat>,
    pub log_seq: u64,
    pub log_count: usize,
    pub log_cap: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LogsSnapshot {
    pub logs: Vec<String>,
    pub log_seq: u64,
    pub log_cap: usize,
}

struct RingState {
    buf: Vec<String>,
    head: usize,
    count: usize,
    seq: u64,
}

pub struct RingLogger {
    capacity: usize,
    state: Mutex<RingState>,
}

impl RingLogger {
    pub const DEFAULT_CAPACITY: usize = 120;
    const MAX_LINE_LEN: usize = 320;

    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            state: Mutex::new(RingState {
                buf: vec![String::new(); cap],
                head: 0,
                count: 0,
                seq: 0,
            }),
        }
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        let trimmed = msg.as_ref().trim();
        if trimmed.is_empty() {
            return;
        }
        let ts = chrono::Local::now().format("%H:%M:%S");
        let mut line = format!("{ts} {trimmed}");
        if line.chars().count() > Self::MAX_LINE_LEN {
            line = line.chars().take(Self::MAX_LINE_LEN).collect::<String>() + "…";
        }
        let mut st = self.state.lock();
        let h = st.head;
        st.buf[h] = line;
        st.head = (st.head + 1) % self.capacity;
        if st.count < self.capacity {
            st.count += 1;
        }
        st.seq = st.seq.wrapping_add(1);
    }

    pub fn meta(&self) -> (usize, u64, usize) {
        let st = self.state.lock();
        (st.count, st.seq, self.capacity)
    }

    pub fn snapshot(&self) -> LogsSnapshot {
        let st = self.state.lock();
        let mut out = Vec::with_capacity(st.count);
        let start = (st.head + self.capacity - st.count) % self.capacity;
        for i in 0..st.count {
            out.push(st.buf[(start + i) % self.capacity].clone());
        }
        LogsSnapshot {
            logs: out,
            log_seq: st.seq,
            log_cap: self.capacity,
        }
    }
}

#[derive(Debug, Error)]
pub enum TsubasaEngineError {
    #[error("{0}")]
    InvalidConfig(String),
    #[error("DNS 解析失败: {0}")]
    DnsFailed(String),
    #[error("套接字初始化失败: {0}")]
    SocketFailed(String),
    #[error("握手超时，服务器无响应")]
    HandshakeTimeout,
    #[error("协议版本不匹配（客户端需 Wire v2，服务端支持 v{peer_min}..=v{peer_max}，请升级服务端至 310.29+）")]
    UnsupportedVersion { peer_min: u8, peer_max: u8 },
    #[error("握手失败: {0}")]
    HandshakeFailed(String),
    #[error("连接已取消")]
    Cancelled,
}
