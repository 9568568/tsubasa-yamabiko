// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod dns_interceptor;
pub mod link_only;
pub mod no_http3;
pub mod refuse6;
pub mod split_rule_data;

pub use dns_interceptor::PacketDNSInterceptor;
pub use link_only::LinkOnlyFilter;
pub use no_http3::no_http3;
pub use refuse6::Refuser6;

use base64::Engine as _;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IPv4CIDR {
    pub network: u32,
    pub prefix_len: u8,
    pub mask: u32,
    pub end: u32,
}

impl IPv4CIDR {
    pub fn new(network: u32, prefix_len: u8) -> Self {
        let p = prefix_len.min(32);
        let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
        let net = network & m;
        Self {
            network: net,
            prefix_len: p,
            mask: m,
            end: net | !m,
        }
    }

    pub fn address(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn mask_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.mask)
    }

    pub fn cidr_string(&self) -> String {
        format!("{}/{}", self.address(), self.prefix_len)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingAction {
    Direct,
    Proxy,
    Block,
}

impl RoutingAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::Block => "block",
        }
    }

    pub fn display_title(self) -> &'static str {
        match self {
            Self::Direct => "直连",
            Self::Proxy => "代理",
            Self::Block => "拦截",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CustomRuleKind {
    Domain,
    Suffix,
    Keyword,
    Cidr,
    Port,
}

impl CustomRuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Suffix => "suffix",
            Self::Keyword => "keyword",
            Self::Cidr => "cidr",
            Self::Port => "port",
        }
    }
}

/// Unified 3-field routing rule (`kind,what,action`), aligned with upstream `yamabiko v313.70` `docs/routing.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRule {
    pub kind: CustomRuleKind,
    pub what: String,
    pub action: RoutingAction,
    pub cidr: Option<IPv4CIDR>,
    pub port_range: Option<RangeInclusive<u16>>,
}

impl CustomRule {
    pub fn canonical_line(&self) -> String {
        format!("{},{},{}", self.kind.as_str(), self.what, self.action.as_str())
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            return None;
        }
        if let Some((before, _)) = line.split_once('#') {
            line = before.trim();
            if line.is_empty() {
                return None;
            }
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return None;
        }
        let raw_kind = parts[0].to_ascii_lowercase();
        let raw_what = parts[1].to_ascii_lowercase();
        let raw_action = parts[2].to_ascii_lowercase();
        if raw_what.is_empty() {
            return None;
        }

        let action = match raw_action.as_str() {
            "direct" => RoutingAction::Direct,
            "proxy" => RoutingAction::Proxy,
            "block" | "reject" => RoutingAction::Block,
            _ => return None,
        };

        match raw_kind.as_str() {
            "domain" | "full" => {
                let norm = SplitRules::normalize_domain_rule(&raw_what)?;
                Some(Self {
                    kind: CustomRuleKind::Domain,
                    what: norm,
                    action,
                    cidr: None,
                    port_range: None,
                })
            }
            "suffix" | "domain-suffix" => {
                let norm = SplitRules::normalize_domain_rule(&raw_what)?;
                Some(Self {
                    kind: CustomRuleKind::Suffix,
                    what: norm,
                    action,
                    cidr: None,
                    port_range: None,
                })
            }
            "keyword" | "domain-keyword" => {
                if raw_what.contains(' ') || raw_what.contains('/') {
                    return None;
                }
                Some(Self {
                    kind: CustomRuleKind::Keyword,
                    what: raw_what,
                    action,
                    cidr: None,
                    port_range: None,
                })
            }
            "cidr" | "ip-cidr" | "ip" => {
                let parsed = SplitRules::parse_ipv4_cidr(&raw_what)?;
                Some(Self {
                    kind: CustomRuleKind::Cidr,
                    what: parsed.cidr_string(),
                    action,
                    cidr: Some(parsed),
                    port_range: None,
                })
            }
            "port" => {
                if let Some((lo_s, hi_s)) = raw_what.split_once('-') {
                    let lo: u16 = lo_s.trim().parse().ok()?;
                    let hi: u16 = hi_s.trim().parse().ok()?;
                    if lo == 0 || lo > hi {
                        return None;
                    }
                    Some(Self {
                        kind: CustomRuleKind::Port,
                        what: format!("{lo}-{hi}"),
                        action,
                        cidr: None,
                        port_range: Some(lo..=hi),
                    })
                } else {
                    let p: u16 = raw_what.parse().ok()?;
                    if p == 0 {
                        return None;
                    }
                    Some(Self {
                        kind: CustomRuleKind::Port,
                        what: p.to_string(),
                        action,
                        cidr: None,
                        port_range: Some(p..=p),
                    })
                }
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatchResult {
    pub action: Option<RoutingAction>,
    pub matched_rule: String,
}

impl RuleMatchResult {
    pub fn new(action: Option<RoutingAction>, matched_rule: impl Into<String>) -> Self {
        Self {
            action,
            matched_rule: matched_rule.into(),
        }
    }
}

#[derive(Default, Clone)]
struct CustomRuleSet {
    raw_rules: Vec<String>,
    legacy_direct: HashSet<String>,
    legacy_proxy: HashSet<String>,
    exact_domains: HashMap<String, (RoutingAction, String)>,
    suffixes: HashMap<String, (RoutingAction, String)>,
    keywords: Vec<(String, RoutingAction, String)>,
    /// Sorted narrowest-first (`prefix_len` desc).
    cidrs: Vec<(IPv4CIDR, RoutingAction, String)>,
    ports: Vec<(RangeInclusive<u16>, RoutingAction, String)>,
}

struct TableSnapshot {
    all_cidrs: Vec<IPv4CIDR>,
    starts: Vec<u32>,
    ends: Vec<u32>,
    version: String,
    packed_base64: String,
}

/// Standard local-network DNS suffixes (`tsubasa v313.90`, matching upstream `names.Kept()`).
/// Note: `.internal` is intentionally excluded here because Mesh resolves `*.internal` first
/// (with unknown `*.internal` falling back to local DNS without remote tunnel fallback).
pub const LOCAL_NETWORK_DOMAINS: &[&str] = &[
    "lan",
    "home",
    "corp",
    "local",
    "intranet",
    "private",
    "localdomain",
    "home.arpa",
];

/// Returns `true` when `raw_host` belongs to a local-network domain (`LOCAL_NETWORK_DOMAINS`,
/// e.g. `router.lan`, `printer.local`, `nas.home.arpa`), excluding `.internal` (handled first by Mesh).
pub fn is_local_network_domain(raw_host: &str) -> bool {
    let host = raw_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    for &suffix in LOCAL_NETWORK_DOMAINS {
        if let Some(prefix) = host.strip_suffix(suffix) {
            if prefix.is_empty() || prefix.ends_with('.') {
                return true;
            }
        }
    }
    false
}

/// Non-public / reserved IPv4 ranges that must NEVER appear in downloaded direct-bypass rules.
const DISALLOWED_PUBLIC_CIDRS: &[(u32, u8)] = &[
    (0x0000_0000, 8),  // 0.0.0.0/8 default / "this network"
    (0x0A00_0000, 8),  // 10.0.0.0/8 RFC 1918
    (0x6440_0000, 10), // 100.64.0.0/10 CGNAT
    (0x7F00_0000, 8),  // 127.0.0.0/8 loopback
    (0xA9FE_0000, 16), // 169.254.0.0/16 link-local
    (0xAC10_0000, 12), // 172.16.0.0/12 RFC 1918
    (0xC000_0000, 24), // 192.0.0.0/24 IETF protocol assignments
    (0xC000_0200, 24), // 192.0.2.0/24 TEST-NET-1
    (0xC0A8_0000, 16), // 192.168.0.0/16 RFC 1918
    (0xC612_0000, 15), // 198.18.0.0/15 benchmarking / fake-IP
    (0xC633_6400, 24), // 198.51.100.0/24 TEST-NET-2
    (0xCB00_7100, 24), // 203.0.113.0/24 TEST-NET-3
    (0xE000_0000, 4),  // 224.0.0.0/4 multicast
    (0xF000_0000, 4),  // 240.0.0.0/4 reserved / broadcast
];

/// Pure Rust rule-mode IPv4 CIDR (`gaoyifan/china-operator-ip`, MIT License)
/// and unified `domain`/`suffix`/`keyword`/`cidr`/`port` rule engine (`direct`/`proxy`/`block`)
/// with hot-reload & 7-day CDN refresh.
pub struct SplitRules {
    table: RwLock<TableSnapshot>,
    custom: RwLock<CustomRuleSet>,
    has_ip_or_port_block: AtomicBool,
    direct_domains: HashSet<String>,
    proxy_domains: HashSet<String>,
    strict_privacy_dns: AtomicBool,
}

impl SplitRules {
    pub const DOMESTIC_DNS_SERVERS: &'static [&'static str] = &["223.5.5.5", "119.29.29.29"];
    pub const RULE_UPDATE_URLS: &'static [&'static str] = &[
        "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
        "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt",
    ];
    pub const MIN_PUBLIC_PREFIX_LEN: u8 = 8;

    /// Canonical overseas fast-path suffix list (100% parity across Apple, Android & Windows;
    /// generated by `scripts/update-rules.py` into `split_rule_data::PROXY_DOMAIN_SUFFIXES`).
    /// Matched domains skip plaintext domestic DNS probing completely and resolve solely through the encrypted tunnel.
    pub const PROXY_DOMAIN_SUFFIXES: &'static [&'static str] = split_rule_data::PROXY_DOMAIN_SUFFIXES;

    pub fn shared() -> &'static SplitRules {
        static INSTANCE: OnceLock<SplitRules> = OnceLock::new();
        INSTANCE.get_or_init(SplitRules::new_from_embedded)
    }

    pub fn new_from_embedded() -> Self {
        let cidrs = Self::decode_packed_base64(split_rule_data::PACKED_CIDRS_BASE64);
        let starts = cidrs.iter().map(|c| c.network).collect();
        let ends = cidrs.iter().map(|c| c.end).collect();
        let snap = TableSnapshot {
            all_cidrs: cidrs,
            starts,
            ends,
            version: split_rule_data::RULE_VERSION.to_string(),
            packed_base64: split_rule_data::PACKED_CIDRS_BASE64.to_string(),
        };
        let direct_domains = split_rule_data::DIRECT_DOMAIN_SUFFIXES
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let proxy_domains = Self::PROXY_DOMAIN_SUFFIXES
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        Self {
            table: RwLock::new(snap),
            custom: RwLock::new(CustomRuleSet::default()),
            has_ip_or_port_block: AtomicBool::new(false),
            direct_domains,
            proxy_domains,
            strict_privacy_dns: AtomicBool::new(false),
        }
    }

    /// Parses an IPv4 CIDR (`a.b.c.d/p`) or plain IPv4 (`a.b.c.d` -> `/32`).
    pub fn parse_ipv4_cidr(raw: &str) -> Option<IPv4CIDR> {
        let trimmed = raw.trim();
        if let Some((ip_str, pref_str)) = trimmed.split_once('/') {
            let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
            let pref: u8 = pref_str.trim().parse().ok()?;
            if pref > 32 {
                return None;
            }
            return Some(IPv4CIDR::new(u32::from(ip), pref));
        }
        let ip: Ipv4Addr = trimmed.parse().ok()?;
        Some(IPv4CIDR::new(u32::from(ip), 32))
    }

    /// Parses newline-delimited unified rules (`kind,what,action`) and reports any invalid lines.
    pub fn parse_rules_text(raw: &str) -> (Vec<String>, Vec<String>) {
        let mut seen = HashSet::new();
        let mut valid = Vec::new();
        let mut invalid = Vec::new();
        for raw_line in raw.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            if let Some(rule) = CustomRule::parse(trimmed) {
                let canon = rule.canonical_line();
                if seen.insert(canon.clone()) {
                    valid.push(canon);
                }
            } else {
                invalid.push(trimmed.to_string());
            }
        }
        (valid, invalid)
    }

    /// Normalizes a user-entered domain pattern (e.g. `" *.Example.COM. "` -> `"example.com"`).
    pub fn normalize_domain_rule(raw: &str) -> Option<String> {
        let mut s = raw.trim().to_ascii_lowercase();
        while let Some(rest) = s.strip_prefix("*.") {
            s = rest.to_string();
        }
        while let Some(rest) = s.strip_prefix('.') {
            s = rest.to_string();
        }
        while s.ends_with('.') {
            s.pop();
        }
        if s.is_empty() || s.contains(' ') || s.contains('/') || s.contains(':') {
            return None;
        }
        Some(s)
    }

    /// Parses newline/comma/semicolon-separated domain rules into a deduplicated list.
    pub fn parse_domain_rule_list(raw: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for token in raw.split(|c: char| matches!(c, '\r' | '\n' | ',' | ';' | ' ' | '\t')) {
            if let Some(norm) = Self::normalize_domain_rule(token) {
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
            }
        }
        out
    }

    fn compile_custom_rule_set(
        lines: &[String],
        legacy_direct: HashSet<String>,
        legacy_proxy: HashSet<String>,
    ) -> CustomRuleSet {
        let mut set = CustomRuleSet {
            legacy_direct,
            legacy_proxy,
            ..CustomRuleSet::default()
        };
        let mut seen = HashSet::new();
        for line in lines {
            let Some(r) = CustomRule::parse(line) else {
                continue;
            };
            let canon = r.canonical_line();
            if !seen.insert(canon.clone()) {
                continue;
            }
            set.raw_rules.push(canon.clone());
            match r.kind {
                CustomRuleKind::Domain => {
                    set.exact_domains
                        .entry(r.what)
                        .or_insert((r.action, canon));
                }
                CustomRuleKind::Suffix => {
                    set.suffixes.entry(r.what).or_insert((r.action, canon));
                }
                CustomRuleKind::Keyword => {
                    set.keywords.push((r.what, r.action, canon));
                }
                CustomRuleKind::Cidr => {
                    if let Some(cidr) = r.cidr {
                        set.cidrs.push((cidr, r.action, canon));
                    }
                }
                CustomRuleKind::Port => {
                    if let Some(pr) = r.port_range {
                        set.ports.push((pr, r.action, canon));
                    }
                }
            }
        }
        // Narrowest CIDR wins first (matching upstream v313.70 `docs/routing.md`).
        set.cidrs.sort_by(|a, b| b.0.prefix_len.cmp(&a.0.prefix_len));
        set
    }

    /// Installs user-defined unified rules (`kind,what,action`) alongside legacy direct/proxy domain lists.
    pub fn set_custom_rules(
        &self,
        lines: &[String],
        legacy_direct: &[String],
        legacy_proxy: &[String],
    ) {
        let norm_direct: HashSet<String> = legacy_direct
            .iter()
            .filter_map(|s| Self::normalize_domain_rule(s))
            .collect();
        let norm_proxy: HashSet<String> = legacy_proxy
            .iter()
            .filter_map(|s| Self::normalize_domain_rule(s))
            .collect();
        let set = Self::compile_custom_rule_set(lines, norm_direct, norm_proxy);
        let has_block = set.cidrs.iter().any(|(_, a, _)| *a == RoutingAction::Block)
            || set.ports.iter().any(|(_, a, _)| *a == RoutingAction::Block);
        *self.custom.write() = set;
        self.has_ip_or_port_block
            .store(has_block, Ordering::Release);
    }

    /// Installs legacy user-defined direct/proxy domain overrides while preserving any unified `custom_rules`.
    pub fn set_custom_domains(&self, direct: &[String], proxy: &[String]) {
        let existing = self.custom.read().raw_rules.clone();
        self.set_custom_rules(&existing, direct, proxy);
    }

    pub fn custom_rule_count(&self) -> usize {
        let st = self.custom.read();
        st.raw_rules.len() + st.legacy_direct.len() + st.legacy_proxy.len()
    }

    /// Lock-free O(1) check used by the packet fast path in `TsubasaEngine::push_packets`.
    #[inline]
    pub fn has_ip_or_port_block_rules(&self) -> bool {
        self.has_ip_or_port_block.load(Ordering::Acquire)
    }

    pub fn strict_privacy_dns(&self) -> bool {
        self.strict_privacy_dns.load(Ordering::Acquire)
    }

    pub fn set_strict_privacy_dns(&self, enabled: bool) {
        self.strict_privacy_dns.store(enabled, Ordering::Release);
    }

    /// Returns `true` iff `cidr` is a safe public unicast route (`prefix_len >= 8` and does NOT
    /// overlap default routes, RFC 1918, loopback, link-local, CGNAT, test-nets, or multicast/reserved).
    pub fn is_safe_public_route_cidr(cidr: IPv4CIDR) -> bool {
        if cidr.prefix_len < Self::MIN_PUBLIC_PREFIX_LEN || cidr.prefix_len > 32 {
            return false;
        }
        if Self::is_local_or_private_ipv4(cidr.network) || Self::is_local_or_private_ipv4(cidr.end)
        {
            return false;
        }
        for &(net, pref) in DISALLOWED_PUBLIC_CIDRS {
            let blocked = IPv4CIDR::new(net, pref);
            if cidr.network <= blocked.end && cidr.end >= blocked.network {
                return false;
            }
        }
        true
    }

    pub fn rule_version(&self) -> String {
        self.table.read().version.clone()
    }

    pub fn cidr_count(&self) -> usize {
        self.table.read().all_cidrs.len()
    }

    pub fn current_packed_base64(&self) -> String {
        self.table.read().packed_base64.clone()
    }

    pub fn apply_packed_base64(&self, b64: &str, version: &str) -> Option<usize> {
        let mut cidrs = Self::decode_packed_base64(b64);
        if cidrs.len() < 2000 || cidrs.len() > 25000 {
            return None;
        }
        if !cidrs.iter().all(|&c| Self::is_safe_public_route_cidr(c)) {
            return None;
        }
        cidrs.sort_by_key(|c| c.network);
        let count = cidrs.len();
        let starts = cidrs.iter().map(|c| c.network).collect();
        let ends = cidrs.iter().map(|c| c.end).collect();
        let ver = if version.trim().is_empty() {
            Self::today_iso()
        } else {
            version.trim().to_string()
        };
        *self.table.write() = TableSnapshot {
            all_cidrs: cidrs,
            starts,
            ends,
            version: ver,
            packed_base64: b64.to_string(),
        };
        Some(count)
    }

    pub fn parse_and_pack_cidr_text(text: &str) -> Option<(String, usize)> {
        let mut cidrs = Vec::with_capacity(4500);
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.contains(':') {
                continue;
            }
            let Some((ip_str, pref_str)) = line.split_once('/') else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(pref) = pref_str.parse::<u8>() else {
                continue;
            };
            // Fail closed on default routes or over-broad hijack prefixes (< /8).
            if pref < Self::MIN_PUBLIC_PREFIX_LEN || pref > 32 {
                return None;
            }
            let cidr = IPv4CIDR::new(u32::from(ip), pref);
            if !Self::is_safe_public_route_cidr(cidr) {
                return None;
            }
            cidrs.push(cidr);
        }
        if cidrs.len() < 2000 || cidrs.len() > 25000 {
            return None;
        }
        cidrs.sort_by_key(|c| c.network);
        let mut bytes = Vec::with_capacity(cidrs.len() * 5);
        for c in &cidrs {
            bytes.extend_from_slice(&c.network.to_be_bytes());
            bytes.push(c.prefix_len);
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Some((b64, cidrs.len()))
    }

    pub async fn refresh_from_remote(&self) -> Result<(String, usize, String), String> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(18))
            .user_agent("Yamabiko/3.3")
            .build()
            .map_err(|e| format!("HTTP 客户端初始化失败: {e}"))?;

        let mut last_err = String::from("规则拉取失败，请检查网络");
        for &url in Self::RULE_UPDATE_URLS {
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(text) = resp.text().await {
                        if let Some((packed, _)) = Self::parse_and_pack_cidr_text(&text) {
                            let ver = Self::today_iso();
                            if let Some(applied) = self.apply_packed_base64(&packed, &ver) {
                                return Ok((ver, applied, packed));
                            }
                        }
                    }
                }
                Ok(resp) => {
                    last_err = format!("HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(last_err)
    }

    /// Evaluates a hostname against unified rules + built-in suffix sets using upstream v313.70 specificity:
    /// `domain` (exact) > longest `suffix` (custom) > legacy custom overrides > `keyword` > built-in proxy/direct.
    pub fn evaluate_domain(&self, raw_host: &str) -> RuleMatchResult {
        let custom = self.custom.read();
        self.evaluate_domain_with_custom(raw_host, &custom)
    }

    /// Evaluates ONLY custom domain rules (`domain` > longest `suffix` > legacy > `keyword`),
    /// returning `None` if no custom domain rule matched so callers can check `port` before built-in lists.
    fn evaluate_domain_custom_only(
        raw_host: &str,
        custom: &CustomRuleSet,
    ) -> Result<Option<RuleMatchResult>, RuleMatchResult> {
        let mut host = raw_host.trim().to_ascii_lowercase();
        while host.ends_with('.') {
            host.pop();
        }
        if host.is_empty() {
            return Err(RuleMatchResult::new(None, "无效域名"));
        }

        // 1. Exact domain rule
        if let Some((act, canon)) = custom.exact_domains.get(&host) {
            return Ok(Some(RuleMatchResult::new(Some(*act), canon.clone())));
        }

        // 2. Longest suffix rule in unified custom_rules (walking full host -> shortest parent)
        if !custom.suffixes.is_empty() {
            if let Some((act, canon)) = custom.suffixes.get(&host) {
                return Ok(Some(RuleMatchResult::new(Some(*act), canon.clone())));
            }
            let mut rest = host.as_str();
            while let Some((_, tail)) = rest.split_once('.') {
                if tail.is_empty() {
                    break;
                }
                if let Some((act, canon)) = custom.suffixes.get(tail) {
                    return Ok(Some(RuleMatchResult::new(Some(*act), canon.clone())));
                }
                rest = tail;
            }
        }

        // 3. Legacy custom domain overrides (proxy > direct)
        if !custom.legacy_proxy.is_empty() {
            if let Some(matched) = Self::matched_suffix(&custom.legacy_proxy, &host) {
                return Ok(Some(RuleMatchResult::new(
                    Some(RoutingAction::Proxy),
                    format!("suffix,{matched},proxy"),
                )));
            }
        }
        if !custom.legacy_direct.is_empty() {
            if let Some(matched) = Self::matched_suffix(&custom.legacy_direct, &host) {
                return Ok(Some(RuleMatchResult::new(
                    Some(RoutingAction::Direct),
                    format!("suffix,{matched},direct"),
                )));
            }
        }

        // 4. First matching keyword rule in written order
        for (kw, act, canon) in &custom.keywords {
            if host.contains(kw.as_str()) {
                return Ok(Some(RuleMatchResult::new(Some(*act), canon.clone())));
            }
        }

        Ok(None)
    }

    #[inline]
    pub fn is_local_network_domain(raw_host: &str) -> bool {
        is_local_network_domain(raw_host)
    }

    fn evaluate_domain_builtin(&self, host: &str) -> RuleMatchResult {
        if is_local_network_domain(host) {
            return RuleMatchResult::new(Some(RoutingAction::Direct), "本地网络域名");
        }
        if let Some(matched) = Self::matched_suffix(&self.proxy_domains, host) {
            return RuleMatchResult::new(
                Some(RoutingAction::Proxy),
                format!("内置代理后缀 ({matched})"),
            );
        }
        if let Some(matched) = Self::matched_suffix(&self.direct_domains, host) {
            return RuleMatchResult::new(
                Some(RoutingAction::Direct),
                format!("内置直连后缀 ({matched})"),
            );
        }
        RuleMatchResult::new(None, "默认智能分流")
    }

    fn evaluate_domain_with_custom(
        &self,
        raw_host: &str,
        custom: &CustomRuleSet,
    ) -> RuleMatchResult {
        match Self::evaluate_domain_custom_only(raw_host, custom) {
            Err(invalid) => invalid,
            Ok(Some(hit)) => hit,
            Ok(None) => {
                let mut host = raw_host.trim().to_ascii_lowercase();
                while host.ends_with('.') {
                    host.pop();
                }
                self.evaluate_domain_builtin(&host)
            }
        }
    }

    /// Evaluates an IPv4 address + optional port against custom CIDR (narrowest first),
    /// custom port, local/private ranges, and built-in CN CIDRs.
    pub fn evaluate_ipv4(&self, host_ip: u32, port: u16) -> RuleMatchResult {
        let custom = self.custom.read();
        self.evaluate_ipv4_with_custom(host_ip, port, &custom)
    }

    fn evaluate_ipv4_with_custom(
        &self,
        host_ip: u32,
        port: u16,
        custom: &CustomRuleSet,
    ) -> RuleMatchResult {
        for (cidr, act, canon) in &custom.cidrs {
            if host_ip >= cidr.network && host_ip <= cidr.end {
                return RuleMatchResult::new(Some(*act), canon.clone());
            }
        }
        if port > 0 {
            for (pr, act, canon) in &custom.ports {
                if pr.contains(&port) {
                    return RuleMatchResult::new(Some(*act), canon.clone());
                }
            }
        }
        if Self::is_local_or_private_ipv4(host_ip) {
            return RuleMatchResult::new(Some(RoutingAction::Direct), "本地/私有网段");
        }
        if self.is_built_in_cn_ipv4(host_ip) {
            return RuleMatchResult::new(Some(RoutingAction::Direct), "内置中国 IP 段");
        }
        RuleMatchResult::new(Some(RoutingAction::Proxy), "默认走代理")
    }

    /// Evaluates a host (domain or IPv4 literal) + optional port with full upstream v313.70 specificity:
    /// `domain` > longest `suffix` > legacy custom domains > `keyword` > narrowest `cidr` > `port` > built-in CN/proxy lists.
    pub fn evaluate_host(&self, raw_host: &str, port: u16) -> Option<RoutingAction> {
        let host = raw_host
            .trim()
            .trim_matches(|c| matches!(c, '[' | ']' | ' ' | '\t' | '\r' | '\n'))
            .to_ascii_lowercase();
        let custom = self.custom.read();
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return self
                .evaluate_ipv4_with_custom(u32::from(ip), port, &custom)
                .action;
        }
        match Self::evaluate_domain_custom_only(&host, &custom) {
            Err(_) => return None,
            Ok(Some(hit)) => return hit.action,
            Ok(None) => {}
        }
        if port > 0 {
            for (pr, act, _) in &custom.ports {
                if pr.contains(&port) {
                    return Some(*act);
                }
            }
        }
        let mut clean = host;
        while clean.ends_with('.') {
            clean.pop();
        }
        self.evaluate_domain_builtin(&clean).action
    }

    /// Interactive rule tester (`Settings -> Rules`): accepts URL, `host:port`, `ipv4:port`, domain, or IPv4.
    /// Pass `draft_rules = Some(&lines)` to preview unsaved editor lines live before saving.
    pub fn test_target(&self, raw_input: &str, draft_rules: Option<&[String]>) -> RuleMatchResult {
        let mut s = raw_input.trim().to_string();
        if s.is_empty() {
            return RuleMatchResult::new(None, "请输入域名或 IP");
        }
        if s.contains("://") {
            if let Ok(u) = url::Url::parse(&s) {
                if let Some(h) = u.host_str() {
                    let p = u.port_or_known_default().unwrap_or(443);
                    s = format!("{h}:{p}");
                }
            }
        }
        let mut host = s.as_str();
        let mut port: u16 = 0;
        if let Some((h, p_str)) = s.rsplit_once(':') {
            if !s.contains(']') {
                if let Ok(p) = p_str.parse::<u16>() {
                    host = h;
                    port = p;
                }
            }
        }
        let clean_host = host
            .trim()
            .trim_matches(|c| matches!(c, '[' | ']'))
            .to_ascii_lowercase();

        let eval_with = |custom: &CustomRuleSet| -> RuleMatchResult {
            if let Ok(ip) = clean_host.parse::<Ipv4Addr>() {
                return self.evaluate_ipv4_with_custom(u32::from(ip), port, custom);
            }
            match Self::evaluate_domain_custom_only(&clean_host, custom) {
                Err(invalid) => return invalid,
                Ok(Some(hit)) => return hit,
                Ok(None) => {}
            }
            if port > 0 {
                for (pr, act, canon) in &custom.ports {
                    if pr.contains(&port) {
                        return RuleMatchResult::new(Some(*act), canon.clone());
                    }
                }
            }
            let mut stripped = clean_host.clone();
            while stripped.ends_with('.') {
                stripped.pop();
            }
            self.evaluate_domain_builtin(&stripped)
        };

        if let Some(draft) = draft_rules {
            let compiled = Self::compile_custom_rule_set(draft, HashSet::new(), HashSet::new());
            eval_with(&compiled)
        } else {
            let custom = self.custom.read();
            eval_with(&custom)
        }
    }

    pub fn is_blocked_domain(&self, raw_host: &str) -> bool {
        self.evaluate_domain(raw_host).action == Some(RoutingAction::Block)
    }

    pub fn is_blocked_ipv4(&self, host_ip: u32, port: u16) -> bool {
        if !self.has_ip_or_port_block.load(Ordering::Acquire) {
            return false;
        }
        let custom = self.custom.read();
        for (cidr, act, _) in &custom.cidrs {
            if host_ip >= cidr.network && host_ip <= cidr.end {
                return *act == RoutingAction::Block;
            }
        }
        if port > 0 {
            for (pr, act, _) in &custom.ports {
                if pr.contains(&port) {
                    return *act == RoutingAction::Block;
                }
            }
        }
        false
    }

    fn is_built_in_cn_ipv4(&self, host_ip: u32) -> bool {
        if Self::is_local_or_private_ipv4(host_ip) {
            return false;
        }
        let st = self.table.read();
        let n = st.starts.len();
        if n == 0 {
            return false;
        }
        let mut lo = 0usize;
        let mut hi = n - 1;
        while lo <= hi {
            let mid = (lo + hi) >> 1;
            if host_ip < st.starts[mid] {
                if mid == 0 {
                    return false;
                }
                hi = mid - 1;
            } else if host_ip > st.ends[mid] {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        false
    }

    /// O(log n) binary search against all merged IPv4 CIDRs (~30 ns), honoring custom `cidr` overrides.
    /// Rejects private/loopback/unspecified/multicast so Smart-DNS never accepts poisoned answers.
    pub fn is_direct_public_ipv4(&self, host_ip: u32) -> bool {
        if Self::is_local_or_private_ipv4(host_ip) {
            return false;
        }
        {
            let custom = self.custom.read();
            for (cidr, act, _) in &custom.cidrs {
                if host_ip >= cidr.network && host_ip <= cidr.end {
                    return *act == RoutingAction::Direct;
                }
            }
        }
        self.is_built_in_cn_ipv4(host_ip)
    }

    pub fn is_direct_domain(&self, raw_host: &str) -> bool {
        self.evaluate_domain(raw_host).action == Some(RoutingAction::Direct)
    }

    pub fn is_proxy_domain(&self, raw_host: &str) -> bool {
        self.evaluate_domain(raw_host).action == Some(RoutingAction::Proxy)
    }

    fn matched_suffix<'a>(set: &HashSet<String>, host: &'a str) -> Option<&'a str> {
        if host.is_empty() {
            return None;
        }
        if set.contains(host) {
            return Some(host);
        }
        let mut rest = host;
        while let Some((_, tail)) = rest.split_once('.') {
            if tail.is_empty() {
                break;
            }
            if set.contains(tail) {
                return Some(tail);
            }
            rest = tail;
        }
        None
    }

    /// Subtracts `exclude` from `base` via binary prefix splitting (returns 0..32 non-overlapping CIDRs).
    pub fn subtract_cidr(base: IPv4CIDR, exclude: IPv4CIDR) -> Vec<IPv4CIDR> {
        if base.end < exclude.network || exclude.end < base.network {
            return vec![base];
        }
        if exclude.network <= base.network && exclude.end >= base.end {
            return Vec::new();
        }
        if base.prefix_len >= 32 {
            return Vec::new();
        }
        let next_prefix = base.prefix_len + 1;
        let half_size: u32 = 1u32 << (32 - next_prefix);
        let left = IPv4CIDR::new(base.network, next_prefix);
        let right = IPv4CIDR::new(base.network.wrapping_add(half_size), next_prefix);
        let mut out = Self::subtract_cidr(left, exclude);
        out.extend(Self::subtract_cidr(right, exclude));
        out
    }

    pub fn bypass_cidrs(&self, max_prefix_len: u8) -> Vec<IPv4CIDR> {
        let base = self.table.read().all_cidrs.clone();
        let mut out: Vec<IPv4CIDR> = if max_prefix_len >= 32 {
            base
        } else {
            base.into_iter()
                .filter(|c| c.prefix_len <= max_prefix_len)
                .collect()
        };
        let custom_cidrs = self.custom.read().cidrs.clone();
        if !custom_cidrs.is_empty() {
            // Subtract custom proxy/block CIDRs so they enter TUN instead of bypassing out the kernel.
            for &(cidr, act, _) in &custom_cidrs {
                if act != RoutingAction::Direct {
                    let mut next = Vec::with_capacity(out.len());
                    for existing in out {
                        next.extend(Self::subtract_cidr(existing, cidr));
                    }
                    out = next;
                }
            }
            // Append custom safe public direct CIDRs (carving out any narrower custom proxy/block override).
            for &(cidr, act, _) in &custom_cidrs {
                if act == RoutingAction::Direct && Self::is_safe_public_route_cidr(cidr) {
                    let mut frags = vec![cidr];
                    for &(other, other_act, _) in &custom_cidrs {
                        if other_act != RoutingAction::Direct && other.prefix_len > cidr.prefix_len {
                            let mut next = Vec::new();
                            for f in frags {
                                next.extend(Self::subtract_cidr(f, other));
                            }
                            frags = next;
                        }
                    }
                    for f in frags {
                        if !out.iter().any(|c| f.network >= c.network && f.end <= c.end) {
                            out.push(f);
                        }
                    }
                }
            }
        }
        for &dns in Self::DOMESTIC_DNS_SERVERS {
            if let Ok(ip) = dns.parse::<Ipv4Addr>() {
                let u = u32::from(ip);
                if !out.iter().any(|c| u >= c.network && u <= c.end) {
                    out.push(IPv4CIDR::new(u, 32));
                }
            }
        }
        out
    }

    pub fn virtual_dns_ip(tun_addr_cidr: &str) -> Ipv4Addr {
        let mut parts = tun_addr_cidr.split('/');
        let local_ip = parts
            .next()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(10, 9, 0, 42));
        let prefix = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(24)
            .clamp(8, 30);
        let mask: u32 = !0u32 << (32 - prefix);
        let ip_u = u32::from(local_ip);
        let net = ip_u & mask;
        let bcast = net | !mask;
        let cand = bcast - 1;
        if cand != ip_u && cand != (net | 1) {
            Ipv4Addr::from(cand)
        } else {
            Ipv4Addr::from(bcast - 2)
        }
    }

    pub fn is_local_or_private_ipv4(ip: u32) -> bool {
        let a = (ip >> 24) & 0xFF;
        let b = (ip >> 16) & 0xFF;
        if a == 0 || a == 127 || a == 10 {
            return true;
        }
        if a == 172 && (16..=31).contains(&b) {
            return true;
        }
        if a == 192 && b == 168 {
            return true;
        }
        if a == 169 && b == 254 {
            return true;
        }
        if a == 100 && (64..=127).contains(&b) {
            return true;
        }
        if a == 198 && (b == 18 || b == 19) {
            return true;
        }
        a >= 224
    }

    fn decode_packed_base64(b64: &str) -> Vec<IPv4CIDR> {
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return Vec::new();
        };
        let count = raw.len() / 5;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * 5;
            let ip = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            out.push(IPv4CIDR::new(ip, raw[off + 4]));
        }
        out
    }

    fn today_iso() -> String {
        chrono::Local::now().format("%Y-%m-%d").to_string()
    }
}

#[cfg(test)]
pub(crate) fn shared_rules_test_lock() -> parking_lot::MutexGuard<'static, ()> {
    static LOCK: OnceLock<parking_lot::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| parking_lot::Mutex::new(())).lock()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_rules_proxy_suffixes_and_prefix_guards() {
        assert_eq!(SplitRules::PROXY_DOMAIN_SUFFIXES.len(), split_rule_data::PROXY_DOMAIN_SUFFIXES.len());
        assert!(SplitRules::PROXY_DOMAIN_SUFFIXES.len() >= 200);
        let rules = SplitRules::shared();
        assert!(rules.is_proxy_domain("openai.com"));
        assert!(rules.is_proxy_domain("api.openai.com."));
        assert!(rules.is_proxy_domain("sub.github.com"));
        assert!(rules.is_proxy_domain("www.speedtest.net"));
        assert!(rules.is_proxy_domain("speed.cloudflare.com"));
        assert!(!rules.is_proxy_domain("baidu.com"));
        assert!(rules.is_direct_domain("www.baidu.com"));
        assert!(rules.is_direct_domain("chat.deepseek.com"));

        // Verify gaoyifan china.txt URLs (no Loyalsoldier)
        for &u in SplitRules::RULE_UPDATE_URLS {
            assert!(u.contains("gaoyifan/china-operator-ip"));
            assert!(u.ends_with("china.txt"));
            assert!(!u.contains("Loyalsoldier"));
        }

        // Security guards reject < /8, default, RFC1918, loopback, link-local, CGNAT
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0, 0)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0, 1)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0x8000_0000, 1)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0x0100_0000, 7)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0x0A00_0000, 8)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0xAC10_0000, 12)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0xC0A8_0000, 16)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0x7F00_0000, 8)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0xA9FE_0000, 16)));
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0x6440_0000, 10)));
        // A /8 that contains CGNAT (100.0.0.0/8) must also be rejected
        assert!(!SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(0x6400_0000, 8)));
        // Valid public China CIDR passes
        assert!(SplitRules::is_safe_public_route_cidr(IPv4CIDR::new(
            u32::from(Ipv4Addr::new(1, 2, 4, 0)),
            24
        )));

        // Poisoned cn.txt with 0.0.0.0/1 must be rejected even with 2500 valid lines
        let mut poisoned = String::new();
        for i in 0..2500u32 {
            let a = 11 + ((i >> 8) as u8);
            let b = (i & 0xFF) as u8;
            poisoned.push_str(&format!("{a}.{b}.0.0/16\n"));
        }
        assert!(SplitRules::parse_and_pack_cidr_text(&poisoned).is_some());
        poisoned.push_str("0.0.0.0/1\n");
        assert!(SplitRules::parse_and_pack_cidr_text(&poisoned).is_none());
    }

    #[test]
    fn unified_custom_rules_parsing_specificity_tester_and_bypass_carveout() {
        let rules = SplitRules::new_from_embedded();
        assert!(!rules.has_ip_or_port_block_rules());

        // 1. Parse multiline unified text with aliases, comments, deduplication, and invalid lines.
        let raw = r#"
            # Comment line
            // Double-slash comment
            full,ads.example.com,reject # inline comment
            domain-suffix,example.com,direct
            suffix,sub.example.com,proxy
            domain-keyword,tracker,block
            ip-cidr,1.1.1.0/24,direct
            ip,1.1.1.1,block
            cidr,114.114.114.114/32,proxy
            port,25,block
            port,8000-8080,direct
            bad-line-without-commas
            unknown,foo.com,direct
            port,0,block
            port,9000-8000,block
        "#;
        let (valid, invalid) = SplitRules::parse_rules_text(raw);
        assert_eq!(
            valid,
            vec![
                "domain,ads.example.com,block",
                "suffix,example.com,direct",
                "suffix,sub.example.com,proxy",
                "keyword,tracker,block",
                "cidr,1.1.1.0/24,direct",
                "cidr,1.1.1.1/32,block",
                "cidr,114.114.114.114/32,proxy",
                "port,25,block",
                "port,8000-8080,direct",
            ]
        );
        assert_eq!(invalid.len(), 4);

        rules.set_custom_rules(
            &valid,
            &["legacy-direct.org".into()],
            &["legacy-proxy.org".into()],
        );
        assert!(rules.has_ip_or_port_block_rules());
        assert_eq!(rules.custom_rule_count(), valid.len() + 2);

        // 2. Specificity: domain (exact) > longest suffix > legacy > keyword > narrowest cidr > port > built-in.
        // Exact domain beats suffix:
        let r1 = rules.evaluate_domain("ads.example.com");
        assert_eq!(r1.action, Some(RoutingAction::Block));
        assert_eq!(r1.matched_rule, "domain,ads.example.com,block");
        // Longest suffix beats shorter suffix:
        let r2 = rules.evaluate_domain("api.sub.example.com");
        assert_eq!(r2.action, Some(RoutingAction::Proxy));
        assert_eq!(r2.matched_rule, "suffix,sub.example.com,proxy");
        let r3 = rules.evaluate_domain("www.example.com");
        assert_eq!(r3.action, Some(RoutingAction::Direct));
        assert_eq!(r3.matched_rule, "suffix,example.com,direct");
        // Legacy custom domains beat keyword:
        assert_eq!(
            rules.evaluate_domain("tracker.legacy-proxy.org").action,
            Some(RoutingAction::Proxy)
        );
        assert_eq!(
            rules.evaluate_domain("tracker.legacy-direct.org").action,
            Some(RoutingAction::Direct)
        );
        // Keyword matches when domain/suffix/legacy do not:
        assert_eq!(
            rules.evaluate_domain("pixel.tracker-cdn.net").action,
            Some(RoutingAction::Block)
        );
        // Narrowest CIDR (/32) beats broader CIDR (/24):
        let ip_1111 = u32::from(Ipv4Addr::new(1, 1, 1, 1));
        let ip_1112 = u32::from(Ipv4Addr::new(1, 1, 1, 2));
        assert_eq!(rules.evaluate_ipv4(ip_1111, 443).action, Some(RoutingAction::Block));
        assert!(rules.is_blocked_ipv4(ip_1111, 443));
        assert!(!rules.is_direct_public_ipv4(ip_1111));
        assert_eq!(rules.evaluate_ipv4(ip_1112, 443).action, Some(RoutingAction::Direct));
        assert!(!rules.is_blocked_ipv4(ip_1112, 443));
        assert!(rules.is_direct_public_ipv4(ip_1112));
        // Port beats built-in CN/proxy lists:
        assert_eq!(
            rules.evaluate_host("smtp.gmail.com", 25),
            Some(RoutingAction::Block)
        );
        assert_eq!(
            rules.evaluate_host("api.openai.com", 8080),
            Some(RoutingAction::Direct)
        );
        assert!(rules.is_blocked_ipv4(u32::from(Ipv4Addr::new(8, 8, 8, 8)), 25));

        // 3. Interactive test_target supports URL, host:port, ipv4:port, domain, IPv4, and draft preview.
        let t_url = rules.test_target("https://ads.example.com/pixel.js", None);
        assert_eq!(t_url.action, Some(RoutingAction::Block));
        let t_hp = rules.test_target("smtp.gmail.com:25", None);
        assert_eq!(t_hp.action, Some(RoutingAction::Block));
        assert_eq!(t_hp.matched_rule, "port,25,block");
        let t_ip = rules.test_target("1.1.1.2:443", None);
        assert_eq!(t_ip.action, Some(RoutingAction::Direct));
        // Draft rules preview overrides live rules without mutating them:
        let draft = vec!["domain,openai.com,direct".to_string()];
        let t_draft = rules.test_target("https://openai.com", Some(&draft));
        assert_eq!(t_draft.action, Some(RoutingAction::Direct));
        assert_eq!(t_draft.matched_rule, "domain,openai.com,direct");
        assert_eq!(rules.evaluate_domain("openai.com").action, Some(RoutingAction::Proxy));

        // 4. bypass_cidrs carves out custom proxy/block CIDRs from CN table, appends custom public direct CIDRs,
        //    and always preserves domestic DNS resolvers (223.5.5.5, 119.29.29.29).
        let cn_ip = u32::from(Ipv4Addr::new(114, 114, 114, 114));
        assert!(rules.is_built_in_cn_ipv4(cn_ip));
        assert!(!rules.is_direct_public_ipv4(cn_ip));
        let bypass = rules.bypass_cidrs(32);
        // 114.114.114.114/32 (proxy) must be carved out:
        assert!(
            !bypass.iter().any(|c| cn_ip >= c.network && cn_ip <= c.end),
            "custom proxy CIDR must be carved out of bypass_cidrs"
        );
        // 1.1.1.1/32 (block) must NOT be bypassed, while 1.1.1.2 (in 1.1.1.0/24 direct) MUST be bypassed:
        assert!(
            !bypass.iter().any(|c| ip_1111 >= c.network && ip_1111 <= c.end),
            "narrower custom block /32 must be carved out of broader custom direct /24"
        );
        assert!(
            bypass.iter().any(|c| ip_1112 >= c.network && ip_1112 <= c.end),
            "custom public direct CIDR must be present in bypass_cidrs"
        );
        // Domestic DNS resolvers remain bypassed:
        for dns in SplitRules::DOMESTIC_DNS_SERVERS {
            let u = u32::from(dns.parse::<Ipv4Addr>().unwrap());
            assert!(
                bypass.iter().any(|c| u >= c.network && u <= c.end),
                "domestic DNS {dns} must stay bypassed"
            );
        }
    }
}
