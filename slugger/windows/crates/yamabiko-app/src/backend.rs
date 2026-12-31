use crate::win_platform;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tsubasa_core::mesh::{
    Ask, Given, MachineRef, MeshStatusView, QrMatrix, RemoteTrialResult,
};
use tsubasa_core::{
    derive_psk_hex, parse_port_range, AppConfig, AppearancePreference, LogsSnapshot, NodeConfig,
    RoutingPolicy, Scorecard, ScorecardEvaluator, ServerEndpoint, SplitRules, TelemetrySnapshot,
    TunnelConfig,
};

pub const SERVICE_PORT: u16 = 19301;
pub const USER_DAEMON_PORT: u16 = 19302;
pub const SOCKS_PORT: u16 = 1080;
pub const HTTP_PORT: u16 = 1081;

const FALLBACK_USER_DAEMON_PORTS: &[u16] = &[29302, 39302, 49302, 19402, 29402, 39402];
const FALLBACK_PROXY_PORTS: &[u16] = &[17890, 27890, 37890, 47890, 18080, 28080, 38080, 48080];

fn pick_available_local_port(preferred: u16, fallbacks: &[u16]) -> Option<u16> {
    for &p in std::iter::once(&preferred).chain(fallbacks.iter()) {
        if p == 0 {
            continue;
        }
        if let Ok(l) = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)) {
            if let Ok(addr) = l.local_addr() {
                return Some(addr.port());
            }
        }
    }
    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WinRoutingMode {
    #[default]
    Proxy,
    Tun,
}

impl WinRoutingMode {
    pub fn title(self) -> &'static str {
        match self {
            Self::Proxy => "代理模式",
            Self::Tun => "TUN 模式",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Self::Proxy => "系统代理接管浏览器与应用",
            Self::Tun => "虚拟网卡接管全机流量",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Tun => "tun",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinPrefs {
    #[serde(default)]
    pub routing_mode: WinRoutingMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRulePack {
    version: String,
    updated_at: f64,
    packed_base64: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DaemonHealthDTO {
    ok: bool,
    #[serde(default)]
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DaemonStatusDTO {
    #[allow(dead_code)]
    ok: bool,
    running: bool,
    mode: String,
    #[serde(rename = "routingPolicy")]
    routing_policy: Option<String>,
    #[serde(rename = "tunName")]
    tun_name: Option<String>,
    #[serde(rename = "socksPort", default)]
    #[allow(dead_code)]
    socks_port: u16,
    #[serde(rename = "httpPort", default)]
    http_port: u16,
    #[serde(rename = "isService")]
    is_service: Option<bool>,
    #[serde(rename = "bootStart", default)]
    boot_start: bool,
    #[allow(dead_code)]
    version: String,
    telemetry: TelemetrySnapshot,
}

#[derive(Debug, Clone)]
pub struct GeneratedTicket {
    pub line: String,
    pub is_share: bool,
    pub is_server: bool,
    pub server_cmd: String,
    pub qr: Option<QrMatrix>,
}

#[derive(Debug, Clone)]
pub struct RemoteInspectState {
    pub target_name: String,
    pub active_pane: String,
    pub busy: bool,
    pub about_json: String,
    pub things_json: String,
    pub connections_json: String,
    pub logs_text: String,
    pub settings_json: String,
    pub update_status: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RemovePreviewState {
    pub target_name: String,
    pub downstream: Vec<MachineRef>,
}

#[derive(Debug, Deserialize)]
struct MeshRespDTO {
    #[allow(dead_code)]
    ok: bool,
    mesh: MeshStatusView,
}

#[derive(Debug, Deserialize)]
struct MeshNewRespDTO {
    #[allow(dead_code)]
    ok: bool,
    owner_key: String,
    mesh: MeshStatusView,
}

#[derive(Debug, Deserialize)]
struct MeshAskRespDTO {
    #[allow(dead_code)]
    ok: bool,
    answer: tsubasa_core::mesh::Answer,
    mesh: MeshStatusView,
}

#[derive(Debug, Deserialize)]
struct MeshRemoteDataRespDTO {
    #[allow(dead_code)]
    ok: bool,
    data: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct MeshRemoteTrialRespDTO {
    #[allow(dead_code)]
    ok: bool,
    trial: RemoteTrialResult,
}

#[derive(Debug, Deserialize)]
struct DaemonErrDTO {
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct DaemonConnectDTO {
    tunnel: TunnelConfig,
    mode: String,
    socks_port: u16,
    http_port: u16,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ThroughputSample {
    pub down_mbps: f64,
    pub up_mbps: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeProbeState {
    Checking,
    Ok(u64),
    Unchecked,
    Timeout,
}

#[derive(Debug, Serialize)]
struct NodeCheckItemDTO {
    id: String,
    name: String,
    server: String,
    psk_hex: String,
    transport: String,
    look: String,
    look_name: String,
    tcp_sni: String,
    obfs_enabled: bool,
    obfs_prefix: String,
    enable_pq: bool,
}

#[derive(Debug, Deserialize)]
struct NodeCheckResultDTO {
    id: String,
    status: String,
    #[serde(default)]
    rtt_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DaemonNodeCheckRespDTO {
    #[allow(dead_code)]
    ok: bool,
    #[serde(default)]
    results: Vec<NodeCheckResultDTO>,
}

#[derive(Debug, Clone)]
pub struct UiSnapshot {
    pub config: AppConfig,
    pub routing_mode: WinRoutingMode,
    pub is_connected: bool,
    pub is_busy: bool,
    #[allow(dead_code)]
    pub daemon_online: bool,
    pub service_installed: bool,
    pub tun_name: String,
    pub telemetry: TelemetrySnapshot,
    pub scorecard: Scorecard,
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub throughput_history: Vec<ThroughputSample>,
    pub logs: Vec<String>,
    pub log_cap: usize,
    pub rule_version: String,
    pub rule_count: usize,
    pub is_updating_rules: bool,
    pub is_checking_nodes: bool,
    pub node_probes: HashMap<String, NodeProbeState>,
    pub toast: Option<String>,
    pub version_error: Option<String>,
    pub service_boot_start: bool,
    pub mesh: MeshStatusView,
    pub mesh_busy: bool,
    pub mesh_created_owner_key: Option<String>,
    pub mesh_ticket: Option<GeneratedTicket>,
    pub mesh_remote: Option<RemoteInspectState>,
    pub mesh_remove_preview: Option<RemovePreviewState>,
}

struct SharedState {
    config: AppConfig,
    prefs: WinPrefs,
    is_connected: bool,
    is_busy: bool,
    daemon_online: bool,
    service_installed: bool,
    service_boot_start: bool,
    active_daemon_port: u16,
    tun_name: String,
    telemetry: TelemetrySnapshot,
    scorecard: Scorecard,
    evaluator: ScorecardEvaluator,
    last_bytes_down: u64,
    last_bytes_up: u64,
    last_sample_at: Option<Instant>,
    down_mbps: f64,
    up_mbps: f64,
    throughput_history: VecDeque<ThroughputSample>,
    logs: Vec<String>,
    log_cap: usize,
    rule_version: String,
    rule_count: usize,
    is_updating_rules: bool,
    is_checking_nodes: bool,
    node_probes: HashMap<String, NodeProbeState>,
    toast: Option<(String, Instant, Duration)>,
    version_error: Option<String>,
    psk_cache: HashMap<String, String>,
    child_daemon: Option<Child>,
    poll_failures: u8,
    mesh: MeshStatusView,
    mesh_busy: bool,
    mesh_created_owner_key: Option<String>,
    mesh_ticket: Option<GeneratedTicket>,
    mesh_remote: Option<RemoteInspectState>,
    mesh_remove_preview: Option<RemovePreviewState>,
}

pub struct Backend {
    rt: tokio::runtime::Runtime,
    http: reqwest::Client,
    state: Arc<Mutex<SharedState>>,
    window_visible: Arc<AtomicBool>,
    vis_notify: Arc<tokio::sync::Notify>,
    config_path: PathBuf,
    prefs_path: PathBuf,
    rules_cache_path: PathBuf,
}

impl Backend {
    pub fn new() -> Arc<Self> {
        win_platform::recover_system_proxy_if_dirty();
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let dir = win_platform::app_data_dir();
        let config_path = dir.join("config.json");
        let prefs_path = dir.join("prefs.json");
        let rules_cache_path = dir.join("rules-cache.json");

        let config: AppConfig = std::fs::read(&config_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let prefs: WinPrefs = std::fs::read(&prefs_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        if let Ok(raw) = std::fs::read(&rules_cache_path) {
            if let Ok(pack) = serde_json::from_slice::<CachedRulePack>(&raw) {
                let _ = SplitRules::shared().apply_packed_base64(&pack.packed_base64, &pack.version);
            }
        }
        SplitRules::shared().set_custom_rules(
            &config.custom_rules,
            &config.custom_direct_domains,
            &config.custom_proxy_domains,
        );

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let http = reqwest::Client::builder()
            .no_proxy() // NEVER route 127.0.0.1 control API through system proxy!
            .timeout(Duration::from_secs(20))
            .build()
            .expect("reqwest client");

        let state = Arc::new(Mutex::new(SharedState {
            config,
            prefs,
            is_connected: false,
            is_busy: false,
            daemon_online: false,
            service_installed: false,
            service_boot_start: false,
            active_daemon_port: USER_DAEMON_PORT,
            tun_name: String::new(),
            telemetry: TelemetrySnapshot::default(),
            scorecard: Scorecard::default(),
            evaluator: ScorecardEvaluator::default(),
            last_bytes_down: 0,
            last_bytes_up: 0,
            last_sample_at: None,
            down_mbps: 0.0,
            up_mbps: 0.0,
            throughput_history: VecDeque::with_capacity(64),
            logs: Vec::new(),
            log_cap: 120,
            rule_version: SplitRules::shared().rule_version(),
            rule_count: SplitRules::shared().cidr_count(),
            is_updating_rules: false,
            is_checking_nodes: false,
            node_probes: HashMap::new(),
            toast: None,
            version_error: None,
            psk_cache: HashMap::new(),
            child_daemon: None,
            poll_failures: 0,
            mesh: MeshStatusView {
                state: "off".into(),
                find_enabled: true,
                ..MeshStatusView::default()
            },
            mesh_busy: false,
            mesh_created_owner_key: None,
            mesh_ticket: None,
            mesh_remote: None,
            mesh_remove_preview: None,
        }));

        let window_visible = Arc::new(AtomicBool::new(true));
        let vis_notify = Arc::new(tokio::sync::Notify::new());

        let backend = Arc::new(Self {
            rt,
            http,
            state,
            window_visible,
            vis_notify,
            config_path,
            prefs_path,
            rules_cache_path,
        });

        // Start visibility-gated 1 Hz telemetry poller + 7-day auto rule updater.
        // When hidden/minimized to tray, 1 Hz /status polling pauses completely (0 Hz idle).
        let b_poll = Arc::clone(&backend);
        backend.rt.spawn(async move {
            b_poll.auto_refresh_rules_if_needed().await;
        });
        let b_loop = Arc::clone(&backend);
        backend.rt.spawn(async move {
            loop {
                if !b_loop.window_visible.load(Ordering::Acquire) {
                    let notified = b_loop.vis_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !b_loop.window_visible.load(Ordering::Acquire) {
                        notified.await;
                        continue;
                    }
                }
                b_loop.poll_once().await;
                let notified = b_loop.vis_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        });

        backend
    }

    /// Updates UI visibility state: pauses 1 Hz `/status` polling and trims process working set
    /// when hidden to tray; resumes immediate telemetry refresh when reopened.
    pub fn set_window_visible(&self, visible: bool) {
        let prev = self.window_visible.swap(visible, Ordering::AcqRel);
        if visible {
            if !prev {
                self.vis_notify.notify_waiters();
            }
        } else {
            win_platform::trim_working_set();
        }
    }

    pub fn snapshot(&self) -> UiSnapshot {
        let mut st = self.state.lock();
        if let Some((_, at, ttl)) = &st.toast {
            if at.elapsed() > *ttl {
                st.toast = None;
            }
        }
        UiSnapshot {
            config: st.config.clone(),
            routing_mode: st.prefs.routing_mode,
            is_connected: st.is_connected,
            is_busy: st.is_busy,
            daemon_online: st.daemon_online,
            service_installed: st.service_installed,
            tun_name: st.tun_name.clone(),
            telemetry: st.telemetry.clone(),
            scorecard: st.scorecard.clone(),
            down_mbps: st.down_mbps,
            up_mbps: st.up_mbps,
            throughput_history: st.throughput_history.iter().copied().collect(),
            logs: st.logs.clone(),
            log_cap: st.log_cap,
            rule_version: st.rule_version.clone(),
            rule_count: st.rule_count,
            is_updating_rules: st.is_updating_rules,
            is_checking_nodes: st.is_checking_nodes,
            node_probes: st.node_probes.clone(),
            toast: st.toast.as_ref().map(|(m, _, _)| m.clone()),
            version_error: st.version_error.clone(),
            service_boot_start: st.service_boot_start,
            mesh: st.mesh.clone(),
            mesh_busy: st.mesh_busy,
            mesh_created_owner_key: st.mesh_created_owner_key.clone(),
            mesh_ticket: st.mesh_ticket.clone(),
            mesh_remote: st.mesh_remote.clone(),
            mesh_remove_preview: st.mesh_remove_preview.clone(),
        }
    }

    pub fn show_toast(&self, msg: impl Into<String>) {
        self.show_toast_for(msg, Duration::from_secs(3));
    }

    pub fn show_toast_for(&self, msg: impl Into<String>, ttl: Duration) {
        self.state.lock().toast = Some((msg.into(), Instant::now(), ttl));
    }

    pub fn clear_version_error(&self) {
        self.state.lock().version_error = None;
    }

    fn is_version_mismatch_error(msg: &str) -> bool {
        msg.contains("协议版本不匹配")
            || msg.contains("Wire v2")
            || msg.contains("UnsupportedVersion")
            || msg.contains("unsupported protocol version")
    }

    fn save_config(&self) {
        let cfg = self.state.lock().config.clone();
        if let Ok(bytes) = serde_json::to_vec_pretty(&cfg) {
            let _ = std::fs::write(&self.config_path, bytes);
        }
    }

    fn save_prefs(&self) {
        let p = self.state.lock().prefs.clone();
        if let Ok(bytes) = serde_json::to_vec_pretty(&p) {
            let _ = std::fs::write(&self.prefs_path, bytes);
        }
    }

    /// Seeds multiline editor text from unified `custom_rules` plus any legacy direct/proxy domain lists.
    pub fn seed_custom_rules_text(cfg: &AppConfig) -> String {
        let mut lines = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in &cfg.custom_rules {
            let trimmed = r.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                lines.push(trimmed.to_string());
            }
        }
        for d in &cfg.custom_direct_domains {
            if let Some(norm) = SplitRules::normalize_domain_rule(d) {
                let line = format!("suffix,{norm},direct");
                if seen.insert(line.clone()) {
                    lines.push(line);
                }
            }
        }
        for d in &cfg.custom_proxy_domains {
            if let Some(norm) = SplitRules::normalize_domain_rule(d) {
                let line = format!("suffix,{norm},proxy");
                if seen.insert(line.clone()) {
                    lines.push(line);
                }
            }
        }
        lines.join("\n")
    }

    /// Parses, persists, and live-pushes unified custom rules to the daemon (`POST /custom-rules`).
    /// Returns `Ok(canonical_text)` on success, or `Err(reason)` if any line is malformed.
    pub fn save_custom_rules(self: &Arc<Self>, raw_text: String) -> Result<String, String> {
        let (valid, invalid) = SplitRules::parse_rules_text(&raw_text);
        if !invalid.is_empty() {
            // `tsubasa v314.03`: never echo raw config/rule lines in error messages.
            let msg = format!("有 {} 行规则格式无效，请检查规则语法", invalid.len());
            self.show_toast(msg.clone());
            return Err(msg);
        }
        let (daemon_online, is_connected, port) = {
            let mut st = self.state.lock();
            st.config.custom_rules = valid.clone();
            st.config.custom_direct_domains.clear();
            st.config.custom_proxy_domains.clear();
            (st.daemon_online, st.is_connected, st.active_daemon_port)
        };
        self.save_config();
        SplitRules::shared().set_custom_rules(&valid, &[], &[]);
        let count = valid.len();
        let canonical = valid.join("\n");

        if daemon_online || is_connected {
            let me = Arc::clone(self);
            self.rt.spawn(async move {
                let body = serde_json::json!({
                    "custom_rules": valid,
                    "custom_direct_domains": [],
                    "custom_proxy_domains": [],
                });
                match me.authed_post(port, "/custom-rules").json(&body).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        me.show_toast(format!("已保存并生效 {count} 条自定义规则"));
                    }
                    _ => {
                        me.show_toast(format!("已保存 {count} 条自定义规则（重连后生效）"));
                    }
                }
            });
        } else {
            self.show_toast(format!("已保存 {count} 条自定义规则"));
        }
        Ok(canonical)
    }

    pub fn set_appearance(&self, pref: AppearancePreference) {
        self.state.lock().config.look.appearance = pref;
        self.save_config();
    }

    pub fn set_shinkansen_line(&self, line: usize) {
        self.state.lock().config.look.line = line;
        self.save_config();
    }

    pub fn set_allow_http3(self: &Arc<Self>, allow: bool) {
        let (was_connected_tun, port) = {
            let mut st = self.state.lock();
            st.config.allow_http3 = allow;
            (
                st.is_connected && st.prefs.routing_mode == WinRoutingMode::Tun,
                st.active_daemon_port,
            )
        };
        self.save_config();
        if was_connected_tun {
            let me = Arc::clone(self);
            self.rt.spawn(async move {
                let body = serde_json::json!({ "allow_http3": allow });
                match me.authed_post(port, "/http3").json(&body).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        me.show_toast(if allow {
                            "已实时允许 HTTP/3 (QUIC) 直通"
                        } else {
                            "已实时引导 HTTP/3 回落至可靠流"
                        });
                    }
                    _ => {
                        me.show_toast(if allow {
                            "已保存允许 HTTP/3（重新连接 TUN 后生效）"
                        } else {
                            "已保存 HTTP/3 回落引导（重新连接 TUN 后生效）"
                        });
                    }
                }
            });
        } else {
            self.show_toast(if allow {
                "已允许 HTTP/3 (QUIC) 直通"
            } else {
                "已启用 HTTP/3 回落引导（默认推荐）"
            });
        }
    }

    pub fn trigger_check_nodes(self: &Arc<Self>) {
        let nodes = {
            let mut st = self.state.lock();
            if st.is_checking_nodes {
                return;
            }
            if st.config.nodes.is_empty() {
                st.toast = Some((
                    "暂无节点可检测".into(),
                    Instant::now(),
                    Duration::from_secs(3),
                ));
                return;
            }
            st.is_checking_nodes = true;
            let nodes = st.config.nodes.clone();
            for n in &nodes {
                st.node_probes.insert(n.id.clone(), NodeProbeState::Checking);
            }
            nodes
        };
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.check_nodes_async(nodes).await;
        });
    }

    async fn check_nodes_async(&self, nodes: Vec<NodeConfig>) {
        struct CheckGuard<'a>(&'a Mutex<SharedState>);
        impl Drop for CheckGuard<'_> {
            fn drop(&mut self) {
                self.0.lock().is_checking_nodes = false;
            }
        }
        let _guard = CheckGuard(&self.state);

        // Always use a running daemon (preferring Service if running, else zero-UAC user daemon).
        // Never triggers UAC and never loads WinDivert.dll.
        let port = match self.ensure_daemon_for_mode(WinRoutingMode::Proxy).await {
            Ok(p) => p,
            Err(e) => {
                let mut st = self.state.lock();
                for n in &nodes {
                    st.node_probes.insert(n.id.clone(), NodeProbeState::Unchecked);
                }
                drop(st);
                self.show_toast(format!("检测失败：{e}"));
                return;
            }
        };

        // Pre-derive PSK hex using our cache so daemon probes immediately without blocking.
        let mut items = Vec::with_capacity(nodes.len());
        for n in &nodes {
            let psk_hex = if n.password.trim().is_empty() {
                String::new()
            } else {
                let cached = self.state.lock().psk_cache.get(&n.password).cloned();
                if let Some(h) = cached {
                    h
                } else {
                    let pw = n.password.clone();
                    let h = tokio::task::spawn_blocking(move || derive_psk_hex(&pw))
                        .await
                        .unwrap_or_default();
                    self.state
                        .lock()
                        .psk_cache
                        .insert(n.password.clone(), h.clone());
                    h
                }
            };
            items.push(NodeCheckItemDTO {
                id: n.id.clone(),
                name: n.name.clone(),
                server: n.server.clone(),
                psk_hex,
                transport: n.transport.clone(),
                look: n.look.clone(),
                look_name: n.look_name.clone(),
                tcp_sni: n.tcp_sni.clone(),
                obfs_enabled: n.obfs_enabled,
                obfs_prefix: n.obfs_prefix.clone(),
                enable_pq: n.enable_pq,
            });
        }

        let body = serde_json::json!({ "nodes": items });
        match self
            .authed_post(port, "/nodes/check")
            .timeout(Duration::from_secs(10))
            .json(&body)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(dto) = resp.json::<DaemonNodeCheckRespDTO>().await {
                    let mut ok_cnt = 0usize;
                    let mut st = self.state.lock();
                    for r in dto.results {
                        let state = match r.status.as_str() {
                            "ok" => {
                                ok_cnt += 1;
                                NodeProbeState::Ok(r.rtt_ms.unwrap_or(1))
                            }
                            "unchecked" => NodeProbeState::Unchecked,
                            _ => NodeProbeState::Timeout,
                        };
                        st.node_probes.insert(r.id, state);
                    }
                    drop(st);
                    self.show_toast(format!("延迟检测完成：{ok_cnt}/{} 可达", nodes.len()));
                }
            }
            Ok(resp) => {
                self.show_toast(format!("检测失败（HTTP {}）", resp.status().as_u16()));
            }
            Err(e) => {
                self.show_toast(format!("检测失败：{e}"));
            }
        }
    }

    pub fn import_nodes(&self, raw: &str, custom_name: &str) -> Result<Vec<NodeConfig>, String> {
        let nodes = NodeConfig::parse_import_batch(raw, custom_name)?;
        let count = nodes.len();
        let first_name = nodes.first().map(|n| n.name.clone()).unwrap_or_default();
        {
            let mut st = self.state.lock();
            if let Some(first) = nodes.first() {
                st.config.active_id = first.id.clone();
            }
            st.config.nodes.extend(nodes.iter().cloned());
        }
        self.save_config();
        if count == 1 {
            self.show_toast(format!("已导入「{first_name}」"));
        } else {
            self.show_toast(format!("已批量导入 {count} 个节点"));
        }
        Ok(nodes)
    }

    pub fn save_node(&self, mut node: NodeConfig) -> Result<(), String> {
        node.server = node.server.trim().to_string();
        node.password = node.password.trim().to_string();
        node.name = node.name.trim().to_string();
        node.tcp_sni = node.tcp_sni.trim().to_string();
        node.port_hop = node.port_hop.trim().to_string();
        node.ports = node.ports.trim().to_string();
        node.also = node.also.trim().to_string();
        node.look = node.look.trim().to_ascii_lowercase();
        node.look_name = node.look_name.trim().to_string();
        node.transport = node.transport.trim().to_ascii_lowercase();
        if node.transport.is_empty() {
            node.transport = "auto".into();
        }
        if !matches!(
            node.transport.as_str(),
            "auto" | "udp" | "tcp" | "faketcp" | "faketcp-auto"
        ) {
            return Err(format!("不支持的传输通道：{}", node.transport));
        }

        let ep = ServerEndpoint::parse(&node.server)
            .ok_or_else(|| "服务器地址必须为 主机:端口".to_string())?;
        if node.password.is_empty() {
            return Err("请填写连接密钥".into());
        }
        if !node.look.is_empty() {
            if node.look != "quic" && node.look != "tls" {
                return Err(format!("不支持的浏览器拟态类型：{}", node.look));
            }
            if node.look_name.is_empty() && !node.tcp_sni.is_empty() {
                node.look_name = node.tcp_sni.clone();
            } else if node.tcp_sni.is_empty() && !node.look_name.is_empty() {
                node.tcp_sni = node.look_name.clone();
            }
            // v313.70: empty look_name/tcp_sni is allowed (auto-selects from 29-site SNI pool).
            node.obfs_enabled = false;
            node.obfs_prefix.clear();
        }
        parse_port_range(&node.port_hop).map_err(|e| e.to_string())?;
        if !node.also.is_empty() {
            tsubasa_core::parse_also_endpoints(&node.also, ep.port)?;
        }
        if !node.ports.is_empty() {
            tsubasa_core::parse_ports(&node.ports)?;
            if !matches!(node.transport.as_str(), "udp" | "auto" | "faketcp-auto") {
                return Err(format!(
                    "指定 UDP 端口 ports 仅适用于 UDP 传输通道（不支持 {}）",
                    node.transport
                ));
            }
        }
        if node.name.is_empty() {
            node.name = ep.host;
        }
        node.paths = node.paths.clamp(1, 8);

        let name = node.name.clone();
        {
            let mut st = self.state.lock();
            if let Some(pos) = st.config.nodes.iter().position(|n| n.id == node.id) {
                st.config.nodes[pos] = node;
            } else {
                st.config.active_id = node.id.clone();
                st.config.nodes.push(node);
            }
        }
        self.save_config();
        self.show_toast(format!("已保存「{name}」"));
        Ok(())
    }

    pub fn delete_node(self: &Arc<Self>, id: &str) {
        let was_connected_active = {
            let mut st = self.state.lock();
            let active = st.is_connected && st.config.active_id == id;
            st.config.nodes.retain(|n| n.id != id);
            if st.config.active_id == id {
                st.config.active_id = st.config.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
            }
            active
        };
        self.save_config();
        self.show_toast("已删除节点");
        if was_connected_active {
            self.trigger_disconnect();
        }
    }

    pub fn switch_node(self: &Arc<Self>, node: NodeConfig) {
        let (was_diff, connected) = {
            let mut st = self.state.lock();
            let diff = st.config.active_id != node.id;
            st.config.active_id = node.id.clone();
            (diff, st.is_connected)
        };
        self.save_config();
        if was_diff && connected {
            self.show_toast(format!("正在切换到「{}」…", node.name));
            self.trigger_connect(Some(node));
        } else {
            self.show_toast(format!("已切换到「{}」", node.name));
        }
    }

    pub fn trigger_toggle_connection(self: &Arc<Self>) {
        let (connected, node) = {
            let st = self.state.lock();
            (st.is_connected, st.config.active_node().cloned())
        };
        if connected {
            self.trigger_disconnect();
        } else if let Some(n) = node {
            self.trigger_connect(Some(n));
        } else {
            self.show_toast("请先前往「节点」导入或添加服务器");
        }
    }

    pub fn trigger_connect(self: &Arc<Self>, override_node: Option<NodeConfig>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.connect_async(override_node).await;
        });
    }

    pub fn trigger_disconnect(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.disconnect_async().await;
        });
    }

    pub fn trigger_switch_routing_mode(self: &Arc<Self>, mode: WinRoutingMode) {
        let connected = {
            let mut st = self.state.lock();
            if st.prefs.routing_mode == mode {
                return;
            }
            st.prefs.routing_mode = mode;
            st.is_connected
        };
        self.save_prefs();
        if !connected {
            self.show_toast(format!("已切换为{}", mode.title()));
            return;
        }
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            // Re-connect cleanly on the appropriate daemon (service vs user-mode) & update sysproxy.
            let node = me.state.lock().config.active_node().cloned();
            if let Some(n) = node {
                me.connect_async(Some(n)).await;
            }
        });
    }

    fn read_control_token(port: u16) -> Option<String> {
        let path = win_platform::control_token_path(port == SERVICE_PORT);
        let raw = std::fs::read_to_string(path).ok()?;
        let tok = raw.trim();
        if tok.is_empty() {
            None
        } else {
            Some(tok.to_string())
        }
    }

    fn authed_get(&self, port: u16, path: &str) -> reqwest::RequestBuilder {
        let rb = self.http.get(format!("http://127.0.0.1:{port}{path}"));
        if let Some(tok) = Self::read_control_token(port) {
            rb.bearer_auth(tok)
        } else {
            rb
        }
    }

    fn authed_post(&self, port: u16, path: &str) -> reqwest::RequestBuilder {
        let rb = self.http.post(format!("http://127.0.0.1:{port}{path}"));
        if let Some(tok) = Self::read_control_token(port) {
            rb.bearer_auth(tok)
        } else {
            rb
        }
    }

    pub fn trigger_switch_routing_policy(self: &Arc<Self>, policy: RoutingPolicy) {
        let connected = {
            let mut st = self.state.lock();
            if st.config.routing_policy == policy {
                return;
            }
            st.config.routing_policy = policy;
            st.is_connected
        };
        self.save_config();
        if !connected {
            self.show_toast(format!("已切换为{}", policy.title()));
            return;
        }
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let port = me.state.lock().active_daemon_port;
            let body = serde_json::json!({ "policy": policy.as_str() });
            match me.authed_post(port, "/policy").json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(st_dto) = resp.json::<DaemonStatusDTO>().await {
                        me.apply_status(st_dto);
                    }
                    me.show_toast(format!("已切换为{}", policy.title()));
                }
                _ => me.show_toast("切换分流策略失败"),
            }
        });
    }

    pub fn trigger_refresh_rules(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.refresh_rules_async(false).await;
        });
    }

    pub fn trigger_refresh_logs(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.refresh_logs_async().await;
        });
    }

    pub fn trigger_install_service(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            match win_platform::install_windows_service_uac() {
                Ok(()) => {
                    me.show_toast("正在启动 TUN 系统服务…");
                    for _ in 0..16 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        if me.ping_port(SERVICE_PORT).await {
                            me.state.lock().service_installed = true;
                            me.show_toast("TUN 系统服务已就绪");
                            return;
                        }
                    }
                    me.show_toast("服务安装已提交，请稍候片刻重试");
                }
                Err(e) => me.show_toast(e),
            }
        });
    }

    pub fn shutdown_cleanly(&self) {
        let _ = win_platform::set_system_proxy(false, HTTP_PORT);
        let (port, mut child) = {
            let mut st = self.state.lock();
            (st.active_daemon_port, st.child_daemon.take())
        };
        let http = self.http.clone();
        let token = Self::read_control_token(port);
        self.rt.block_on(async move {
            let mut req_disc = http.post(format!("http://127.0.0.1:{port}/disconnect"));
            if let Some(ref tok) = token {
                req_disc = req_disc.bearer_auth(tok);
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), req_disc.send()).await;
            if port != SERVICE_PORT {
                let mut req_shut = http.post(format!("http://127.0.0.1:{port}/shutdown"));
                if let Some(ref tok) = token {
                    req_shut = req_shut.bearer_auth(tok);
                }
                let _ = tokio::time::timeout(Duration::from_secs(1), req_shut.send()).await;
            }
        });
        if let Some(ref mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    async fn ping_port(&self, port: u16) -> bool {
        let Ok(resp) = self
            .authed_get(port, "/health")
            .timeout(Duration::from_millis(600))
            .send()
            .await
        else {
            return false;
        };
        if !resp.status().is_success() {
            return false;
        }
        resp.json::<DaemonHealthDTO>()
            .await
            .is_ok_and(|h| h.ok && !h.version.is_empty())
    }

    async fn ensure_daemon_for_mode(&self, mode: WinRoutingMode) -> Result<u16, String> {
        // Prefer running Windows Service (port 19301) whenever available.
        if self.ping_port(SERVICE_PORT).await {
            self.state.lock().service_installed = true;
            return Ok(SERVICE_PORT);
        }

        if mode == WinRoutingMode::Tun {
            // TUN mode requires elevated YamabikoService; trigger one-time UAC install.
            win_platform::install_windows_service_uac()?;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if self.ping_port(SERVICE_PORT).await {
                    self.state.lock().service_installed = true;
                    return Ok(SERVICE_PORT);
                }
            }
            return Err("TUN 系统服务启动超时，请确认已允许管理员授权".into());
        }

        // Proxy mode: zero-UAC user-mode daemon (prefers 19302, falls back if excluded/occupied).
        let cur_port = self.state.lock().active_daemon_port;
        if cur_port != SERVICE_PORT && self.ping_port(cur_port).await {
            return Ok(cur_port);
        }
        if cur_port != USER_DAEMON_PORT && self.ping_port(USER_DAEMON_PORT).await {
            return Ok(USER_DAEMON_PORT);
        }

        let spawn_port = pick_available_local_port(USER_DAEMON_PORT, FALLBACK_USER_DAEMON_PORTS)
            .ok_or_else(|| "无法分配本地控制端口，请检查系统端口保留策略".to_string())?;
        let mut child = win_platform::spawn_user_daemon(spawn_port)?;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if self.ping_port(spawn_port).await {
                let prev_child = self.state.lock().child_daemon.replace(child);
                if let Some(mut old) = prev_child {
                    let _ = old.kill();
                    let _ = old.wait();
                }
                return Ok(spawn_port);
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("本地代理引擎启动后异常退出（{status}）"));
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        Err("本地代理引擎启动超时".into())
    }

    async fn send_connect_request(
        &self,
        port: u16,
        req_body: &DaemonConnectDTO,
    ) -> Result<DaemonStatusDTO, String> {
        match self.authed_post(port, "/connect").json(req_body).send().await {
            Ok(resp) if resp.status().is_success() => resp
                .json::<DaemonStatusDTO>()
                .await
                .map_err(|e| format!("解析代理引擎状态失败：{e}")),
            Ok(resp) => {
                let err_msg = resp
                    .json::<DaemonErrDTO>()
                    .await
                    .ok()
                    .and_then(|d| d.error)
                    .unwrap_or_else(|| "连接失败".into());
                Err(err_msg)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn connect_async(&self, override_node: Option<NodeConfig>) {
        let (
            node,
            mode,
            policy,
            device_tun_addr,
            allow_http3,
            custom_rules,
            custom_direct_domains,
            custom_proxy_domains,
            prev_port,
            was_connected,
        ) = {
            let mut st = self.state.lock();
            if st.is_busy {
                return;
            }
            let Some(n) = override_node.or_else(|| st.config.active_node().cloned()) else {
                st.toast = Some((
                    "请先前往「节点」添加服务器".into(),
                    Instant::now(),
                    Duration::from_secs(3),
                ));
                return;
            };
            st.is_busy = true;
            st.version_error = None;
            (
                n,
                st.prefs.routing_mode,
                st.config.routing_policy,
                st.config.device_tun_addr.clone(),
                st.config.allow_http3,
                st.config.custom_rules.clone(),
                st.config.custom_direct_domains.clone(),
                st.config.custom_proxy_domains.clone(),
                st.active_daemon_port,
                st.is_connected,
            )
        };

        struct BusyReset<'a>(&'a Mutex<SharedState>);
        impl Drop for BusyReset<'_> {
            fn drop(&mut self) {
                self.0.lock().is_busy = false;
            }
        }
        let _busy = BusyReset(&self.state);

        // Disconnect previous daemon cleanly if switching between user-mode and service ports.
        let target_port = match self.ensure_daemon_for_mode(mode).await {
            Ok(p) => p,
            Err(e) => {
                self.show_toast(format!("启动失败：{e}"));
                return;
            }
        };
        if was_connected && prev_port != target_port {
            let _ = self
                .authed_post(prev_port, "/disconnect")
                .timeout(Duration::from_secs(2))
                .send()
                .await;
        }
        self.state.lock().active_daemon_port = target_port;

        // Sync latest rule pack to daemon
        self.push_rules_to_daemon(target_port).await;

        // Derive Argon2id PSK off UI thread with cache
        let cached_psk = self.state.lock().psk_cache.get(&node.password).cloned();
        let psk_hex = if let Some(h) = cached_psk {
            h
        } else {
            let pw = node.password.clone();
            let h = tokio::task::spawn_blocking(move || derive_psk_hex(&pw))
                .await
                .unwrap_or_default();
            self.state.lock().psk_cache.insert(node.password.clone(), h.clone());
            h
        };

        let mut tunnel_cfg = node.to_tunnel_config(psk_hex, &device_tun_addr, policy);
        tunnel_cfg.allow_http3 = allow_http3;
        tunnel_cfg.custom_rules = custom_rules;
        tunnel_cfg.custom_direct_domains = custom_direct_domains;
        tunnel_cfg.custom_proxy_domains = custom_proxy_domains;
        let mut req_body = DaemonConnectDTO {
            tunnel: tunnel_cfg,
            mode: mode.as_str().to_string(),
            socks_port: SOCKS_PORT,
            http_port: HTTP_PORT,
        };

        let mut connect_res = self.send_connect_request(target_port, &req_body).await;

        // Defensive fallback for an older already-installed YamabikoService whose proxy
        // listener does not auto-fallback when 1080/1081 is blocked by Windows (os error 10013/10048).
        let needs_port_retry = mode == WinRoutingMode::Proxy
            && matches!(&connect_res, Err(e) if e.contains("监听失败"));
        if needs_port_retry {
            if let Some(fallback_port) = pick_available_local_port(
                FALLBACK_PROXY_PORTS[0],
                &FALLBACK_PROXY_PORTS[1..],
            ) {
                req_body.socks_port = fallback_port;
                req_body.http_port = fallback_port;
                connect_res = self.send_connect_request(target_port, &req_body).await;
            }
        }

        match connect_res {
            Ok(dto) => {
                let bound_http_port = if dto.http_port > 0 {
                    dto.http_port
                } else {
                    req_body.http_port
                };
                self.reset_metrics();
                self.state.lock().version_error = None;
                self.apply_status(dto);
                if mode == WinRoutingMode::Proxy {
                    if let Err(e) = win_platform::set_system_proxy(true, bound_http_port) {
                        self.show_toast(format!("已连接，但系统代理设置失败：{e}"));
                        return;
                    }
                } else {
                    let _ = win_platform::set_system_proxy(false, bound_http_port);
                }
                self.rt.spawn(async {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    win_platform::trim_working_set();
                });
                self.show_toast(format!("已连接到「{}」", node.name));
            }
            Err(err_msg) => {
                win_platform::recover_system_proxy_if_dirty();
                let is_ver = Self::is_version_mismatch_error(&err_msg);
                {
                    let mut st = self.state.lock();
                    st.is_connected = false;
                    st.version_error = if is_ver { Some(err_msg.clone()) } else { None };
                }
                if is_ver {
                    self.show_toast_for(err_msg, Duration::from_secs(8));
                } else {
                    self.show_toast(format!("连接失败：{err_msg}"));
                }
            }
        }
    }

    async fn disconnect_async(&self) {
        {
            let mut st = self.state.lock();
            if st.is_busy {
                return;
            }
            st.is_busy = true;
        }
        let _ = win_platform::set_system_proxy(false, HTTP_PORT);
        let port = self.state.lock().active_daemon_port;
        let _ = self.authed_post(port, "/disconnect").send().await;
        {
            let mut st = self.state.lock();
            st.is_connected = false;
            st.is_busy = false;
            st.tun_name.clear();
            st.telemetry = TelemetrySnapshot::default();
            st.scorecard = Scorecard::default();
            st.evaluator.reset();
            st.down_mbps = 0.0;
            st.up_mbps = 0.0;
            st.throughput_history.clear();
            st.last_sample_at = None;
        }
        self.show_toast("已断开连接");
    }

    async fn poll_once(&self) {
        let svc_up = self.ping_port(SERVICE_PORT).await;
        let port = {
            let mut st = self.state.lock();
            st.service_installed = svc_up;
            if svc_up && !st.is_connected {
                st.active_daemon_port = SERVICE_PORT;
            }
            st.active_daemon_port
        };
        match self
            .authed_get(port, "/status")
            .timeout(Duration::from_millis(2000))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(dto) = resp.json::<DaemonStatusDTO>().await {
                    self.state.lock().poll_failures = 0;
                    self.apply_status(dto);
                    if let Ok(mresp) = self
                        .authed_get(port, "/mesh")
                        .timeout(Duration::from_millis(1500))
                        .send()
                        .await
                    {
                        if mresp.status().is_success() {
                            if let Ok(mdto) = mresp.json::<MeshRespDTO>().await {
                                self.state.lock().mesh = mdto.mesh;
                            }
                        }
                    }
                }
            }
            _ => {
                let mut st = self.state.lock();
                st.poll_failures = st.poll_failures.saturating_add(1);
                if st.poll_failures >= 3 {
                    st.daemon_online = false;
                    if st.is_connected {
                        st.is_connected = false;
                        let _ = win_platform::set_system_proxy(false, HTTP_PORT);
                    }
                }
            }
        }
    }

    fn reset_metrics(&self) {
        let mut st = self.state.lock();
        st.evaluator.reset();
        st.scorecard = Scorecard::default();
        st.throughput_history.clear();
        st.last_bytes_down = 0;
        st.last_bytes_up = 0;
        st.last_sample_at = None;
        st.down_mbps = 0.0;
        st.up_mbps = 0.0;
    }

    fn apply_status(&self, dto: DaemonStatusDTO) {
        let should_clear_sysproxy = {
            let mut st = self.state.lock();
            let was_connected = st.is_connected;
            st.daemon_online = true;
            if let Some(svc) = dto.is_service {
                if svc {
                    st.service_installed = true;
                }
            }
            st.service_boot_start = dto.boot_start;
            st.is_connected = dto.running;
            st.tun_name = dto.tun_name.unwrap_or_default();
            if let Some(ref pol) = dto.routing_policy {
                if dto.running {
                    st.config.routing_policy = if pol == "global" {
                        RoutingPolicy::Global
                    } else {
                        RoutingPolicy::Rule
                    };
                }
            }
            if dto.running {
                st.prefs.routing_mode = if dto.mode == "tun" {
                    WinRoutingMode::Tun
                } else {
                    WinRoutingMode::Proxy
                };
            }

            let now = Instant::now();
            let down = dto.telemetry.stats.bytes_down;
            let up = dto.telemetry.stats.bytes_up;
            if dto.running {
                if let Some(prev_at) = st.last_sample_at {
                    let dt = now.saturating_duration_since(prev_at).as_secs_f64();
                    if dt >= 0.2 {
                        let dd = down.saturating_sub(st.last_bytes_down) as f64;
                        let du = up.saturating_sub(st.last_bytes_up) as f64;
                        let down_mbps = (dd * 8.0) / (dt * 1_000_000.0);
                        let up_mbps = (du * 8.0) / (dt * 1_000_000.0);
                        st.down_mbps = down_mbps;
                        st.up_mbps = up_mbps;
                        st.throughput_history.push_back(ThroughputSample {
                            down_mbps,
                            up_mbps,
                        });
                        while st.throughput_history.len() > 60 {
                            st.throughput_history.pop_front();
                        }
                    }
                }
                st.last_bytes_down = down;
                st.last_bytes_up = up;
                st.last_sample_at = Some(now);
                st.scorecard = st.evaluator.push(&dto.telemetry);
            } else {
                st.down_mbps = 0.0;
                st.up_mbps = 0.0;
                st.last_sample_at = None;
                st.scorecard = Scorecard::default();
                st.evaluator.reset();
            }
            st.log_cap = dto.telemetry.log_cap.max(120);
            st.telemetry = dto.telemetry;
            was_connected && !dto.running && !st.is_busy
        };
        if should_clear_sysproxy {
            win_platform::recover_system_proxy_if_dirty();
        }
    }

    async fn refresh_logs_async(&self) {
        let port = self.state.lock().active_daemon_port;
        if let Ok(resp) = self.authed_get(port, "/logs").send().await {
            if let Ok(snap) = resp.json::<LogsSnapshot>().await {
                let mut st = self.state.lock();
                st.logs = snap.logs;
                st.log_cap = snap.log_cap;
            }
        }
    }

    async fn auto_refresh_rules_if_needed(&self) {
        let week_secs = 7.0 * 24.0 * 3600.0;
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let needs = match std::fs::read(&self.rules_cache_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<CachedRulePack>(&b).ok())
        {
            Some(p) => (now_ts - p.updated_at) >= week_secs,
            None => true,
        };
        if needs {
            self.refresh_rules_async(true).await;
        }
    }

    async fn refresh_rules_async(&self, silent: bool) {
        {
            let mut st = self.state.lock();
            if st.is_updating_rules {
                return;
            }
            st.is_updating_rules = true;
        }
        let res = SplitRules::shared().refresh_from_remote().await;
        self.state.lock().is_updating_rules = false;

        match res {
            Ok((ver, count, b64)) => {
                let now_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                let pack = CachedRulePack {
                    version: ver.clone(),
                    updated_at: now_ts,
                    packed_base64: b64,
                };
                if let Ok(bytes) = serde_json::to_vec(&pack) {
                    let _ = std::fs::write(&self.rules_cache_path, bytes);
                }
                {
                    let mut st = self.state.lock();
                    st.rule_version = ver.clone();
                    st.rule_count = count;
                }
                let port = self.state.lock().active_daemon_port;
                self.push_rules_to_daemon(port).await;
                if !silent {
                    self.show_toast(format!("规则库已更新至 {ver}（{count} 条）"));
                }
            }
            Err(e) => {
                if !silent {
                    self.show_toast(format!("规则更新失败：{e}"));
                }
            }
        }
    }

    async fn push_rules_to_daemon(&self, port: u16) {
        if !self.ping_port(port).await {
            return;
        }
        let body = serde_json::json!({
            "version": SplitRules::shared().rule_version(),
            "packedBase64": SplitRules::shared().current_packed_base64(),
        });
        let _ = self
            .authed_post(port, "/rules")
            .json(&body)
            .send()
            .await;
    }

    // MARK: - Mesh IPC Actions (`Machines` UI)

    pub fn dismiss_owner_key(&self) {
        self.state.lock().mesh_created_owner_key = None;
    }

    pub fn dismiss_generated_ticket(&self) {
        self.state.lock().mesh_ticket = None;
    }

    pub fn dismiss_remove_preview(&self) {
        self.state.lock().mesh_remove_preview = None;
    }

    pub fn close_remote_inspector(&self) {
        self.state.lock().mesh_remote = None;
    }

    pub fn trigger_mesh_refresh(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            if let Ok(resp) = me.authed_get(port, "/mesh").send().await {
                if resp.status().is_success() {
                    if let Ok(dto) = resp.json::<MeshRespDTO>().await {
                        me.state.lock().mesh = dto.mesh;
                    }
                }
            }
        });
    }

    pub fn trigger_mesh_create(self: &Arc<Self>, name: String) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.state.lock().mesh_busy = true;
            let port = match me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await {
                Ok(p) => p,
                Err(e) => {
                    me.state.lock().mesh_busy = false;
                    me.show_toast(format!("启动守护进程失败：{e}"));
                    return;
                }
            };
            me.state.lock().active_daemon_port = port;
            let body = serde_json::json!({ "name": name.trim() });
            match me.authed_post(port, "/mesh/new").json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshNewRespDTO>().await {
                        let mut st = me.state.lock();
                        st.mesh = dto.mesh;
                        st.mesh_created_owner_key = Some(dto.owner_key);
                        st.mesh_busy = false;
                        drop(st);
                        me.show_toast("已创建 Mesh 网络，请立即安全备份网络根密钥！");
                    } else {
                        me.state.lock().mesh_busy = false;
                    }
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "创建网络失败".into());
                    me.state.lock().mesh_busy = false;
                    me.show_toast(msg);
                }
                Err(e) => {
                    me.state.lock().mesh_busy = false;
                    me.show_toast(format!("创建网络失败：{e}"));
                }
            }
        });
    }

    pub fn trigger_mesh_join(self: &Arc<Self>, line: String, name: String) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            me.state.lock().mesh_busy = true;
            let port = match me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await {
                Ok(p) => p,
                Err(e) => {
                    me.state.lock().mesh_busy = false;
                    me.show_toast(format!("启动守护进程失败：{e}"));
                    return;
                }
            };
            me.state.lock().active_daemon_port = port;
            let cleaned = tsubasa_core::mesh::extract_join_or_share(&line);
            let body = serde_json::json!({ "line": cleaned, "name": name.trim() });
            match me.authed_post(port, "/mesh/join").json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshRespDTO>().await {
                        me.state.lock().mesh = dto.mesh;
                    }
                    me.state.lock().mesh_busy = false;
                    me.show_toast("已提交加入 Mesh 网络");
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "加入失败".into());
                    me.state.lock().mesh_busy = false;
                    me.show_toast(msg);
                }
                Err(e) => {
                    me.state.lock().mesh_busy = false;
                    me.show_toast(format!("加入失败：{e}"));
                }
            }
        });
    }

    pub fn trigger_mesh_leave(self: &Arc<Self>, shared_id: Option<String>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let body = serde_json::json!({ "shared_id": shared_id });
            match me.authed_post(port, "/mesh/leave").json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshRespDTO>().await {
                        let mut st = me.state.lock();
                        st.mesh = dto.mesh;
                        st.mesh_ticket = None;
                        st.mesh_remote = None;
                    }
                    me.show_toast("已退出 / 移除共享网络");
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "操作失败".into());
                    me.show_toast(msg);
                }
                Err(e) => me.show_toast(format!("操作失败：{e}")),
            }
        });
    }

    pub fn trigger_mesh_invite(self: &Arc<Self>, is_server: bool, public_at: String) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let at_list = if is_server && !public_at.trim().is_empty() {
                Some(vec![public_at.trim().to_string()])
            } else {
                None
            };
            let ask = Ask {
                action: "invite".into(),
                can: if is_server { "server".into() } else { "own".into() },
                at: at_list,
                ..Ask::default()
            };
            match me.authed_post(port, "/mesh/ask").json(&ask).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshAskRespDTO>().await {
                        let line = dto.answer.line;
                        let qr = if !is_server {
                            QrMatrix::encode(line.as_bytes()).ok()
                        } else {
                            None
                        };
                        let server_cmd = if is_server {
                            format!("tsubasa-tun mesh join /etc/tsubasa/mesh {line}")
                        } else {
                            String::new()
                        };
                        let mut st = me.state.lock();
                        st.mesh = dto.mesh;
                        st.mesh_ticket = Some(GeneratedTicket {
                            line,
                            is_share: false,
                            is_server,
                            server_cmd,
                            qr,
                        });
                    }
                    me.show_toast("已生成 24 小时单机邀请码");
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "生成邀请失败".into());
                    me.show_toast(msg);
                }
                Err(e) => me.show_toast(format!("生成邀请失败：{e}")),
            }
        });
    }

    pub fn trigger_mesh_share(self: &Arc<Self>, target_node: String, whats: Vec<String>) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let grants: Vec<Given> = whats
                .into_iter()
                .map(|w| w.trim().to_string())
                .filter(|w| !w.is_empty())
                .map(|w| Given {
                    of: target_node.clone(),
                    what: w,
                })
                .collect();
            if grants.is_empty() {
                me.show_toast("请至少填写一个共享端口（如 :8096）或出口 (*)");
                return;
            }
            let ask = Ask {
                action: "share".into(),
                only: Some(grants),
                ..Ask::default()
            };
            match me.authed_post(port, "/mesh/ask").json(&ask).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshAskRespDTO>().await {
                        let line = dto.answer.line;
                        let qr = QrMatrix::encode(line.as_bytes()).ok();
                        let mut st = me.state.lock();
                        st.mesh = dto.mesh;
                        st.mesh_ticket = Some(GeneratedTicket {
                            line,
                            is_share: true,
                            is_server: false,
                            server_cmd: String::new(),
                            qr,
                        });
                    }
                    me.show_toast("已生成 24 小时访客共享码");
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "生成共享码失败".into());
                    me.show_toast(msg);
                }
                Err(e) => me.show_toast(format!("生成共享码失败：{e}")),
            }
        });
    }

    pub fn trigger_mesh_set_find(self: &Arc<Self>, enabled: bool) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let body = serde_json::json!({ "enabled": enabled });
            if let Ok(resp) = me.authed_post(port, "/mesh/find").json(&body).send().await {
                if resp.status().is_success() {
                    if let Ok(dto) = resp.json::<MeshRespDTO>().await {
                        me.state.lock().mesh = dto.mesh;
                    }
                    me.show_toast(if enabled {
                        "已开启 DHT 无服务器节点发现"
                    } else {
                        "已关闭 DHT 节点发现"
                    });
                }
            }
        });
    }

    pub fn trigger_mesh_set_exit(self: &Arc<Self>, exit_spec: String) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let body = serde_json::json!({ "exit": exit_spec });
            match me.authed_post(port, "/mesh/exit").json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshRespDTO>().await {
                        let label = if dto.mesh.active_exit.is_empty() {
                            "直连 (Direct)".to_string()
                        } else {
                            dto.mesh.active_exit.clone()
                        };
                        me.state.lock().mesh = dto.mesh;
                        me.show_toast(format!("Mesh 出口已切换 -> {label}"));
                    }
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "切换 Mesh 出口失败".into());
                    me.show_toast(msg);
                }
                Err(e) => me.show_toast(format!("切换 Mesh 出口失败：{e}")),
            }
        });
    }

    pub fn trigger_mesh_preview_remove(self: &Arc<Self>, who: String) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let ask = Ask {
                action: "with".into(),
                who: who.clone(),
                ..Ask::default()
            };
            match me.authed_post(port, "/mesh/ask").json(&ask).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshAskRespDTO>().await {
                        me.state.lock().mesh_remove_preview = Some(RemovePreviewState {
                            target_name: who,
                            downstream: dto.answer.with,
                        });
                    }
                }
                _ => {
                    me.state.lock().mesh_remove_preview = Some(RemovePreviewState {
                        target_name: who,
                        downstream: Vec::new(),
                    });
                }
            }
        });
    }

    pub fn trigger_mesh_remove(
        self: &Arc<Self>,
        who: String,
        stay: Vec<String>,
        owner_key: String,
    ) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let ask = Ask {
                action: "out".into(),
                who: who.clone(),
                stay,
                key: owner_key.trim().to_string(),
                ..Ask::default()
            };
            match me.authed_post(port, "/mesh/ask").json(&ask).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshAskRespDTO>().await {
                        let mut st = me.state.lock();
                        st.mesh = dto.mesh;
                        st.mesh_remove_preview = None;
                        if st
                            .mesh_remote
                            .as_ref()
                            .is_some_and(|r| r.target_name == who)
                        {
                            st.mesh_remote = None;
                        }
                    }
                    me.show_toast(format!("已吊销 / 移除节点「{who}」"));
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "移除节点失败".into());
                    me.show_toast(msg);
                }
                Err(e) => me.show_toast(format!("移除节点失败：{e}")),
            }
        });
    }

    pub fn trigger_mesh_remote_inspect(self: &Arc<Self>, target: String, pane: String) {
        {
            let mut st = self.state.lock();
            let cur = st.mesh_remote.get_or_insert_with(|| RemoteInspectState {
                target_name: target.clone(),
                active_pane: pane.clone(),
                busy: true,
                about_json: String::new(),
                things_json: String::new(),
                connections_json: String::new(),
                logs_text: String::new(),
                settings_json: String::new(),
                update_status: String::new(),
                last_error: None,
            });
            if cur.target_name != target {
                cur.target_name = target.clone();
                cur.about_json.clear();
                cur.things_json.clear();
                cur.connections_json.clear();
                cur.logs_text.clear();
                cur.settings_json.clear();
                cur.update_status.clear();
            }
            cur.active_pane = pane.clone();
            cur.busy = true;
            cur.last_error = None;
        }
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                if let Some(ref mut r) = me.state.lock().mesh_remote {
                    r.busy = false;
                }
                return;
            };
            me.state.lock().active_daemon_port = port;
            let kind = match pane.as_str() {
                "things" | "connections" | "logs" | "settings" | "update_check" | "about" => {
                    pane.as_str()
                }
                _ => "about",
            };
            let body = serde_json::json!({ "target": target, "kind": kind, "after": 0 });
            match me
                .authed_post(port, "/mesh/remote/inspect")
                .timeout(Duration::from_secs(15))
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshRemoteDataRespDTO>().await {
                        let pretty = serde_json::to_string_pretty(&dto.data)
                            .unwrap_or_else(|_| dto.data.to_string());
                        let mut st = me.state.lock();
                        if let Some(ref mut r) = st.mesh_remote {
                            match kind {
                                "about" => r.about_json = pretty,
                                "things" => r.things_json = pretty,
                                "connections" => r.connections_json = pretty,
                                "logs" => r.logs_text = pretty,
                                "settings" => r.settings_json = pretty,
                                "update_check" => r.update_status = pretty,
                                _ => {}
                            }
                            r.busy = false;
                            r.last_error = None;
                        }
                    } else if let Some(ref mut r) = me.state.lock().mesh_remote {
                        r.busy = false;
                    }
                }
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| format!("HTTP {code}"));
                    if let Some(ref mut r) = me.state.lock().mesh_remote {
                        r.busy = false;
                        r.last_error = Some(msg);
                    }
                }
                Err(e) => {
                    if let Some(ref mut r) = me.state.lock().mesh_remote {
                        r.busy = false;
                        r.last_error = Some(e.to_string());
                    }
                }
            }
        });
    }

    pub fn trigger_mesh_remote_update(self: &Arc<Self>, target: String) {
        if let Some(ref mut r) = self.state.lock().mesh_remote {
            r.busy = true;
            r.update_status = "正在远程下载并执行 60s 试运行升级…".into();
            r.last_error = None;
        }
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let body = serde_json::json!({ "target": target });
            match me
                .authed_post(port, "/mesh/remote/update")
                .timeout(Duration::from_secs(360))
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dto) = resp.json::<MeshRemoteTrialRespDTO>().await {
                        let summary = format!(
                            "升级成功并已确认提交 (release={}, direct={})",
                            dto.trial.release, dto.trial.straight
                        );
                        if let Some(ref mut r) = me.state.lock().mesh_remote {
                            r.busy = false;
                            r.update_status = summary.clone();
                        }
                        me.show_toast(summary);
                    }
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "远程更新失败（节点将自动回滚）".into());
                    if let Some(ref mut r) = me.state.lock().mesh_remote {
                        r.busy = false;
                        r.last_error = Some(msg.clone());
                    }
                    me.show_toast(msg);
                }
                Err(e) => {
                    if let Some(ref mut r) = me.state.lock().mesh_remote {
                        r.busy = false;
                        r.last_error = Some(e.to_string());
                    }
                    me.show_toast(format!("远程更新失败：{e}"));
                }
            }
        });
    }

    pub fn trigger_mesh_remote_restart(self: &Arc<Self>, target: String) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let Ok(port) = me.ensure_daemon_for_mode(WinRoutingMode::Proxy).await else {
                return;
            };
            me.state.lock().active_daemon_port = port;
            let body = serde_json::json!({ "target": target });
            match me
                .authed_post(port, "/mesh/remote/restart")
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    me.show_toast("已向远端节点发送重启指令");
                }
                Ok(resp) => {
                    let msg = resp
                        .json::<DaemonErrDTO>()
                        .await
                        .ok()
                        .and_then(|d| d.error)
                        .unwrap_or_else(|| "重启失败".into());
                    me.show_toast(msg);
                }
                Err(e) => me.show_toast(format!("重启失败：{e}")),
            }
        });
    }

    pub fn trigger_set_service_boot(self: &Arc<Self>, enabled: bool) {
        let me = Arc::clone(self);
        self.rt.spawn(async move {
            let port = me.state.lock().active_daemon_port;
            let body = serde_json::json!({ "enabled": enabled });
            match me
                .authed_post(port, "/service/boot")
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    me.state.lock().service_boot_start = enabled;
                    me.show_toast(if enabled {
                        "已开启 YamabikoService 开机自启"
                    } else {
                        "已关闭开机自启（手动启动）"
                    });
                }
                _ => me.show_toast("修改服务开机启动失败"),
            }
        });
    }
}
