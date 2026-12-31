// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod config;
pub mod engine;
pub mod faketcp;
pub mod tcp_tls;
pub mod udp_multipath;

pub use config::{
    decode_hex, encode_hex, parse_dual_stack_tun_addrs, parse_duration_seconds, parse_port_range,
    resolve_endpoint_cached, resolve_endpoint_cached_sync, HostIpCache, LogsSnapshot, RingLogger,
    ServerEndpoint, TelemetrySnapshot, TsubasaEngineError, TunnelConfig, TunnelStatsSnapshot,
};
pub use engine::TsubasaEngine;
pub use faketcp::{
    FakeTcpDialError, FakeTcpDialParams, FakeTcpDialer, FakeTcpTransport, FakeTcpWireBackend,
    RawFakeTcpOpenError, RawFakeTcpOpener, RawFakeTcpSocket, FAKE_TCP_LOOK_KEEPALIVE,
    FAKE_TCP_WIRE_OVERHEAD, IPV6_EXTRA_OVERHEAD,
};
