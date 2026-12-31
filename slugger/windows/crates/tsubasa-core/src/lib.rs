// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

pub mod crypto;
pub mod faketcp;
pub mod fec;
pub mod link;
pub mod mesh;
pub mod mimic;
pub mod node;
pub mod obfs;
pub mod routing;
pub mod stream;
pub mod transport;
pub mod wire;

#[cfg(test)]
mod v313_tests;

pub use crypto::{
    derive_psk, derive_psk_hex, dht_sha1_target, mesh_derive_node_keys, mesh_ed25519_sign,
    mesh_ed25519_verify, mesh_node_id, mesh_pairwise_psk, packet_path, sha256_hex, CutIn,
    DecapsulationKey768, EncapsulationKey768, HybridInit, HybridInitiator, HybridReply, MlkemError,
    PathJoin, PieceCollector, ReplayVerdict, ReplayWindow, TsubasaCryptoError, TsubasaInitiator,
    TsubasaPacketHeader, TsubasaResponder, TsubasaSession, CAPABILITIES, CAP_310, CAP_312,
    CAP_ALONG, CAP_ANY_CUT, CAP_BACK, CAP_BRIEF, CAP_CARRY, CAP_CREDIT, CAP_DATAGRAM,
    CAP_DATAGRAM_PACKET, CAP_ELSEWHERE, CAP_HOPS, CAP_NAMED, CAP_OUTSIDERS, CAP_PQ, CAP_PROBED,
    CAP_RUNS, CAP_STREAM, CAP_THIRDS, CAP_TWO_KEYS, CAP_WAITS, CIPHERTEXT_SIZE_768,
    ENCAPSULATION_KEY_SIZE_768, FIELD_PIECE, FIELD_SPARE, HEADER_SIZE, HYBRID_INIT_MIN,
    HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE, HYBRID_REPLY_MIN, MIN_PROTOCOL_VERSION,
    PIECES_LEAST, PIECES_MOST, PROTOCOL_VERSION, PSK_SIZE, SHORT_HEADER_SIZE, SHORT_OVERHEAD,
};
pub use faketcp::{
    answer_tls_segments, AutoAct, AutoIn, AutoPhase, AutoTick, AutoWire, FakeTcpEndpoint,
    FakeTcpError, FakeTcpSegment, LinuxLook, RecordShaper, SegClient, SynGate, AGAIN_MOST,
};
pub use fec::{
    along_pick, fec_enough, fec_rebuild, gf_add_mul_scalar, gf_coeffs_for, gf_gen_coeffs,
    gf_gen_coeffs_mixed, gf_kernel_name, gf_scale_scalar, how_encode, how_for, how_id, how_reach,
    how_thin, AlongCame, AlongSent, BlockRepair, FECBlock, FECDecoder, FECEncoder, FECMath,
    FECShortfall, RecoveredSymbol, RepairMeta,
};
pub use link::{
    came_has, came_mark, pq_wait, worth_telling, Fates, FatesEstimator, HARQConfig, LinkEvent,
    PathReach, PathStat, Reach, ReorderBuffer, SizeWindowCalibrator, TsubasaLink, Weather,
    LONG_SILENCE, PQ_TIMEOUT, REACH_DOUBT, REACH_GUESS, REACH_MIN, REACH_NEAR, REACH_ROOM,
    REACH_RUN, REACH_SOON, REACH_SOON_MS, REACH_SURE, REPORT_EVERY, REPORT_WORTH_BYTES,
    WAY_LOSS_COST_S, WAY_ROOM,
};
pub use mimic::{
    ack_frame, at_port, fresh_x25519_public, given_names, number_len, ordered_site_names, said,
    site_draw_key, split_ports_with_spare, Far, HellosCache, LookFlowLimiter,
    MimicClientHandshake, MimicDataShaper, MimicError, MimicServer, MimicShape, MimicTlsStream,
    SiteChooser, SitePool, WireShaper, CUTS_BELIEVED, CUTS_KEPT, DATA_OVERHEAD_CLIENT,
    DATA_OVERHEAD_SERVER, DEFAULT_SHAPE, FLOW_GOES_ON, FLOW_LEAST, HELLOS_UNANSWERED,
    MAX_LOOK_FLOWS_PER_SEC, SITE_BEHIND, SITE_CUT_FOR, SITE_KEPT, SITE_LONG, SITE_NAMES,
    SITE_TRIES,
};
pub use node::{
    parse_also_endpoints, parse_ports, AppConfig, AppearancePreference, NodeConfig, RoutingPolicy,
    Scorecard, ScorecardEvaluator, ShinkansenLine, PORTS_MOST,
};
pub use obfs::{ObfsError, ObfsMode, Obfuscator, ShortObfuscator};
pub use routing::{
    is_local_network_domain, no_http3, CustomRule, CustomRuleKind, IPv4CIDR, LinkOnlyFilter,
    PacketDNSInterceptor, Refuser6, RoutingAction, RuleMatchResult, SplitRules,
    LOCAL_NETWORK_DOMAINS,
};
pub use stream::{
    encode_datagram_packet, parse_datagram_packet, too_long_quic_datagram, BlockEntry, CCTally,
    CCView, LocalTCPBridge, MaxPacketFn, MeshDatagramCodec, MeshDatagramReassembler,
    NonBlockingReadResult, OwedFn, PacketKind, PathEstimator, PathProviderFn, PathView, RecvBlock,
    RecvSlot, RecvStore, ReportingFn, SendBatchFn, SendDatagramPacketFn, SendPacketFn,
    StreamConfig, StreamConn, StreamError, StreamRecvSlot, StreamRecvStore, StreamResume,
    StreamStats, TsubasaStream, DATAGRAM_PACKET_TAG, IN_BLOCK, LAST_NUMBER,
    MAX_DATAGRAMS_IN_BYTES, MAX_DATAGRAMS_YET_BYTES, RESET_NOT_GIVEN,
};
pub use transport::{
    decode_hex, encode_hex, parse_dual_stack_tun_addrs, parse_duration_seconds, parse_port_range,
    resolve_endpoint_cached, resolve_endpoint_cached_sync, FakeTcpDialError, FakeTcpDialParams,
    FakeTcpDialer, FakeTcpTransport, FakeTcpWireBackend, HostIpCache, LogsSnapshot,
    RawFakeTcpOpenError, RawFakeTcpOpener, RawFakeTcpSocket, RingLogger, ServerEndpoint,
    TelemetrySnapshot, TsubasaEngine, TsubasaEngineError, TunnelConfig, TunnelStatsSnapshot,
    FAKE_TCP_LOOK_KEEPALIVE, FAKE_TCP_WIRE_OVERHEAD, IPV6_EXTRA_OVERHEAD,
};
pub use wire::{
    spends, AckPayload, CreditEntry, DropWindow, FrameCodec, FrameError, FrameType, HopStatus,
    KemKind, NackEntry, ParsedFrame, ProbeSpec, SizingChunk, SizingError, SizingParams,
    SizingPolicy, ACK_CAME_LEN, FIELD_CREDIT, FIELD_FROM, FIELD_HAVE, FLAG_FIELDS, FLAG_WANT,
    KEEP_OVER, KEM_CIPHER_REPAIR, KEM_CIPHER_SOURCE, KEM_HAVE, KEM_KEY_REPAIR, KEM_KEY_SOURCE,
    ON_TRIAL, VIA_PASSED_ON, VIA_TO_MAKER,
};
