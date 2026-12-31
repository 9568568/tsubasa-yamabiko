// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Native Rust Mesh engine (`v313.05` wire-compatible with Go `third_party/tsubasa/mesh`,
//! `internal/dht`, `relay/{mesh,door,find,talk,via,asked,nodeexit}`, and `internal/qr`).

pub mod dht;
pub mod identity;
pub mod map;
pub mod qr;
pub mod remote;
pub mod runtime;
pub mod wire;

#[cfg(test)]
mod tests;

pub use dht::{
    bencode_cut, bencode_dict, bencode_head, bencode_number, bencode_text, bep44_signed_payload,
    build_ro_query, compact_addr_v4, is_public_dht_addr, verify_bep44_item, DhtError, DhtNode,
    DhtSendFn, DHT_ENTRIES, DHT_MOST_BYTES,
};
pub use identity::{
    MeshError, MeshPublic, Network, NodeId, NodeKey, Owner, CERT_LINE_PREFIX, INVITE_LINE_PREFIX,
    NET_LINE_PREFIX, OWNER_LINE_PREFIX, SHARE_LINE_PREFIX,
};
pub use map::{
    address_of, day_of, days_of, sanitize_hostname, sanitize_label, secret_to_key,
    whereabouts_spot, AccessKind, Answer, Ask, Digest, Entry, Given, MachineRef, MapOut, MeshDir,
    MeshMap, MeshNode, TakenFn, Whereabouts, GUEST_RELAYS, INVITE_CALLS, INVITE_SECRET_LEN,
    LINE_LEN, MAX_PAST, OUT_FOR, OUT_MOST,
};
pub use qr::QrMatrix;
pub use remote::{
    decode_http_response, encode_http_request, extract_html_title, http_over_stream,
    probe_local_port, things_over_stream, try_afar_trial, MeshHttpResponse, MeshThing,
    RemoteAbout, RemoteTrialResult, RemoteUpdateCheck, RemoteUpdateStart, DEFAULT_TRIAL_TIMEOUT,
    STREAM_TARGET_IP, STREAM_TARGET_KEEPER, STREAM_TARGET_THINGS, TRIAL_POLL_INTERVAL,
};
pub use runtime::{
    agreed, agreed_reflexive, beside_talk_token, build_knock_packet, by_way, draw_half,
    extract_join_or_share, handle_inbound_mesh_stream, is_beside_of,
    is_forbidden_remote_keeper_request, is_hosts_own, is_open_ip, is_way, named_talk_token,
    parse_mesh_exit_spec, reached_at, select_best_relays, token_of, way_of, LocalKeeperHandler,
    MeshDoor, MeshInvitationView, MeshManager, MeshPeerView, MeshRuntime, MeshSharedNetworkView,
    MeshSnapshot, MeshStatusView, MeshTalk, ParsedMeshExit, A_TALK, BESIDE_IT, LOOK_AGAIN,
    LOOK_LEAST, LOOK_MOST, LOOK_SOON, LOST_AFTER, LOST_NETWORK, LOST_OTHER, LOST_ROUTERS,
    MAP_ROOM, MAX_WAYS, MESH_DEFAULT_MAX_WIRE, MESH_RUNS_LABEL, MISSED_FOR, NODE_KEEPALIVE,
    NODE_QUIET, OPEN_EVERY, REMOTE_MUTATION_FORBIDDEN_ERROR, WORD_FOR,
};
pub use wire::{
    cert_line, good_name, good_what, is_join_line, is_share_line, parse_cert_line, unmap_ip,
    unmap_sockaddr, Cert, Grant, IpPrefix, LinkStat, Place, Record, Rights, ANYWHERE, CERT_LABEL,
    INVITED_FOR, KIND_CERT, KIND_LIST, KIND_RECORD, RECORD_LABEL,
};
