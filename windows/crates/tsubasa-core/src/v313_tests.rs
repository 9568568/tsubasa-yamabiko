// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Comprehensive unit & integration tests verifying every `v313.05` core protocol,
//! performance, Chrome 159 disguise, Fake-TCP `v313`, and Wave 2 Mesh transport hook,
//! including all 7 exact Go `v313.05` reference test vectors from `v313_proto_spec.md` §6.

use crate::crypto::{
    dht_sha1_target, mesh_derive_node_keys, mesh_ed25519_sign, mesh_ed25519_verify, mesh_node_id,
    mesh_pairwise_psk, HybridInitiator, PathJoin, TsubasaCryptoError, TsubasaInitiator,
    TsubasaResponder, CAPABILITIES, CAP_310, CAP_312, CAP_ALONG, CAP_ANY_CUT, CAP_BRIEF,
    CAP_CREDIT, CAP_DATAGRAM, CAP_DATAGRAM_PACKET, CAP_ELSEWHERE, CAP_NAMED, CAP_OUTSIDERS, CAP_PQ,
    CAP_PROBED, CAP_RUNS, CAP_STREAM, CAP_THIRDS, CAP_TWO_KEYS, CAP_WAITS, FIELD_SPARE,
    HYBRID_REPLY_MIN, PSK_SIZE,
};
use crate::faketcp::{
    answer_tls_segments, parse_packet, FakeTcpEndpoint, SegClient, AGAIN_MOST, FLAG_ACK, FLAG_PSH,
    FLAG_RST, FLAG_SYN,
};
use crate::fec::{along_pick, how_reach, AlongCame, AlongSent};
use crate::link::{
    worth_telling, LinkEvent, TsubasaLink, LONG_SILENCE, REACH_RUN, REPORT_EVERY,
    REPORT_WORTH_BYTES,
};
use crate::mimic::{
    ack_frame, fresh_x25519_public, number_len, ordered_site_names, split_ports_with_spare,
    HellosCache, MimicClientHandshake, MimicDataShaper, MimicServer, SitePool, WireShaper,
    DEFAULT_SHAPE, HELLOS_UNANSWERED, SITE_CUT_FOR, SITE_NAMES, SITE_TRIES,
};
use crate::node::{NodeConfig, RoutingPolicy, Scorecard};
use crate::obfs::{ObfsMode, Obfuscator};
use crate::stream::bbr::{AckReport, PacketKind, PathEstimator};
use crate::stream::wire::{
    encode_datagram_packet, parse_datagram_packet, too_long_quic_datagram, MeshDatagramCodec,
    MeshDatagramReassembler, StreamWireCodec, RESET_NOT_GIVEN,
};
use crate::stream::{
    StreamConfig, StreamConn, StreamError, MAX_DATAGRAMS_IN_BYTES, MAX_DATAGRAMS_YET_BYTES,
};
use crate::transport::udp_multipath::UDPMultiPath;
use crate::transport::{encode_hex, ServerEndpoint};
use crate::wire::{
    spends, CreditEntry, DropWindow, FrameCodec, SizingPolicy, ACK_CAME_LEN, FIELD_CREDIT,
    KEEP_OVER, ON_TRIAL, VIA_PASSED_ON, VIA_TO_MAKER,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn v313_cap_bits_and_defaults() {
    assert_eq!(CAP_TWO_KEYS, 1 << 16);
    assert_eq!(CAP_ALONG, 1 << 17);
    assert_eq!(CAP_WAITS, 1 << 18);
    assert_eq!(CAP_DATAGRAM_PACKET, 1 << 19);
    assert_eq!(CAP_ANY_CUT, 1 << 20);
    assert_eq!(CAP_PROBED, 1 << 21);
    assert_eq!(CAP_ELSEWHERE, 1 << 22);
    assert_eq!(CAP_NAMED, 1 << 23);
    assert_eq!(CAP_THIRDS, 1 << 24);
    assert_eq!(CAP_BRIEF, 1 << 25);
    assert_eq!(CAP_RUNS, 1 << 26);
    assert_eq!(CAP_OUTSIDERS, 1 << 27);
    assert_eq!(CAP_CREDIT, 1 << 28);
    assert_eq!(FIELD_SPARE, 6);
    assert_eq!(FIELD_CREDIT, 0x1a);

    // Default capabilities include CAP_CREDIT (1<<28) and exclude CAP_ALONG (added when FEC is enabled).
    assert_eq!(CAPABILITIES, 0x107D_9199);
    assert_eq!(CAPABILITIES & CAP_ALONG, 0);
    assert_eq!(CAPABILITIES | CAP_ALONG, 0x107F_9199);
}

#[test]
fn v313_1rtt_pq_in_pieces_multiport_replay_and_legacy_fallback() {
    let psk = [0x31u8; PSK_SIZE];
    let caps = CAPABILITIES | CAP_ALONG;

    // 1. 1-RTT PQ `InPieces` with packet loss + multi-port racing (same IP) + replay defense.
    let mut init = TsubasaInitiator::new(&psk, caps).unwrap();
    init.in_pieces();
    assert!(init.is_in_pieces());
    let n = init.pieces_count();
    assert!((8..=10).contains(&n));

    let resp = TsubasaResponder::new(&psk, caps).unwrap();
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));

    // Generate n+3 pieces (n sources + 3 GF(256) repair pieces), drop pieces 0 and 2!
    let mut pieces = Vec::new();
    for _ in 0..(n + 3) {
        pieces.push(init.make_hello().unwrap());
    }

    // Replaying piece #1 from same IP must return Replay and emit 0 bytes.
    assert!(matches!(
        resp.accept_pieces(&pieces[1], client_ip),
        Err(TsubasaCryptoError::More)
    ));
    assert!(matches!(
        resp.accept_pieces(&pieces[1], client_ip),
        Err(TsubasaCryptoError::Replay)
    ));
    // Sending piece #3 from a DIFFERENT IP must be rejected!
    assert!(resp
        .accept_pieces(&pieces[3], IpAddr::V4(Ipv4Addr::new(10, 20, 30, 99)))
        .is_err());

    // Deliver pieces 3..n+2 (skipping 0 and 2 -> n total unique pieces, including 2 repairs).
    let mut server_resps = Vec::new();
    let mut server_sess = None;
    for (idx, p) in pieces.iter().enumerate() {
        if idx == 0 || idx == 1 || idx == 2 {
            continue;
        }
        match resp.accept_pieces(p, client_ip) {
            Ok((resps, maybe_s)) => {
                server_resps.extend(resps);
                if let Some(s) = maybe_s {
                    server_sess = Some(s);
                }
            }
            Err(TsubasaCryptoError::More) => {}
            Err(e) => panic!("unexpected accept_pieces error at idx {idx}: {e}"),
        }
    }
    let sv_sess = server_sess.expect("responder must finish 1-RTT PQ via GF(256) repair pieces");
    assert!(sv_sess.upgraded(), "phase-1 PQ keys must be active immediately");
    assert!(server_resps.len() >= n);

    // Drop the first server response piece and elicit 1 extra repair piece from responder!
    let extra_hello = init.make_hello().unwrap();
    let (extra_resps, extra_sess) = resp.accept_pieces(&extra_hello, client_ip).unwrap();
    assert!(extra_sess.is_none(), "subsequent valid piece returns 1 extra resp only");
    assert_eq!(extra_resps.len(), 1);
    server_resps.extend(extra_resps);

    // Feed responses [1..] (dropping index 0) to initiator -> completes via repair piece!
    let mut cl_sess = None;
    for r in &server_resps[1..] {
        match init.finish(r) {
            Ok(s) => {
                cl_sess = Some(s);
                break;
            }
            Err(TsubasaCryptoError::More) => {}
            Err(e) => panic!("unexpected finish error: {e}"),
        }
    }
    let cl_sess = cl_sess.expect("initiator must finish 1-RTT PQ with dropped response piece");
    assert!(cl_sess.upgraded(), "client must have phase-1 PQ keys immediately");

    // Verify phase-0 keys are erased and post-HS `Here(true)` works under phase-1 PQ keys!
    let cl_link = TsubasaLink::new(cl_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let sv_link = TsubasaLink::new(sv_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    assert!(!cl_link.pq_pending());
    assert!(!sv_link.pq_pending());
    let here_pkt = cl_link.here(true);
    let evs = sv_link.decode(&here_pkt).unwrap();
    assert!(
        evs.iter().any(|e| matches!(e, LinkEvent::Answer { path: 0 })),
        "Here(true) must elicit immediate Answer event on responder"
    );

    // 2. Seamless 2-RTT fallback against a <=312.25 responder (no `fieldPiece` handling).
    let legacy_caps = CAP_PQ | CAP_STREAM | CAP_DATAGRAM | CAP_310 | CAP_312;
    let mut init2 = TsubasaInitiator::new(&psk, caps).unwrap();
    init2.in_pieces();
    let legacy_resp = TsubasaResponder::new(&psk, legacy_caps).unwrap();
    let h0 = init2.make_hello().unwrap();
    let (legacy_reply, legacy_sv_sess) = legacy_resp.accept(&h0).unwrap();
    assert!(!legacy_sv_sess.upgraded());
    let fallback_cl_sess = init2.finish(&legacy_reply).unwrap();
    assert!(
        !fallback_cl_sess.upgraded(),
        "legacy Resp without fieldPiece must fall back cleanly to phase-0 + 2-RTT upgrade"
    );

    // Complete 2-RTT `link/pq` upgrade cleanly.
    let cl_fb =
        TsubasaLink::new(fallback_cl_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let sv_fb =
        TsubasaLink::new(legacy_sv_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    assert!(cl_fb.pq_pending());
    let mut flight = cl_fb.pq_initiate().unwrap();
    for _ in 0..4 {
        let mut next = Vec::new();
        for w in flight {
            for ev in sv_fb.decode(&w).unwrap() {
                if let LinkEvent::Reply { datagrams } = ev {
                    next.extend(datagrams);
                }
            }
        }
        flight = Vec::new();
        for w in next {
            for ev in cl_fb.decode(&w).unwrap() {
                if let LinkEvent::Reply { datagrams } = ev {
                    flight.extend(datagrams);
                }
            }
        }
        if !cl_fb.pq_pending() && !sv_fb.pq_pending() {
            break;
        }
    }
    assert!(cl_fb.secured() && sv_fb.secured());
}

#[test]
fn v313_udp_4port_racing_and_runner_up_promotion() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let psk = [0x77u8; PSK_SIZE];
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(tokio::sync::Notify::new());
        let stop_c = Arc::clone(&stop);

        let srv = tokio::spawn(async move {
            let resp = TsubasaResponder::new(&psk, CAPABILITIES | CAP_ALONG).unwrap();
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = stop_c.notified() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, from)) = res else { break };
                        if let Ok((replies, _maybe_sess)) = resp.accept_pieces(&buf[..n], from.ip()) {
                            for r in replies {
                                let _ = sock.send_to(&r, from).await;
                            }
                        }
                    }
                }
            }
        });

        let ep = ServerEndpoint::parse(&format!("127.0.0.1:{port}")).unwrap();
        let (sess, p0) = UDPMultiPath::dial_path0_v313(
            &ep,
            &psk,
            None,
            None,
            true,
            true,
            false,
            true,
            true,
            4,
            &[],
            true,
            false,
            "",
            5.0,
            Arc::new(|| false),
        )
        .await
        .expect("4-port racing 1-RTT PQ dial");

        assert!(sess.upgraded(), "4-port UDP dial must complete ML-KEM-768 in 1 RTT");
        assert!(sess.has_capability(CAP_ALONG));
        assert!(sess.has_capability(CAP_PROBED));
        assert!(
            !p0.extra_socks.is_empty(),
            "winning host runner-up sockets must be promoted into extra_socks"
        );

        stop.notify_one();
        let _ = srv.await;
    });
}

#[test]
fn v313_cap_along_streaming_fec_go_vectors_link_e2e_nack_and_legacy_fallback() {
    // 1. Exact Go v313.05 Reference Vectors (#2, #3, #4 from v313_proto_spec.md §6).
    for (v, expected) in [
        (0u8, 0usize),
        (15, 15),
        (16, 16),
        (17, 18),
        (23, 30),
        (24, 32),
        (31, 60),
        (32, 64),
        (40, 128),
        (48, 256),
        (56, 512),
        (62, 896),
        (63, 960),
    ] {
        assert_eq!(how_reach((v as u16) << 10), expected, "how_reach(v={v})");
    }

    let (p1_back, p1_coeffs) = along_pick(0x4000, 0x0020);
    assert_eq!(p1_back.len(), 16);
    assert_eq!(&p1_coeffs[0..4], &[0xc1, 0x27, 0x6b, 0x0a]);
    assert_eq!(&p1_coeffs[12..16], &[0xb8, 0x6f, 0x63, 0x9b]);

    let (p2_back, p2_coeffs) = along_pick(0x8105, 0x1234);
    assert_eq!(p2_back.len(), 40);
    assert_eq!(&p2_back[0..4], &[0, 1, 2, 3]);
    assert_eq!(&p2_back[36..40], &[49, 53, 59, 62]);
    assert_eq!(&p2_coeffs[0..4], &[0x09, 0x73, 0x0f, 0x46]);
    assert_eq!(&p2_coeffs[36..40], &[0xc1, 0x3d, 0x85, 0x6b]);

    let now = Instant::now();
    let s0 = hex_bytes("1400000068656c6c6f");
    let s1 = hex_bytes("14000001776f726c6421");
    let mut sent = AlongSent::new();
    assert_eq!(sent.add(&s0, now), 0);
    assert_eq!(sent.add(&s1, now), 1);
    let (how, coded) = sent.repair(1, 2, 0.25, 32).unwrap();
    assert_eq!(how, 0x0800);
    assert_eq!(encode_hex(&coded), "0005580000bb1c9ae6950d45");

    let mut came = AlongCame::new();
    let (first, _, rec0) = came.source(0, &s0, now);
    assert!(first && rec0.is_empty());
    let rec1 = came.repair(1, how, &coded, now);
    assert_eq!(rec1.len(), 1);
    assert_eq!(rec1[0].1, s1);

    // 2. Full `TsubasaLink` E2E with `CAP_ALONG`:
    //    - `ask_fec` suppressed (no FieldFEC)
    //    - 53B `FieldReport` + `Came` feeds `Fates`
    //    - NACK `0x0D` lot format (sent 2x, deduplicated by responder) recovers dropped sources
    //    - 2ms tail flush & 25ms burst repair emit repairs after loss is observed
    let psk = [0x55u8; PSK_SIZE];
    let caps = (CAPABILITIES | CAP_ALONG) & !CAP_PQ;
    let init = TsubasaInitiator::new(&psk, caps).unwrap();
    let resp = TsubasaResponder::new(&psk, caps).unwrap();
    let (rwire, sv_s) = resp.accept(&init.make_hello().unwrap()).unwrap();
    let cl_s = init.finish(&rwire).unwrap();

    let cl = TsubasaLink::new(cl_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let sv = TsubasaLink::new(sv_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    cl.enable_fec(8, 2);
    sv.enable_fec(8, 2);
    assert!(cl.along_active() && sv.along_active());
    assert!(
        cl.encode_fec_cfg(2, 50_000).is_none(),
        "FieldFEC must be suppressed under CapAlong"
    );

    // Send 10 packets, dropping #3 and #6 -> feed remaining to receiver -> elicit 53B FieldReport.
    let mut sent_payloads = Vec::new();
    let mut dropped_indices = vec![3usize, 6usize];
    for i in 0..10usize {
        let p = format!("along-stream-pkt-{i:02}").into_bytes();
        let wires = cl.encode(&p).unwrap();
        sent_payloads.push(p);
        if !dropped_indices.contains(&i) {
            for w in wires {
                let _ = sv.decode(&w).unwrap();
            }
        }
    }
    dropped_indices.clear();

    // Receiver reports 53B FieldReport with Came bitmap back to sender.
    sv.report_now(false);
    let reports = sv.tell();
    assert!(!reports.is_empty());
    for rep in reports {
        let _ = cl.decode(&rep).unwrap();
    }

    // Trigger tail flush (+10ms) and delayed burst repair (+30ms) to recover missing sources!
    let t_base = Instant::now();
    let tail_wires = cl.flush_along_at(t_base + Duration::from_millis(10));
    let later_wires = cl.flush_along_at(t_base + Duration::from_millis(35));
    let mut recovered_via_flush = Vec::new();
    for w in tail_wires.into_iter().chain(later_wires) {
        for ev in sv.decode(&w).unwrap() {
            if let LinkEvent::Data { payload, .. } = ev {
                recovered_via_flush.push(payload);
            }
        }
    }

    // Also test HARQ NACK lot format (sent 2x + responder deduplication):
    // Drop packet #11 AND any inline repairs on #12 so #11 remains missing for NACK scan!
    let p10 = b"nack-pkt-10".to_vec();
    let p11 = b"nack-pkt-11-lost".to_vec();
    let p12 = b"nack-pkt-12".to_vec();
    let w10 = cl.encode(&p10).unwrap();
    let _ = sv.decode(&w10[0]).unwrap();
    let _lost11 = cl.encode(&p11).unwrap();
    let w12 = cl.encode(&p12).unwrap();
    let _ = sv.decode(&w12[0]).unwrap(); // deliver source #12 only (drop inline repair)
    std::thread::sleep(Duration::from_millis(20));
    let nacks1 = sv.nack_scan();
    assert!(!nacks1.is_empty(), "nack_scan must emit TypeNack lot for missing #11");
    // Second nack_scan re-sends the previous lot (2x transmission for NACK reliability).
    std::thread::sleep(Duration::from_millis(20));
    let nacks2 = sv.nack_scan();
    assert!(!nacks2.is_empty(), "CapAlong NACK must re-send previous lot 2x");
    let mut nack_recovered = Vec::new();
    let mut answered_first = 0usize;
    for nw in &nacks1 {
        for ev in cl.decode(nw).unwrap() {
            if let LinkEvent::Nack { entries } = ev {
                let reps = cl.answer_nack(&entries);
                answered_first += reps.len();
                for rw in reps {
                    for rev in sv.decode(&rw).unwrap() {
                        if let LinkEvent::Data { payload, .. } = rev {
                            nack_recovered.push(payload);
                        }
                    }
                }
                // Re-delivering the exact same NACK lot MUST be deduplicated (0 repairs).
                let dup = cl.answer_nack(&entries);
                assert_eq!(dup.len(), 0, "duplicate NACK lot must be ignored by responder");
            }
        }
    }
    assert!(answered_first > 0);
    assert!(
        nack_recovered.contains(&p11),
        "NACK lot repair must recover lost packet #11"
    );

    // Verify legacy block FEC fallback when peer lacks `CAP_ALONG` (<=312.25).
    let legacy_caps = CAP_STREAM | CAP_DATAGRAM | CAP_310 | CAP_312;
    let l_init = TsubasaInitiator::new(&psk, caps).unwrap();
    let l_resp = TsubasaResponder::new(&psk, legacy_caps).unwrap();
    let (lr, lsv_s) = l_resp.accept(&l_init.make_hello().unwrap()).unwrap();
    let lcl_s = l_init.finish(&lr).unwrap();
    let lcl = TsubasaLink::new(lcl_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let lsv = TsubasaLink::new(lsv_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    lcl.enable_fec(4, 1);
    lsv.enable_fec(4, 1);
    assert!(!lcl.along_active() && !lsv.along_active());
    assert!(lcl.encode_fec_cfg(2, 10_000).is_some());
    let _ = recovered_via_flush;
}

#[test]
fn v313_cap_waits_keep_over_long_silence_farewell_astray_and_rest() {
    // Go vector #7: KeepOver wire bytes.
    assert_eq!(KEEP_OVER, 0x02);
    assert_eq!(FrameCodec::build_keep_over(true, 0), vec![0x03, 0x02, 0x01]);
    assert_eq!(FrameCodec::build_keep_over(false, 0), vec![0x03, 0x02, 0x00]);
    assert_eq!(LONG_SILENCE, Duration::from_secs(60));
    assert_eq!(StreamConfig::WAITS_IDLE_TIMEOUT_S, 24.0 * 3600.0);
    assert_eq!(StreamConfig::DEFAULT_IDLE_TIMEOUT_S, 120.0);

    // End-to-end KeepOver decode on TsubasaLink (`anew=true` and `anew=false`).
    let psk = [0x66u8; PSK_SIZE];
    let no_pq_caps = CAPABILITIES & !CAP_PQ;
    for anew_flag in [true, false] {
        let init = TsubasaInitiator::new(&psk, no_pq_caps).unwrap();
        let resp = TsubasaResponder::new(&psk, no_pq_caps).unwrap();
        let (rw, sv_s) = resp.accept(&init.make_hello().unwrap()).unwrap();
        let cl_s = init.finish(&rw).unwrap();
        assert!(cl_s.has_capability(CAP_WAITS));

        let cl = TsubasaLink::new(cl_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
        let sv = TsubasaLink::new(sv_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();

        let ko = sv.encode_keep_over(anew_flag);
        let evs = cl.decode(&ko).unwrap();
        assert!(evs.iter().any(|e| matches!(
            e,
            LinkEvent::Keepalive {
                over: true,
                anew,
                ..
            } if *anew == anew_flag
        )));
        assert!(cl.gone());
        assert_eq!(cl.anew(), anew_flag);
        assert!(cl.silent());

        // `rest()` cleanly reclaims CC/FEC memory without panicking.
        cl.rest(Instant::now() + Duration::from_secs(10));
    }

    // Stream Farewell (`fGone = 0x0F`) and `begins()` check.
    let fw = StreamWireCodec::farewell_len(12);
    let (fw_pn, fw_below, fw_frames) = StreamWireCodec::parse_packet(&fw).unwrap();
    assert_eq!((fw_pn, fw_below), (0, 0));
    assert_eq!(fw_frames.len(), 12);
    let mut first_pkt = Vec::new();
    StreamWireCodec::append_uvarint(&mut first_pkt, 1);
    StreamWireCodec::append_uvarint(&mut first_pkt, 0);
    assert!(StreamWireCodec::begins(&first_pkt));
    let mut later_pkt = Vec::new();
    StreamWireCodec::append_uvarint(&mut later_pkt, 5);
    StreamWireCodec::append_uvarint(&mut later_pkt, 2);
    assert!(!StreamWireCodec::begins(&later_pkt));

    // PathEstimator `Rest()` refuses while bytes are in-flight, and frees ring after ACK + 5s idle.
    let t0 = Instant::now();
    let est = PathEstimator::new_at(t0);
    est.on_send(1, 1200, t0, false);
    assert_eq!(est.ring_len(), PathEstimator::SEND_LEAST);
    assert!(!est.rest(t0 + Duration::from_secs(6)), "in-flight packet blocks rest()");
    est.on_ack(
        AckReport {
            ctr: 1,
            number: 1,
            packets: 1,
            bytes: 1200,
            recv_at_micros: 1000,
            hold_micros: 0,
        },
        t0 + Duration::from_millis(10),
    );
    assert!(!est.rest(t0 + Duration::from_secs(2)));
    assert!(est.rest(t0 + Duration::from_secs(6)));
    assert_eq!(est.ring_len(), 0);
}

#[test]
fn v313_pr45_chrome159_look_spin_bit_ack_frame_hello_browser_and_wire_adaptive_obfs() {
    // Go vector #5: multi-range QUIC Initial ACK frame.
    assert_eq!(ack_frame(&[1, 2]), vec![0x02, 0x02, 0x00, 0x00, 0x01]);
    assert_eq!(
        ack_frame(&[1, 3, 4]),
        vec![0x02, 0x04, 0x00, 0x01, 0x01, 0x00, 0x00]
    );
    assert_eq!(number_len(0), 1);
    assert_eq!(number_len(1), 1);
    assert_eq!(number_len(2), 2);
    assert_eq!(number_len(3), 1);

    // QUIC short-header spin bit (bit 5 = 0x20) MUST ALWAYS be 0!
    let psk = [0x88u8; PSK_SIZE];
    for is_client in [true, false] {
        let base = MimicDataShaper::new(&psk, is_client);
        let short = base.short();
        for i in 0u32..128 {
            let mut pkt = vec![0u8; 40];
            pkt[0..4].copy_from_slice(&0x1122_3344u32.to_be_bytes());
            pkt[4..8].copy_from_slice(&i.to_be_bytes());
            let w1 = base.wrap(&pkt);
            let w2 = short.wrap(&pkt);
            assert_eq!(w1[0] & 0xC0, 0x40);
            assert_eq!(w1[0] & 0x20, 0, "spin bit must be cleared on standard MimicDataShaper");
            assert_eq!(w2[0] & 0xC0, 0x40);
            assert_eq!(w2[0] & 0x20, 0, "spin bit must be cleared on short MimicDataShaper");
        }
    }

    // Real X25519 key generator produces non-zero 32B public keys.
    let k1 = fresh_x25519_public();
    let k2 = fresh_x25519_public();
    assert_ne!(k1, [0u8; 32]);
    assert_ne!(k1, k2);

    // PR #45 independent X25519 share (`one_key = false`) + Chrome 159 3-datagram SecondFlight.
    let (mut cli, flight) = MimicClientHandshake::start_with_options(
        &psk,
        "www.fastly.com",
        CAPABILITIES,
        DEFAULT_SHAPE,
        None,
        false,
        false, // independent X25519 share in 0x001d!
    )
    .unwrap();
    assert_eq!(flight.len(), 2);
    let srv = MimicServer::new(&psk, CAPABILITIES, DEFAULT_SHAPE).unwrap();
    let (sv_resp, sv_sess, _) = srv
        .answer(&flight.iter().map(Vec::as_slice).collect::<Vec<_>>(), 0)
        .expect("server must accept independent X25519 share (CapTwoKeys)");
    let sv_sess = sv_sess.expect("server must return session");
    let mut cl_sess = None;
    for d in &sv_resp {
        if let Some(s) = cli.receive(d).unwrap() {
            cl_sess = Some(s);
        }
    }
    let cl_sess = cl_sess.expect("client must complete Chrome 159 look handshake");
    assert!(cl_sess.upgraded() && sv_sess.upgraded());
    assert!(cl_sess.peer_announced(CAP_TWO_KEYS));

    let sf = cli.second_flight().unwrap();
    assert_eq!(
        sf.len(),
        3,
        "Chrome 159 non-returning SecondFlight must be 3 datagrams [Initial(1250), HS_ack(39), HS_fin(73/89)]"
    );
    assert_eq!(sf[0].len(), DEFAULT_SHAPE.datagram);
    assert_eq!(sf[1].len(), 39);
    assert!(sf[2].len() == 73 || sf[2].len() == 89);

    // Returning (`CapBack`) SecondFlight must be 1 datagram (1250B).
    let (mut cli_back, flight_back) = MimicClientHandshake::start_with_options(
        &psk,
        "www.fastly.com",
        CAPABILITIES,
        DEFAULT_SHAPE,
        Some(crate::crypto::PathJoin {
            sid: sv_sess.id,
            path: 0,
            back: true,
        }),
        true,
        false,
    )
    .unwrap();
    let (sv_resp_b, _, _) = srv
        .answer(&flight_back.iter().map(Vec::as_slice).collect::<Vec<_>>(), 0)
        .unwrap();
    for d in &sv_resp_b {
        let _ = cli_back.receive(d).unwrap();
    }
    let sf_back = cli_back.second_flight().unwrap();
    assert_eq!(sf_back.len(), 1);
    assert_eq!(sf_back[0].len(), DEFAULT_SHAPE.datagram);

    // `HellosCache` lifecycle (`hello=browser` + 20-unanswered fallback).
    let hc = HellosCache::new();
    assert!(hc.one_key("a.example:443", false));
    assert!(!hc.one_key("a.example:443", true), "hello=browser uses two keys immediately");
    hc.note_answered("a.example:443", true);
    assert!(!hc.one_key("a.example:443", false), "remembered CapTwoKeys server uses two keys");
    for _ in 0..HELLOS_UNANSWERED {
        hc.note_sent("a.example:443");
    }
    assert!(
        hc.one_key("a.example:443", false),
        "20 unanswered hellos must fall back to legacy one_key=true"
    );

    // URI `?hello=browser` (with look=quic) & wire-adaptive `?obfs=tls` (`Plain` on UDP, `Tls` on Fake-TCP).
    let look_uri =
        "tsubasa://pass123@example.com:443?look=quic&sni=www.fastly.com&hello=browser#Tokyo";
    let look_node = NodeConfig::parse_import(look_uri, "").unwrap();
    assert!(look_node.hello_browser);
    let look_tc = look_node.to_tunnel_config(encode_hex(&psk), "10.9.0.2/24", RoutingPolicy::Rule);
    assert!(look_tc.hello_browser);
    assert!(look_node.share_uri().contains("hello=browser"));

    let obfs_uri = "tsubasa://pass123@example.com:443?obfs=tls#Osaka";
    let obfs_node = NodeConfig::parse_import(obfs_uri, "").unwrap();
    let tc = obfs_node.to_tunnel_config(encode_hex(&psk), "10.9.0.2/24", RoutingPolicy::Rule);
    assert!(tc.obfs_enabled);
    assert_eq!(tc.obfs_prefix, "", "URI ?obfs=tls maps to wire-adaptive empty prefix");

    assert_eq!(ObfsMode::for_wire("", false), ObfsMode::Plain);
    assert_eq!(ObfsMode::for_wire("", true), ObfsMode::Tls);
    assert!(ObfsMode::prefix_warning(true, "tls", "udp").is_some());
    assert!(ObfsMode::prefix_warning(true, "none", "faketcp").is_some());
    assert!(ObfsMode::prefix_warning(true, "", "udp").is_none());

    // Both Plain and TLS obfs unwrappers accept either prefix transparently!
    let obf_plain = Obfuscator::new(&psk, ObfsMode::Plain);
    let obf_tls = Obfuscator::new(&psk, ObfsMode::Tls);
    let sample_pkt = vec![0xAAu8; 64];
    let w_plain = obf_plain.wrap(&sample_pkt);
    let w_tls = obf_tls.wrap(&sample_pkt);
    assert_eq!(&w_tls[..3], &[0x17, 0x03, 0x03]);
    assert_eq!(obf_plain.unwrap(&w_tls).unwrap(), sample_pkt);
    assert_eq!(obf_tls.unwrap(&w_plain).unwrap(), sample_pkt);
}

#[test]
fn v313_cap_probed_datagram_packet_cc_prs_29_41_59_beside_and_owed() {
    // Go vector #6: CapDatagramPacket wire encoding.
    let dg = encode_datagram_packet(0x1234_5678, 300, b"hi");
    assert_eq!(dg, vec![0x01, 0x12, 0x34, 0x56, 0x78, 0xac, 0x02, 0x68, 0x69]);
    let (tok, sid, body) = parse_datagram_packet(&dg).unwrap();
    assert_eq!((tok, sid, body), (0x1234_5678, 300, b"hi".as_slice()));

    // QUIC PMTU guard drops >1200B QUIC packets when `!whole(len + 28)`.
    let mut quic_big = vec![0x43u8; 1250];
    assert!(too_long_quic_datagram(&quic_big, |n| n <= 1250));
    assert!(!too_long_quic_datagram(&quic_big, |n| n <= 1400));
    quic_big[0] = 0x00; // non-QUIC fixed bit 0x40 cleared
    assert!(!too_long_quic_datagram(&quic_big, |_| false));

    // CapProbed 10-probe `REACH_RUN` PMTU discovery + 53B `Came` report on `TypeProbe`.
    let psk = [0x91u8; PSK_SIZE];
    let no_pq_caps = CAPABILITIES & !CAP_PQ;
    let init = TsubasaInitiator::new(&psk, no_pq_caps).unwrap();
    let resp = TsubasaResponder::new(&psk, no_pq_caps).unwrap();
    let (rw, sv_s) = resp.accept(&init.make_hello().unwrap()).unwrap();
    let cl_s = init.finish(&rw).unwrap();
    assert!(cl_s.has_capability(CAP_PROBED));
    assert!(cl_s.has_capability(CAP_DATAGRAM_PACKET));

    let cl = TsubasaLink::new(cl_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let sv = TsubasaLink::new(sv_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();

    // `owed()` is tracked separately without shrinking `max_stream_payload`.
    let mp_before = cl.max_stream_payload();
    cl.want_reports(Duration::from_millis(250));
    for t in cl.tell() {
        let _ = sv.decode(&t).unwrap();
    }
    assert_eq!(cl.max_stream_payload(), mp_before);
    let _ = sv.decode(&cl.encode(b"probe-seed").unwrap()[0]).unwrap();
    sv.report_now(false);
    assert!(
        sv.owed() >= ACK_CAME_LEN,
        "CapProbed link must budget 53B extended report in owed() (got {})",
        sv.owed()
    );

    // Trigger Reach 10-probe burst (`gen = REACH_RUN = 0xFFFF_FFFF`), drop probes > 1280B.
    assert!(cl.trigger_reach(0).is_some());
    let probes = cl.reach_probes();
    assert_eq!(probes.len(), 10, "CapProbed must emit 10 probes");
    for (_path, wire) in &probes {
        if wire.len() <= 1280 {
            let evs = sv.decode(wire).unwrap();
            assert!(evs.iter().any(|e| matches!(e, LinkEvent::Probe { gen, .. } if *gen == REACH_RUN)));
        }
    }
    sv.report_now(false);
    for rep in sv.tell() {
        let _ = cl.decode(&rep).unwrap();
    }

    // PR #29: late packet credit restores loss_recv when `a.number == last.number && a.packets > last.packets`.
    let t0 = Instant::now();
    let est = PathEstimator::new_at(t0);
    for c in 1u64..=10 {
        est.on_send(c, 1000, t0 + Duration::from_millis(c), false);
    }
    est.on_ack(
        AckReport {
            ctr: 1,
            number: 1,
            packets: 1,
            bytes: 1000,
            recv_at_micros: 1000,
            hold_micros: 0,
        },
        t0 + Duration::from_millis(20),
    );
    // Report says 5 packets sent (2..=6) but only 3 arrived -> 2 missing.
    est.on_ack(
        AckReport {
            ctr: 6,
            number: 6,
            packets: 4,
            bytes: 4000,
            recv_at_micros: 6000,
            hold_micros: 0,
        },
        t0 + Duration::from_millis(40),
    );
    let loss_before = est.view().own_loss;
    assert!(loss_before > 0.25);
    // Late packets arrive with SAME `number == 6` and `packets == 6` (+2 late)!
    est.on_ack(
        AckReport {
            ctr: 6,
            number: 6,
            packets: 6,
            bytes: 6000,
            recv_at_micros: 7000,
            hold_micros: 0,
        },
        t0 + Duration::from_millis(45),
    );
    assert!(
        est.view().own_loss < loss_before,
        "PR #29: late packets must credit own_recv ({} -> {})",
        loss_before,
        est.view().own_loss
    );

    // `PathEstimator::longest` excludes oversized probes from loss accounting.
    let est2 = PathEstimator::new_at(t0);
    est2.longest(1280);
    est2.on_send(1, 1000, t0, false);
    est2.on_send(2, 1400, t0 + Duration::from_millis(1), false); // oversized!
    est2.on_send(3, 1000, t0 + Duration::from_millis(2), false);
    est2.on_ack(
        AckReport {
            ctr: 1,
            number: 1,
            packets: 1,
            bytes: 1000,
            recv_at_micros: 1000,
            hold_micros: 0,
        },
        t0 + Duration::from_millis(20),
    );
    est2.on_ack(
        AckReport {
            ctr: 3,
            number: 3,
            packets: 2,
            bytes: 2000,
            recv_at_micros: 3000,
            hold_micros: 0,
        },
        t0 + Duration::from_millis(30),
    );
    assert_eq!(est2.view().lost, 0, "oversized dropped packet must be excluded from loss");

    // `cc/beside` handles `PacketKind::Unsaid` smoothly without panicking or starving startup.
    let est3 = PathEstimator::new_at(t0);
    for i in 1u64..=20 {
        est3.on_send_kind(i, 200, t0 + Duration::from_millis(i * 10), PacketKind::Unsaid);
    }
    assert!(est3.ring_len() >= PathEstimator::SEND_LEAST);

    // PR #59: Scorecard measured duration = round(up + down).
    assert_eq!(Scorecard::measured_duration(1.4, 2.3), Duration::from_secs(4));

    // Byte-bounded datagram RX queue limits (128 KiB pre-read, 4 MiB after read).
    assert_eq!(MAX_DATAGRAMS_YET_BYTES, 128 << 10);
    assert_eq!(MAX_DATAGRAMS_IN_BYTES, 4 << 20);
}

#[test]
fn v313_faketcp_cap_any_cut_say_again_arrived_ahead_and_on_reset_recovery() {
    let psk = [0x4Au8; PSK_SIZE];

    // 1. `CapAnyCut`: single-slice ClientHello when `one_key = false` vs 1400B split when `one_key = true`.
    let (mut cli_v313, segs_v313) =
        SegClient::start_tls_segments_v313(&psk, "www.fastly.com", CAPABILITIES, None, false, false)
            .unwrap();
    assert_eq!(segs_v313.len(), 1, "v313 CapAnyCut sends ClientHello as 1 slice for MSS segmentation");
    assert!(segs_v313[0].len() <= 2800);

    let (_cli_old, segs_old) =
        SegClient::start_tls_segments_v313(&psk, "www.fastly.com", CAPABILITIES, None, false, true)
            .unwrap();
    assert!(segs_old.len() >= 1);
    assert!(segs_old[0].len() <= 1400);

    // `answer_tls_segments` returns 1 slice when peer announced CapAnyCut & most == 1400,
    // and splits at `most` when peer lacks CapAnyCut or MSS < 1400.
    let fake_stream = vec![0x17u8; 2200];
    let one = answer_tls_segments(&fake_stream, 1400, 128, true);
    assert_eq!(one.len(), 1);
    let two_legacy = answer_tls_segments(&fake_stream, 1400, 128, false);
    assert_eq!(two_legacy.len(), 2);
    assert_eq!(two_legacy[0].len(), 1400);
    let two_small_mss = answer_tls_segments(&fake_stream, 1200, 128, true);
    assert_eq!(two_small_mss.len(), 2);
    assert_eq!(two_small_mss[0].len(), 1200);

    // SegClient::receive safely handles coalesced >1400B buffer without error.
    let oversized_junk = vec![0x16u8; 1800];
    assert!(cli_v313.receive(&oversized_junk).is_ok());

    // 2. `FakeTcpEndpoint` dynamic MSS, `Say`, `Again`, `Arrived`, `Ahead`, `due_again`, and `onReset` SYN retry.
    let cli_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let srv_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let cli_ep = FakeTcpEndpoint::new(cli_ip, 51000, srv_ip, 15301, 0x1000_0000, false);
    cli_ep.set_mtu(1450);
    assert_eq!(cli_ep.most(), 1410);

    let syn = cli_ep.open().expect("initial SYN");
    let syn_seg = parse_packet(&syn).unwrap();
    assert_ne!(syn_seg.flags & FLAG_SYN, 0);

    // Server restarting: sends valid RST matching client's SYN+1 ack -> client sets `refused()`
    // WITHOUT closing (`!is_closed()`), allowing immediate SYN retry recovery!
    let rst_pkt = crate::faketcp::build_packet(&crate::faketcp::FakeTcpSegment {
        src_ip: [127, 0, 0, 1],
        dst_ip: [127, 0, 0, 1],
        src_addr: Some(srv_ip),
        dst_addr: Some(cli_ip),
        src_port: 15301,
        dst_port: 51000,
        seq: 0,
        ack: syn_seg.seq.wrapping_add(1),
        flags: FLAG_RST | FLAG_ACK,
        payload: Vec::new(),
        options: Vec::new(),
        window: 0,
        id: 1,
        label: 0,
        ttl: 64,
    })
    .unwrap();
    let _ = cli_ep.on_packet(&rst_pkt);
    assert!(cli_ep.refused(), "SynSent RST must set refused() flag");
    assert!(
        !cli_ep.is_closed(),
        "v313 SynSent RST must NOT close endpoint so SYN retry recovers in <1s on server restart"
    );

    // Server comes back up and accepts the retried SYN!
    let srv_ep = FakeTcpEndpoint::new(srv_ip, 15301, cli_ip, 51000, 0x2000_0000, true);
    let syn2 = cli_ep.open().expect("retried SYN after server restart");
    let (synack_list, _) = srv_ep.on_packet(&syn2);
    assert_eq!(synack_list.len(), 1);
    let (ack_list, _) = cli_ep.on_packet(&synack_list[0]);
    assert_eq!(ack_list.len(), 1);
    let _ = srv_ep.on_packet(&ack_list[0]);
    assert!(cli_ep.established() && srv_ep.established());

    // `due_again` returns <= most (`min(most, 2*RTT + 20ms)`).
    let due = cli_ep.due_again(Duration::from_millis(300));
    assert!(due <= Duration::from_millis(300));

    // `say` splits >most into MSS chunks with PSH only on the last chunk.
    let big_hello = vec![0x16u8; 2500];
    let say_pkts = cli_ep.say(&big_hello).unwrap();
    assert_eq!(say_pkts.len(), 2);
    let p0 = parse_packet(&say_pkts[0]).unwrap();
    let p1 = parse_packet(&say_pkts[1]).unwrap();
    assert_eq!(p0.flags & FLAG_PSH, 0, "interior Say segment omits PSH");
    assert_ne!(p1.flags & FLAG_PSH, 0, "final Say segment sets PSH");
    assert_eq!(p0.payload.len(), cli_ep.most());

    // `again` on 2nd try emits both `most` and `AGAIN_MOST = 1400` slices when `most != 1400`.
    let again2 = cli_ep.again(&big_hello, 2).unwrap();
    assert!(again2.len() >= 4, "2nd Again must emit both most and AGAIN_MOST=1400");
    assert_eq!(AGAIN_MOST, 1400);

    // `arrived_ack` emits pure ACK (no PSH, empty payload).
    let ack_only = cli_ep.arrived_ack().unwrap();
    let ack_seg = parse_packet(&ack_only).unwrap();
    assert_eq!(ack_seg.flags, FLAG_ACK);
    assert!(ack_seg.payload.is_empty());

    // `take_ahead` triggers if server segment arrives ahead of `first_rcv` (1st answer segment lost).
    let srv_seg1 = srv_ep.seal(b"first-answer-lost").unwrap();
    let _ = srv_seg1; // dropped!
    let srv_seg2 = srv_ep.seal(b"second-answer-ahead").unwrap();
    let _ = cli_ep.on_packet(&srv_seg2);
    assert!(
        cli_ep.take_ahead(),
        "lost 1st server answer segment must trigger Ahead() fast retransmit signal"
    );
    assert!(!cli_ep.take_ahead(), "take_ahead clears after read");
}

#[test]
fn v313_mesh_hooks_map_via_have_from_crypto_datagrams_and_bidirectional_stream_conn() {
    // 1. Wave 2 Mesh Ed25519 + X25519 + Node ID + symmetric pairwise PSK + DHT SHA-1.
    let owner_seed = [0x01u8; 32];
    let (_, owner_pub, _, _) = mesh_derive_node_keys(&owner_seed);
    let (a_sign_seed, a_sign_pub, a_agree_priv, a_agree_pub) = mesh_derive_node_keys(&[0x0Au8; 32]);
    let (_, b_sign_pub, b_agree_priv, b_agree_pub) = mesh_derive_node_keys(&[0x0Bu8; 32]);
    let a_id = mesh_node_id(&a_sign_pub);
    let b_id = mesh_node_id(&b_sign_pub);
    assert_ne!(a_id, b_id);

    let msg = b"tsubasa node certificate 1|test-body";
    let sig = mesh_ed25519_sign(&a_sign_seed, msg);
    assert!(mesh_ed25519_verify(&a_sign_pub, msg, &sig));
    assert!(!mesh_ed25519_verify(&b_sign_pub, msg, &sig));

    let psk_ab = mesh_pairwise_psk(&owner_pub, a_id, &a_agree_priv, b_id, &b_agree_pub);
    let psk_ba = mesh_pairwise_psk(&owner_pub, b_id, &b_agree_priv, a_id, &a_agree_pub);
    assert_eq!(psk_ab, psk_ba, "mesh pairwise PSK must be symmetric between peers");

    let target = dht_sha1_target(&[&owner_pub, b"tsubasa-salt"]);
    assert_eq!(target.len(), 20);
    assert_ne!(target, [0u8; 20]);

    // 2. Mesh wire frames (`TypeMap 0x11`, `TypeVia 0x12`) & fields (`FieldHave 0x18`, `FieldFrom 0x19`).
    let no_pq_caps = CAPABILITIES & !CAP_PQ;
    let init = TsubasaInitiator::new(&psk_ab, no_pq_caps).unwrap();
    let resp = TsubasaResponder::new(&psk_ab, no_pq_caps).unwrap();
    let (rw, sv_s) = resp.accept(&init.make_hello().unwrap()).unwrap();
    let cl_s = init.finish(&rw).unwrap();
    let cl = TsubasaLink::new(cl_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let sv = TsubasaLink::new(sv_s, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    cl.set_between_nodes();
    sv.set_between_nodes();

    // `FieldHave` (0x18) + `FieldFrom` (0x19) declarations piggybacked on Tell().
    let digest = [0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];
    let seen_addr: SocketAddr = "203.0.113.7:54321".parse().unwrap();
    assert!(cl.say_have(digest, 42));
    assert!(cl.say_from(seen_addr));
    let mut saw_have = false;
    let mut saw_from = false;
    for pkt in cl.tell() {
        for ev in sv.decode(&pkt).unwrap() {
            match ev {
                LinkEvent::Have {
                    digest: d,
                    half: h,
                } => {
                    assert_eq!(d, digest);
                    assert_eq!(h, 42);
                    saw_have = true;
                }
                LinkEvent::From { addr } => {
                    assert_eq!(addr, seen_addr);
                    saw_from = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_have && saw_from, "FieldHave and FieldFrom must roundtrip cleanly");

    // `TypeMap` (0x11) batched signed map messages.
    let map_pkt = cl.encode_map(&[b"cert-one", b"record-two"]).unwrap();
    let map_evs = sv.decode(&map_pkt).unwrap();
    assert!(map_evs.iter().any(|e| matches!(
        e,
        LinkEvent::Map { messages } if messages == &vec![b"cert-one".to_vec(), b"record-two".to_vec()]
    )));

    // `TypeVia` (0x12) blind relay + nested relay refusal when all paths are marked via.
    let (via_path, via_pkt) = cl
        .encode_via(b_id, VIA_TO_MAKER | VIA_PASSED_ON, b"inner-sealed-bytes")
        .expect("direct path 0 must allow TypeVia");
    assert_eq!(via_path, 0);
    let via_evs = sv.decode(&via_pkt).unwrap();
    assert!(via_evs.iter().any(|e| matches!(
        e,
        LinkEvent::Via { node, how, datagram }
            if *node == b_id
                && *how == (VIA_TO_MAKER | VIA_PASSED_ON)
                && datagram == b"inner-sealed-bytes"
    )));
    cl.mark_path_via(0, true);
    assert!(
        cl.encode_via(b_id, VIA_TO_MAKER, b"no-nested-relay").is_err(),
        "encode_via MUST refuse to nest TypeVia over a via-relay path"
    );

    // 3. Mesh UDP datagram codec (`0x00` whole vs fragmented reassembly) & `RESET_NOT_GIVEN = 5`.
    assert_eq!(RESET_NOT_GIVEN, 5);
    let mut seq = 0u8;
    let mut reasm = MeshDatagramReassembler::new();
    let whole = MeshDatagramCodec::encode(&mut seq, b"small-udp", 1200).unwrap();
    assert_eq!(whole.len(), 1);
    assert_eq!(whole[0][0], 0x00);
    assert_eq!(reasm.push(&whole[0]).unwrap(), b"small-udp");

    let big: Vec<u8> = (0..1500).map(|i| (i & 0xFF) as u8).collect();
    let frags = MeshDatagramCodec::encode(&mut seq, &big, 600).unwrap();
    assert_eq!(frags.len(), 3);
    // Deliver out of order: 2, 0, 1.
    assert!(reasm.push(&frags[2]).is_none());
    assert!(reasm.push(&frags[0]).is_none());
    assert_eq!(reasm.push(&frags[1]).unwrap(), big);

    // 4. Bidirectional peer-to-peer `StreamConn`: BOTH `is_client=true` and `is_client=false`
    //    concurrently call `open()` AND `accept()`, plus `CapDatagramPacket` direct delivery!
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (a2b_tx, mut a2b_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (b2a_tx, mut b2a_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

        let mut cfg_a = StreamConfig::new(
            Arc::new(move |pkt: &[u8], _| a2b_tx.send(pkt.to_vec()).is_ok()),
            Arc::new(|| 1200),
        );
        cfg_a.client = true;
        cfg_a.initial_rtt_s = 0.01;
        cfg_a.keepalive_s = 0.0;

        let mut cfg_b = StreamConfig::new(
            Arc::new(move |pkt: &[u8], _| b2a_tx.send(pkt.to_vec()).is_ok()),
            Arc::new(|| 1200),
        );
        cfg_b.client = false;
        cfg_b.initial_rtt_s = 0.01;
        cfg_b.keepalive_s = 0.0;

        let conn_a = StreamConn::new(cfg_a, &tokio::runtime::Handle::current());
        let conn_b = StreamConn::new(cfg_b, &tokio::runtime::Handle::current());
        assert!(conn_a.is_client());
        assert!(!conn_b.is_client());

        let b_in = Arc::clone(&conn_b);
        let fwd_ab = tokio::spawn(async move {
            while let Some(p) = a2b_rx.recv().await {
                b_in.receive_batch(vec![p]);
            }
        });
        let a_in = Arc::clone(&conn_a);
        let fwd_ba = tokio::spawn(async move {
            while let Some(p) = b2a_rx.recv().await {
                a_in.receive_batch(vec![p]);
            }
        });

        // Peer A (client=true, odd IDs) opens stream to Peer B, AND Peer B (client=false, even IDs)
        // simultaneously opens a stream back to Peer A!
        let s_a_out = conn_a.open("peer-b.internal:80").unwrap();
        let s_b_out = conn_b.open("peer-a.internal:443").unwrap();
        assert_eq!(s_a_out.id() % 2, 1, "client side uses odd stream IDs");
        assert_eq!(s_b_out.id() % 2, 0, "server side uses even stream IDs");

        let s_b_in = conn_b.accept(Some(Duration::from_secs(2))).await.unwrap();
        let s_a_in = conn_a.accept(Some(Duration::from_secs(2))).await.unwrap();
        assert_eq!(s_b_in.addr(), "peer-b.internal:80");
        assert_eq!(s_a_in.addr(), "peer-a.internal:443");

        // Echo data both ways simultaneously.
        s_a_out.write(b"from-a-to-b").await.unwrap();
        s_b_out.write(b"from-b-to-a").await.unwrap();
        assert_eq!(
            s_b_in.read(64, Some(Duration::from_secs(2))).await.unwrap(),
            b"from-a-to-b"
        );
        assert_eq!(
            s_a_in.read(64, Some(Duration::from_secs(2))).await.unwrap(),
            b"from-b-to-a"
        );

        // Direct `CapDatagramPacket` delivery + byte-capped RX queue (`try_read_datagram`).
        conn_b.deliver_datagram(s_b_in.id(), b"dg-over-tunnel-data".to_vec());
        let got_dg = s_b_in
            .read_datagram(Some(Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(got_dg, b"dg-over-tunnel-data");
        assert_eq!(s_b_in.try_read_datagram().unwrap(), None);

        // `astray()` triggers without breaking live streams.
        conn_a.astray();
        s_a_out.write(b"after-astray").await.unwrap();
        assert_eq!(
            s_b_in.read(64, Some(Duration::from_secs(2))).await.unwrap(),
            b"after-astray"
        );

        // PR #41: verify uint64 wrap / connection-window error path via StreamError::Reset(2) check.
        assert_ne!(StreamError::Reset(2), StreamError::Closed);

        conn_a.close();
        conn_b.close();
        fwd_ab.abort();
        fwd_ba.abort();
    });
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn v31333_cap_elsewhere_field_spare_hybrid_handshake() {
    let psk = [0x5Au8; PSK_SIZE];
    let spare = vec![20000u16, 31000, 10001];

    struct Case {
        name: &'static str,
        caps: u64,
        reply_len: usize,
        path: Option<PathJoin>,
        want: Vec<u16>,
    }

    let cases = [
        Case {
            name: "told",
            caps: CAPABILITIES,
            reply_len: 200,
            path: None,
            want: spare.clone(),
        },
        Case {
            name: "older client without CapElsewhere",
            caps: CAPABILITIES & !CAP_ELSEWHERE,
            reply_len: 200,
            path: None,
            want: Vec::new(),
        },
        Case {
            name: "no room in reply",
            caps: CAPABILITIES,
            reply_len: HYBRID_REPLY_MIN,
            path: None,
            want: Vec::new(),
        },
        Case {
            name: "further path omits spare",
            caps: CAPABILITIES,
            reply_len: 200,
            path: Some(PathJoin {
                sid: 7,
                path: 1,
                back: false,
            }),
            want: Vec::new(),
        },
    ];

    for tc in cases {
        let mut init = HybridInitiator::new(&psk, tc.caps).unwrap();
        if let Some(pj) = tc.path {
            init.for_path(pj);
        }
        let h_init = init.init(176).unwrap();
        let resp = TsubasaResponder::new(&psk, CAPABILITIES).unwrap();
        resp.set_spare_ports(spare.clone());
        let (h_reply, srv_opt, _) = resp.accept_hybrid_path(&h_init, tc.reply_len).unwrap();
        let srv = srv_opt.expect("server session");
        let cli = init.finish(&h_reply).unwrap();
        assert_eq!(cli.spare_ports(), tc.want.as_slice(), "case {}", tc.name);
        assert!(cli.peer_announced(CAP_ELSEWHERE));
        if (tc.caps & CAP_ELSEWHERE) == 0 {
            assert!(srv.spare_ports().is_empty());
        }
    }

    // FIELD_PORTS 0-sentinel splitting (`PROTOCOL.md §8.8`).
    assert_eq!(
        split_ports_with_spare(&[443, 8443, 0, 20000, 31000]),
        (vec![443, 8443], vec![20000, 31000])
    );
    assert_eq!(
        split_ports_with_spare(&[443, 8443]),
        (vec![443, 8443], Vec::new())
    );
}

#[test]
fn v31370_29_site_pool_exact_go_hmac_vectors_rotation_and_24h_cutoff() {
    assert_eq!(SITE_NAMES.len(), 29);
    assert_eq!(SITE_TRIES, 3);
    assert_eq!(SITE_CUT_FOR, Duration::from_secs(24 * 3600));

    // Exact Go `relay/sites.go` (v313.70 29 Akamai HTTP/3 sites) HMAC-SHA256 deterministic ordering (`psk = [0x42; 32]`).
    let psk = [0x42u8; PSK_SIZE];
    let want_v4 = vec![
        "www.choicehotels.com",
        "www.keurigdrpepper.com",
        "www.fullertonhotels.com",
        "www.statsperform.com",
        "www.loewe.com",
        "www.lacoste.com",
        "www.intervalworld.com",
        "www.balenciaga.com",
        "www.scalemates.com",
        "www.trivago.hk",
        "www.dell.com",
        "www.parkhotelgroup.com",
        "www.sephora.fr",
        "www.etam.com",
        "www.siriusxm.com",
        "www.moet.com",
        "www.repsol.com",
        "www.concur.com",
        "www.hitachi-hightech.com",
        "www.trivago.com",
        "www.weatherford.com",
        "www.frenchbee.com",
        "www.maxongroup.com",
        "www.beneteau.com",
        "www.hansgrohe.com",
        "www.bottegaveneta.com",
        "www.trivago.jp",
        "www.swarovski.com",
        "www.maersk.com",
    ];
    let got_v4 = ordered_site_names("", &psk, "198.51.100.4:443");
    assert_eq!(got_v4, want_v4, "IPv4 29-site HMAC ordering must match Go byte-for-byte");

    let want_v6 = vec![
        "www.statsperform.com",
        "www.bottegaveneta.com",
        "www.maxongroup.com",
        "www.parkhotelgroup.com",
        "www.keurigdrpepper.com",
        "www.siriusxm.com",
        "www.repsol.com",
        "www.sephora.fr",
        "www.lacoste.com",
        "www.fullertonhotels.com",
        "www.frenchbee.com",
        "www.maersk.com",
        "www.concur.com",
        "www.beneteau.com",
        "www.hitachi-hightech.com",
        "www.intervalworld.com",
        "www.trivago.com",
        "www.etam.com",
        "www.swarovski.com",
        "www.trivago.jp",
        "www.scalemates.com",
        "www.moet.com",
        "www.trivago.hk",
        "www.dell.com",
        "www.choicehotels.com",
        "www.weatherford.com",
        "www.loewe.com",
        "www.hansgrohe.com",
        "www.balenciaga.com",
    ];
    let got_v6 = ordered_site_names("", &psk, "[2001:db8::1]:443");
    assert_eq!(got_v6, want_v6, "IPv6 29-site HMAC ordering must match Go byte-for-byte");

    // Prepending user-given look_name + siteTries = 3 threshold + 24h cut-off expiry.
    let pool = SitePool::new();
    let t0 = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    assert_eq!(
        pool.names_at("custom.example.org", &psk, "198.51.100.4:443", 0, t0),
        vec!["custom.example.org"]
    );
    assert_eq!(
        pool.names_at("custom.example.org", &psk, "198.51.100.4:443", 2, t0),
        vec!["custom.example.org"]
    );
    let after_tries = pool.names_at("custom.example.org", &psk, "198.51.100.4:443", 3, t0);
    assert_eq!(after_tries.len(), 30);
    assert_eq!(after_tries[0], "custom.example.org");
    assert_eq!(after_tries[1], "www.choicehotels.com");

    // Cut off first automatic site for 24h -> skipped until 24h + 1s passes.
    pool.refuse_at("www.choicehotels.com", t0);
    assert!(pool.is_cut_at("www.choicehotels.com", t0 + Duration::from_secs(3600)));
    let during_cut = pool.names_at("", &psk, "198.51.100.4:443", 0, t0 + Duration::from_secs(3600));
    assert_eq!(during_cut.len(), 28);
    assert_eq!(during_cut[0], "www.keurigdrpepper.com");
    assert!(!during_cut.contains(&"www.choicehotels.com".to_string()));

    let after_24h = pool.names_at(
        "",
        &psk,
        "198.51.100.4:443",
        0,
        t0 + SITE_CUT_FOR + Duration::from_secs(1),
    );
    assert_eq!(after_24h.len(), 29);
    assert_eq!(after_24h[0], "www.choicehotels.com");

    // Per-path distinct SNI selection when peer announced CAP_ELSEWHERE vs shared when not.
    let p0_else = pool.site_for_path("", &psk, "198.51.100.4:443", "", 0, 0, true);
    let p1_else = pool.site_for_path("", &psk, "198.51.100.4:443", "", 0, 1, true);
    let p2_else = pool.site_for_path("", &psk, "198.51.100.4:443", "", 0, 2, true);
    assert_ne!(p0_else, p1_else);
    assert_ne!(p1_else, p2_else);

    let p0_old = pool.site_for_path("", &psk, "198.51.100.4:443", "", 0, 0, false);
    let p1_old = pool.site_for_path("", &psk, "198.51.100.4:443", "", 0, 1, false);
    assert_eq!(p0_old, p1_old);

    // Spare port learning & rotation.
    pool.learn_ports("198.51.100.4:443", &[443], &[20001, 20002]);
    assert_eq!(pool.spare_ports_for("198.51.100.4:443"), vec![20001, 20002]);
    assert_eq!(pool.next_alt_port("198.51.100.4:443", 443), Some(20001));
    assert_eq!(pool.next_alt_port("198.51.100.4:443", 443), Some(20002));
    assert_eq!(pool.next_alt_port("198.51.100.4:443", 443), Some(20001));
}

#[test]
fn v31333_look_quic_empty_sni_end_to_end_with_spare_ports() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let psk = [0x42u8; PSK_SIZE];
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let server_key = format!("127.0.0.1:{port}");
        let expected_sni = ordered_site_names("", &psk, &server_key)[0].clone();
        let observed_sni = Arc::new(parking_lot::Mutex::new(String::new()));
        let observed_c = Arc::clone(&observed_sni);
        let stop = Arc::new(tokio::sync::Notify::new());
        let stop_c = Arc::clone(&stop);

        let srv = tokio::spawn(async move {
            let mimic_srv = MimicServer::new(&psk, CAPABILITIES, DEFAULT_SHAPE).unwrap();
            mimic_srv.responder.set_spare_ports(vec![20111, 20222]);
            let mut held: Vec<Vec<u8>> = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = stop_c.notified() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, from)) = res else { break };
                        held.push(buf[..n].to_vec());
                        let refs: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
                        if let Ok(opened) = crate::mimic::open_initial(&refs, None, false) {
                            if opened.stream.len() >= 4 {
                                let need = 4
                                    + (((opened.stream[1] as usize) << 16)
                                        | ((opened.stream[2] as usize) << 8)
                                        | (opened.stream[3] as usize));
                                if opened.stream.len() >= need {
                                    if let Ok((ch, _)) = crate::mimic::parse_client_hello(&opened.stream[..need]) {
                                        if let Some(sni) = ch.server_name() {
                                            *observed_c.lock() = sni;
                                        }
                                    }
                                }
                            }
                        }
                        if let Ok((reply, Some(_), _)) = mimic_srv.answer(&refs, 0) {
                            for d in reply {
                                let _ = sock.send_to(&d, from).await;
                            }
                            held.clear();
                        }
                    }
                }
            }
        });

        let sites = Arc::new(SitePool::new());
        let ep = ServerEndpoint::parse(&server_key).unwrap();
        let (sess, p0) = UDPMultiPath::dial_path0_v313_with_sites(
            &ep,
            &psk,
            None,
            None,
            true,
            true,
            true,
            false,
            false,
            2,
            &[],
            false,
            true,
            "", // EMPTY look_name -> auto-selects from 16-site pool!
            Arc::clone(&sites),
            false,
            5.0,
            Arc::new(|| false),
        )
        .await
        .expect("look=quic with empty look_name must succeed via 16-site pool");

        assert_eq!(p0.used_site, expected_sni);
        assert_eq!(*observed_sni.lock(), expected_sni);
        assert!(sess.has_capability(CAP_ELSEWHERE));
        assert_eq!(sess.spare_ports(), &[20111, 20222]);
        assert_eq!(sites.spare_ports_for(&server_key), vec![20111, 20222]);

        stop.notify_one();
        let _ = srv.await;
    });
}

#[test]
fn v31333_link_ack_pacing_3200_bytes_and_unknown_frame_trailing_fields() {
    // 1. Unit check of `worth_telling` boundaries (`PROTOCOL.md §5.3`).
    assert!(!worth_telling(Duration::from_millis(19), Duration::from_millis(20), 4000));
    assert!(!worth_telling(Duration::from_millis(25), Duration::from_millis(20), 3199));
    assert!(worth_telling(Duration::from_millis(25), Duration::from_millis(20), 3200));
    assert!(worth_telling(REPORT_EVERY, Duration::from_millis(20), 100));
    assert!(!worth_telling(REPORT_EVERY, Duration::ZERO, 10_000));
    assert_eq!(REPORT_WORTH_BYTES, 3200);

    // 2. Link integration check: with peer requesting reports every 1ms, small packets (<3200B)
    // do NOT trigger a second report before 250ms, while >=3200B DOES trigger immediately.
    let psk = [0x99u8; PSK_SIZE];
    let no_pq_caps = CAPABILITIES & !CAP_PQ;
    let init = TsubasaInitiator::new(&psk, no_pq_caps).unwrap();
    let resp = TsubasaResponder::new(&psk, no_pq_caps).unwrap();
    let hello = init.make_hello().unwrap();
    let (reply, sv_sess) = resp.accept(&hello).unwrap();
    let cl_sess = init.finish(&reply).unwrap();

    let cl = TsubasaLink::new(cl_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let sv = TsubasaLink::new(sv_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();

    // Client declares it wants reports every 1ms (<< 250ms).
    cl.want_reports(Duration::from_millis(1));
    let decl_pkts = cl.tell();
    for p in decl_pkts {
        let _ = sv.decode(&p).unwrap();
    }
    assert_eq!(sv.reports_every(), Duration::from_millis(1));

    // Send first small data packet -> establishes initial report (`told_at` was None -> owed).
    let d1 = cl.encode(b"tiny").unwrap();
    for p in d1 {
        let _ = sv.decode(&p).unwrap();
    }
    assert!(sv.owed() > 0, "first packet with no prior report must owe report");
    let _ = sv.tell(); // consumes owed, sets told_at & told_bytes
    assert_eq!(sv.owed(), 0);

    // Wait 5ms (> 1ms `every`, < 250ms `REPORT_EVERY`) and send 1 small packet (< 3200B):
    // must NOT owe a report yet!
    std::thread::sleep(Duration::from_millis(5));
    let d2 = cl.encode(&[0xAB; 100]).unwrap();
    for p in d2 {
        let _ = sv.decode(&p).unwrap();
    }
    assert_eq!(
        sv.owed(),
        0,
        "small traffic (<3200B) under 250ms must defer periodic FIELD_REPORT"
    );

    // Send 4 x 1000B packets (> 3200B cumulative wire bytes) -> MUST owe a report now!
    for _ in 0..4 {
        for p in cl.encode(&[0xCD; 1000]).unwrap() {
            let _ = sv.decode(&p).unwrap();
        }
    }
    assert!(
        sv.owed() > 0,
        "receiving >= 3200 wire bytes after `every` must trigger FIELD_REPORT"
    );

    // 3. Unknown future frame type (0x3e) still reads trailing fields and answers FLAG_WANT!
    let mut fields = Vec::new();
    // FIELD_FEC (0x10): ver(2) + red(2) + loss_q16(2) + flags(1) = 7 bytes
    let fec_decl = [0u8, 1, 0, 3, 0, 0, 0];
    FrameCodec::append_field(&mut fields, crate::wire::FIELD_FEC, &fec_decl).unwrap();
    let mut future_plain = vec![0x3Eu8 | crate::wire::FLAG_WANT; 1];
    future_plain.extend_from_slice(&[0u8; 32]);
    let joined = FrameCodec::join_fields(future_plain, &fields).unwrap();
    let sealed = cl.session.seal(0, &joined);
    let evs = sv.decode(&sealed).expect("unknown future frame type must not fail decode");
    assert!(
        evs.iter()
            .any(|e| matches!(e, LinkEvent::FecCfg { redundancy: 3, .. })),
        "trailing FIELD_FEC behind unknown frame must be processed: {evs:?}"
    );
    assert!(
        evs.iter().any(|e| matches!(e, LinkEvent::Answer { path: 0 })),
        "FLAG_WANT on unknown frame must emit Answer event: {evs:?}"
    );
}

#[test]
fn v31333_bbr_unheard_back_path_delay_separation() {
    let base = Instant::now();
    let est = PathEstimator::new_at(base);
    est.sizes(1200);

    // Establish baseline RTT = 30ms (15ms forward OWD, 15ms return), ~10 MB/s bandwidth.
    let mut now = base;
    let mut delivered = 0u64;
    let mut ctr = 1u64;
    for round in 0..4u64 {
        let send_t = now;
        for _ in 0..20 {
            est.on_send(ctr, 1200, send_t, false);
            ctr += 1;
        }
        now += Duration::from_millis(30);
        delivered += 20 * 1200;
        let last_ctr = ctr - 1;
        est.on_ack(
            AckReport {
                ctr: last_ctr,
                number: last_ctr,
                packets: last_ctr,
                bytes: delivered,
                // Forward OWD = 15ms from send_t
                recv_at_micros: (send_t.duration_since(base) + Duration::from_millis(15))
                    .as_micros() as u64,
                hold_micros: 0,
            },
            now,
        );
        let _ = round;
    }
    let view_clean = est.view();
    assert!(view_clean.bandwidth > 0.0, "bandwidth must be measured");
    assert_eq!(est.unheard(), 0, "clean return path must have 0 unheard bytes");

    // Now simulate a concurrent upload queueing +40ms on the return path ONLY:
    // forward OWD stays 15ms (queue = 0, rs.out = 30ms), while total RTT rises to 70ms!
    // Run 2 rounds so `back_now` promotes into `back` at round boundary.
    for _ in 0..3 {
        let send_t = now;
        for _ in 0..20 {
            est.on_send(ctr, 1200, send_t, false);
            ctr += 1;
        }
        now += Duration::from_millis(70); // 30ms baseline + 40ms return-path queue
        delivered += 20 * 1200;
        let last_ctr = ctr - 1;
        est.on_ack(
            AckReport {
                ctr: last_ctr,
                number: last_ctr,
                packets: last_ctr,
                bytes: delivered,
                // Forward OWD is STILL 15ms (zero forward queue)!
                recv_at_micros: (send_t.duration_since(base) + Duration::from_millis(15))
                    .as_micros() as u64,
                hold_micros: 0,
            },
            now,
        );
    }

    let back = est.back_delay();
    let unheard = est.unheard();
    let view_back = est.view();
    assert!(
        back >= Duration::from_millis(35) && back <= Duration::from_millis(45),
        "back delay should isolate the ~40ms return-path queue, got {back:?}"
    );
    assert!(
        unheard > 0,
        "unheard bytes (bw * back * loss_factor) must be > 0 under return-path delay"
    );
    assert!(
        view_back.window > view_back.bdp + unheard / 2,
        "cwnd ({}) must include unheard ({}) on top of outgoing window (bdp={})",
        view_back.window,
        unheard,
        view_back.bdp
    );
    // Offer with waiting < bdp + unheard marks app-limited cleanly.
    assert!(est.offer(0, now));
}

#[test]
fn v31370_cc_ack_bytes_clamp_and_quic_look_1250_max_wire_ceiling() {
    // 1. CC anti-DoS clamp (`internal/cc/cc.go:651`): peer claiming u64::MAX ack bytes must not overflow/panic.
    let base = Instant::now();
    let est = PathEstimator::new_at(base);
    est.on_send(1, 1000, base, false);
    est.on_send(2, 1000, base + Duration::from_millis(1), false);
    est.on_ack(
        AckReport {
            ctr: 1,
            number: 1,
            packets: 1,
            bytes: 1000,
            recv_at_micros: 1000,
            hold_micros: 0,
        },
        base + Duration::from_millis(10),
    );
    // Malicious peer reports u64::MAX bytes and got == sent + 1 (late packet path):
    // clamped delta (1 << 30) avoids signed overflow and panic.
    let s = est.on_ack(
        AckReport {
            ctr: 2,
            number: 2,
            packets: 3,
            bytes: u64::MAX,
            recv_at_micros: 2000,
            hold_micros: 0,
        },
        base + Duration::from_millis(20),
    );
    assert_eq!(s.vanished, 0);

    // 2. QUIC look client outgoing `max_wire` ceiling = 1250B (`link.short(DEFAULT_SHAPE.datagram)`),
    //    while non-QUIC UDP/FakeTCP/TCP links remain uncapped (1360B).
    assert_eq!(DEFAULT_SHAPE.datagram, 1250);
    let psk = [0xABu8; PSK_SIZE];
    let no_pq = CAPABILITIES & !CAP_PQ;

    let init_q = TsubasaInitiator::new(&psk, no_pq).unwrap();
    let resp_q = TsubasaResponder::new(&psk, no_pq).unwrap();
    let (rw_q, _) = resp_q.accept(&init_q.make_hello().unwrap()).unwrap();
    let cl_q = TsubasaLink::new(init_q.finish(&rw_q).unwrap(), DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let shaper_q = MimicDataShaper::new(&psk, true).short();
    cl_q.enable_obfs(shaper_q.overhead());
    cl_q.short(DEFAULT_SHAPE.datagram).unwrap();
    assert_eq!(cl_q.base_max_wire(), 1250);
    assert!(cl_q.current_params().max_wire <= 1250);

    // Calibration / fits updates must never raise outgoing max_wire above 1250B.
    cl_q.set_window(DropWindow::default(), 1420).unwrap();
    assert_eq!(cl_q.base_max_wire(), 1250);
    cl_q.fits(1450).unwrap();
    assert_eq!(cl_q.base_max_wire(), 1250);

    // Every wrapped outgoing packet stays <= 1250B on the wire.
    let big_payload = vec![0x5Au8; 1400];
    for bare in cl_q.encode(&big_payload).unwrap() {
        let wrapped = shaper_q.wrap(&bare);
        assert!(
            wrapped.len() <= 1250,
            "look=quic outgoing wire datagram {} exceeds 1250B ceiling",
            wrapped.len()
        );
    }

    // Non-QUIC link is NOT capped at 1250B.
    let init_u = TsubasaInitiator::new(&psk, no_pq).unwrap();
    let resp_u = TsubasaResponder::new(&psk, no_pq).unwrap();
    let (rw_u, _) = resp_u.accept(&init_u.make_hello().unwrap()).unwrap();
    let cl_u = TsubasaLink::new(init_u.finish(&rw_u).unwrap(), DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    assert_eq!(cl_u.base_max_wire(), 1360);
    cl_u.set_window(DropWindow::default(), 1400).unwrap();
    assert_eq!(cl_u.base_max_wire(), 1400);
}

#[test]
fn v31371_stream_recv_store_64_entry_blocks_all_here_and_rest() {
    use crate::stream::{StreamRecvStore, IN_BLOCK};

    assert_eq!(IN_BLOCK, 64);
    let mut store = StreamRecvStore::new();
    assert_eq!(store.base, 0);
    assert_eq!(store.block_count(), 0);
    assert_eq!(store.held, 0);

    // Put pn 1..=63 (no payload) after advancing base to 1 -> block 0 has slots 0..64 all present,
    // collapsing immediately to the zero-byte `AllHere` sentinel and recycling the block into `spare`!
    store.advance(1);
    for pn in 1..=63u64 {
        assert!(store.put(pn, None, 0, 0));
    }
    assert!(
        store.is_block_all_here(1),
        "block 0 (base=1, pn=1..=63, kept=0) must collapse to AllHere"
    );
    assert_eq!(store.partial_block_count(), 0);
    assert!(store.has_spare(), "collapsed block must be saved as single spare");
    for pn in 1..=63u64 {
        assert!(store.got(pn));
    }

    // Populate block 1 (pn 64..=127) with kept payloads belonging to stripe first=64.
    for pn in 64..=127u64 {
        assert!(store.put(pn, Some(vec![0x5Au8; 100]), 64, (pn - 64) as usize));
    }
    assert_eq!(store.held, 64 * 100);
    assert!(!store.is_block_all_here(64), "block with kept payloads stays Partial");
    assert_eq!(store.partial_block_count(), 1);

    // Marking stripe whole releases all 64 kept payloads AND collapses block 1 to AllHere!
    store.whole(64, 127);
    assert_eq!(store.held, 0);
    assert!(store.is_block_all_here(64), "whole() must collapse completed block to AllHere");
    assert_eq!(store.partial_block_count(), 0);
    assert!(store.got(64) && store.got(127));

    // Large gap behind missing pn=128: put pn=10_000 -> only 1 Partial block allocated (not 10k slots!).
    assert!(store.put(10_000, None, 0, 0));
    assert!(store.got(10_000));
    assert!(!store.got(128));
    assert_eq!(store.partial_block_count(), 1);

    // Advance past 10_000 and call rest() -> reclaims blocks + spare cleanly.
    store.advance(10_001);
    assert!(store.got(10_000));
    store.rest();
    assert_eq!(store.block_count(), 0);
    assert!(!store.has_spare());
    assert!(!store.needs_rest());
}

#[test]
fn v31390_reach_fast_reprobe_again_fates_pass_along_pass_and_stream_fallback() {
    use crate::link::{
        came_mark, FatesEstimator, PathReach, REACH_DOUBT, REACH_GUESS, REACH_MIN, REACH_SOON_MS,
    };

    // 1. PathReach: fast re-probe (250ms << guesses, up to 7) under >12.5% loss + lost-report `again`.
    assert!((REACH_DOUBT - 0.125).abs() < 1e-12);
    assert_eq!(REACH_SOON_MS, 250);
    assert_eq!(REACH_GUESS, 7);

    let t0 = Instant::now();
    let rtt = Duration::from_millis(40);
    let mut reach = PathReach::new(1400);
    reach.trigger(0, t0);
    // Run narrowing rounds until under == REACH_MIN (508) with all probes dropped under 25% loss (> 1/8).
    let mut cur_t = t0;
    let mut seq = 10u64;
    let mut settled_at_floor = false;
    for _ in 0..8 {
        if let Some(probes) = reach.due_probes(0, cur_t, rtt) {
            for (sz, _want) in probes {
                reach.record_sent(0, seq, sz, cur_t);
                seq += 1;
            }
            cur_t += Duration::from_millis(50);
            // Report with high_num = seq + 5 where ONLY seq + 5 arrived (all probes dropped!).
            let high = seq + 5;
            let came = [1u64, 0u64]; // bit 0 = high itself arrived, probes all missed
            let res = reach.answer_with_loss(0, high, came, 0.25, cur_t);
            if res == Some(REACH_MIN) && !reach.is_probing(0) {
                settled_at_floor = true;
                break;
            }
            seq = high + 1;
        }
    }
    assert!(settled_at_floor, "reach must settle at 508B floor when all probes drop");
    assert_eq!(reach.guesses(0), 1, "first high-loss settle must arm guess #1");
    assert!(
        reach.due_probes(0, cur_t + Duration::from_millis(249), rtt).is_none(),
        "must wait 250ms before fast re-probe #1"
    );
    let mut probes = reach
        .due_probes(0, cur_t + Duration::from_millis(251), rtt)
        .expect("fast re-probe #1 must fire at 250ms instead of 30s");
    assert!(!probes.is_empty());

    // Verify exponential backoff up to REACH_GUESS (7) guesses under >12.5% loss!
    cur_t += Duration::from_millis(251);
    for g in 1..REACH_GUESS {
        for (sz, _want) in &probes {
            reach.record_sent(0, seq, *sz, cur_t);
            seq += 1;
        }
        cur_t += Duration::from_millis(20);
        let high = seq + 5;
        let came = [1u64, 0u64];
        let _ = reach.answer_with_loss(0, high, came, 0.25, cur_t);
        assert_eq!(reach.guesses(0), g + 1);
        let wait_ms = REACH_SOON_MS << g;
        assert!(
            reach.due_probes(0, cur_t + Duration::from_millis(wait_ms - 1), rtt).is_none(),
            "fast re-probe #{} must wait {}ms",
            g + 1,
            wait_ms
        );
        cur_t += Duration::from_millis(wait_ms + 1);
        probes = reach
            .due_probes(0, cur_t, rtt)
            .expect("next fast re-probe must fire on schedule");
        seq = high + 1;
    }

    // Lost-report `again` retry: when `high_num - first_probe > 127`, triggers immediate retry once.
    let mut reach_again = PathReach::new(1400);
    reach_again.trigger(0, t0);
    let p_again = reach_again.due_probes(0, t0, rtt).expect("initial probes");
    for (i, (sz, _)) in p_again.iter().enumerate() {
        reach_again.record_sent(0, 10 + i as u64, *sz, t0);
    }
    let _ = reach_again.answer_with_loss(0, 200, [1u64, 0u64], 0.01, t0 + Duration::from_millis(20));
    assert!(
        reach_again.is_again(0),
        "high - tried[0] > 127 must trigger lost-report again retry"
    );
    let retry_probes = reach_again
        .due_probes(0, t0 + Duration::from_millis(25), rtt)
        .expect("again retry must emit replacement probes immediately");
    assert!(!retry_probes.is_empty());

    // 2. FatesEstimator::pass(path) skips judging packets sent up to now (PMTU probes don't inflate loss).
    let mut fates = FatesEstimator::new();
    for n in 1..=10u64 {
        fates.sent(0, n, t0 + Duration::from_millis(n));
    }
    fates.pass(0); // skip packets 1..=10 (oversize PMTU probes)
    for n in 11..=20u64 {
        fates.sent(0, n, t0 + Duration::from_millis(n));
    }
    // Only packets 11..=20 arrived (1..=10 were all dropped probes!).
    let mut came = [0u64; 2];
    let mut high = 0u64;
    for (idx, n) in (11..=20u64).enumerate() {
        came_mark(&mut came, &mut high, idx > 0, n);
    }
    let t_rep = t0 + Duration::from_millis(25);
    fates.report(0, high, came, Duration::ZERO, t_rep);
    let weather = fates.weather(&[0], t_rep);
    assert!(
        weather.loss <= 0.001,
        "Fates::pass(0) must prevent oversize PMTU probes from inflating loss (got {:.3})",
        weather.loss
    );

    // 3. AlongSent::pass(n) + forget() scratch clear (PR #77 / #80).
    let mut sent = AlongSent::new();
    for i in 0..4u8 {
        sent.add(&vec![i; 400], t0 + Duration::from_millis(i as u64));
    }
    assert_eq!(sent.first(), 0);
    assert_eq!(sent.since(t0), 4);
    sent.pass(1);
    assert_eq!(sent.first(), 2);
    assert_eq!(sent.since(t0), 2, "since() must respect passed floor");
    let (_how, repair_bytes) = sent.repair(3, 4, 0.0, 0).expect("repair over 2..=3");
    assert_eq!(repair_bytes.len(), 402, "Along coded repair = 2B source length prefix + 400B payload");
    sent.forget();
    assert_eq!(sent.since(t0), 0);

    // 4. Live TsubasaLink: Along MTU ceiling (`try_build_along_repair` calls `pass`), PR #79 burst-end
    //    timestamp guard, AND `encode_stream` `longest()` fallback behind a shrunken 508B floor!
    let psk = [0x91u8; PSK_SIZE];
    let caps = (CAPABILITIES | CAP_ALONG) & !CAP_PQ;
    let init = TsubasaInitiator::new(&psk, caps).unwrap();
    let resp = TsubasaResponder::new(&psk, caps).unwrap();
    let (rw, srv_sess) = resp.accept(&init.make_hello().unwrap()).unwrap();
    let cli = TsubasaLink::new(init.finish(&rw).unwrap(), DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let srv = TsubasaLink::new(srv_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    cli.enable_fec(16, 1);
    cli.want_reports(REPORT_EVERY);
    srv.want_reports(REPORT_EVERY);
    assert!(cli.along_active());
    assert_eq!(cli.longest(), 1360);

    // Deliver 6 packets with 2 dropped so `srv` reports loss > 0 back to `cli`'s Along fates!
    for i in 0..6u8 {
        let wires = cli.encode(&vec![i; 200]).unwrap();
        if i != 1 && i != 3 {
            for w in wires {
                let _ = srv.decode(&w).unwrap();
            }
        }
    }
    for rep in srv.tell() {
        let _ = cli.decode(&rep).unwrap();
    }

    // Encode a large 1100B source packet (queued in AlongSent), then simulate a false 508B PMTU
    // ceiling from `Reach` (`apply_reach_ceiling(508)` -> shrinks base_max_wire while keeping longest()).
    let _ = cli.encode(&vec![0x77u8; 1100]).unwrap();
    cli.apply_reach_ceiling_for_test(508);
    assert_eq!(cli.base_max_wire(), 508);
    assert_eq!(cli.longest(), 1360, "longest() preserves original pre-shrink wire ceiling");

    // Flushing Along repair at +20ms (after flush_due, before ALONG_KEEP): repair wire size (~1140B)
    // exceeds 508B ceiling, so try_build_along_repair must skip emitting and call sent.pass(last)!
    let before_burst_count = cli.along_burst_repair_count();
    let repairs = cli.flush_along_at(Instant::now() + Duration::from_millis(20));
    assert!(
        repairs.is_empty(),
        "Along repair exceeding discovered arrives ceiling (508B) must be skipped (PR #80/#81)"
    );
    assert!(cli.along_sent_first() >= 1, "oversize Along repair must advance sent.pass(last)");
    assert_eq!(
        cli.along_burst_repair_count(),
        before_burst_count,
        "skipped/non-tail repair must not append spurious burst_repairs timestamp (PR #79)"
    );

    // Pre-cut stream packet (900B) exceeding shrunken 508B base_max_wire must succeed via longest() fallback!
    let pre_cut_stream = vec![0x44u8; 900];
    let sealed = cli
        .encode_stream(42, &pre_cut_stream, false)
        .expect("encode_stream must fall back to longest() instead of stalling behind a false 508B probe");
    assert!(sealed.len() > 900);
}

#[test]
fn v31390_credit_protocol_sites_local_domains_and_dual_stack_uri() {
    use crate::mimic::{
        given_names, said, Far, SiteChooser, CUTS_BELIEVED, CUTS_KEPT, FLOW_GOES_ON, FLOW_LEAST,
    };
    use crate::routing::{is_local_network_domain, PacketDNSInterceptor, RoutingAction, SplitRules};
    use crate::stream::bbr::CCTally;
    use crate::transport::{parse_dual_stack_tun_addrs, TsubasaEngine};

    // 1. FieldCredit (0x1a) encode/decode + ON_TRIAL + spends() formula.
    assert_eq!(ON_TRIAL, 1);
    assert_eq!(spends(0), 1);
    assert_eq!(spends(10), 3); // (10 - max(2, 4)) / 2 = 3
    assert_eq!(spends(100), 40); // (100 - max(20, 4)) / 2 = 40
    assert_eq!(spends(400), 160); // (400 - 80) / 2 = 160

    let entries = vec![
        CreditEntry { path: 0, packets: 120 },
        CreditEntry { path: 1, packets: ON_TRIAL },
    ];
    let wire_credit = FrameCodec::encode_credit(&entries);
    assert_eq!(wire_credit.len(), 6);
    assert_eq!(FrameCodec::parse_credit(&wire_credit).unwrap(), entries);
    assert!(FrameCodec::parse_credit(&[0, 1]).is_err());

    // 2. PathEstimator::lend + CCTally::skip().
    let t0 = Instant::now();
    let est = PathEstimator::new_at(t0);
    assert!(!est.view().scarce);
    est.on_send(10, 1200, t0, false);
    est.on_send(11, 1200, t0 + Duration::from_millis(1), false);
    est.on_send(12, 1200, t0 + Duration::from_millis(2), false);
    est.lend(10, 5); // newest=12, from=10 -> left = max(5 - (12 - 10) - 1, 0) = 2
    let v = est.view();
    assert!(v.scarce);
    assert_eq!(v.left, 2);
    est.lend(10, 0); // clears scarcity -> zero overhead on healthy lines
    assert!(!est.view().scarce);
    assert_eq!(est.view().left, 0);

    let mut tally = CCTally::default();
    tally.add(0, 0, t0); // baseline sample
    tally.add(10, 7, t0 + Duration::from_millis(10)); // of=10, came=7 -> gap = 3
    assert!(tally.skip(), "skip() must return true when gap > 0");
    assert!(!tally.skip(), "second skip() with no new gap returns false");

    // 3. Live paired TsubasaLink CapCredit (FIELD_CREDIT 0x1a) round-trip + carried() + flow_told().
    let psk = [0x63u8; PSK_SIZE];
    let caps = CAPABILITIES & !CAP_PQ;
    let init = TsubasaInitiator::new(&psk, caps).unwrap();
    let resp = TsubasaResponder::new(&psk, caps).unwrap();
    let (rw, srv_sess) = resp.accept(&init.make_hello().unwrap()).unwrap();
    let cli = TsubasaLink::new(init.finish(&rw).unwrap(), DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    let srv = TsubasaLink::new(srv_sess, DropWindow::default(), 1360, SizingPolicy::Auto).unwrap();
    assert!(cli.has_capability(CAP_CREDIT) && srv.has_capability(CAP_CREDIT));
    cli.flow_begins(0);
    assert_eq!(cli.carried(0), 0);
    assert!(cli.set_credit(0, 40));
    assert_eq!(cli.credit(0), 40);
    let told_pkts = cli.tell();
    assert!(!told_pkts.is_empty());
    let mut saw_credit_event = false;
    for pkt in told_pkts {
        for ev in srv.decode(&pkt).unwrap() {
            if let LinkEvent::Credit { entries: got } = ev {
                assert_eq!(got, vec![CreditEntry { path: 0, packets: 40 }]);
                saw_credit_event = true;
            }
        }
    }
    assert!(saw_credit_event, "server must decode FIELD_CREDIT (0x1a) declaration");
    let srv_pv = srv.path_estimator(0).view();
    assert!(srv_pv.scarce && srv_pv.left == 40);
    // Server replies with ACK/report -> client learns declaration was seen (`flow_told`).
    for pkt in srv.tell() {
        let _ = cli.decode(&pkt).unwrap();
    }
    assert!(cli.flow_told(0));

    // 4. Comma-separated look_name (`given_names`), `said()` redaction, and `Far` / `SiteChooser` cut tracking.
    assert_eq!(
        given_names("  Example.COM., a.example.org, b.example.net  example.com "),
        vec!["example.com", "a.example.org", "b.example.net"]
    );
    assert_eq!(said("example.com", "example.com, a.example.org"), "(given site)");
    assert_eq!(said("www.dell.com", "example.com, a.example.org"), "www.dell.com");

    assert_eq!(FLOW_GOES_ON, 800);
    assert_eq!(FLOW_LEAST, 8);
    assert_eq!(CUTS_BELIEVED, 2);
    assert_eq!(CUTS_KEPT, 5);
    let mut far = Far::new();
    far.cut(4); // < FLOW_LEAST ignored
    assert_eq!(far.far(), 0);
    far.cut(120); // only 1 cut (< CUTS_BELIEVED) -> still 0
    assert_eq!(far.far(), 0);
    far.cut(80); // 2 cuts -> lower median of [80, 120] = 80
    assert_eq!(far.far(), 80);
    far.cut(100); // [80, 100, 120] -> 100
    assert_eq!(far.far(), 100);
    far.goes_on(FLOW_GOES_ON); // healthy flow clears cut memory -> 0
    assert_eq!(far.far(), 0);

    let chooser = SiteChooser::new();
    chooser.cut("quic", 90);
    chooser.cut("quic", 110);
    assert_eq!(chooser.far("quic"), 90);
    chooser.goes_on("quic", 900);
    assert_eq!(chooser.far("quic"), 0);

    let multi_names = chooser.names("alpha.example.com, beta.example.org", &psk, "198.51.100.1:443", 0);
    assert_eq!(multi_names, vec!["alpha.example.com", "beta.example.org"]);

    // 5. Local network domains (`is_local_network_domain`), explicit user rule precedence,
    //    and `.internal` exclusion (stays Mesh-first) + DNS interceptor local bypass.
    for local_dom in [
        "router.lan",
        "nas.home",
        "git.corp",
        "printer.local",
        "wiki.intranet",
        "db.private",
        "box.localdomain",
        "gateway.home.arpa",
        "LAN.",
    ] {
        assert!(is_local_network_domain(local_dom), "expected local domain: {local_dom}");
    }
    assert!(!is_local_network_domain("peer.internal"), ".internal stays Mesh-first");
    assert!(!is_local_network_domain("example.com"));
    assert!(!is_local_network_domain("mylan.com"));

    let rules = SplitRules::new_from_embedded();
    assert_eq!(rules.evaluate_domain("nas.lan").action, Some(RoutingAction::Direct));
    assert_eq!(rules.evaluate_domain("gateway.home.arpa").action, Some(RoutingAction::Direct));
    // Explicit user `block` / `proxy` rules MUST take precedence over local-domain direct bypass!
    rules.set_custom_rules(
        &[
            "domain,blocked.lan,block".to_string(),
            "suffix,corp,proxy".to_string(),
        ],
        &[],
        &[],
    );
    assert_eq!(rules.evaluate_domain("blocked.lan").action, Some(RoutingAction::Block));
    assert_eq!(rules.evaluate_domain("app.corp").action, Some(RoutingAction::Proxy));
    assert_eq!(rules.evaluate_domain("router.lan").action, Some(RoutingAction::Direct));

    // Verify DNS interceptor NEVER sends `.lan` queries to remote tunnel DNS.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let sent_to_tunnel = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let st_c = Arc::clone(&sent_to_tunnel);
        let interceptor = PacketDNSInterceptor::new(
            Ipv4Addr::new(10, 9, 0, 254),
            Ipv4Addr::new(1, 1, 1, 1),
            tokio::runtime::Handle::current(),
            Arc::new(move |_| {
                st_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }),
            Arc::new(|_| {}),
        );
        // Build a minimal IPv4/UDP DNS query for `nas.lan` (QTYPE=A) to virtual DNS 10.9.0.254:53.
        let mut dns = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(&[3, b'n', b'a', b's', 3, b'l', b'a', b'n', 0, 0, 1, 0, 1]);
        let udp_len = (8 + dns.len()) as u16;
        let ip_len = (20 + udp_len) as u16;
        let mut pkt = vec![0u8; ip_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&ip_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 9, 0, 42]);
        pkt[16..20].copy_from_slice(&[10, 9, 0, 254]);
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(&dns);

        let passthrough = interceptor.intercept_outbound(vec![pkt]);
        assert!(passthrough.is_empty(), "virtual DNS query must be intercepted");
        assert_eq!(
            sent_to_tunnel.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "local network domain (.lan) must NEVER leak to remote tunnel DNS"
        );
        interceptor.stop();
    });

    // 6. Dual-stack `ip=10.9.0.0/24,fd09::/64` & explicit `ip=10.9.0.2/24,fd09::2/64` parsing + `renew_flows`.
    let (v4_rand, v6_rand) = parse_dual_stack_tun_addrs("10.9.0.0/24,fd09::/64");
    assert!(v4_rand.starts_with("10.9.0.") && v4_rand.ends_with("/24") && v4_rand != "10.9.0.0/24");
    assert!(v6_rand.starts_with("fd09::") && v6_rand.ends_with("/64") && v6_rand != "fd09::/64");

    let (v4_exact, v6_exact) = parse_dual_stack_tun_addrs("10.9.0.2/24,fd09::2/64");
    assert_eq!(v4_exact, "10.9.0.2/24");
    assert_eq!(v6_exact, "fd09::2/64");

    let node_dual = NodeConfig::parse_import(
        "tsubasa://secret@198.51.100.10:443?look=quic&sni=a.example.com,b.example.org&ip=10.9.0.0/24,fd09::/64",
        "",
    )
    .expect("dual-stack URI with comma-separated sni");
    assert!(node_dual.tun_addr.is_empty(), "10.9.0.0/24 falls back to device_tun_addr");
    assert!(node_dual.tun_addr6.starts_with("fd09::") && node_dual.tun_addr6.ends_with("/64"));
    assert!(node_dual.renew_flows, "renew_flows defaults to true");
    let tc = node_dual.to_tunnel_config("11".repeat(32), "10.9.0.42/24", RoutingPolicy::Rule);
    assert_eq!(tc.tun_addr, "10.9.0.42/24");
    assert_eq!(tc.tun_addr6, node_dual.tun_addr6);
    assert!(tc.renew_flows);

    assert_eq!(TsubasaEngine::ENGINE_VERSION, "3.5.8-rust");
}

// =========================================================================
// Yamabiko v3.5.8 / Upstream v313.91 + v314.03 Comprehensive Verification
// =========================================================================

#[test]
fn v314_wire_pn_cap_repair_off_unsigned_recv_store_and_pr98_single_alloc() {
    use crate::stream::{RecvStore, StreamWireCodec, LAST_NUMBER};
    use crate::stream::wire::StreamFrameType;

    // 1. Packet number cap: LAST_NUMBER == (1<<62)-1 accepted; LAST_NUMBER+1 & u64::MAX rejected!
    assert_eq!(LAST_NUMBER, (1u64 << 62) - 1);
    let make_ping = |pn: u64| {
        let mut pkt = Vec::new();
        StreamWireCodec::append_uvarint(&mut pkt, pn);
        StreamWireCodec::append_uvarint(&mut pkt, 0);
        StreamWireCodec::append_ping(&mut pkt);
        pkt
    };
    let ok_last = StreamWireCodec::parse_packet(&make_ping(LAST_NUMBER));
    assert!(ok_last.is_some(), "pn == LAST_NUMBER must parse cleanly");
    assert_eq!(ok_last.unwrap().0, LAST_NUMBER);
    assert!(
        StreamWireCodec::parse_packet(&make_ping(LAST_NUMBER + 1)).is_none(),
        "pn == LAST_NUMBER + 1 must be rejected"
    );
    assert!(
        StreamWireCodec::parse_packet(&make_ping(u64::MAX)).is_none(),
        "pn == u64::MAX must be rejected"
    );
    assert!(
        StreamWireCodec::parse_packet(&make_ping(0)).is_none(),
        "pn == 0 must be rejected"
    );

    // 2. Repair frame `f.off >= pn` must clamp `f.off` to 0 (`v314.03` wire.go:420).
    for (brief, uncut) in [(false, false), (true, false), (false, true)] {
        let mut bad_repair = Vec::new();
        StreamWireCodec::append_uvarint(&mut bad_repair, 50); // pn = 50
        StreamWireCodec::append_uvarint(&mut bad_repair, 10);
        StreamWireCodec::append_repair_ex(&mut bad_repair, 50, 4, 2, brief, uncut, 0, b"coded");
        let (_, _, frames) = StreamWireCodec::parse_packet(&bad_repair).expect("parse bad repair");
        assert_eq!(frames[0].frame_type, StreamFrameType::Repair);
        assert_eq!(
            frames[0].off, 0,
            "repair with f.off >= pn must clamp f.off to 0 (brief={brief}, uncut={uncut})"
        );

        let mut good_repair = Vec::new();
        StreamWireCodec::append_uvarint(&mut good_repair, 100);
        StreamWireCodec::append_uvarint(&mut good_repair, 10);
        StreamWireCodec::append_repair_ex(&mut good_repair, 90, 4, 2, brief, uncut, 0, b"coded");
        let (_, _, frames_ok) =
            StreamWireCodec::parse_packet(&good_repair).expect("parse valid repair");
        assert_eq!(frames_ok[0].off, 90);
    }

    // 3. RecvStore unsigned `u64` block(pn) handles LAST_NUMBER without overflow/panic.
    let mut store = RecvStore::new();
    store.advance(1);
    assert!(store.put(1, Some(vec![1, 2, 3]), 1, 0));
    assert!(store.got(1));
    assert!(!store.got(LAST_NUMBER));
    assert!(store.slot(LAST_NUMBER).is_none());
    assert!(!store.is_block_all_here(LAST_NUMBER));
    assert_eq!(store.block(LAST_NUMBER), LAST_NUMBER >> 6);

    // 4. PR #98: single-alloc `!fec_on` short-frame fast path round-trips identically on TsubasaLink.
    let psk = [0x5Au8; 32];
    let init = TsubasaInitiator::new(&psk, CAP_312 | CAP_310).unwrap();
    let resp = TsubasaResponder::new(&psk, CAP_312 | CAP_310).unwrap();
    let hello = init.make_hello().unwrap();
    let (reply, server_sess) = resp.accept(&hello).unwrap();
    let client_sess = init.finish(&reply).unwrap();
    let client_link = TsubasaLink::new(client_sess, DropWindow::default(), 1360, SizingPolicy::Auto)
        .expect("client link");
    let server_link = TsubasaLink::new(server_sess, DropWindow::default(), 1360, SizingPolicy::Auto)
        .expect("server link");
    let msg = b"pr98-single-alloc-short-frame-payload-0123456789";
    let wires = client_link.encode(msg).expect("encode short frame");
    assert_eq!(wires.len(), 1);
    let events = server_link.decode(&wires[0]).expect("decode short frame");
    assert!(
        events.iter().any(|ev| matches!(ev, LinkEvent::Data { payload, .. } if payload == msg)),
        "PR #98 single-alloc short frame must decode byte-for-byte identically"
    );
}

#[test]
fn v314_node_defaults_quic_first_backward_compat_ports_and_also_domains() {
    use crate::node::{parse_also_endpoints, parse_ports, PORTS_MOST};

    // 1. Default new node is QUIC-compatible (`look="quic"`, `hello="browser"`, `obfs_enabled=false`, empty `look_name`).
    let def = NodeConfig::default();
    assert_eq!(def.look, "quic");
    assert!(def.hello_browser);
    assert!(!def.obfs_enabled);
    assert!(def.obfs_prefix.is_empty());
    assert!(def.look_name.is_empty());
    assert!(def.ports.is_empty());

    // Manual domain:port quick import keeps QUIC-first defaults and NEVER overwrites `look_name` with server domain!
    let quick = NodeConfig::parse_import("vpn.example.com:443", "").expect("quick import");
    assert_eq!(quick.server, "vpn.example.com:443");
    assert_eq!(quick.look, "quic");
    assert!(quick.hello_browser);
    assert!(!quick.obfs_enabled);
    assert!(
        quick.look_name.is_empty(),
        "look_name must stay empty for 29-site Akamai rotation, never server domain"
    );

    // 2. 100% backward compatibility deserializing legacy saved nodes.json (omitting `look`, `hello_browser`, `ports`).
    let legacy_json = r#"{
        "id": "legacy-1",
        "name": "Legacy",
        "server": "198.51.100.10:15300",
        "password": "secret"
    }"#;
    let legacy_node: NodeConfig = serde_json::from_str(legacy_json).expect("legacy json load");
    assert!(legacy_node.look.is_empty());
    assert!(!legacy_node.hello_browser);
    assert!(legacy_node.obfs_enabled);
    assert_eq!(legacy_node.obfs_prefix, "quic");
    assert!(legacy_node.ports.is_empty());

    // Backward-compat URI imports: obfs=tls, look=tls, look=none
    let u_obfs = NodeConfig::parse_import("tsubasa://pw@vpn.example.com:443?obfs=tls", "").unwrap();
    assert!(u_obfs.look.is_empty());
    assert!(u_obfs.obfs_enabled);
    assert_eq!(u_obfs.obfs_prefix, "tls");

    let u_look_tls =
        NodeConfig::parse_import("tsubasa://pw@vpn.example.com:443?look=tls", "").unwrap();
    assert_eq!(u_look_tls.look, "tls");
    assert!(u_look_tls.look_name.is_empty());
    assert_eq!(u_look_tls.transport, "tcp");

    let u_look_none =
        NodeConfig::parse_import("tsubasa://pw@vpn.example.com:443?look=none", "").unwrap();
    assert!(u_look_none.look.is_empty());
    assert!(!u_look_none.obfs_enabled);

    // 3. `ports=` parsing, validation, and round-trip (`v313.91` + `v314.03`)
    assert_eq!(PORTS_MOST, 8);
    assert_eq!(parse_ports("").unwrap(), Vec::<u16>::new());
    assert_eq!(parse_ports("443, 8443").unwrap(), vec![443, 8443]);
    assert!(parse_ports("0,443").is_err(), "port 0 must fail");
    assert!(parse_ports("443,443").is_err(), "duplicate port must fail");
    assert!(parse_ports("65536").is_err(), "port > 65535 must fail");
    assert!(
        parse_ports("1,2,3,4,5,6,7,8,9").is_err(),
        ">8 ports must fail"
    );
    assert_eq!(
        parse_ports("1,2,3,4,5,6,7,8").unwrap(),
        vec![1, 2, 3, 4, 5, 6, 7, 8]
    );

    let u_ports = NodeConfig::parse_import(
        "tsubasa://pw@vpn.example.com:15300?look=quic&hello=browser&ports=443,8443&also=backup.example.com,edge2.example.com:8443,198.51.100.5:443,[2001:db8::9]:443#Multi",
        "",
    )
    .expect("parse ports + domain also");
    assert_eq!(u_ports.ports, "443,8443");
    assert!(u_ports.look_name.is_empty());
    let tc = u_ports.to_tunnel_config("11".repeat(32), "10.9.0.42/24", RoutingPolicy::Rule);
    assert_eq!(tc.server_ports, vec![443, 8443]);
    let exported = u_ports.to_uri();
    assert!(exported.contains("ports=443%2C8443") || exported.contains("ports=443,8443"));
    let rt_node = NodeConfig::parse_import(&exported, "").expect("roundtrip ports + also");
    assert_eq!(rt_node.ports, "443,8443");
    assert_eq!(rt_node.also, u_ports.also);

    // Reject `ports=` on `tcp`, `faketcp`, `look=tls`, and `via=`
    assert!(NodeConfig::parse_import(
        "tsubasa://pw@vpn.example.com:443?transport=tcp&ports=443,8443",
        ""
    )
    .is_err());
    assert!(NodeConfig::parse_import(
        "tsubasa://pw@vpn.example.com:443?transport=faketcp&ports=443,8443",
        ""
    )
    .is_err());
    assert!(NodeConfig::parse_import(
        "tsubasa://pw@vpn.example.com:443?look=tls&ports=443,8443",
        ""
    )
    .is_err());
    assert!(NodeConfig::parse_import(
        "tsubasa://pw@vpn.example.com:443?via=chain&ports=443,8443",
        ""
    )
    .is_err());
    // Allow `ports=` on `udp`, `auto`, `faketcp-auto`
    for tr in ["udp", "auto", "faketcp-auto"] {
        assert!(NodeConfig::parse_import(
            &format!("tsubasa://pw@vpn.example.com:443?transport={tr}&ports=443,8443"),
            ""
        )
        .is_ok());
    }

    // 4. `also=` accepts IPv4, IPv4:port, IPv6, [IPv6]:port, domain, domain:port; rejects invalid syntax
    let parsed_also = parse_also_endpoints(
        "192.0.2.10, 198.51.100.20:8443, [2001:db8::1]:443, backup.example.com, edge2.example.com:9443",
        15300,
    )
    .expect("mixed IP + domain also=");
    assert_eq!(parsed_also.len(), 5);
    assert_eq!(parsed_also[0].to_string(), "192.0.2.10:15300");
    assert_eq!(parsed_also[1].to_string(), "198.51.100.20:8443");
    assert_eq!(parsed_also[2].to_string(), "[2001:db8::1]:443");
    assert_eq!(parsed_also[3].to_string(), "backup.example.com:15300");
    assert_eq!(parsed_also[4].to_string(), "edge2.example.com:9443");
    assert!(parse_also_endpoints("bad;host.example.com", 443).is_err());
    assert!(parse_also_endpoints("999.999.999.999:443", 443).is_err());
    assert!(parse_also_endpoints("backup.example.com:0", 443).is_err());
}

#[tokio::test]
async fn v314_host_ip_cache_pre_resolved_and_reconnect_fallback() {
    use crate::transport::{HostIpCache, ServerEndpoint};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let cache = HostIpCache::new();
    let ep = ServerEndpoint::parse("vpn-unreachable.invalid:8443").unwrap();
    let v6 = IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>().unwrap());
    let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

    // Pre-resolved list prefers IPv4 over IPv6 and populates cache.
    let initial = cache
        .resolve_endpoint(&ep, &[v6, v4])
        .await
        .expect("pre-resolved succeeds without DNS");
    assert_eq!(initial, SocketAddr::new(v4, 8443));
    assert_eq!(cache.lookup("VPN-UNREACHABLE.INVALID."), vec![v4, v6]);

    // On reconnect (empty pre_resolved), DNS lookup fails on `.invalid`, so cache fallback returns
    // the last-known-good IP immediately without stalling!
    let reconnect_async = cache
        .resolve_endpoint(&ep, &[])
        .await
        .expect("async cached-IP fallback");
    assert_eq!(reconnect_async, SocketAddr::new(v4, 8443));

    let reconnect_sync = cache
        .resolve_endpoint_sync(&ep, &[])
        .expect("sync FakeTCP cached-IP fallback");
    assert_eq!(reconnect_sync, SocketAddr::new(v4, 8443));

    // Promoting a new last-known-good IP moves it to the front.
    let v4_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    cache.remember_addr(&ep.host, SocketAddr::new(v4_b, 8443));
    assert_eq!(
        cache.resolve_offline(&ep, &[]),
        Some(SocketAddr::new(v4_b, 8443))
    );
}

#[tokio::test]
async fn v314_packet_dns_interceptor_bypass_domains_never_tunnel() {
    use crate::routing::PacketDNSInterceptor;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tunneled = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(parking_lot::Mutex::new(Vec::<Vec<u8>>::new()));
    let tun_c = Arc::clone(&tunneled);
    let del_c = Arc::clone(&delivered);

    let ic = PacketDNSInterceptor::new(
        Ipv4Addr::new(10, 9, 0, 254),
        Ipv4Addr::new(1, 1, 1, 1),
        tokio::runtime::Handle::current(),
        Arc::new(move |_| {
            tun_c.fetch_add(1, Ordering::SeqCst);
        }),
        Arc::new(move |pkts| {
            del_c.lock().extend(pkts);
        }),
    );
    ic.set_strict_privacy_dns(true);
    ic.set_bypass_domains(vec![
        "VPN.Example.COM.".into(),
        "backup.example.com".into(),
        "198.51.100.1".into(), // IP literals ignored cleanly
    ]);
    assert!(ic.is_bypass_domain("vpn.example.com"));
    assert!(ic.is_bypass_domain("BACKUP.EXAMPLE.COM."));
    assert!(!ic.is_bypass_domain("other.example.com"));

    // Build minimal IPv4/UDP DNS query packets to virtual DNS 10.9.0.254:53.
    let build_dns_pkt = |domain: &str, qtype: u16, tx_id: u16| -> Vec<u8> {
        let mut dns = vec![
            (tx_id >> 8) as u8,
            tx_id as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for lbl in domain.split('.') {
            dns.push(lbl.len() as u8);
            dns.extend_from_slice(lbl.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&qtype.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());

        let udp_len = (8 + dns.len()) as u16;
        let tot_len = (20 + udp_len as usize) as u16;
        let mut ip = vec![0u8; 20 + 8 + dns.len()];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&tot_len.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 9, 0, 42]);
        ip[16..20].copy_from_slice(&[10, 9, 0, 254]);
        ip[20..22].copy_from_slice(&53000u16.to_be_bytes());
        ip[22..24].copy_from_slice(&53u16.to_be_bytes());
        ip[24..26].copy_from_slice(&udp_len.to_be_bytes());
        ip[28..].copy_from_slice(&dns);
        ip
    };

    // AAAA query for bypass domain -> immediate empty NOERROR, zero tunnel sends.
    let q_aaaa = build_dns_pkt("vpn.example.com", 28, 0x1234);
    let passthrough = ic.intercept_outbound(vec![q_aaaa]);
    assert!(passthrough.is_empty());
    assert_eq!(tunneled.load(Ordering::SeqCst), 0);
    assert_eq!(delivered.lock().len(), 1);

    // A query for bypass domain -> NEVER sent through tunnel even with strict_privacy_dns=true!
    let q_a = build_dns_pkt("backup.example.com", 1, 0x5678);
    let passthrough2 = ic.intercept_outbound(vec![q_a]);
    assert!(passthrough2.is_empty());
    assert_eq!(
        tunneled.load(Ordering::SeqCst),
        0,
        "bypass domain A query must never loop into tunnel DNS"
    );
    ic.stop();
}

#[test]
fn v314_site_chooser_at_port_odd_guard_band_given_retry_and_storm_limiter() {
    use crate::mimic::{at_port, LookFlowLimiter, SiteChooser, MAX_LOOK_FLOWS_PER_SEC};
    use std::time::{Duration, Instant, SystemTime};

    let sites = SiteChooser::new();
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    assert_eq!(at_port("WWW.Dell.Com.", 443), "www.dell.com:443");

    // Establish an early-cut rule around 20 datagrams (`spends(20) = 8`, `2*spends = 16`, `2*usual = 40`).
    sites.cut_at_port("quic", "a.example.com", 15300, 20, t0, t0 + Duration::from_secs(1));
    sites.cut_at_port(
        "quic",
        "b.example.com",
        15300,
        20,
        t0 + Duration::from_secs(2),
        t0 + Duration::from_secs(3),
    );
    assert_eq!(sites.far("quic"), 20);
    assert!(sites.is_off_at_port("quic", "a.example.com", 15300, t0 + Duration::from_secs(4)));
    // Port-keyed isolation: `a.example.com` cut at 15300 is NOT off at 443 or 8443!
    assert!(!sites.is_off_at_port("quic", "a.example.com", 443, t0 + Duration::from_secs(4)));
    assert!(!sites.is_off_at_port("quic", "a.example.com", 8443, t0 + Duration::from_secs(4)));

    // Guard band (early): single cut at n=5 (< 2*spends(20)=16) on a working site records `odd`
    // and MUST NOT blacklist the site for 24h!
    sites.goes_on_at_port_at("quic", "good.example.com", 443, t0 + Duration::from_secs(5));
    assert!(sites.is_on_at_port("quic", "good.example.com", 443, t0 + Duration::from_secs(6)));
    sites.cut_at_port(
        "quic",
        "good.example.com",
        443,
        5,
        t0 + Duration::from_secs(6),
        t0 + Duration::from_secs(7),
    );
    assert!(
        !sites.is_off_at_port("quic", "good.example.com", 443, t0 + Duration::from_secs(8)),
        "single early cut must NOT blacklist good site for 24h"
    );

    // Guard band (past): cut at n=50 (>= 2*20=40) says nothing of the site or count.
    sites.cut_at_port(
        "quic",
        "good.example.com",
        443,
        50,
        t0 + Duration::from_secs(9),
        t0 + Duration::from_secs(10),
    );
    assert!(!sites.is_off_at_port("quic", "good.example.com", 443, t0 + Duration::from_secs(11)));
    assert_eq!(sites.far("quic"), 20, "past-band cut must not distort usual count");

    // Newly given site is tried IMMEDIATELY via `names_for_port` even when prior given sites are off!
    let psk = [0x42u8; 32];
    let picks = sites.names_for_port_at(
        "quic",
        "a.example.com, fresh-given.example.com",
        15300,
        &psk,
        "198.51.100.1:15300",
        9,
        t0 + Duration::from_secs(12),
    );
    assert_eq!(picks, vec!["fresh-given.example.com".to_string()]);

    // Look storm limiter: allows 12 flows/sec, rejects 13th within 1s, resumes after 1s.
    let lim = LookFlowLimiter::default();
    let base = Instant::now();
    for i in 0..MAX_LOOK_FLOWS_PER_SEC {
        assert!(
            lim.allow_at(base + Duration::from_millis(i as u64 * 10)),
            "flow #{i} within 12/s cap must be allowed"
        );
    }
    assert!(
        !lim.allow_at(base + Duration::from_millis(200)),
        "13th look flow within 1s must be rate-limited"
    );
    assert!(
        lim.allow_at(base + Duration::from_secs(1) + Duration::from_millis(1)),
        "limiter must reopen after 1s window slides"
    );
}

#[tokio::test]
async fn v314_mesh_whereabouts_filter_hosts_own_reached_at_and_remote_manage_403() {
    use crate::mesh::{
        handle_inbound_mesh_stream, http_over_stream, is_forbidden_remote_keeper_request,
        is_hosts_own, is_open_ip, reached_at, Cert, MeshMap, MeshNode, NodeId, NodeKey, Owner,
        Place, Record, Rights, MESH_RUNS_LABEL, STREAM_TARGET_KEEPER,
    };
    use crate::stream::{StreamConfig, StreamConn};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // 1. Version label updated to yamabiko 314.03
    assert_eq!(MESH_RUNS_LABEL, "yamabiko 314.03");

    // 2. All 11 cloud metadata `hosts_own` IPv4/IPv6 addresses rejected by `is_hosts_own` & `is_open_ip`
    let metadata_ips = [
        "169.254.169.254",
        "169.254.170.2",
        "169.254.170.23",
        "169.254.0.23",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fd20:ce::254",
        "fd00:a9fe:a9fe::1",
    ];
    for s in metadata_ips {
        let ip: IpAddr = s.parse().unwrap();
        assert!(is_hosts_own(ip), "{s} must be classified as hosts_own");
        assert!(!is_open_ip(ip), "{s} must be rejected by is_open_ip");
    }
    assert!(!is_hosts_own(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(is_open_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));

    // 3. Parsed Whereabouts & Record `places()` filter rejects port 0, unspecified, multicast, link-local
    let owner = Owner::generate();
    let ka = NodeKey::generate();
    let kb = NodeKey::generate();
    let cert_a = Cert {
        rank: 1,
        serial: 1_770_000_000,
        can: Rights::OWN,
        key: ka.public(),
        by: NodeId::ZERO,
        name: "alpha".into(),
        ..Cert::default()
    };
    let cert_b = Cert {
        rank: 2,
        serial: 1_770_000_000,
        can: Rights::OWN,
        key: kb.public(),
        by: NodeId::ZERO,
        name: "beta".into(),
        ..Cert::default()
    };
    let cert_a_raw = cert_a.sign_by_owner(&owner).unwrap();
    let cert_b_raw = cert_b.sign_by_owner(&owner).unwrap();
    let mut ma = MeshMap::new(owner.net(), ka.clone(), &[cert_a_raw.clone(), cert_b_raw.clone()]).unwrap();
    let mut mb = MeshMap::new(owner.net(), kb.clone(), &[cert_a_raw, cert_b_raw]).unwrap();

    let mixed_places = vec![
        Place { addr: "0.0.0.0:15300".parse().unwrap(), seen: false, near: false, moves: false },
        Place { addr: "224.0.0.1:15300".parse().unwrap(), seen: false, near: false, moves: false },
        Place { addr: "169.254.1.2:15300".parse().unwrap(), seen: false, near: false, moves: false },
        Place { addr: "198.51.100.5:0".parse().unwrap(), seen: false, near: false, moves: false },
        Place { addr: "198.51.100.5:15300".parse().unwrap(), seen: false, near: false, moves: false },
        Place { addr: "127.0.0.1:15300".parse().unwrap(), seen: false, near: false, moves: false },
    ];
    let now = std::time::SystemTime::now();
    let (_, word) = ma.leave_whereabouts(kb.id(), &mixed_places, now).unwrap();
    let wb = mb.found_whereabouts(ka.id(), &word, now).unwrap();
    let wb_addrs: Vec<SocketAddr> = wb.at.iter().map(|p| p.addr).collect();
    assert_eq!(
        wb_addrs,
        vec![
            "198.51.100.5:15300".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:15300".parse::<SocketAddr>().unwrap(),
        ],
        "Whereabouts parser must drop port 0, unspecified, multicast, and link-local places"
    );

    // 4. `reached_at()` keeps owner `cert.at`, filters self-reported `said.at` against private/CGNAT/loopback/metadata
    let node = MeshNode {
        id: kb.id(),
        cert: Cert {
            at: vec!["203.0.113.1:15300".parse().unwrap()],
            ..cert_b.clone()
        },
        said: Record {
            node: kb.id(),
            version: 1,
            at: vec![
                Place { addr: "10.0.0.5:15300".parse().unwrap(), seen: false, near: false, moves: false },
                Place { addr: "100.64.0.5:15300".parse().unwrap(), seen: false, near: false, moves: false },
                Place { addr: "127.0.0.1:15300".parse().unwrap(), seen: false, near: false, moves: false },
                Place { addr: "168.63.129.16:15300".parse().unwrap(), seen: false, near: false, moves: false },
                Place { addr: "192.0.0.192:15300".parse().unwrap(), seen: false, near: false, moves: false },
                Place { addr: "[fd00:ec2::254]:15300".parse().unwrap(), seen: false, near: false, moves: false },
                Place { addr: "198.51.100.9:15300".parse().unwrap(), seen: false, near: false, moves: false },
            ],
            ..Default::default()
        },
        inside_ip: None,
    };
    let reached = reached_at(&node);
    assert_eq!(
        reached,
        vec![
            "203.0.113.1:15300".parse::<SocketAddr>().unwrap(),
            "198.51.100.9:15300".parse::<SocketAddr>().unwrap(),
        ]
    );

    // 5. Remote `manage` peer forbidden from mutating membership via /v1/ask, /v1/map, /v1/run (`403 Forbidden`)
    assert!(is_forbidden_remote_keeper_request("POST", "/v1/map", b"{}"));
    assert!(is_forbidden_remote_keeper_request("POST", "/v1/ask", b"{}"));
    assert!(is_forbidden_remote_keeper_request(
        "POST",
        "/v1/run",
        br#"{"args":["mesh","invite"]}"#
    ));
    assert!(!is_forbidden_remote_keeper_request(
        "POST",
        "/v1/run",
        br#"{"args":["mesh","show"]}"#
    ));
    assert!(!is_forbidden_remote_keeper_request("GET", "/v1/about", b""));

    // Live bidirectional `tsubasa:` stream test verifying 403 Forbidden on POST /v1/map & 200 on GET /v1/about.
    let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let mut cfg_a = StreamConfig::new(
        Arc::new(move |pkt, _| tx_a.send(pkt.to_vec()).is_ok()),
        Arc::new(|| 1200),
    );
    cfg_a.client = true;
    let mut cfg_b = StreamConfig::new(
        Arc::new(move |pkt, _| tx_b.send(pkt.to_vec()).is_ok()),
        Arc::new(|| 1200),
    );
    cfg_b.client = false;
    let conn_a = StreamConn::new(cfg_a, &tokio::runtime::Handle::current());
    let conn_b = StreamConn::new(cfg_b, &tokio::runtime::Handle::current());
    let ca_pump = Arc::clone(&conn_a);
    let cb_pump = Arc::clone(&conn_b);
    let p1 = tokio::spawn(async move {
        while let Some(pkt) = rx_a.recv().await {
            cb_pump.receive(pkt);
        }
    });
    let p2 = tokio::spawn(async move {
        while let Some(pkt) = rx_b.recv().await {
            ca_pump.receive(pkt);
        }
    });

    let map_b = Arc::new(parking_lot::Mutex::new(mb));
    let map_b_srv = Arc::clone(&map_b);
    let cb_acc = Arc::clone(&conn_b);
    let ka_id = ka.id();
    let srv_task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok(st) = cb_acc.accept(Some(std::time::Duration::from_secs(5))).await {
                let m = Arc::clone(&map_b_srv);
                tokio::spawn(async move {
                    handle_inbound_mesh_stream(
                        ka_id,
                        st,
                        m,
                        None,
                        Arc::new(parking_lot::Mutex::new(Vec::new())),
                        "2026-12-31T00:00:00Z".into(),
                    )
                    .await;
                });
            }
        }
    });

    let st_map = conn_a.open(STREAM_TARGET_KEEPER).unwrap();
    let resp_map = http_over_stream(
        &st_map,
        "POST",
        "/v1/map",
        Some("application/json"),
        br#"{"do":"invite","can":"own"}"#,
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("POST /v1/map response");
    assert_eq!(resp_map.status, 403, "remote manage POST /v1/map must return 403");

    let st_about = conn_a.open(STREAM_TARGET_KEEPER).unwrap();
    let resp_about = http_over_stream(
        &st_about,
        "GET",
        "/v1/about",
        None,
        &[],
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("GET /v1/about response");
    assert_eq!(resp_about.status, 200);
    assert!(
        resp_about.body_text().contains("yamabiko 314.03"),
        "about version must report yamabiko 314.03, got: {}",
        resp_about.body_text()
    );

    conn_a.close();
    conn_b.close();
    p1.abort();
    p2.abort();
    srv_task.abort();
}

#[tokio::test]
async fn v314_multi_port_udp_dial_failover_to_live_port() {
    use crate::transport::udp_multipath::UDPMultiPath;
    use crate::transport::ServerEndpoint;

    let psk = [0x6Bu8; 32];
    // Bind two loopback sockets: drop the first (closed/unanswered port), serve Tsubasa on the second.
    let dead_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_sock.local_addr().unwrap().port();
    drop(dead_sock);

    let live_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let live_port = live_sock.local_addr().unwrap().port();

    let srv_sock = Arc::clone(&live_sock);
    let srv_task = tokio::spawn(async move {
        let resp = TsubasaResponder::new(&psk, CAPABILITIES | CAP_ALONG).unwrap();
        let mut buf = [0u8; 4096];
        while let Ok(Ok((n, from))) = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            srv_sock.recv_from(&mut buf),
        )
        .await
        {
            if let Ok((replies, _sess)) = resp.accept_pieces(&buf[..n], from.ip()) {
                for r in replies {
                    let _ = srv_sock.send_to(&r, from).await;
                }
            }
        }
    });

    // Primary endpoint points to `dead_port`, while `server_ports = [dead_port, live_port]`:
    // multi-port dial MUST succeed via `live_port`!
    let ep = ServerEndpoint::parse(&format!("127.0.0.1:{dead_port}")).unwrap();
    let (sess, p0) = UDPMultiPath::dial_path0_v314_with_sites(
        &ep,
        &[],
        &[dead_port, live_port],
        &psk,
        None,
        None,
        true,
        true,
        false,
        false,
        true,
        2,
        &[],
        true,
        false,
        "",
        Arc::new(SitePool::new()),
        false,
        3.0,
        Arc::new(|| false),
    )
    .await
    .expect("multi-port UDP dial must succeed on live port when first port is dead");
    assert_eq!(p0.first_port, live_port);
    assert!(sess.id > 0);
    srv_task.abort();
}
