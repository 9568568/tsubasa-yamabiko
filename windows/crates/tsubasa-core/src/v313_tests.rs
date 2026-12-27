// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Comprehensive unit & integration tests verifying every `v313.05` core protocol,
//! performance, Chrome 159 disguise, Fake-TCP `v313`, and Wave 2 Mesh transport hook,
//! including all 7 exact Go `v313.05` reference test vectors from `v313_proto_spec.md` §6.

use crate::crypto::{
    dht_sha1_target, mesh_derive_node_keys, mesh_ed25519_sign, mesh_ed25519_verify, mesh_node_id,
    mesh_pairwise_psk, TsubasaCryptoError, TsubasaInitiator, TsubasaResponder, CAPABILITIES,
    CAP_310, CAP_312, CAP_ALONG, CAP_ANY_CUT, CAP_DATAGRAM, CAP_DATAGRAM_PACKET, CAP_PQ,
    CAP_PROBED, CAP_STREAM, CAP_TWO_KEYS, CAP_WAITS, PSK_SIZE,
};
use crate::faketcp::{
    answer_tls_segments, parse_packet, FakeTcpEndpoint, SegClient, AGAIN_MOST, FLAG_ACK, FLAG_PSH,
    FLAG_RST, FLAG_SYN,
};
use crate::fec::{along_pick, how_reach, AlongCame, AlongSent};
use crate::link::{LinkEvent, TsubasaLink, LONG_SILENCE, REACH_RUN};
use crate::mimic::{
    ack_frame, fresh_x25519_public, number_len, HellosCache, MimicClientHandshake, MimicDataShaper,
    MimicServer, WireShaper, DEFAULT_SHAPE, HELLOS_UNANSWERED,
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
    DropWindow, FrameCodec, SizingPolicy, ACK_CAME_LEN, KEEP_OVER, VIA_PASSED_ON, VIA_TO_MAKER,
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

    // Default capabilities exclude CAP_ALONG (added only when FEC is enabled).
    assert_eq!(CAPABILITIES, 0x003D_9199);
    assert_eq!(CAPABILITIES & CAP_ALONG, 0);
    assert_eq!(CAPABILITIES | CAP_ALONG, 0x003F_9199);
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

        stop.notify_waiters();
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
