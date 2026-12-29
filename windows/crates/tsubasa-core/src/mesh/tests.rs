// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::*;
use crate::crypto::{TsubasaInitiator, TsubasaResponder, CAP_312, CAP_STREAM};
use crate::link::{TsubasaLink, WAY_LOSS_COST_S, WAY_ROOM};
use crate::routing::PacketDNSInterceptor;
use crate::stream::{StreamConfig, StreamConn, StreamError, RESET_NOT_GIVEN};
use crate::wire::{DropWindow, SizingPolicy, VIA_PASSED_ON, VIA_TO_MAKER};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn fixed_time(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

#[test]
fn mesh_identity_wire_lines_and_cert_record_roundtrip() {
    let owner = Owner::from_seed([0x11; 32]);
    let net_line = owner.net().to_line();
    assert!(net_line.starts_with(NET_LINE_PREFIX));
    assert!(!net_line.contains('='));
    assert_eq!(Network::parse_line(&net_line).unwrap(), owner.net());

    let owner_line = owner.to_line();
    assert!(owner_line.starts_with(OWNER_LINE_PREFIX));
    assert_eq!(Owner::parse_line(&owner_line).unwrap().net(), owner.net());

    let key_a = NodeKey::from_seed([0x22; 32]);
    let key_b = NodeKey::from_seed([0x33; 32]);
    let psk_ab = key_a.shared(owner.net(), key_b.public());
    let psk_ba = key_b.shared(owner.net(), key_a.public());
    assert_eq!(psk_ab, psk_ba);

    let cert = Cert {
        rank: 1,
        serial: 1_770_000_000,
        can: Rights::OWN,
        key: key_a.public(),
        by: NodeId::ZERO,
        name: "workstation".into(),
        behind: vec!["192.168.10.0/24".parse().unwrap()],
        at: vec!["203.0.113.10:15300".parse().unwrap()],
        only: Vec::new(),
    };
    let raw = cert.sign_by_owner(&owner).unwrap();
    let cl = cert_line(&raw);
    assert!(cl.starts_with(CERT_LINE_PREFIX));
    assert_eq!(parse_cert_line(&cl).unwrap(), raw);
    assert!(owner.net().signed(CERT_LABEL, &raw, &owner.net().owner));

    // Tampered byte invalidates signature
    let mut bad = raw.clone();
    bad[5] ^= 0x01;
    assert!(!owner.net().signed(CERT_LABEL, &bad, &owner.net().owner));

    let parsed = Cert::parse(&raw).unwrap();
    assert_eq!(parsed, cert);

    // Record coarse/fine roundtrip + signature (including v313.70 `moves: bool` bit 2)
    let rec = Record {
        node: key_a.id(),
        version: 7,
        at: vec![
            Place {
                addr: "198.51.100.5:41234".parse().unwrap(),
                seen: true,
                near: false,
                moves: true,
            },
            Place {
                addr: "192.168.1.50:41234".parse().unwrap(),
                seen: false,
                near: true,
                moves: false,
            },
        ],
        links: vec![LinkStat {
            to: key_b.id(),
            rtt: Duration::from_millis(24),
            loss: 0.04,
            rate: 12_500_000.0,
            via: true,
        }],
        wants: vec![key_b.id()],
        runs: MESH_RUNS_LABEL.into(),
    };
    let rraw = rec.sign(owner.net(), &key_a);
    assert!(owner.net().signed(RECORD_LABEL, &rraw, &key_a.public().sign));
    let rparsed = Record::parse(&rraw).unwrap();
    assert_eq!(rparsed.node, key_a.id());
    assert_eq!(rparsed.version, 7);
    assert_eq!(rparsed.at.len(), 2);
    assert!(rparsed.at[0].seen && !rparsed.at[0].near && rparsed.at[0].moves);
    assert!(!rparsed.at[1].seen && rparsed.at[1].near && !rparsed.at[1].moves);
    assert_eq!(rparsed.links.len(), 1);
    assert_eq!(rparsed.links[0].rtt, Duration::from_millis(24));
    assert!(rparsed.links[0].via);
    assert_eq!(rparsed.runs, "yamabiko 313.70");
}

#[test]
fn mesh_crdt_settle_invites_guest_scoping_revocation_and_inside_ip() {
    let t0 = fixed_time(1_770_000_000);
    let owner = Owner::from_seed([0x01; 32]);
    let k_founder = NodeKey::from_seed([0x02; 32]);
    let k_relay1 = NodeKey::from_seed([0x03; 32]);
    let k_relay2 = NodeKey::from_seed([0x04; 32]);
    let k_relay3 = NodeKey::from_seed([0x05; 32]);
    let k_laptop = NodeKey::from_seed([0x06; 32]);
    let k_guest = NodeKey::from_seed([0x07; 32]);

    let c_founder = Cert {
        rank: 1,
        serial: 1_770_000_000,
        can: Rights::OWN,
        key: k_founder.public(),
        by: NodeId::ZERO,
        name: "desk".into(),
        behind: vec!["192.168.50.0/24".parse().unwrap()],
        at: vec!["198.51.100.1:15300".parse().unwrap()],
        only: Vec::new(),
    }
    .sign_by_owner(&owner)
    .unwrap();

    let mut map = MeshMap::new(owner.net(), k_founder.clone(), &[c_founder]).unwrap();

    // Add 3 VPS relays (rank 2, 3, 4) — verify Admit node can grant Relay|Exit even though Own lacks them
    for (idx, (k, name, ip)) in [
        (&k_relay1, "tokyo", "203.0.113.1:15300"),
        (&k_relay2, "osaka", "203.0.113.2:15300"),
        (&k_relay3, "fukuoka", "203.0.113.3:15300"),
    ]
    .into_iter()
    .enumerate()
    {
        map.change(
            Cert {
                can: Rights::SERVES,
                key: k.public(),
                name: name.into(),
                at: vec![ip.parse().unwrap()],
                ..Cert::default()
            },
            None,
            t0 + Duration::from_secs((idx + 1) as u64),
        )
        .unwrap();
    }

    // Verify deterministic 10.a.b.c assignment excludes 10.9.x.x, .0, .255
    for nid in [k_founder.id(), k_relay1.id(), k_relay2.id(), k_relay3.id()] {
        let ip = map.inside(nid).expect("inside ip");
        let o = ip.octets();
        assert_eq!(o[0], 10);
        assert_ne!(o[1], 9);
        assert_ne!(o[3], 0);
        assert_ne!(o[3], 255);
    }

    // Verify Behind lookup
    let (at_ids, behind) = map.at_addr(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42)));
    assert!(behind);
    assert_eq!(at_ids, vec![k_founder.id()]);

    // 1-machine 24h Invite (`tsubasa-join:`) + first-claim-wins race
    let join_line = map
        .invite(Rights::OWN, Vec::new(), Vec::new(), None, t0 + Duration::from_secs(10))
        .unwrap();
    assert!(is_join_line(&join_line));
    assert!(QrMatrix::encode(join_line.as_bytes()).is_ok());

    let mut laptop_map = MeshMap::from_invitation(&join_line, k_laptop.clone()).unwrap();
    assert!(!laptop_map.is_in());
    laptop_map.arrive("laptop", t0 + Duration::from_secs(11)).unwrap();

    // Another late claimant using the same invitation with higher serial MUST lose to laptop!
    let k_intruder = NodeKey::from_seed([0x99; 32]);
    let mut intruder_map = MeshMap::from_invitation(&join_line, k_intruder.clone()).unwrap();
    intruder_map.arrive("intruder", t0 + Duration::from_secs(20)).unwrap();

    // Feed intruder first, then laptop -> settle() must pick laptop (earlier serial)
    for raw in intruder_map.all_messages() {
        let _ = map.add(&raw, t0 + Duration::from_secs(25));
    }
    for raw in laptop_map.all_messages() {
        let _ = map.add(&raw, t0 + Duration::from_secs(26));
    }
    assert!(map.knows(k_laptop.id()));
    assert!(!map.knows(k_intruder.id()));

    // Scoped guest share (`tsubasa-share:`): only `:8096` on founder + at most 2 lowest-rank relays
    let share_line = map
        .invite(
            Rights::NONE,
            vec![Grant {
                of: k_founder.id(),
                what: ":8096".into(),
            }],
            Vec::new(),
            None,
            t0 + Duration::from_secs(30),
        )
        .unwrap();
    assert!(is_share_line(&share_line));

    let mut guest_map = MeshMap::from_invitation(&share_line, k_guest.clone()).unwrap();
    guest_map.arrive("friend", t0 + Duration::from_secs(31)).unwrap();
    for raw in guest_map.all_messages() {
        let _ = map.add(&raw, t0 + Duration::from_secs(32));
    }

    assert!(map.may(k_guest.id(), AccessKind::ItsOwn, ":8096"));
    assert!(!map.may(k_guest.id(), AccessKind::ItsOwn, ":22"));
    assert!(!map.may(k_guest.id(), AccessKind::ItsKeeper, "tsubasa:"));
    assert!(!map.may(k_guest.id(), AccessKind::OutOfIt, "*"));

    // Guest sees at most GUEST_RELAYS = 2 relays (rank 2 tokyo, rank 3 osaka, NOT rank 4 fukuoka!)
    assert!(map.deal(k_guest.id(), k_founder.id()));
    assert!(map.deal(k_guest.id(), k_relay1.id()));
    assert!(map.deal(k_guest.id(), k_relay2.id()));
    assert!(!map.deal(k_guest.id(), k_relay3.id()));
    assert!(!map.deal(k_guest.id(), k_laptop.id()));

    // Sync via `due()` + `hear_messages()` between founder and laptop converges digests identically
    let t_sync = t0 + Duration::from_secs(40);
    map.up(k_laptop.id(), t_sync);
    laptop_map.up(k_founder.id(), t_sync);
    let d_f = map.digest_for(k_laptop.id());
    let d_l = laptop_map.digest_for(k_founder.id());
    map.have(k_laptop.id(), d_l, t_sync);
    laptop_map.have(k_founder.id(), d_f, t_sync);
    for round in 0..8 {
        let now = t_sync + Duration::from_secs(round * 2);
        for o in map.due(now, |_| MAP_ROOM) {
            let _ = laptop_map.hear_messages(k_founder.id(), &o.msgs, now);
        }
        let d_l2 = laptop_map.digest_for(k_founder.id());
        map.have(k_laptop.id(), d_l2, now);
        for o in laptop_map.due(now, |_| MAP_ROOM) {
            let _ = map.hear_messages(k_laptop.id(), &o.msgs, now);
        }
        let d_f2 = map.digest_for(k_laptop.id());
        laptop_map.have(k_founder.id(), d_f2, now);
    }
    assert!(laptop_map.is_in());
    assert_eq!(map.digest(), laptop_map.digest());

    // Cascading revocation: laptop admits sub_node; revoking laptop without stay evicts sub_node
    let k_sub = NodeKey::from_seed([0x08; 32]);
    laptop_map
        .change(
            Cert {
                can: Rights::SERVES,
                key: k_sub.public(),
                name: "sub-vps".into(),
                ..Cert::default()
            },
            None,
            t0 + Duration::from_secs(100),
        )
        .unwrap();
    for raw in laptop_map.all_messages() {
        let _ = map.add(&raw, t0 + Duration::from_secs(101));
    }
    let with_laptop = map.with_node(k_laptop.id());
    assert!(with_laptop.iter().any(|n| n.id == k_sub.id()));

    // PutOut laptop while rescuing sub-vps
    map.put_out(k_laptop.id(), &[k_sub.id()], None, t0 + Duration::from_secs(110))
        .unwrap();
    assert!(!map.knows(k_laptop.id()));
    assert!(map.knows(k_sub.id()));
    // Revoked laptop remains in Outs() for 60 days so it receives tombstone notification
    assert!(map.outs(t0 + Duration::from_secs(120)).contains_key(&k_laptop.id()));
}

#[test]
fn mesh_whereabouts_dht_bencode_bep43_bep44_and_relay_ranking() {
    let t_midnight_plus_30m = fixed_time(20_500 * 86_400 + 1800); // 00:30 UTC
    let t_prev_day_23_45 = fixed_time(20_500 * 86_400 - 900); // 23:45 UTC previous day
    assert_eq!(days_of(t_midnight_plus_30m).len(), 2);

    let owner = Owner::from_seed([0x41; 32]);
    let ka = NodeKey::from_seed([0x42; 32]);
    let kb = NodeKey::from_seed([0x43; 32]);
    let ca = Cert {
        rank: 1,
        serial: 1_770_000_000,
        can: Rights::OWN,
        key: ka.public(),
        by: NodeId::ZERO,
        name: "alpha".into(),
        ..Cert::default()
    }
    .sign_by_owner(&owner)
    .unwrap();
    let cb = Cert {
        rank: 2,
        serial: 1_770_000_000,
        can: Rights::OWN,
        key: kb.public(),
        by: NodeId::ZERO,
        name: "beta".into(),
        ..Cert::default()
    }
    .sign_by_owner(&owner)
    .unwrap();

    let mut ma = MeshMap::new(owner.net(), ka.clone(), &[ca.clone(), cb.clone()]).unwrap();
    let mut mb = MeshMap::new(owner.net(), kb.clone(), &[ca, cb]).unwrap();

    // Node A leaves whereabouts at 23:45 UTC; Node B reads at 00:30 UTC next day (2h overlap!)
    let places = vec![
        Place {
            addr: "198.51.100.77:51820".parse().unwrap(),
            seen: true,
            near: false,
            moves: true,
        },
        Place {
            addr: "192.168.1.20:51820".parse().unwrap(),
            seen: false,
            near: true,
            moves: false,
        },
    ];
    let (ed_seed, word) = ma
        .leave_whereabouts(kb.id(), &places, t_prev_day_23_45)
        .unwrap();
    let pub_key = ed25519_dalek::SigningKey::from_bytes(&ed_seed)
        .verifying_key()
        .to_bytes();
    let spots = mb.whereabouts_spots(ka.id(), t_midnight_plus_30m);
    assert!(spots.contains(&pub_key), "midnight 2h overlap must include yesterday's slot");

    let wb = mb
        .found_whereabouts(ka.id(), &word, t_midnight_plus_30m)
        .unwrap();
    assert_eq!(wb.at, places);

    // BEP 43 read-only query + BEP 44 signed mutable item verification + BEP 5 STUN consensus
    let q = build_ro_query(&[0xAA; 20], b"tx01", "get", b"6:target20:01234567890123456789");
    let qd = bencode_dict(&q).unwrap();
    assert_eq!(bencode_number(qd.get("ro").unwrap()), Some(1));
    assert_eq!(bencode_text(qd.get("y").unwrap()), Some(b"q".as_slice()));

    let dht = DhtNode::new(Arc::new(|_, _| {}), &[]);
    // Incoming query silently dropped (returns true without replying)
    assert!(dht.take("1.2.3.4:6881".parse().unwrap(), &q));

    // Verify BEP 44 signed item
    let seq = 1_770_000_000_123i64;
    let mut benc_v = format!("{}:", word.len()).into_bytes();
    benc_v.extend_from_slice(&word);
    let sig = crate::crypto::mesh_ed25519_sign(&ed_seed, &bep44_signed_payload(seq, &benc_v));
    let mut says = HashMap::new();
    let mut k_benc = b"32:".to_vec();
    k_benc.extend_from_slice(&pub_key);
    let mut sig_benc = b"64:".to_vec();
    sig_benc.extend_from_slice(&sig);
    says.insert("k".into(), k_benc);
    says.insert("sig".into(), sig_benc);
    says.insert("seq".into(), format!("i{seq}e").into_bytes());
    says.insert("v".into(), benc_v);
    let (v_out, seq_out) = verify_bep44_item(&says, &pub_key).unwrap();
    assert_eq!(v_out, word);
    assert_eq!(seq_out, seq);

    // Public IP filter blocks RFC1918 & CGNAT
    assert!(!is_public_dht_addr("10.0.0.1:6881".parse().unwrap()));
    assert!(!is_public_dht_addr("100.64.0.1:6881".parse().unwrap()));
    assert!(!is_public_dht_addr("192.168.1.1:6881".parse().unwrap()));
    assert!(is_public_dht_addr("8.8.8.8:6881".parse().unwrap()));

    // Synthetic relay `by_way` & `way_of` roundtrip + `WAY_ROOM` / `WAY_LOSS_COST_S` constants
    let via_sa = by_way(ka.id());
    assert!(is_way(via_sa));
    assert_eq!(way_of(via_sa), Some(ka.id()));
    assert_eq!(WAY_ROOM, 80);
    assert!((WAY_LOSS_COST_S - 0.100).abs() < 1e-9);

    // Knock packet length is strictly 8..=16 bytes
    for _ in 0..32 {
        let kp = build_knock_packet();
        assert!((8..=16).contains(&kp.len()));
    }

    // Reflexive address consensus (`agreed_reflexive`)
    let mut seen = HashMap::new();
    seen.insert(NodeId([1; 8]), "198.51.100.2:40000".parse().unwrap());
    seen.insert(NodeId([2; 8]), "198.51.100.2:40000".parse().unwrap());
    seen.insert(NodeId([3; 8]), "192.168.1.5:40000".parse().unwrap()); // LAN ignored when public exists
    assert_eq!(
        agreed_reflexive(&seen),
        Some("198.51.100.2:40000".parse().unwrap())
    );
    // Symmetric NAT (conflicting public ports) -> None
    let mut sym = HashMap::new();
    sym.insert(NodeId([1; 8]), "198.51.100.2:40001".parse().unwrap());
    sym.insert(NodeId([2; 8]), "198.51.100.2:40002".parse().unwrap());
    assert_eq!(agreed_reflexive(&sym), None);

    // Relay ranking cost = RTT1 + RTT2 + (Loss1 + Loss2) * 100ms
    let kr1 = NodeKey::from_seed([0x51; 32]);
    let kr2 = NodeKey::from_seed([0x52; 32]);
    ma.change(
        Cert {
            can: Rights::SERVES,
            key: kr1.public(),
            name: "r1".into(),
            ..Cert::default()
        },
        None,
        t_midnight_plus_30m,
    )
    .unwrap();
    ma.change(
        Cert {
            can: Rights::SERVES,
            key: kr2.public(),
            name: "r2".into(),
            ..Cert::default()
        },
        None,
        t_midnight_plus_30m,
    )
    .unwrap();
    // Self -> r1: 10ms 0% loss, r1 -> beta: 10ms 0% loss => 20ms
    // Self -> r2: 5ms 50% loss (50ms pen), r2 -> beta: 5ms 0% => 60ms
    let rec_a = Record {
        node: ka.id(),
        version: 1,
        links: vec![
            LinkStat {
                to: kr1.id(),
                rtt: Duration::from_millis(10),
                loss: 0.0,
                rate: 0.0,
                via: false,
            },
            LinkStat {
                to: kr2.id(),
                rtt: Duration::from_millis(5),
                loss: 0.5,
                rate: 0.0,
                via: false,
            },
        ],
        ..Record::default()
    }
    .sign(owner.net(), &ka);
    let rec_r1 = Record {
        node: kr1.id(),
        version: 1,
        links: vec![LinkStat {
            to: kb.id(),
            rtt: Duration::from_millis(10),
            loss: 0.0,
            rate: 0.0,
            via: false,
        }],
        ..Record::default()
    }
    .sign(owner.net(), &kr1);
    let rec_r2 = Record {
        node: kr2.id(),
        version: 1,
        links: vec![LinkStat {
            to: kb.id(),
            rtt: Duration::from_millis(5),
            loss: 0.0,
            rate: 0.0,
            via: false,
        }],
        ..Record::default()
    }
    .sign(owner.net(), &kr2);
    ma.add(&rec_a, t_midnight_plus_30m).unwrap();
    ma.add(&rec_r1, t_midnight_plus_30m).unwrap();
    ma.add(&rec_r2, t_midnight_plus_30m).unwrap();

    let direct_peers: HashSet<NodeId> = [kr1.id(), kr2.id()].into_iter().collect();
    let ranked = select_best_relays(&ma, kb.id(), &direct_peers);
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].0, kr1.id(), "low-loss relay r1 (20ms) must beat lossy r2 (60ms)");
    assert_eq!(ranked[1].0, kr2.id());
}

#[test]
fn mesh_type_via_1hop_guard_and_remote_http_trial_rollback() {
    // 1. Verify TypeVia strict 1-hop guard on TsubasaLink (`mark_path_via`)
    let psk = [0x77u8; 32];
    let caps = CAP_STREAM | CAP_312;
    let init = TsubasaInitiator::new(&psk, caps).unwrap();
    let resp = TsubasaResponder::new(&psk, caps).unwrap();
    let hello = init.make_hello().unwrap();
    let (reply, s_sess) = resp.accept(&hello).unwrap();
    let c_sess = init.finish(&reply).unwrap();

    let c_link = TsubasaLink::new(c_sess, DropWindow::default(), MESH_DEFAULT_MAX_WIRE, SizingPolicy::Auto).unwrap();
    let s_link = TsubasaLink::new(s_sess, DropWindow::default(), MESH_DEFAULT_MAX_WIRE, SizingPolicy::Auto).unwrap();
    c_link.set_between_nodes();
    s_link.set_between_nodes();

    // Direct path allows encode_via
    let (_p, wire_via) = c_link
        .encode_via([0xAB; 8], VIA_TO_MAKER | VIA_PASSED_ON, b"inner-mesh-pkt")
        .unwrap();
    let evs = s_link.decode(&wire_via).unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        crate::link::LinkEvent::Via { node, how, datagram }
            if *node == [0xAB; 8] && *how == (VIA_TO_MAKER | VIA_PASSED_ON) && datagram == b"inner-mesh-pkt"
    )));

    // Once path 0 is marked as `via`, `encode_via` refuses to nest another relay hop!
    c_link.mark_path_via(0, true);
    assert!(c_link.encode_via([0xAB; 8], 0, b"nested").is_err());

    // 2. Verify HTTP/1.1 remote management framing + chunked decoding + 60s trial rollback flow
    //    AND unauthorized stream reset (`RESET_NOT_GIVEN = 5`) over bidirectional `StreamConn`.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let req = encode_http_request("POST", "/v1/settings", Some("application/json"), br#"{"x":1}"#);
        let req_str = String::from_utf8(req).unwrap();
        assert!(req_str.starts_with("POST /v1/settings HTTP/1.1\r\nHost: localhost\r\n"));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let dec = decode_http_response(chunked).unwrap();
        assert_eq!(dec.status, 200);
        assert_eq!(dec.body_text(), "hello world");

        // Wire up paired bidirectional StreamConn (client=true <-> client=false)
        let c_to_s: Arc<Mutex<Option<Arc<StreamConn>>>> = Arc::new(Mutex::new(None));
        let s_to_c: Arc<Mutex<Option<Arc<StreamConn>>>> = Arc::new(Mutex::new(None));
        let c_to_s_tx = Arc::clone(&c_to_s);
        let s_to_c_tx = Arc::clone(&s_to_c);

        let mut c_cfg = StreamConfig::new(
            Arc::new(move |pkt, _| {
                if let Some(peer) = c_to_s_tx.lock().clone() {
                    peer.receive(pkt.to_vec());
                }
                true
            }),
            Arc::new(|| 1200),
        );
        c_cfg.client = true;
        c_cfg.reads_312 = Some(Arc::new(|| true));

        let mut s_cfg = StreamConfig::new(
            Arc::new(move |pkt, _| {
                if let Some(peer) = s_to_c_tx.lock().clone() {
                    peer.receive(pkt.to_vec());
                }
                true
            }),
            Arc::new(|| 1200),
        );
        s_cfg.client = false;
        s_cfg.reads_312 = Some(Arc::new(|| true));

        let handle = tokio::runtime::Handle::current();
        let client_conn = StreamConn::new(c_cfg, &handle);
        let server_conn = StreamConn::new(s_cfg, &handle);
        *c_to_s.lock() = Some(Arc::clone(&server_conn));
        *s_to_c.lock() = Some(Arc::clone(&client_conn));

        // Mock remote `tsubasa:` server handling `/v1/about`, `/v1/update`, `/v1/settings/keep`,
        // plus denying unauthorized `:22` with `RESET_NOT_GIVEN = 5`!
        let srv_acc = Arc::clone(&server_conn);
        let on_trial = Arc::new(AtomicBool::new(false));
        let kept_called = Arc::new(AtomicUsize::new(0));
        let on_trial_srv = Arc::clone(&on_trial);
        let kept_srv = Arc::clone(&kept_called);

        let srv_task = tokio::spawn(async move {
            while let Ok(stream) = srv_acc.accept(Some(Duration::from_secs(5))).await {
                let target = stream.addr();
                let ot = Arc::clone(&on_trial_srv);
                let kc = Arc::clone(&kept_srv);
                tokio::spawn(async move {
                    if target == ":22" {
                        stream.reset(RESET_NOT_GIVEN);
                        return;
                    }
                    if target == STREAM_TARGET_THINGS {
                        let json = serde_json::to_vec(&vec![MeshThing {
                            port: 8096,
                            program: "jellyfin".into(),
                            speaks: "http".into(),
                            title: "Jellyfin".into(),
                        }])
                        .unwrap();
                        let _ = stream.write(&json).await;
                        stream.close_write();
                        return;
                    }
                    let mut req_buf = Vec::new();
                    while let Ok(chunk) = stream.read(4096, Some(Duration::from_secs(2))).await {
                        if chunk.is_empty() {
                            break;
                        }
                        req_buf.extend_from_slice(&chunk);
                    }
                    let req_text = String::from_utf8_lossy(&req_buf);
                    let body = if req_text.starts_with("GET /v1/about ") {
                        if ot.load(Ordering::Acquire) {
                            r#"{"program":"tsubasa-tun","version":"313.06","began":"2026-12-27T11:00:00Z","on_trial":true}"#
                        } else {
                            r#"{"program":"tsubasa-tun","version":"313.05","began":"2026-12-27T10:00:00Z","on_trial":false}"#
                        }
                    } else if req_text.starts_with("POST /v1/update ") {
                        ot.store(true, Ordering::Release);
                        r#"{"release":"313.06","trial_ms":5000}"#
                    } else if req_text.starts_with("POST /v1/settings/keep ") {
                        kc.fetch_add(1, Ordering::AcqRel);
                        r#"{"ok":true}"#
                    } else {
                        r#"{"ok":false}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write(resp.as_bytes()).await;
                    stream.close_write();
                });
            }
        });

        // A. Unauthorized stream reset returns Reset(RESET_NOT_GIVEN = 5)
        let denied = client_conn.open(":22").unwrap();
        let err = denied.read(64, Some(Duration::from_secs(2))).await.unwrap_err();
        assert_eq!(err, StreamError::Reset(RESET_NOT_GIVEN));

        // B. Things `:` JSON stream fetch
        let ts = client_conn.open(STREAM_TARGET_THINGS).unwrap();
        let things = things_over_stream(&ts, Duration::from_secs(3)).await.unwrap();
        assert_eq!(things.len(), 1);
        assert_eq!(things[0].port, 8096);
        assert_eq!(things[0].title, "Jellyfin");

        // C. Full `try_afar_trial` remote update + 60s trial keep confirmation
        let cc = Arc::clone(&client_conn);
        let trial_res = try_afar_trial(
            move || {
                let c = Arc::clone(&cc);
                async move { c.open(STREAM_TARGET_KEEPER).map_err(|e| e.to_string()) }
            },
            "/v1/update",
            b"{}",
            || true,
        )
        .await
        .unwrap();
        assert_eq!(trial_res.release, "313.06");
        assert!(trial_res.kept);
        assert!(trial_res.straight);
        assert_eq!(kept_called.load(Ordering::Acquire), 1);

        client_conn.close();
        server_conn.close();
        srv_task.abort();
    });
}

#[test]
fn mesh_qr_matrix_versions_1_through_13_and_internal_dns_synthesis() {
    // QR matrix up to max 331 bytes (Version 13-M)
    let q1 = QrMatrix::encode(b"tsubasa-join:abc").unwrap();
    assert_eq!(q1.version, 2);
    assert_eq!(q1.size, 25);
    assert!(q1.get(0, 0) && q1.get(6, 0) && q1.get(3, 3)); // top-left finder

    let payload_331 = vec![b'A'; QrMatrix::MAX_BYTES];
    let q13 = QrMatrix::encode(&payload_331).unwrap();
    assert_eq!(q13.version, 13);
    assert_eq!(q13.size, 69);

    let payload_332 = vec![b'A'; QrMatrix::MAX_BYTES + 1];
    assert!(QrMatrix::encode(&payload_332).is_err());

    // Talk token & exit spec parsing
    let tok_a = named_talk_token(0x1122_3344, 0x5566_7788);
    assert_ne!(tok_a & A_TALK, 0);
    assert_eq!(tok_a & BESIDE_IT, 0);
    assert_ne!(tok_a & 0xFF, 0);

    let beside = beside_talk_token(0x1234_5678);
    assert_ne!(beside & A_TALK, 0);
    assert_ne!(beside & BESIDE_IT, 0);
    assert!(is_beside_of(beside, 0x1234_5678));

    let ex1 = parse_mesh_exit_spec("tokyo.internal").unwrap();
    assert_eq!(ex1.relay_name, None);
    assert_eq!(ex1.exit_name, "tokyo");
    let ex2 = parse_mesh_exit_spec("osaka>tokyo.internal").unwrap();
    assert_eq!(ex2.relay_name.as_deref(), Some("osaka"));
    assert_eq!(ex2.exit_name, "tokyo");

    // PacketDNSInterceptor synthesizes `NAME.internal` & bare `NAME` `A` records (TTL=30s) locally
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let vdns = Ipv4Addr::new(10, 9, 0, 254);
        let client_ip = Ipv4Addr::new(10, 9, 0, 42);
        let delivered = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let tunneled = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let d_cb = Arc::clone(&delivered);
        let t_cb = Arc::clone(&tunneled);

        let ic = PacketDNSInterceptor::new(
            vdns,
            Ipv4Addr::new(1, 1, 1, 1),
            tokio::runtime::Handle::current(),
            Arc::new(move |pkt| t_cb.lock().push(pkt)),
            Arc::new(move |pkts| d_cb.lock().extend(pkts)),
        );
        let mut hosts = HashMap::new();
        hosts.insert("tokyo".into(), Ipv4Addr::new(10, 44, 55, 66));
        ic.set_internal_hosts(hosts);

        // Build DNS query for `tokyo.internal` type A
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        dns.push(5);
        dns.extend_from_slice(b"tokyo");
        dns.push(8);
        dns.extend_from_slice(b"internal");
        dns.push(0);
        dns.extend_from_slice(&1u16.to_be_bytes()); // A
        dns.extend_from_slice(&1u16.to_be_bytes()); // IN

        let pkt = PacketDNSInterceptor::build_ipv4_udp(
            u32::from(client_ip),
            55000,
            u32::from(vdns),
            53,
            &dns,
        );
        let passthrough = ic.intercept_outbound(vec![pkt]);
        assert!(passthrough.is_empty());
        assert!(tunneled.lock().is_empty(), "*.internal must NEVER leak to tunnel DNS");

        let replies = delivered.lock();
        assert_eq!(replies.len(), 1);
        let resp_dns = &replies[0][28..];
        assert_eq!(&resp_dns[0..2], &[0x12, 0x34]); // tx_id preserved
        assert_eq!(u16::from_be_bytes([resp_dns[6], resp_dns[7]]), 1); // ANCOUNT = 1
        assert_eq!(&resp_dns[resp_dns.len() - 4..], &[10, 44, 55, 66]); // A IP = 10.44.55.66
        assert_eq!(
            PacketDNSInterceptor::extract_min_ttl(resp_dns),
            PacketDNSInterceptor::INTERNAL_HOST_TTL_SECS
        );
    });
}

#[test]
fn mesh_v31370_agreed_symmetric_nat_extract_join_and_dht_again_keepers() {
    assert_eq!(MESH_RUNS_LABEL, "yamabiko 313.70");

    // 1. `extract_join_or_share` cleanly parses bare tokens, CLI lines, quotes, and share tokens.
    assert_eq!(
        extract_join_or_share("tsubasa-join:abcDEF_123-456"),
        "tsubasa-join:abcDEF_123-456"
    );
    assert_eq!(
        extract_join_or_share("tsubasa-tun mesh join /etc/tsubasa/mesh tsubasa-join:xyz987"),
        "tsubasa-join:xyz987"
    );
    assert_eq!(
        extract_join_or_share("  sudo tsubasa-tun mesh join /etc/tsubasa/mesh 'tsubasa-share:tok_1'\n"),
        "tsubasa-share:tok_1"
    );

    // 2. `agreed()` detects cone NAT vs symmetric NAT (`says > 1 && port == 1`).
    let cone = vec![
        "198.51.100.10:40000".parse().unwrap(),
        "198.51.100.10:40000".parse().unwrap(),
        "198.51.100.10:40000".parse().unwrap(),
        "203.0.113.9:12345".parse().unwrap(),
    ];
    let (at_c, says_c, port_c) = agreed(&cone).unwrap();
    assert_eq!(at_c, "198.51.100.10:40000".parse::<SocketAddr>().unwrap());
    assert_eq!((says_c, port_c), (3, 3));

    let sym = vec![
        "198.51.100.10:40001".parse().unwrap(),
        "198.51.100.10:40002".parse().unwrap(),
        "198.51.100.10:40003".parse().unwrap(),
        "198.51.100.10:40004".parse().unwrap(),
    ];
    let (at_s, says_s, port_s) = agreed(&sym).unwrap();
    assert_eq!(at_s.ip(), "198.51.100.10".parse::<IpAddr>().unwrap());
    assert_eq!((says_s, port_s), (4, 1));
    assert!(says_s > 2 && 2 * says_s > sym.len(), "host consensus holds under symmetric NAT");
    assert!(!(port_s > 2 && 2 * port_s > sym.len()), "port moves under symmetric NAT");

    // 3. `DhtNode::seen_addresses()` returns recent-first reflected endpoints & `again()` returns Alone when unseeded.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let sent_queries: Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
        let sq = Arc::clone(&sent_queries);
        let dht = DhtNode::new(
            Arc::new(move |to, pkt| {
                sq.lock().push((to, pkt.to_vec()));
            }),
            &[],
        );

        // Unseeded `again()` immediately returns `DhtError::Alone` without waiting.
        let dummy_key = [0x55u8; 32];
        assert_eq!(dht.again(&dummy_key).await, Err(DhtError::Alone));

        // Seed 6 public DHT responders across distinct /24 subnets and run a `get()` + `again()` round-robin test.
        let keepers: Vec<SocketAddr> = (100..106u8)
            .map(|i| format!("198.51.{i}.1:6881").parse().unwrap())
            .collect();
        let dht_ref: Arc<Mutex<Option<Arc<DhtNode>>>> = Arc::new(Mutex::new(None));
        let dht_ref_cb = Arc::clone(&dht_ref);
        let responder_seen_count = Arc::new(AtomicUsize::new(0));
        let rsc = Arc::clone(&responder_seen_count);
        let dht2 = DhtNode::new(
            Arc::new(move |to, pkt| {
                let Some(node) = dht_ref_cb.lock().clone() else { return };
                let Some(q) = bencode_dict(pkt) else { return };
                let Some(tx) = q.get("t").and_then(|v| bencode_text(v)) else { return };
                let idx = rsc.fetch_add(1, Ordering::AcqRel);
                let mut nid = [0u8; 20];
                if let IpAddr::V4(v4) = to.ip() {
                    nid[0] = v4.octets()[2];
                }
                // Reflect symmetric-NAT rotating external port (198.51.100.99 : 50000+idx)
                let port = 50000u16 + (idx as u16);
                let mut ip6 = vec![198, 51, 100, 99];
                ip6.extend_from_slice(&port.to_be_bytes());
                let mut resp = Vec::new();
                resp.extend_from_slice(b"d2:ip6:");
                resp.extend_from_slice(&ip6);
                resp.extend_from_slice(b"1:rd2:id20:");
                resp.extend_from_slice(&nid);
                resp.extend_from_slice(b"5:token4:tok1e1:t4:");
                resp.extend_from_slice(tx);
                resp.extend_from_slice(b"1:y1:re");
                node.take(to, &resp);
            }),
            &keepers,
        );
        *dht_ref.lock() = Some(Arc::clone(&dht2));

        // `get()` finds the keepers and caches them, returning NoneFound (no item yet).
        assert_eq!(dht2.get(&dummy_key).await, Err(DhtError::NoneFound));
        let seen = dht2.seen_addresses();
        assert!(seen.len() >= 4, "seen_addresses must capture reflected endpoints: {seen:?}");
        // Most recent reflection is at index 0 (higher port than older reflections).
        assert!(seen[0].port() > seen[seen.len() - 1].port());

        // `again()` polls only FEW=4 keepers and succeeds with NoneFound (keepers answered!).
        let before = responder_seen_count.load(Ordering::Acquire);
        assert_eq!(dht2.again(&dummy_key).await, Err(DhtError::NoneFound));
        let delta = responder_seen_count.load(Ordering::Acquire) - before;
        assert_eq!(delta, 4, "again() must query exactly FEW=4 cached keepers");
    });
}
