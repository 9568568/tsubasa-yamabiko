// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Live cross-language wire-parity interop test between our native Rust Mesh core
//! (`tsubasa_core::mesh`) and the real Go `v313.05` `third_party/tsubasa/mesh` package!
//!
//! Strictly read-only with respect to `third_party/tsubasa`: runs a temporary Go helper
//! outside the repo (or inside `/tmp`) importing `github.com/AFK-in-RL/tsubasa/mesh` via
//! `replace` pointing at `third_party/tsubasa`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, UNIX_EPOCH};
use tsubasa_core::mesh::{
    is_join_line, is_share_line, parse_cert_line, Cert, Grant, LinkStat, MeshMap, Network, NodeId,
    NodeKey, Owner, Place, Record, Rights,
};

#[derive(Debug, Deserialize)]
struct GoVectorOut {
    net_line: String,
    owner_line: String,
    founder_id: String,
    vps_id: String,
    guest_id: String,
    founder_inside: String,
    vps_inside: String,
    shared_psk_hex: String,
    founder_cert_line: String,
    vps_cert_line: String,
    founder_rec_b64: String,
    join_line: String,
    share_line: String,
    digest_hex: String,
    guest_digest_hex: String,
    whereabouts_pub_hex: String,
    whereabouts_word_b64: String,
    rust_verify_ok: bool,
    rust_digest_match: bool,
    rust_whereabouts_match: bool,
}

#[derive(Debug, Serialize)]
struct RustPayloadForGo {
    owner_line: String,
    net_line: String,
    founder_seed_b64: String,
    peer_seed_b64: String,
    founder_cert_line: String,
    peer_cert_line: String,
    founder_rec_b64: String,
    join_line: String,
    share_line: String,
    expected_digest_hex: String,
    expected_founder_inside: String,
    expected_psk_hex: String,
    whereabouts_word_b64: String,
    whereabouts_pub_hex: String,
    unix_ts: u64,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn live_go_third_party_mesh_byte_for_byte_wire_parity() {
    // Locate third_party/tsubasa relative to CARGO_MANIFEST_DIR (windows/crates/tsubasa-core)
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tsubasa_go_dir = manifest_dir
        .join("../../..")
        .join("third_party")
        .join("tsubasa")
        .canonicalize()
        .expect("locate third_party/tsubasa");
    assert!(
        tsubasa_go_dir.join("mesh/map.go").exists(),
        "expected third_party/tsubasa/mesh/map.go at {}",
        tsubasa_go_dir.display()
    );

    // Prepare Rust -> Go vector first so a single Go invocation tests BOTH directions!
    let unix_ts: u64 = 1_770_000_000;
    let now = UNIX_EPOCH + Duration::from_secs(unix_ts);
    let r_owner = Owner::from_seed([0xA1; 32]);
    let r_founder = NodeKey::from_seed([0xB2; 32]);
    let r_peer = NodeKey::from_seed([0xC3; 32]);

    let r_fcert_raw = Cert {
        rank: 1,
        serial: unix_ts as u32,
        can: Rights::OWN,
        key: r_founder.public(),
        by: NodeId::ZERO,
        name: "rust-desk".into(),
        behind: vec!["192.168.77.0/24".parse().unwrap()],
        at: vec!["198.51.100.11:15300".parse().unwrap()],
        only: Vec::new(),
    }
    .sign_by_owner(&r_owner)
    .unwrap();

    let mut r_map = MeshMap::new(r_owner.net(), r_founder.clone(), &[r_fcert_raw.clone()]).unwrap();
    r_map
        .change(
            Cert {
                can: Rights::SERVES,
                key: r_peer.public(),
                name: "rust-vps".into(),
                at: vec!["203.0.113.22:15300".parse().unwrap()],
                ..Cert::default()
            },
            None,
            now + Duration::from_secs(5),
        )
        .unwrap();

    let r_rec_raw = Record {
        node: r_founder.id(),
        version: 3,
        at: vec![Place {
            addr: "198.51.100.11:15300".parse().unwrap(),
            seen: false,
            near: false,
            moves: false,
        }],
        links: vec![LinkStat {
            to: r_peer.id(),
            rtt: Duration::from_millis(18),
            loss: 0.01,
            rate: 5_000_000.0,
            via: false,
        }],
        wants: Vec::new(),
        runs: "yamabiko 313.70".into(),
    }
    .sign(r_owner.net(), &r_founder);
    r_map.add(&r_rec_raw, now + Duration::from_secs(6)).unwrap();

    // Capture the clean 2-node map digest BEFORE adding random-secret invitations
    let r_digest_hex = r_map.digest().to_hex();
    let r_peer_cert_raw = r_map
        .all_messages()
        .into_iter()
        .find(|m| {
            Cert::parse(m)
                .map(|c| c.key.id() == r_peer.id())
                .unwrap_or(false)
        })
        .expect("peer cert raw");
    let r_founder_inside = r_map.inside(r_founder.id()).unwrap().to_string();
    let r_psk_hex = hex_encode(&r_founder.shared(r_owner.net(), r_peer.public()));

    let (wb_seed, wb_word) = r_map
        .leave_whereabouts(
            r_peer.id(),
            &[Place {
                addr: "198.51.100.99:55555".parse().unwrap(),
                seen: true,
                near: false,
                moves: true,
            }],
            now + Duration::from_secs(10),
        )
        .unwrap();
    let wb_pub = ed25519_dalek::SigningKey::from_bytes(&wb_seed)
        .verifying_key()
        .to_bytes();

    // Generate join & share lines in Rust
    let r_join_line = r_map
        .invite(Rights::OWN, Vec::new(), Vec::new(), None, now + Duration::from_secs(15))
        .unwrap();
    let r_share_line = r_map
        .invite(
            Rights::NONE,
            vec![Grant {
                of: r_founder.id(),
                what: ":8096".into(),
            }],
            Vec::new(),
            None,
            now + Duration::from_secs(16),
        )
        .unwrap();

    let rust_payload = RustPayloadForGo {
        owner_line: r_owner.to_line(),
        net_line: r_owner.net().to_line(),
        founder_seed_b64: URL_SAFE_NO_PAD.encode(r_founder.seed()),
        peer_seed_b64: URL_SAFE_NO_PAD.encode(r_peer.seed()),
        founder_cert_line: tsubasa_core::mesh::cert_line(&r_fcert_raw),
        peer_cert_line: tsubasa_core::mesh::cert_line(&r_peer_cert_raw),
        founder_rec_b64: URL_SAFE_NO_PAD.encode(&r_rec_raw),
        join_line: r_join_line,
        share_line: r_share_line,
        expected_digest_hex: r_digest_hex,
        expected_founder_inside: r_founder_inside,
        expected_psk_hex: r_psk_hex,
        whereabouts_word_b64: URL_SAFE_NO_PAD.encode(&wb_word),
        whereabouts_pub_hex: hex_encode(&wb_pub),
        unix_ts,
    };

    // Create isolated temporary Go module outside third_party/ copying third_party/tsubasa/mesh/*.go
    // read-only so any local Go >= 1.24 toolchain executes the exact upstream Go mesh sources!
    let tmp_dir = std::env::temp_dir().join(format!(
        "yamabiko-mesh-go-interop-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let tmp_mesh_dir = tmp_dir.join("mesh");
    std::fs::create_dir_all(&tmp_mesh_dir).expect("mkdir tmp/mesh");
    for entry in std::fs::read_dir(tsubasa_go_dir.join("mesh")).expect("read third_party/tsubasa/mesh")
    {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.ends_with(".go") && !s.ends_with("_test.go") {
            std::fs::copy(entry.path(), tmp_mesh_dir.join(&name)).expect("copy go mesh file");
        }
    }

    let go_mod = "module meshinterop\n\ngo 1.24\n";
    std::fs::write(tmp_dir.join("go.mod"), go_mod).expect("write go.mod");

    let go_src = r#"package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"meshinterop/mesh"
)

type RustIn struct {
	OwnerLine             string `json:"owner_line"`
	NetLine               string `json:"net_line"`
	FounderSeedB64        string `json:"founder_seed_b64"`
	PeerSeedB64           string `json:"peer_seed_b64"`
	FounderCertLine       string `json:"founder_cert_line"`
	PeerCertLine          string `json:"peer_cert_line"`
	FounderRecB64         string `json:"founder_rec_b64"`
	JoinLine              string `json:"join_line"`
	ShareLine             string `json:"share_line"`
	ExpectedDigestHex     string `json:"expected_digest_hex"`
	ExpectedFounderInside string `json:"expected_founder_inside"`
	ExpectedPskHex        string `json:"expected_psk_hex"`
	WhereaboutsWordB64    string `json:"whereabouts_word_b64"`
	WhereaboutsPubHex     string `json:"whereabouts_pub_hex"`
	UnixTs                int64  `json:"unix_ts"`
}

type GoOut struct {
	NetLine            string `json:"net_line"`
	OwnerLine          string `json:"owner_line"`
	FounderID          string `json:"founder_id"`
	VpsID              string `json:"vps_id"`
	GuestID            string `json:"guest_id"`
	FounderInside      string `json:"founder_inside"`
	VpsInside          string `json:"vps_inside"`
	SharedPskHex       string `json:"shared_psk_hex"`
	FounderCertLine    string `json:"founder_cert_line"`
	VpsCertLine        string `json:"vps_cert_line"`
	FounderRecB64      string `json:"founder_rec_b64"`
	JoinLine           string `json:"join_line"`
	ShareLine          string `json:"share_line"`
	DigestHex          string `json:"digest_hex"`
	GuestDigestHex     string `json:"guest_digest_hex"`
	WhereaboutsPubHex  string `json:"whereabouts_pub_hex"`
	WhereaboutsWordB64 string `json:"whereabouts_word_b64"`
	RustVerifyOk       bool   `json:"rust_verify_ok"`
	RustDigestMatch    bool   `json:"rust_digest_match"`
	RustWhereaboutsOk  bool   `json:"rust_whereabouts_match"`
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	b64 := base64.RawURLEncoding
	var rin RustIn
	rawIn := must(os.ReadFile(os.Args[1]))
	if err := json.Unmarshal(rawIn, &rin); err != nil {
		panic(err)
	}

	// ---- PART A: Verify Rust-generated artifacts inside real Go mesh package ----
	rOwner := must(mesh.ParseOwner(rin.OwnerLine))
	rNet := must(mesh.ParseNetwork(rin.NetLine))
	if !rOwner.Net().Owner.Equal(rNet.Owner) {
		panic("rust owner/net mismatch")
	}
	rFKey := must(mesh.KeyOf(must(b64.DecodeString(rin.FounderSeedB64))))
	rPKey := must(mesh.KeyOf(must(b64.DecodeString(rin.PeerSeedB64))))
	rFCert := must(mesh.ParseCert(rin.FounderCertLine))
	rPCert := must(mesh.ParseCert(rin.PeerCertLine))
	rRec := must(b64.DecodeString(rin.FounderRecB64))

	rMap := must(mesh.New(rNet, rPKey, rFCert, rPCert))
	tNow := time.Unix(rin.UnixTs, 0)
	if _, err := rMap.Add(rRec, tNow.Add(6*time.Second)); err != nil {
		panic(fmt.Errorf("go failed to add rust record: %w", err))
	}
	rd := rMap.Digest()
	goDigestOfRust := hex.EncodeToString(rd[:])
	goInsideOfRust := rMap.Inside(rFKey.Public().ID()).String()
	goPskOfRust := hex.EncodeToString(must(rPKey.Shared(rNet, rFKey.Public())))
	if goInsideOfRust != rin.ExpectedFounderInside {
		panic(fmt.Errorf("inside mismatch: go=%s rust=%s", goInsideOfRust, rin.ExpectedFounderInside))
	}
	if goPskOfRust != rin.ExpectedPskHex {
		panic(fmt.Errorf("psk mismatch: go=%s rust=%s", goPskOfRust, rin.ExpectedPskHex))
	}

	// Verify Rust join & share lines parse cleanly via Dir.Join + Dir.Open
	jDir := mesh.Dir(must(os.MkdirTemp("", "go-join-*")))
	defer os.RemoveAll(string(jDir))
	if err := jDir.Join(rin.JoinLine, "go-joiner"); err != nil {
		panic(fmt.Errorf("go Dir.Join(rust join_line) failed: %w", err))
	}
	sDir := mesh.Dir(must(os.MkdirTemp("", "go-share-*")))
	defer os.RemoveAll(string(sDir))
	if err := sDir.Join(rin.ShareLine, "go-guest"); err != nil {
		panic(fmt.Errorf("go Dir.Join(rust share_line) failed: %w", err))
	}
	if !mesh.IsShare(rin.ShareLine) {
		panic("go IsShare(rust share_line) was false")
	}

	// Verify Rust DHT daily slot pubkey & decrypt Rust Whereabouts AEAD ciphertext
	spots := rMap.Spots(rFKey.Public().ID(), tNow.Add(10*time.Second))
	spotMatch := false
	for _, sp := range spots {
		if hex.EncodeToString(sp) == rin.WhereaboutsPubHex {
			spotMatch = true
		}
	}
	wbBytes := must(b64.DecodeString(rin.WhereaboutsWordB64))
	wb := must(rMap.Found(rFKey.Public().ID(), wbBytes, tNow.Add(10*time.Second)))
	wbMatch := spotMatch && len(wb.At) == 1 && wb.At[0].Addr.String() == "198.51.100.99:55555" && wb.At[0].Seen && wb.At[0].Moves

	// ---- PART B: Generate Go artifacts for Rust to verify ----
	seed1 := make([]byte, 32)
	seed2 := make([]byte, 32)
	seed3 := make([]byte, 32)
	for i := range 32 {
		seed1[i] = byte(0x10 + i)
		seed2[i] = byte(0x40 + i)
		seed3[i] = byte(0x70 + i)
	}
	gOwner := mesh.NewOwner()
	gFounder := must(mesh.KeyOf(seed1))
	gVps := must(mesh.KeyOf(seed2))
	gGuest := must(mesh.KeyOf(seed3))

	gFCert := must(gOwner.Sign(mesh.Cert{
		Rank:   1,
		Serial: uint32(rin.UnixTs),
		Can:    mesh.Own,
		Key:    gFounder.Public(),
		Name:   "go-desk",
		Behind: []netip.Prefix{netip.MustParsePrefix("192.168.88.0/24")},
		At:     []netip.AddrPort{netip.MustParseAddrPort("198.51.100.44:15300")},
	}))
	gMap := must(mesh.New(gOwner.Net(), gFounder, gFCert))
	if err := gMap.Change(mesh.Cert{
		Can:  mesh.Serves,
		Key:  gVps.Public(),
		Name: "go-tokyo",
		At:   []netip.AddrPort{netip.MustParseAddrPort("203.0.113.88:15300")},
	}, nil, tNow.Add(2*time.Second)); err != nil {
		panic(err)
	}
	if err := gMap.Change(mesh.Cert{
		Can:  0,
		Key:  gGuest.Public(),
		Name: "go-friend",
		Only: []mesh.Grant{{Of: gFounder.Public().ID(), What: ":8096"}},
	}, nil, tNow.Add(3*time.Second)); err != nil {
		panic(err)
	}

	gMap.Runs("tsubasa-tun 313.05", tNow.Add(4*time.Second))
	gMap.Up(gVps.Public().ID(), tNow.Add(4*time.Second))
	gMap.Measured(mesh.Link{To: gVps.Public().ID(), RTT: 22 * time.Millisecond, Loss: 0.02, Rate: 8_000_000}, tNow.Add(4*time.Second))
	_ = gMap.Due(tNow.Add(5*time.Second), func(mesh.ID) int { return 1100 })

	allMsgs := gMap.All()
	var vpsCertRaw, recRaw []byte
	for _, raw := range allMsgs {
		if len(raw) > 0 && raw[0] == 2 {
			recRaw = raw
		}
	}
	// Find vps cert by checking all certs (kind 1) except founder
	for _, raw := range allMsgs {
		if len(raw) > 0 && raw[0] == 1 && string(raw) != string(gFCert) {
			// Check if this is vps cert by comparing embedded sign pubkey (bytes 11..43)
			pub := gVps.Public().Sign
			if len(raw) > 43 && string(raw[11:43]) == string(pub[:]) {
				vpsCertRaw = raw
			}
		}
	}
	// Compute digest of founder+vps+guest+record BEFORE adding invitations
	gDigest := gMap.Digest()
	gGuestDigest := gMap.DigestFor(gGuest.Public().ID())

	// Also export guest cert via join/share lines on a clean copy? We just take join & share lines after recording digests.
	gWbKey, gWbWord := gMap.Leave(gVps.Public().ID(), []mesh.Place{
		{Addr: netip.MustParseAddrPort("198.51.100.77:51820"), Seen: true, Moves: true},
	}, tNow.Add(10*time.Second))
	gJoinLine := must(gMap.Invite(mesh.Own, nil, nil, nil, tNow.Add(20*time.Second)))
	gShareLine := must(gMap.Invite(0, []mesh.Grant{{Of: gFounder.Public().ID(), What: ":8096"}}, nil, nil, tNow.Add(21*time.Second)))

	// Re-export only the 2-node+record certs cleanly? Let's include guest cert in GoOut? Wait: founder+vps+rec+guest!
	// Even cleaner: export all 4 pre-invite messages!
	out := GoOut{
		NetLine:            gOwner.Net().String(),
		OwnerLine:          gOwner.String(),
		FounderID:          gFounder.Public().ID().String(),
		VpsID:              gVps.Public().ID().String(),
		GuestID:            gGuest.Public().ID().String(),
		FounderInside:      gMap.Inside(gFounder.Public().ID()).String(),
		VpsInside:          gMap.Inside(gVps.Public().ID()).String(),
		SharedPskHex:       hex.EncodeToString(must(gFounder.Shared(gOwner.Net(), gVps.Public()))),
		FounderCertLine:    mesh.CertLine(gFCert),
		VpsCertLine:        mesh.CertLine(vpsCertRaw),
		FounderRecB64:      b64.EncodeToString(recRaw),
		JoinLine:           gJoinLine,
		ShareLine:          gShareLine,
		DigestHex:          hex.EncodeToString(gDigest[:]),
		GuestDigestHex:     hex.EncodeToString(gGuestDigest[:]),
		WhereaboutsPubHex:  hex.EncodeToString(gWbKey.Public().(ed25519.PublicKey)),
		WhereaboutsWordB64: b64.EncodeToString(gWbWord),
		RustVerifyOk:       true,
		RustDigestMatch:    goDigestOfRust == rin.ExpectedDigestHex,
		RustWhereaboutsOk:  wbMatch,
	}
	// Also append guest cert raw in a companion file for full 3-node digest check
	for _, raw := range allMsgs {
		pub := gGuest.Public().Sign
		if len(raw) > 43 && raw[0] == 1 && string(raw[11:43]) == string(pub[:]) {
			_ = os.WriteFile(os.Args[2], raw, 0o600)
		}
	}

	_ = json.NewEncoder(os.Stdout).Encode(out)
}
"#;

    std::fs::write(tmp_dir.join("main.go"), go_src).expect("write main.go");
    let in_json_path = tmp_dir.join("rust_in.json");
    let guest_cert_path = tmp_dir.join("guest_cert.bin");
    std::fs::write(&in_json_path, serde_json::to_vec(&rust_payload).unwrap())
        .expect("write rust_in.json");

    let output = Command::new("go")
        .args([
            "run",
            ".",
            in_json_path.to_str().unwrap(),
            guest_cert_path.to_str().unwrap(),
        ])
        .current_dir(&tmp_dir)
        .output()
        .expect("execute `go run` against third_party/tsubasa/mesh");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Go mesh interop verifier failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    let g: GoVectorOut = serde_json::from_str(stdout.trim()).expect("parse Go JSON output");
    let g_guest_cert_raw = std::fs::read(&guest_cert_path).expect("read Go guest cert");
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // Assert Rust -> Go parity
    assert!(g.rust_verify_ok);
    assert!(g.rust_digest_match, "Go Map.Digest() must match Rust MeshMap::digest()");
    assert!(
        g.rust_whereabouts_match,
        "Go Map.Spots()/Found() must decrypt Rust Leave() Whereabouts"
    );

    // Assert Go -> Rust byte-for-byte parity
    let g_net = Network::parse_line(&g.net_line).unwrap();
    let g_owner = Owner::parse_line(&g.owner_line).unwrap();
    assert_eq!(g_owner.net(), g_net);

    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    for i in 0..32 {
        s1[i] = 0x10 + i as u8;
        s2[i] = 0x40 + i as u8;
    }
    let rust_k1 = NodeKey::from_seed(s1);
    let rust_k2 = NodeKey::from_seed(s2);
    assert_eq!(rust_k1.id().to_hex(), g.founder_id);
    assert_eq!(rust_k2.id().to_hex(), g.vps_id);
    assert_eq!(
        hex_encode(&rust_k1.shared(g_net, rust_k2.public())),
        g.shared_psk_hex,
        "Pairwise X25519+HKDF PSK must match Go byte-for-byte"
    );

    let f_cert_raw = parse_cert_line(&g.founder_cert_line).unwrap();
    let v_cert_raw = parse_cert_line(&g.vps_cert_line).unwrap();
    let f_rec_raw = URL_SAFE_NO_PAD.decode(&g.founder_rec_b64).unwrap();

    // Load Go's certs + record into Rust MeshMap and verify identical settlement, Inside IPs, Digest, Guest Digest!
    let mut rust_map = MeshMap::new(
        g_net,
        rust_k2.clone(),
        &[f_cert_raw, v_cert_raw, g_guest_cert_raw],
    )
    .unwrap();
    rust_map.add(&f_rec_raw, now + Duration::from_secs(6)).unwrap();

    assert_eq!(
        rust_map.inside(rust_k1.id()).unwrap().to_string(),
        g.founder_inside,
        "Founder 10.a.b.c Inside IP must match Go exactly"
    );
    assert_eq!(
        rust_map.inside(rust_k2.id()).unwrap().to_string(),
        g.vps_inside,
        "VPS 10.a.b.c Inside IP must match Go exactly"
    );
    assert_eq!(
        rust_map.digest().to_hex(),
        g.digest_hex,
        "Full MeshMap digest must match Go Map.Digest() byte-for-byte"
    );
    let g_guest_id = NodeId::from_hex(&g.guest_id).unwrap();
    assert_eq!(
        rust_map.digest_for(g_guest_id).to_hex(),
        g.guest_digest_hex,
        "Scoped guest DigestFor(guest) must match Go byte-for-byte"
    );

    // Parse Go's tsubasa-join: & tsubasa-share: lines in Rust
    assert!(is_join_line(&g.join_line));
    assert!(is_share_line(&g.share_line));
    let k_new = NodeKey::from_seed([0xEE; 32]);
    let mut m_join = MeshMap::from_invitation(&g.join_line, k_new.clone()).unwrap();
    m_join.arrive("rust-joiner", now + Duration::from_secs(25)).unwrap();
    let mut m_share = MeshMap::from_invitation(&g.share_line, k_new).unwrap();
    m_share.arrive("rust-guest", now + Duration::from_secs(25)).unwrap();

    // Verify Go's daily DHT Whereabouts slot pubkey & decrypt Go's AES-256-GCM ciphertext in Rust!
    let rust_spots = rust_map.whereabouts_spots(rust_k1.id(), now + Duration::from_secs(10));
    assert!(
        rust_spots
            .iter()
            .any(|pk| hex_encode(pk) == g.whereabouts_pub_hex),
        "DHT daily Ed25519 slot pubkey must match Go byte-for-byte"
    );
    let wb_raw = URL_SAFE_NO_PAD.decode(&g.whereabouts_word_b64).unwrap();
    let wb = rust_map
        .found_whereabouts(rust_k1.id(), &wb_raw, now + Duration::from_secs(10))
        .expect("Rust must decrypt Go Whereabouts AES-256-GCM payload");
    assert_eq!(wb.at.len(), 1);
    assert_eq!(wb.at[0].addr.to_string(), "198.51.100.77:51820");
    assert!(wb.at[0].seen);
    assert!(wb.at[0].moves);
}
