// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package interop runs the localhost-only Go tsubasa v313.05-yamabiko test
// server used by Swift, Kotlin, and Rust TsubasaCore live interop suites.
package interop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/version"
)

const MasqueradeBody = "yamabiko-masquerade-ok"

func SelfSignedTLS(sni string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return streamconn.ServerTLSConfig(certPEM, keyPEM)
}

func StartUDPEcho(ctx context.Context) (*net.UDPAddr, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], addr)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr), nil
}

// StartV1RejectServer listens on UDP with obfs and a Responder that only
// speaks Wire Protocol v1 (Speak(1, 1)). Any Wire v2 client handshake init gets
// back an authenticated sid=0 VersionError response advertising PeerMin=1, PeerMax=1.
func StartV1RejectServer(ctx context.Context, psk []byte) (int, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	resp := crypto.NewResponder(psk)
	resp.Speak(1, 1)
	obf := obfs.New(psk, obfs.ModeQUIC)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			inner, err := obf.Unwrap(buf[:n])
			if err != nil {
				continue
			}
			reply, _, _ := resp.Accept(inner)
			if len(reply) > 0 {
				_, _ = c.WriteToUDP(obf.Wrap(reply), addr)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

// StartLookQUICV1RejectServer listens on UDP with a mimic.Server whose
// Responder only speaks Wire Protocol v1 (Speak(1, 1)). Any Wire v2 -look quic
// client receives an authenticated sid=0 VersionError inside the QUIC Handshake
// reply packet.
func StartLookQUICV1RejectServer(ctx context.Context, psk []byte) (int, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	srv := mimic.NewServer([][]byte{psk}, mimic.DefaultShape)
	srv.Responder().Speak(1, 1)
	acc := mimic.NewAcceptor(srv, nil)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				acc.Sweep()
			}
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			o := acc.Offer(addr.AddrPort(), buf[:n], -1)
			for _, d := range o.Out {
				_, _ = c.WriteToUDP(d, addr)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

type proxyFlow struct {
	back   *net.UDPConn
	client *net.UDPAddr
	upN    atomic.Uint64
	downN  atomic.Uint64
}

// StartLossyProxy forwards client <-> server UDP while preserving distinct
// backend sockets per client source port (so 4-path sharded Streams keep 4
// independent 5-tuples). Drops dropNum out of every dropDen packets after the
// first 4 packets on a flow.
func StartLossyProxy(ctx context.Context, target *net.UDPAddr, upDropNum, upDropDen, downDropNum, downDropDen uint64) (int, error) {
	return StartLossyProxyOpts(ctx, target, upDropNum, upDropDen, downDropNum, downDropDen, 4, 0, 0)
}

// StartLossyProxyOpts is StartLossyProxy with configurable initial-packet skip
// and phase offsets so handshake flights can also experience deterministic loss.
func StartLossyProxyOpts(ctx context.Context, target *net.UDPAddr, upDropNum, upDropDen, downDropNum, downDropDen, skipFirst, upPhase, downPhase uint64) (int, error) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	var (
		mu    sync.Mutex
		flows = make(map[string]*proxyFlow)
	)
	go func() {
		<-ctx.Done()
		_ = front.Close()
		mu.Lock()
		for _, f := range flows {
			_ = f.back.Close()
		}
		mu.Unlock()
	}()

	shouldDrop := func(seq, num, den, phase uint64) bool {
		if num == 0 || den == 0 || seq <= skipFirst {
			return false
		}
		return (((seq + phase) * num) % den) < num
	}

	getFlow := func(caddr *net.UDPAddr) (*proxyFlow, error) {
		key := caddr.String()
		mu.Lock()
		if f, ok := flows[key]; ok {
			mu.Unlock()
			return f, nil
		}
		back, derr := net.DialUDP("udp4", nil, target)
		if derr != nil {
			mu.Unlock()
			return nil, derr
		}
		cpAddr := *caddr
		f := &proxyFlow{back: back, client: &cpAddr}
		flows[key] = f
		mu.Unlock()

		go func(fl *proxyFlow) {
			buf := make([]byte, 65535)
			for {
				n, rerr := fl.back.Read(buf)
				if rerr != nil {
					return
				}
				seq := fl.downN.Add(1)
				if shouldDrop(seq, downDropNum, downDropDen, downPhase) {
					continue
				}
				_, _ = front.WriteToUDP(buf[:n], fl.client)
			}
		}(f)
		return f, nil
	}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := front.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			fl, ferr := getFlow(addr)
			if ferr != nil {
				continue
			}
			seq := fl.upN.Add(1)
			if shouldDrop(seq, upDropNum, upDropDen, upPhase) {
				continue
			}
			_, _ = fl.back.Write(buf[:n])
		}
	}()

	return front.LocalAddr().(*net.UDPAddr).Port, nil
}

// StartMTUProxy forwards client <-> server UDP while dropping any datagram
// whose UDP payload exceeds maxPayload bytes in either direction, enabling
// deterministic loopback verification of v313.05 CapProbed PMTU discovery.
func StartMTUProxy(ctx context.Context, target *net.UDPAddr, maxPayload int) (int, error) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	var (
		mu    sync.Mutex
		flows = make(map[string]*proxyFlow)
	)
	go func() {
		<-ctx.Done()
		_ = front.Close()
		mu.Lock()
		for _, f := range flows {
			_ = f.back.Close()
		}
		mu.Unlock()
	}()
	getFlow := func(caddr *net.UDPAddr) (*proxyFlow, error) {
		key := caddr.String()
		mu.Lock()
		if f, ok := flows[key]; ok {
			mu.Unlock()
			return f, nil
		}
		back, derr := net.DialUDP("udp4", nil, target)
		if derr != nil {
			mu.Unlock()
			return nil, derr
		}
		cpAddr := *caddr
		f := &proxyFlow{back: back, client: &cpAddr}
		flows[key] = f
		mu.Unlock()
		go func(fl *proxyFlow) {
			buf := make([]byte, 65535)
			for {
				n, rerr := fl.back.Read(buf)
				if rerr != nil {
					return
				}
				if maxPayload > 0 && n > maxPayload {
					continue
				}
				_, _ = front.WriteToUDP(buf[:n], fl.client)
			}
		}(f)
		return f, nil
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := front.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if maxPayload > 0 && n > maxPayload {
				continue
			}
			fl, ferr := getFlow(addr)
			if ferr != nil {
				continue
			}
			_, _ = fl.back.Write(buf[:n])
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port, nil
}

// MeshInteropInfo describes an ephemeral localhost v313.05 mesh anchor server.
type MeshInteropInfo struct {
	Port      int
	Owner     string
	NodeID    string
	NodeName  string
	JoinLine  string
	ShareLine string
}

// StartMeshInterop starts an ephemeral localhost-only v313.05 mesh node with an
// active invitation and guest share pointing at its loopback UDP port.
func StartMeshInterop(ctx context.Context, psk []byte, echoAddr *net.UDPAddr) (*MeshInteropInfo, error) {
	dirPath, err := os.MkdirTemp("", "tsubasa-interop-mesh-*")
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = os.RemoveAll(dirPath)
	}()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = sock.Close()
	}()
	port := sock.LocalAddr().(*net.UDPAddr).Port
	nodeName := "interop-mesh"
	dir := mesh.Dir(dirPath)
	now := time.Now()
	owner, err := dir.Found(nodeName, mesh.Own|mesh.Serves, now)
	if err != nil {
		return nil, err
	}
	m, err := dir.Open(now)
	if err != nil {
		return nil, err
	}
	atAddr := fmt.Sprintf("127.0.0.1:%d", port)
	if _, err := m.Do(mesh.Ask{Do: "change", Who: nodeName, At: []string{atAddr}}, now); err != nil {
		return nil, err
	}
	invAns, err := m.Do(mesh.Ask{Do: "invite", Can: "own"}, now)
	if err != nil {
		return nil, err
	}
	shareAns, err := m.Do(mesh.Ask{Do: "share", Only: []mesh.Given{{Of: nodeName, What: mesh.Anywhere}}}, now)
	if err != nil {
		return nil, err
	}
	if err := dir.Keep(m); err != nil {
		return nil, err
	}
	users := relay.NewUsers()
	mcfg := relay.Config{
		PSK:     psk,
		MaxWire: 1360,
		Policy:  sizing.Auto,
		Reorder: true,
		Streams: true,
		Users:   users,
	}
	rm := relay.NewMesh(m, dir.Keep, mcfg)
	rm.Runs = "tsubasa-interop " + version.Version
	mcfg.Mesh = rm
	srv := relay.NewServer(sock, echoAddr, mcfg)
	go func() { _ = srv.Run(ctx) }()
	return &MeshInteropInfo{
		Port:      port,
		Owner:     owner.String(),
		NodeID:    m.Self().String(),
		NodeName:  nodeName,
		JoinLine:  invAns.Line,
		ShareLine: shareAns.Line,
	}, nil
}

func pickRoutableIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || ip4.IsUnspecified() {
				continue
			}
			return ip4.String()
		}
	}
	return ""
}

func StartTCPEcho(ctx context.Context, bindIP string) (string, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

func StartTCPBulk(ctx context.Context, bindIP string) (string, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				total := int(binary.BigEndian.Uint32(hdr[:]))
				if total <= 0 || total > 64<<20 {
					return
				}
				buf := make([]byte, 32768)
				sent := 0
				for sent < total {
					n := total - sent
					if n > len(buf) {
						n = len(buf)
					}
					for i := 0; i < n; i++ {
						pos := sent + i
						buf[i] = byte((pos*31 + 17) & 0xFF)
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
					sent += n
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

// StartTCPSink reads all uploaded bytes until client FIN/EOF, then responds
// with 12 bytes: [byte_count:u64 BE][fnv32a:u32 BE] for full-duplex upload verification.
func StartTCPSink(ctx context.Context, bindIP string) (string, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				h := fnv.New32a()
				n, err := io.Copy(h, conn)
				if err != nil {
					return
				}
				var out [12]byte
				binary.BigEndian.PutUint64(out[0:8], uint64(n))
				binary.BigEndian.PutUint32(out[8:12], h.Sum32())
				_, _ = conn.Write(out[:])
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

func Main() {
	password := flag.String("password", "yamabiko-test-secret", "shared password")
	sni := flag.String("sni", "interop.test.local", "TLS SNI")
	dropEvery := flag.Int("drop-every", 7, "drop 1 out of every N downstream packets on lossy_port (0 disables)")
	bidir := flag.Bool("bidir", false, "also drop upstream packets on lossy_port at -drop-every")
	fakeTCPPort := flag.Int("faketcp-port", 0, "optional Fake-TCP listen port (requires root/CAP_NET_RAW on Linux; 0 disables)")
	meshOn := flag.Bool("mesh", false, "also start an ephemeral localhost v313.05 mesh node and emit mesh_* fields")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK(*password)
	echoAddr, err := StartUDPEcho(ctx)
	if err != nil {
		panic(err)
	}

	// 1. Primary v313.05 auto-disguise UDP+Streams+1-RTT-PQ+Cap312+CapBack+CapAlong+CapWaits+CapDatagramPacket+CapProbed server.
	// Serves Cap312/v313 (plain, obfs=none/tls, look=quic + hello=browser + CapBack 0-RTT resume) AND
	// legacy v310.34 non-Cap312 (obfs=quic/dtls/tls/none) clients on the same port.
	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer udpSock.Close()
	udpAddr := udpSock.LocalAddr().(*net.UDPAddr)

	cfg := relay.Config{
		PSK:        psk,
		MaxWire:    1360,
		Policy:     sizing.Auto,
		Obfs:       true,
		ObfsPrefix: "quic",
		FEC: relay.FECConfig{
			Enabled:        true,
			MaxGen:         8,
			MinRedundancy:  2,
			MaxRedundancy:  4,
			ResidualTarget: 0.001,
			HARQ:           true,
		},
		Reorder: true,
		Streams: true,
	}

	udpSrv := relay.NewServer(udpSock, echoAddr, cfg)
	go func() { _ = udpSrv.Run(ctx) }()

	// 2. Obfs-TLS egress server (sends 5B TLS record header in obfs.Short mode).
	obfsTLSSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer obfsTLSSock.Close()
	obfsTLSCfg := cfg
	obfsTLSCfg.ObfsPrefix = "tls"
	go func() { _ = relay.NewServer(obfsTLSSock, echoAddr, obfsTLSCfg).Run(ctx) }()

	// 2b. v313.05 default ModePlain UDP egress server (ObfsPrefix: "", zero fixed prefix).
	obfsPlainSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer obfsPlainSock.Close()
	obfsPlainCfg := cfg
	obfsPlainCfg.ObfsPrefix = ""
	go func() { _ = relay.NewServer(obfsPlainSock, echoAddr, obfsPlainCfg).Run(ctx) }()

	// 2c. Legacy generation-FEC fallback server (Without: crypto.CapAlong).
	noAlongSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer noAlongSock.Close()
	noAlongCfg := cfg
	noAlongCfg.Without = crypto.CapAlong
	go func() { _ = relay.NewServer(noAlongSock, echoAddr, noAlongCfg).Run(ctx) }()

	// 3. Non-Cap312 fallback UDP server (Without: crypto.Cap312) for v310 backward-compat tests.
	noCap312Sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer noCap312Sock.Close()
	noCap312Cfg := cfg
	noCap312Cfg.Without = crypto.Cap312
	go func() { _ = relay.NewServer(noCap312Sock, echoAddr, noCap312Cfg).Run(ctx) }()

	// 4. Packet-only server (Streams: false) for graceful fallback when server lacks CapStream.
	noStreamSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer noStreamSock.Close()
	noStreamCfg := cfg
	noStreamCfg.Streams = false
	go func() { _ = relay.NewServer(noStreamSock, echoAddr, noStreamCfg).Run(ctx) }()

	// 5. Simulated v1-only UDP responder (v1_reject_port, Speak(1,1)).
	v1RejectPort, err := StartV1RejectServer(ctx, psk)
	if err != nil {
		panic(err)
	}

	tcpEchoAddr := ""
	tcpBulkAddr := ""
	tcpSinkAddr := ""
	if lanIP := pickRoutableIPv4(); lanIP != "" {
		if addr, err := StartTCPEcho(ctx, lanIP); err == nil {
			tcpEchoAddr = addr
		}
		if addr, err := StartTCPBulk(ctx, lanIP); err == nil {
			tcpBulkAddr = addr
		}
		if addr, err := StartTCPSink(ctx, lanIP); err == nil {
			tcpSinkAddr = addr
		}
	}

	var downNum, downDen, upNum, upDen uint64
	if *dropEvery > 0 {
		downNum, downDen = 1, uint64(*dropEvery)
		if *bidir {
			upNum, upDen = 1, uint64(*dropEvery)
		}
	}
	lossyPort, err := StartLossyProxy(ctx, udpAddr, upNum, upDen, downNum, downDen)
	if err != nil {
		panic(err)
	}
	lossy14BidirPort, err := StartLossyProxy(ctx, udpAddr, 1, 7, 1, 7)
	if err != nil {
		panic(err)
	}
	lossy30Port, err := StartLossyProxy(ctx, udpAddr, 3, 10, 3, 10)
	if err != nil {
		panic(err)
	}
	shortMTUPort, err := StartMTUProxy(ctx, udpAddr, 1300)
	if err != nil {
		panic(err)
	}

	// 6. Real tsubasa TCP/TLS StreamServer on a raw TCP listener with StreamTLS:
	// simultaneously auto-detects Chrome 159 look=tls, standard TCP/TLS (CapPQ),
	// and active HTTPS probes (TCPMasquerade) on the exact same port.
	masqBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Yamabiko-Masquerade", "1")
		_, _ = io.WriteString(w, MasqueradeBody)
	}))
	defer masqBackend.Close()

	tlsConf, err := SelfSignedTLS(*sni)
	if err != nil {
		panic(err)
	}
	tcpRawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer tcpRawLn.Close()
	tcpAddr := tcpRawLn.Addr().(*net.TCPAddr)

	tlsCfg := cfg
	tlsCfg.StreamTLS = tlsConf
	tlsCfg.TCPMasquerade = masqBackend.URL
	streamSrv := relay.NewStreamServer(tcpRawLn, echoAddr, tlsCfg)
	go func() { _ = streamSrv.Run(ctx) }()

	// 7. Non-PQ fallback UDP server (Without: crypto.CapPQ / DisablePQ: true).
	noPQSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer noPQSock.Close()
	noPQCfg := cfg
	noPQCfg.DisablePQ = true
	noPQCfg.Without = crypto.CapPQ
	go func() { _ = relay.NewServer(noPQSock, echoAddr, noPQCfg).Run(ctx) }()

	// 8. Chrome 159 QUIC mimicry + Cap312 + CapBack + CapTwoKeys (hello=browser) UDP server.
	lookQUICSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		panic(err)
	}
	defer lookQUICSock.Close()
	lookQUICAddr := lookQUICSock.LocalAddr().(*net.UDPAddr)
	lookQUICCfg := cfg
	lookQUICCfg.Obfs = false
	lookQUICCfg.ObfsPrefix = ""
	lookQUICCfg.Look = "quic"
	go func() { _ = relay.NewServer(lookQUICSock, echoAddr, lookQUICCfg).Run(ctx) }()

	// 9. 25% bidirectional loss proxy to look_quic_port INCLUDING Initial flight.
	lookQUICLossyPort, err := StartLossyProxyOpts(ctx, lookQUICAddr, 1, 4, 1, 4, 0, 3, 2)
	if err != nil {
		panic(err)
	}

	// 10. Simulated v1-only QUIC mimicry responder.
	lookQUICV1RejectPort, err := StartLookQUICV1RejectServer(ctx, psk)
	if err != nil {
		panic(err)
	}

	// 11. Raw TCP Chrome 159 TLS 1.3 mimicry StreamServer (Look: "quic", no outer TLS).
	lookTCPLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer lookTCPLn.Close()
	lookTCPAddr := lookTCPLn.Addr().(*net.TCPAddr)
	lookTLSCfg := cfg
	lookTLSCfg.Obfs = false
	lookTLSCfg.ObfsPrefix = ""
	lookTLSCfg.Look = "quic"
	go func() { _ = relay.NewStreamServer(lookTCPLn, echoAddr, lookTLSCfg).Run(ctx) }()

	// 12. Optional Fake-TCP server when -faketcp-port is set and platform/privileges permit.
	activeFakeTCPPort := 0
	if *fakeTCPPort > 0 && *fakeTCPPort <= 65535 {
		if ftWire, ferr := relay.ListenFakeTCP(fmt.Sprintf("127.0.0.1:%d", *fakeTCPPort)); ferr == nil {
			defer ftWire.Close()
			ftCfg := cfg
			ftCfg.Transport = "faketcp"
			ftCfg.Obfs = false
			ftCfg.ObfsPrefix = ""
			ftCfg.Look = "quic"
			go func() { _ = relay.NewServer(ftWire, echoAddr, ftCfg).Run(ctx) }()
			activeFakeTCPPort = *fakeTCPPort
		}
	}

	info := map[string]any{
		"udp_port":                 udpAddr.Port,
		"obfs_tls_port":            obfsTLSSock.LocalAddr().(*net.UDPAddr).Port,
		"obfs_plain_port":          obfsPlainSock.LocalAddr().(*net.UDPAddr).Port,
		"no_along_port":            noAlongSock.LocalAddr().(*net.UDPAddr).Port,
		"short_mtu_port":           shortMTUPort,
		"no_cap312_port":           noCap312Sock.LocalAddr().(*net.UDPAddr).Port,
		"lossy_port":               lossyPort,
		"lossy14_bidir_port":       lossy14BidirPort,
		"lossy30_port":             lossy30Port,
		"no_stream_port":           noStreamSock.LocalAddr().(*net.UDPAddr).Port,
		"v1_reject_port":           v1RejectPort,
		"tls_port":                 tcpAddr.Port,
		"tcp_tls_port":             tcpAddr.Port,
		"masquerade_body":          MasqueradeBody,
		"no_pq_port":               noPQSock.LocalAddr().(*net.UDPAddr).Port,
		"look_quic_port":           lookQUICAddr.Port,
		"look_quic_lossy_port":     lookQUICLossyPort,
		"look_quic_v1_reject_port": lookQUICV1RejectPort,
		"look_tls_port":            lookTCPAddr.Port,
		"faketcp_port":             activeFakeTCPPort,
		"sni":                      *sni,
		"tcp_echo_addr":            tcpEchoAddr,
		"tcp_bulk_addr":            tcpBulkAddr,
		"tcp_sink_addr":            tcpSinkAddr,
		"protocol_version":         crypto.Version,
		"min_protocol_version":     crypto.MinVersion,
		"capabilities":             uint64(crypto.Capabilities | crypto.CapAlong),
		"version":                  version.Version,
	}
	if *meshOn {
		mi, merr := StartMeshInterop(ctx, psk, echoAddr)
		if merr != nil {
			panic(merr)
		}
		info["mesh_port"] = mi.Port
		info["mesh_owner"] = mi.Owner
		info["mesh_node_id"] = mi.NodeID
		info["mesh_node_name"] = mi.NodeName
		info["mesh_join_line"] = mi.JoinLine
		info["mesh_share_line"] = mi.ShareLine
	}
	raw, _ := json.Marshal(info)
	fmt.Println(string(raw))

	// Wait until parent test closes stdin.
	_, _ = io.Copy(io.Discard, os.Stdin)
	cancel()
}
