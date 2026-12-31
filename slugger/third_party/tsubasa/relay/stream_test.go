// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

type trackingListener struct {
	net.Listener
	accepted chan net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- c
	}
	return c, err
}

// TestStreamTransportEcho runs the TCP/stream fallback end-to-end: a client and
// server over a loopback TCP connection, datagrams echoed through the upstream,
// including a payload large enough to be fragmented.
func TestStreamTransportEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("stream transport test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
	echo := startEcho(ctx, t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go NewStreamServer(ln, echo, cfg).Run(ctx)

	app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	cli := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), cfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("stream client start: %v", err)
	}

	for _, n := range []int{1, 50, 500, 533, 1500, 8000} { // 533/8000 force pad/split
		msg := make([]byte, n)
		for i := range msg {
			msg[i] = byte(i*7 + n)
		}
		app.in <- msg
		select {
		case got := <-app.out:
			if !bytes.Equal(got, msg) {
				t.Errorf("n=%d echo mismatch: got %d bytes", n, len(got))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("n=%d: no echo within 3s", n)
		}
	}
}

func TestStreamClientSwitchCurrentExitIsNoop(t *testing.T) {
	c := &StreamClient{}
	if err := c.SwitchTo(0); err != nil {
		t.Fatalf("SwitchTo(0): %v", err)
	}
	if err := c.SwitchTo(1); err == nil {
		t.Fatal("SwitchTo(1) unexpectedly succeeded on a single-exit stream client")
	}
}

func TestStreamClientRejectsMissingDependencies(t *testing.T) {
	if err := (&StreamClient{}).Start(context.Background()); err == nil {
		t.Fatal("Start accepted a nil application and dialer")
	}
	c := &StreamClient{app: &chanApp{in: make(chan []byte), out: make(chan []byte)}}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start accepted a nil dialer")
	}
	if c.started.Load() {
		t.Fatal("validation failure consumed the stream client's one-shot Start")
	}
	if err := (&StreamServer{}).Run(context.Background()); err == nil {
		t.Fatal("Run accepted a nil listener")
	}
}

func TestStreamClientReconnectsAfterConnectionLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("stream reconnect test pre-shared key, long enough"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second,
	}
	echo := startEcho(ctx, t)
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	ln := &trackingListener{Listener: base, accepted: make(chan net.Conn, 4)}
	go NewStreamServer(ln, echo, cfg).Run(ctx)

	app := &chanApp{in: make(chan []byte, 8), out: make(chan []byte, 8)}
	client := NewStreamClient(app, StreamDialer(base.Addr().String(), nil), cfg)
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var first net.Conn
	select {
	case first = <-ln.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept initial stream")
	}
	app.in <- []byte("before")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("before")) {
			t.Fatalf("initial echo = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("initial stream did not echo")
	}
	_ = first.Close()
	select {
	case <-ln.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("client did not reconnect")
	}
	app.in <- []byte("after")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("after")) {
			t.Fatalf("post-reconnect echo = %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reconnected stream did not echo")
	}
}

func TestStreamHubSlowPeerDoesNotBlockOtherClients(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 4), wrote: make(chan []byte, 4), done: make(chan struct{})}
	hub := newTunHub(dev)
	serverConn, clientConn := net.Pipe()
	cfg := probeCfg()
	srv := newStreamServerHub(nil, hub, cfg)
	serveDone, hubDone := make(chan struct{}), make(chan struct{})
	go func() { srv.serve(ctx, serverConn); close(serveDone) }()
	go func() { _ = hub.run(ctx); close(hubDone) }()
	defer func() {
		cancel()
		clientConn.Close()
		serverConn.Close()
		close(dev.done)
		<-serveDone
		<-hubDone
	}()
	cli := NewStreamClient(nil, func(context.Context) (net.Conn, error) { return clientConn, nil }, cfg)
	session, err := cli.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wires, err := session.link.Encode(ipPacket("10.9.0.2", "1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if err := session.sc.WriteMsg(w); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-dev.wrote:
	case <-time.After(time.Second):
		t.Fatal("client did not register")
	}
	fast := make(chan []byte, 1)
	hub.register(netip.MustParseAddr("10.9.0.3"), "fast", func(p []byte, _ *outgoing) { fast <- p })
	// This stream peer stops reading completely. Its first reply blocks a
	// synchronous net.Pipe write, but another client's reply must still pass.
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.2")
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.3")
	select {
	case <-fast:
	case <-time.After(time.Second):
		t.Fatal("slow stream peer blocked the shared TUN reader")
	}
}

func TestStreamClientHandshakeWriteHasDefaultTimeout(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close() // peer never reads the client hello
	cli := NewStreamClient(nil, func(context.Context) (net.Conn, error) { return a, nil }, probeCfg())
	done := make(chan error, 1)
	go func() { _, err := cli.connect(context.Background()); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("silent peer completed handshake")
		}
	case <-time.After(streamHandshakeTimeout + 2*time.Second):
		t.Fatal("handshake write exceeded default timeout")
	}
}

func TestStreamServerHandshakeWriteHasDefaultTimeout(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cfg := probeCfg()
	done := make(chan struct{})
	go func() { NewStreamServer(nil, nil, cfg).serve(context.Background(), a); close(done) }()
	init, err := crypto.NewInitiator(cfg.PSK)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if err := streamconn.New(b, maxDatagram).WriteMsg(hello); err != nil {
		t.Fatal(err)
	}
	// A valid peer that never reads the response cannot occupy a handler forever.
	select {
	case <-done:
	case <-time.After(streamHandshakeTimeout + 2*time.Second):
		t.Fatal("server handshake write exceeded default timeout")
	}
}

func TestRunTripleTunServerSharesHubAndUsers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dev := &fakeDevice{reads: make(chan []byte, 16), wrote: make(chan []byte, 16), done: make(chan struct{})}

	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()

	ftSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ftSock.Close()

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	cfg := probeCfg()
	cfg.Users = NewUsers()
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunTripleTunServer(ctx, udpSock, tcpLn, ftSock, dev, cfg)
	}()

	// Verify both UDP client (10.9.0.2) and TCP stream client (10.9.0.3) reach the shared TUN hub.
	udpApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	udpCli := NewPacketClient(udpApp, []*net.UDPAddr{udpSock.LocalAddr().(*net.UDPAddr)}, cfg, 0)
	if err := udpCli.Start(ctx); err != nil {
		t.Fatalf("UDP client start: %v", err)
	}

	tcpApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	tcpCli := NewStreamClient(tcpApp, StreamDialer(tcpLn.Addr().String(), nil), cfg)
	if err := tcpCli.Start(ctx); err != nil {
		t.Fatalf("TCP stream client start: %v", err)
	}

	pUDP := ipPacket("10.9.0.2", "1.1.1.1")
	pTCP := ipPacket("10.9.0.3", "8.8.8.8")
	udpApp.in <- pUDP
	tcpApp.in <- pTCP

	got := 0
	for got < 2 {
		select {
		case <-dev.wrote:
			got++
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d/2 packets reached shared TUN device", got)
		}
	}

	// Replies from TUN route back to the matching transport session.
	replyUDP := ipPacket("1.1.1.1", "10.9.0.2")
	replyTCP := ipPacket("8.8.8.8", "10.9.0.3")
	dev.reads <- replyUDP
	dev.reads <- replyTCP

	select {
	case p := <-udpApp.out:
		if !bytes.Equal(p, replyUDP) {
			t.Fatalf("UDP client got wrong reply")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("UDP client did not receive reply from shared TUN")
	}
	select {
	case p := <-tcpApp.out:
		if !bytes.Equal(p, replyTCP) {
			t.Fatalf("TCP stream client got wrong reply")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TCP stream client did not receive reply from shared TUN")
	}

	// Users control surface counts sessions across both UDP and StreamServer.
	users := cfg.Users.Users()
	if len(users) == 0 || users[0].Sessions < 2 {
		t.Fatalf("Users() = %+v, want >=2 active sessions across UDP+TCP", users)
	}

	cancel()
	close(dev.done)
	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("RunTripleTunServer err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunTripleTunServer did not exit on cancel")
	}
}

// Regression test: serveHub used to set a one-shot write deadline (`now + idle`) on
// TUN replies without refreshing/clearing it for streamPulse keepalives. Once the
// session stayed quiet longer than `idle` after a reply, the next pulse keepalive
// failed with `i/o timeout`, killing the pulse writer and tearing down the session.
func TestStreamHubSurvivesIdleLongerThanIdleTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
	hub := newTunHub(dev)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := probeCfg()
	cfg.Idle = 150 * time.Millisecond
	srv := newStreamServerHub(ln, hub, cfg)
	srv.beat = 500 * time.Millisecond

	srvDone, hubDone := make(chan struct{}), make(chan struct{})
	go func() { _ = srv.Run(ctx); close(srvDone) }()
	go func() { _ = hub.run(ctx); close(hubDone) }()
	defer func() {
		cancel()
		_ = ln.Close()
		close(dev.done)
		<-srvDone
		<-hubDone
	}()

	cli := NewStreamClient(nil, StreamDialer(ln.Addr().String(), nil), cfg)
	sess, err := cli.connect(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer sess.conn.Close()

	// 1. Register client IP and trigger a TUN -> stream reply (which arms write timeout).
	wires, err := sess.link.Encode(ipPacket("10.9.0.22", "1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if err := sess.sc.WriteMsg(w); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-dev.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("initial packet did not reach TUN")
	}

	reply1 := ipPacket("1.1.1.1", "10.9.0.22")
	dev.reads <- reply1
	buf := make([]byte, maxDatagram)
	if err := sess.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	gotReply := false
	for !gotReply {
		n, err := sess.sc.ReadMsg(buf)
		if err != nil {
			t.Fatalf("read reply1: %v", err)
		}
		evs, err := sess.link.Decode(buf[:n])
		if err != nil {
			t.Fatalf("decode reply1: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == link.EventData && bytes.Equal(ev.Data, reply1) {
				gotReply = true
			}
		}
	}

	// 2. Stay quiet past cfg.Idle (150ms) but well below srv.beat (500ms) so the
	// silence detector has not timed out — previously serveHub's stale write deadline
	// expired here and killed streamPulse's writer goroutine on the next keepalive!
	t0 := time.Now()
	time.Sleep(250 * time.Millisecond)

	// Drain any packets emitted BEFORE the idle deadline expired (e.g. initial ACKs).
	_ = sess.conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	for {
		n, err := sess.sc.ReadMsg(buf)
		if err != nil {
			break
		}
		_, _ = sess.link.Decode(buf[:n])
	}

	// Ask the server a keepalive question; the server's streamPulse MUST answer it cleanly.
	if err := sess.sc.WriteMsg(sess.link.Keepalive()); err != nil {
		t.Fatalf("write post-idle keepalive: %v", err)
	}
	if err := sess.conn.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
		t.Fatal(err)
	}
	answered := false
	for !answered {
		n, err := sess.sc.ReadMsg(buf)
		if err != nil {
			t.Fatalf("session died / pulse did not answer after idle > cfg.Idle (at +%v): %v", time.Since(t0), err)
		}
		evs, err := sess.link.Decode(buf[:n])
		if err != nil {
			continue
		}
		for _, ev := range evs {
			if ev.Type == link.EventKeepalive || ev.Type == link.EventAnswer {
				answered = true
			}
		}
	}

	// 3. Verify bidirectional data still works on the exact same TCP connection.
	reply2 := ipPacket("8.8.8.8", "10.9.0.22")
	dev.reads <- reply2
	gotReply2 := false
	for !gotReply2 {
		n, err := sess.sc.ReadMsg(buf)
		if err != nil {
			t.Fatalf("read reply2 after idle: %v", err)
		}
		evs, err := sess.link.Decode(buf[:n])
		if err != nil {
			continue
		}
		for _, ev := range evs {
			if ev.Type == link.EventData && bytes.Equal(ev.Data, reply2) {
				gotReply2 = true
			}
		}
	}
}

type deadlineFakeDevice struct {
	reads chan []byte
	wrote chan []byte
	done  chan struct{}

	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
}

func newDeadlineFakeDevice() *deadlineFakeDevice {
	return &deadlineFakeDevice{
		reads: make(chan []byte, 8),
		wrote: make(chan []byte, 8),
		done:  make(chan struct{}),
		wake:  make(chan struct{}),
	}
}

func (d *deadlineFakeDevice) Read(p []byte) (int, error) {
	for {
		d.mu.Lock()
		dl := d.deadline
		wake := d.wake
		d.mu.Unlock()
		var timer <-chan time.Time
		var t *time.Timer
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(rem)
			timer = t.C
		}
		select {
		case pkt := <-d.reads:
			if t != nil {
				t.Stop()
			}
			return copy(p, pkt), nil
		case <-d.done:
			if t != nil {
				t.Stop()
			}
			return 0, net.ErrClosed
		case <-timer:
			return 0, os.ErrDeadlineExceeded
		case <-wake:
			if t != nil {
				t.Stop()
			}
		}
	}
}

func (d *deadlineFakeDevice) Write(p []byte) (int, error) {
	d.wrote <- append([]byte(nil), p...)
	return len(p), nil
}

func (d *deadlineFakeDevice) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.deadline = t
	close(d.wake)
	d.wake = make(chan struct{})
	d.mu.Unlock()
	return nil
}

func TestRunDualTunServerHoldAndGoOn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dev := newDeadlineFakeDevice()
	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	cfg := probeCfg()
	cfg.Users = NewUsers()
	srvCh := make(chan *Server, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunDualTunServerWith(ctx, udpSock, tcpLn, dev, cfg, func(s *Server) {
			srvCh <- s
		})
	}()

	var wireSrv *Server
	select {
	case wireSrv = <-srvCh:
	case <-time.After(2 * time.Second):
		t.Fatal("begins hook was not called")
	}
	if wireSrv.hubExternal {
		t.Fatal("wireSrv.hubExternal = true, want false so Hold() pauses hub.run cleanly")
	}

	// Verify both UDP and TCP stream clients work before Hold().
	udpApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	udpCli := NewPacketClient(udpApp, []*net.UDPAddr{udpSock.LocalAddr().(*net.UDPAddr)}, cfg, 0)
	if err := udpCli.Start(ctx); err != nil {
		t.Fatalf("UDP client start: %v", err)
	}
	udpApp.in <- ipPacket("10.9.0.5", "1.1.1.1")
	select {
	case <-dev.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP client packet did not reach TUN")
	}

	tcpApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	tcpCli := NewStreamClient(tcpApp, StreamDialer(tcpLn.Addr().String(), nil), cfg)
	if err := tcpCli.Start(ctx); err != nil {
		t.Fatalf("TCP client start: %v", err)
	}
	tcpApp.in <- ipPacket("10.9.0.4", "1.1.1.1")
	select {
	case <-dev.wrote:
	case <-time.After(2 * time.Second):
		t.Fatal("TCP client packet did not reach TUN")
	}

	// Hold() must complete cleanly without hanging (stops hub.run + recvLoop) and
	// capture farewell letters for the active UDP peer (plus listening sockets on Linux).
	holdDone := make(chan struct{})
	var held *Held
	var socks []net.Conn
	go func() {
		held, socks = wireSrv.Hold()
		close(holdDone)
	}()
	select {
	case <-holdDone:
	case <-time.After(3 * time.Second):
		t.Fatal("wireSrv.Hold() timed out in dual server mode")
	}
	if held == nil || len(held.Peers) < 1 {
		t.Fatalf("Hold() returned held=%+v, want >=1 held UDP peer", held)
	}
	if runtime.GOOS == "linux" && (held.Listens < 1 || len(socks) < held.Listens) {
		t.Fatalf("Hold() on Linux returned Listens=%d len(socks)=%d, want >=1", held.Listens, len(socks))
	}

	cancel()
	close(dev.done)
	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("RunDualTunServerWith err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunDualTunServerWith did not exit after Hold()+cancel")
	}

	// Verify a fresh dual server can take up Held state via GoOn inside begins.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	dev2 := newDeadlineFakeDevice()
	udpSock2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock2.Close()
	tcpLn2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn2.Close()
	taken := make(chan struct{})
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- RunDualTunServerWith(ctx2, udpSock2, tcpLn2, dev2, cfg, func(s *Server) {
			s.GoOn(held, socks, func() { close(taken) })
		})
	}()
	select {
	case <-taken:
	case <-time.After(2 * time.Second):
		t.Fatal("second dual server did not invoke GoOn taken callback")
	}
	cancel2()
	close(dev2.done)
	select {
	case err := <-errCh2:
		if err != nil && err != context.Canceled {
			t.Fatalf("second RunDualTunServerWith err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second RunDualTunServerWith did not exit on cancel")
	}
}

func TestRunTripleTunServerIsolatesMeshAndFakeTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := mesh.Dir(t.TempDir())
	now := time.Now()
	if _, err := dir.Found("triple-node", mesh.Own|mesh.Serves, now); err != nil {
		t.Fatal(err)
	}
	m, err := dir.Open(now)
	if err != nil {
		t.Fatal(err)
	}

	dev := &fakeDevice{reads: make(chan []byte, 16), wrote: make(chan []byte, 16), done: make(chan struct{})}
	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	ftSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ftSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	cfg := probeCfg()
	cfg.Streams = true
	cfg.Users = NewUsers()
	rm := NewMesh(m, dir.Keep, cfg)
	cfg.Mesh = rm

	srvCh := make(chan *Server, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunTripleTunServerWith(ctx, udpSock, tcpLn, ftSock, dev, cfg, func(s *Server) {
			srvCh <- s
		})
	}()

	var udpSrv *Server
	select {
	case udpSrv = <-srvCh:
	case <-time.After(2 * time.Second):
		t.Fatal("begins hook not called")
	}
	if udpSrv.hub.node != rm {
		t.Fatalf("hub.node = %v, want %v (ftSrv must not overwrite hub.node with nil)", udpSrv.hub.node, rm)
	}
	if udpSrv.hubExternal {
		t.Fatal("udpSrv.hubExternal = true, want false")
	}

	// Verify ftSrv and strSrv do not carry Mesh, Carried, or FreePorts.
	cfg.Users.mu.Lock()
	servers := append([]peerServer(nil), cfg.Users.servers...)
	cfg.Users.mu.Unlock()
	if len(servers) != 3 {
		t.Fatalf("Users has %d servers, want 3 (UDP, stream, fake-TCP)", len(servers))
	}
	meshCount := 0
	for _, ps := range servers {
		c := ps.config()
		if c.Mesh != nil {
			meshCount++
		}
	}
	if meshCount != 1 {
		t.Fatalf("meshCount = %d across 3 servers, want exactly 1 (udpSrv only)", meshCount)
	}

	cancel()
	close(dev.done)
	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("RunTripleTunServerWith err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunTripleTunServerWith did not exit on cancel")
	}
}

func TestStreamServerAcceptsV313InPiecesHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := probeCfg()
	cfg.FEC.Enabled = true
	echo := startEcho(ctx, t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = NewStreamServer(ln, echo, cfg).Run(ctx) }()

	// 1. Standard StreamClient (uses newStreamInitiator, single-message Init + upgradeLink PQ).
	app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	cli := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), cfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("v313 StreamClient start failed: %v", err)
	}
	app.in <- []byte("v313-stream-single-init")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("v313-stream-single-init")) {
			t.Fatalf("got %q, want v313-stream-single-init", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StreamClient echo")
	}

	// 2. Direct piece-based v313 InPieces() initiator over streamconn also completes cleanly.
	raw, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	sc := streamconn.New(raw, maxDatagram)
	init, err := cfg.newInitiator(false)
	if err != nil {
		t.Fatal(err)
	}
	for range init.Pieces() {
		piece, err := init.Hello()
		if err != nil {
			t.Fatal(err)
		}
		if err := sc.WriteMsg(piece); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, maxDatagram)
	var sess *crypto.Session
	for sess == nil {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			t.Fatalf("read piece response: %v", err)
		}
		sess, err = init.Finish(buf[:n])
		if err != nil && err != crypto.ErrMore {
			t.Fatalf("Finish piece response: %v", err)
		}
	}
	if sess == nil {
		t.Fatal("expected completed session from InPieces stream handshake")
	}
}

func testSelfSignedStreamTLS(t *testing.T, cn string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsConf, err := streamconn.ServerTLSConfig(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return tlsConf
}

func dialLookTLSEcho(t *testing.T, addr string, psk []byte, serverName string, oneKey bool, payload []byte) {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	tc, sess, err := mimic.TLSClientHandshakeWith(raw, tmpl, psk, serverName, oneKey)
	if err != nil {
		t.Fatalf("TLSClientHandshakeWith(oneKey=%v): %v", oneKey, err)
	}
	l, err := newStreamLink(sess)
	if err != nil {
		t.Fatal(err)
	}
	sc := streamconn.New(tc, maxDatagram)
	wires, err := l.Encode(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if err := sc.WriteMsg(w); err != nil {
			t.Fatalf("WriteMsg: %v", err)
		}
	}
	if err := tc.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			t.Fatalf("ReadMsg (oneKey=%v): %v", oneKey, err)
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == link.EventData {
				if !bytes.Equal(ev.Data, payload) {
					t.Fatalf("echo mismatch (oneKey=%v): got %q, want %q", oneKey, ev.Data, payload)
				}
				return
			}
		}
	}
}

func TestStreamServerAutoDetectsLookTLSStandardTLSAndMasquerade(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	masqUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Auto-Masq", "ok")
		_, _ = io.WriteString(w, "https-masquerade-200")
	}))
	defer masqUpstream.Close()

	echo := startEcho(ctx, t)
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	refusedPSK := crypto.DerivePSK("refused peer key for look=tls auto-detect test")
	cfg := probeCfg()
	cfg.Users = NewUsers()
	cfg.Peers = []Peer{{Name: "revoked", PSK: refusedPSK, Refuse: "revoked test peer"}}
	cfg.StreamTLS = testSelfSignedStreamTLS(t, "www.fastly.com")
	cfg.TCPMasquerade = masqUpstream.URL
	srv := NewStreamServer(rawLn, echo, cfg)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(ctx)
	}()
	defer func() {
		cancel()
		_ = rawLn.Close()
		<-srvDone
	}()

	addr := rawLn.Addr().String()

	// (a) Chrome 159 look=tls with both oneKey=false (hello=browser) and oneKey=true.
	t.Run("LookTLS_TwoKeys", func(t *testing.T) {
		dialLookTLSEcho(t, addr, cfg.PSK, "www.fastly.com", false, []byte("look-tls-two-keys-ok"))
	})
	t.Run("LookTLS_OneKey", func(t *testing.T) {
		dialLookTLSEcho(t, addr, cfg.PSK, "www.fastly.com", true, []byte("look-tls-one-key-ok"))
	})

	// (b) Standard TCP/TLS (CapPQ) on the exact same listener.
	t.Run("StandardTCPTLS_CapPQ", func(t *testing.T) {
		cliCfg := probeCfg()
		cliCfg.PSK = cfg.PSK
		app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
		cli := NewStreamClient(app, StreamDialer(addr, streamconn.ClientTLSConfig("www.fastly.com", true)), cliCfg)
		if err := cli.Start(ctx); err != nil {
			t.Fatalf("standard TCP/TLS StreamClient start failed: %v", err)
		}
		want := []byte("standard-tcp-tls-cappq-ok")
		app.in <- want
		select {
		case got := <-app.out:
			if !bytes.Equal(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for standard TCP/TLS echo")
		}
	})

	// (c) Active HTTPS probe hits TCPMasquerade returning HTTP 200 on the exact same listener.
	t.Run("ActiveHTTPSProbe_Masquerade200", func(t *testing.T) {
		httpCli := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "www.fastly.com"},
			},
		}
		resp, err := httpCli.Get("https://" + addr + "/probe")
		if err != nil {
			t.Fatalf("HTTPS masquerade probe failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "https-masquerade-200" || resp.Header.Get("X-Auto-Masq") != "ok" {
			t.Fatalf("unexpected HTTPS masquerade response: status=%d hdr=%q body=%q",
				resp.StatusCode, resp.Header.Get("X-Auto-Masq"), string(body))
		}
	})

	// (d) Refused peer key via look=tls is logged & dropped (must NOT upgrade to TLS/masquerade).
	t.Run("RefusedKeyDropped", func(t *testing.T) {
		raw, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		tmpl, err := mimic.ChromeTLS()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := mimic.TLSClientHandshakeWith(raw, tmpl, refusedPSK, "www.fastly.com", false); err == nil {
			t.Fatal("refused peer key unexpectedly completed look=tls handshake")
		}
	})

	// (e) Hot-reloaded Users.Reload peer works immediately for look=tls, and removal tears down live sessions.
	t.Run("UsersReloadLookTLS", func(t *testing.T) {
		alicePSK := crypto.DerivePSK("alice hot-reloaded peer key for look=tls test")
		if _, err := cfg.Users.Reload([]Peer{
			{Name: "revoked", PSK: refusedPSK, Refuse: "revoked test peer"},
			{Name: "alice", PSK: alicePSK},
		}); err != nil {
			t.Fatalf("Users.Reload add alice: %v", err)
		}
		raw, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
		tmpl, err := mimic.ChromeTLS()
		if err != nil {
			t.Fatal(err)
		}
		tc, sess, err := mimic.TLSClientHandshakeWith(raw, tmpl, alicePSK, "www.fastly.com", false)
		if err != nil {
			t.Fatalf("hot-reloaded peer look=tls failed: %v", err)
		}
		l, err := newStreamLink(sess)
		if err != nil {
			t.Fatal(err)
		}
		sc := streamconn.New(tc, maxDatagram)
		wires, err := l.Encode([]byte("alice-hello"))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wires {
			if err := sc.WriteMsg(w); err != nil {
				t.Fatal(err)
			}
		}
		_ = tc.Flush()
		buf := make([]byte, maxDatagram)
		for {
			n, err := sc.ReadMsg(buf)
			if err != nil {
				t.Fatalf("read alice echo: %v", err)
			}
			evs, err := l.Decode(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, ev := range evs {
				if ev.Type == link.EventData && bytes.Equal(ev.Data, []byte("alice-hello")) {
					got = true
				}
			}
			if got {
				break
			}
		}
		// Remove alice; live look=tls connection must be closed promptly.
		res, err := cfg.Users.Reload([]Peer{{Name: "revoked", PSK: refusedPSK, Refuse: "revoked test peer"}})
		if err != nil {
			t.Fatalf("Users.Reload remove alice: %v", err)
		}
		if res.SessionsClosed < 1 {
			t.Fatalf("SessionsClosed = %d, want >= 1", res.SessionsClosed)
		}
		_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := sc.ReadMsg(buf); err == nil {
			t.Fatal("removed peer's look=tls connection stayed open after reload")
		}
	})

	// (f) Exhausted trialGate skips look=tls key trials while keeping HTTPS masquerade alive.
	t.Run("TrialGateExhaustedFallsBackCleanly", func(t *testing.T) {
		srv.keys.gate.mu.Lock()
		srv.keys.gate.credit[looking], srv.keys.gate.at = -time.Hour, time.Now()
		srv.keys.gate.mu.Unlock()
		defer func() {
			srv.keys.gate.mu.Lock()
			srv.keys.gate.credit[looking], srv.keys.gate.at = trialBurst, time.Now()
			srv.keys.gate.mu.Unlock()
		}()

		httpCli := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "www.fastly.com"},
			},
		}
		resp, err := httpCli.Get("https://" + addr + "/gated")
		if err != nil {
			t.Fatalf("HTTPS masquerade failed under exhausted gate: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "https-masquerade-200" {
			t.Fatalf("got status=%d body=%q", resp.StatusCode, string(body))
		}
	})
}

func TestStreamServerPureLookQUICSpliceUnchanged(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Mock real site that echoes back what a stranger sends with a prefix.
	siteLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer siteLn.Close()
	go func() {
		for {
			c, err := siteLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, len("HELLO-PROBE"))
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("SITE:"), buf...))
			}(c)
		}
	}()

	echo := startEcho(ctx, t)
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	cfg := probeCfg()
	cfg.Look = "quic"
	cfg.LookTarget = siteLn.Addr().String()
	srv := NewStreamServer(rawLn, echo, cfg)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(ctx)
	}()
	defer func() {
		cancel()
		_ = rawLn.Close()
		<-srvDone
	}()

	// 1. Valid look=tls client still connects.
	dialLookTLSEcho(t, rawLn.Addr().String(), cfg.PSK, "www.fastly.com", false, []byte("pure-look-quic-ok"))

	// 2. Non-tsubasa stranger is spliced verbatim to LookTarget.
	stranger, err := net.DialTimeout("tcp4", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	_ = stranger.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := stranger.Write([]byte("HELLO-PROBE")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	n, err := io.ReadFull(stranger, got[:len("SITE:HELLO-PROBE")])
	if err != nil {
		t.Fatalf("read spliced site reply: %v", err)
	}
	if string(got[:n]) != "SITE:HELLO-PROBE" {
		t.Fatalf("spliced reply = %q, want SITE:HELLO-PROBE", string(got[:n]))
	}
}

func TestRunDualTunServerStreamTLSHoldAndGoOn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dev := newDeadlineFakeDevice()
	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	cfg := probeCfg()
	cfg.Users = NewUsers()
	strCfg := cfg
	strCfg.StreamTLS = testSelfSignedStreamTLS(t, "www.fastly.com")
	strCfg.Look = ""

	srvCh := make(chan *Server, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunDualTunServerWith(ctx, udpSock, tcpLn, dev, cfg, func(s *Server) {
			srvCh <- s
		}, strCfg)
	}()

	var wireSrv *Server
	select {
	case wireSrv = <-srvCh:
	case <-time.After(2 * time.Second):
		t.Fatal("begins hook was not called")
	}

	// Active UDP client + standard TCP/TLS client + look=tls client all share the same TUN hub.
	udpApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	udpCli := NewPacketClient(udpApp, []*net.UDPAddr{udpSock.LocalAddr().(*net.UDPAddr)}, cfg, 0)
	if err := udpCli.Start(ctx); err != nil {
		t.Fatalf("UDP client start: %v", err)
	}
	udpApp.in <- ipPacket("10.9.0.11", "1.1.1.1")

	tlsApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	tlsCli := NewStreamClient(tlsApp, StreamDialer(tcpLn.Addr().String(), streamconn.ClientTLSConfig("www.fastly.com", true)), cfg)
	if err := tlsCli.Start(ctx); err != nil {
		t.Fatalf("TCP/TLS client start: %v", err)
	}
	tlsApp.in <- ipPacket("10.9.0.12", "1.1.1.1")

	lookCfg := cfg
	lookCfg.Look = "quic"
	lookCfg.LookName = "www.fastly.com"
	lookApp := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	lookCli := NewStreamClient(lookApp, StreamDialer(tcpLn.Addr().String(), nil), lookCfg)
	if err := lookCli.Start(ctx); err != nil {
		t.Fatalf("look=tls client start: %v", err)
	}
	lookApp.in <- ipPacket("10.9.0.13", "1.1.1.1")

	for i := 0; i < 3; i++ {
		select {
		case <-dev.wrote:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d/3 packets reached shared TUN device", i)
		}
	}

	// Hold() completes seamlessly on raw TCP StreamTLS dual server.
	holdDone := make(chan struct{})
	var held *Held
	var socks []net.Conn
	go func() {
		held, socks = wireSrv.Hold()
		close(holdDone)
	}()
	select {
	case <-holdDone:
	case <-time.After(3 * time.Second):
		t.Fatal("wireSrv.Hold() timed out with StreamTLS raw TCP listener")
	}
	if held == nil || len(held.Peers) < 1 {
		t.Fatalf("Hold() returned held=%+v, want >=1 held UDP peer", held)
	}

	cancel()
	close(dev.done)
	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("RunDualTunServerWith err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunDualTunServerWith did not exit after Hold()+cancel")
	}

	// GoOn() takes over cleanly on the replacement dual server with StreamTLS.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	dev2 := newDeadlineFakeDevice()
	udpSock2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock2.Close()
	tcpLn2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn2.Close()

	taken := make(chan struct{})
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- RunDualTunServerWith(ctx2, udpSock2, tcpLn2, dev2, cfg, func(s *Server) {
			s.GoOn(held, socks, func() { close(taken) })
		}, strCfg)
	}()
	select {
	case <-taken:
	case <-time.After(2 * time.Second):
		t.Fatal("replacement StreamTLS dual server did not invoke GoOn callback")
	}
	cancel2()
	close(dev2.done)
	select {
	case err := <-errCh2:
		if err != nil && err != context.Canceled {
			t.Fatalf("replacement RunDualTunServerWith err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("replacement RunDualTunServerWith did not exit on cancel")
	}
}
