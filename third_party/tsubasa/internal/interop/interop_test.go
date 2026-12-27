// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package interop

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

type chanPacketIO struct {
	in  chan []byte
	out chan []byte
}

func (c *chanPacketIO) ReadPacket() ([]byte, error) {
	p, ok := <-c.in
	if !ok {
		return nil, io.EOF
	}
	return p, nil
}

func (c *chanPacketIO) WritePacket(p []byte) error {
	c.out <- append([]byte(nil), p...)
	return nil
}

func (c *chanPacketIO) WakeRead() {}

func (c *chanPacketIO) Close() error { return nil }

// TestSingleStreamTLSListenerSimultaneousModes verifies the exact StreamTLS
// listener configuration emitted by interop.Main() as tls_port: one raw TCP
// port simultaneously serves (a) Chrome 159 look=tls (oneKey=true & false),
// (b) standard TCP/TLS with CapPQ, and (c) active HTTPS probes via TCPMasquerade.
func TestSingleStreamTLSListenerSimultaneousModes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := crypto.DerivePSK("yamabiko-interop-streamtls-secret")
	echoAddr, err := StartUDPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	masqBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Yamabiko-Masquerade", "1")
		_, _ = io.WriteString(w, MasqueradeBody)
	}))
	defer masqBackend.Close()

	tlsConf, err := SelfSignedTLS("www.fastly.com")
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	srvCfg := relay.Config{
		PSK:           psk,
		MaxWire:       1360,
		Policy:        sizing.Auto,
		Reorder:       true,
		Streams:       true,
		StreamTLS:     tlsConf,
		TCPMasquerade: masqBackend.URL,
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = relay.NewStreamServer(rawLn, echoAddr, srvCfg).Run(ctx)
	}()
	defer func() {
		cancel()
		_ = rawLn.Close()
		<-srvDone
	}()

	addr := rawLn.Addr().String()

	// (a) Chrome 159 look=tls with oneKey=false and oneKey=true.
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	for _, oneKey := range []bool{false, true} {
		raw, err := net.DialTimeout("tcp4", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial oneKey=%v: %v", oneKey, err)
		}
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		tc, sess, err := mimic.TLSClientHandshakeWith(raw, tmpl, psk, "www.fastly.com", oneKey)
		if err != nil {
			raw.Close()
			t.Fatalf("TLSClientHandshakeWith(oneKey=%v): %v", oneKey, err)
		}
		if !sess.Has(crypto.Cap312) || !sess.Has(crypto.CapTwoKeys) {
			raw.Close()
			t.Fatalf("oneKey=%v: missing expected v313 caps (Cap312=%v CapTwoKeys=%v)", oneKey, sess.Has(crypto.Cap312), sess.Has(crypto.CapTwoKeys))
		}
		l, err := link.New(sess, sizing.Window{}, sizing.MaxUDPPayload, sizing.Auto)
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		sc := streamconn.New(tc, 65535)
		want := []byte("interop-look-tls-payload")
		wires, err := l.Encode(want)
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		for _, w := range wires {
			if err := sc.WriteMsg(w); err != nil {
				raw.Close()
				t.Fatal(err)
			}
		}
		_ = tc.Flush()
		buf := make([]byte, 65535)
		matched := false
		for !matched {
			n, err := sc.ReadMsg(buf)
			if err != nil {
				raw.Close()
				t.Fatalf("read oneKey=%v: %v", oneKey, err)
			}
			evs, err := l.Decode(buf[:n])
			if err != nil {
				raw.Close()
				t.Fatal(err)
			}
			for _, ev := range evs {
				if ev.Type == link.EventData && bytes.Equal(ev.Data, want) {
					matched = true
				}
			}
		}
		raw.Close()
	}

	// (b) Standard TCP/TLS (CapPQ) on the same port.
	app := &chanPacketIO{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	cliCfg := relay.Config{
		PSK:     psk,
		MaxWire: 1360,
		Policy:  sizing.Auto,
		Reorder: true,
	}
	cli := relay.NewStreamClient(app, relay.StreamDialer(addr, streamconn.ClientTLSConfig("www.fastly.com", true)), cliCfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("standard TCP/TLS StreamClient start: %v", err)
	}
	wantTLS := []byte("interop-standard-tcp-tls-cappq")
	app.in <- wantTLS
	select {
	case got := <-app.out:
		if !bytes.Equal(got, wantTLS) {
			t.Fatalf("TCP/TLS echo mismatch: got %q, want %q", got, wantTLS)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for standard TCP/TLS echo")
	}
	close(app.in)

	// (c) Active HTTPS probe hits TCPMasquerade returning HTTP 200 on the same port.
	httpCli := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "www.fastly.com"},
		},
	}
	resp, err := httpCli.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("HTTPS masquerade probe: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != MasqueradeBody || resp.Header.Get("X-Yamabiko-Masquerade") != "1" {
		t.Fatalf("unexpected HTTPS masquerade: status=%d hdr=%q body=%q",
			resp.StatusCode, resp.Header.Get("X-Yamabiko-Masquerade"), string(body))
	}
}
