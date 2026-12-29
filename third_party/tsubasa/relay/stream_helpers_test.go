// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func probeCfg() Config {
	return Config{
		PSK:     crypto.DerivePSK("node-probe test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
}

type chanApp struct {
	in  chan []byte
	out chan []byte

	once sync.Once
	wake chan struct{}
}

func (a *chanApp) woken() chan struct{} {
	a.once.Do(func() { a.wake = make(chan struct{}, 1) })
	return a.wake
}

func (a *chanApp) ReadPacket() ([]byte, error) {
	select {
	case p := <-a.in:
		return p, nil
	case <-a.woken():
		return nil, errUpTimeout
	case <-time.After(500 * time.Millisecond):
		return nil, errUpTimeout
	}
}

func (a *chanApp) WakeRead() {
	select {
	case a.woken() <- struct{}{}:
	default:
	}
}

func (a *chanApp) WritePacket(p []byte) error {
	a.out <- append([]byte(nil), p...)
	return nil
}

func (a *chanApp) Close() error { return nil }

type fakeDevice struct {
	reads chan []byte
	wrote chan []byte
	done  chan struct{}
}

func (d *fakeDevice) Read(p []byte) (int, error) {
	select {
	case pkt := <-d.reads:
		return copy(p, pkt), nil
	case <-d.done:
		return 0, net.ErrClosed
	}
}

func (d *fakeDevice) Write(p []byte) (int, error) {
	d.wrote <- append([]byte(nil), p...)
	return len(p), nil
}

func (d *fakeDevice) SetReadDeadline(time.Time) error { return nil }

func (d *fakeDevice) More(p []byte) (int, bool) {
	select {
	case pkt := <-d.reads:
		return copy(p, pkt), true
	default:
		return 0, false
	}
}

func ipPacket(src, dst string) []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	p[3] = byte(len(p))
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	return p
}
