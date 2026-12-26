package main

import (
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeWG struct {
	device    wgtypes.Device
	configs   []wgtypes.Config
	handshake bool
	stopAt    time.Time
}

func (f *fakeWG) Device(string) (*wgtypes.Device, error) {
	if !f.stopAt.IsZero() && !time.Now().Before(f.stopAt) {
		return nil, os.ErrNotExist
	}
	return &f.device, nil
}

func (f *fakeWG) ConfigureDevice(_ string, c wgtypes.Config) error {
	f.configs = append(f.configs, c)
	p := c.Peers[0]
	if c.ReplacePeers {
		f.device.PrivateKey = *c.PrivateKey
		f.device.Peers = []wgtypes.Peer{{PublicKey: p.PublicKey, PresharedKey: *p.PresharedKey}}
		if f.handshake {
			f.device.Peers[0].LastHandshakeTime = time.Now()
		}
	}
	f.device.Peers[0].AllowedIPs = p.AllowedIPs
	return nil
}

func testWatcher(f *fakeWG) *watcher {
	_, api, _ := net.ParseCIDR("10.64.0.1/32")
	_, all, _ := net.ParseCIDR("0.0.0.0/0")
	return &watcher{client: f, iface: "wg0", parent: wgtypes.Key{1}, api: *api,
		relay:    wgtypes.Peer{PublicKey: wgtypes.Key{2}, AllowedIPs: []net.IPNet{*all}, PersistentKeepaliveInterval: 25 * time.Second},
		register: func(_, _ wgtypes.Key) (*wgtypes.Key, error) { return &wgtypes.Key{3}, nil },
	}
}

func TestWatchRenewsStalePeer(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		f := &fakeWG{handshake: true, stopAt: start.Add(6 * time.Minute)}
		w := testWatcher(f)
		attempts := 0
		w.register = func(parent, child wgtypes.Key) (*wgtypes.Key, error) {
			attempts++
			if parent != w.parent.PublicKey() || child == parent {
				t.Fatal("unexpected registration identity")
			}
			if attempts == 2 {
				return nil, errors.New("relay unavailable")
			}
			return &wgtypes.Key{3}, nil
		}
		if err := w.run(); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if attempts != 3 || time.Since(start) != 6*time.Minute+5*time.Second {
			t.Fatalf("attempts=%d elapsed=%v", attempts, time.Since(start))
		}
		if len(f.configs) != 7 {
			t.Fatalf("got %d updates", len(f.configs))
		}
		for i, c := range f.configs {
			p := c.Peers[0]
			if i == 2 || i == 6 {
				if !p.UpdateOnly || !p.ReplaceAllowedIPs || p.AllowedIPs[0].String() != "0.0.0.0/0" {
					t.Fatalf("routes not restored at %d", i)
				}
				continue
			}
			if !c.ReplacePeers || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != w.api.String() {
				t.Fatalf("unrestricted peer at %d", i)
			}
			if (*c.PrivateKey == w.parent) != (*p.PresharedKey == (wgtypes.Key{})) {
				t.Fatalf("wrong key pairing at %d", i)
			}
		}
		if *f.configs[1].PrivateKey == *f.configs[5].PrivateKey {
			t.Fatal("ephemeral key reused")
		}
	})
}

func TestMissingHandshakeKeepsTrafficRestricted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeWG{}
		w := testWatcher(f)
		if err := w.renew(); err == nil {
			t.Fatal("accepted missing handshake")
		}
		if len(f.configs) != 2 || f.device.Peers[0].AllowedIPs[0].String() != w.api.String() {
			t.Fatal("traffic restored before handshake")
		}
	})
}
