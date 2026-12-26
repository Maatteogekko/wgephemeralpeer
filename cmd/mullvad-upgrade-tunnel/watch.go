package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"

	ep "github.com/mullvad/wgephemeralpeer"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type wireguard interface {
	Device(string) (*wgtypes.Device, error)
	ConfigureDevice(string, wgtypes.Config) error
}

type watcher struct {
	client   wireguard
	iface    string
	parent   wgtypes.Key
	relay    wgtypes.Peer
	api      net.IPNet
	register func(wgtypes.Key, wgtypes.Key) (*wgtypes.Key, error)
}

func watch(iface string, addr netip.Addr, opts []ep.Option) error {
	if runtime.GOOS != "linux" {
		return errors.New("watch requires Linux WireGuard")
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	device, err := client.Device(iface)
	if err != nil {
		return err
	}
	if len(device.Peers) != 1 {
		return ep.ErrInvalidNumberOfPeers
	}
	peer := device.Peers[0]
	if peer.PresharedKey != (wgtypes.Key{}) {
		return ep.ErrPeerAlreadyUpgraded
	}
	if device.PrivateKey == (wgtypes.Key{}) || peer.Endpoint == nil || peer.PersistentKeepaliveInterval <= 0 || peer.PersistentKeepaliveInterval > time.Minute {
		return errors.New("watch requires a private key, relay endpoint and persistent keepalive of 1–60 seconds")
	}
	addr = addr.Unmap()
	api := net.IPNet{IP: net.IP(addr.AsSlice()), Mask: net.CIDRMask(addr.BitLen(), addr.BitLen())}
	allowed := false
	for _, network := range peer.AllowedIPs {
		if network.Contains(api.IP) {
			allowed = true
			break
		}
	}
	if !allowed {
		return errors.New("API address outside peer AllowedIPs")
	}

	w := watcher{
		client: client,
		iface:  iface,
		parent: device.PrivateKey,
		relay:  peer,
		api:    api,
		register: func(parent, child wgtypes.Key) (*wgtypes.Key, error) {
			return ep.Register(&parent, &child, opts...)
		},
	}
	return w.run()
}

func (w *watcher) run() error {
	ready := false
	for {
		delay := 5 * time.Second
		for {
			err := w.renew()
			if err == nil {
				break
			}
			if errors.Is(err, os.ErrNotExist) {
				return err
			}
			log.Printf("%s: renewal failed: %v, retrying in %s", w.iface, err, delay)
			time.Sleep(delay)
			delay = min(delay*2, time.Minute)
		}
		log.Printf("%s: verified ephemeral handshake", w.iface)
		if !ready {
			if err := notifyReady(); err != nil {
				return err
			}
			ready = true
		}
		for {
			time.Sleep(time.Minute)
			d, err := w.client.Device(w.iface)
			if err != nil {
				return err
			}
			if len(d.Peers) != 1 || d.Peers[0].PublicKey != w.relay.PublicKey || d.Peers[0].PresharedKey == (wgtypes.Key{}) {
				return errors.New("watched peer was reconfigured")
			}
			if stale(d.Peers[0], time.Now()) {
				log.Printf("%s: stale handshake, renewing ephemeral peer", w.iface)
				break
			}
		}
	}
}

func stale(peer wgtypes.Peer, now time.Time) bool {
	return peer.LastHandshakeTime.IsZero() || now.Sub(peer.LastHandshakeTime) >= 5*time.Minute
}

// Recreate the peer so a previous handshake cannot count as confirmation.
// Keep the interface and its routes in place, limiting traffic to the API host.
func (w *watcher) restricted(key, psk wgtypes.Key) error {
	return w.client.ConfigureDevice(w.iface, wgtypes.Config{
		PrivateKey:   &key,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   w.relay.PublicKey,
			Endpoint:                    w.relay.Endpoint,
			PresharedKey:                &psk,
			PersistentKeepaliveInterval: &w.relay.PersistentKeepaliveInterval,
			AllowedIPs:                  []net.IPNet{w.api},
		}},
	})
}

func (w *watcher) renew() error {
	if err := w.restricted(w.parent, wgtypes.Key{}); err != nil {
		return err
	}
	child, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	psk, err := w.register(w.parent.PublicKey(), child.PublicKey())
	if err != nil {
		return err
	}
	if psk == nil || *psk == (wgtypes.Key{}) {
		return ep.ErrMissingPostQuantumResponse
	}
	if err := w.restricted(child, *psk); err != nil {
		return err
	}

	// Enabling persistent keepalive on a new peer initiates a handshake.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		d, err := w.client.Device(w.iface)
		if err != nil {
			return err
		}
		if d.PrivateKey != child || len(d.Peers) != 1 || d.Peers[0].PublicKey != w.relay.PublicKey || d.Peers[0].PresharedKey != *psk {
			return errors.New("ephemeral configuration changed during renewal")
		}
		if !stale(d.Peers[0], time.Now()) {
			return w.client.ConfigureDevice(w.iface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         w.relay.PublicKey,
				UpdateOnly:        true,
				ReplaceAllowedIPs: true,
				AllowedIPs:        w.relay.AllowedIPs,
			}}})
		}
		time.Sleep(time.Second)
	}
	return errors.New("ephemeral handshake timed out")
}

func notifyReady() error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("open systemd notification socket: %w", err)
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}
