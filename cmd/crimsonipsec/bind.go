package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	ipsec "github.com/n0madic/go-ipsec"
)

// bindDialer opens the outer IKE/ESP UDP socket from a pinned local address.
//
// The library hands the PacketConn to its transport layer, which writes with
// WriteTo(remote) and reads with ReadFrom — so this must return an *unconnected*
// socket bound to the requested source address, exactly like the library's own
// net.ListenUDP(network, nil) default but with a non-nil LocalAddr.
//
// This is what makes CrimsonX's per-config adapter binding work for IKEv2: the
// server (and NAT-D) sees the adapter's address instead of whatever the routing
// table picks, and each tunnel keeps its own source address.
type bindDialer struct {
	ip netip.Addr
}

var _ ipsec.PacketDialer = bindDialer{}

// newBindDialer returns nil for an empty bind so the library keeps its default
// host-stack socket (-), and a dialer bound to bind otherwise.
func newBindDialer(bind string) (ipsec.PacketDialer, error) {
	bind = strings.TrimSpace(bind)
	if bind == "" {
		return nil, nil
	}
	addr, err := netip.ParseAddr(bind)
	if err != nil {
		return nil, fmt.Errorf("bind %q: %w", bind, err)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return nil, fmt.Errorf("bind %q: not a usable local address", bind)
	}
	return bindDialer{ip: addr}, nil
}

// DialPacket binds a UDP socket to the pinned source address. The family has to
// match the pinned address, not the server: WriteTo then fails loudly (rather
// than silently escaping via another family) when the server is unreachable
// from that address.
func (d bindDialer) DialPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	family := "udp4"
	if d.ip.Is6() {
		family = "udp6"
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, family, netip.AddrPortFrom(d.ip, 0).String())
	if err != nil {
		return nil, fmt.Errorf("bind %s for %q: %w", d.ip, addr, err)
	}
	return pc, nil
}
