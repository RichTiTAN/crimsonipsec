package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestBindDialerPinsTheLocalAddress is the adapter-binding contract: the socket
// the library writes the server's datagrams through must originate from the
// pinned address, and must be unconnected (the library uses WriteTo/ReadFrom).
func TestBindDialerPinsTheLocalAddress(t *testing.T) {
	d, err := newBindDialer("127.0.0.1")
	if err != nil {
		t.Fatalf("newBindDialer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := d.DialPacket(ctx, "udp", "127.0.0.1:500")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	local, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("local addr = %T, want *net.UDPAddr", pc.LocalAddr())
	}
	if !local.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("local ip = %v, want the pinned 127.0.0.1", local.IP)
	}
	if local.Port == 0 {
		t.Fatalf("local port = 0, want an ephemeral port")
	}

	// Round-trip through the pinned socket exactly the way the transport does.
	echo := startUDPEcho(t)
	if _, err := pc.WriteTo([]byte("ping"), echo); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("echo = %q, want %q", buf[:n], "ping")
	}
}

func TestBindDialerEmptyMeansHostDefault(t *testing.T) {
	d, err := newBindDialer("   ")
	if err != nil {
		t.Fatalf("newBindDialer: %v", err)
	}
	if d != nil {
		t.Fatalf("dialer = %#v, want nil so the library keeps its own socket", d)
	}
}

func TestBindDialerRejectsUnusableValues(t *testing.T) {
	for _, value := range []string{"not-an-ip", "0.0.0.0", "::", "224.0.0.1"} {
		if _, err := newBindDialer(value); err == nil {
			t.Errorf("bind %q: expected an error", value)
		}
	}
}

// TestBindDialerIPv6PicksTheRightFamily guards the family choice: an IPv6 pin
// must not produce a socket the library then fails to write IPv4 through.
func TestBindDialerIPv6PicksTheRightFamily(t *testing.T) {
	d, err := newBindDialer("::1")
	if err != nil {
		t.Fatalf("newBindDialer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := d.DialPacket(ctx, "udp", "[::1]:500")
	if err != nil {
		t.Skipf("this host has no usable IPv6 loopback: %v", err)
	}
	defer func() { _ = pc.Close() }()
	local, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok || !local.IP.Equal(net.IPv6loopback) {
		t.Fatalf("local addr = %v, want [::1]", pc.LocalAddr())
	}
}
