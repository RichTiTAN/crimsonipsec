package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// startSocks runs a server on an ephemeral loopback port and returns its address.
func startSocks(t *testing.T, dial dialFunc) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := &socksServer{
		dial:     dial,
		resolver: net.DefaultResolver,
		idle:     2 * time.Second,
		maxConns: 16,
		log:      slog.New(slog.DiscardHandler),
	}
	ready := make(chan net.Addr, 1)
	srv.onReady = func(a net.Addr) {
		select {
		case ready <- a:
		default:
		}
	}
	go func() { _ = srv.serve(ctx, "127.0.0.1:0") }()
	select {
	case a := <-ready:
		return a.String()
	case <-time.After(5 * time.Second):
		t.Fatal("the SOCKS server did not start")
		return ""
	}
}

// hostDialer is the production dial shape with the tunnel swapped for the host
// stack: the netstack returns a connected datagram conn for "udp", and so does
// net.Dial, so the SOCKS layer under test is byte-for-byte the shipped one.
func hostDialer(_ context.Context, network, addr string) (net.Conn, error) {
	return net.Dial(network, addr)
}

// startUDPEcho runs a loopback UDP echo server and returns its address.
func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], src)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// startTCPEcho runs a loopback TCP echo server and returns its address.
func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// socksClient drives the client half of the protocol by hand, so the test checks
// the wire format rather than reusing the server's own helpers.
type socksClient struct {
	tcp   net.Conn
	relay *net.UDPAddr
}

func newSocksClient(t *testing.T, socksAddr string) *socksClient {
	t.Helper()
	tcp, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := tcp.Write([]byte{socksVersion, 1, methodNoAuth}); err != nil {
		t.Fatalf("method write: %v", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(tcp, method); err != nil {
		t.Fatalf("method read: %v", err)
	}
	if method[0] != socksVersion || method[1] != methodNoAuth {
		t.Fatalf("method reply = %v, want [5 0]", method)
	}
	return &socksClient{tcp: tcp}
}

// associate sends UDP ASSOCIATE and returns the relay endpoint from BND.
func (c *socksClient) associate(t *testing.T, host string, port int) *net.UDPAddr {
	t.Helper()
	req := []byte{socksVersion, cmdUDPAssociate, 0x00}
	req = appendSocksAddr(req, host, port)
	if _, err := c.tcp.Write(req); err != nil {
		t.Fatalf("associate write: %v", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c.tcp, hdr); err != nil {
		t.Fatalf("associate read: %v", err)
	}
	if hdr[1] != repSuccess {
		t.Fatalf("associate reply code = %d, want 0", hdr[1])
	}
	c.relay = readSocksAddr(t, c.tcp, hdr[3])
	return c.relay
}

func (c *socksClient) udpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, c.relay)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// appendSocksAddr appends an ATYP+address+port triple, picking the ATYP the way
// a client would: IPv4/IPv6 literal → that family, otherwise a domain.
func appendSocksAddr(dst []byte, host string, port int) []byte {
	ip := net.ParseIP(host)
	switch {
	case ip == nil:
		dst = append(dst, atypDomain, byte(len(host)))
		dst = append(dst, host...)
	case ip.To4() != nil:
		dst = append(dst, atypIPv4)
		dst = append(dst, ip.To4()...)
	default:
		dst = append(dst, atypIPv6)
		dst = append(dst, ip.To16()...)
	}
	return append(dst, byte(port>>8), byte(port))
}

// readSocksAddr reads an ATYP+address+port triple from a stream (the TCP reply of
// UDP ASSOCIATE) and returns it as a UDPAddr.
func readSocksAddr(t *testing.T, r io.Reader, atyp byte) *net.UDPAddr {
	t.Helper()
	switch atyp {
	case atypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			t.Fatalf("read ipv4: %v", err)
		}
		return &net.UDPAddr{IP: net.IP(b), Port: readPort(t, r)}
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			t.Fatalf("read ipv6: %v", err)
		}
		return &net.UDPAddr{IP: net.IP(b), Port: readPort(t, r)}
	default:
		t.Fatalf("unexpected ATYP %d in reply", atyp)
		return nil
	}
}

func readPort(t *testing.T, r io.Reader) int {
	t.Helper()
	b := make([]byte, 2)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("read port: %v", err)
	}
	return int(b[0])<<8 | int(b[1])
}

// readSocksAddrAt parses an ATYP+address+port triple from a datagram at off and
// returns the parsed address plus the offset just past it.
func readSocksAddrAt(t *testing.T, pkt []byte, off int, atyp byte) (*net.UDPAddr, int) {
	t.Helper()
	var ip net.IP
	switch atyp {
	case atypIPv4:
		if len(pkt) < off+4+2 {
			t.Fatalf("short IPv4 datagram (%d bytes)", len(pkt))
		}
		ip = net.IP(pkt[off : off+4])
		off += 4
	case atypIPv6:
		if len(pkt) < off+16+2 {
			t.Fatalf("short IPv6 datagram (%d bytes)", len(pkt))
		}
		ip = net.IP(pkt[off : off+16])
		off += 16
	case atypDomain:
		if len(pkt) < off+1 {
			t.Fatalf("short domain datagram")
		}
		n := int(pkt[off])
		off++
		if len(pkt) < off+n+2 {
			t.Fatalf("short domain datagram")
		}
		resolved := net.ParseIP(string(pkt[off : off+n]))
		if resolved == nil {
			t.Fatalf("reply carried a non-literal source %q", string(pkt[off:off+n]))
		}
		ip = resolved
		off += n
	default:
		t.Fatalf("unsupported ATYP %d", atyp)
	}
	port := int(pkt[off])<<8 | int(pkt[off+1])
	return &net.UDPAddr{IP: ip, Port: port}, off + 2
}

// buildDatagram mirrors the RFC 1928 UDP header a client sends.
func buildDatagram(dst *net.UDPAddr, frag byte, payload []byte) []byte {
	out := []byte{0x00, 0x00, frag}
	out = appendSocksAddr(out, dst.IP.String(), dst.Port)
	return append(out, payload...)
}

// parseReply splits a reply datagram into its source and payload.
func parseReply(t *testing.T, pkt []byte) (*net.UDPAddr, []byte) {
	t.Helper()
	if len(pkt) < 4 {
		t.Fatalf("short reply (%d bytes)", len(pkt))
	}
	if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		t.Fatalf("bad reply reserved/frag bytes %v", pkt[:3])
	}
	src, off := readSocksAddrAt(t, pkt, 4, pkt[3])
	return src, pkt[off:]
}

// TestUDPAssociateRoundTrip is the gate: a datagram goes out through the SOCKS
// relay, reaches the destination, and comes back with a correct header.
func TestUDPAssociateRoundTrip(t *testing.T) {
	echo := startUDPEcho(t)
	socksAddr := startSocks(t, hostDialer)
	client := newSocksClient(t, socksAddr)
	relay := client.associate(t, "0.0.0.0", 0)
	if relay == nil || relay.Port == 0 {
		t.Fatalf("relay address = %v, want a bound port", relay)
	}

	udp := client.udpSocket(t)
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("hello over the tunnel")
	if _, err := udp.Write(buildDatagram(echo, 0, payload)); err != nil {
		t.Fatalf("write datagram: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	src, got := parseReply(t, buf[:n])
	if string(got) != string(payload) {
		t.Fatalf("payload = %q, want %q", got, payload)
	}
	if src.Port != echo.Port || !src.IP.Equal(echo.IP) {
		t.Fatalf("reply source = %v, want %v", src, echo)
	}
}

// TestUDPAssociateResolvesDomainsInTheTunnel covers the ATYP=domain path: the
// relay must resolve the name itself, because the netstack dialer only accepts
// literal addresses.
func TestUDPAssociateResolvesDomainsInTheTunnel(t *testing.T) {
	echo := startUDPEcho(t)
	socksAddr := startSocks(t, hostDialer)
	client := newSocksClient(t, socksAddr)
	client.associate(t, "0.0.0.0", 0)
	udp := client.udpSocket(t)
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))

	// "localhost" resolves offline, so this exercises resolution without network.
	pkt := []byte{0x00, 0x00, 0x00, atypDomain, byte(len("localhost"))}
	pkt = append(pkt, "localhost"...)
	pkt = append(pkt, byte(echo.Port>>8), byte(echo.Port))
	pkt = append(pkt, 'p', 'i', 'n', 'g')
	if _, err := udp.Write(pkt); err != nil {
		t.Fatalf("write datagram: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if _, got := parseReply(t, buf[:n]); string(got) != "ping" {
		t.Fatalf("payload = %q, want %q", got, "ping")
	}
}

// TestUDPAssociateDropsFragments: FRAG != 0 is unsupported by design and must be
// dropped rather than mis-delivered.
func TestUDPAssociateDropsFragments(t *testing.T) {
	echo := startUDPEcho(t)
	socksAddr := startSocks(t, hostDialer)
	client := newSocksClient(t, socksAddr)
	client.associate(t, "0.0.0.0", 0)
	udp := client.udpSocket(t)
	_ = udp.SetDeadline(time.Now().Add(600 * time.Millisecond))

	if _, err := udp.Write(buildDatagram(echo, 0x80, []byte("fragment"))); err != nil {
		t.Fatalf("write datagram: %v", err)
	}
	buf := make([]byte, 4096)
	if n, err := udp.Read(buf); err == nil {
		t.Fatalf("a fragmented datagram was answered (%d bytes)", n)
	}
}

// TestUDPAssociateRejectsForeignSources: only the client that established the
// association may push datagrams through it.
func TestUDPAssociateRejectsForeignSources(t *testing.T) {
	echo := startUDPEcho(t)
	socksAddr := startSocks(t, hostDialer)
	client := newSocksClient(t, socksAddr)
	relay := client.associate(t, "0.0.0.0", 0)

	first := client.udpSocket(t)
	_ = first.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := first.Write(buildDatagram(echo, 0, []byte("own"))); err != nil {
		t.Fatalf("write datagram: %v", err)
	}
	buf := make([]byte, 4096)
	if _, err := first.Read(buf); err != nil {
		t.Fatalf("read own reply: %v", err)
	}

	intruder, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer func() { _ = intruder.Close() }()
	_ = intruder.SetDeadline(time.Now().Add(600 * time.Millisecond))
	if _, err := intruder.Write(buildDatagram(echo, 0, []byte("intruder"))); err != nil {
		t.Fatalf("intruder write: %v", err)
	}
	if n, err := intruder.Read(buf); err == nil {
		t.Fatalf("a foreign source got a reply (%d bytes)", n)
	}
}

// TestUDPAssociateEndsWithControlConnection: closing the TCP control connection
// must tear the association down, as RFC 1928 defines the lifetime.
func TestUDPAssociateEndsWithControlConnection(t *testing.T) {
	echo := startUDPEcho(t)
	socksAddr := startSocks(t, hostDialer)
	client := newSocksClient(t, socksAddr)
	client.associate(t, "0.0.0.0", 0)
	udp := client.udpSocket(t)
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := udp.Write(buildDatagram(echo, 0, []byte("x"))); err != nil {
		t.Fatalf("write datagram: %v", err)
	}
	buf := make([]byte, 4096)
	if _, err := udp.Read(buf); err != nil {
		t.Fatalf("read reply: %v", err)
	}

	_ = client.tcp.Close()
	// Give the relay a moment to observe EOF, then expect silence.
	time.Sleep(300 * time.Millisecond)
	_ = udp.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := udp.Write(buildDatagram(echo, 0, []byte("after"))); err != nil {
		t.Fatalf("write after close: %v", err)
	}
	if n, err := udp.Read(buf); err == nil {
		t.Fatalf("the relay answered after the control connection closed (%d bytes)", n)
	}
}

// TestConnectStillWorks guards the CONNECT path that was refactored out of the
// upstream single-command handler.
func TestConnectStillWorks(t *testing.T) {
	echoAddr := startTCPEcho(t)
	socksAddr := startSocks(t, hostDialer)
	tcp, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer func() { _ = tcp.Close() }()
	_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := tcp.Write([]byte{socksVersion, 1, methodNoAuth}); err != nil {
		t.Fatalf("method write: %v", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(tcp, method); err != nil {
		t.Fatalf("method read: %v", err)
	}
	host, portStr, _ := net.SplitHostPort(echoAddr)
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	req := []byte{socksVersion, cmdConnect, 0x00}
	req = appendSocksAddr(req, host, port)
	if _, err := tcp.Write(req); err != nil {
		t.Fatalf("connect write: %v", err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(tcp, reply); err != nil {
		t.Fatalf("connect reply: %v", err)
	}
	if reply[1] != repSuccess {
		t.Fatalf("connect reply code = %d, want 0", reply[1])
	}
	if _, err := tcp.Write([]byte("hello")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(tcp, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("echo = %q, want %q", got, "hello")
	}
}
