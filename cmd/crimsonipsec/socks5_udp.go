// CrimsonX fork addition (MIT): SOCKS5 UDP ASSOCIATE (RFC 1928 §7).
//
// Why this exists: the upstream sidecar was CONNECT-only, so UDP payloads (QUIC,
// games, VoIP, plain DNS) had no path into the tunnel even though the IKEv2/ESP
// tunnel and its gVisor netstack carry UDP perfectly well. The tunnel exposes UDP
// through Client.DialContext(ctx, "udp", ip:port), so all that was missing was
// this SOCKS-side relay.
//
// Wire format (request, client → relay):
//
//	+-----+------+------+----------+-----------+----------+
//	| RSV | FRAG | ATYP | DST.ADDR | DST.PORT  |   DATA   |
//	+-----+------+------+----------+-----------+----------+
//	|  2  |  1   |  1   | variable |     2     | variable |
//
// Replies (relay → client) use the same header with the address that answered.
// FRAG is dropped: xray/sing-box never fragment, and reassembling part of a
// datagram would corrupt the payload.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxDatagram bounds one SOCKS5 UDP payload (the protocol maximum).
	maxDatagram = 64 * 1024
	// tunnelMTU is the inner MTU we expect; a larger datagram will be fragmented
	// or dropped by the ESP path, so it earns a one-time warning.
	tunnelMTU = 1400
	// udpRelayPoll is how often the relay wakes to check for shutdown/idle.
	udpRelayPoll = time.Second
)

// udpAssoc is one live UDP ASSOCIATE session: a host-side relay socket plus the
// per-destination tunnel sockets it feeds.
type udpAssoc struct {
	s    *socksServer
	pc   *net.UDPConn // host-side relay socket, bound to loopback
	ctx  context.Context
	stop context.CancelFunc

	client atomic.Pointer[net.UDPAddr] // learned from the first datagram

	mu      sync.Mutex
	targets map[string]*udpTarget
	warned  bool
}

// udpTarget is one destination reached through the tunnel. The netstack returns
// a *connected* datagram conn, so one destination == one tunnel socket.
type udpTarget struct {
	addr   string
	conn   net.Conn
	last   atomic.Int64 // unix nanos of the last activity in either direction
	closed atomic.Bool
}

// handleUDPAssociate serves a UDP ASSOCIATE request. The TCP control connection
// stays open for the lifetime of the association: closing it tears the relay
// down, exactly as RFC 1928 defines the lifetime.
func (s *socksServer) handleUDPAssociate(ctx context.Context, client net.Conn, req request) {
	// Bind the relay next to the control connection (loopback in practice) so a
	// client can reach it regardless of which interface it dialled in on.
	bindIP := net.IPv4(127, 0, 0, 1)
	if laddr, ok := client.LocalAddr().(*net.TCPAddr); ok && laddr.IP != nil {
		bindIP = laddr.IP
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP})
	if err != nil {
		s.log.Debug("udp associate: relay bind failed", "err", err)
		_ = writeReply(client, repHostUnreach)
		return
	}
	assocCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	a := &udpAssoc{s: s, pc: pc, ctx: assocCtx, stop: cancel, targets: make(map[string]*udpTarget)}
	defer a.close()

	// RFC 1928 lets the client name the address it will send from; nearly every
	// client sends 0.0.0.0:0 and expects the relay to learn it. Pre-seed only a
	// concrete address so a sloppy "0.0.0.0" never becomes an accepted sender.
	if req.port != 0 && req.host != "" {
		if ip := net.ParseIP(req.host); ip != nil && !ip.IsUnspecified() {
			a.client.Store(&net.UDPAddr{IP: ip, Port: req.port})
		}
	}

	if err := writeReplyAddr(client, repSuccess, pc.LocalAddr()); err != nil {
		return
	}
	s.log.Debug("udp associate established", "relay", pc.LocalAddr().String())

	// The control connection carries no more data; EOF (or any read error) ends
	// the association.
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := client.Read(buf); err != nil {
				cancel()
				return
			}
		}
	}()

	a.run()
}

// run is the relay loop: one datagram in, one tunnel write out.
func (a *udpAssoc) run() {
	buf := make([]byte, maxDatagram)
	for {
		if a.ctx.Err() != nil {
			return
		}
		_ = a.pc.SetReadDeadline(time.Now().Add(udpRelayPoll))
		n, src, err := a.pc.ReadFromUDP(buf)
		if err != nil {
			if a.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				a.reapIdle()
				continue
			}
			return
		}
		if n == 0 {
			continue
		}
		// Pin the client after the first datagram: an off-path sender must not be
		// able to inject UDP into the tunnel or read its replies.
		if known := a.client.Load(); known == nil {
			a.client.Store(src)
		} else if !known.IP.Equal(src.IP) || known.Port != src.Port {
			a.s.log.Debug("udp associate: datagram from a foreign source dropped", "src", src.String())
			continue
		}

		dst, payload, err := parseUDPRequest(buf[:n])
		if err != nil {
			a.s.log.Debug("udp associate: bad datagram", "err", err, "from", src.String())
			continue
		}
		if dst == "" {
			continue // FRAG != 0: dropped by design
		}
		if len(payload) > tunnelMTU {
			a.warnOnce(len(payload))
		}
		target, err := a.target(dst)
		if err != nil {
			a.s.log.Debug("udp associate: dial failed", "target", dst, "err", err)
			continue
		}
		target.last.Store(time.Now().UnixNano())
		if _, err := target.conn.Write(payload); err != nil {
			a.s.log.Debug("udp associate: write failed", "target", dst, "err", err)
			a.drop(dst)
		}
	}
}

// warnOnce reports an oversized datagram exactly once per association.
func (a *udpAssoc) warnOnce(size int) {
	a.mu.Lock()
	warned := a.warned
	a.warned = true
	a.mu.Unlock()
	if !warned {
		a.s.log.Warn("udp associate: datagram larger than the tunnel MTU; expect fragmentation or drops",
			"size", size, "mtu", tunnelMTU)
	}
}

// target returns the tunnel socket for dst, dialing (and resolving) it on first
// use. The tunnel dialer only accepts literal addresses, so a domain from the
// SOCKS header is resolved through the tunnel's own resolver first — no DNS ever
// escapes outside the VPN.
func (a *udpAssoc) target(dst string) (*udpTarget, error) {
	host, portStr, err := net.SplitHostPort(dst)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil {
		rctx, rcancel := context.WithTimeout(a.ctx, handshakeTimeout)
		resolved, rerr := a.s.resolveHost(rctx, host)
		rcancel()
		if rerr != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, rerr)
		}
		dst = net.JoinHostPort(resolved, portStr)
	}

	a.mu.Lock()
	if t, ok := a.targets[dst]; ok {
		a.mu.Unlock()
		return t, nil
	}
	a.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(a.ctx, handshakeTimeout)
	conn, err := a.s.dial(dialCtx, "udp", dst)
	cancel()
	if err != nil {
		return nil, err
	}
	t := &udpTarget{addr: dst, conn: conn}
	t.last.Store(time.Now().UnixNano())

	a.mu.Lock()
	if existing, ok := a.targets[dst]; ok {
		// Lost a race with another datagram to the same destination.
		a.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	a.targets[dst] = t
	a.mu.Unlock()

	go a.replies(t)
	return t, nil
}

// replies pumps datagrams from one tunnel socket back to the client.
func (a *udpAssoc) replies(t *udpTarget) {
	buf := make([]byte, maxDatagram)
	for {
		n, err := t.conn.Read(buf)
		if err != nil {
			a.drop(t.addr)
			return
		}
		if n == 0 {
			continue
		}
		client := a.client.Load()
		if client == nil {
			continue
		}
		t.last.Store(time.Now().UnixNano())
		pkt, err := buildUDPReply(t.addr, buf[:n])
		if err != nil {
			continue
		}
		if _, err := a.pc.WriteToUDP(pkt, client); err != nil {
			return
		}
	}
}

// reapIdle closes destinations that have been quiet for longer than the idle
// window, so a long-lived association does not accumulate tunnel sockets.
func (a *udpAssoc) reapIdle() {
	if a.s.idle <= 0 {
		return
	}
	cutoff := time.Now().Add(-a.s.idle).UnixNano()
	var stale []string
	a.mu.Lock()
	for dst, t := range a.targets {
		if t.last.Load() < cutoff {
			stale = append(stale, dst)
		}
	}
	a.mu.Unlock()
	for _, dst := range stale {
		a.drop(dst)
	}
}

// drop closes and forgets one destination.
func (a *udpAssoc) drop(dst string) {
	a.mu.Lock()
	t, ok := a.targets[dst]
	if ok {
		delete(a.targets, dst)
	}
	a.mu.Unlock()
	if !ok {
		return
	}
	if t.closed.CompareAndSwap(false, true) {
		_ = t.conn.Close()
	}
}

// close tears down the whole association.
func (a *udpAssoc) close() {
	a.stop()
	_ = a.pc.Close()
	a.mu.Lock()
	targets := make([]*udpTarget, 0, len(a.targets))
	for dst, t := range a.targets {
		targets = append(targets, t)
		delete(a.targets, dst)
	}
	a.mu.Unlock()
	for _, t := range targets {
		if t.closed.CompareAndSwap(false, true) {
			_ = t.conn.Close()
		}
	}
}

// parseUDPRequest validates the SOCKS5 UDP header and returns the destination
// and payload. A domain destination comes back as "domain:port"; target()
// resolves it through the tunnel. A FRAG field of non-zero returns an empty
// destination with no error: the caller drops the datagram silently.
func parseUDPRequest(pkt []byte) (dst string, payload []byte, err error) {
	if len(pkt) < 4 {
		return "", nil, fmt.Errorf("short datagram (%d bytes)", len(pkt))
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return "", nil, fmt.Errorf("bad reserved field %02x%02x", pkt[0], pkt[1])
	}
	if pkt[2] != 0x00 {
		return "", nil, nil // FRAG: unsupported, dropped
	}
	var host string
	off := 4
	switch pkt[3] {
	case atypIPv4:
		if len(pkt) < off+4+2 {
			return "", nil, errors.New("short IPv4 datagram")
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case atypIPv6:
		if len(pkt) < off+16+2 {
			return "", nil, errors.New("short IPv6 datagram")
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	case atypDomain:
		if len(pkt) < off+1 {
			return "", nil, errors.New("short domain datagram")
		}
		length := int(pkt[off])
		off++
		if len(pkt) < off+length+2 {
			return "", nil, errors.New("short domain datagram")
		}
		host = string(pkt[off : off+length])
		off += length
	default:
		return "", nil, fmt.Errorf("unsupported address type %d", pkt[3])
	}
	port := int(binary.BigEndian.Uint16(pkt[off : off+2]))
	off += 2
	if port == 0 || host == "" {
		return "", nil, errors.New("no destination")
	}
	if isUnroutableTarget(host) {
		return "", nil, fmt.Errorf("unroutable target %s", host)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), pkt[off:], nil
}

// buildUDPReply wraps a payload with the SOCKS5 UDP header for src.
func buildUDPReply(src string, payload []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(src)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("non-literal reply source %q", src)
	}
	out := make([]byte, 0, len(payload)+22)
	out = append(out, 0x00, 0x00, 0x00)
	if ip4 := ip.To4(); ip4 != nil {
		out = append(out, atypIPv4)
		out = append(out, ip4...)
	} else {
		out = append(out, atypIPv6)
		out = append(out, ip.To16()...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(port))
	return append(out, payload...), nil
}
