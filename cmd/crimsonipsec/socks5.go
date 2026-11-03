// CrimsonX fork addition (MIT): the SOCKS5 server, derived from
// cmd/ipsec2socks/socks5.go with UDP ASSOCIATE support added.
//
// The upstream sidecar implemented CONNECT only, which meant UDP payloads (QUIC,
// games, VoIP, plain DNS) had no path into the tunnel. CrimsonX needs UDP to be
// first-class, so this server speaks CONNECT (0x01) and UDP ASSOCIATE (0x03),
// and replies "command not supported" to BIND (0x02), which a local proxy can
// never usefully implement.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// handshakeTimeout bounds the SOCKS5 method/auth/request negotiation so a client
// that connects and stalls mid-handshake cannot pin a goroutine indefinitely.
const handshakeTimeout = 30 * time.Second

// SOCKS5 constants (RFC 1928 / RFC 1929).
const (
	socksVersion = 0x05
	authVersion  = 0x01

	methodNoAuth   = 0x00
	methodUserPass = 0x02
	methodNoneOK   = 0xFF

	cmdConnect      = 0x01
	cmdBind         = 0x02
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess           = 0x00
	repHostUnreach       = 0x04
	repConnRefused       = 0x05
	repCommandNotSupport = 0x07
	repAddrNotSupport    = 0x08
)

// dialFunc dials through the tunnel. network is "tcp" or "udp" and addr is a
// literal IP:port; the UDP path returns a connected datagram conn (one Write is
// one datagram), which is what the tunnel netstack hands back.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type socksServer struct {
	dial     dialFunc
	resolver *net.Resolver
	// authUser/authPass are the RFC 1929 credentials; authOn gates the
	// username/password method (the zero value serves unauthenticated).
	authUser []byte
	authPass []byte
	authOn   bool
	// maxConns caps concurrently served client connections (0 = unlimited).
	maxConns int
	idle     time.Duration
	log      *slog.Logger
	// onReady, when set, receives the bound listener address so a caller that
	// asked for port 0 can publish the real port.
	onReady func(net.Addr)
}

// request is a parsed SOCKS5 request line.
type request struct {
	cmd    byte
	host   string // literal IP, or "" when the client sent a domain
	port   int
	domain string
}

func (s *socksServer) serve(ctx context.Context, listen string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("socks listen: %w", err)
	}
	if s.onReady != nil {
		s.onReady(ln.Addr())
	}
	s.log.Info("SOCKS5 proxy listening", "addr", ln.Addr())
	return s.serveListener(ctx, ln)
}

func (s *socksServer) serveListener(ctx context.Context, ln net.Listener) error {
	defer func() { _ = ln.Close() }()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	// Bound concurrent handlers: an accepted connection waits for a free slot
	// (the kernel backlog absorbs the burst) instead of spawning an unbounded
	// goroutine per client. handshakeTimeout reclaims stalled slots.
	var sem chan struct{}
	if s.maxConns > 0 {
		sem = make(chan struct{}, s.maxConns)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("socks accept: %w", err)
		}
		if sem != nil {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				_ = conn.Close()
				return nil
			}
		}
		go func() {
			defer func() {
				if sem != nil {
					<-sem
				}
			}()
			s.handle(ctx, conn)
		}()
	}
}

func (s *socksServer) handle(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()
	// Bound the negotiation phase so a stalled client can't hang the goroutine
	// in io.ReadFull forever. Cleared before splicing, which has its own idle
	// watchdog over the established connection.
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := s.negotiate(client); err != nil {
		s.log.Debug("socks negotiate failed", "err", err)
		return
	}
	req, err := s.readRequest(client)
	if err != nil {
		s.log.Debug("socks request failed", "err", err)
		return
	}
	switch req.cmd {
	case cmdConnect:
		_ = client.SetDeadline(time.Time{}) // hand off to splice's idle watchdog
		s.handleConnect(ctx, client, req)
	case cmdUDPAssociate:
		s.handleUDPAssociate(ctx, client, req)
	default:
		s.log.Debug("socks command not supported", "cmd", req.cmd)
		_ = writeReply(client, repCommandNotSupport)
	}
}

// negotiate performs the SOCKS5 method handshake.
func (s *socksServer) negotiate(c net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != socksVersion {
		return fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}

	want := byte(methodNoAuth)
	if s.authOn {
		want = methodUserPass
	}
	if !slices.Contains(methods, want) {
		_, _ = c.Write([]byte{socksVersion, methodNoneOK})
		return errors.New("no acceptable auth method")
	}
	if _, err := c.Write([]byte{socksVersion, want}); err != nil {
		return err
	}
	if want == methodUserPass {
		return s.checkUserPass(c)
	}
	return nil
}

func (s *socksServer) checkUserPass(c net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != authVersion {
		return errors.New("bad auth version")
	}
	user := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(c, plenBuf); err != nil {
		return err
	}
	pass := make([]byte, plenBuf[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	// Compare username and password as separate fields — concatenating them
	// would let different wire splits of a colon-containing secret all
	// authenticate. Both comparisons are constant-time and always run.
	userOK := subtle.ConstantTimeCompare(user, s.authUser)
	passOK := subtle.ConstantTimeCompare(pass, s.authPass)
	if userOK&passOK == 1 {
		_, err := c.Write([]byte{authVersion, 0x00})
		return err
	}
	_, _ = c.Write([]byte{authVersion, 0x01})
	return errors.New("bad credentials")
}

// readRequest parses the SOCKS5 request line. It deliberately does no DNS work:
// resolution belongs to the per-command handler, because a UDP ASSOCIATE request
// carries the client's expected source address (usually 0.0.0.0:0) rather than a
// destination to dial.
func (s *socksServer) readRequest(c net.Conn) (request, error) {
	var req request
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return req, err
	}
	if hdr[0] != socksVersion {
		return req, fmt.Errorf("bad version %d", hdr[0])
	}
	req.cmd = hdr[1]

	switch hdr[3] {
	case atypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return req, err
		}
		req.host = net.IP(b).String()
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return req, err
		}
		req.host = net.IP(b).String()
	case atypDomain:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return req, err
		}
		name := make([]byte, lb[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return req, err
		}
		req.domain = string(name)
	default:
		_ = writeReply(c, repAddrNotSupport)
		return req, fmt.Errorf("unsupported address type %d", hdr[3])
	}

	// Read the port before any DNS work: the port bytes follow the address on
	// the wire, so a lookup first could burn the handshake deadline.
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return req, err
	}
	req.port = int(binary.BigEndian.Uint16(portBuf))
	return req, nil
}

// resolveTarget turns a request into a dialable literal IP:port, resolving a
// domain through the tunnel resolver and refusing obviously-unroutable hosts.
func (s *socksServer) resolveTarget(ctx context.Context, c net.Conn, req request) (string, error) {
	host := req.host
	if req.domain != "" {
		// Bound the in-tunnel lookup: it dials a separate resolver conn, so the
		// client socket deadline does not apply to it; without this a black-holed
		// DNS server pins this goroutine far past the handshake bound.
		rctx, rcancel := context.WithTimeout(ctx, handshakeTimeout)
		resolved, err := s.resolveHost(rctx, req.domain)
		rcancel()
		if err != nil {
			// The ATYP (domain) IS supported; the name just did not resolve, so
			// reply Host unreachable (0x04), not Address type not supported (0x08).
			_ = writeReply(c, repHostUnreach)
			return "", fmt.Errorf("resolve %q: %w", req.domain, err)
		}
		host = resolved
	}
	target := net.JoinHostPort(host, strconv.Itoa(req.port))
	// Short-circuit obviously-unroutable targets (e.g. 0.0.0.0:443 from a
	// DNS-sinkholed domain) so the client gets an immediate "host unreachable"
	// instead of a 30s dial timeout, and we skip a doomed netstack dial.
	if isUnroutableTarget(host) {
		_ = writeReply(c, repHostUnreach)
		return "", fmt.Errorf("unroutable target %s", target)
	}
	return target, nil
}

// handleConnect serves a CONNECT request: one TCP stream through the tunnel.
func (s *socksServer) handleConnect(ctx context.Context, client net.Conn, req request) {
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
	target, err := s.resolveTarget(ctx, client, req)
	if err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	upstream, err := s.dial(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		s.log.Debug("upstream dial failed", "target", target, "err", err)
		_ = writeReply(client, dialReplyCode(err))
		return
	}
	defer func() { _ = upstream.Close() }()

	if err := writeReply(client, repSuccess); err != nil {
		return
	}
	s.splice(client, upstream)
}

// resolveHost resolves a hostname to a literal IP via the tunnel resolver,
// preferring IPv4 (the tunnel's own DNS is usually v4).
func (s *socksServer) resolveHost(ctx context.Context, name string) (string, error) {
	ips, err := s.resolver.LookupNetIP(ctx, "ip4", name)
	if err != nil || len(ips) == 0 {
		// Retry any family in case of an IPv6-only name.
		ips, err = s.resolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			return "", err
		}
	}
	if len(ips) == 0 {
		return "", errors.New("no addresses")
	}
	return ips[0].Unmap().String(), nil
}

// isUnroutableTarget reports whether a literal destination IP can never be a
// valid target over the tunnel: the unspecified address (0.0.0.0 / ::, often
// what a DNS sinkhole returns for a blocked domain), link-local, or multicast.
// Private ranges (RFC 1918 and friends) are intentionally NOT rejected — they are
// legitimate destinations behind a VPN; loopback is left to the dialer too, since
// the proxy cannot tell a deliberate target apart.
func isUnroutableTarget(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()
}

// splice copies bidirectionally between client and upstream until either side
// closes or the connection goes idle.
//
// Idle is a property of the whole connection, not of one direction: a bulk
// download is a stream of bytes from upstream while the client stays silent,
// and vice versa for an upload. The deadline must therefore be reset by
// activity in EITHER direction. A shared last-activity timestamp updated by
// both pumps, enforced by a single watchdog, closes the connection only when
// both directions have been quiet for the full idle window.
func (s *socksServer) splice(client, upstream net.Conn) {
	var once sync.Once
	stop := func() { once.Do(func() { _ = client.Close(); _ = upstream.Close() }) }
	defer stop()

	var lastNanos atomic.Int64
	lastNanos.Store(time.Now().UnixNano())
	done := make(chan struct{})

	if s.idle > 0 {
		go func() {
			tick := max(s.idle/4, time.Second)
			t := time.NewTicker(tick)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					if time.Since(time.Unix(0, lastNanos.Load())) >= s.idle {
						stop()
						return
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	type closeWriter interface{ CloseWrite() error }
	pump := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				lastNanos.Store(time.Now().UnixNano())
				if _, werr := dst.Write(buf[:n]); werr != nil {
					stop() // write side is broken — tear both directions down
					return
				}
			}
			if err != nil {
				// Source closed/errored: half-close the destination's write side so
				// the peer sees EOF while the OTHER direction keeps relaying in-flight
				// data. Only when the idle watchdog is armed; it reaps a peer that
				// received our FIN but never closes its own half. With the idle
				// timeout disabled, tear down unconditionally so a pathological
				// half-open peer cannot leak the goroutines/conns.
				if cw, ok := dst.(closeWriter); ok && s.idle > 0 {
					_ = cw.CloseWrite()
				} else {
					stop()
				}
				return
			}
		}
	}
	go pump(upstream, client)
	go pump(client, upstream)
	wg.Wait()
	close(done)
}

// dialReplyCode maps an upstream dial error to the closest SOCKS5 reply code: a
// timeout (an unreachable host that never RSTs) becomes Host unreachable (0x04),
// which a client can distinguish from a genuine refusal; everything else stays
// Connection refused (0x05).
func dialReplyCode(err error) byte {
	if errors.Is(err, context.DeadlineExceeded) {
		return repHostUnreach
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return repHostUnreach
	}
	return repConnRefused
}

// writeReply sends a SOCKS5 reply with a zero BND.ADDR/BND.PORT.
func writeReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{socksVersion, code, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// writeReplyAddr sends a reply carrying a real BND.ADDR/BND.PORT, which is how
// UDP ASSOCIATE tells the client where to send its datagrams.
func writeReplyAddr(c net.Conn, code byte, addr net.Addr) error {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return writeReply(c, code)
	}
	out := []byte{socksVersion, code, 0x00}
	if ip4 := udp.IP.To4(); ip4 != nil {
		out = append(out, atypIPv4)
		out = append(out, ip4...)
	} else {
		out = append(out, atypIPv6)
		out = append(out, udp.IP.To16()...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(udp.Port))
	_, err := c.Write(out)
	return err
}

