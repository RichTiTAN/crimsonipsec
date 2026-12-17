// CrimsonX fork addition (MIT): route the outer IKE/ESP UDP socket through a
// SOCKS5 proxy (Aether's local SOCKS5 listener). Cloudflare WARP's MASQUE
// tunnel is exposed by Aether as SOCKS5 with UDP ASSOCIATE, so the IKEv2
// packets ride the same path as every other config in CrimsonX.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	ipsec "github.com/n0madic/go-ipsec"
)

const (
	socksCmdUDP    = 0x03
	socksRepOK     = 0x00
	socksAuthNone  = 0x00
	socksAuthUser  = 0x02
	socksAuthRej   = 0xff
	socksHandshake = 10 * time.Second
)

// upstreamDialer implements ipsec.PacketDialer over SOCKS5 UDP ASSOCIATE.
// One DialPacket call opens one control connection and one relay association,
// exactly the shape the IKE session expects: WriteTo(remote) sends a datagram
// to the server and ReadFrom returns what the server sent back.
type upstreamDialer struct {
	proxy string
	user  string
	pass  string
}

var _ ipsec.PacketDialer = (*upstreamDialer)(nil)

// normalizeUpstream validates and canonicalises an upstream URL.
func normalizeUpstream(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", nil
	}
	u, err := url.Parse(text)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return "", fmt.Errorf("unsupported scheme %q (want socks5:// or socks5h://)", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", errors.New("missing proxy host")
	}
	if u.Port() == "" {
		return "", errors.New("missing proxy port")
	}
	if _, err := strconv.Atoi(u.Port()); err != nil {
		return "", fmt.Errorf("invalid proxy port %q", u.Port())
	}
	return u.String(), nil
}

// newUpstreamDialer returns nil for an empty setting so the caller can keep
// the library's default or the bind dialer.
func newUpstreamDialer(raw string) (ipsec.PacketDialer, error) {
	normalized, err := normalizeUpstream(raw)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, nil
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, err
	}
	d := &upstreamDialer{proxy: u.Host}
	if u.User != nil {
		d.user = u.User.Username()
		if password, ok := u.User.Password(); ok {
			d.pass = password
		}
	}
	return d, nil
}

func (d *upstreamDialer) DialPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	// Resolve the IKE server locally, and send the literal address over SOCKS.
	// The library also resolves the same server and filters replies by host;
	// keeping the request literal makes the reply source match that filter.
	target, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("upstream: resolve %q: %w", addr, err)
	}

	var dialer net.Dialer
	control, err := dialer.DialContext(ctx, "tcp", d.proxy)
	if err != nil {
		return nil, fmt.Errorf("upstream: dial proxy %s: %w", d.proxy, err)
	}
	relay, err := d.associate(control)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	udp, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		_ = control.Close()
		return nil, fmt.Errorf("upstream: dial relay %s: %w", relay, err)
	}
	_ = control.SetDeadline(time.Time{})
	return &socksUDPConn{control: control, udp: udp, target: target}, nil
}

// associate performs the SOCKS5 handshake and UDP ASSOCIATE, returning the
// relay address the proxy bound for this association.
func (d *upstreamDialer) associate(control net.Conn) (*net.UDPAddr, error) {
	_ = control.SetDeadline(time.Now().Add(socksHandshake))
	methods := []byte{socksVersion, 1, socksAuthNone}
	if d.user != "" {
		methods = []byte{socksVersion, 2, socksAuthNone, socksAuthUser}
	}
	if _, err := control.Write(methods); err != nil {
		return nil, fmt.Errorf("upstream: greeting: %w", err)
	}
	var choice [2]byte
	if _, err := io.ReadFull(control, choice[:]); err != nil {
		return nil, fmt.Errorf("upstream: greeting reply: %w", err)
	}
	if choice[0] != socksVersion {
		return nil, fmt.Errorf("upstream: proxy replied with version %d", choice[0])
	}
	switch choice[1] {
	case socksAuthNone:
	case socksAuthUser:
		if d.user == "" {
			return nil, errors.New("upstream: proxy requires a username and password")
		}
		if err := d.authenticate(control); err != nil {
			return nil, err
		}
	case socksAuthRej:
		return nil, errors.New("upstream: proxy rejected every authentication method")
	default:
		return nil, fmt.Errorf("upstream: proxy chose unsupported method %d", choice[1])
	}

	request := []byte{socksVersion, socksCmdUDP, 0x00, socksAtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(request); err != nil {
		return nil, fmt.Errorf("upstream: UDP ASSOCIATE: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(control, head[:]); err != nil {
		return nil, fmt.Errorf("upstream: UDP ASSOCIATE reply: %w", err)
	}
	if head[0] != socksVersion || head[1] != socksRepOK {
		return nil, fmt.Errorf("upstream: UDP ASSOCIATE refused (code %d)", head[1])
	}
	relay, err := readUpstreamSocksAddr(control, head[3])
	if err != nil {
		return nil, fmt.Errorf("upstream: UDP relay address: %w", err)
	}
	if relay.IP == nil || relay.IP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(d.proxy)
		ip, err := net.ResolveIPAddr("ip", host)
		if err != nil {
			return nil, fmt.Errorf("upstream: resolve relay host %q: %w", host, err)
		}
		relay.IP = ip.IP
	}
	return relay, nil
}

func (d *upstreamDialer) authenticate(control net.Conn) error {
	if len(d.user) > 255 || len(d.pass) > 255 {
		return errors.New("upstream: username or password is longer than 255 bytes")
	}
	request := make([]byte, 0, 3+len(d.user)+len(d.pass))
	request = append(request, 0x01, byte(len(d.user)))
	request = append(request, d.user...)
	request = append(request, byte(len(d.pass)))
	request = append(request, d.pass...)
	if _, err := control.Write(request); err != nil {
		return fmt.Errorf("upstream: auth: %w", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		return fmt.Errorf("upstream: auth reply: %w", err)
	}
	if reply[1] != 0x00 {
		return errors.New("upstream: proxy rejected the username or password")
	}
	return nil
}
