// CrimsonX fork addition (MIT): the PacketConn half of the SOCKS5 upstream
// dialer. One association maps every WriteTo/ReadFrom to a SOCKS5 UDP header.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	socksAtypIPv4 = 0x01
	socksAtypName = 0x03
	socksAtypIPv6 = 0x04
)

// udpDebug is read once; CX_UDP_DEBUG=1 prints the datagrams the upstream
// dialer exchanges, which is how the NAT-T 4500 behaviour was diagnosed.
var udpDebug = os.Getenv("CX_UDP_DEBUG") != ""

// socksUDPConn is a net.PacketConn over one SOCKS5 UDP association.
type socksUDPConn struct {
	control net.Conn
	udp     *net.UDPConn
	target  *net.UDPAddr
	once    sync.Once
}

var _ net.PacketConn = (*socksUDPConn)(nil)

func (c *socksUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	to, ok := addr.(*net.UDPAddr)
	if !ok || to == nil {
		parsed, err := net.ResolveUDPAddr("udp", addr.String())
		if err != nil {
			return 0, err
		}
		to = parsed
	}
	header := make([]byte, 0, 22+len(p))
	header = append(header, 0x00, 0x00, 0x00)
	if ip4 := to.IP.To4(); ip4 != nil {
		header = append(header, socksAtypIPv4)
		header = append(header, ip4...)
	} else {
		header = append(header, socksAtypIPv6)
		header = append(header, to.IP.To16()...)
	}
	header = binary.BigEndian.AppendUint16(header, uint16(to.Port))
	header = append(header, p...)
	if udpDebug {
		fmt.Fprintf(os.Stderr, "upstream: write %d -> %s\n", len(p), to)
	}
	if _, err := c.udp.Write(header); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 65535)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			return 0, nil, err
		}
		src, payload, err := parseSocksDatagram(buf[:n])
		if err != nil {
			continue // malformed or fragmented; a single datagram is not worth an error
		}
		if udpDebug {
			fmt.Fprintf(os.Stderr, "upstream: read %d <- %s\n", len(payload), src)
		}
		copied := copy(p, payload)
		// This association carries one peer. Report the peer address the
		// library expects (it filters replies by host) even when the far end
		// answers from another address in the same pool; the port is kept so
		// a NAT-T migration to 4500 is still visible.
		if c.target != nil {
			src = &net.UDPAddr{IP: c.target.IP, Port: src.Port}
		}
		return copied, src, nil
	}
}

func (c *socksUDPConn) Close() error {
	var err error
	c.once.Do(func() {
		if c.udp != nil {
			err = c.udp.Close()
		}
		if c.control != nil {
			if closeErr := c.control.Close(); err == nil {
				err = closeErr
			}
		}
	})
	return err
}

func (c *socksUDPConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *socksUDPConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *socksUDPConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *socksUDPConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }

func readUpstreamSocksAddr(r io.Reader, atyp byte) (*net.UDPAddr, error) {
	var ip net.IP
	switch atyp {
	case socksAtypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		ip = net.IP(buf)
	case socksAtypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		ip = net.IP(buf)
	case socksAtypName:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		resolved, err := net.ResolveIPAddr("ip", string(buf))
		if err != nil {
			return nil, err
		}
		ip = resolved.IP
	default:
		return nil, fmt.Errorf("unsupported address type %d", atyp)
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port[:]))}, nil
}

func parseSocksDatagram(pkt []byte) (*net.UDPAddr, []byte, error) {
	if len(pkt) < 4 {
		return nil, nil, errors.New("short datagram")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return nil, nil, errors.New("bad reserved field")
	}
	if pkt[2] != 0x00 {
		return nil, nil, errors.New("fragmented datagram")
	}
	offset := 4
	var ip net.IP
	switch pkt[3] {
	case socksAtypIPv4:
		if len(pkt) < offset+4+2 {
			return nil, nil, errors.New("short IPv4 datagram")
		}
		ip = net.IP(pkt[offset : offset+4])
		offset += 4
	case socksAtypIPv6:
		if len(pkt) < offset+16+2 {
			return nil, nil, errors.New("short IPv6 datagram")
		}
		ip = net.IP(pkt[offset : offset+16])
		offset += 16
	default:
		return nil, nil, fmt.Errorf("unsupported address type %d", pkt[3])
	}
	port := int(binary.BigEndian.Uint16(pkt[offset : offset+2]))
	offset += 2
	return &net.UDPAddr{IP: ip, Port: port}, pkt[offset:], nil
}
