// Command udpcheck proves that UDP really rides a SOCKS5 proxy: it sends a DNS
// query (a plain UDP datagram) through SOCKS5 UDP ASSOCIATE and reports the
// answer. Against crimsonipsec that datagram travels over IKEv2/ESP.
//
//	go run ./tools/udpcheck -socks 127.0.0.1:1080 -target 1.1.1.1:53 -name example.com
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"time"
)

const (
	socksVersion = 0x05
	methodNoAuth = 0x00
	cmdUDPAssoc  = 0x03
	atypIPv4     = 0x01
	atypDomain   = 0x03
	atypIPv6     = 0x04
)

func main() {
	socksAddr := flag.String("socks", "127.0.0.1:1080", "SOCKS5 proxy address")
	target := flag.String("target", "1.1.1.1:53", "UDP target ip:port")
	name := flag.String("name", "example.com", "name to query when the target is a DNS server")
	count := flag.Int("count", 3, "datagrams to send")
	timeout := flag.Duration("timeout", 5*time.Second, "per-datagram timeout")
	flag.Parse()

	if err := run(*socksAddr, *target, *name, *count, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(socksAddr, target, name string, count int, timeout time.Duration) error {
	// 1. TCP control connection + UDP ASSOCIATE.
	tcp, err := net.DialTimeout("tcp", socksAddr, timeout)
	if err != nil {
		return fmt.Errorf("dial socks: %w", err)
	}
	defer func() { _ = tcp.Close() }()
	_ = tcp.SetDeadline(time.Now().Add(timeout))

	if _, err := tcp.Write([]byte{socksVersion, 1, methodNoAuth}); err != nil {
		return err
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(tcp, method); err != nil {
		return err
	}
	if method[1] != methodNoAuth {
		return fmt.Errorf("proxy refused no-auth (method %d)", method[1])
	}
	if _, err := tcp.Write([]byte{socksVersion, cmdUDPAssoc, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(tcp, reply); err != nil {
		return err
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("UDP ASSOCIATE refused with reply code %d", reply[1])
	}
	relay, err := readAddr(tcp, reply[3])
	if err != nil {
		return err
	}
	// A relay answering 0.0.0.0 means "same host as the proxy".
	if relay.IP == nil || relay.IP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(socksAddr)
		relay.IP = net.ParseIP(host)
	}
	fmt.Printf("relay %s (control %s)\n", relay, socksAddr)

	udp, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return fmt.Errorf("dial relay: %w", err)
	}
	defer func() { _ = udp.Close() }()

	// 2. Send N DNS queries and report each answer.
	dstHost, dstPort, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("target %q: %w", target, err)
	}
	port, err := strconv.Atoi(dstPort)
	if err != nil {
		return fmt.Errorf("target port %q: %w", dstPort, err)
	}

	ok := 0
	for i := 1; i <= count; i++ {
		id := uint16(rand.Intn(0xffff))
		query := dnsQuery(id, name)
		pkt := []byte{0x00, 0x00, 0x00}
		ip := net.ParseIP(dstHost)
		switch {
		case ip == nil:
			pkt = append(pkt, atypDomain, byte(len(dstHost)))
			pkt = append(pkt, dstHost...)
		case ip.To4() != nil:
			pkt = append(pkt, atypIPv4)
			pkt = append(pkt, ip.To4()...)
		default:
			pkt = append(pkt, atypIPv6)
			pkt = append(pkt, ip.To16()...)
		}
		pkt = append(pkt, byte(port>>8), byte(port))
		pkt = append(pkt, query...)

		started := time.Now()
		if _, err := udp.Write(pkt); err != nil {
			return fmt.Errorf("send: %w", err)
		}
		_ = udp.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 65535)
		n, err := udp.Read(buf)
		if err != nil {
			fmt.Printf("  #%d no answer after %v: %v\n", i, time.Since(started).Round(time.Millisecond), err)
			continue
		}
		src, payload, err := parseReply(buf[:n])
		if err != nil {
			fmt.Printf("  #%d bad reply: %v\n", i, err)
			continue
		}
		if len(payload) < 12 || binary.BigEndian.Uint16(payload[0:2]) != id {
			fmt.Printf("  #%d reply did not match the query (%d bytes from %s)\n", i, len(payload), src)
			continue
		}
		answers := binary.BigEndian.Uint16(payload[6:8])
		fmt.Printf("  #%d %d bytes from %s in %v, %d answer(s)\n",
			i, len(payload), src, time.Since(started).Round(time.Millisecond), answers)
		ok++
	}
	if ok == 0 {
		return errors.New("no datagram made it through the proxy")
	}
	fmt.Printf("udp ok: %d/%d\n", ok, count)
	return nil
}

// dnsQuery builds a minimal recursive A query.
func dnsQuery(id uint16, name string) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(out[4:6], 1)      // QDCOUNT
	for _, label := range splitLabels(name) {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0x00)       // root label
	out = append(out, 0x00, 0x01) // QTYPE A
	out = append(out, 0x00, 0x01) // QCLASS IN
	return out
}

func splitLabels(name string) []string {
	var labels []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			if i > start {
				labels = append(labels, name[start:i])
			}
			start = i + 1
		}
	}
	if start < len(name) {
		labels = append(labels, name[start:])
	}
	return labels
}

// parseReply strips the SOCKS5 UDP header from a reply datagram.
func parseReply(pkt []byte) (src *net.UDPAddr, payload []byte, err error) {
	if len(pkt) < 4 {
		return nil, nil, fmt.Errorf("short datagram (%d bytes)", len(pkt))
	}
	if pkt[2] != 0 {
		return nil, nil, errors.New("fragmented reply")
	}
	off := 4
	var ip net.IP
	switch pkt[3] {
	case atypIPv4:
		if len(pkt) < off+6 {
			return nil, nil, errors.New("short IPv4 reply")
		}
		ip = net.IP(pkt[off : off+4])
		off += 4
	case atypIPv6:
		if len(pkt) < off+18 {
			return nil, nil, errors.New("short IPv6 reply")
		}
		ip = net.IP(pkt[off : off+16])
		off += 16
	default:
		return nil, nil, fmt.Errorf("unsupported ATYP %d", pkt[3])
	}
	port := int(pkt[off])<<8 | int(pkt[off+1])
	return &net.UDPAddr{IP: ip, Port: port}, pkt[off+2:], nil
}

// readAddr reads ATYP+ADDR+PORT from the control connection.
func readAddr(r io.Reader, atyp byte) (*net.UDPAddr, error) {
	var ip net.IP
	switch atyp {
	case atypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		ip = net.IP(b)
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		ip = net.IP(b)
	case atypDomain:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		ip = net.ParseIP(string(b))
	default:
		return nil, fmt.Errorf("unsupported ATYP %d", atyp)
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(r, port); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(port[0])<<8 | int(port[1])}, nil
}
