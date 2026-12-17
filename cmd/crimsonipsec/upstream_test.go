package main

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// startFakeSocks serves one SOCKS5 client: no-auth, UDP ASSOCIATE, and an echo
// relay that answers every datagram with "pong:" + payload from the same
// source address it was sent to.
func startFakeSocks(t *testing.T) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("listen udp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		control, err := listener.Accept()
		if err != nil {
			return
		}
		defer control.Close()
		var greeting [2]byte
		if _, err := io.ReadFull(control, greeting[:]); err != nil {
			return
		}
		methods := make([]byte, int(greeting[1]))
		if _, err := io.ReadFull(control, methods); err != nil {
			return
		}
		_, _ = control.Write([]byte{socksVersion, socksAuthNone})
		var head [4]byte
		if _, err := io.ReadFull(control, head[:]); err != nil {
			return
		}
		if head[1] != socksCmdUDP {
			return
		}
		if _, err := readUpstreamSocksAddr(control, head[3]); err != nil {
			return
		}
		relay := udp.LocalAddr().(*net.UDPAddr)
		reply := []byte{socksVersion, socksRepOK, 0x00, socksAtypIPv4}
		reply = append(reply, relay.IP.To4()...)
		reply = binary.BigEndian.AppendUint16(reply, uint16(relay.Port))
		if _, err := control.Write(reply); err != nil {
			return
		}
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			src, payload, err := parseSocksDatagram(buf[:n])
			if err != nil {
				continue
			}
			out := []byte{0x00, 0x00, 0x00, socksAtypIPv4}
			out = append(out, src.IP.To4()...)
			out = binary.BigEndian.AppendUint16(out, uint16(src.Port))
			out = append(out, []byte("pong:")...)
			out = append(out, payload...)
			_, _ = udp.WriteToUDP(out, from)
		}
	}()
	stop := func() {
		_ = listener.Close()
		_ = udp.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
	return listener.Addr().String(), stop
}

func TestUpstreamDialerRoundTrip(t *testing.T) {
	proxy, stop := startFakeSocks(t)
	defer stop()
	dialer, err := newUpstreamDialer("socks5://" + proxy)
	if err != nil {
		t.Fatalf("newUpstreamDialer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pc, err := dialer.DialPacket(ctx, "udp", "127.0.0.1:500")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 500}
	if _, err := pc.WriteTo([]byte("ping"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, src, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "pong:ping" {
		t.Errorf("payload = %q, want pong:ping", string(buf[:n]))
	}
	got, ok := src.(*net.UDPAddr)
	if !ok || !got.IP.Equal(target.IP) || got.Port != target.Port {
		t.Errorf("source = %v, want %v", src, target)
	}
}

func TestUpstreamSettingValidation(t *testing.T) {
	for _, raw := range []string{
		"",
		"http://127.0.0.1:1080",
		"socks5://127.0.0.1",
		"socks5://127.0.0.1:notaport",
	} {
		if _, err := normalizeUpstream(raw); raw != "" && err == nil {
			t.Errorf("normalizeUpstream(%q) accepted an invalid value", raw)
		}
	}
	ok, err := normalizeUpstream("socks5://127.0.0.1:19012")
	if err != nil || ok != "socks5://127.0.0.1:19012" {
		t.Fatalf("valid upstream = %q, %v", ok, err)
	}
}

func TestConfigCarriesUpstreamAndUpstreamWinsOverBind(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "bind": "192.168.1.10",
	    "upstream": "socks5://127.0.0.1:19012",
	    "auth": { "username": "alice", "password": "s3cret" }
	  }]
	}`)
	doc, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	spec, err := doc.Tunnels[0].spec()
	if err != nil {
		t.Fatalf("spec: %v", err)
	}
	if spec.Upstream != "socks5://127.0.0.1:19012" {
		t.Errorf("upstream = %q", spec.Upstream)
	}
	cfg, err := buildTunnelConfig(spec, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("buildTunnelConfig: %v", err)
	}
	if _, ok := cfg.Transport.(*upstreamDialer); !ok {
		t.Errorf("transport = %T, want *upstreamDialer", cfg.Transport)
	}
}
