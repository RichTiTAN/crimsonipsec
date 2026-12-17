// CrimsonX fork addition (MIT, see LICENSE): a multi-tunnel IKEv2 sidecar.
//
// config.go defines the JSON document CrimsonX writes and the validation that
// turns it into runnable specs. Credentials never live in the document: a value
// may be "env:NAME" or "file:PATH" so the parent process hands secrets over
// without putting them in argv or on disk.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Defaults mirror cmd/ipsec2socks so behaviour stays familiar.
const (
	defaultServerPort = 500
	defaultIdle       = 10 * time.Minute
	defaultTimeout    = 45 * time.Second
	defaultMaxConns   = 1024
	minMTU            = 576
)

// fileConfig is the whole ipsec.json document.
type fileConfig struct {
	// StatusFile is rewritten atomically on every tunnel state change; CrimsonX
	// reads it for the UI (ports, inner IPs, handshake time).
	StatusFile string `json:"status_file"`
	// ShutdownOnStdinEOF makes the sidecar exit when the parent closes our
	// stdin — a dead parent must not leave an orphaned tunnel running.
	ShutdownOnStdinEOF bool `json:"shutdown_on_stdin_eof"`
	// Log configures the stderr logger.
	Log logConfig `json:"log"`
	// Tunnels is the list of IKEv2 endpoints, one SOCKS5 listener each.
	Tunnels []tunnelConfig `json:"tunnels"`
}

type logConfig struct {
	Level string `json:"level"` // debug | info | warn | error
}

// tunnelConfig is one tunnel as written on disk.
type tunnelConfig struct {
	Tag      string `json:"tag"`
	Listen   string `json:"listen"` // 127.0.0.1:PORT (0 = pick one, reported in status)
	Server   string `json:"server"` // host[:port], port defaults to 500
	Bind     string `json:"bind"`     // optional local source IP for the outer UDP socket
	Upstream string `json:"upstream"` // optional socks5:// proxy for the outer UDP socket
	Auth     auth   `json:"auth"`
	DNS      string `json:"dns"`      // optional in-tunnel resolver override
	MTU      uint32 `json:"mtu"`      // inner MTU hint (library clamps)
	CAFile   string `json:"ca_file"`  // PEM file trusted for the server chain (EAP only)
	CAPEM    string `json:"ca_pem"`   // inline PEM instead of CAFile
	RemoteID string `json:"remote_id"` // expected server identity; defaults to the host
	LocalID  string `json:"local_id"`  // local IKE identity; defaults from the username

	MaxConns  int    `json:"max_conns"`
	SocksAuth string `json:"socks_auth"` // optional RFC 1929 user:password for the listener
	Idle      string `json:"idle"`       // idle teardown, Go duration ("10m")
	Timeout   string `json:"timeout"`    // IKE handshake timeout
	Rekey     string `json:"rekey"`      // Child SA soft lifetime
	IKERekey  string `json:"ike_rekey"`  // IKE SA soft lifetime
	DPD       string `json:"dpd"`        // Dead Peer Detection interval
}

// auth carries either EAP-MSCHAPv2 or PSK credentials. Values support the
// "env:NAME" / "file:PATH" indirection.
type auth struct {
	Mode     string `json:"mode"` // "eap" (default when a username is set) or "psk"
	Username string `json:"username"`
	Password string `json:"password"`
	PSK      string `json:"psk"`
}

// tunnelSpec is a validated, secret-resolved, ready-to-run tunnel.
type tunnelSpec struct {
	Tag       string
	Listen    string
	Server    string
	Bind      string
	Upstream  string
	RemoteID  string
	LocalID   string
	CAFile    string
	CAPEM     string
	DNS       string
	SocksAuth string
	Username  string
	Password  string
	PSK       string
	AuthMode  string // "eap" or "psk"
	MTU       uint32
	MaxConns  int
	Idle      time.Duration
	Timeout   time.Duration
	Rekey     time.Duration
	IKERekey  time.Duration
	DPD       time.Duration
}

// loadConfig reads and validates the document at path.
func loadConfig(path string) (*fileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var doc fileConfig
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields() // a typo in a key must fail loudly, not silently default
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := doc.validate(); err != nil {
		return nil, err
	}
	return &doc, nil
}

// validate applies defaults and rejects a document no tunnel can run from.
func (f *fileConfig) validate() error {
	if len(f.Tunnels) == 0 {
		return errors.New("config: no tunnels")
	}
	switch strings.ToLower(f.Log.Level) {
	case "", "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("config: unknown log level %q", f.Log.Level)
	}
	seen := make(map[string]bool, len(f.Tunnels))
	for i := range f.Tunnels {
		t := &f.Tunnels[i]
		if t.Tag == "" {
			t.Tag = "tunnel-" + strconv.Itoa(i)
		}
		if seen[t.Tag] {
			return fmt.Errorf("config: duplicate tunnel tag %q", t.Tag)
		}
		seen[t.Tag] = true
		if err := t.applyDefaults(i); err != nil {
			return fmt.Errorf("config: %s: %w", t.Tag, err)
		}
	}
	return nil
}

// applyDefaults normalises one tunnel in place.
func (t *tunnelConfig) applyDefaults(index int) error {
	if strings.TrimSpace(t.Server) == "" {
		return errors.New("server is required")
	}
	host, port, err := splitHostPortDefault(t.Server, defaultServerPort)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	t.Server = net.JoinHostPort(host, strconv.Itoa(port))

	if strings.TrimSpace(t.Listen) == "" {
		t.Listen = net.JoinHostPort("127.0.0.1", strconv.Itoa(1080+index))
	}
	lhost, lport, err := splitHostPortDefault(t.Listen, 1080)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if lport < 0 || lport > 65535 {
		return fmt.Errorf("listen: port %d out of range", lport)
	}
	t.Listen = net.JoinHostPort(lhost, strconv.Itoa(lport))
	// An open, unauthenticated relay onto a VPN network is never sane: a
	// non-loopback listener has to be authenticated. Same rule as ipsec2socks.
	if !isLoopbackHost(lhost) && !strings.Contains(t.SocksAuth, ":") {
		return fmt.Errorf("listen %q is not loopback; set socks_auth to expose it", t.Listen)
	}

	if t.Bind != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(t.Bind))
		if err != nil {
			return fmt.Errorf("bind %q: %w", t.Bind, err)
		}
		if addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("bind %q: not a usable local address", t.Bind)
		}
		t.Bind = addr.String()
	}
	if strings.TrimSpace(t.Upstream) != "" {
		normalized, err := normalizeUpstream(t.Upstream)
		if err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		t.Upstream = normalized
	}

	mode := strings.ToLower(strings.TrimSpace(t.Auth.Mode))
	switch mode {
	case "":
		// Infer: a PSK with no username means PSK, anything else means EAP.
		if t.Auth.PSK != "" && t.Auth.Username == "" {
			mode = "psk"
		} else {
			mode = "eap"
		}
	case "eap", "mschapv2", "mschapv2-eap", "eap-mschapv2":
		mode = "eap"
	case "psk", "pre-shared-key":
		mode = "psk"
	default:
		return fmt.Errorf("auth.mode %q: want \"eap\" or \"psk\"", t.Auth.Mode)
	}
	if mode == "eap" {
		if t.Auth.Username == "" {
			return errors.New("auth.username is required for EAP-MSCHAPv2")
		}
		if t.Auth.Password == "" {
			return errors.New("auth.password is required for EAP-MSCHAPv2")
		}
		if t.Auth.PSK != "" {
			return errors.New("auth: set either psk or username/password, not both")
		}
		if t.LocalID == "" {
			t.LocalID = t.Auth.Username // "Local ID: same as username"
		}
	} else {
		if t.Auth.PSK == "" {
			return errors.New("auth.psk is required for PSK authentication")
		}
		if t.Auth.Username != "" || t.Auth.Password != "" {
			return errors.New("auth: set either psk or username/password, not both")
		}
	}
	if t.RemoteID == "" {
		host, _, _ := splitHostPortDefault(t.Server, defaultServerPort)
		t.RemoteID = host // "Remote ID: same as hostname"
	}
	if t.MTU != 0 && t.MTU < minMTU {
		return fmt.Errorf("mtu %d: below the %d floor", t.MTU, minMTU)
	}
	if t.MaxConns < 0 {
		return fmt.Errorf("max_conns %d: must not be negative", t.MaxConns)
	}
	if t.MaxConns == 0 {
		t.MaxConns = defaultMaxConns
	}
	idle, err := parseDuration("idle", t.Idle, defaultIdle)
	if err != nil {
		return err
	}
	t.Idle = idle.String()
	timeout, err := parseDuration("timeout", t.Timeout, defaultTimeout)
	if err != nil {
		return err
	}
	t.Timeout = timeout.String()
	for _, d := range []struct {
		name string
		val  *string
	}{
		{"rekey", &t.Rekey},
		{"ike_rekey", &t.IKERekey},
		{"dpd", &t.DPD},
	} {
		parsed, err := parseDuration(d.name, *d.val, 0)
		if err != nil {
			return err
		}
		if parsed > 0 {
			*d.val = parsed.String()
		} else {
			*d.val = ""
		}
	}
	return nil
}

// spec resolves secrets and returns the runnable form.
func (t tunnelConfig) spec() (tunnelSpec, error) {
	s := tunnelSpec{
		Tag:       t.Tag,
		Listen:    t.Listen,
		Server:    t.Server,
		Bind:      t.Bind,
		Upstream:  t.Upstream,
		RemoteID:  t.RemoteID,
		LocalID:   t.LocalID,
		CAFile:    t.CAFile,
		CAPEM:     t.CAPEM,
		DNS:       strings.TrimSpace(t.DNS),
		SocksAuth: t.SocksAuth,
		MTU:       t.MTU,
		MaxConns:  t.MaxConns,
		AuthMode:  "eap",
	}
	var err error
	if s.Username, err = resolveSecret(t.Auth.Username); err != nil {
		return s, fmt.Errorf("%s: auth.username: %w", t.Tag, err)
	}
	if s.Password, err = resolveSecret(t.Auth.Password); err != nil {
		return s, fmt.Errorf("%s: auth.password: %w", t.Tag, err)
	}
	if s.PSK, err = resolveSecret(t.Auth.PSK); err != nil {
		return s, fmt.Errorf("%s: auth.psk: %w", t.Tag, err)
	}
	if s.PSK != "" {
		s.AuthMode = "psk"
	}
	for _, d := range []struct {
		src string
		dst *time.Duration
	}{
		{t.Idle, &s.Idle},
		{t.Timeout, &s.Timeout},
		{t.Rekey, &s.Rekey},
		{t.IKERekey, &s.IKERekey},
		{t.DPD, &s.DPD},
	} {
		if d.src == "" {
			continue
		}
		parsed, err := time.ParseDuration(d.src)
		if err != nil {
			return s, fmt.Errorf("%s: %w", t.Tag, err)
		}
		*d.dst = parsed
	}
	if s.Idle == 0 {
		s.Idle = defaultIdle
	}
	if s.Timeout == 0 {
		s.Timeout = defaultTimeout
	}
	return s, nil
}

// resolveSecret expands the "env:NAME" and "file:PATH" indirections so the
// JSON never has to carry a credential.
func resolveSecret(value string) (string, error) {
	value = strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(value, "env:"):
		name := strings.TrimSpace(strings.TrimPrefix(value, "env:"))
		if name == "" {
			return "", errors.New("empty env name")
		}
		got, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return got, nil
	case strings.HasPrefix(value, "file:"):
		path := strings.TrimSpace(strings.TrimPrefix(value, "file:"))
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", path, err)
		}
		return strings.TrimRight(string(raw), "\r\n"), nil
	default:
		return value, nil
	}
}

// parseDuration accepts a Go duration string; "" keeps the default.
func parseDuration(name, value string, def time.Duration) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return def, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s %q: %w", name, value, err)
	}
	if parsed < 0 {
		return 0, fmt.Errorf("%s %q: must not be negative", name, value)
	}
	return parsed, nil
}

// splitHostPortDefault splits host[:port], defaulting the port and stripping the
// brackets from an IPv6 literal so the result round-trips through JoinHostPort.
func splitHostPortDefault(value string, defaultPort int) (string, int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0, errors.New("empty address")
	}
	if host, port, err := net.SplitHostPort(value); err == nil {
		p, perr := strconv.Atoi(port)
		if perr != nil {
			return "", 0, fmt.Errorf("bad port %q", port)
		}
		if p < 0 || p > 65535 {
			return "", 0, fmt.Errorf("port %d out of range", p)
		}
		return strings.Trim(host, "[]"), p, nil
	}
	host := strings.Trim(value, "[]")
	if host == "" {
		return "", 0, errors.New("empty host")
	}
	return host, defaultPort, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}
