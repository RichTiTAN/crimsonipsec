// Command crimsonipsec is CrimsonX's IKEv2 engine (MIT, forked from
// github.com/n0madic/go-ipsec).
//
// It differs from upstream's ipsec2socks in four ways the app needs:
//
//  1. A JSON config with N tunnels in one process (one SOCKS5 listener each).
//  2. UDP ASSOCIATE, so UDP payloads ride the tunnel (upstream was CONNECT-only).
//  3. A `bind` option per tunnel: the outer UDP socket comes from a pinned local
//     address, which is how CrimsonX pins a config to a network adapter.
//  4. Observable state: a listener exists only once the IKEv2 handshake
//     succeeded, and -status writes ports/inner IPs/handshake time.
//
// Exit codes: 0 clean shutdown, 1 config/usage error, 2 every tunnel failed,
// 3 some tunnels failed.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	ipsec "github.com/n0madic/go-ipsec"
)

// version is bumped by the fork's release process.
const version = "0.1.0"

// shutdownGrace bounds how long a stopping tunnel may hold the process.
const shutdownGrace = 5 * time.Second

func main() {
	os.Exit(run(os.Args[1:]))
}

type cliOpts struct {
	configPath string
	statusPath string
	verbose    bool
	check      bool
	stdinGuard bool
	showVer    bool
}

func parseFlags(argv []string) (*cliOpts, error) {
	fs := flag.NewFlagSet("crimsonipsec", flag.ContinueOnError)
	o := &cliOpts{}
	fs.StringVar(&o.configPath, "config", "ipsec.json", "path to the JSON tunnel config")
	fs.StringVar(&o.statusPath, "status", "", "override the status file path from the config")
	fs.BoolVar(&o.verbose, "v", false, "verbose (debug) logging")
	fs.BoolVar(&o.check, "check", false, "validate the config, print it and exit")
	fs.BoolVar(&o.stdinGuard, "stdin-guard", false, "exit when stdin closes (parent process died)")
	fs.BoolVar(&o.showVer, "version", false, "print the version and exit")
	if err := fs.Parse(argv); err != nil {
		return nil, err
	}
	return o, nil
}

func run(argv []string) int {
	opts, err := parseFlags(argv)
	if err != nil {
		return 1
	}
	if opts.showVer {
		fmt.Println("crimsonipsec " + version)
		return 0
	}
	doc, err := loadConfig(opts.configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		return 1
	}
	if opts.check {
		if err := printSummary(os.Stdout, doc); err != nil {
			fmt.Fprintln(os.Stderr, "config error:", err)
			return 1
		}
		return 0
	}

	logger := newLogger(doc, opts.verbose)
	if opts.stdinGuard {
		doc.ShutdownOnStdinEOF = true
	}
	statusPath := doc.StatusFile
	if opts.statusPath != "" {
		statusPath = opts.statusPath
	}
	tags := make([]string, len(doc.Tunnels))
	specs := make([]tunnelSpec, len(doc.Tunnels))
	for i := range doc.Tunnels {
		tags[i] = doc.Tunnels[i].Tag
		spec, err := doc.Tunnels[i].spec()
		if err != nil {
			logger.Error("config", "err", err)
			return 1
		}
		specs[i] = spec
	}
	status := newStatusWriter(statusPath, tags)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	// ready reports each tunnel's startup outcome exactly once; the tunnel then
	// keeps serving until ctx is cancelled.
	ready := make(chan tunnelReady, len(specs))
	var wg sync.WaitGroup
	for i := range specs {
		wg.Add(1)
		go func(index int, spec tunnelSpec) {
			defer wg.Done()
			runTunnel(ctx, index, spec, status, logger, ready)
		}(i, specs[i])
	}

	if doc.ShutdownOnStdinEOF {
		go func() {
			// A closed stdin means the parent (CrimsonX) is gone: leaving the
			// tunnel up would keep sending ESP for a client that no longer exists.
			_, _ = io.Copy(io.Discard, os.Stdin)
			logger.Info("stdin closed; shutting down")
			cancel()
		}()
	}

	up, failed := 0, 0
	for up+failed < len(specs) {
		select {
		case r := <-ready:
			if r.err != nil {
				failed++
			} else {
				up++
			}
		case sig := <-signals:
			logger.Info("signal received; shutting down", "signal", sig.String())
			cancel()
			goto stop
		}
	}
	if failed == len(specs) {
		logger.Error("every tunnel failed; exiting")
		cancel()
		goto stop
	}
	logger.Info("tunnels ready", "up", up, "failed", failed)
	select {
	case <-ctx.Done():
	case sig := <-signals:
		logger.Info("signal received; shutting down", "signal", sig.String())
		cancel()
	}

stop:
	// Give the IKE driver a moment to send its graceful DELETE; a hung tunnel
	// must not keep the process alive forever.
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		logger.Warn("tunnels did not stop within the grace period; exiting anyway")
	}
	for i := range specs {
		status.set(i, tunnelState{State: stateStopped})
	}
	switch {
	case failed == len(specs):
		return 2
	case failed > 0:
		return 3
	default:
		return 0
	}
}

// tunnelReady carries one tunnel's startup outcome.
type tunnelReady struct {
	index int
	err   error
}

// runTunnel dials one IKEv2 server and serves its SOCKS5 listener until ctx ends.
func runTunnel(ctx context.Context, index int, spec tunnelSpec, status *statusWriter, logger *slog.Logger, ready chan<- tunnelReady) {
	log := logger.With("tunnel", spec.Tag)
	st := tunnelState{Tag: spec.Tag, State: stateStarting, Server: spec.Server, Bind: spec.Bind, Auth: spec.AuthMode}
	status.set(index, st)

	// fail publishes the outcome exactly once and records why.
	fail := func(err error) {
		st.State = stateFailed
		st.Error = err.Error()
		status.set(index, st)
		log.Error("tunnel failed", "err", err)
		select {
		case ready <- tunnelReady{index: index, err: err}:
		default:
		}
	}

	cfg, err := buildTunnelConfig(spec, log)
	if err != nil {
		fail(err)
		return
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, spec.Timeout+10*time.Second)
	defer cancelDial()
	started := time.Now()
	client, err := ipsec.Dial(dialCtx, cfg)
	if err != nil {
		if ctx.Err() != nil {
			fail(context.Canceled)
			return
		}
		fail(fmt.Errorf("ipsec dial: %w", err))
		return
	}
	// Closing the client is what sends the graceful IKE DELETE, so it must run on
	// every path out of here.
	defer func() { _ = client.Close() }()
	handshake := time.Since(started)

	srv := &socksServer{
		dial:     client.DialContext,
		resolver: client.Resolver(spec.DNS),
		maxConns: spec.MaxConns,
		idle:     spec.Idle,
		log:      log,
	}
	if spec.SocksAuth != "" {
		if user, pass, ok := strings.Cut(spec.SocksAuth, ":"); ok {
			srv.authUser, srv.authPass, srv.authOn = []byte(user), []byte(pass), true
		}
	}
	// The listener is bound only after a successful handshake, so "port open"
	// means "tunnel up" — exactly what CrimsonX's readiness wait needs.
	bound := make(chan net.Addr, 1)
	srv.onReady = func(a net.Addr) {
		select {
		case bound <- a:
		default:
		}
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.serve(ctx, spec.Listen) }()

	select {
	case addr := <-bound:
		st.Listen = addr.String()
	case err := <-serveErr:
		fail(fmt.Errorf("socks listen: %w", err))
		return
	case <-ctx.Done():
		fail(context.Canceled)
		return
	case <-time.After(10 * time.Second):
		fail(errors.New("the SOCKS listener did not bind within 10s"))
		return
	}

	st.State = stateUp
	st.LocalIP = addrString(client.LocalIP())
	st.LocalIP6 = prefixString(client.LocalIP6())
	st.DNS = addrStrings(client.DNS())
	st.HandshakeMS = handshake.Milliseconds()
	st.Error = ""
	status.set(index, st)
	log.Info("tunnel up",
		"socks", st.Listen,
		"server", spec.Server,
		"local_ip", st.LocalIP,
		"dns", st.DNS,
		"handshake_ms", st.HandshakeMS)
	select {
	case ready <- tunnelReady{index: index}:
	default:
	}

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if err != nil && ctx.Err() == nil {
			log.Error("socks server stopped", "err", err)
		}
	}
	st.State = stateStopped
	st.Error = ""
	status.set(index, st)
	log.Info("tunnel stopped")
}

// buildTunnelConfig turns a spec into the library's Config.
func buildTunnelConfig(spec tunnelSpec, log *slog.Logger) (ipsec.Config, error) {
	cfg := ipsec.Config{
		Server:           spec.Server,
		LocalID:          parseIdentity(spec.LocalID),
		RemoteID:         parseIdentity(spec.RemoteID),
		MTU:              spec.MTU,
		Logger:           log,
		DPDTimeout:       spec.DPD,
		RekeyLifetime:    spec.Rekey,
		IKERekeyLifetime: spec.IKERekey,
	}
	if spec.AuthMode == "psk" {
		cfg.PSK = spec.PSK
	} else {
		cfg.EAP = ipsec.EAPMSCHAPv2{Username: spec.Username, Password: spec.Password}
	}
	pool, err := loadCAPool(spec)
	if err != nil {
		return cfg, err
	}
	cfg.RootCAs = pool
	if spec.Upstream != "" {
		dialer, err := newUpstreamDialer(spec.Upstream)
		if err != nil {
			return cfg, err
		}
		if dialer != nil {
			cfg.Transport = dialer
		}
		if spec.Bind != "" {
			log.Warn("bind is ignored when upstream is set; the upstream owns the outer socket",
				"bind", spec.Bind, "upstream", spec.Upstream)
		}
		return cfg, nil
	}
	dialer, err := newBindDialer(spec.Bind)
	if err != nil {
		return cfg, err
	}
	if dialer != nil {
		cfg.Transport = dialer
	}
	return cfg, nil
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func prefixString(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

func addrStrings(list []netip.Addr) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, a := range list {
		if a.IsValid() {
			out = append(out, a.String())
		}
	}
	return out
}

// newLogger renders slog lines the way CrimsonX's log pane expects.
func newLogger(doc *fileConfig, verbose bool) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(doc.Log.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	if verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

// printSummary prints the validated config without any credential.
func printSummary(w io.Writer, doc *fileConfig) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TAG\tSERVER\tLISTEN\tAUTH\tREMOTE-ID\tLOCAL-ID\tBIND\tMTU")
	for i := range doc.Tunnels {
		t := doc.Tunnels[i]
		mode := "eap-mschapv2"
		if strings.TrimSpace(t.Auth.PSK) != "" && t.Auth.Username == "" {
			mode = "psk"
		}
		bind := t.Bind
		if bind == "" {
			bind = "-"
		}
		mtu := fmt.Sprintf("%d", t.MTU)
		if t.MTU == 0 {
			mtu = "default"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			t.Tag, t.Server, t.Listen, mode, t.RemoteID, t.LocalID, bind, mtu)
	}
	return tw.Flush()
}

// parseIdentity infers an IKE identity kind from a string: "@"→email, a parseable
// IP→IPv4/IPv6, otherwise FQDN. An IPv6 literal must become an IP identity, not
// an FQDN — a DNS-type IDr would never match an IP SAN.
func parseIdentity(s string) ipsec.Identity {
	s = strings.TrimSpace(s)
	if s == "" {
		return ipsec.Identity{}
	}
	if strings.Contains(s, "@") {
		return ipsec.Email(s)
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Unmap().Is4() {
			return ipsec.IPv4(a)
		}
		return ipsec.IPv6(a)
	}
	return ipsec.FQDN(s)
}

// loadCAPool builds the trust pool from ca_file / ca_pem, or returns nil to use
// the host's system roots (the common case: the server cert chains to a public CA).
func loadCAPool(spec tunnelSpec) (*x509.CertPool, error) {
	var pem []byte
	switch {
	case strings.TrimSpace(spec.CAFile) != "":
		raw, err := os.ReadFile(strings.TrimSpace(spec.CAFile))
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		pem = raw
	case strings.TrimSpace(spec.CAPEM) != "":
		pem = []byte(spec.CAPEM)
	default:
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificates found in the configured CA")
	}
	return pool, nil
}
