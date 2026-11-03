package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeConfig writes a temp config and returns its path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ipsec.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestConfigAppliesMicrosoftStyleDefaults(t *testing.T) {
	// The shape a Windows IKEv2 profile has: host only, Remote ID = hostname,
	// Local ID = username, EAP-MSCHAPv2.
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "auth": { "username": "alice", "password": "s3cret" }
	  }]
	}`)
	doc, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	tun := doc.Tunnels[0]
	if tun.Tag != "tunnel-0" {
		t.Errorf("tag = %q, want tunnel-0", tun.Tag)
	}
	if tun.Server != "vpn.example.com:500" {
		t.Errorf("server = %q, want vpn.example.com:500", tun.Server)
	}
	if tun.Listen != "127.0.0.1:1080" {
		t.Errorf("listen = %q, want 127.0.0.1:1080", tun.Listen)
	}
	if tun.RemoteID != "vpn.example.com" {
		t.Errorf("remote_id = %q, want the hostname", tun.RemoteID)
	}
	if tun.LocalID != "alice" {
		t.Errorf("local_id = %q, want the username", tun.LocalID)
	}
	if tun.MaxConns != defaultMaxConns {
		t.Errorf("max_conns = %d, want %d", tun.MaxConns, defaultMaxConns)
	}
	if tun.Idle != defaultIdle.String() || tun.Timeout != defaultTimeout.String() {
		t.Errorf("timers = %q/%q, want %q/%q", tun.Idle, tun.Timeout, defaultIdle, defaultTimeout)
	}

	spec, err := tun.spec()
	if err != nil {
		t.Fatalf("spec: %v", err)
	}
	if spec.AuthMode != "eap" || spec.Username != "alice" || spec.Password != "s3cret" {
		t.Errorf("spec auth = %+v, want eap/alice/<password>", spec)
	}
	if spec.Idle != defaultIdle || spec.Timeout != defaultTimeout {
		t.Errorf("spec timers = %v/%v", spec.Idle, spec.Timeout)
	}
}

func TestConfigResolvesSecretsFromTheEnvironment(t *testing.T) {
	t.Setenv("CRIMSONX_TEST_USER", "bob")
	t.Setenv("CRIMSONX_TEST_PASS", "hunter2")
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com:4500",
	    "auth": {
	      "mode": "eap",
	      "username": "env:CRIMSONX_TEST_USER",
	      "password": "env:CRIMSONX_TEST_PASS"
	    }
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
	if spec.Username != "bob" || spec.Password != "hunter2" {
		t.Fatalf("secrets = %q/%q, want bob/hunter2", spec.Username, spec.Password)
	}
	if spec.Server != "vpn.example.com:4500" {
		t.Fatalf("server = %q, want the explicit port", spec.Server)
	}
}

func TestConfigRejectsAMissingSecretEnv(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "auth": { "username": "env:CRIMSONX_DOES_NOT_EXIST", "password": "x" }
	  }]
	}`)
	doc, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if _, err := doc.Tunnels[0].spec(); err == nil {
		t.Fatal("a missing secret env var must be an error, not an empty credential")
	}
}

func TestConfigRejectsBothAuthModes(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "auth": { "username": "alice", "password": "x", "psk": "shared" }
	  }]
	}`)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("username/password together with a psk must be rejected")
	}
}

func TestConfigRejectsAPublicListenerWithoutAuth(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "listen": "0.0.0.0:1080",
	    "auth": { "username": "alice", "password": "x" }
	  }]
	}`)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("a non-loopback listener without socks_auth must be rejected")
	}
}

func TestConfigAcceptsAPublicListenerWithAuth(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "listen": "0.0.0.0:1080",
	    "socks_auth": "user:pass",
	    "auth": { "username": "alice", "password": "x" }
	  }]
	}`)
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
}

func TestConfigRejectsUnknownFields(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "auth": { "username": "alice", "password": "x" },
	    "listne": "127.0.0.1:1080"
	  }]
	}`)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("a misspelled key must fail loudly instead of being ignored")
	}
}

func TestConfigRejectsDuplicateTagsAndBadValues(t *testing.T) {
	cases := map[string]string{
		"duplicate tags": `{"tunnels":[
			{"tag":"a","server":"vpn.example.com","auth":{"username":"u","password":"p"}},
			{"tag":"a","server":"vpn2.example.com","auth":{"username":"u","password":"p"}}]}`,
		"tiny mtu": `{"tunnels":[{"server":"vpn.example.com","mtu":100,
			"auth":{"username":"u","password":"p"}}]}`,
		"bad duration": `{"tunnels":[{"server":"vpn.example.com","idle":"ten minutes",
			"auth":{"username":"u","password":"p"}}]}`,
		"no tunnels": `{"tunnels":[]}`,
		"bad bind": `{"tunnels":[{"server":"vpn.example.com","bind":"not-an-ip",
			"auth":{"username":"u","password":"p"}}]}`,
	}
	for name, body := range cases {
		path := writeConfig(t, body)
		if _, err := loadConfig(path); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSpecParsesTimers(t *testing.T) {
	path := writeConfig(t, `{
	  "tunnels": [{
	    "server": "vpn.example.com",
	    "idle": "30s", "timeout": "20s", "rekey": "1h", "ike_rekey": "2h", "dpd": "15s",
	    "auth": { "mode": "psk", "psk": "shared" }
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
	if spec.AuthMode != "psk" || spec.PSK != "shared" {
		t.Fatalf("auth = %q psk=%q", spec.AuthMode, spec.PSK)
	}
	want := map[string]struct{ got, want time.Duration }{
		"idle":      {spec.Idle, 30 * time.Second},
		"timeout":   {spec.Timeout, 20 * time.Second},
		"rekey":     {spec.Rekey, time.Hour},
		"ike_rekey": {spec.IKERekey, 2 * time.Hour},
		"dpd":       {spec.DPD, 15 * time.Second},
	}
	for name, cmp := range want {
		if cmp.got != cmp.want {
			t.Errorf("%s = %v, want %v", name, cmp.got, cmp.want)
		}
	}
}
