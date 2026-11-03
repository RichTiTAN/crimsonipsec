# crimsonipsec — CrimsonX's IKEv2 engine

A **fork** of [`n0madic/go-ipsec`](https://github.com/n0madic/go-ipsec) (MIT) that turns
upstream's single-tunnel `ipsec2socks` CLI into the multi-tunnel engine CrimsonX drives.
Everything upstream does still works; this document covers only what the fork adds and how
it was verified.

```
CrimsonX (xray SOCKS outbound) ──SOCKS5 (TCP + UDP)──▶ crimsonipsec ──IKEv2/ESP──▶ VPN server
```

## Why a fork

| Upstream `ipsec2socks` | What CrimsonX needs | Fork |
|---|---|---|
| CONNECT only (no `UDP ASSOCIATE`) | QUIC/games/VoIP/DNS must reach the tunnel | **implemented** (`socks5_udp.go`) |
| one tunnel per process, flags only | N tunnels per group, JSON config | **implemented** (`config.go`, `main.go`) |
| no adapter pinning | per-config adapter binding | **implemented** (`bind.go` → `ipsec.Config.Transport`) |
| opaque readiness | "port open == tunnel up" + visible ports/inner IPs | **implemented** (listener after handshake, `-status`) |
| no parent-death handling | don't leak tunnels when the GUI dies | **implemented** (`shutdown_on_stdin_eof`) |

Upstream's `cmd/ipsec2socks` is untouched, so `git rebase upstream/master` stays cheap.

## Build

```powershell
# the Windows binary CrimsonX ships as Data\ipsec\crimsonipsec.exe
go build -trimpath -ldflags "-s -w" -o bin\crimsonipsec.exe ./cmd/crimsonipsec

# diagnostic helper: proves UDP works through any SOCKS5 proxy
go build -o bin\udpcheck.exe ./tools/udpcheck

# or: .\tools\build-windows.ps1
```

## Usage

```powershell
crimsonipsec -config ipsec.json [-v] [-status path] [-stdin-guard] [-check] [-version]
```

| Flag | Meaning |
|---|---|
| `-config` | path to the JSON document (default `ipsec.json`) |
| `-v` | debug logging to stderr (one `slog` text line per event) |
| `-status` | override the document's `status_file` |
| `-stdin-guard` | exit when stdin closes (the parent died) |
| `-check` | validate the document, print the resolved tunnels, exit |
| `-version` | print the version, exit |

Exit codes: `0` clean, `1` config/usage error, `2` every tunnel failed, `3` some failed.

## Config document

```jsonc
{
  "log": { "level": "info" },              // debug | info | warn | error
  "status_file": "status.json",            // atomic rewrite on every state change
  "shutdown_on_stdin_eof": true,           // GUI died -> graceful IKE DELETE
  "tunnels": [
    {
      "tag": "tunnel-0",
      "listen": "127.0.0.1:18080",         // bound only AFTER the handshake succeeds
      "server": "vpn.example.com",         // host[:port], port defaults to 500
      "bind": "192.168.1.184",             // optional: source address for the outer UDP socket
      "auth": { "mode": "eap", "username": "alice", "password": "env:CX_PASS" },
      // or: "auth": { "mode": "psk", "psk": "env:CX_PSK" }
      "remote_id": "vpn.example.com",      // defaults to the server host
      "local_id": "alice",                 // defaults to the EAP username
      "ca_file": "ca.pem",                 // or "ca_pem": "-----BEGIN CERTIFICATE-----…";
                                           //   omit both to trust the system roots
      "dns": "1.1.1.1",
      "mtu": 1400,
      "idle": "10m", "timeout": "45s", "rekey": "1h", "ike_rekey": "4h", "dpd": "30s",
      "max_conns": 1024, "socks_auth": "user:pass"
    }
  ]
}
```

A typo fails fast: unknown keys are rejected (`DisallowUnknownFields`), `auth` must be
exactly one of EAP-MSCHAPv2 (`username` + `password`) or `psk`, `mtu` below 576, duplicate
`tag`s, unparsable durations and non-IP `bind` values are errors, and a non-loopback
`listen` requires `socks_auth` (an open relay onto a VPN is never sane).

Credentials never have to hit the disk: `"env:NAME"` reads an environment variable and
`"file:PATH"` reads a file (trailing newline trimmed). The GUI uses `env:`.

## Status file

```json
{
  "pid": 26092,
  "started": "2026-11-03T16:51:29.28Z",
  "tunnels": [
    { "tag": "plain", "state": "up", "server": "vpn.example.com:500",
      "listen": "127.0.0.1:18081", "auth": "eap",
      "local_ip": "10.186.53.134", "dns": ["10.255.255.3"],
      "handshake_ms": 1739, "updated": "2026-11-03T16:51:31.02Z" }
  ]
}
```

`state` runs `starting` → `up` → `stopped`, or `failed` with an `error` string.

## SOCKS5 surface

| Command | Behaviour |
|---|---|
| `CONNECT` (0x01) | TCP through the tunnel; domains resolved by the tunnel's resolver |
| `UDP ASSOCIATE` (0x03) | RFC 1928 §7 relay: per-target tunnel socket, idle reaping, `FRAG` dropped, foreign sources rejected |
| `BIND` (0x02) | `0x07 command not supported` |

The UDP relay dials the netstack with `Client.DialContext(ctx, "udp", ip:port)`, so a
datagram becomes ESP exactly like a TCP stream does.

## Verified

Offline (`go test ./cmd/crimsonipsec`, no network):

| Test | Covers |
|---|---|
| `TestUDPAssociateRoundTrip` | datagram in → relay → destination → reply with a correct header |
| `TestUDPAssociateResolvesDomainsInTheTunnel` | `ATYP=domain` resolved by the proxy, not the client |
| `TestUDPAssociateDropsFragments` | `FRAG != 0` dropped |
| `TestUDPAssociateRejectsForeignSources` | only the associating client can inject |
| `TestUDPAssociateEndsWithControlConnection` | RFC 1928 association lifetime |
| `TestConnectStillWorks` | the CONNECT path survived the refactor |
| `TestBindDialerPinsTheLocalAddress` | pinned source address, unconnected socket, `WriteTo`/`ReadFrom` |
| `TestConfig*` | defaults, `env:` secrets, EAP xor PSK, unknown keys, listener policy |

Live (Windows 11, real IKEv2 provider, EAP-MSCHAPv2, `aes256gcm16`, NAT-T on 4500):

| Check | Result |
|---|---|
| handshake | `IKE_AUTH established` with inner IP + pushed DNS, 1.4–2.2 s |
| TCP | `curl --socks5-hostname` → egress IP changed (`217.138.216.109` → `37.120.146.80`) |
| **UDP to a public resolver** | 3/3 answers from `1.1.1.1:53` (124–236 ms) |
| **UDP to the VPN's private resolver** (`10.255.255.3`) | 2/2 answers — that address only exists inside the tunnel |
| multi-tunnel | two tunnels in one process; both ports served TCP and UDP |
| adapter binding | `bind=192.168.1.184` tunnel established and carried TCP + UDP |
| readiness / shutdown | socks port appears after the handshake (~1.8 s); closing stdin sends the graceful `DELETE`, exit 0 |

`tools/verify-shutdown.ps1` reproduces the readiness/shutdown half; `tools/udpcheck`
reproduces the UDP half against any SOCKS5 proxy.

## Known limits (inherited)

* EAP-MSCHAPv2 and PSK only — **no EAP-TLS / client certificates**, no OCSP/CRL checking.
* NAT-T (UDP 4500) is mandatory; a server that blocks 4500 cannot be used.
* Initiator only; no MOBIKE.
* One `Write` is one datagram; anything above the inner MTU may fragment or drop (logged once).

## A note for CrimsonX

A tunnel can look `up` while its ESP is silently dropped by the far end (a provider that
kills a duplicate session, an expired NAT mapping). The status file is *startup* state:
keep probing through the socks port (as `TunnelHopProbe` already does) and treat a failed
probe as "restart the engine". During verification one of two concurrent sessions to the
same account died silently — TCP then UDP stopped answering while `state` still said `up`.

