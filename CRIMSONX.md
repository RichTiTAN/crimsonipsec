# CrimsonX fork: crimsonipsec

This repository is a fork of [n0madic/go-ipsec](https://github.com/n0madic/go-ipsec) (MIT) with the CrimsonX `crimsonipsec` engine added on top of upstream `master`.

- `cmd/crimsonipsec/` - multi-tunnel IKEv2 sidecar the CrimsonX app runs: SOCKS5 TCP + UDP ASSOCIATE, multiple tunnels from a JSON config, per-config adapter binding, an `upstream` SOCKS5 dialer, a status file and a stdin guard. See [cmd/crimsonipsec/README.md](cmd/crimsonipsec/README.md).
- `tools/verify-bind.ps1` - local verification script for adapter binding.

Build the binary CrimsonX ships:

```powershell
go build -trimpath -ldflags "-s -w" -o bin\crimsonipsec.exe .\cmd\crimsonipsec
```
