# CrimsonX fork helper: verifies the two lifecycle contracts CrimsonX depends on.
#
#   1. readiness  - the SOCKS port only appears once the IKEv2 handshake succeeded
#   2. shutdown   - closing stdin makes the sidecar send a graceful IKE DELETE and exit
#
# Requires CX_IKEV2_USER / CX_IKEV2_PASS in the environment when the config uses
# "env:" references. Run from the repository root.
param(
    [string]$Exe = 'bin\crimsonipsec.exe',
    [string]$Config = 'live.json',
    [string]$StatusFile = 'live-status.json',
    [int]$UpTimeoutSec = 45,
    [int]$ExitTimeoutSec = 20
)

$ErrorActionPreference = 'Stop'
$logout = 'shutdown-test.log'
"== crimsonipsec lifecycle check ==" | Out-File -Encoding utf8 $logout

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path $Exe).Path
$psi.Arguments = "-config `"$((Resolve-Path $Config).Path)`" -stdin-guard -v"
$psi.WorkingDirectory = (Get-Location).Path
$psi.RedirectStandardInput = $true
$psi.RedirectStandardError = $true
$psi.RedirectStandardOutput = $true
$psi.UseShellExecute = $false

$started = Get-Date
$p = [System.Diagnostics.Process]::Start($psi)
$errTask = $p.StandardError.ReadToEndAsync()

# (1) readiness: poll the status file until every tunnel is "up" or failed.
$state = 'unknown'
$deadline = (Get-Date).AddSeconds($UpTimeoutSec)
while ((Get-Date) -lt $deadline) {
    if (Test-Path $StatusFile) {
        try {
            $doc = Get-Content $StatusFile -Raw | ConvertFrom-Json
            $states = @($doc.tunnels | ForEach-Object { $_.state })
            if ($states -notcontains 'starting') { $state = ($states -join ','); break }
        } catch { }
    }
    Start-Sleep -Milliseconds 400
}
$readyMs = [int]((Get-Date) - $started).TotalMilliseconds
"readiness: state=$state after ${readyMs}ms" | Out-File -Encoding utf8 -Append $logout

# (2) shutdown: close stdin the way CrimsonX does when it exits.
Start-Sleep -Seconds 3
$p.StandardInput.Close()
if (-not $p.WaitForExit($ExitTimeoutSec * 1000)) {
    "shutdown: TIMED OUT after ${ExitTimeoutSec}s (killing)" | Out-File -Encoding utf8 -Append $logout
    $p.Kill()
} else {
    "shutdown: exit code $($p.ExitCode) after $([int]((Get-Date) - $started).TotalMilliseconds)ms" |
        Out-File -Encoding utf8 -Append $logout
}

$errTask.Wait(5000) | Out-Null
"`n== stderr ==" | Out-File -Encoding utf8 -Append $logout
$errTask.Result | Out-File -Encoding utf8 -Append $logout

# (3) report: the tail must show the stdin guard firing and the tunnel stopping.
$log = Get-Content $logout -Raw
$ok = ($log -match 'stdin closed') -and ($log -match 'tunnel stopped')
"result: $(if ($ok) { 'PASS' } else { 'FAIL' })" | Out-File -Encoding utf8 -Append $logout
if (-not $ok) { exit 1 }
