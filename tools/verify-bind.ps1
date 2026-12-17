param(
    [string[]]$Binds = @('-', '192.168.1.184', '192.168.100.124', '172.18.0.1'),
    [string]$Exe = 'bin\crimsonipsec.exe',
    [int]$PortBase = 18090,
    [string]$Server = 'fra-113-ike.whiskergalaxy.com:500'
)

$ErrorActionPreference = 'Stop'
$cfgPath = Join-Path (Get-Location) 'bind-config.json'
$statusPath = Join-Path (Get-Location) 'bind-status.json'
$out = Join-Path (Get-Location) 'bind-test.log'
"bind verification: $Server" | Out-File -Encoding utf8 $out

$port = $PortBase
foreach ($bind in $Binds) {
    $port++
    $bindLine = if ($bind -eq '-') { '' } else { "`"bind`": `"$bind`"," }
    $json = @"
{
  "log": { "level": "info" },
  "status_file": "$($statusPath -replace '\\','\\')",
  "tunnels": [
    {
      "tag": "bind-$port",
      "listen": "127.0.0.1:$port",
      "server": "$Server",
      $bindLine
      "timeout": "8s",
      "auth": {
        "mode": "eap",
        "username": "env:CX_IKEV2_USER",
        "password": "env:CX_IKEV2_PASS"
      }
    }
  ]
}
"@
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($cfgPath, $json, $utf8NoBom)
    Remove-Item -LiteralPath $statusPath -ErrorAction SilentlyContinue

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = (Resolve-Path $Exe).Path
    $psi.Arguments = "-config `"$cfgPath`""
    $psi.WorkingDirectory = (Get-Location).Path
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()

    $state = 'timeout'
    $deadline = (Get-Date).AddSeconds(35)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $statusPath) {
            try {
                $doc = Get-Content $statusPath -Raw | ConvertFrom-Json
                $st = $doc.tunnels[0].state
                if ($st -ne 'starting') { $state = $st; break }
            } catch { }
        }
        if ($p.HasExited) { break }
        Start-Sleep -Milliseconds 400
    }

    $doc = $null
    if (Test-Path $statusPath) { try { $doc = Get-Content $statusPath -Raw | ConvertFrom-Json } catch { } }
    $hs = if ($doc) { $doc.tunnels[0].handshake_ms } else { '' }
    $err = if ($doc) { $doc.tunnels[0].error } else { '' }
    $localIp = if ($doc) { $doc.tunnels[0].local_ip } else { '' }

    $sockets = @(& netstat -ano -p UDP) | Select-String -Pattern "\s$($p.Id)$" |
        ForEach-Object { ($_.Line -replace '^\s+', '') } | Select-Object -First 4

    "`n== bind: $(if ($bind -eq '-') { '(none - default route)' } else { $bind }) ==" | Out-File -Encoding utf8 -Append $out
    "state=$state handshake_ms=$hs inner_ip=$localIp" | Out-File -Encoding utf8 -Append $out
    if ($err) { "error=$err" | Out-File -Encoding utf8 -Append $out }
    foreach ($s in $sockets) { "socket: $s" | Out-File -Encoding utf8 -Append $out }

    if (-not $p.HasExited) { $p.Kill() }
    $p.WaitForExit(5000) | Out-Null
    $errTask.Wait(2000) | Out-Null
    $stderr = $errTask.Result
    if ($stderr) {
        ($stderr -split "`n" | Where-Object { $_ -match 'tunnel (up|failed)|bind|dial' } |
            Select-Object -First 3) | ForEach-Object { "log: $($_.Trim())" | Out-File -Encoding utf8 -Append $out }
    }
}

Remove-Item -LiteralPath $cfgPath -ErrorAction SilentlyContinue
"`ndone" | Out-File -Encoding utf8 -Append $out
