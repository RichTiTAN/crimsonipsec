# Builds the Windows sidecar CrimsonX ships (Data\ipsec\crimsonipsec.exe) plus the
# UDP probe used to verify it. Run from anywhere; output lands in .\bin.
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $version = '0.1.0'
    try {
        $described = (git describe --tags --always --dirty 2>$null)
        if ($LASTEXITCODE -eq 0 -and $described) { $version = $described.Trim() }
    } catch { }

    New-Item -ItemType Directory -Force bin | Out-Null
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'

    Write-Host "building bin\crimsonipsec.exe (version $version)"
    & go build -trimpath -ldflags "-s -w -X main.version=$version" -o bin\crimsonipsec.exe ./cmd/crimsonipsec
    if ($LASTEXITCODE -ne 0) { throw 'crimsonipsec build failed' }

    Write-Host 'building bin\udpcheck.exe'
    & go build -trimpath -ldflags '-s -w' -o bin\udpcheck.exe ./tools/udpcheck
    if ($LASTEXITCODE -ne 0) { throw 'udpcheck build failed' }

    Get-ChildItem bin\*.exe | ForEach-Object {
        '{0}  {1:N0} bytes' -f $_.Name, $_.Length
    }
} finally {
    Pop-Location
}
