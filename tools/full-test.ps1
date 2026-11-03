# Runs the entire module's test suite (upstream + fork) and writes fulltest.log.
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    & go test ./... -count=1 *> fulltest.log
    "fulltest_exit=$LASTEXITCODE" | Out-File -Encoding utf8 -Append fulltest.log
} finally {
    Pop-Location
}
