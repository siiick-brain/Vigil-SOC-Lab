# End-to-end run on the local lab. Runs every simulation, waits for each expected alert in the
# indexer, routes it to local Slack and Jira mocks and writes docs/e2e-results.md.
#   powershell -ExecutionPolicy Bypass -File scripts/e2e.ps1 [-TimeoutSeconds 120]
# Needs the lab running (docker compose up) and the simulator image built. Contacts only lab
# containers on the internal network and a mock server on 127.0.0.1.
param(
    [int]$TimeoutSeconds = 120
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$running = docker compose --env-file .env -f lab/compose.yml ps --services --filter status=running
foreach ($service in 'manager', 'indexer', 'web01', 'firewall', 'nginx', 'cowrie') {
    if ($running -notcontains $service) {
        Write-Error "The lab $service container is not running. Start the lab first."
    }
}
# Windows PowerShell 5.1 can turn native stderr into an error under 'Stop', so check with 'Continue'.
$ErrorActionPreference = 'Continue'
$null = docker image inspect vigil-lab/simulator:0.1.0 2>&1
$imageMissing = $LASTEXITCODE -ne 0
$ErrorActionPreference = 'Stop'
if ($imageMissing) {
    Write-Error 'The simulator image vigil-lab/simulator:0.1.0 is missing. Build it with: docker build -t vigil-lab/simulator:0.1.0 lab/simulator'
}

$env:PYTHONPATH = $root
$env:VIGIL_E2E_TIMEOUT = "$TimeoutSeconds"
python -m tools.e2e
$code = $LASTEXITCODE
Write-Output "End-to-end run finished with exit code $code; see docs/e2e-results.md."
exit $code
