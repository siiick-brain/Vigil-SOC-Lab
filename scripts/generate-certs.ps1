[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$docker = Get-Command 'docker.exe' -ErrorAction Stop
$volumeNames = @(
    'vigil_wazuh_certs_indexer',
    'vigil_wazuh_certs_manager',
    'vigil_wazuh_certs_dashboard'
)

foreach ($volumeName in $volumeNames) {
    & $docker.Source volume create $volumeName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create Docker volume $volumeName."
    }
}

$generator = Join-Path $repositoryRoot 'scripts\certs\generate.sh'
$forceValue = '0'
if ($Force) {
    $forceValue = '1'
}
& $docker.Source run --rm `
    --env "FORCE_CERTIFICATE_REGENERATION=$forceValue" `
    --volume 'vigil_wazuh_certs_indexer:/indexer-certs' `
    --volume 'vigil_wazuh_certs_manager:/manager-certs' `
    --volume 'vigil_wazuh_certs_dashboard:/dashboard-certs' `
    --volume "${generator}:/generate.sh:ro" `
    --entrypoint /bin/sh `
    alpine:3.22.1@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 `
    -c 'apk add --no-cache openssl >/dev/null && /bin/sh /generate.sh'
if ($LASTEXITCODE -ne 0) {
    throw 'Certificate generation failed in the named Docker volumes.'
}
