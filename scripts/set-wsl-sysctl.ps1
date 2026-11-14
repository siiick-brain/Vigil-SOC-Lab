[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$wsl = Get-Command 'wsl.exe' -ErrorAction Stop
$sysctlPath = '/sbin/sysctl'

& $wsl.Source --distribution docker-desktop --user root --exec $sysctlPath -w vm.max_map_count=262144
if ($LASTEXITCODE -ne 0) {
    throw 'Could not set vm.max_map_count in the Docker Desktop WSL distribution.'
}

Write-Output 'vm.max_map_count is set to 262144. The value resets after WSL or Windows restarts.'
