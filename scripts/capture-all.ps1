# Capture every screenshot in docs/images/. Safe to rerun: each image is replaced only when its
# capture succeeds. Prints one line per image: Captured, Skipped or Failed with the reason.
# Images are rendered from real command output or real pages; none is drawn or edited.
#   powershell -ExecutionPolicy Bypass -File scripts/capture-all.ps1
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:PYTHONPATH = $root
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $root 'simulate/.cache/ms-playwright'

$terminal = [ordered]@{
    'logtest-pass'        = @('python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'tests/test_rules.py', '-k', 'web_samples or zeek_samples or falco_samples')
    'authlog-analysis'    = @('python', 'scripts/show.py', 'authlog')
    'timeline-output'     = @('python', 'scripts/show.py', 'timeline')
    'hunt-results'        = @('python', '-m', 'tools.hunt', '--minutes', '1440', '--output-dir', 'simulate/.cache/hunts')
    'alert-tuning-table'  = @('python', '-m', 'tools.alert_volume_report', '--minutes', '1440', '--output', 'simulate/.cache/volume.json')
    'eml-analysis'        = @('python', '-m', 'tools.eml_analyzer', 'phishing-sim/emails/01-password-expiry.eml')
    'wg-show'             = @('python', 'scripts/show.py', 'wireguard')
    'iptables-rules'      = @('docker', 'exec', 'vigil-soc-lab-firewall-1', 'iptables', '-S')
    'tshark-tcp'          = @('python', 'scripts/show.py', 'tshark', 'tcp-handshake')
    'tshark-dns'          = @('python', 'scripts/show.py', 'tshark', 'dns')
    'tshark-tls'          = @('python', 'scripts/show.py', 'tshark', 'tls13-handshake', 'tls')
    'nmap-scan'           = @('python', 'scripts/show.py', 'nmap')
    'zeek-conn'           = @('python', 'scripts/show.py', 'zeek-conn')
    'falco-alerts'        = @('python', 'scripts/show.py', 'falco')
    'tests-green'         = @('python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider')
    'secret-scan'         = @('gitleaks', 'git', '--no-banner', '--no-color', '--redact', '--log-opts=--all', '.')
    'skills-report'       = @('powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'scripts/verify-skills.ps1')
}
foreach ($name in $terminal.Keys) {
    $command = $terminal[$name]
    if ($name -eq 'skills-report' -and -not (Test-Path 'scripts/verify-skills.ps1')) {
        Write-Output "Skipped ${name}: scripts/verify-skills.ps1 does not exist yet"
        continue
    }
    $output = & python scripts/terminal_shot.py $name -- @command 2>&1
    Write-Output ($output | Select-Object -Last 1)
}

& python scripts/capture_web.py 2>&1 | ForEach-Object { Write-Output $_ }
& python scripts/capture_integrations.py 2>&1 | ForEach-Object { Write-Output $_ }
& python scripts/capture_github.py 2>&1 | ForEach-Object { Write-Output $_ }
foreach ($name in 'wireshark-tcp-handshake', 'wireshark-dns', 'wireshark-tls-clienthello') {
    if (Test-Path "docs/images/$name.png") { Write-Output "Captured ${name} (taken by hand)" }
    else { Write-Output "Skipped ${name}: a manual Wireshark screenshot; steps in docs/screenshots.md" }
}
