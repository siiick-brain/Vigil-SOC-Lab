# Final skills gate: 23 checks from the project brief, each Pass, Fail or Not verified with a reason.
# Writes artifacts/skills-report.md and docs/skills-evidence.md. With -Strict only a Fail changes the
# exit code; Not verified rows stay visible. Run it with the lab up for the live checks.
#   powershell -ExecutionPolicy Bypass -File scripts/verify-skills.ps1 [-Strict]
param([switch]$Strict)
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:PYTHONPATH = $root
$arguments = @('-m', 'tools.verify_skills')
if ($Strict) { $arguments += '--strict' }
& python @arguments
exit $LASTEXITCODE
