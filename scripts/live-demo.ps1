[CmdletBinding()]
param(
    [string]$EnvPath = ".env",
    [string]$OutputPath = "docs/live-verification.md",
    # Optional alert file. Without it the script runs the SSH brute-force simulation and fetches the new 100100 alert.
    [string]$AlertPath = "",
    [string]$RouterScript = "wazuh/integrations/router.py",
    # Test hooks: Python scripts that stand in for the docker CLI and the alert fetch tool.
    [string]$DockerScript = "",
    [string]$FetchScript = "",
    [int]$WaitSeconds = 40,
    [string]$DockerExe = "docker"
)

# Routes one real lab alert to the live Slack and Jira services named in .env and records the result.
# Secret values are loaded into this process only and are never printed or written to the report.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$required = @('SLACK_WEBHOOK_URL', 'JIRA_URL', 'JIRA_USER', 'JIRA_API_TOKEN')
$managed = $required + @('JIRA_PROJECT_KEY', 'JIRA_ISSUE_TYPE', 'INDEXER_PASSWORD', 'WEB01_SSH_PASSWORD', 'INTEGRATION_MODE', 'PYTHONPATH')
$procedure = @(
    '',
    '## Procedure',
    '',
    '1. Put SLACK_WEBHOOK_URL, JIRA_URL, JIRA_USER and JIRA_API_TOKEN in the ignored .env file.',
    '2. Start the lab, then run `powershell -File scripts/live-demo.ps1`.',
    '3. The script runs the SSH brute-force simulation, routes the new rule 100100 alert in real mode and writes this file.'
)

function Write-Report([string[]]$Lines) {
    $dir = Split-Path -Path $OutputPath -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $body = @('# Live integration verification', '') + $Lines + @(
        '- CI runs the integration tests against mocks (INTEGRATION_MODE=mock). This file is the only live check.'
    ) + $procedure
    $full = if ([System.IO.Path]::IsPathRooted($OutputPath)) { $OutputPath } else { Join-Path (Get-Location).Path $OutputPath }
    [System.IO.File]::WriteAllLines($full, $body, (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Python([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    # Reset first: if the call never starts, an earlier exit code must not be read as this one.
    $global:LASTEXITCODE = $null
    $output = (& python @Arguments 2>$null) -join "`n"
    return @{ Output = $output; Exit = $LASTEXITCODE }
}

function Test-ExitZero($Code) { return ($null -ne $Code) -and ($Code -eq 0) }

$saved = @{}
foreach ($name in $managed) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$tempAlert = $null

try {
    $loaded = @{}
    if (Test-Path -LiteralPath $EnvPath) {
        foreach ($line in Get-Content -LiteralPath $EnvPath -Encoding UTF8) {
            if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
            $parts = $line.Split('=', 2)
            $value = $parts[1].Trim().Trim('"').Trim("'")
            if ($value) { $loaded[$parts[0].Trim()] = $value }
        }
    }

    $missing = @($required | Where-Object { -not $loaded.ContainsKey($_) })
    if ($missing.Count -gt 0) {
        Write-Report @("- Date: $date", '- Status: Not verified', "- Reason: missing in .env: $($missing -join ', ')")
        Write-Output "Live verification: Not verified (missing $($missing -join ', '))."
        exit 0
    }

    # Replace any earlier result before contacting anything, so a crash cannot leave an old Verified behind.
    Write-Report @("- Date: $date", '- Status: Failed', '- Reason: the run did not finish')

    foreach ($name in $required + @('JIRA_PROJECT_KEY', 'JIRA_ISSUE_TYPE', 'INDEXER_PASSWORD', 'WEB01_SSH_PASSWORD')) {
        if ($loaded.ContainsKey($name)) { Set-Item -Path "Env:$name" -Value $loaded[$name] }
    }
    $env:INTEGRATION_MODE = 'real'
    $env:PYTHONPATH = $root

    if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'python was not found on PATH' }
    if (-not $AlertPath) {
        if (-not $DockerScript -and -not (Get-Command $DockerExe -ErrorAction SilentlyContinue)) {
            throw 'the docker CLI was not found'
        }
        # @() keeps a one-element result an array, so + appends arguments instead of joining strings.
        $fetch = @(if ($FetchScript) { $FetchScript } else { '-m'; 'tools.fetch_latest_alert' })
        $selector = @('--rule', '100100', '--srcip', '172.30.0.6')
        $before = Invoke-Python ($fetch + $selector + @('--newest-id'))
        if (-not (Test-ExitZero $before.Exit)) { throw 'could not read the newest alert id before the simulation' }
        $beforeId = ($before.Output -split "`n")[-1].Trim()

        # The simulator gets only its own code (the same mounts as tools/lab_docker.simulator_args), so
        # .env, saved logins and .git stay outside it; its SSH password is passed by name.
        $simulation = @('run', '--rm', '--network', 'vigil-soc-lab',
            '-v', "$(Join-Path $root 'simulate'):/repo/simulate:ro",
            '-v', "$(Join-Path $root 'scripts/fetch_wordlist.py'):/repo/scripts/fetch_wordlist.py:ro",
            '-e', 'WEB01_SSH_PASSWORD',
            'vigil-lab/simulator:0.1.0', 'simulate.ssh_brute_force', '--attempts', '8')
        if ($DockerScript) {
            $sim = Invoke-Python (@($DockerScript) + $simulation)
            $simExit = $sim.Exit
        } else {
            $ErrorActionPreference = 'Continue'
            $global:LASTEXITCODE = $null
            & $DockerExe @simulation | Out-Null
            $simExit = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
        }
        if (-not (Test-ExitZero $simExit)) { throw 'the SSH brute-force simulation did not pass' }
        Start-Sleep -Seconds $WaitSeconds

        $tempAlert = Join-Path ([System.IO.Path]::GetTempPath()) "vigil-live-alert-$PID.json"
        $after = Invoke-Python ($fetch + $selector + @('--not-id', $beforeId, '--out', $tempAlert))
        if (-not (Test-ExitZero $after.Exit)) { throw 'no new rule 100100 alert was indexed after the simulation' }
        $AlertPath = $tempAlert
    }

    $alert = Get-Content -LiteralPath $AlertPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $routed = Invoke-Python @($RouterScript, $AlertPath)

    $result = $null
    try { $result = $routed.Output | ConvertFrom-Json } catch { $result = $null }
    $slack = if ($result -and $result.slack) { [string]$result.slack.status } else { 'none' }
    $jira = if ($result -and $result.jira) { [string]$result.jira.action } else { 'none' }
    $jiraKey = if ($result -and $result.jira -and $result.jira.key) { [string]$result.jira.key } else { '' }
    $jiraError = if ($result -and $result.jira -and $result.jira.error) { [string]$result.jira.error } else { '' }

    $ruleLine = "- Rule: $($alert.rule.id) on $($alert.agent.name)"
    if ((Test-ExitZero $routed.Exit) -and $slack -eq 'delivered' -and @('created', 'commented') -contains $jira) {
        Write-Report @("- Date: $date", '- Status: Verified', $ruleLine, "- Slack: $slack", "- Jira: $jira $jiraKey".TrimEnd())
        Write-Output "Live verification: Verified (Jira $jira $jiraKey)."
        exit 0
    }

    $reason = "router exit $($routed.Exit), Slack $slack, Jira $jira"
    if ($jiraError) { $reason += " ($jiraError)" }
    Write-Report @("- Date: $date", '- Status: Failed', $ruleLine, "- Reason: $reason")
    Write-Output "Live verification: Failed ($reason)."
    exit 1
}
catch {
    # The message comes from this script's own throw statements or from PowerShell, never from .env values.
    Write-Report @("- Date: $date", '- Status: Failed', "- Reason: $($_.Exception.Message)")
    Write-Output "Live verification: Failed ($($_.Exception.Message))."
    exit 1
}
finally {
    foreach ($name in $managed) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    if ($tempAlert -and (Test-Path -LiteralPath $tempAlert)) { Remove-Item -LiteralPath $tempAlert -Force }
}
