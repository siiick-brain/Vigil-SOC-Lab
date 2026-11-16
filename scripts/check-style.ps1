[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path
)

$ErrorActionPreference = 'Stop'
$failureCount = 0
$warningCount = 0
$emDash = [char]0x2014
$enDash = [char]0x2013

if (-not (Test-Path -LiteralPath $Path)) {
    throw "Style check path does not exist: $Path"
}

$targets = Get-Item -LiteralPath $Path
if ($targets.PSIsContainer) {
    # Generated tool output is not project prose.
    $skipDirs = @('.git', '.claude', 'graphify-out', '.venv', 'venv', 'node_modules', '.pytest_cache', '.hypothesis', '.mypy_cache', '.ruff_cache')
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File |
        Where-Object { $_.Extension -in @('.md', '.yml', '.yaml', '.txt') } |
        Where-Object {
            $parts = $_.FullName.Substring((Resolve-Path -LiteralPath $Path).Path.Length).Split([char[]]@('\', '/'))
            -not ($parts | Where-Object { $_ -in $skipDirs })
        }
}
else {
    $files = @($targets)
}

foreach ($file in $files) {
    $insideFence = $false
    $lineNumber = 0
    foreach ($line in Get-Content -LiteralPath $file.FullName -Encoding UTF8) {
        $lineNumber++
        if ($file.Extension -eq '.md' -and $line -match '^\s*(```|~~~)') {
            $insideFence = -not $insideFence
            continue
        }
        if ($insideFence) {
            continue
        }

        $violations = @()
        if ($line.Contains([string]$emDash)) {
            $violations += 'em dash'
        }
        if ($line.Contains([string]$enDash)) {
            $violations += 'en dash'
        }
        if ($line -match '(?i)\band,') {
            $violations += 'and,'
        }
        foreach ($violation in $violations) {
            Write-Output "FAIL: $($file.FullName):$lineNumber contains $violation"
            $failureCount++
        }

        if ($line -match ',\s+and\b') {
            Write-Output "WARN: $($file.FullName):$lineNumber has a comma before and"
            $warningCount++
        }
    }
}

if ($failureCount -gt 0) {
    Write-Output "Style check failed with $failureCount failure(s) and $warningCount warning(s)."
    exit 1
}

Write-Output "Style check passed with $warningCount warning(s)."
