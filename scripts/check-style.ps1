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
    # Skip what git ignores (local tool output, caches and virtual environments) and .git itself.
    $base = (Resolve-Path -LiteralPath $Path).Path
    $ignored = @()
    Push-Location -LiteralPath $base
    try {
        $ignored = @(git ls-files --others --ignored --exclude-standard --directory 2>$null)
    }
    catch {
        $ignored = @()
    }
    Pop-Location
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File |
        Where-Object { $_.Extension -in @('.md', '.yml', '.yaml', '.txt') } |
        Where-Object {
            $relative = $_.FullName.Substring($base.Length).TrimStart('\', '/').Replace('\', '/')
            $skip = $relative.StartsWith('.git/')
            foreach ($entry in $ignored) { if ($entry -and $relative.StartsWith($entry)) { $skip = $true; break } }
            -not $skip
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
