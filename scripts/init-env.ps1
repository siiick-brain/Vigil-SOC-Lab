[CmdletBinding()]
param(
    [string]$EnvironmentPath
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($EnvironmentPath)) {
    $scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
    $EnvironmentPath = Join-Path $scriptDirectory '..\.env'
}

$resolvedPath = [System.IO.Path]::GetFullPath($EnvironmentPath)
if ([System.IO.Path]::GetFileName($resolvedPath) -ne '.env') {
    throw 'The credential file must be named .env.'
}
if (Test-Path -LiteralPath $resolvedPath) {
    throw 'The .env file already exists. It was not changed.'
}

$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.*'

function Get-RandomCharacter {
    param([Parameter(Mandatory = $true)][string]$Characters)

    $buffer = New-Object byte[] 4
    $script:LabRandom.GetBytes($buffer)
    $value = [System.BitConverter]::ToUInt32($buffer, 0)
    return $Characters[[int]($value % $Characters.Length)]
}

function Get-RandomIndex {
    param([Parameter(Mandatory = $true)][int]$Maximum)

    $buffer = New-Object byte[] 4
    $script:LabRandom.GetBytes($buffer)
    $value = [System.BitConverter]::ToUInt32($buffer, 0)
    return [int]($value % $Maximum)
}

function New-LabPassword {
    $characters = New-Object 'System.Collections.Generic.List[char]'
    $characters.Add((Get-RandomCharacter 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'))
    $characters.Add((Get-RandomCharacter 'abcdefghijklmnopqrstuvwxyz'))
    $characters.Add((Get-RandomCharacter '0123456789'))
    $characters.Add((Get-RandomCharacter '.*'))

    while ($characters.Count -lt 32) {
        $characters.Add((Get-RandomCharacter $alphabet))
    }

    for ($index = $characters.Count - 1; $index -gt 0; $index--) {
        $swapIndex = Get-RandomIndex ($index + 1)
        $current = $characters[$index]
        $characters[$index] = $characters[$swapIndex]
        $characters[$swapIndex] = $current
    }

    return -join $characters.ToArray()
}

# Fake honeypot account name: a fixed prefix and 13 random lower-case letters, so it never holds
# a character the Cowrie user database treats as special.
function New-LabUsername {
    $suffix = -join (1..13 | ForEach-Object { Get-RandomCharacter 'abcdefghijklmnopqrstuvwxyz' })
    return "svc$suffix"
}

$script:LabRandom = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $lines = @(
        "INDEXER_PASSWORD=$(New-LabPassword)"
        "WAZUH_ADMIN_PASSWORD=$(New-LabPassword)"
        "WAZUH_API_PASSWORD=$(New-LabPassword)"
        "DASHBOARD_SERVICE_PASSWORD=$(New-LabPassword)"
        "AGENT_ENROLLMENT_PASSWORD=$(New-LabPassword)"
        "WEB01_SSH_PASSWORD=$(New-LabPassword)"
        "DB01_SSH_PASSWORD=$(New-LabPassword)"
        "COWRIE_LAB_USERNAME=$(New-LabUsername)"
        "COWRIE_LAB_PASSWORD=$(New-LabPassword)"
    )

    $stream = [System.IO.File]::Open(
        $resolvedPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )
    $writer = [System.IO.StreamWriter]::new($stream, [System.Text.Encoding]::ASCII)
    try {
        foreach ($line in $lines) {
            $writer.WriteLine($line)
        }
    }
    finally {
        $writer.Dispose()
    }
}
finally {
    $script:LabRandom.Dispose()
}

Write-Output 'Created .env with distinct generated passwords. Passwords were not printed.'
