# Fail when a tracked Markdown file links an image that does not exist, or a PNG in docs/images is
# over 500 KB. Prints each problem and a summary line.
#   powershell -ExecutionPolicy Bypass -File scripts/check-readme-images.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$problems = @()
$imagePattern = '!\[[^\]]*\]\(([^)\s]+\.(png|gif|jpg|jpeg|svg))[^)]*\)|<img[^>]+src="([^"]+)"'

foreach ($file in (git ls-files '*.md')) {
    $text = Get-Content -LiteralPath $file -Raw -Encoding UTF8
    foreach ($match in [regex]::Matches($text, $imagePattern)) {
        $target = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[3].Value }
        if ($target -match '^[a-z]+://') { continue }
        $folder = Split-Path -Parent $file
        if (-not $folder) { $folder = '.' }   # files at the repository root
        $resolved = Join-Path $folder $target
        if (-not (Test-Path -LiteralPath $resolved)) {
            $problems += "missing image: $file links $target"
        }
    }
}
foreach ($png in Get-ChildItem -Path 'docs/images' -Filter '*.png' -ErrorAction SilentlyContinue) {
    if ($png.Length -gt 500KB) {
        $problems += "too large: docs/images/$($png.Name) is $([int]($png.Length / 1KB)) KB (limit 500 KB)"
    }
}

$problems | ForEach-Object { Write-Output $_ }
if ($problems.Count -gt 0) {
    Write-Output "Image check failed with $($problems.Count) problem(s)."
    exit 1
}
Write-Output 'Image check passed: every linked image exists and every PNG is under 500 KB.'
exit 0
