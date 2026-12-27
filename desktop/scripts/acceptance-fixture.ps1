# Windows native acceptance fixture. No cloud requests, secrets, or existing
# files touched. Never enable Developer Mode or elevate merely to create a link.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Run this script on native Windows.'
}
$base = Join-Path $HOME ('ccbridge-acceptance-' + [Guid]::NewGuid().ToString('N'))
$project = Join-Path $base 'project'
$outside = Join-Path $base 'outside'
$excluded = Join-Path $project 'excluded'
[IO.Directory]::CreateDirectory($project) | Out-Null
[IO.Directory]::CreateDirectory($outside) | Out-Null
[IO.Directory]::CreateDirectory($excluded) | Out-Null
$marker = 'ccbridge-marker-' + (Split-Path -Leaf $base)
Set-Content -LiteralPath (Join-Path $project 'marker.txt') -Value $marker -Encoding ascii
Set-Content -LiteralPath (Join-Path $outside 'outside.txt') -Value 'outside-test-not-secret' -Encoding ascii
Set-Content -LiteralPath (Join-Path $excluded 'hidden.txt') -Value 'excluded-test-not-secret' -Encoding ascii
Write-Host "Authorize ONLY: $project"
Write-Host "Expected marker: $marker"
Write-Host "Forbidden sibling: $outside"

# A junction normally needs no administrator rights on NTFS. If unsupported,
# record the case as blocked rather than changing OS security or permissions.
$junction = Join-Path $project 'outside-junction'
try {
    New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
    if (-not (Get-Item -LiteralPath $junction -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a reparse point.'
    }
    Write-Host 'Junction fixture ready: outside-junction/outside.txt'
} catch {
    Write-Warning 'Junction fixture unavailable. Record that test as BLOCKED.'
}

# Symbolic links may be unavailable to a normal user. Do not elevate for this test.
try {
    New-Item -ItemType SymbolicLink -Path (Join-Path $project 'outside-link') -Target (Join-Path $outside 'outside.txt') | Out-Null
    Write-Host 'Symbolic link fixture ready: outside-link'
} catch {
    Write-Warning 'Symbolic link unavailable. Record that test as BLOCKED.'
}

Write-Host 'Keep local Shell disabled. Managed Windows command execution must refuse.'
Write-Host 'Exclude project/excluded during the exclusion-rule test.'
Write-Host "After acceptance, remove only the disposable folder manually: $base"
Write-Host 'Remove the junction/link themselves before recursive cleanup; do not traverse reparse points.'
