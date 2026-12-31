<#
.SYNOPSIS
    Reproducible validation for the release clean-Git-tree guard.

.DESCRIPTION
    Uses disposable Git repositories only; never inspects or mutates the real
    repository's index or artifacts.

    Checks:
      A. clean committed repository -> passes
      B. ignored build output present -> still passes
      C. modified tracked file -> fails
      D. staged change -> fails
      E. untracked file -> fails
      F. non-Git directory -> fails
      G. empty repository with no HEAD -> fails
      H. New-PathVeerRelease.ps1 on a dirty tree -> refuses BEFORE allocating
         the release output directory

.EXAMPLE
    pwsh -NoProfile -File tools/Test-PathVeerReleaseCleanTreeGuard.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$Guard = Join-Path $PSScriptRoot 'Assert-PathVeerCleanGitTree.ps1'
$ReleaseTool = Join-Path $PSScriptRoot 'New-PathVeerRelease.ps1'
if (-not (Test-Path -LiteralPath $Guard)) { Write-Error "missing $Guard"; exit 1 }
if (-not (Test-Path -LiteralPath $ReleaseTool)) { Write-Error "missing $ReleaseTool"; exit 1 }

$tempRoot = Join-Path $env:TEMP ('PathVeer.CleanTreeGuard.' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

function Invoke-ReleaseGuard([string]$root) {
    $output = & pwsh -NoLogo -NoProfile -File $Guard -RepoRoot $root 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output = (($output | Out-String).Trim())
    }
}

function New-DisposableRepo([string]$name) {
    $repo = Join-Path $tempRoot $name
    New-Item -ItemType Directory -Path $repo -Force | Out-Null
    & git -C $repo init -q
    if ($LASTEXITCODE -ne 0) { throw "git init failed for $repo" }
    & git -C $repo config user.name 'PathVeer Guard Test'
    & git -C $repo config user.email 'guard-test@example.invalid'
    return $repo
}

function Add-Commit([string]$repo, [string]$message) {
    & git -C $repo add -A
    if ($LASTEXITCODE -ne 0) { throw "git add failed for $repo" }
    & git -C $repo commit -q -m $message
    if ($LASTEXITCODE -ne 0) { throw "git commit failed for $repo" }
}

$failures = [System.Collections.Generic.List[string]]::new()
function Assert-Result([string]$name, [bool]$condition, [string]$detail) {
    if ($condition) {
        Write-Host "PASS $name" -ForegroundColor Green
    } else {
        Write-Host "FAIL $name : $detail" -ForegroundColor Red
        $failures.Add($name)
    }
}

try {
    $hash = 'frozen-evidence'

    # A + B: clean committed tree; ignored build output does not dirty it.
    $clean = New-DisposableRepo 'clean'
    '.gitignore' | Set-Content -LiteralPath (Join-Path $clean '.gitignore') -Encoding ASCII
    'ignored/' | Add-Content -LiteralPath (Join-Path $clean '.gitignore') -Encoding ASCII
    'tracked' | Set-Content -LiteralPath (Join-Path $clean 'tracked.txt') -Encoding ASCII
    Add-Commit $clean 'initial'
    $r = Invoke-ReleaseGuard $clean
    Assert-Result 'A clean repo passes' ($r.ExitCode -eq 0) "exit=$($r.ExitCode) output=$($r.Output)"

    New-Item -ItemType Directory -Path (Join-Path $clean 'ignored') -Force | Out-Null
    'build-output' | Set-Content -LiteralPath (Join-Path $clean 'ignored\out.bin') -Encoding ASCII
    $r = Invoke-ReleaseGuard $clean
    Assert-Result 'B ignored output still passes' ($r.ExitCode -eq 0) "exit=$($r.ExitCode) output=$($r.Output)"

    # C: modified tracked file fails.
    'changed' | Set-Content -LiteralPath (Join-Path $clean 'tracked.txt') -Encoding ASCII
    $r = Invoke-ReleaseGuard $clean
    Assert-Result 'C modified file fails' ($r.ExitCode -ne 0 -and $r.Output -match 'clean Git working tree') "exit=$($r.ExitCode) output=$($r.Output)"
    'tracked' | Set-Content -LiteralPath (Join-Path $clean 'tracked.txt') -Encoding ASCII

    # D: staged change fails.
    'staged' | Set-Content -LiteralPath (Join-Path $clean 'staged.txt') -Encoding ASCII
    & git -C $clean add staged.txt
    $r = Invoke-ReleaseGuard $clean
    Assert-Result 'D staged change fails' ($r.ExitCode -ne 0 -and $r.Output -match 'staged\.txt') "exit=$($r.ExitCode) output=$($r.Output)"
    & git -C $clean reset -q HEAD staged.txt
    Remove-Item -LiteralPath (Join-Path $clean 'staged.txt') -Force

    # E: untracked file fails.
    'untracked' | Set-Content -LiteralPath (Join-Path $clean 'untracked.txt') -Encoding ASCII
    $r = Invoke-ReleaseGuard $clean
    Assert-Result 'E untracked file fails' ($r.ExitCode -ne 0 -and $r.Output -match 'untracked\.txt') "exit=$($r.ExitCode) output=$($r.Output)"
    Remove-Item -LiteralPath (Join-Path $clean 'untracked.txt') -Force

    # F: non-Git directory fails.
    $nonGit = Join-Path $tempRoot 'non-git'
    New-Item -ItemType Directory -Path $nonGit -Force | Out-Null
    $r = Invoke-ReleaseGuard $nonGit
    Assert-Result 'F non-Git directory fails' ($r.ExitCode -ne 0) "exit=$($r.ExitCode) output=$($r.Output)"

    # G: empty repository with no HEAD fails.
    $empty = New-DisposableRepo 'empty'
    $r = Invoke-ReleaseGuard $empty
    Assert-Result 'G repository without HEAD fails' ($r.ExitCode -ne 0) "exit=$($r.ExitCode) output=$($r.Output)"

    # H: real release entrypoint refuses a dirty repo before output allocation.
    $releaseRepo = New-DisposableRepo 'release'
    $releaseTools = Join-Path $releaseRepo 'tools'
    New-Item -ItemType Directory -Path $releaseTools -Force | Out-Null
    Copy-Item -LiteralPath $ReleaseTool -Destination (Join-Path $releaseTools 'New-PathVeerRelease.ps1')
    Copy-Item -LiteralPath $Guard -Destination (Join-Path $releaseTools 'Assert-PathVeerCleanGitTree.ps1')
    'tracked' | Set-Content -LiteralPath (Join-Path $releaseRepo 'tracked.txt') -Encoding ASCII
    Add-Commit $releaseRepo 'initial'
    'dirty' | Set-Content -LiteralPath (Join-Path $releaseRepo 'tracked.txt') -Encoding ASCII

    $releaseOut = Join-Path $tempRoot 'release-output'
    $dirtyVersion = '1.0.0-cleantree-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $releaseOutput = & pwsh -NoLogo -NoProfile -File (Join-Path $releaseTools 'New-PathVeerRelease.ps1') `
        -Version $dirtyVersion -OutputDirectory $releaseOut -Mode Development/Unsigned 2>&1
    $releaseExit = $LASTEXITCODE
    $allocated = Test-Path -LiteralPath (Join-Path $releaseOut $dirtyVersion)
    Assert-Result 'H dirty release refused before output allocation' `
        ($releaseExit -ne 0 -and -not $allocated -and (($releaseOutput | Out-String) -match 'clean')) `
        "exit=$releaseExit allocated=$allocated output=$(($releaseOutput | Out-String).Trim())"
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) {
    Write-Error ("Clean-tree guard validation failed: " + ($failures -join ', '))
    exit 1
}
Write-Host "`nALL CLEAN-TREE GUARD TESTS PASSED." -ForegroundColor Green
exit 0
