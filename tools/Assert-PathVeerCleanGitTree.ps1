<#
.SYNOPSIS
    Fail-closed guard: release builds require a clean Git working tree.

.DESCRIPTION
    New-PathVeerRelease.ps1 allocates immutable versioned artifacts. A build
    from uncommitted or untracked source is not source-reproducible, so this
    guard refuses before any artifact directory is created.

    Ignored build outputs (bin/, obj/, artifacts/, etc.) do not make the tree
    dirty. Normal development builds do not call this guard.

.EXAMPLE
    pwsh -NoProfile -File tools/Assert-PathVeerCleanGitTree.ps1 -RepoRoot .
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RepoRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = [System.IO.Path]::GetFullPath($RepoRoot)
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    Write-Error "Release source root does not exist: $root"
    exit 1
}

& git -C $root rev-parse --is-inside-work-tree *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Release builds require a Git working tree; '$root' is not in a Git repository."
    exit 1
}

$head = & git -C $root rev-parse --verify HEAD 2>$null
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($head)) {
    Write-Error "Release builds require a committed Git HEAD for source provenance (found no HEAD in '$root')."
    exit 1
}

$status = & git -C $root status --porcelain=v1 --untracked-files=all
if ($LASTEXITCODE -ne 0) {
    Write-Error "Unable to read Git working-tree status for '$root'."
    exit 1
}

$dirty = @($status | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($dirty.Count -gt 0) {
    Write-Error ("Release builds require a clean Git working tree. Refusing to allocate immutable release artifacts with uncommitted or untracked changes:`n" +
        ($dirty -join "`n") +
        "`nCommit the changes and build a NEW version, or build from a clean checkout.")
    exit 1
}

exit 0
