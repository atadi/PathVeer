<#
.SYNOPSIS
    Regression test for the PathVeer package manifest (PS 5.1 compatible).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PackageDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$hashFile = Join-Path $PackageDirectory 'package-hashes.sha256'
if (-not (Test-Path $hashFile)) {
    throw "Missing manifest: $hashFile"
}

$checked = 0
foreach ($line in Get-Content $hashFile) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $parts = $line -split ' ', 2
    if ($parts.Count -ne 2) { throw "Malformed manifest line: $line" }
    $expected = $parts[0].Trim()
    $relative = $parts[1].Trim()
    $full = Join-Path $PackageDirectory $relative
    if (-not (Test-Path $full)) { throw "Missing packaged file: $relative" }
    $actual = (Get-FileHash -Path $full -Algorithm SHA256).Hash
    if ($actual -ne $expected) { throw "Hash mismatch: $relative" }
    $checked++
}

if ($checked -lt 1) { throw 'Manifest verified zero files' }

$packageJson = Join-Path $PackageDirectory 'package.json'
if (-not (Test-Path $packageJson)) { throw 'Missing package.json' }
$metadata = Get-Content $packageJson -Raw | ConvertFrom-Json
if ($metadata.product -ne 'PathVeer') { throw 'Unexpected product metadata' }

$serviceExe = Join-Path $PackageDirectory 'Service\PathVeer.Service.exe'
if (-not (Test-Path $serviceExe)) { throw 'Missing Service executable' }

Write-Host "PASS: $checked manifest entries verified; product=$($metadata.product); version=$($metadata.version)"