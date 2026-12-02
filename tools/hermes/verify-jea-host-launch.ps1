# AD-HOC verifier: proves the EXPLICIT powershell.exe host ENTERS the installer body and writes
# ResultFile/ProgressFile. Contrast to the broken wsmprovhost.exe pattern (silent no-op).
#
# NOT a committed test suite. Use only during JEA host-launch defect investigation/verification.
#
# SAFE: uses a dummy package lacking package-hashes.sha256, so the installer fails at verification
# (no service/manifest creation, no real-system side effects). Cleans up its own temp artifacts.
#
# Usage:  pwsh -NoProfile -File scripts/verify-jea-host-launch.ps1
#         pwsh -NoProfile -File scripts/verify-jea-host-launch.ps1 -InstallerPath <path>

param(
    [string]$InstallerPath = 'C:\codespace\PathVeer\tools\Install-PathVeer.ps1'
)

$ErrorActionPreference = 'Stop'
$tmp = $env:TEMP
$pkg = Join-Path $tmp ('pv-verify-pkg-' + [guid]::NewGuid().ToString('N'))
$rf  = Join-Path $tmp ('pv-verify-result-' + [guid]::NewGuid().ToString('N') + '.json')
$pf  = Join-Path $tmp ('pv-verify-prog-'   + [guid]::NewGuid().ToString('N') + '.json')

try {
    if (-not (Test-Path $InstallerPath)) { throw "Installer not found: $InstallerPath" }
    New-Item -ItemType Directory -Force $pkg | Out-Null
    # minimal valid package.json so Get-PackageVersion succeeds (installer reads .version)
    '{ "version": "9.9.9-verify" }' | Set-Content (Join-Path $pkg 'package.json')
    'FAKE' | Set-Content (Join-Path $pkg 'marker.txt')

    # Replicate the EXACT wrapper argument shape the trusted module builds.
    $psiArgs = @('-NoProfile','-File', $InstallerPath)
    $psiArgs += '-Action';            $psiArgs += 'install'
    $psiArgs += '-PackageDirectory';  $psiArgs += $pkg
    $psiArgs += '-RegisterShell';     $psiArgs += '-InstallTray'
    $psiArgs += '-ResultFile';        $psiArgs += $rf
    $psiArgs += '-ProgressFile';      $psiArgs += $pf

    Write-Host '--- EXPLICIT powershell.exe host (the FIX) ---'
    $hostExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $hostExe @psiArgs
    $code = $LASTEXITCODE

    Write-Host "CHILD_EXIT=$code"
    Write-Host "RESULT_FILE_EXISTS=$(Test-Path $rf)"
    Write-Host "PROGRESS_FILE_EXISTS=$(Test-Path $pf)"
    if (Test-Path $rf) { Write-Host ("RESULT_CONTENT=" + (Get-Content $rf -Raw)) }

    if ((Test-Path $rf) -and (Test-Path $pf) -and ($code -ne 0)) {
        Write-Host 'PASS: installer body executed and wrote result/progress (PackageVerificationFail expected for dummy pkg).'
    } else {
        Write-Host 'FAIL: body did not execute as expected (would indicate the wsmprovhost no-op pattern).'
    }
} finally {
    Remove-Item -Force $rf,$pf -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $pkg -ErrorAction SilentlyContinue
}
