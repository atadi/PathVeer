# Static validation of the Phase 36.7 PowerShell installer scripts.
# PowerShell syntax check + portable checks that every identified legacy
# IranDirect string the phase expects to REMAIN is present, and that the
# developer-checkout publish path is gone from the active installer.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location $repoRoot

$powershell = $null
if (Get-Command pwsh -ErrorAction SilentlyContinue) {
    $powershell = 'pwsh'
} elseif (Get-Command powershell -ErrorAction SilentlyContinue) {
    $powershell = 'powershell'
} else {
    Write-Host 'NO_PWSH'
    exit 2
}

$files = @(
    'tools/Install-PathVeer.ps1',
    'tools/New-PathVeerPackage.ps1',
    'tools/Install-PathVeerService.ps1'
)

foreach ($f in $files) {
    $path = Join-Path $repoRoot $f
    try {
        [ScriptBlock]::Create((Get-Content -Raw -Path $path)) | Out-Null
        Write-Host "$f -> syntax=0"
    } catch {
        Write-Host "$f -> syntax=1"
        throw
    }
}

Write-Host '--- brand expectations ---'

$installer = Get-Content -Raw -Path (Join-Path $repoRoot 'tools/Install-PathVeer.ps1')

# Legacy IranDirect service handling must remain available for migration/rollback.
if ($installer -match 'IranDirect') { Write-Host 'OK legacy IranDirect handling retained' } else { Write-Host 'MISSING legacy IranDirect handling' }
if ($installer -match 'irandirect\.cmd') { Write-Host 'OK legacy CLI shim present' } else { Write-Host 'MISSING shim' }
if ($installer -match 'ProgramFiles') { Write-Host 'OK install root is ProgramFiles' } else { Write-Host 'MISSING ProgramFiles' }
# Ignore documentation comments (line and block); only executable/dev-publish
# paths are defects.
$codeOnly = $installer -replace '(?s)<#.*?#>', '' -replace '(?m)^\s*#.*$', ''
if ($codeOnly -match 'codespace') { Write-Host 'DEFECT dev path in installer' } else { Write-Host 'OK no dev path in installer' }