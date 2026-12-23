# Phase 5A.2 (P7) fault-injection tests for the REAL installer control flow.
#
# Parent mode orchestrates one child pwsh process per scenario (the installer
# calls `exit`, so each scenario needs its own process). Every scenario uses an
# isolated temp root and overridden Service functions - the operator's real
# installation is never touched, and no real SCM operation ever runs.
#
# Usage: pwsh -NoProfile -File InstallerTransactionTests.ps1
[CmdletBinding()]
param(
    [switch]$Child,
    [string]$Scenario,
    [string]$Root
)

$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\..\tools\Install-PathVeer.ps1'

# ---------------------------------------------------------------- child mode
if ($Child) {
    . ([IO.Path]::GetFullPath($scriptPath)) -DefinitionOnly

    $InstallRoot = Join-Path $Root 'ProgramFiles\PathVeer'
    $ServiceDir  = Join-Path $InstallRoot 'Service'
    $CliDir      = Join-Path $InstallRoot 'Cli'
    $TrayDir     = Join-Path $InstallRoot 'Tray'
    $StagingDir  = Join-Path $InstallRoot '.staging'
    $ManifestPath = Join-Path $InstallRoot 'install-manifest.json'
    $LockPath    = Join-Path $InstallRoot '.installer.lock'
    $TransactionPath = Join-Path $InstallRoot '.install-transaction.json'
    $RollbackRoot = Join-Path $InstallRoot '.rollback'

    $script:ServiceState = 'Stopped'
    $script:HeldLock = $null
    $script:Fault = $env:PV_FAULT
    $script:MoveCalls = 0
    $script:TrayLaunches = 0

    # --- fakes: no real SCM, no real paths outside $Root ------------------
    function Assert-Administrator { }
    function Test-ServiceExists { param($Name) return $script:ServiceState -ne 'Absent' }
    function Get-Service {
        param([string]$Name)
        $svc = [pscustomobject]@{ Name = $Name; Status = $script:ServiceState }
        $svc | Add-Member -MemberType ScriptMethod -Name WaitForStatus -Value { param($status, $timeout) } -Force
        return $svc
    }
    function Start-Service { param($Name) if ($script:Fault -eq 'start') { throw 'injected: service start failure' }; $script:ServiceState = 'Running' }
    function Stop-Service { param($Name, [switch]$Force) $script:ServiceState = 'Stopped' }
    function Stop-ServiceAndVerify { param($Name, $Label) $script:ServiceState = 'Stopped' }
    function Stop-InstalledTrayIfRunning { }
    function Set-PathVeerService { }
    function Add-CliToPath { }
    function Remove-CliFromPath { }
    function Remove-TrayStartupEntry { }
    function Unregister-Uninstall { }
    function New-StartMenuEntries { }
    function New-CliCompatibilityShim { }
    function Set-TrayStartupEntry { $script:TrayLaunches++ }
    function Set-TrayStartupEntryQuiet { }
    function Test-PackageIntegrity { param($Directory) if ($script:Fault -eq 'package') { throw 'injected: invalid package' } }
    function Test-NewInstallReadiness {
        if ($script:Fault -eq 'readiness') { return @{ Healthy = $false; Reason = 'injected readiness failure' } }
        return @{ Healthy = $true; Reason = 'fake ready' }
    }
    function Write-InstallManifest {
        param($Version, $LegacyMigrated, $PreviousVersion)
        if ($script:Fault -eq 'manifest') { throw 'injected: manifest commit failure' }
        @{ productVersion = $Version; upgradedFromVersion = $PreviousVersion } |
            ConvertTo-Json | Set-Content -Path $ManifestPath -Encoding UTF8
    }
    function Write-ProgressRecord { param($Stage, $Message) }
    function Write-ResultRecord { param([bool]$Success, $Category, $Message) "$Success|$Category" | Set-Content (Join-Path $Root 'result.txt') }
    function Add-CliToPathQuiet { }

    function Move-InstallItem {
        param($Source, $Destination)
        $script:MoveCalls++
        if ($script:Fault -eq 'activate' -and $script:MoveCalls -eq 2) { throw 'injected: activation failure' }
        if ($script:Fault -eq 'rollback') {
            # First moves (activation) succeed; rollback moves fail.
            if ($script:MoveCalls -gt 3) { throw 'injected: rollback failure' }
        }
        Move-Item -LiteralPath $Source -Destination $Destination -Force
    }

    function Get-InstalledVersionReadOnly { }

    # --- fixtures --------------------------------------------------------
    $package = Join-Path $Root 'package'
    foreach ($component in @('Service', 'Cli', 'Tray')) {
        New-Item -ItemType Directory -Path (Join-Path $package $component) -Force | Out-Null
        Set-Content (Join-Path $package "$component\PathVeer.$component.exe") "new-$component"
    }
    @{ Logging = @{ LogLevel = @{ Default = 'Information' } }; CustomRoutes = @{ DnsTimeout = '00:00:05' } } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $package 'Service\appsettings.json')
    @{ product = 'PathVeer'; version = '2.0.0' } | ConvertTo-Json | Set-Content (Join-Path $package 'package.json')
    "x  placeholder" | Set-Content (Join-Path $package 'package-hashes.sha256')

    if ($Scenario -in @('success-upgrade', 'invalid-package', 'activate-failure', 'readiness-failure', 'start-failure', 'manifest-failure', 'rollback-failure')) {
        # Existing 1.0.0 installation with custom configuration.
        $script:ServiceState = 'Running'
        foreach ($component in @('Service', 'Cli', 'Tray')) {
            New-Item -ItemType Directory -Path (Join-Path $InstallRoot $component) -Force | Out-Null
            Set-Content (Join-Path $InstallRoot "$component\PathVeer.$component.exe") "old-$component"
        }
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
        @{ Cloud = @{ BaseUrl = 'https://custom.example' }; Keep = 'me' } |
            ConvertTo-Json -Depth 5 | Set-Content (Join-Path $ServiceDir 'appsettings.json')
    }

    if ($Scenario -eq 'repair-no-redirect') {
        $script:ServiceState = 'Stopped'
    $script:HeldLock = $null
        New-Item -ItemType Directory -Path $ServiceDir -Force | Out-Null
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
    }

    if ($Scenario -eq 'concurrent-lock') {
        New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
        $script:HeldLock = [IO.File]::Open(
            $LockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }

    if ($Scenario -eq 'interrupted-precommit') {
        $script:ServiceState = 'Running'
        $txRollback = Join-Path $RollbackRoot 'tx-interrupted'
        foreach ($component in @('Service', 'Cli', 'Tray')) {
            New-Item -ItemType Directory -Path (Join-Path $InstallRoot $component) -Force | Out-Null
            Set-Content (Join-Path $InstallRoot "$component\PathVeer.$component.exe") 'partial-new'
            New-Item -ItemType Directory -Path (Join-Path $txRollback $component) -Force | Out-Null
            Set-Content (Join-Path $txRollback "$component\PathVeer.$component.exe") "old-$component"
        }
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
        @{
            id = 'tx-interrupted'; startedAtUtc = (Get-Date).ToUniversalTime().ToString('O')
            previousVersion = '1.0.0'; targetVersion = '1.5.0'
            rollbackDir = $txRollback; stagingDir = $StagingDir
            serviceWasRunning = $true; phase = 'activating'; committed = $false
        } | ConvertTo-Json | Set-Content $TransactionPath
    }

    if ($Scenario -eq 'interrupted-postcommit') {
        $script:ServiceState = 'Running'
        foreach ($component in @('Service', 'Cli', 'Tray')) {
            New-Item -ItemType Directory -Path (Join-Path $InstallRoot $component) -Force | Out-Null
            Set-Content (Join-Path $InstallRoot "$component\PathVeer.$component.exe") 'committed-new'
        }
        @{ productVersion = '1.5.0' } | ConvertTo-Json | Set-Content $ManifestPath
        $txRollback = Join-Path $RollbackRoot 'tx-committed'
        New-Item -ItemType Directory -Path $txRollback -Force | Out-Null
        @{
            id = 'tx-committed'; startedAtUtc = (Get-Date).ToUniversalTime().ToString('O')
            previousVersion = '1.0.0'; targetVersion = '1.5.0'
            rollbackDir = $txRollback; stagingDir = $StagingDir
            serviceWasRunning = $true; phase = 'committed'; committed = $true
        } | ConvertTo-Json | Set-Content $TransactionPath
    }

    if ($Scenario -eq 'fresh-failure') {
        $script:ServiceState = 'Absent'
        $script:Fault = 'readiness'
    }

    if ($Scenario -eq 'fresh-defaults-production' -or $Scenario -eq 'fresh-defaults-staging') {
        $script:ServiceState = 'Absent'
    }

    if ($Scenario -eq 'uninstall-preserves-state') {
        $script:ServiceState = 'Absent'
        foreach ($component in @('Service', 'Cli', 'Tray')) {
            New-Item -ItemType Directory -Path (Join-Path $InstallRoot $component) -Force | Out-Null
        }
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
    }

    # --- P3 package authenticity/integrity scenarios ----------------------
    if ($Scenario -like 'security-*') {
        # Restore the REAL definitions (the SCM fakes above override some names).
        . ([IO.Path]::GetFullPath($scriptPath)) -DefinitionOnly
        $rejected = $false
        try {
            switch ($Scenario) {
                'security-version-mismatch' {
                    $ExpectedVersion = '9.9.9'
                    Test-PackageIntegrity $package
                }
                'security-unsafe-path' {
                    $ExpectedVersion = '2.0.0'
                    'x  ..\evil.txt' | Set-Content (Join-Path $package 'package-hashes.sha256')
                    Test-PackageIntegrity $package
                }
                'security-tampered-payload' {
                    $ExpectedVersion = '2.0.0'
                    $hash = (Get-FileHash (Join-Path $package 'Service\PathVeer.Service.exe') -Algorithm SHA256).Hash
                    "$hash  Service\PathVeer.Service.exe" | Set-Content (Join-Path $package 'package-hashes.sha256')
                    Set-Content (Join-Path $package 'Service\PathVeer.Service.exe') 'tampered'
                    Test-PackageIntegrity $package
                }
                'security-missing-metadata' {
                    Remove-Item (Join-Path $package 'package.json')
                    Test-PackageIntegrity $package
                }
                'security-valid-signed' {
                    $ExpectedVersion = '1.0.0-devsign.17'
                    Test-PackageIntegrity 'C:\codespace\PathVeer\artifacts\releases\1.0.0-devsign.17\win-x64\PathVeer-1.0.0-devsign.17'
                }
            }
        } catch {
            $rejected = $true
        }
        if ($rejected) { 'SECURITY_REJECTED' } else { 'SECURITY_ACCEPTED' }
        exit 0
    }
    # --- run -------------------------------------------------------------
    $cloudEnv = if ($Scenario -eq 'fresh-defaults-staging') { 'staging' } else { 'production' }

    try {
        if ($Scenario -eq 'uninstall-preserves-state') {
            Invoke-Uninstall
        } else {
            $PackageDirectory = $package
            $CloudEnvironment = $cloudEnv
            Invoke-Install
        }
        'COMPLETED'
    } catch {
        "UNCAUGHT: $($_.Exception.Message)"
        exit 99
    } finally {
        if ($script:HeldLock) { $script:HeldLock.Dispose() }
    }
    exit 0
}

# --------------------------------------------------------------- parent mode
$repoRoot = Join-Path $env:TEMP ('pv-installer-tx-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $repoRoot -Force | Out-Null

$results = [System.Collections.Generic.List[object]]::new()
function Run-Scenario([string]$name, [hashtable]$checks, [string]$fault = '') {
    $root = Join-Path $repoRoot $name
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $env:PV_FAULT = $fault
    $output = & pwsh -NoLogo -NoProfile -File $PSCommandPath -Child -Scenario $name -Root $root 2>&1
    $exitCode = $LASTEXITCODE
    $outputText = ($output | Out-String)
    $ok = $true
    $details = @()
    foreach ($check in $checks.Keys) {
        $passed = & $checks[$check] $root $exitCode $outputText
        if (-not $passed) { $ok = $false }
        $details += "$check=$passed"
        $results.Add([pscustomobject]@{ Scenario = $name; Check = $check; Passed = $passed })
    }
    "{0,-34} exit={1,-4} {2}" -f $name, $exitCode, ($details -join ' ')
}

function File-Text([string]$path) { if (Test-Path $path) { (Get-Content $path -Raw).Trim() } else { '' } }

Run-Scenario 'success-upgrade' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'new-binaries'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'new-Service' }
    'manifest-updated'  = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\install-manifest.json") -match '2.0.0' }
    'config-preserved'  = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $c.Cloud.BaseUrl -eq 'https://custom.example' -and $c.Keep -eq 'me' }
    'tx-cleared'        = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") }
    'rollback-cleared'  = { param($r, $e, $o) @(Get-ChildItem "$r\ProgramFiles\PathVeer\.rollback" -ErrorAction SilentlyContinue).Count -eq 0 }
    'service-running'   = { param($r, $e, $o) $o -match 'SUCCESS' }
}

Run-Scenario 'invalid-package' @{
    'exit-104'          = { param($r, $e, $o) $e -eq 104 }
    'old-binaries'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' }
} 'package'

Run-Scenario 'concurrent-lock' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'clear-message'     = { param($r, $e, $o) $o -match 'Another PathVeer installation operation is in progress' }
}

Run-Scenario 'activate-failure' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'old-restored'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' -and (File-Text "$r\ProgramFiles\PathVeer\Tray\PathVeer.Tray.exe") -eq 'old-Tray' }
    'manifest-restored' = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\install-manifest.json") -match '1.0.0' }
    'config-restored'   = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json") -match 'custom.example' }
} 'activate'

Run-Scenario 'readiness-failure' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'old-restored'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' }
    'tx-cleared'        = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") }
} 'readiness'

Run-Scenario 'start-failure' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'old-restored'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' }
} 'start'

Run-Scenario 'manifest-failure' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'old-restored'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' }
} 'manifest'

Run-Scenario 'rollback-failure' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'material-retained' = { param($r, $e, $o) (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") -and @(Get-ChildItem "$r\ProgramFiles\PathVeer\.rollback" -Recurse -ErrorAction SilentlyContinue).Count -gt 0 }
    'explicit-failure'  = { param($r, $e, $o) $o -match 'rollback was INCOMPLETE|RollbackFailed|Rolling back' }
} 'rollback'

Run-Scenario 'interrupted-precommit' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'recovery-happened' = { param($r, $e, $o) $o -match 'Previous installation restored from the interrupted transaction' }
    'final-new'         = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'new-Service' }
}

Run-Scenario 'interrupted-postcommit' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'committed-cleanup' = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer\.rollback\tx-committed") -and -not (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") }
}

Run-Scenario 'fresh-failure' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'app-files-removed' = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") }
}

Run-Scenario 'fresh-defaults-production' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'prod-endpoint'     = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $c.Cloud.BaseUrl -eq 'https://app.pathveer.com' }
    'prod-interval'     = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $c.Cloud.HeartbeatInterval -eq '00:15:00' }
    'prod-timeout'      = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $c.Cloud.RequestTimeout -eq '00:00:20' }
    'existing-settings-preserved' = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $null -ne $c.Logging -and $null -ne $c.CustomRoutes }
}

Run-Scenario 'fresh-defaults-staging' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'staging-endpoint'  = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $c.Cloud.BaseUrl -eq 'https://staging.pathveer.com' -and $c.Cloud.HeartbeatInterval -eq '00:00:30' }
}

Run-Scenario 'repair-no-redirect' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'no-production-redirect' = { param($r, $e, $o) $c = File-Text "$r\ProgramFiles\PathVeer\Service\appsettings.json" | ConvertFrom-Json; $null -eq $c.Cloud }
}

Run-Scenario 'uninstall-preserves-state' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'install-root-removed' = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer") }
} 

Run-Scenario 'security-version-mismatch' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-unsafe-path' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-tampered-payload' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-missing-metadata' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-valid-signed' @{ 'accepted' = { param($r, $e, $o) $o -match 'SECURITY_ACCEPTED' } }

"== SUMMARY =="
$failed = @($results | Where-Object { -not $_.Passed })
"checks: $($results.Count); passed: $($results.Count - $failed.Count); failed: $($failed.Count)"
foreach ($f in $failed) { "  FAILED: $($f.Scenario) / $($f.Check)" }
Remove-Item $repoRoot -Recurse -Force -ErrorAction SilentlyContinue
if ($failed.Count -gt 0) { exit 1 }
