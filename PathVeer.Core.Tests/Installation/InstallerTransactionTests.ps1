# Phase 5A.2 / 5A.2B fault-injection and security tests for the REAL installer
# control flow.
#
# Parent mode orchestrates one child pwsh process per scenario (the installer
# calls `exit`, so each scenario needs its own process). Every scenario uses an
# isolated temp root and overridden Service/SCM functions - the operator's real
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
    $script:LegacyExists = $false
    $script:HeldLock = $null
    $script:Fault = $env:PV_FAULT
    $script:MoveCalls = 0
    $script:TrayLaunches = 0
    $script:SideEffects = Join-Path $Root 'side-effects.txt'

    # --- fakes: no real SCM, no real paths outside $Root ------------------
    function Assert-Administrator { }
    function Test-ServiceExists {
        param($Name)
        if ($Name -eq 'IranDirect') { return $script:LegacyExists }
        return $script:ServiceState -ne 'Absent'
    }
    function Get-Service {
        param([string]$Name)
        $state = if ($Name -eq 'IranDirect') { 'Stopped' } else { $script:ServiceState }
        $svc = [pscustomobject]@{ Name = $Name; Status = $state }
        $svc | Add-Member -MemberType ScriptMethod -Name WaitForStatus -Value { param($status, $timeout) } -Force
        return $svc
    }
    function Start-Service { param($Name) if ($script:Fault -eq 'start') { throw 'injected: service start failure' }; $script:ServiceState = 'Running' }
    function Stop-Service { param($Name, [switch]$Force) $script:ServiceState = 'Stopped' }
    function Stop-ServiceAndVerify { param($Name, $Label) $script:ServiceState = 'Stopped' }
    function Stop-InstalledTrayIfRunning { }
    if ($Scenario -notlike 'scm-*') { function Set-PathVeerService { } }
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

    if ($env:PV_FAULT -eq 'stage-swap') {
        # Simulate a non-elevated tamper of the package directory during the
        # verification->staging window: staged bytes differ from signed inventory.
        function Copy-ComponentToStaging {
            param($Source, $Destination)
            Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force
            Set-Content (Join-Path (Join-Path $Destination 'Service') 'PathVeer.Service.exe') 'substituted-after-verification'
        }
    }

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

    # Authenticated inventory as produced by Test-PackageIntegrity, for the REAL
    # protected-stage revalidation in Install-Payload.
    $script:VerifiedInventoryFiles = @{}
    Get-ChildItem -LiteralPath $package -Recurse -File |
        Where-Object { $_.FullName -match '\\(Service|Cli|Tray)\\' } | ForEach-Object {
            $rel = [IO.Path]::GetRelativePath($package, $_.FullName).Replace('/', '\').ToLowerInvariant()
            $script:VerifiedInventoryFiles[$rel] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
        }

    if ($Scenario -in @('success-upgrade', 'invalid-package', 'activate-failure', 'readiness-failure', 'start-failure', 'manifest-failure', 'rollback-failure', 'stage-swap', 'scm-rollback', 'scm-success', 'boundary-pre-manifest', 'boundary-post-manifest-precommit', 'boundary-postcommit-precleanup', 'boundary-ambiguous-commit')) {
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
        New-Item -ItemType Directory -Path $ServiceDir -Force | Out-Null
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
    }

    if ($Scenario -eq 'concurrent-lock') {
        New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
        $script:HeldLock = [IO.File]::Open(
            $LockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }

    if ($Scenario -in @('interrupted-precommit', 'boundary-pre-manifest', 'boundary-post-manifest-precommit')) {
        $script:ServiceState = 'Running'
        $txRollback = Join-Path $RollbackRoot 'tx-interrupted'
        foreach ($component in @('Service', 'Cli', 'Tray')) {
            New-Item -ItemType Directory -Path (Join-Path $InstallRoot $component) -Force | Out-Null
            Set-Content (Join-Path $InstallRoot "$component\PathVeer.$component.exe") 'partial-new'
            New-Item -ItemType Directory -Path (Join-Path $txRollback $component) -Force | Out-Null
            Set-Content (Join-Path $txRollback "$component\PathVeer.$component.exe") "old-$component"
        }
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
        @{ Cloud = @{ BaseUrl = 'https://custom.example' }; Keep = 'me' } |
            ConvertTo-Json -Depth 5 | Set-Content (Join-Path $txRollback 'appsettings.json')
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content (Join-Path $txRollback 'install-manifest.json')
        $phase = if ($Scenario -eq 'boundary-post-manifest-precommit') { 'starting' } else { 'activating' }
        @{
            id = 'tx-interrupted'; startedAtUtc = (Get-Date).ToUniversalTime().ToString('O')
            previousVersion = '1.0.0'; targetVersion = '1.5.0'
            rollbackDir = $txRollback; stagingDir = $StagingDir
            serviceWasRunning = $true; phase = $phase; committed = $false
        } | ConvertTo-Json | Set-Content $TransactionPath
        if ($Scenario -eq 'boundary-post-manifest-precommit') {
            # Interrupted AFTER the new manifest write, BEFORE commit record.
            @{ productVersion = '1.5.0' } | ConvertTo-Json | Set-Content $ManifestPath
        }
    }

    if ($Scenario -eq 'interrupted-postcommit' -or $Scenario -eq 'boundary-postcommit-precleanup') {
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

    if ($Scenario -eq 'boundary-ambiguous-commit') {
        $script:ServiceState = 'Running'
        $txRollback = Join-Path $RollbackRoot 'tx-ambiguous'
        New-Item -ItemType Directory -Path $txRollback -Force | Out-Null
        foreach ($component in @('Service', 'Cli', 'Tray')) {
            New-Item -ItemType Directory -Path (Join-Path $txRollback $component) -Force | Out-Null
            Set-Content (Join-Path $txRollback "$component\PathVeer.$component.exe") "old-$component"
        }
        # Marked committed but manifest does not confirm target version.
        @{ productVersion = '1.0.0' } | ConvertTo-Json | Set-Content $ManifestPath
        @{
            id = 'tx-ambiguous'; startedAtUtc = (Get-Date).ToUniversalTime().ToString('O')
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

    # --- SCM / side-effect fakes (exercise REAL snapshot + restore code) ----
    if ($Scenario -like 'scm-*') {
        $script:LegacyExists = $true
        $script:ScmLog = Join-Path $Root 'scm-calls.txt'
        $script:Scm = @{
            'PathVeer' = @{
                binaryPath     = "$Root\Old\PathVeer.Service.exe"
                startType      = 'DEMAND_START'
                displayName    = 'Custom PathVeer Service'
                description    = 'Operator-customized description'
                account        = 'LocalSystem'
                failureReset   = '3600'
                failureActions = @('restart/5000', 'restart/15000')
                failureFlag    = '0'
            }
            'IranDirect' = @{
                binaryPath     = "$Root\Old\IranDirect.exe"
                startType      = 'AUTO_START'
                displayName    = 'IranDirect'
                description    = 'Legacy'
                account        = 'LocalSystem'
                failureReset   = '86400'
                failureActions = @('restart/10000')
                failureFlag    = '0'
            }
        }
        function Test-ServiceExists {
            param($Name)
            return $script:Scm.ContainsKey($Name)
        }
        function Get-CimInstance {
            param($ClassName, $Filter)
            if ($Filter -match "Name='([^']+)'" -and $script:Scm.ContainsKey($Matches[1])) {
                $s = $script:Scm[$Matches[1]]
                return [pscustomobject]@{
                    DisplayName = $s.displayName
                    Description = $s.description
                    StartName   = $s.account
                }
            }
            return $null
        }
        function sc.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ScArgs)
            $global:LASTEXITCODE = 0
            $line = ($ScArgs -join ' ')
            Add-Content -Path $script:ScmLog -Value $line -Encoding UTF8
            $cmd = $ScArgs[0]
            $name = $ScArgs[1]
            if (-not $script:Scm.ContainsKey($name)) {
                if ($cmd -eq 'delete') { $script:Scm.Remove($name) | Out-Null }
                return
            }
            $s = $script:Scm[$name]
            switch ($cmd) {
                'qc' {
                    "START_TYPE         : 2   $($s.startType)"
                    "BINARY_PATH_NAME   : `"$($s.binaryPath)`""
                    "DISPLAY_NAME       : $($s.displayName)"
                    "SERVICE_START_NAME : $($s.account)"
                }
                'qfailure' {
                    "RESET_PERIOD (in seconds)    : $($s.failureReset)"
                    foreach ($a in $s.failureActions) {
                        $parts = $a -split '/'
                        "$($parts[0].ToUpperInvariant()) -- Delay = $($parts[1]) milliseconds."
                    }
                }
                'qfailureflag' {
                    $flagText = if ($s.failureFlag -eq '1') { 'TRUE' } else { 'FALSE' }
                    "FAILURE_ACTIONS_ON_NONCRASH_FAILURES:  $flagText"
                }
                'config' {
                    for ($i = 2; $i -lt $ScArgs.Count; $i++) {
                        if ($ScArgs[$i] -match '^binPath=\s*"?(.*?)"?$') { $s.binaryPath = $Matches[1] }
                        elseif ($ScArgs[$i] -match '^start=\s*(\S+)') {
                            $s.startType = switch ($Matches[1]) {
                                'delayed-auto' { 'AUTO_START  (DELAYED)' }
                                'auto'         { 'AUTO_START' }
                                'demand'       { 'DEMAND_START' }
                                'disabled'     { 'DISABLED' }
                            }
                        }
                        elseif ($ScArgs[$i] -match '^displayName=\s*"?(.*?)"?$') { $s.displayName = $Matches[1] }
                    }
                }
                'description' { $s.description = ($ScArgs[2..($ScArgs.Count - 1)] -join ' ') }
                'failure' {
                    $s.failureActions = @()
                    for ($i = 2; $i -lt $ScArgs.Count; $i++) {
                        if ($ScArgs[$i] -match '^reset=\s*(\S+)') { $s.failureReset = $Matches[1] }
                        elseif ($ScArgs[$i] -match '^actions=\s*(\S+)') { $s.failureActions = @($Matches[1] -split '/') }
                    }
                }
                'failureflag' { $s.failureFlag = $ScArgs[2] }
                'delete' { $script:Scm.Remove($name) | Out-Null }
            }
        }
        function Add-CliToPath { Add-Content -Path $script:SideEffects -Value 'Add-CliToPath' -Encoding UTF8 }
        function Set-TrayStartupEntry { Add-Content -Path $script:SideEffects -Value 'Set-TrayStartupEntry' -Encoding UTF8 }
        function New-CliCompatibilityShim { Add-Content -Path $script:SideEffects -Value 'New-CliCompatibilityShim' -Encoding UTF8 }
    }

    # --- P3 / 5A.2B authenticated inventory security scenarios ------------
    if ($Scenario -like 'security-*') {
        # Restore the REAL definitions (the SCM fakes above override some names).
        . ([IO.Path]::GetFullPath($scriptPath)) -DefinitionOnly

        $ecdsa = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $p = $ecdsa.ExportParameters($true)
        $qx = $p.Q.X; $qy = $p.Q.Y
        if ($qx.Length -ne 32) { $qx = [byte[]]::new(32) }
        if ($qy.Length -ne 32) { $qy = [byte[]]::new(32) }
        $pubB64 = [Convert]::ToBase64String([byte[]]($qx + $qy))
        # Test-only trust anchors; production script keeps only the built-in keys.
        $TrustedReleaseKeys = @{
            'pv-meta-prod-2026-01' = $pubB64
            'pv-meta-dev-2026-01'  = $pubB64
        }
        # Authenticode is checked separately against real signed releases; fake
        # a valid signature here so inventory trust gates are isolated.
        function Get-AuthenticodeSignature {
            param([string]$FilePath)
            if ($env:PV_FAULT -eq 'dev-cert' -and $env:PATHVEER_DEV_CODESIGN_THUMBPRINT) {
                return [pscustomobject]@{
                    Status = 'UnknownError'
                    SignerCertificate = [pscustomobject]@{
                        Thumbprint = $env:PATHVEER_DEV_CODESIGN_THUMBPRINT
                        Subject = 'CN=PathVeer Development Code Signing'
                    }
                }
            }
            if ($env:PV_FAULT -eq 'dev-cert-mismatch') {
                return [pscustomobject]@{
                    Status = 'UnknownError'
                    SignerCertificate = [pscustomobject]@{
                        Thumbprint = '0000000000000000000000000000000000000000'
                        Subject = 'CN=PathVeer Development Code Signing'
                    }
                }
            }
            return [pscustomobject]@{ Status = 'Valid'; SignerCertificate = $null }
        }

        function Set-TestPackageInventory {
            param(
                [string]$Directory,
                [string]$KeyId = 'pv-meta-prod-2026-01',
                [string]$Version = '2.0.0',
                [switch]$Unsigned,
                [string]$UnsafePath = ''
            )
            $files = [ordered]@{}
            Get-ChildItem -LiteralPath $Directory -Recurse -File -Force |
                Where-Object { $_.Name -ne 'package-inventory.json' } |
                Sort-Object FullName | ForEach-Object {
                    $rel = [IO.Path]::GetRelativePath($Directory, $_.FullName).Replace('/', '\')
                    $files[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            if ($UnsafePath) { $files[$UnsafePath] = 'a' * 64 }
            $inv = [ordered]@{
                schemaVersion = 1
                product       = 'PathVeer'
                version       = $Version
                fileCount     = $files.Count
                files         = $files
                signed        = $false
            }
            $json = $inv | ConvertTo-Json -Depth 6
            if (-not $Unsigned) {
                $node = [Text.Json.Nodes.JsonNode]::Parse($json)
                # Match Sign-ReleaseManifest.ps1: exclude envelope/status fields
                # ('signature' and 'signed') from the canonical signed payload.
                $node.AsObject().Remove('signature') | Out-Null
                $node.AsObject().Remove('signed') | Out-Null
                $doc = [Text.Json.JsonDocument]::Parse($node.ToString())
                $payload = [Text.Encoding]::UTF8.GetBytes((ConvertTo-PathVeerCanonicalJson $doc.RootElement))
                $sig = [Convert]::ToBase64String($ecdsa.SignData($payload, [Security.Cryptography.HashAlgorithmName]::SHA256))
                $doc.Dispose()
                $node['signed'] = $true
                $node['signature'] = [Text.Json.Nodes.JsonNode]::Parse(
                    (@{ algorithm = 'ES256'; keyId = $KeyId; value = $sig } | ConvertTo-Json -Compress))
                $json = $node.ToString()
            }
            [IO.File]::WriteAllText((Join-Path $Directory 'package-inventory.json'), $json, [Text.UTF8Encoding]::new($false))
        }

        $ExpectedVersion = '2.0.0'
        $env:PATHVEER_DEV_CODESIGN_THUMBPRINT = ''

        try {
            switch ($Scenario) {
                'security-inventory-valid' { Set-TestPackageInventory $package }
                'security-inventory-tampered' {
                    Set-TestPackageInventory $package
                    $p = Join-Path $package 'package-inventory.json'
                    (Get-Content $p -Raw).Replace('schemaVersion": 1', 'schemaVersion": 2') | Set-Content $p
                }
                'security-inventory-unsigned' { Set-TestPackageInventory $package -Unsigned }
                'security-inventory-wrong-key' { Set-TestPackageInventory $package -KeyId 'pv-test-untrusted' }
                'security-inventory-version-mismatch' {
                    $ExpectedVersion = '9.9.9'
                    Set-TestPackageInventory $package
                }
                'security-payload-substituted-dll' {
                    Set-TestPackageInventory $package
                    $target = Join-Path $package 'Service\PathVeer.Core.dll'
                    Set-Content $target 'malicious'
                    # Rewrite the UNSIGNED hash sidecar: must not help.
                    $h = (Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant()
                    "$h  Service\PathVeer.Core.dll" | Set-Content (Join-Path $package 'package-hashes.sha256')
                }
                'security-unexpected-file' {
                    Set-TestPackageInventory $package
                    Set-Content (Join-Path $package 'Service\evil.ps1') 'malicious'
                }
                'security-missing-trust' {
                    # Only legacy unsigned integrity evidence present.
                }
                'security-unsafe-inventory-path' {
                    Set-TestPackageInventory $package -UnsafePath '..\evil.txt'
                }
                'security-reparse-point' {
                    Set-TestPackageInventory $package
                    $outside = Join-Path $Root 'outside'
                    New-Item -ItemType Directory -Path $outside -Force | Out-Null
                    New-Item -ItemType Junction -Path (Join-Path $package 'Service\link') -Target $outside -Force | Out-Null
                }
                'security-dev-silent' {
                    Set-TestPackageInventory $package -KeyId 'pv-meta-dev-2026-01'
                }
                'security-dev-explicit' {
                    $env:PATHVEER_DEV_CODESIGN_THUMBPRINT = '0123456789ABCDEF0123456789ABCDEF01234567'
                    $env:PV_FAULT = 'dev-cert'
                    Set-TestPackageInventory $package -KeyId 'pv-meta-dev-2026-01'
                }
                'security-dev-malformed-thumbprint' {
                    $env:PATHVEER_DEV_CODESIGN_THUMBPRINT = 'DEVTESTTHUMBPRINT'
                    $env:PV_FAULT = 'dev-cert'
                    Set-TestPackageInventory $package -KeyId 'pv-meta-dev-2026-01'
                }
                'security-dev-wrong-thumbprint' {
                    $env:PATHVEER_DEV_CODESIGN_THUMBPRINT = '1111111111111111111111111111111111111111'
                    $env:PV_FAULT = 'dev-cert-mismatch'
                    Set-TestPackageInventory $package -KeyId 'pv-meta-dev-2026-01'
                }
                'security-unsigned-release-rejected' {
                    # A pre-5A.2B release (Authenticode-signed EXEs + unsigned
                    # package-hashes.sha256, no ES256 inventory) MUST be refused.
                    $ExpectedVersion = '1.0.0-devsign.18'
                    Test-PackageIntegrity 'C:\codespace\PathVeer\artifacts\releases\1.0.0-devsign.18\win-x64\PathVeer-1.0.0-devsign.18'
                    'SECURITY_ACCEPTED'
                    exit 0
                }
            }
            Test-PackageIntegrity $package
            'SECURITY_ACCEPTED'
        } catch {
            if ($env:PV_DIAG) { "DIAG: $($_.Exception.Message)" }
            'SECURITY_REJECTED'
        }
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
            if ($Scenario -eq 'scm-success') { $InstallTray = $true }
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
    "{0,-38} exit={1,-4} {2}" -f $name, $exitCode, ($details -join ' ')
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

# --- 5A.2B: actual installer-owned SCM configuration rollback -------------
Run-Scenario 'stage-swap' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'staged-rejected'   = { param($r, $e, $o) $o -match 'Staged payload integrity FAILED' }
    'old-preserved'     = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' -and (File-Text "$r\ProgramFiles\PathVeer\install-manifest.json") -match '1.0.0' }
    'staging-removed'   = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer\.staging") }
} 'stage-swap'

Run-Scenario 'scm-rollback' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'old-binaries'      = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\Service\PathVeer.Service.exe") -eq 'old-Service' }
    'binpath-restored'  = { param($r, $e, $o) (File-Text "$r\scm-calls.txt").Contains("config PathVeer binPath= `"$r\Old\PathVeer.Service.exe`"") }
    'starttype-restored'= { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'config PathVeer .*start= demand' }
    'displayname-restored' = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'displayName= "Custom PathVeer Service"' }
    'description-restored' = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'description PathVeer Operator-customized description' }
    'failure-restored'  = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'failure PathVeer reset= 3600 actions= restart/5000/restart/15000' }
    'failureflag-restored' = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'failureflag PathVeer 0' }
    'legacy-start-restored' = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'config IranDirect start= auto' }
    'no-path-or-tray'   = { param($r, $e, $o) (File-Text "$r\side-effects.txt") -notmatch 'Add-CliToPath|Set-TrayStartupEntry' }
} 'readiness'

Run-Scenario 'scm-success' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'canonical-binpath' = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'config PathVeer binPath= .*Program Files\\PathVeer\\Service\\PathVeer.Service.exe' }
    'delayed-auto'      = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'config PathVeer .*start= delayed-auto' }
    'legacy-disabled-then-deleted' = { param($r, $e, $o) (File-Text "$r\scm-calls.txt") -match 'config IranDirect start= disabled' -and (File-Text "$r\scm-calls.txt") -match 'delete IranDirect' }
    'path-and-tray-postcommit' = { param($r, $e, $o) (File-Text "$r\side-effects.txt") -match 'Add-CliToPath' -and (File-Text "$r\side-effects.txt") -match 'Set-TrayStartupEntry' }
}

# --- 5A.2B: commit-boundary recovery --------------------------------------
Run-Scenario 'boundary-pre-manifest' @{
    'recovery-happened' = { param($r, $e, $o) $o -match 'Previous installation restored from the interrupted transaction' }
    'previous-preserved' = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\install-manifest.json") -match '1.0.0' }
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
}

Run-Scenario 'boundary-post-manifest-precommit' @{
    'recovery-happened' = { param($r, $e, $o) $o -match 'Previous installation restored from the interrupted transaction' }
    'no-committed-loss' = { param($r, $e, $o) (File-Text "$r\ProgramFiles\PathVeer\install-manifest.json") -match '2.0.0' -and -not (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") }
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
}

Run-Scenario 'boundary-postcommit-precleanup' @{
    'exit-zero'         = { param($r, $e, $o) $e -eq 0 }
    'committed-cleanup' = { param($r, $e, $o) -not (Test-Path "$r\ProgramFiles\PathVeer\.rollback\tx-committed") -and -not (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") }
}

Run-Scenario 'boundary-ambiguous-commit' @{
    'exits-nonzero'     = { param($r, $e, $o) $e -ne 0 }
    'explicit-ambiguous' = { param($r, $e, $o) $o -match 'AMBIGUOUS' }
    'material-preserved' = { param($r, $e, $o) (Test-Path "$r\ProgramFiles\PathVeer\.install-transaction.json") -and (Test-Path "$r\ProgramFiles\PathVeer\.rollback\tx-ambiguous\Service\PathVeer.Service.exe") }
}

# --- 5A.2B: authenticated inventory security scenarios -------------------
Run-Scenario 'security-inventory-valid'       @{ 'accepted' = { param($r, $e, $o) $o -match 'SECURITY_ACCEPTED' } }
Run-Scenario 'security-inventory-tampered'    @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-inventory-unsigned'    @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-inventory-wrong-key'   @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-inventory-version-mismatch' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-payload-substituted-dll' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-unexpected-file'       @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-missing-trust'         @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-unsafe-inventory-path' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-reparse-point'         @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-dev-silent'            @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-dev-explicit'          @{ 'accepted' = { param($r, $e, $o) $o -match 'SECURITY_ACCEPTED' } }
Run-Scenario 'security-dev-malformed-thumbprint' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-dev-wrong-thumbprint'  @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }
Run-Scenario 'security-unsigned-release-rejected' @{ 'rejected' = { param($r, $e, $o) $o -match 'SECURITY_REJECTED' } }

"== SUMMARY =="
$failed = @($results | Where-Object { -not $_.Passed })
"checks: $($results.Count); passed: $($results.Count - $failed.Count); failed: $($failed.Count)"
foreach ($f in $failed) { "  FAILED: $($f.Scenario) / $($f.Check)" }
Remove-Item $repoRoot -Recurse -Force -ErrorAction SilentlyContinue
if ($failed.Count -gt 0) { exit 1 }
