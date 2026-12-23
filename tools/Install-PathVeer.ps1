<#
.SYNOPSIS
    Installs, upgrades or uninstalls PathVeer from a versioned package.

.DESCRIPTION
    Phase 36.7 installer/upgrader.

    Installer technology decision: PowerShell. The product currently ships a
    single Windows service plus two small executables, has no COM/driver
    registration, no per-file MSI servicing requirement and no MSI-based
    patching story. WiX/MSIX/Inno would add a toolchain and a build dependency
    without buying anything the upgrade contract needs today. This script is
    written to be signable and is the documented v1 mechanism; moving to MSI
    later is a packaging change, not a redesign, because all the ordering logic
    lives in PathVeer.Core.Installation and is unit tested there.

    THREE ROOTS, never conflated:
        development repo  C:\codespace\PathVeer   (source only)
        installed binaries %ProgramFiles%\PathVeer (this script writes here)
        persistent state   %ProgramData%\PathVeer  (never written here)

    SINGLE AUTHORITY: the legacy IranDirect service and the PathVeer service
    must never both run. Legacy is stopped and disabled BEFORE any binary is
    replaced, and is deleted only AFTER PathVeer is confirmed healthy, so a
    failed upgrade always leaves a rollback target.

    OFFLINE: no network access is required or attempted. There is no update
    check and no call to pathveer.com.

.PARAMETER Action
    install (default), uninstall, or status.

.PARAMETER PackageDirectory
    Package produced by New-PathVeerPackage.ps1. Required for install.

.PARAMETER PurgeState
    Uninstall only. Also deletes %ProgramData%\PathVeer. OFF by default:
    persistent state holds route ownership, the mutation journal and
    configuration. %ProgramData%\IranDirect is never deleted, even with this.

.PARAMETER InstallTray
    Registers the Tray autorun entry for the CURRENT user. Off by default
    because the service is machine-level while the tray is per-user.

.EXAMPLE
    .\tools\Install-PathVeer.ps1 -PackageDirectory C:\pkg\PathVeer-1.0.0

.EXAMPLE
    .\tools\Install-PathVeer.ps1 -Action uninstall
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('install', 'uninstall', 'status', 'statejson')]
    [string]$Action = 'install',

    [Parameter(Mandatory = $false)]
    [string]$PackageDirectory,

    [Parameter(Mandatory = $false)]
    [switch]$PurgeState,

    [Parameter(Mandatory = $false)]
    [switch]$InstallTray,

    # --- Phase 37.2 structured-output contract (optional) -------------------
    # When supplied, the script appends JSON progress records (one per line)
    # and writes a final JSON result. The bootstrapper consumes these instead
    # of scraping human-readable host output.
    [Parameter(Mandatory = $false)]
    [string]$ProgressFile,

    [Parameter(Mandatory = $false)]
    [string]$ResultFile,

    # Phase 37.2: emit machine-readable install state to this file (statejson).
    [Parameter(Mandatory = $false)]
    [string]$StateFile,

    # Phase 3E.3B.2: independent DNS watchdog recovery infrastructure.
    # Directory holds the extracted, protected recovery scripts; passed
    # by the Setup bootstrapper. Missing directory keeps older callers
    # fully compatible (warning only, no install failure).
    [Parameter(Mandatory = $false)]
    [string]$RecoveryScriptDirectory,

    # Phase 37.2: create per-machine Start Menu entries + Apps&Features
    # uninstall registration. Off by default to preserve prior dev behavior.
    [Parameter(Mandatory = $false)]
    [switch]$RegisterShell,

    # Phase 5A.2 (P3): the Setup bootstrapper's own version. When supplied,
    # the package version must match exactly (payload <-> signed exe binding).
    [Parameter(Mandatory = $false)]
    [string]$ExpectedVersion,

    # Phase 5A.2 (P1): Cloud configuration applied ONLY on a genuine fresh
    # installation. production (default) | staging | none.
    [Parameter(Mandatory = $false)]
    [ValidateSet('production', 'staging', 'none')]
    [string]$CloudEnvironment = 'production',

    # Phase 5A.2 (P7): load function definitions only (focused tests
    # dot-source the real production control flow without running it).
    [Parameter(Mandatory = $false)]
    [switch]$DefinitionOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- identity constants (must match PathVeer.Core) -------------------------
$ServiceName        = 'PathVeer'
$ServiceDisplayName = 'PathVeer Service'
$ServiceDescription = 'Routes direct IPv4 prefixes through the ISP gateway while protecting VPN endpoint connectivity.'
$LegacyServiceName  = 'IranDirect'

$InstallRoot     = Join-Path $env:ProgramFiles 'PathVeer'
$ServiceDir      = Join-Path $InstallRoot 'Service'
$CliDir          = Join-Path $InstallRoot 'Cli'
$TrayDir         = Join-Path $InstallRoot 'Tray'
$StagingDir      = Join-Path $InstallRoot '.staging'
$ManifestPath    = Join-Path $InstallRoot 'install-manifest.json'
# Phase 5A.2 (P7): serialization, durable transaction record and rollback area.
$LockPath        = Join-Path $InstallRoot '.installer.lock'
$TransactionPath = Join-Path $InstallRoot '.install-transaction.json'
$RollbackRoot    = Join-Path $InstallRoot '.rollback'

$ServiceExe = Join-Path $ServiceDir 'PathVeer.Service.exe'
$CliExe     = Join-Path $CliDir     'PathVeer.Cli.exe'
$TrayExe    = Join-Path $TrayDir    'PathVeer.Tray.exe'

$RunKeyPath           = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$TrayRunValueName     = 'PathVeer Tray'
$LegacyTrayRunValue   = 'IranDirect Tray'

$StatusTimeout = [TimeSpan]::FromSeconds(30)

# --- helpers ---------------------------------------------------------------

function Write-Step   { param([string]$m) Write-Host $m -ForegroundColor Cyan }
function Write-Detail { param([string]$m) Write-Host "  $m" -ForegroundColor DarkGray }
function Write-Ok     { param([string]$m) Write-Host $m -ForegroundColor Green }

function Assert-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)

    if (-not $principal.IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated (Administrator) PowerShell session. Installing a Windows Service and writing to Program Files both require elevation.'
    }
}

function Test-ServiceExists {
    param([string]$Name)

    return $null -ne (Get-Service -Name $Name -ErrorAction SilentlyContinue)
}

function Get-ServiceBinaryPath {
    param([string]$Name)

    if (-not (Test-ServiceExists $Name)) { return $null }

    $output = & sc.exe qc $Name 2>$null

    foreach ($line in $output) {
        if ($line -match 'BINARY_PATH_NAME\s*:\s*(.+)$') {
            return $Matches[1].Trim().Trim('"')
        }
    }

    return $null
}

function Stop-ServiceAndVerify {
    param([string]$Name, [string]$Label)

    if (-not (Test-ServiceExists $Name)) { return }

    $service = Get-Service -Name $Name -ErrorAction Stop

    if ($service.Status -ne 'Stopped') {
        Write-Step "Stopping $Label service..."
        Stop-Service -Name $Name -Force -ErrorAction Stop

        try {
            $service.WaitForStatus('Stopped', $StatusTimeout)
        } catch {
            throw "The $Label service did not stop within $($StatusTimeout.TotalSeconds)s. Aborting before any binary is replaced so a single route authority is preserved."
        }
    }

    $service.Refresh()

    if ($service.Status -ne 'Stopped') {
        throw "The $Label service could not be stopped (status: $($service.Status)). Aborting to preserve single authority."
    }
}

function Disable-LegacyService {
    if (-not (Test-ServiceExists $LegacyServiceName)) { return }

    # Disabled (not deleted) so it cannot auto-restart mid-upgrade while
    # remaining available as a rollback target.
    & sc.exe config $LegacyServiceName start= disabled | Out-Null

    Write-Detail 'Legacy IranDirect service disabled (kept for rollback).'
}

function Test-PackageIntegrity {
    param([string]$Directory)

    $hashFile = Join-Path $Directory 'package-hashes.sha256'

    if (-not (Test-Path $hashFile)) {
        throw "Package integrity manifest not found: $hashFile. Refusing to install an unverified payload."
    }

    Write-Step 'Verifying package integrity...'

    # P3: bind the payload to the (signed) Setup bootstrapper's own version.
    # The hash inventory alone is unsigned, so a substituted package with a
    # rewritten inventory would otherwise pass.
    $metadataPath = Join-Path $Directory 'package.json'
    if (-not (Test-Path $metadataPath)) {
        throw "package.json not found in $Directory. Refusing an unidentifiable payload."
    }
    $metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
    if ($ExpectedVersion -and $metadata.version -ne $ExpectedVersion) {
        throw "Package version '$($metadata.version)' does not match the installer version '$ExpectedVersion'. Installation aborted."
    }

    $checked = 0

    foreach ($line in Get-Content $hashFile) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        $parts = $line -split ' ', 2

        if ($parts.Count -ne 2) {
            throw "Malformed line in package manifest: $line"
        }

        $expected = $parts[0].Trim()
        $relative = $parts[1].Trim()

        # P3: never follow an inventory entry outside the package directory.
        if ([IO.Path]::IsPathRooted($relative) -or
            (($relative -split '[\\/]') -contains '..')) {
            throw "Unsafe path in package manifest: $relative"
        }

        $full     = Join-Path $Directory $relative

        if (-not (Test-Path $full)) {
            throw "Package file listed in manifest is missing: $relative"
        }

        $actual = (Get-FileHash -Path $full -Algorithm SHA256).Hash

        if ($actual -ne $expected) {
            throw "Package integrity check FAILED for '$relative'. Installation aborted; the existing installation is untouched."
        }

        $checked++
    }

    # P3: the payload must carry valid Authenticode signatures. A development
    # signature is accepted ONLY through the explicit development mechanism
    # (PATHVEER_DEV_CODESIGN_THUMBPRINT must equal the signer thumbprint), so
    # production installation never silently falls back to it.
    foreach ($component in @(
            'Service\PathVeer.Service.exe',
            'Cli\PathVeer.Cli.exe',
            'Tray\PathVeer.Tray.exe')) {
        $exe = Join-Path $Directory $component
        if (-not (Test-Path $exe)) {
            throw "Required component missing from package: $component"
        }

        $signature = Get-AuthenticodeSignature -FilePath $exe
        if ($signature.Status -ne 'Valid') {
            $devThumbprint = $env:PATHVEER_DEV_CODESIGN_THUMBPRINT
            $isDevSignature =
                $devThumbprint -and
                $signature.SignerCertificate -and
                $signature.SignerCertificate.Thumbprint -eq $devThumbprint -and
                $signature.SignerCertificate.Subject -match 'CN=PathVeer Development Code Signing'

            if ($isDevSignature) {
                Write-Warning "Development-signed payload accepted for '$component' via the explicit development thumbprint (status: $($signature.Status))."
            } else {
                throw "Authenticode verification FAILED for '$component' (status: $($signature.Status)). Refusing an untrusted payload."
            }
        }
    }

    Write-Detail "$checked files verified against the package integrity manifest; component signatures checked."
}

function Stop-InstalledTrayIfRunning {
    # devsign.10 — TRAY QUIESCENCE LIFECYCLE (ported from the historically
    # shipped installer; Phase 3E.3B regression fix).
    #
    # The installed Tray lives in %ProgramFiles%\PathVeer\Tray. When Repair /
    # Upgrade / Uninstall runs, that directory's files are still
    # memory-mapped by a RUNNING installed Tray, so any attempt to
    # replace/remove them fails with AccessDenied / sharing violation — the
    # proven devsign.9 Repair breakdown and the devsign.13 upgrade
    # file-lock failure.
    #
    # We therefore quiesce every running process whose EXECUTABLE PATH
    # resolves to the canonical installed Tray EXE before we mutate shared
    # binaries. Policy:
    #   * Identify by FULL executable path, not by process name. A developer
    #     build running from C:\codespace\PathVeer\... must NEVER be killed.
    #   * Prefer graceful, product-owned shutdown via the Tray's own named
    #     exit event; bounded wait; then a path-scoped termination; then a
    #     final verification that FAILS before any destructive swap if the
    #     Tray persists. Never a blanket kill by process name.

    $trayExe = Join-Path $TrayDir 'PathVeer.Tray.exe'
    if (-not (Test-Path $trayExe)) {
        return # not yet installed; nothing to quiesce
    }

    $canonicalPath = (Resolve-Path -LiteralPath $trayExe -ErrorAction SilentlyContinue).Path
    if (-not $canonicalPath) { return }

    $running = Get-CimInstance Win32_Process -Filter "Name = 'PathVeer.Tray.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $p = $_.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($p)) { return $false }
            try {
                $resolved = (Resolve-Path -LiteralPath $p -ErrorAction SilentlyContinue).Path
            } catch { return $false }
            return $resolved -and ($resolved -eq $canonicalPath)
        }

    if (-not $running -or ($running.Count -eq 0)) {
        return # no installed Tray running; proceed
    }

    Write-Step "Quiescing installed PathVeer Tray ($(@($running).Count) process(es))..."

    # Bounded graceful wait: ask each to exit via its named event, then poll.
    $graceSeconds = 8
    $deadline = [DateTime]::UtcNow.AddSeconds($graceSeconds)

    foreach ($proc in $running) {
        try {
            $evt = $null
            try {
                $evt = [System.Threading.EventWaitHandle]::OpenExisting(
                    'Local\PathVeer.Tray.Exit')
            } catch { $evt = $null }

            if ($evt) {
                try { $evt.Set() } finally { $evt.Dispose() }
            }
        } catch { # ignore; fall through to termination path
        }
    }

    # Poll for the installed Tray processes to exit (bounded).
    while ([DateTime]::UtcNow -lt $deadline) {
        $stillRunning = Get-CimInstance Win32_Process -Filter "Name = 'PathVeer.Tray.exe'" -ErrorAction SilentlyContinue |
            Where-Object {
                $p = $_.ExecutablePath
                if ([string]::IsNullOrWhiteSpace($p)) { return $false }
                try {
                    $resolved = (Resolve-Path -LiteralPath $p -ErrorAction SilentlyContinue).Path
                } catch { return $false }
                return $resolved -and ($resolved -eq $canonicalPath)
            }
        if (-not $stillRunning -or (@($stillRunning).Count -eq 0)) {
            return # graceful exit observed; safe to mutate
        }
        Start-Sleep -Milliseconds 500
    }

    # Bounded fallback: terminate only the path-scoped installed Tray processes.
    Write-Detail "Graceful Tray exit not observed; terminating path-scoped processes."
    foreach ($proc in $running) {
        try {
            $procObj = Get-Process -Id ([int]$proc.ProcessId) -ErrorAction SilentlyContinue
            if ($procObj) { $procObj.Kill() }
        } catch {
            Write-Detail "Could not terminate Tray pid $($proc.ProcessId): $_"
        }
    }

    # Final verification before destructive swap.
    Start-Sleep -Seconds 1
    $stillRunning = Get-CimInstance Win32_Process -Filter "Name = 'PathVeer.Tray.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $p = $_.ExecutablePath
            if ([string]::IsNullOrWhiteSpace($p)) { return $false }
            try {
                $resolved = (Resolve-Path -LiteralPath $p -ErrorAction SilentlyContinue).Path
            } catch { return $false }
            return $resolved -and ($resolved -eq $canonicalPath)
        }
    if ($stillRunning -and (@($stillRunning).Count -gt 0)) {
        throw "Could not stop the installed PathVeer Tray ($(@($stillRunning).Count) still running). Aborting before replacing shared Tray binaries so no partial install is left behind."
    }
}

# --- Phase 5A.2 (P7): transaction-safe filesystem/Service seams -------------
# Thin wrappers around the irreversible operations. Focused tests dot-source
# this script with -DefinitionOnly and override these functions to inject
# faults at meaningful boundaries without touching a real installation.
function Move-InstallItem {
    param([string]$Source, [string]$Destination)
    Move-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
}

function Start-PathVeerService {
    Start-Service -Name $ServiceName -ErrorAction Stop
}

function Stop-PathVeerService {
    param([switch]$Force)
    Stop-Service -Name $ServiceName -Force:$Force -ErrorAction SilentlyContinue
}

function Test-NewInstallReadiness {
    Start-Sleep -Seconds 2
    return (Test-PathVeerReadiness)
}

function Install-Payload {
    param([string]$Directory, [string]$RollbackDirectory)

    # Stage -> verify -> swap. The live install directory is never observed
    # half-updated, and a bad payload is discarded before anything is replaced.
    Write-Step 'Staging payload...'

    if (Test-Path $StagingDir) {
        Remove-Item $StagingDir -Recurse -Force
    }

    New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null

    foreach ($component in @('Service', 'Cli', 'Tray')) {
        $source = Join-Path $Directory $component

        if (-not (Test-Path $source)) {
            Remove-Item $StagingDir -Recurse -Force
            throw "Package is missing the '$component' component."
        }

        Copy-Item $source -Destination $StagingDir -Recurse -Force
    }

    foreach ($required in @(
            (Join-Path $StagingDir 'Service\PathVeer.Service.exe'),
            (Join-Path $StagingDir 'Cli\PathVeer.Cli.exe'),
            (Join-Path $StagingDir 'Tray\PathVeer.Tray.exe'))) {

        if (-not (Test-Path $required)) {
            Remove-Item $StagingDir -Recurse -Force
            throw "Staged payload is missing $required. Staging discarded; existing installation untouched."
        }
    }

    Write-Step 'Swapping binaries into the install root...'

    # Preserve the installed service configuration (including Cloud.BaseUrl and
    # any operator-tuned settings) across the binary swap. Credentials and
    # device identity live under %ProgramData%\PathVeer and are never touched.
    $serviceConfigBackup = $null
    $liveServiceDir = Join-Path $InstallRoot 'Service'
    $liveConfig = Join-Path $liveServiceDir 'appsettings.json'
    if (Test-Path $liveConfig) {
        $serviceConfigBackup = Join-Path $StagingDir 'appsettings.preserved.json'
        Copy-Item $liveConfig $serviceConfigBackup -Force
    }

    foreach ($component in @('Service', 'Cli', 'Tray')) {
        $staged = Join-Path $StagingDir $component
        $live   = Join-Path $InstallRoot $component

        if (Test-Path $live) {
            if ($RollbackDirectory) {
                # Preserve the working installation instead of destroying it:
                # same-volume move keeps rollback inexpensive and exact.
                Move-InstallItem -Source $live `
                    -Destination (Join-Path $RollbackDirectory $component)
            } else {
                Remove-Item $live -Recurse -Force
            }
        }

        Move-InstallItem -Source $staged -Destination $live
    }

    # Restore preserved configuration over the freshly installed service config.
    if ($serviceConfigBackup -and (Test-Path $serviceConfigBackup)) {
        $newConfig = Join-Path $InstallRoot 'Service\appsettings.json'
        Copy-Item $serviceConfigBackup $newConfig -Force
    }

    Remove-Item $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Phase 5A.2 (P7): serialization, transaction record, rollback ----------

$script:InstallLock = $null

function Enter-InstallLock {
    # Exclusive OS file handle: a concurrent install/repair/uninstall fails
    # safely instead of manipulating the same installation state.
    if (-not (Test-Path $InstallRoot)) {
        New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
    }

    try {
        $script:InstallLock = [System.IO.File]::Open(
            $LockPath,
            [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None)
    } catch {
        throw "Another PathVeer installation operation is in progress (lock: $LockPath). Close it and retry."
    }

    $info = [Text.Encoding]::UTF8.GetBytes(
        "pid=$PID started=$((Get-Date).ToUniversalTime().ToString('O'))")
    $script:InstallLock.SetLength(0)
    $script:InstallLock.Write($info, 0, $info.Length)
    $script:InstallLock.Flush()
}

function Exit-InstallLock {
    if ($script:InstallLock) {
        $script:InstallLock.Dispose()
        $script:InstallLock = $null
    }
}

function Write-TransactionRecord {
    param([hashtable]$Record)

    $Record['updatedAtUtc'] = (Get-Date).ToUniversalTime().ToString('O')
    $tmp = "$TransactionPath.tmp"
    $Record | ConvertTo-Json -Depth 8 | Set-Content -Path $tmp -Encoding UTF8

    # Replace-by-rename so a crash never leaves a half-written record
    # (same volume: the rename is atomic at the filesystem level).
    Move-Item -LiteralPath $tmp -Destination $TransactionPath -Force
}

function Read-TransactionRecord {
    if (-not (Test-Path $TransactionPath)) { return $null }
    return Get-Content $TransactionPath -Raw | ConvertFrom-Json -AsHashtable
}

function Remove-TransactionRecord {
    Remove-Item $TransactionPath -Force -ErrorAction SilentlyContinue
    Remove-Item "$TransactionPath.tmp" -Force -ErrorAction SilentlyContinue
}

function Assert-PathUnderInstallRoot {
    # A transaction record is untrusted input on recovery: only paths inside
    # the installation root are ever acted on.
    param([string]$Path, [string]$Field)
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\') + '\'
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Transaction record field '$Field' points outside the installation root; refusing recovery."
    }
    return $full
}

function Test-InstallDiskCapacity {
    param([long]$RequiredBytes)

    $root = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($InstallRoot))
    $free = ([IO.DriveInfo]::new($root)).AvailableFreeSpace
    Write-Detail ("Disk free on {0}: {1:N0} bytes (required ~{2:N0})." -f $root, $free, $RequiredBytes)
    if ($free -lt $RequiredBytes) {
        throw "Insufficient disk space for staging and rollback ($free < $RequiredBytes bytes)."
    }
}

function Restore-PreviousInstallation {
    # Restores the pre-upgrade installation from the rollback directory.
    # Never touches %ProgramData% state or credentials.
    param([hashtable]$Transaction)

    $rollback = Assert-PathUnderInstallRoot -Path $Transaction['rollbackDir'] -Field 'rollbackDir'
    $restored = $true

    Write-Step 'Rolling back to the previous installation...'

    try { Stop-PathVeerService -Force } catch { Write-Warning "Could not stop the new service: $($_.Exception.Message)" }

    foreach ($component in @('Service', 'Cli', 'Tray')) {
        $live = Join-Path $InstallRoot $component
        $backup = Join-Path $rollback $component
        try {
            if (Test-Path $backup) {
                if (Test-Path $live) { Remove-Item $live -Recurse -Force }
                Move-InstallItem -Source $backup -Destination $live
            }
            elseif (-not (Test-Path $live)) {
                # Never activated and no rollback copy: the component was
                # destroyed by a partial activation and cannot be restored.
                $restored = $false
                Write-Warning "Component '$component' is missing and has no rollback copy."
            }
            # Otherwise the live component is still the original: keep it.
        } catch {
            $restored = $false
            Write-Warning "Could not restore component '$component': $($_.Exception.Message)"
        }
    }

    try {
        $manifestBackup = Join-Path $rollback 'install-manifest.json'
        if (Test-Path $manifestBackup) { Copy-Item $manifestBackup $ManifestPath -Force }
        $configBackup = Join-Path $rollback 'appsettings.json'
        $liveConfig = Join-Path $ServiceDir 'appsettings.json'
        if (Test-Path $configBackup) { Copy-Item $configBackup $liveConfig -Force }
    } catch {
        $restored = $false
        Write-Warning "Could not restore installation metadata/configuration: $($_.Exception.Message)"
    }

    if ($Transaction['serviceWasRunning']) {
        try {
            Start-PathVeerService
            $svc = Get-Service -Name $ServiceName
            $svc.WaitForStatus('Running', $StatusTimeout)
        } catch {
            $restored = $false
            Write-Warning "Previous installation restored but the Service did not restart: $($_.Exception.Message)"
        }
    }

    return $restored
}

function Complete-InterruptedTransaction {
    # Runs before any new installation. Decides from the durable record
    # whether to restore the previous installation or finish committed cleanup.
    $transaction = Read-TransactionRecord
    if (-not $transaction) { return }

    Write-Step "Found an incomplete installation transaction ($($transaction['id']) from $($transaction['startedAtUtc']))."

    if ([bool]$transaction['committed']) {
        Write-Detail 'The previous transaction was committed; completing its cleanup.'
        try {
            $rollback = Assert-PathUnderInstallRoot -Path $transaction['rollbackDir'] -Field 'rollbackDir'
            if (Test-Path $rollback) { Remove-Item $rollback -Recurse -Force }
        } catch { Write-Warning "Cleanup left recovery material in place: $($_.Exception.Message)" }
        Remove-TransactionRecord
        return
    }

    $rollbackDir = $null
    try {
        $rollbackDir = Assert-PathUnderInstallRoot -Path $transaction['rollbackDir'] -Field 'rollbackDir'
    } catch {
        throw "An interrupted installation was detected but its recovery record is not trustworthy: $($_.Exception.Message) Installation stopped; recovery material was preserved at $TransactionPath."
    }

    if (-not (Test-Path $rollbackDir)) {
        throw "An interrupted installation was detected (phase '$($transaction['phase'])') but its rollback material is missing. Installation stopped. Inspect $InstallRoot manually; nothing was deleted."
    }

    if (Restore-PreviousInstallation -Transaction $transaction) {
        Write-Ok 'Previous installation restored from the interrupted transaction.'
        Remove-Item $rollbackDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-TransactionRecord
    } else {
        throw "Automatic recovery of the interrupted installation FAILED. Recovery material was preserved at $rollbackDir and $TransactionPath. Do not delete it; contact the PathVeer operator."
    }
}

function Set-CloudConfigurationDefaults {
    # P1: production (or explicit staging) Cloud configuration for a GENUINE
    # fresh installation only. Never redirects an existing installation.
    param([string]$Environment)

    if ($Environment -eq 'none') {
        Write-Detail 'Cloud defaults not applied (-CloudEnvironment none).'
        return
    }

    $configPath = Join-Path $ServiceDir 'appsettings.json'
    if (-not (Test-Path $configPath)) {
        Write-Warning "appsettings.json not found at $configPath; Cloud defaults not applied."
        return
    }

    $isStaging = $Environment -eq 'staging'
    $cloud = [ordered]@{
        BaseUrl           = if ($isStaging) { 'https://staging.pathveer.com' } else { 'https://app.pathveer.com' }
        HeartbeatInterval = if ($isStaging) { '00:00:30' } else { '00:15:00' }
        RequestTimeout    = '00:00:20'
    }

    $json = Get-Content $configPath -Raw | ConvertFrom-Json
    if ($json.PSObject.Properties.Name -contains 'Cloud') {
        $json.Cloud = [pscustomobject]$cloud
    } else {
        $json | Add-Member -NotePropertyName Cloud -NotePropertyValue ([pscustomobject]$cloud)
    }

    $json | ConvertTo-Json -Depth 100 | Set-Content -Path $configPath -Encoding UTF8
    Write-Detail "Cloud configuration applied ($Environment): $($cloud.BaseUrl), interval $($cloud.HeartbeatInterval)."
}

function Set-PathVeerService {
    $quoted = "`"$ServiceExe`""
    $current = Get-ServiceBinaryPath $ServiceName

    if (Test-ServiceExists $ServiceName) {
        if ($current -and ($current -ne $ServiceExe)) {
            Write-Detail "Repointing service from '$current'."
        }

        & sc.exe config $ServiceName binPath= $quoted start= delayed-auto displayName= $ServiceDisplayName | Out-Null
    }
    else {
        Write-Step "Creating Windows Service '$ServiceName'..."
        & sc.exe create $ServiceName binPath= $quoted start= delayed-auto displayName= $ServiceDisplayName | Out-Null
    }

    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failed to configure the service (exit $LASTEXITCODE)."
    }

    & sc.exe description $ServiceName $ServiceDescription | Out-Null
    & sc.exe failure $ServiceName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
    & sc.exe failureflag $ServiceName 1 | Out-Null
}

function Add-CliToPath {
    # Idempotent: the entry is added only when not already present, so repeated
    # installs cannot grow the machine PATH.
    $current = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
    $entries = @()

    if ($current) {
        $entries = $current -split ';' | Where-Object { $_ -ne '' }
    }

    $normalized = $CliDir.TrimEnd('\')

    $present = $entries | Where-Object {
        $_.Trim().TrimEnd('\') -ieq $normalized
    }

    if ($present) {
        Write-Detail 'PATH already contains the PathVeer CLI directory.'
        return
    }

    $entries += $CliDir

    [Environment]::SetEnvironmentVariable(
        'PATH', ($entries -join ';'), 'Machine')

    Write-Detail "Added '$CliDir' to the machine PATH."
    Write-Detail "Open a NEW terminal for 'pathveer' to resolve."
}

function Remove-CliFromPath {
    $current = [Environment]::GetEnvironmentVariable('PATH', 'Machine')

    if (-not $current) { return }

    $normalized = $CliDir.TrimEnd('\')

    # Removes ONLY PathVeer's own entry; unrelated entries keep their order.
    $entries = $current -split ';' |
        Where-Object { $_ -ne '' } |
        Where-Object { $_.Trim().TrimEnd('\') -ine $normalized }

    [Environment]::SetEnvironmentVariable(
        'PATH', ($entries -join ';'), 'Machine')
}

function New-CliCompatibilityShim {
    # Legacy CLI compatibility (Phase 36.7 decision: option B, a shim).
    # 'irandirect' forwards to the ONE PathVeer CLI implementation and prints a
    # deprecation notice to stderr. It is not a second CLI.
    $shimPath = Join-Path $CliDir 'irandirect.cmd'

    $shim = @(
        '@echo off'
        'REM Deprecated compatibility shim (Phase 36.7).'
        'REM Forwards to the PathVeer CLI. Remove after operators migrate.'
        'echo [deprecated] ''irandirect'' is now ''pathveer''. 1>&2'
        '"%~dp0PathVeer.Cli.exe" %*'
    )

    Set-Content -Path $shimPath -Value $shim -Encoding ASCII

    Write-Detail "Legacy 'irandirect' shim installed (forwards to pathveer)."
}

function Set-TrayStartupEntry {
    # Per-user autorun. The service is machine-level; the tray is not.
    if (-not (Test-Path $RunKeyPath)) {
        New-Item -Path $RunKeyPath -Force | Out-Null
    }

    Set-ItemProperty -Path $RunKeyPath -Name $TrayRunValueName -Value "`"$TrayExe`""

    Write-Detail "Tray autorun registered for user '$env:USERNAME'."
}

function Remove-TrayStartupEntry {
    if (-not (Test-Path $RunKeyPath)) { return }

    foreach ($name in @($TrayRunValueName, $LegacyTrayRunValue)) {
        $existing = Get-ItemProperty -Path $RunKeyPath -Name $name -ErrorAction SilentlyContinue

        if ($existing) {
            Remove-ItemProperty -Path $RunKeyPath -Name $name -ErrorAction SilentlyContinue
            Write-Detail "Removed autorun entry '$name'."
        }
    }
}

function Test-PathVeerReadiness {
    # SCM 'Running' alone is not accepted as proof of a successful upgrade.
    $service = Get-Service -Name $ServiceName -ErrorAction Stop

    if ($service.Status -ne 'Running') {
        return @{ Healthy = $false; Reason = "service status is $($service.Status)" }
    }

    # The primary control pipe must actually be served.
    $pipes = [System.IO.Directory]::GetFiles('\\.\pipe\')
    $pipeUp = $pipes | Where-Object { $_ -like '*PathVeer.Control.v1*' }

    if (-not $pipeUp) {
        return @{ Healthy = $false; Reason = 'primary control pipe PathVeer.Control.v1 is not available' }
    }

    # And the CLI must get a real answer back over it.
    if (Test-Path $CliExe) {
        & $CliExe status *> $null

        if ($LASTEXITCODE -ne 0) {
            return @{ Healthy = $false; Reason = "CLI status command failed (exit $LASTEXITCODE)" }
        }
    }

    return @{ Healthy = $true; Reason = 'process running, pipe available, status command succeeded' }
}

function Write-InstallManifest {
    param(
        [string]$Version,
        [bool]$LegacyMigrated,
        [string]$PreviousVersion
    )

    $manifest = [ordered]@{
        schemaVersion                   = 1
        productVersion                  = $Version
        installRoot                     = $InstallRoot
        serviceExecutablePath           = $ServiceExe
        cliExecutablePath               = $CliExe
        trayExecutablePath              = $TrayExe
        installedAtUtc                  = (Get-Date).ToUniversalTime().ToString('o')
        legacyServiceMigrationCompleted = $LegacyMigrated
        upgradedFromVersion             = $PreviousVersion
    }

    $manifest |
        ConvertTo-Json -Depth 4 |
        Set-Content -Path $ManifestPath -Encoding UTF8
}

function Get-PackageVersion {
    param([string]$Directory)

    $metadataPath = Join-Path $Directory 'package.json'

    if (-not (Test-Path $metadataPath)) {
        throw "package.json not found in $Directory. Build the package with New-PathVeerPackage.ps1."
    }

    return (Get-Content $metadataPath -Raw | ConvertFrom-Json).version
}

function Get-InstalledVersion {
    if (-not (Test-Path $ManifestPath)) { return $null }

    try {
        return (Get-Content $ManifestPath -Raw | ConvertFrom-Json).productVersion
    } catch {
        return $null
    }
}

# --- Phase 37.2: structured output / exit-code contract --------------------
# The bootstrapper reads these so it can render progress and classify failures
# without scraping human-readable host text. Codes are mirrored in
# PathVeer.Setup/SetupExitCodes.cs.

$Script:ExitCode = 0

        function Write-ProgressRecord {
        param(
            [Parameter(Mandatory = $true)] [string]$Stage,
            [string]$Message = ''
        )

        if ($ProgressFile) {
            $record = [ordered]@{
                stage     = $Stage
                message   = $Message
                timestamp = (Get-Date).ToUniversalTime().ToString('o')
            }
            Add-Content -Path $ProgressFile -Value ($record | ConvertTo-Json -Compress) -Encoding UTF8
        }

        Write-Step $Stage
        if ($Message) { Write-Detail $Message }
        }

        function Write-ResultRecord {
        param(
            [bool]$Success,
            [string]$Category = 'Success',
            [string]$Message = ''
        )

        $Script:ExitCode = if ($Success) { 0 } else { (Map-CategoryToExitCode $Category) }

        if ($ResultFile) {
            $record = [ordered]@{
                success   = $Success
                category  = $Category
                message   = $Message
                version   = if ($version) { $version } else { $null }
                timestamp = (Get-Date).ToUniversalTime().ToString('o')
            }
            Set-Content -Path $ResultFile -Value ($record | ConvertTo-Json -Depth 4) -Encoding UTF8
        }
        }

        function Map-CategoryToExitCode {
        param([string]$Category)
        switch ($Category) {
            'UserCancelled'          { return 100 }
            'ElevationDenied'        { return 101 }
            'InvalidArguments'       { return 102 }
            'DowngradeBlocked'       { return 103 }
            'PackageVerificationFail' { return 104 }
            'LegacyUnsupported'      { return 105 }
            'ServiceFailed'          { return 106 }
            'ReadinessFailed'        { return 107 }
            'UninstallFailed'        { return 108 }
            'PurgeFailed'            { return 109 }
            default                  { return 1 }
        }
        }

        function Compare-VersionOrder {
        param([string]$A, [string]$B)
        # Deterministic installed-version contract, shared with the GUI
        # classifier (InstallStateClassifier.CompareVersions). Mirrors the C#
        # CompareVersionParts decomposition:
        #   base : numeric major.minor.build
        #   rank : 1 = stable (no '-' tag), 0 = prerelease (has '-' tag)
        #   seq  : trailing integer of the prerelease tag (devsign.5 -> 5, beta.1 -> 1)
        # Order: base wins; stable outranks prerelease of same base; prereleases
        # ordered by seq. So 1.0.0-devsign.4 < 1.0.0-devsign.5 (upgrade) and
        # 1.0.0-devsign.6 > 1.0.0-devsign.5 (downgrade). Returns -1/0/1.
        function Pcf($v) {
            if ([string]::IsNullOrWhiteSpace($v)) { $v = '0.0.0' }
            $base = $v
            $rank = 1
            $seq  = 0
            $dash = $v.IndexOf('-')
            if ($dash -ge 0) {
                $base = $v.Substring(0, $dash)
                $rank = 0 # prerelease ranks BELOW stable
                $tag  = $v.Substring($dash + 1)
                $digits = ''
                foreach ($c in $tag.ToCharArray()) {
                    if ($c -match '[0-9]') { $digits += $c } else { $digits = '' }
                }
                if ($digits -ne '') { $seq = [int]$digits }
            }
            if (-not [version]::TryParse($base, [ref]$null)) { $base = '0.0.0' }
            return [PSCustomObject]@{ base = [version]::new($base); rank = $rank; seq = $seq }
        }
        $pa = Pcf $A
        $pb = Pcf $B
        $cb = $pa.base.CompareTo($pb.base)
        if ($cb -ne 0) { return $cb }
        $cr = $pa.rank.CompareTo($pb.rank)
        if ($cr -ne 0) { return $cr }
        return $pa.seq.CompareTo($pb.seq)
        }

        # --- Phase 37.2: Windows shell integration ---------------------------------

        function Get-CommonStartMenuPath {
        return Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
        }

        function New-StartMenuEntries {
        $startMenu = Get-CommonStartMenuPath
        $productDir = Join-Path $startMenu 'PathVeer'
        New-Item -ItemType Directory -Force -Path $productDir | Out-Null

        $trayExe = $TrayExe
        $cliExe  = $CliExe

        # Primary: launch the Tray/controller (not the Service binary).
        New-Shortcut -Path (Join-Path $productDir 'PathVeer.lnk') `
            -Target $trayExe `
            -Description 'Open PathVeer'

        # CLI shortcut opens a terminal with the CLI on PATH.
        New-Shortcut -Path (Join-Path $productDir 'PathVeer Command Line.lnk') `
            -Target 'cmd.exe' `
            -Arguments "/k `"`"$cliExe`" help`"" `
            -Description 'PathVeer command line'

        # Uninstall entry points at the bootstrapper (elevated).
        $setupExe = Join-Path $InstallRoot 'PathVeerSetup.exe'
        if (Test-Path $setupExe) {
            New-Shortcut -Path (Join-Path $productDir 'Uninstall PathVeer.lnk') `
                -Target $setupExe `
                -Arguments '--uninstall' `
                -Description 'Uninstall PathVeer'
        }

        Write-Detail "Start Menu entries created at $productDir"
        }

        function Remove-StartMenuEntries {
        $productDir = Join-Path (Get-CommonStartMenuPath) 'PathVeer'
        if (Test-Path $productDir) {
            Remove-Item $productDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Detail "Start Menu entries removed."
        }
        }

        function New-Shortcut {
        param(
            [string]$Path,
            [string]$Target,
            [string]$Arguments = '',
            [string]$Description = ''
        )

        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($Path)
        $shortcut.TargetPath = $Target
        if ($Arguments) { $shortcut.Arguments = $Arguments }
        if ($Description) { $shortcut.Description = $Description }
        $shortcut.WorkingDirectory = Split-Path $Target
        $shortcut.Save()
        }

        function Register-Uninstall {
        $key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PathVeer'
        $setupExe = Join-Path $InstallRoot 'PathVeerSetup.exe'

        New-Item -Path $key -Force | Out-Null
        Set-ItemProperty -Path $key -Name 'DisplayName'    -Value 'PathVeer'
        Set-ItemProperty -Path $key -Name 'DisplayVersion' -Value $version
        Set-ItemProperty -Path $key -Name 'Publisher'      -Value 'PathVeer'
        Set-ItemProperty -Path $key -Name 'InstallLocation' -Value $InstallRoot
        Set-ItemProperty -Path $key -Name 'UninstallString' -Value "`"$setupExe`" --uninstall"
        Set-ItemProperty -Path $key -Name 'QuietUninstallString' -Value "`"$setupExe`" --uninstall"
        Set-ItemProperty -Path $key -Name 'NoModify' -Value 1
        Set-ItemProperty -Path $key -Name 'NoRepair' -Value 0
        if (Test-Path $TrayExe) {
            Set-ItemProperty -Path $key -Name 'DisplayIcon' -Value $TrayExe
        }

        Write-Detail "Registered PathVeer in Apps & Features (uninstall -> $setupExe --uninstall)."
        }

        function Unregister-Uninstall {
        $key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PathVeer'
        if (Test-Path $key) {
            Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
            Write-Detail 'Uninstall registration removed.'
        }
        }

        # --- actions ---------------------------------------------------------------


function Invoke-Install {
    Assert-Administrator

    if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
        throw 'Specify -PackageDirectory (produced by New-PathVeerPackage.ps1).'
    }

    if (-not (Test-Path $PackageDirectory)) {
        throw "Package directory not found: $PackageDirectory"
    }

    $version         = Get-PackageVersion $PackageDirectory
    $previousVersion = Get-InstalledVersion

    # Phase 37.2: downgrade policy. Older-over-newer (incl. major) is blocked.
    if ($previousVersion -and (Compare-VersionOrder $previousVersion $version) -gt 0) {
        Write-ProgressRecord -Stage 'DowngradeBlocked' `
            -Message "Installed $previousVersion is newer than $version."
        Write-ResultRecord -Success $false -Category 'DowngradeBlocked' `
            -Message "A newer version ($previousVersion) is already installed. Setup cannot install $version over it."
        exit (Map-CategoryToExitCode 'DowngradeBlocked')
    }
    Write-Host ''
    Write-Step "PathVeer $version -> $InstallRoot"

    if ($previousVersion) {
        Write-Detail "Upgrading from installed version $previousVersion."
    } else {
        Write-Detail 'Fresh installation.'
    }

    # 1. Verify BEFORE any teardown, so a corrupt package cannot strand the box.
    Write-ProgressRecord -Stage 'VerifyingPackage' -Message 'Verifying package integrity...'
    try {
        Test-PackageIntegrity $PackageDirectory
    } catch {
        Write-ProgressRecord -Stage 'PackageVerificationFailed' -Message $_.Exception.Message
        Write-ResultRecord -Success $false -Category 'PackageVerificationFail' `
            -Message $_.Exception.Message
        exit (Map-CategoryToExitCode 'PackageVerificationFail')
    }

    # Phase 5A.2 (P7): serialized, transactional installation with automatic
    # rollback and interrupted-transaction recovery.
    $hadPreviousInstallation =
        ($null -ne $previousVersion) -or
        (Test-Path $ManifestPath) -or
        (Test-ServiceExists $ServiceName) -or
        (Test-Path (Join-Path $InstallRoot 'Service'))

    Enter-InstallLock
    $script:InstallTransaction = $null

    try {
        # Recover (or finish) any transaction an earlier invocation left.
        Complete-InterruptedTransaction

        # 2. Legacy authority down first.
        $legacyExisted = Test-ServiceExists $LegacyServiceName

        if ($legacyExisted) {
            Write-ProgressRecord -Stage 'StoppingLegacy' -Message 'Stopping legacy IranDirect service...'
            Stop-ServiceAndVerify -Name $LegacyServiceName -Label 'legacy IranDirect'
            Disable-LegacyService
        }

        # 3. Prepare the complete new payload and rollback space BEFORE
        # stopping the running application.
        $payloadBytes = [long]((Get-ChildItem $PackageDirectory -Recurse -File |
            Measure-Object Length -Sum).Sum)
        Test-InstallDiskCapacity -RequiredBytes ([long]($payloadBytes * 3))

        $txId = (Get-Date -Format 'yyyyMMddHHmmss') + '-' +
            ([guid]::NewGuid().ToString('N').Substring(0, 8))
        $rollbackDir = Join-Path $RollbackRoot $txId
        New-Item -ItemType Directory -Path $rollbackDir -Force | Out-Null

        $serviceWasRunning =
            (Test-ServiceExists $ServiceName) -and
            ((Get-Service $ServiceName).Status -eq 'Running')

        # Preserve the previous installation manifest and configuration.
        if (Test-Path $ManifestPath) {
            Copy-Item $ManifestPath (Join-Path $rollbackDir 'install-manifest.json') -Force
        }
        $liveConfig = Join-Path $ServiceDir 'appsettings.json'
        if (Test-Path $liveConfig) {
            Copy-Item $liveConfig (Join-Path $rollbackDir 'appsettings.json') -Force
        }

        $script:InstallTransaction = [ordered]@{
            id              = $txId
            startedAtUtc    = (Get-Date).ToUniversalTime().ToString('O')
            previousVersion = $previousVersion
            targetVersion   = $version
            rollbackDir     = $rollbackDir
            stagingDir      = $StagingDir
            serviceWasRunning = [bool]$serviceWasRunning
            phase           = 'prepared'
            committed       = $false
        }
        Write-TransactionRecord -Record $script:InstallTransaction

        # 4. Stop the current service, then quiesce the installed Tray
        # (path-scoped) BEFORE the binary swap.
        Write-ProgressRecord -Stage 'StoppingService' -Message 'Stopping PathVeer service...'
        Stop-ServiceAndVerify -Name $ServiceName -Label 'PathVeer'
        Stop-InstalledTrayIfRunning

        # 5. Activate the verified payload (previous components preserved).
        $script:InstallTransaction['phase'] = 'activating'
        Write-TransactionRecord -Record $script:InstallTransaction
        Write-ProgressRecord -Stage 'Installing' -Message 'Installing PathVeer binaries...'
        Install-Payload $PackageDirectory $rollbackDir

        # 5b. Cloud configuration: production defaults ONLY for a genuine
        # fresh installation. An existing installation is never redirected.
        if (-not $hadPreviousInstallation) {
            Set-CloudConfigurationDefaults -Environment $CloudEnvironment
        } elseif (-not (Test-Path $liveConfig)) {
            Write-Warning 'Existing installation detected but appsettings.json was missing (repair case). Cloud configuration was NOT changed automatically; review it manually.'
        }

        # 6. Point SCM at the canonical install root (never a dev checkout).
        Set-PathVeerService

        # 7. CLI discoverability.
        Add-CliToPath
        New-CliCompatibilityShim

        if ($InstallTray) {
            Set-TrayStartupEntry
        } else {
            Write-Detail 'Tray autorun not registered (pass -InstallTray to enable).'
        }

        # 8. Start and prove health.
        $script:InstallTransaction['phase'] = 'starting'
        Write-TransactionRecord -Record $script:InstallTransaction

        Write-ProgressRecord -Stage 'StartingService' -Message 'Starting PathVeer service...'
        Start-PathVeerService

        $service = Get-Service -Name $ServiceName
        $service.WaitForStatus('Running', $StatusTimeout)

        $readiness = Test-NewInstallReadiness
        if (-not $readiness.Healthy) {
            throw "PathVeer started but failed readiness validation: $($readiness.Reason)"
        }

        Write-Detail "Readiness: $($readiness.Reason)"

        # 9. COMMIT only now: manifest, then the durable committed marker.
        Write-InstallManifest `
            -Version $version `
            -LegacyMigrated $legacyExisted `
            -PreviousVersion $previousVersion

        $script:InstallTransaction['phase'] = 'committed'
        $script:InstallTransaction['committed'] = $true
        Write-TransactionRecord -Record $script:InstallTransaction
    }
    catch {
        $message = $_.Exception.Message
        Write-Warning "Installation failed: $message"

        $hasRollbackMaterial =
            $script:InstallTransaction -and
            $script:InstallTransaction['rollbackDir'] -and
            (Test-Path $script:InstallTransaction['rollbackDir']) -and
            @(Get-ChildItem $script:InstallTransaction['rollbackDir'] -ErrorAction SilentlyContinue).Count -gt 0 -and
            @(Get-ChildItem $script:InstallTransaction['rollbackDir'] -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -in @('Service', 'Cli', 'Tray') }).Count -gt 0

        if ($hasRollbackMaterial) {
            $script:InstallTransaction['phase'] = 'rollingBack'
            Write-TransactionRecord -Record $script:InstallTransaction

            if (Restore-PreviousInstallation -Transaction $script:InstallTransaction) {
                Write-Ok 'The previous installation was restored.'
                Remove-Item $script:InstallTransaction['rollbackDir'] -Recurse -Force -ErrorAction SilentlyContinue
                Remove-TransactionRecord
            } else {
                Write-ProgressRecord -Stage 'RollbackFailed' -Message 'Automatic rollback was incomplete.'
                Write-ResultRecord -Success $false -Category 'RollbackFailed' `
                    -Message "Installation failed ($message) and automatic rollback was INCOMPLETE. Recovery material was preserved at $($script:InstallTransaction['rollbackDir']) and $TransactionPath. Do not delete it; contact the PathVeer operator."
                exit 1
            }
        } else {
            # Failure before any replacement (or a fresh installation):
            # remove ONLY resources created by this failed attempt.
            Remove-TransactionRecord
            Remove-Item $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
            try { Stop-PathVeerService -Force } catch { }
            if (-not $hadPreviousInstallation) {
                if (Test-ServiceExists $ServiceName) { & sc.exe delete $ServiceName | Out-Null }
                foreach ($component in @('Service', 'Cli', 'Tray')) {
                    Remove-Item (Join-Path $InstallRoot $component) -Recurse -Force -ErrorAction SilentlyContinue
                }
                Write-Warning 'Fresh installation failed; the application files created by this attempt were removed. %ProgramData%\PathVeer was NOT touched.'
            }
        }

        Write-ProgressRecord -Stage 'InstallFailed' -Message $message
        Write-ResultRecord -Success $false -Category 'InstallFailed' -Message $message
        exit 1
    }
    finally {
        Exit-InstallLock
    }

    # Post-commit cleanup: the installation is committed and working. A
    # cleanup failure must never roll it back.
    try {
        if ($script:InstallTransaction['rollbackDir'] -and
            (Test-Path $script:InstallTransaction['rollbackDir'])) {
            Remove-Item $script:InstallTransaction['rollbackDir'] -Recurse -Force
        }
        Remove-TransactionRecord
    } catch {
        Write-Warning "Post-commit cleanup was incomplete ($($_.Exception.Message)); the committed installation remains active. Recovery material: $RollbackRoot"
    }

    # 8. Only now retire the legacy service.
    $legacyRemoved = $false

    if ($legacyExisted) {
        & sc.exe delete $LegacyServiceName | Out-Null
        Start-Sleep -Seconds 1
        $legacyRemoved = -not (Test-ServiceExists $LegacyServiceName)

        if ($legacyRemoved) {
            Write-Detail 'Legacy IranDirect service removed.'
        } else {
            Write-Warning 'Legacy service is marked for deletion but still present. It is stopped and disabled, so single authority holds. It will clear on reboot.'
        }
    }

    # 8b. Phase 3E.3B.2: deploy the protected independent DNS watchdog
    # (scripts copied with restricted ACL; Task Scheduler task armed).
    # MUST be ready before any managed NRPT activation. Non-fatal for
    # callers that do not supply the extracted recovery scripts.
    $recoveryInstaller = if ($RecoveryScriptDirectory) {
        Join-Path $RecoveryScriptDirectory 'Install-PathVeerDnsRecovery.ps1'
    } else { $null }

    if ($recoveryInstaller -and (Test-Path $recoveryInstaller)) {
        Write-ProgressRecord -Stage 'ArmingWatchdog' -Message 'Arming independent DNS watchdog...'
        try {
            & $recoveryInstaller -SourceDirectory $RecoveryScriptDirectory
            Write-Detail 'Independent DNS watchdog armed, started and readiness-verified (SYSTEM, boot + crash events + 1 min re-arm + restart-on-failure).'
        }
        catch {
            Write-Warning "Independent DNS watchdog readiness could NOT be established: $($_.Exception.Message). NRPT activation will be refused by the Service until the watchdog is ready."
        }
    }
    else {
        Write-Warning 'Recovery scripts not supplied; independent DNS watchdog not armed. NRPT activation will be refused by the Service until it is ready.'
    }

    # 9. Phase 37.2 shell integration (opt-in for backward-compatible dev behavior).
    if ($RegisterShell) {
        Write-ProgressRecord -Stage 'CreatingShortcuts' -Message 'Creating Start Menu entries...'
        New-StartMenuEntries
        Register-Uninstall
    }

    Write-ProgressRecord -Stage 'Finished' -Message "PathVeer $version installed."

    Write-Host ''
    Write-Ok "SUCCESS: PathVeer $version installed."
    Write-Detail "Service binary : $ServiceExe"
    Write-Detail "CLI            : $CliExe"
    Write-Detail "State root     : $env:ProgramData\PathVeer (untouched by this installer)"
    Write-Host ''

    if ($legacyExisted) {
        Write-Detail 'Legacy state at %ProgramData%\IranDirect was preserved for rollback.'
    }

    Write-ResultRecord -Success $true -Category 'Success' `
        -Message "PathVeer $version installed."
    exit $Script:ExitCode
}

function Invoke-Uninstall {
    Assert-Administrator

    # Capture the authoritative installed version from the install manifest BEFORE the uninstall
    # sequence deletes that manifest (see Remove-Item $InstallRoot below). Write-ResultRecord and
    # Unregister-Uninstall both read $version; under Set-StrictMode -Version Latest an uninitialized
    # read is a terminating VariableIsUndefined, so the value MUST be set here for every uninstall
    # path (normal and -PurgeState). Get-InstalledVersion is the same accessor Invoke-Status /
    # Get-InstallStateObject already use, reading productVersion from install-manifest.json.
    $version = Get-InstalledVersion

    Write-Host ''
    Write-Step 'Uninstalling PathVeer...'

    # Release managed routes while an authority still exists to do it.
    if ((Test-ServiceExists $ServiceName) -and
        ((Get-Service $ServiceName).Status -eq 'Running') -and
        (Test-Path $CliExe)) {

        Write-Step 'Releasing managed routes before removing the service...'

        & $CliExe disable *> $null

        if ($LASTEXITCODE -eq 0) {
            Write-Detail 'Managed routes released.'
        } else {
            Write-Warning 'Route release failed. Routes may remain applied; persistent state is being retained so a reinstall can reconcile them.'
        }
    }

    Write-ProgressRecord -Stage 'ReleasingRoutes' -Message 'Releasing managed routes...'

    if (Test-ServiceExists $ServiceName) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        & sc.exe delete $ServiceName | Out-Null
        Write-Detail 'PathVeer service removed.'
    }

    # Phase 3E.3B.2: disarm the independent DNS watchdog task before
    # removing the binaries. Its scripts live in the retained state root,
    # so a later reinstall can re-arm them.
    if ($RecoveryScriptDirectory) {
        $recoveryInstaller = Join-Path $RecoveryScriptDirectory 'Install-PathVeerDnsRecovery.ps1'
        if (Test-Path $recoveryInstaller) {
            try {
                & $recoveryInstaller -Uninstall
                Write-Detail 'Independent DNS watchdog task disarmed.'
            }
            catch {
                Write-Warning "Independent DNS watchdog task could not be disarmed: $($_.Exception.Message)"
            }
        }
    }
    else {
        $watchdogTask = Get-ScheduledTask -TaskName 'PathVeerDnsRecovery' -ErrorAction SilentlyContinue
        if ($watchdogTask) {
            Unregister-ScheduledTask -TaskName 'PathVeerDnsRecovery' -Confirm:$false
            Write-Detail 'Independent DNS watchdog task disarmed.'
        }
    }

    Remove-CliFromPath
    Write-Detail 'PATH entry removed.'

    Remove-TrayStartupEntry

    if (Test-Path $InstallRoot) {
        Remove-Item $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
        Write-Detail "Installed binaries removed from $InstallRoot."
    }

    if ($PurgeState) {
        $stateRoot = Join-Path $env:ProgramData 'PathVeer'

        if (Test-Path $stateRoot) {
            try {
                Remove-Item $stateRoot -Recurse -Force
                Write-Warning "EXPLICIT PURGE: deleted $stateRoot."
            } catch {
                Write-ProgressRecord -Stage 'PurgeFailed' -Message $_.Exception.Message
                Write-ResultRecord -Success $false -Category 'PurgeFailed' `
                    -Message "Failed to delete state at $stateRoot : $($_.Exception.Message)"
                exit (Map-CategoryToExitCode 'PurgeFailed')
            }
        }
    }
    else {
        Write-Host ''
        Write-Detail "Persistent state RETAINED at $env:ProgramData\PathVeer."
        Write-Detail 'It holds route ownership, the mutation journal and configuration.'
        Write-Detail 'Re-run with -PurgeState to delete it.'
    }

    # Phase 37.2 shell cleanup (only meaningful if RegisterShell was used).
    if ($RegisterShell) {
        Write-ProgressRecord -Stage 'RemovingShortcuts' -Message 'Removing Start Menu entries...'
        Remove-StartMenuEntries
        Unregister-Uninstall
    }

    Write-Detail "Legacy state at $env:ProgramData\IranDirect was not touched."

    Write-ProgressRecord -Stage 'Finished' -Message 'PathVeer uninstalled.'

    Write-Host ''
    Write-Ok 'SUCCESS: PathVeer uninstalled.'
    Write-ResultRecord -Success $true -Category 'Success' -Message 'PathVeer uninstalled.'
    exit $Script:ExitCode
}

function Invoke-Status {
    Write-Host ''
    Write-Step 'PathVeer installation status'

    $installedVersion = Get-InstalledVersion

    Write-Detail "Install root      : $InstallRoot $(if (Test-Path $InstallRoot) { '(present)' } else { '(absent)' })"
    Write-Detail "Installed version : $(if ($installedVersion) { $installedVersion } else { '<none>' })"

    if (Test-ServiceExists $ServiceName) {
        $service = Get-Service $ServiceName
        Write-Detail "PathVeer service  : $($service.Status) [$($service.StartType)]"
        Write-Detail "Service binary    : $(Get-ServiceBinaryPath $ServiceName)"
    } else {
        Write-Detail 'PathVeer service  : not installed'
    }

    if (Test-ServiceExists $LegacyServiceName) {
        $legacy = Get-Service $LegacyServiceName
        Write-Warning "Legacy IranDirect service is STILL PRESENT: $($legacy.Status) [$($legacy.StartType)]"
    } else {
        Write-Detail 'Legacy service    : absent (good)'
    }

    Write-Detail "State root        : $env:ProgramData\PathVeer $(if (Test-Path (Join-Path $env:ProgramData 'PathVeer')) { '(present)' } else { '(absent)' })"
    Write-Detail "Legacy state root : $env:ProgramData\IranDirect $(if (Test-Path (Join-Path $env:ProgramData 'IranDirect')) { '(present, retained)' } else { '(absent)' })"
    Write-Host ''
}

# Phase 37.2: machine-readable installation state for the bootstrapper UI.
function Get-InstallStateObject {
    $installedVersion = Get-InstalledVersion
    $serviceInstalled = Test-ServiceExists $ServiceName
    $legacyInstalled  = Test-ServiceExists $LegacyServiceName
    $legacyStateRoot  = Join-Path $env:ProgramData 'IranDirect'
    $pathVeerStateRoot = Join-Path $env:ProgramData 'PathVeer'
    $installRootPresent = (Test-Path $InstallRoot)
    $manifestPresent    = (Test-Path $ManifestPath)

    $state = [ordered]@{
        productInstalled        = ($null -ne $installedVersion)
        installedVersion        = $installedVersion
        serviceInstalled        = $serviceInstalled
        legacyIranDirectInstalled = $legacyInstalled
        legacyStatePresent      = (Test-Path $legacyStateRoot)
        pathVeerStatePresent    = (Test-Path $pathVeerStateRoot)
        installRootPresent      = $installRootPresent
        manifestPresent         = $manifestPresent
        partialInstallation     = ($installRootPresent -or $serviceInstalled) -and (-not $installedVersion)
    }

    return $state
}

function Invoke-StateJson {
    $state = Get-InstallStateObject
    $json = $state | ConvertTo-Json -Depth 4 -Compress
    if ($StateFile) {
        Set-Content -Path $StateFile -Value $json -Encoding UTF8
    } else {
        [Console]::Out.Write($json)
    }
}

if (-not $DefinitionOnly) {
    switch ($Action) {
        'install'   { Invoke-Install }
        'uninstall' { Invoke-Uninstall }
        'status'    { Invoke-Status }
        'statejson' { Invoke-StateJson }
    }
}
