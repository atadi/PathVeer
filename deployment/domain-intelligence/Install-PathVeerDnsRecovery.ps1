# PathVeer — Deploy the Protected Independent DNS Recovery Infrastructure
#
# Copies the recovery scripts to a protected machine-level location
# (%ProgramData%\PathVeer\recovery), restricts modification to SYSTEM
# and Administrators, then arms the Task Scheduler watchdog task. The
# Service checks the watchdog's heartbeat before any NRPT activation.
#
# Called by the installer (tools\Install-PathVeer.ps1, install action) and
# optionally on uninstall to disarm the task. Requires elevation.
#
# Usage:
#   .\Install-PathVeerDnsRecovery.ps1 [-SourceDirectory <dir>] [-Uninstall]

[CmdletBinding()]
param(
    [string]$SourceDirectory = $PSScriptRoot,
    [string]$TaskName = 'PathVeerDnsRecovery',
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$stateRoot = Join-Path $env:ProgramData 'PathVeer'
$deployRoot = Join-Path $stateRoot 'recovery'
$deployedInvoke = Join-Path $deployRoot 'Invoke-PathVeerDnsRecovery.ps1'
$deployedArm = Join-Path $deployRoot 'Arm-PathVeerDnsRecovery.ps1'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Deploying the DNS recovery infrastructure requires elevation (run as Administrator).'
}

if ($Uninstall) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        "Watchdog task '$TaskName' removed."
    }
    else {
        "Watchdog task '$TaskName' was not registered."
    }
    return
}

$invokeSource = Join-Path $SourceDirectory 'Invoke-PathVeerDnsRecovery.ps1'
$armSource = Join-Path $SourceDirectory 'Arm-PathVeerDnsRecovery.ps1'

foreach ($path in @($invokeSource, $armSource)) {
    if (-not (Test-Path $path)) {
        throw "Recovery script missing from deployment source: $path"
    }
}

New-Item -ItemType Directory -Path $deployRoot -Force | Out-Null
Copy-Item $invokeSource $deployedInvoke -Force
Copy-Item $armSource $deployedArm -Force

# Protect scripts and recovery state from unauthorized modification:
# disable inheritance, grant SYSTEM + Administrators full control,
# leave ordinary users read-only (no write).
try {
    & icacls $deployRoot /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
    "Recovery scripts deployed to $deployRoot (protected ACL)."
}
catch {
    throw "Could not protect the recovery scripts: $($_.Exception.Message)"
}

# Arm the watchdog task against the PROTECTED copy (SYSTEM execution).
& $deployedArm -ScriptPath $deployedInvoke

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    throw "Watchdog task '$TaskName' was not registered."
}

if ($task.Principal.UserId -ne 'SYSTEM') {
    throw "Watchdog task '$TaskName' does not run as SYSTEM ($($task.Principal.UserId))."
}

# Phase 3E.3C.1: successful deployment MUST include a RUNNING
# watchdog, not merely a registered task. Start-ScheduledTask is
# idempotent here (MultipleInstances=IgnoreNew).
if ($task.State -ne 'Running') {
    Start-ScheduledTask -TaskName $TaskName
    Write-Output "Watchdog task '$TaskName' started."
}
else {
    Write-Output "Watchdog task '$TaskName' already running."
}

# Verify readiness via a FRESH heartbeat (the same signal the Service
# requires before any NRPT activation). Bounded ~15 s wait.
$heartbeat = Join-Path $stateRoot 'domain-intelligence-watchdog.heartbeat'
$ready = $false
for ($attempt = 0; $attempt -lt 15; $attempt++) {
    if (Test-Path $heartbeat) {
        $ageSeconds = ([DateTime]::UtcNow -
            (Get-Item $heartbeat).LastWriteTimeUtc).TotalSeconds
        if ($ageSeconds -ge 0 -and $ageSeconds -le 10) {
            $ready = $true
            break
        }
    }
    Start-Sleep -Seconds 1
}

if (-not $ready) {
    throw "Watchdog readiness NOT established: no fresh heartbeat at $heartbeat within 15 s. Domain Intelligence activation will be refused (by design)."
}

$running = Get-ScheduledTask -TaskName $TaskName
Write-Output "Watchdog readiness VERIFIED: task $($running.State), SYSTEM/Highest, fresh heartbeat ($([math]::Round($ageSeconds,1))s)."
Write-Output 'Installation did NOT activate Domain Intelligence (disabled by default).'
