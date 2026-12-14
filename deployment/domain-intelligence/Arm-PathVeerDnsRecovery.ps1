# PathVeer — Arm/Disarm the Independent DNS Watchdog Task
#
# Registers (or removes) a bounded Windows Task Scheduler task that runs
# Invoke-PathVeerDnsRecovery.ps1 -Watch independently of the PathVeer
# Service:
#
#   - at system start (30 s delay: lets services settle);
#   - whenever any service crashes or terminates unexpectedly
#     (System log, Service Control Manager, events 7031/7034);
#   - every 1 minute (bounded re-arm safeguard if the watchdog dies);
#   - automatically on task failure (restart every 1 minute, up to 3).
#
# The 15-minute periodic trigger formerly used here was NOT a bounded
# recovery safeguard for an unexpected watchdog termination; the
# 1-minute repetition + restart-on-failure settings close that gap
# (Phase 3E.3C.1). Timing targets are NOT claimed as measured.
#
# The task supervises a lightweight watchdog LOOP (~1.5 s local UDP
# health probes, 5 s heartbeat) — it is NOT a resident PathVeer
# background service and does not depend on the Service process. Task
# Scheduler supports no native 1-second recurring trigger, hence the
# loop. MultipleInstances=IgnoreNew prevents duplicate watchdogs.
#
# Must be ARMED BEFORE the first DNS (NRPT) activation: the Service
# refuses activation without a fresh watchdog heartbeat.
#
# Usage (elevated):
#   .\Arm-PathVeerDnsRecovery.ps1                  # arm the watchdog task
#   .\Arm-PathVeerDnsRecovery.ps1 -Disarm          # remove the task
#   .\Arm-PathVeerDnsRecovery.ps1 -Status          # show registration
#   .\Arm-PathVeerDnsRecovery.ps1 -RunNow          # start the watchdog task

[CmdletBinding()]
param(
    [switch]$Disarm,
    [switch]$Status,
    [switch]$RunNow,
    [string]$TaskName = 'PathVeerDnsRecovery',
    [string]$ScriptPath = (Join-Path $PSScriptRoot 'Invoke-PathVeerDnsRecovery.ps1')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# --- elevation guard ---------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Arming/disarming the DNS recovery task requires elevation (run as Administrator).'
}

if ($Status) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = $task | Get-ScheduledTaskInfo
        [PSCustomObject]@{
            State        = $task.State
            LastRunTime  = $info.LastRunTime
            LastResult   = $info.LastTaskResult
            NextRunTime  = $info.NextRunTime
            ScriptPath   = $ScriptPath
        } | Format-List
    }
    else {
        "Task '$TaskName' is NOT registered."
    }
    return
}

if ($Disarm) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        "Task '$TaskName' removed."
    }
    else {
        "Task '$TaskName' was not registered."
    }
    return
}

if ($RunNow) {
    Start-ScheduledTask -TaskName $TaskName
    "Started '$TaskName'."
    return
}

if (-not (Test-Path $ScriptPath)) {
    throw "Recovery script not found: $ScriptPath"
}

# --- task definition ---------------------------------------------------
# The watchdog loop is the PRIMARY mechanism (~1.5 s probes). Its
# -Watch process runs continuously under Task Scheduler supervision;
# boot/crash-event/periodic triggers restart it if it dies.
$action = New-ScheduledTaskAction `
    -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ScriptPath`" -Watch"

$bootTrigger = New-ScheduledTaskTrigger -AtStartup
$bootTrigger.Delay = 'PT30S'

# Service Control Manager crash/termination events (any service; the
# recovery script is a bounded no-op when PathVeer is not involved).
# pwsh 7 note: the trigger object is built as a client-only CIM
# instance of MSFT_TaskEventTrigger (Activator.CreateInstance over a
# CimClass is not supported in PowerShell 7).
$crashTriggerClass = Get-CimClass -ClassName MSFT_TaskEventTrigger `
    -Namespace Root/Microsoft/Windows/TaskScheduler

$crashTrigger = New-CimInstance `
    -CimClass $crashTriggerClass `
    -ClientOnly `
    -Property @{
        Enabled = $true
        Subscription =
            "<QueryList><Query Id=`"0`" Path=`"System`">" +
            "<Select Path=`"System`">*[System[Provider[@Name='Service Control Manager'] " +
            "and (EventID=7031 or EventID=7034)]]</Select></Query></QueryList>"
    }

$periodicTrigger = New-ScheduledTaskTrigger -Once -At (
    (Get-Date).AddMinutes(1)) -RepetitionInterval (
    [TimeSpan]::FromMinutes(1))

$principalAccount = New-ScheduledTaskPrincipal -UserId 'SYSTEM' `
    -LogonType ServiceAccount -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval ([TimeSpan]::FromMinutes(1)) `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable `
    -DontStopIfGoingOnBatteries `
    -AllowStartIfOnBatteries

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger @($bootTrigger, $crashTrigger, $periodicTrigger) `
    -Principal $principalAccount `
    -Settings $settings `
    -Description ('PathVeer independent DNS watchdog: ~1.5s local resolver health probes; removes ONLY PathVeer-owned NRPT rules on verified failure. Never touches adapter DNS or unrelated rules.') `
    -Force | Out-Null

"Task '$TaskName' registered (SYSTEM watchdog; boot + service-crash events + 1 min re-arm + restart-on-failure)."
"Armed BEFORE the next Domain Intelligence DNS activation — this is required."
