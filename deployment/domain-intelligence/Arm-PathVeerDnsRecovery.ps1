# PathVeer — Arm/Disarm the Independent DNS Recovery Task
#
# Registers (or removes) a bounded Windows Task Scheduler task that runs
# Invoke-PathVeerDnsRecovery.ps1 independently of the PathVeer Service:
#
#   - at system start (90 s delay: lets services settle);
#   - whenever any service crashes or terminates unexpectedly
#     (System log, Service Control Manager, events 7031/7034 — the
#     script itself is a bounded no-op when PathVeer rules do not exist
#     or the service is healthy);
#   - every 15 minutes (catch-all for missed triggers).
#
# The task is a short-lived SYSTEM process — NOT a resident background
# service. It must be ARMED BEFORE the first DNS (NRPT) activation of
# the Domain Intelligence feature.
#
# Usage (elevated):
#   .\Arm-PathVeerDnsRecovery.ps1                 # arm the task
#   .\Arm-PathVeerDnsRecovery.ps1 -Disarm         # remove the task
#   .\Arm-PathVeerDnsRecovery.ps1 -Status         # show registration
#   .\Arm-PathVeerDnsRecovery.ps1 -RunNow         # one manual run (test)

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
$action = New-ScheduledTaskAction `
    -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ScriptPath`""

$bootTrigger = New-ScheduledTaskTrigger -AtStartup
$bootTrigger.Delay = 'PT90S'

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
    (Get-Date).AddMinutes(15)) -RepetitionInterval (
    [TimeSpan]::FromMinutes(15))

$principalAccount = New-ScheduledTaskPrincipal -UserId 'SYSTEM' `
    -LogonType ServiceAccount -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::FromMinutes(5)) `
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
    -Description ('PathVeer independent DNS recovery: removes ONLY PathVeer-owned NRPT rules when the PathVeer Service is not operating. Never touches adapter DNS or unrelated rules.') `
    -Force | Out-Null

"Task '$TaskName' registered (SYSTEM; boot + service-crash events + 15 min)."
"Armed BEFORE the next Domain Intelligence DNS activation — this is required."
