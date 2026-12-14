# PathVeer — Independent Domain-Intelligence DNS Recovery
#
# Removes ONLY PathVeer-owned NRPT rules when the PathVeer Service is
# not operating, so a stale catch-all DNS policy can never indefinitely
# disrupt Windows name resolution.
#
# Design invariants (Phase 3E.3A):
# - Ownership: only rules whose DisplayName matches the PathVeer marker
#   are ever removed. Corporate, VPN and all unrelated NRPT rules are
#   untouched.
# - Independence: runs outside the PathVeer Service (Task Scheduler,
#   SYSTEM); does not require PathVeer to be healthy or installed.
# - Adapter DNS is NEVER modified.
# - Bounded: local-only work, exits within seconds; safe to re-run.
# - Permanent background processes: none (Task Scheduler spawns this
#   script briefly and it exits).
#
# Decision matrix:
#   owned rules absent                 -> no-op
#   owned rules + service Running      -> no-op (healthy activation)
#   owned rules + service StartPending -> no-op (activation in progress;
#                                         next trigger re-checks)
#   owned rules + state NrptActive=false or file missing
#                                      -> remove (orphaned policy)
#   owned rules + service stopped/crashed
#                                      -> remove (independent recovery)
#
# Logging: %ProgramData%\PathVeer\logs\dns-recovery.log (size-capped).

[CmdletBinding()]
param(
    [string]$ServiceName = 'PathVeer',
    [string]$Marker = 'PathVeer Domain Intelligence (managed)',
    [string]$StateFilePath = (Join-Path $env:ProgramData 'PathVeer\domain-intelligence-state.json'),
    [string]$LogFilePath = (Join-Path $env:ProgramData 'PathVeer\logs\dns-recovery.log'),
    # Force removal regardless of service/state (emergency use).
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-RecoveryLog {
    param([string]$Message)

    try {
        $directory = Split-Path -Parent $LogFilePath
        if (-not (Test-Path $directory)) {
            New-Item -Path $directory -ItemType Directory -Force | Out-Null
        }

        # Size cap: keep the log bounded (rotate at 1 MiB).
        if ((Test-Path $LogFilePath) -and
            ((Get-Item $LogFilePath).Length -gt 1MB)) {
            Move-Item -Path $LogFilePath -Destination "$LogFilePath.1" -Force
        }

        Add-Content -Path $LogFilePath -Value (
            "{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
    }
    catch {
        # Logging must never prevent recovery.
    }
}

Write-RecoveryLog "Recovery pass started (pid $PID)."

try {
    # 1. Enumerate PathVeer-owned rules (marker match ONLY).
    $owned = @(Get-DnsClientNrptRule -ErrorAction Stop |
        Where-Object { $_.DisplayName -eq $Marker })

    if ($owned.Count -eq 0) {
        Write-RecoveryLog "No PathVeer-owned NRPT rules present; nothing to do."
        exit 0
    }

    Write-RecoveryLog ("Found {0} PathVeer-owned NRPT rule(s): {1}" -f
        $owned.Count, (($owned | ForEach-Object { $_.Namespace }) -join ', '))

    # 2. Service health (independent of PathVeer internals).
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $serviceStatus = if ($service) { $service.Status } else { 'NotInstalled' }

    if (-not $Force) {
        if ($serviceStatus -eq 'Running') {
            Write-RecoveryLog (
                "PathVeer Service is Running while owned rules exist; " +
                "assuming a healthy activation and leaving DNS policy alone.")
            exit 0
        }

        if ($serviceStatus -eq 'StartPending') {
            Write-RecoveryLog "PathVeer Service is starting; deferring to the next trigger."
            exit 0
        }
    }

    # 3. State marker (crash forensics only — the decision above does not
    #    depend on it; a missing/corrupt state file must never block
    #    recovery).
    $nrptActive = $false
    if (Test-Path $StateFilePath) {
        try {
            $state = Get-Content $StateFilePath -Raw | ConvertFrom-Json
            $nrptActive = [bool]$state.NrptActive
        }
        catch {
            Write-RecoveryLog "State file unreadable; treating as inactive."
        }
    }

    Write-RecoveryLog (
        "Proceeding with removal (service=$serviceStatus, " +
        "stateNrptActive=$nrptActive, force=$Force).")

    # 4. Remove ONLY the owned rules. Removal is by the rule's NAME (its
    #    identity GUID) on current Windows builds — Remove-DnsClientNrptRule
    #    has NO -Namespace parameter there (live-verified, Phase 3E.3B);
    #    -Namespace is kept as a fallback for older builds. Unrelated
    #    rules (any other name/display name) are never touched.
    $removed = 0
    foreach ($rule in $owned) {
        $ruleName = $rule.Name
        if ($ruleName) {
            Remove-DnsClientNrptRule -Name $ruleName -Force
        }
        else {
            Remove-DnsClientNrptRule -Namespace $rule.Namespace -Force
        }

        $removed++
        Write-RecoveryLog "Removed owned NRPT rule (namespace '$($rule.Namespace)', name '$ruleName')."
    }

    # 5. Verify.
    $remaining = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -eq $Marker })

    if ($remaining.Count -gt 0) {
        Write-RecoveryLog "WARNING: $($remaining.Count) owned rule(s) remain after removal."
        exit 1
    }

    Write-RecoveryLog "Recovery complete: $removed owned rule(s) removed; Windows DNS restored."
    exit 0
}
catch {
    Write-RecoveryLog "Recovery FAILED: $($_.Exception.Message)"
    exit 1
}
