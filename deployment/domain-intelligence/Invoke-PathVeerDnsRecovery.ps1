# PathVeer — Independent Domain-Intelligence DNS Recovery & Watchdog
#
# Removes ONLY PathVeer-owned NRPT rules when the PathVeer resolver is
# verified unavailable, so a stale catch-all DNS policy can never
# indefinitely disrupt Windows name resolution.
#
# Design invariants (Phase 3E.3B.2):
# - Ownership: only rules whose DisplayName matches the PathVeer marker
#   are ever removed, by their exact rule Name (GUID). Corporate, VPN and
#   all unrelated NRPT rules are untouched.
# - Independence: runs outside the PathVeer Service (Task Scheduler,
#   SYSTEM); SCM status alone is never trusted as resolver health.
# - Deterministic selection: managed NRPT policy has ONLY 127.0.0.1 as
#   nameserver. Crash safety comes from THIS watchdog, not a fallback.
# - Health probe: a local TXT query answered by PathVeer's own resolver
#   with a fixed identity marker. No upstream DNS / Internet dependency;
#   the probe can never establish family trust or create routes.
# - Bounded: ~1.5 s cadence, 1 s probe timeout, 3 consecutive failures,
#   bounded logs. No browsing history is logged.
# - Quarantine: verified recovery writes a lock (reason + time + rule
#   names) that the Service honors by refusing NRPT activation, so a
#   failed policy cannot be automatically reapplied.
# - Adapter DNS is NEVER modified.
#
# Modes:
#   (default)  one-shot recovery pass (boot / crash-event / periodic
#              safeguards and manual emergency runs)
#   -Watch     continuous watchdog loop (~1.5 s) with a freshness
#              heartbeat; Task Scheduler supervises (boot trigger,
#              crash events, periodic re-arm).
#   -Force     emergency removal regardless of health/state.
#   -LibraryOnly loads functions only (isolated test fixtures); no
#              recovery pass, no watchdog loop, no task execution.
#
# Logging: %ProgramData%\PathVeer\logs\dns-recovery.log (size-capped).

[CmdletBinding()]
param(
    [string]$ServiceName = 'PathVeer',
    [string]$Marker = 'PathVeer Domain Intelligence (managed)',
    [string]$StateFilePath = (Join-Path $env:ProgramData 'PathVeer\domain-intelligence-state.json'),
    [string]$LogFilePath = (Join-Path $env:ProgramData 'PathVeer\logs\dns-recovery.log'),
    [string]$HeartbeatPath = (Join-Path $env:ProgramData 'PathVeer\domain-intelligence-watchdog.heartbeat'),
    [string]$RecoveryLockPath = (Join-Path $env:ProgramData 'PathVeer\domain-intelligence-recovery.lock'),
    # Continuous watchdog loop (~1.5 s) supervised by Task Scheduler.
    [switch]$Watch,
    # Emergency removal regardless of health/state.
    [switch]$Force,
    [int]$ProbeTimeoutMs = 1000,
    [int]$FailureThreshold = 3,
    # Load functions only (isolated test harness dot-sources with this
    # switch); never used by the armed task or normal operation.
    [switch]$LibraryOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Must match PathVeer.Core.Domains.DnsWire.DnsResolverHealthProbe.
$ProbeQuestionName = 'health.pathveer.local'
$ProbeQuestionType = 16 # TXT
$HealthMarker = 'pathveer-resolver-health-v1'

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

function Write-WatchdogHeartbeat {
    try {
        $directory = Split-Path -Parent $HeartbeatPath
        if (-not (Test-Path $directory)) {
            New-Item -Path $directory -ItemType Directory -Force | Out-Null
        }
        # Touch only (no browsing data, no credentials).
        Set-Content -Path $HeartbeatPath -Value ([DateTimeOffset]::UtcNow.ToString('o')) -Force
    }
    catch {
        # A missing heartbeat safely blocks activation (fail-closed).
    }
}

function Get-OwnedRules {
    # The unary comma prevents PowerShell from unrolling the collection
    # into the pipeline: zero rules yields an EMPTY ARRAY (not $null),
    # one rule yields a one-element array, many rules a full array.
    # Otherwise Set-StrictMode -Version Latest makes `$owned.Count`
    # throw "The property 'Count' cannot be found on this object" for
    # the zero-rule case (Phase 3E.3C live finding).
    return ,@(Get-DnsClientNrptRule -ErrorAction Stop |
        Where-Object { $_.DisplayName -eq $Marker })
}

function Get-ServiceStatus {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($service) { return [string]$service.Status }
    return 'NotInstalled'
}

function Get-NrptActive {
    if (-not (Test-Path $StateFilePath)) { return $false }
    try {
        return [bool]((Get-Content $StateFilePath -Raw | ConvertFrom-Json).NrptActive)
    }
    catch {
        return $false
    }
}

function New-ProbeQuery {
    param([uint16]$TransactionId)

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)

    $hi = [byte](($TransactionId -shr 8) -band 0xFF)
    $lo = [byte](($TransactionId -band 0xFF))
    $bw.Write([byte]$hi); $bw.Write([byte]$lo)
    $bw.Write([byte]0x01); $bw.Write([byte]0x00) # RD
    $bw.Write([byte]0x00); $bw.Write([byte]0x01) # QD=1
    $bw.Write([byte]0x00); $bw.Write([byte]0x00) # AN=0
    $bw.Write([byte]0x00); $bw.Write([byte]0x00)
    $bw.Write([byte]0x00); $bw.Write([byte]0x00)

    foreach ($label in $ProbeQuestionName.Split('.')) {
        $bw.Write([byte]$label.Length)
        $bw.Write([System.Text.Encoding]::ASCII.GetBytes($label))
    }
    $bw.Write([byte]0)
    $bw.Write([byte](($ProbeQuestionType -shr 8) -band 0xFF))
    $bw.Write([byte](($ProbeQuestionType -band 0xFF)))
    $bw.Write([byte]0x00); $bw.Write([byte]0x01) # IN
    $bw.Flush()

    return $ms.ToArray()
}

function Test-ResolverHealth {
    # Returns $true only for a genuine PathVeer health answer received
    # from 127.0.0.1:53 via a CONNECTED socket (source endpoint pinned).
    $txId = [uint16](Get-Random -Minimum 1 -Maximum 65535)
    $query = New-ProbeQuery -TransactionId $txId
    $markerBytes = [System.Text.Encoding]::ASCII.GetBytes($HealthMarker)

    $udp = $null
    try {
        $udp = [System.Net.Sockets.UdpClient]::new()
        $udp.Client.ReceiveTimeout = $ProbeTimeoutMs
        $udp.Connect('127.0.0.1', 53)
        $null = $udp.Send($query, $query.Length)

        $endpoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        $response = $udp.Receive([ref]$endpoint)

        if ($endpoint.ToString() -ne '127.0.0.1:53') { return $false }
        if ($response.Length -lt ($query.Length + 12)) { return $false }
        if ($response[0] -ne $query[0] -or $response[1] -ne $query[1]) { return $false }
        if (($response[2] -band 0x80) -eq 0) { return $false } # QR
        if ($response[5] -ne 1) { return $false }               # AN=1

        # Question correspondence (name wire + type + class).
        for ($i = 12; $i -lt $query.Length; $i++) {
            if ($response[$i] -ne $query[$i]) { return $false }
        }

        # Exact identity marker (length-prefixed TXT RDATA) at the tail.
        if ($response.Length -lt ($markerBytes.Length + 1)) { return $false }
        $markerStart = $response.Length - $markerBytes.Length
        if ($response[$markerStart - 1] -ne [byte]$markerBytes.Length) { return $false }
        for ($i = 0; $i -lt $markerBytes.Length; $i++) {
            if ($response[$markerStart + $i] -ne $markerBytes[$i]) { return $false }
        }

        return $true
    }
    catch {
        return $false
    }
    finally {
        if ($udp) { $udp.Close() }
    }
}

function Write-RecoveryLock {
    param([string]$Reason, [string[]]$RuleNames)

    try {
        $record = [PSCustomObject]@{
            Reason          = $Reason
            RecoveredAtUtc  = [DateTimeOffset]::UtcNow.ToString('o')
            RemovedRuleNames = @($RuleNames)
        }
        $record | ConvertTo-Json -Compress |
            Set-Content -Path $RecoveryLockPath -Encoding UTF8 -Force
    }
    catch {
        Write-RecoveryLog "Could not write quarantine lock: $($_.Exception.Message)"
    }
}

function Invoke-RecoveryPass {
    param([string]$Reason)

    $owned = Get-OwnedRules

    if ($owned.Count -eq 0) {
        return $false
    }

    Write-RecoveryLog ("RECOVERY triggered ({0}): {1} owned rule(s)." -f
        $Reason, $owned.Count)

    $removed = @()
    foreach ($rule in $owned) {
        $ruleName = $rule.Name
        if ($ruleName) {
            Remove-DnsClientNrptRule -Name $ruleName -Force
            $removed += $ruleName
        }
        else {
            Remove-DnsClientNrptRule -Namespace $rule.Namespace -Force
            $removed += $rule.Namespace
        }
        Write-RecoveryLog ("Removed owned NRPT rule (name '{0}', namespace '{1}')." -f
            $ruleName, $rule.Namespace)
    }

    $remaining = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -eq $Marker })

    if ($remaining.Count -gt 0) {
        Write-RecoveryLog "WARNING: $($remaining.Count) owned rule(s) remain after removal."
        return $false
    }

    Write-RecoveryLock -Reason $Reason -RuleNames $removed
    Write-RecoveryLog ("RECOVERY complete ({0}): Windows DNS policy restored; " +
        "policy quarantined against automatic reactivation.")

    return $true
}

function Test-RecoveryNeeded {
    # Returns a reason string, or $null when healthy / no policy.
    $owned = Get-OwnedRules
    if ($owned.Count -eq 0) { return $null }

    $serviceStatus = Get-ServiceStatus

    if ($Force) { return 'forced-emergency-removal' }
    if ($serviceStatus -eq 'NotInstalled' -or $serviceStatus -eq 'Stopped') {
        return "service-not-running ($serviceStatus)"
    }
    if ($serviceStatus -eq 'StartPending') { return $null } # activation in progress

    # Service Running: SCM status alone is NOT health. Probe the resolver.
    if (-not (Test-ResolverHealth)) {
        return 'resolver-unresponsive-with-service-running'
    }

    return $null
}

# ---------------------------------------------------------------------------
# One-shot mode: bounded, idempotent, safe for boot/event/periodic triggers.
# ---------------------------------------------------------------------------
if (-not $Watch -and -not $LibraryOnly) {
    Write-RecoveryLog "Recovery pass started (pid $PID, one-shot)."
    try {
        $reason = Test-RecoveryNeeded
        if ($reason) {
            $recovered = Invoke-RecoveryPass -Reason $reason
            if (-not $recovered) {
                Write-RecoveryLog 'Recovery pass could not remove all owned rules.'
                exit 1
            }
        }
        else {
            Write-RecoveryLog 'No verified resolver failure; nothing to do.'
        }
        exit 0
    }
    catch {
        Write-RecoveryLog "Recovery FAILED: $($_.Exception.Message)"
        exit 1
    }
}

# ---------------------------------------------------------------------------
# Watchdog mode: continuous ~1.5 s supervision, heartbeat every ~5 s.
# Task Scheduler (boot / crash-event / periodic) is the supervisor.
# ---------------------------------------------------------------------------
if (-not $Watch) {
    # Library-only load: no task loop, no process-level side effects.
    return
}
Write-RecoveryLog "Watchdog started (pid $PID, cadence 1.5s, threshold $FailureThreshold)."
Write-WatchdogHeartbeat
$lastHeartbeat = [DateTime]::UtcNow
$consecutiveFailures = 0
$lastState = 'idle'

try {
    while ($true) {
        try {
            # Fast path: state marker (cheap file read). A quarantine lock
            # means the policy was already recovered — stay idle so the
            # failed policy cannot be automatically reapplied.
            $quarantined = Test-Path $RecoveryLockPath
            $active = (-not $quarantined) -and (Get-NrptActive)
            $state = if ($active) { 'active' } else { 'idle' }
            if ($state -ne $lastState) {
                Write-RecoveryLog "Watchdog state: $lastState -> $state."
                $lastState = $state
                $consecutiveFailures = 0
            }

            if ($active) {
                $serviceStatus = Get-ServiceStatus
                $healthy = $false

                if ($serviceStatus -eq 'Running' -or $serviceStatus -eq 'StartPending') {
                    # ~1.5 s cadence: local UDP probe, no upstream DNS.
                    $healthy = Test-ResolverHealth
                }

                if ($healthy) {
                    $consecutiveFailures = 0
                }
                else {
                    $consecutiveFailures++
                    $reason = if ($serviceStatus -eq 'Running') {
                        'resolver-unresponsive-with-service-running'
                    } else {
                        "service-not-running ($serviceStatus)"
                    }

                    if ($consecutiveFailures -ge $FailureThreshold) {
                        Write-RecoveryLog ("Verified resolver failure after {0} " +
                            "consecutive checks (~{1}s): {2}." -f
                            $consecutiveFailures, ($consecutiveFailures * 1.5), $reason)
                        $null = Invoke-RecoveryPass -Reason $reason
                        $consecutiveFailures = 0
                    }
                }
            }
            else {
                $consecutiveFailures = 0
            }

            if (([DateTime]::UtcNow - $lastHeartbeat).TotalSeconds -ge 5) {
                Write-WatchdogHeartbeat
                $lastHeartbeat = [DateTime]::UtcNow

                # Bounded CIM check (~5 s): verify actual owned-rule state
                # against the marker; log stale ownership for the Service's
                # startup recovery pass (never modifies unrelated rules).
                if ($active) {
                    $ownedNow = Get-OwnedRules
                    if ($ownedNow.Count -eq 0) {
                        Write-RecoveryLog 'State marker active but no owned NRPT rule present (stale ownership); Service startup recovery will reconcile.'
                    }
                }
            }
        }
        catch {
            Write-RecoveryLog "Watchdog iteration error: $($_.Exception.Message)"
        }

        Start-Sleep -Milliseconds 1500
    }
}
finally {
    Write-RecoveryLog "Watchdog exiting (pid $PID)."
}
