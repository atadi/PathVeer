<#
.SYNOPSIS
    Focused Phase 3E.3C.1 regression tests for the independent DNS
    recovery script's one-shot mode.

.DESCRIPTION
    Isolated fixtures ONLY: dot-sources Invoke-PathVeerDnsRecovery.ps1
    with -LibraryOnly (no recovery pass, no watchdog loop), shadows
    Get-DnsClientNrptRule / Remove-DnsClientNrptRule with in-memory
    fixtures, and runs under Set-StrictMode -Version Latest. NO live
    NRPT policy is created or modified; no elevation required.

    Covers:
      A) zero owned rules          -> no-op, collection is an array
      B) one owned rule            -> removed by exact Name
      C) multiple owned rules      -> all removed, unrelated untouched
      D) unrelated NRPT rules      -> preserved
      E) repeated recovery         -> idempotent
      F) exit-code semantics       -> failed remove returns false
      G) StrictMode compatibility  -> harness runs with StrictMode Latest
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script = 'C:\codespace\PathVeer\deployment\domain-intelligence\Invoke-PathVeerDnsRecovery.ps1'
if (-not (Test-Path $script)) { throw "Recovery script not found: $script" }

# Dot-source functions only (no main body execution).
. $script -LibraryOnly -Marker 'PathVeer Domain Intelligence (managed)' `
    -StateFilePath (Join-Path $env:TEMP 'pv-recovery-fixture-state.json') `
    -LogFilePath (Join-Path $env:TEMP 'pv-recovery-fixture.log') `
    -HeartbeatPath (Join-Path $env:TEMP 'pv-recovery-fixture.heartbeat') `
    -RecoveryLockPath (Join-Path $env:TEMP 'pv-recovery-fixture.lock')

$fail = 0
$pass = 0

function Assert([bool]$condition, [string]$name) {
    if ($condition) {
        Write-Output "PASS $name"
        $script:pass++
    }
    else {
        Write-Output "FAIL $name"
        $script:fail++
    }
}

# --- fixture state -----------------------------------------------------
$script:FixtureRules = @()
$script:RemovedNames = @()
$script:FixtureHealthy = $true

function Test-ResolverHealth {
    # Fixture: simulate a genuine PathVeer health answer (healthy) or a
    # dead resolver while the Service remains Running.
    return $script:FixtureHealthy
}

function Get-DnsClientNrptRule {
    # Shadow the cmdlet with the in-memory fixture collection. Emit like
    # the real cmdlet (unrolled): zero rules -> no pipeline output.
    return @($script:FixtureRules)
}

function Remove-DnsClientNrptRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Name,
        [Parameter(Mandatory = $false)][string]$Namespace,
        [Parameter(Mandatory = $false)][switch]$Force
    )

    if ($Name) {
        $script:RemovedNames += $Name
        $script:FixtureRules = @($script:FixtureRules |
            Where-Object { $_.Name -ne $Name })
    }
    elseif ($Namespace) {
        $script:RemovedNames += "ns:$Namespace"
        $script:FixtureRules = @($script:FixtureRules |
            Where-Object { $_.Namespace -ne $Namespace })
    }
}

function New-FixtureRule([string]$name, [string]$namespace, [string]$display) {
    return [PSCustomObject]@{
        Name        = $name
        Namespace   = $namespace
        DisplayName = $display
    }
}

function Reset-Fixture {
    $script:FixtureRules = @()
    $script:RemovedNames = @()
}

# A) zero owned rules: Get-OwnedRules must yield an EMPTY ARRAY, not $null;
#    Test-RecoveryNeeded returns $null (no verified failure).
Reset-Fixture
$owned = Get-OwnedRules
Assert ($null -ne $owned) 'A: zero rules returns a collection (not $null)'
Assert ($owned.Count -eq 0) 'A: zero rules count is 0'
$reason = Test-RecoveryNeeded
Assert ($null -eq $reason) 'A: zero rules -> no recovery needed'
$result = Invoke-RecoveryPass -Reason 'fixture-test'
Assert (-not $result) 'A: zero rules -> recovery pass is a no-op'
Assert ($script:RemovedNames.Count -eq 0) 'A: zero rules -> no removals'

# B) one owned rule.
Reset-Fixture
$script:FixtureRules = @(New-FixtureRule '{11111111-1111-1111-1111-111111111111}' '.' 'PathVeer Domain Intelligence (managed)')
$owned = Get-OwnedRules
Assert ($owned.Count -eq 1) 'B: one rule collection count is 1'
$reason = Test-RecoveryNeeded
Assert ($null -eq $reason) 'B: healthy Service + healthy resolver + one rule -> no recovery'
$script:FixtureHealthy = $false
$deadResolverReason = Test-RecoveryNeeded
Assert ($deadResolverReason -eq 'resolver-unresponsive-with-service-running') 'B: dead resolver WITH Service Running -> recovery reason (SCM status alone insufficient)'
$script:FixtureHealthy = $true
$result = Invoke-RecoveryPass -Reason 'fixture-forced'
Assert ($result) 'B: one rule removed successfully'
Assert ($script:RemovedNames.Count -eq 1) 'B: exactly one removal'
Assert ($script:RemovedNames[0] -eq '{11111111-1111-1111-1111-111111111111}') 'B: removal by exact rule Name'

# C/D) multiple owned + unrelated rules preserved.
Reset-Fixture
$script:FixtureRules = @(
    (New-FixtureRule '{22222222-2222-2222-2222-222222222222}' '.' 'PathVeer Domain Intelligence (managed)'),
    (New-FixtureRule '{33333333-3333-3333-3333-333333333333}' 'corp.example' 'Corporate VPN DNS'),
    (New-FixtureRule '{44444444-4444-4444-4444-444444444444}' 'vpn.internal' 'VPN DNS'),
    (New-FixtureRule '{55555555-5555-5555-5555-555555555555}' '.' 'PathVeer Domain Intelligence (managed)')
)
$owned = Get-OwnedRules
Assert ($owned.Count -eq 2) 'C: two owned rules recognized'
$result = Invoke-RecoveryPass -Reason 'fixture-forced'
Assert ($result) 'C: multiple owned rules removed successfully'
Assert ($script:RemovedNames.Count -eq 2) 'C: exactly two removals'
Assert ($script:FixtureRules.Count -eq 2) 'D: two unrelated rules remain'
Assert ((@($script:FixtureRules | Where-Object { $_.DisplayName -eq 'PathVeer Domain Intelligence (managed)' }).Count) -eq 0) 'D: no owned rules remain'
Assert ((@($script:FixtureRules | Where-Object { $_.Namespace -eq 'corp.example' }).Count) -eq 1) 'D: corporate rule preserved'
Assert ((@($script:FixtureRules | Where-Object { $_.Namespace -eq 'vpn.internal' }).Count) -eq 1) 'D: VPN rule preserved'

# E) repeated recovery is idempotent.
$result2 = Invoke-RecoveryPass -Reason 'fixture-repeat'
Assert (-not $result2) 'E: repeated pass with no owned rules is a no-op'
Assert ($script:RemovedNames.Count -eq 2) 'E: no duplicate removals'
Assert ($script:FixtureRules.Count -eq 2) 'E: unrelated rules still intact'

# F) exit-code semantics: a removal that leaves owned rules returns false.
Reset-Fixture
$script:FixtureRules = @(New-FixtureRule '{66666666-6666-6666-6666-666666666666}' '.' 'PathVeer Domain Intelligence (managed)')
function Remove-DnsClientNrptRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Name,
        [Parameter(Mandatory = $false)][string]$Namespace,
        [Parameter(Mandatory = $false)][switch]$Force
    )
    # Simulate a failed removal: record nothing, leave the rule.
}
$result3 = Invoke-RecoveryPass -Reason 'fixture-failed-removal'
Assert (-not $result3) 'F: failed removal returns false (one-shot would exit 1)'

Write-Output ''
if ($fail -gt 0) {
    Write-Output "RECOVERY TESTS FAILED: $fail failed, $pass passed"
    exit 1
}

Write-Output "ALL RECOVERY TESTS PASSED: $pass passed (StrictMode Latest, isolated fixtures, no live NRPT changes)"
exit 0
