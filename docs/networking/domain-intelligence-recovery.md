# Domain Intelligence — DNS Recovery Design (Phase 3E.3A)

This document specifies how Windows name resolution is protected when the
PathVeer Service stops operating while PathVeer-owned NRPT policy is
active. It complements `docs/networking/domain-intelligence.md`
(architecture) and `docs/networking/domain-intelligence-validation.md`
(the controlled live validation sequence).

**Nothing in this phase activates DNS policy or arms the task.** The
recovery task MUST be armed BEFORE the first NRPT activation of the next
phase.

## Failure coverage matrix

| Failure | Mechanism | Layer |
|---|---|---|
| Normal shutdown | Deactivation removes owned NRPT rules BEFORE the resolver stops; activation marker cleared | 1 (Service, in-process) |
| Resolver startup failure (NRPT never activated) | Windows DNS untouched — feature stays off for that run | — (never activated) |
| Resolver failure while the Service runs | (Live-test item) Windows DNS client failover to the rule's fallback nameserver; Service logs + next sweep | 2 (NRPT rule fallback) |
| Unexpected Service termination (crash) | Rule fallback nameserver keeps DNS working immediately; recovery task removes the stale rule within ≤ 15 min (usually seconds after the crash event) | 2 + 3 |
| Failed Service restart (repeated crash) | Recovery task: rules exist + service not Running → removed | 3 |
| Interrupted activation (crash mid-activation) | Activation is idempotent on restart; if the feature is disabled afterwards, the startup recovery pass removes orphaned owned rules | 1 + 3 |
| Computer restart | Boot trigger of the recovery task + the rule's fallback nameserver during the gap | 2 + 3 |
| Feature disable (config) | Startup recovery pass removes orphaned owned rules before anything else | 1 |
| Application uninstall | The installer removes owned rules by marker (documented manual command until the installer hook ships); the recovery task remains as a safety net and can be removed with `-Disarm` | 3 + manual |

## Layer 2 — fallback nameserver inside the owned NRPT rule

The owned catch-all rule carries `127.0.0.1` FIRST and the operator's
previous DNS server as a fallback (`@('127.0.0.1','<previous>')`):

- **Documented Windows behavior:** the Windows DNS Client sends queries
  for the matched namespace to the rule's nameservers and **fails over
  to the next nameserver when the current one fails or times out**.
  When the local resolver dies, resolution continues through the
  fallback without any extra process.
- **Assumption requiring live testing (validation step 10):** whether
  the fallback ever receives queries while the primary (127.0.0.1) is
  healthy, and how quickly Windows reorders after failures. If healthy
  operation leaks queries to the fallback, classification misses some
  requests (no routes learned for them) — a coverage limitation, not a
  failure. The validation sequence measures this explicitly.
- **Known limitation (stale fallback):** the fallback is captured at
  activation time. If the VPN later provides a DIFFERENT DNS server,
  queries that bypass to the fallback use the stale server until
  re-activation. The primary path (local resolver) follows the current
  adapter DNS automatically; only the fallback is static. Documented
  honestly; a live-rule refresh is a candidate future correction if the
  validation step shows material impact.

## Layer 3 — independent Task Scheduler recovery

Files (committed, NOT installed or armed in this phase):

- `deployment/domain-intelligence/Invoke-PathVeerDnsRecovery.ps1`
- `deployment/domain-intelligence/Arm-PathVeerDnsRecovery.ps1`

### Behavior

1. Enumerates NRPT rules and selects ONLY rules whose `DisplayName`
   matches the PathVeer ownership marker
   (`PathVeer Domain Intelligence (managed)`).
2. If no owned rules exist → bounded no-op.
3. If the PathVeer Service is `Running` → no-op (healthy activation is
   never fought).
4. If the Service is `StartPending` → defer to the next trigger.
5. Otherwise (stopped, crashed, not installed) → removes ONLY the
   marker-matched rules, verifies removal, and logs to
   `%ProgramData%\PathVeer\logs\dns-recovery.log` (size-capped).
6. Adapter DNS is never modified; unrelated NRPT rules are never
   touched; the state file is read (if readable) for forensics only —
   recovery never depends on it.

### Triggers (armed task, runs as SYSTEM, 5-minute execution cap,
single-instance)

- At system start (90 s delay).
- On Service Control Manager events 7031/7034 (service crash/termination —
  any service; the script is a no-op when PathVeer is not involved).
- Every 15 minutes (catch-all for missed triggers).

### Arming / disarming (elevated)

```powershell
# ARM (required before the first DNS activation):
.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1

# Status / one manual run / disarm:
.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1 -Status
.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1 -RunNow
.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1 -Disarm
```

### Emergency manual recovery (works even with no task, no service)

```powershell
# Current Windows builds identify NRPT rules by Name (GUID) —
# Remove-DnsClientNrptRule has no -Namespace parameter there.
Get-DnsClientNrptRule |
    Where-Object DisplayName -eq 'PathVeer Domain Intelligence (managed)' |
    ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
```

On older Windows builds where `Remove-DnsClientNrptRule -Namespace`
exists, `-Namespace '.' -Force` works equally. The scripted variant
handles both automatically:

```powershell
.\deployment\domain-intelligence\Invoke-PathVeerDnsRecovery.ps1 -Force
```

or the forced scripted variant:

```powershell
.\deployment\domain-intelligence\Invoke-PathVeerDnsRecovery.ps1 -Force
```

## Layer 1 — Service-side startup recovery and sweep (implemented in 3E.3A)

- **Learned-route recovery:** the coordinator persists the identities of
  the /32 routes it installed (route identities only — no browsing
  data) in `domain-intelligence-state.json`. On EVERY Service start
  (enabled or disabled) a recovery pass deletes routes recorded but no
  longer claimed, so a crash, failed restart or disable cycle cannot
  leave stale learned routes behind.
- **NRPT orphan recovery:** unchanged from 3E.2B (owned rules removed at
  startup when the feature is disabled but the activation marker says
  they exist).
- **Bounded expiry sweep:** the hosted service now runs a periodic sweep
  (`ExpirySweepSeconds`, default 60 s): family-store TTL expiry,
  coordinator-owned route cleanup, and gateway-change invalidation —
  never a full reconcile cycle.

## What the recovery does NOT do (deliberately)

- Does not modify network adapter DNS configuration (NRPT-only cleanup).
- Does not remove country-prefix routes, custom routes (including the
  working `account.tamin.ir` route), or the route inventory owned by
  the certified reconcile machinery.
- Does not create any permanently running background service.
