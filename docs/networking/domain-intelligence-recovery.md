# Domain Intelligence — Deterministic DNS Selection & Independent Recovery
(Phase 3E.3B.2)

Complements `docs/networking/domain-intelligence.md` (architecture) and
`docs/networking/domain-intelligence-acceptance.md` (the consolidated
3E.3C live acceptance procedure).

**Nothing in this phase activates DNS policy or arms the watchdog on the
operator's live host.** The watchdog task must be armed BEFORE the first
NRPT activation of the next phase.

## 1. Deterministic NRPT policy

The managed catch-all rule (`Namespace "."`, display name
`PathVeer Domain Intelligence (managed)`) carries **exactly one
nameserver: `127.0.0.1`**:

```
Add-DnsClientNrptRule -Namespace '.' -NameServers @('127.0.0.1') ...
```

Why: Phase 3E.3B.1 proved that a secondary ordinary nameserver can
become the Windows DNS Client's preferred server after primary outages,
silently bypassing the classification pipeline. Deterministic coverage
requires a single nameserver; crash safety is provided by the watchdog
below, NOT by a fallback. Unrelated NRPT rules (corporate/VPN),
more-specific namespaces, adapter DNS settings and the
`NrptFallbackDnsServer` config key (deprecated, ignored) are untouched.
An existing non-owned `"."` rule is an incompatible catch-all —
activation refuses it.

Ownership: every owned rule carries the marker display name; removal
(`Remove-DnsClientNrptRule -Name <rule GUID> -Force`, with a
`-Namespace` fallback for older builds) is marker-scoped and idempotent.
The rule Name (GUID) is read from the normalized
`Select-Object Name, Namespace, NameServers, DisplayName |
ConvertTo-Json` projection and parsed with `System.Text.Json`.

## 2. Independent watchdog architecture

Task Scheduler has no native 1-second recurring trigger, so the primary
mechanism is a **lightweight watchdog loop supervised by Task Scheduler**:

| Element | Detail |
|---|---|
| Task | `PathVeerDnsRecovery`, principal SYSTEM/ServiceAccount/Highest, `MultipleInstances=IgnoreNew`, unlimited execution (`PT0S`) |
| Action | `powershell.exe … -File Invoke-PathVeerDnsRecovery.ps1 -Watch` |
| Triggers (secondary safeguards) | boot (+30 s), SCM crash/termination events 7031/7034, every 15 min (re-arm if the watchdog dies) |
| Scripts | `deployment/domain-intelligence/` — deployed by the installer to `%ProgramData%\PathVeer\recovery\` with protected ACL (SYSTEM + Administrators full, ordinary users read-only) |
| Heartbeat | `%ProgramData%\PathVeer\domain-intelligence-watchdog.heartbeat`, touched every ~5 s (UTC timestamp only) |
| Cadence | ~1.5 s while policy is active; 1 s probe timeout; 3 consecutive failures (~4.5 s) before recovery |
| Quarantine | `%ProgramData%\PathVeer\domain-intelligence-recovery.lock` (reason, UTC time, exact removed rule names) |
| Log | `%ProgramData%\PathVeer\logs\dns-recovery.log` (size-capped; reason/state only, no browsing data) |

**Health probe (local, upstream-independent):** the watchdog sends a TXT
query for `health.pathveer.local` with a random transaction ID over a
CONNECTED UDP socket to `127.0.0.1:53`. The PathVeer forwarder answers
it LOCALLY (before forwarding/classification) with a deterministic TXT
answer carrying the identity marker `pathveer-resolver-health-v1`:
`DnsResolverHealthProbe` in Core generates and verifies the exchange.
Verification requires: matching transaction ID, QR flag, QD/AN counts,
question correspondence, exact marker, and the connected source
endpoint. An intercepted/foreign DNS response (e.g. sing-box
`hijack-dns`) cannot produce the marker → probe fails. The probe never
touches upstream DNS or Internet, never establishes family trust and
never creates routes. An ordinary upstream DNS failure therefore cannot
be mistaken for resolver-process failure.

**Activation gates (Service-side, all mandatory before NRPT activation):**
1. no quarantine lock (`LoadRecoveryLock()` returns null);
2. fresh watchdog heartbeat (`IsWatchdogReady(10 s)`);
3. genuine local health-probe answer (`DnsResolverHealthProbe.ProbeAsync`)
   proving loopback DNS reaches OUR resolver — this declines DNS takeover
   safely on the ZoltVPN/sing-box configuration that intercepts port 53.

The resolver binds and health-verifies first; NRPT is activated only
after all gates. If any gate fails, the feature stays off for DNS policy,
Windows DNS is untouched, and the reason is logged. Startup recovery
passes (disabled feature), idempotent activation, concurrent
activation/recovery (quarantine re-check) and normal teardown are
handled; the quarantine lock is NEVER cleared by the Service — only an
explicit operator-controlled reactivation clears it.

## 3. Recovery behavior and targets

On verified resolver failure (or Service termination detected via SCM
status — never trusted alone):

1. Remove ONLY marker-matched owned NRPT rules by exact rule Name.
2. Ordinary Windows DNS behavior is restored (the pre-PathVeer policy is
   what remains; adapter DNS/VPN/manual routes are untouched).
3. Write the quarantine lock (reason + time + removed rule names) so the
   policy cannot be automatically reapplied.
4. Log the recovery reason locally.

**Targets (NOT yet verified — to be measured in 3E.3C):**
- detect verified resolver failure within **5 s** (3 × ~1.5 s probes);
- restore Windows DNS policy within **10 s**;
- measure detection time, NRPT removal time and actual DNS recovery
  time **separately** during live validation.

The 15-minute periodic trigger is a secondary safeguard only — never the
primary mechanism for restoring ordinary DNS connectivity. Boot and
crash-event triggers cover system restart, unexpected termination and
failed restart; uninstall disarms the task.

## 4. Lifecycle coverage

| Scenario | Mechanism |
|---|---|
| Interrupted activation | Idempotent activation; quarantine re-check after success; startup recovery pass |
| Normal feature disable | Service teardown removes owned rules before the resolver stops; watchdog idles, quarantine untouched |
| Unexpected Service termination | SCM status (fast) + local probe failure → recovery within target |
| Resolver failure with Service Running | Local probe (SCM "Running" is insufficient) → 3 consecutive failures → recovery |
| Failed Service restart | Boot/crash-event/periodic task triggers; no dependency on PathVeer startup |
| Watchdog failure | Task Scheduler boot/crash-event/periodic re-arm; one-shot passes remain idempotent |
| System restart | Boot trigger (+30 s) re-arms watchdog; heartbeat gate before activation |
| Uninstall | Installer disarms the task; owned rules cleaned by teardown/recovery |
| Concurrent activation & recovery | Marker-scoped idempotent Add/Get/Remove, bounded verification retries, quarantine re-check |
| Stale ownership state | Startup recovery pass; 5 s CIM check logs stale markers for reconciliation |

## 5. VPN compatibility policy

- **WireGuard:** loopback UDP/TCP port-53 delivery VERIFIED in 3E.3B.1
  (while SharedAccess, Hyper-V and WSL remained active). Full NRPT
  activation and automatic domain routing remain subject to the 3E.3C
  live acceptance.
- **ZoltVPN / sing-box 1.12.12:** the tested configuration
  (`auto_route`, `strict_route`, `hijack-dns` on `protocol: dns` and
  `port: 53`, ZoltVPN "dns outside tunnel" kill-switch WFP filters)
  intercepts or blocks loopback port 53. The activation-time health
  probe detects this and **declines DNS takeover safely**. PathVeer does
  NOT modify sing-box, ZoltVPN, WFP or kill-switch configuration, does
  NOT attempt to circumvent third-party DNS protections, and does NOT
  require disabling Hyper-V, WSL, Docker or SharedAccess.

## 6. Operator procedures

```powershell
# Arm (elevated; installer does this automatically for devsign.15+):
.\deployment\domain-intelligence\Install-PathVeerDnsRecovery.ps1

# Status / one-shot pass / disarm:
.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1 -Status
.\deployment\domain-intelligence\Invoke-PathVeerDnsRecovery.ps1
.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1 -Disarm

# Emergency manual recovery (marker-scoped):
Get-DnsClientNrptRule |
    Where-Object DisplayName -eq 'PathVeer Domain Intelligence (managed)' |
    ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
.\deployment\domain-intelligence\Invoke-PathVeerDnsRecovery.ps1 -Force

# Operator-controlled reactivation after a quarantine (only on an
# unblocked DNS environment, after verifying the watchdog is Ready):
Remove-Item "$env:ProgramData\PathVeer\domain-intelligence-recovery.lock"
```
