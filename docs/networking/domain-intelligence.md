# Domain Intelligence (Phases 3E.2A–3E.3B.2 — feature-flagged, DISABLED by default)

Domain intelligence teaches PathVeer's routing about **specific destinations
behind Iranian domestic public and private-intranet DNS answers** (the
Tamin auth case). It classifies DNS responses the host already receives,
learns the involved /32 destinations, and routes them directly through
the Service's normal gateway — while every safety invariant of the
certified routing runtime is preserved.

**Status:** implemented, composition-validated, and **off by default**
(`DomainIntelligence:Enabled=false`). Since 3E.3B.2 the managed NRPT
rule is deterministic (single nameserver `127.0.0.1`) with an
independent health-probe watchdog; activation is gated on watchdog
readiness and a compatible loopback DNS environment. Nothing activates
on an operator host until explicitly enabled with an authorized
installer upgrade. Live end-to-end activation, watchdog timing targets
and route-installation latency remain subject to the 3E.3C acceptance
procedure — see [Verification status](#verification-status).

## Architecture at a glance

```
application DNS query (UDP/TCP, loopback only)
        │
        ▼
DnsForwarderServer (loopback:53 in production)      ← NEVER started unless Enabled
   ├─ forwards query VERBATIM to upstream
   │    (injected resolver → config → adapter DNS, 30 s cache,
   │     re-resolve on failure, recursion-validated)
   ├─ verifies response integrity (transaction ID, question
   │    correspondence, size bound, QR flag)
   ▼
DomainClassificationPipeline
   ├─ PublicSuffixList → registrable family (embedded full PSL)
   ├─ verdict: DomesticPublic / IntranetCandidate / Invalidated
   ├─ rebinding defense (consecutive foreign answers → invalidate)
   ├─ manual overrides + safety context (protected subnets)
   ▼
route decision (only when a NEW /32 must exist for this answer)
   ▼
RouteDecisionCoordinator  (Service-side, single mutation authority)
   ├─ targeted /32 install via IRouteManager.AddRoutesAsync
   │    (NEVER a full reconcile cycle per DNS request)
   ├─ per-destination coalescing (Lazy in-flight map)
   ├─ CONFIRM the effective route before answering
   ▼
release upstream response unchanged   ── or ──   SERVFAIL
```

Key components:

| Component | Role |
|---|---|
| `DnsForwarderServer` (Core) | Loopback-only UDP+TCP forwarding resolver; raw response forwarding preserves EDNS/DNSSEC/CNAME semantics by construction. |
| `DomainClassificationPipeline` (Core) | Classifies upstream responses into families; emits route decisions and a `ResponseDisposition` (Release / ReleaseRouteConfirmed / ServfailRouteNotConfirmed). |
| `DomainFamilyStore` (Core) | Bounded, **in-memory** learned family/address store (eviction caps, TTL-bounded expiry; intentionally NOT persisted — restarts are naturally clean; recovery metadata lives in the state store). |
| `RouteDecisionCoordinator` (Core) | Production coordinator: targeted install + confirmation through the Service-owned `IRouteManager`; coalesces concurrent decisions for the same destination; periodic bounded sweep (TTL expiry + coordinator-owned route cleanup + gateway-change invalidation); persists owned route identities for crash-safe cleanup. |
| `DomainRoutePolicySource` (Core) | Bridges learned /32s into the runtime observation merge (same ownership path as custom routes), so reconciliation maintains rather than removes them. |
| `NrptPolicyManager` (Core) | Windows NRPT lifecycle: idempotent activate/deactivate, marker-based ownership, catch-all conflict detection. |
| `IDomainRoutingSafetyContext` (Core) | Live production context (Phase 3E.3A): reads the effective country-prefix dataset from the same `CountryPrefixStore` the observation merge uses, and derives protected subnets from the on-link IPv4 subnets of Up interfaces. (The 3E.2B composition registered a static EMPTY context — corrected: with empty prefixes no domestic family could ever be trusted and no LAN/VPN subnet was protected.) |
| `DomainIntelligenceStateStore` (Core) | Minimal activation-state + coordinator-owned route identities (`domain-intelligence-state.json`) for crash recovery. |
| `DomainIntelligenceHostedService` (Service) | Full lifecycle: recovery pass → bind resolver → health-verify → activate NRPT; deactivation in reverse order. |

## Route-before-response guarantee

A DNS answer that requires a direct route is **never released before the
route is confirmed** in the effective Windows route table:

- `RouteDecisionCoordinator.RequestDirectRouteAsync` installs the /32 and
  immediately re-reads the effective routes; only an observed route yields
  `Confirmed=true`.
- If the route cannot be installed or confirmed, the pipeline returns
  `ServfailRouteNotConfirmed` and the forwarder answers the client with a
  SERVFAIL built **from the query** — the upstream answer is never released
  unprepared. There is no fail-open, no direct fallback, no partial
  delivery: the application retries, by then the route may exist.
- Upstream resolution failure → SERVFAIL as well.

Latency note: `RouteConfirmTimeout` is currently 750 ms (raised from the
PoC's 250 ms pending a disposable-VM measurement of real Windows
route-install + enumeration latency).

## Single mutation authority

The DNS forwarder never mutates routes. Every route change — country
prefixes, custom routes, and learned domain /32s — flows through the same
Service-owned `IRouteManager` with the existing ownership/reconcile
machinery:

- Learned /32s enter the desired-prefix merge through
  `DomainRoutePolicySource` (concatenated after custom routes in
  `PathVeerRuntimeObservationSource.LoadPrefixesAsync`), so a reconcile
  cycle sees them as **owned desired state** and will not remove them.
- The coordinator performs only **targeted** installs/deletions; no
  reconcile cycle is triggered per DNS request.
- Gateway and interface come from the applied runtime state — the same
  gateway the country-prefix routes use. Without applied state the
  coordinator refuses with an actionable reason.

## Windows NRPT integration

When enabled (and `NrptEnabled=true`), the feature points Windows name
resolution at the local resolver with a **catch-all NRPT rule**
(`Namespace "."`, **single nameserver `127.0.0.1`** — Phase 3E.3B.2):

- **Deterministic selection.** No secondary ordinary nameserver: the
  Windows DNS Client could park on a fallback after primary outages and
  silently bypass classification (live-verified, 3E.3B.1). Crash safety
  is provided by the independent watchdog, not by a fallback.
- **Port 53 on loopback.** NRPT sends port-53 DNS to rule nameservers;
  arbitrary ports are not supported by NRPT. The production resolver
  binds loopback:53; test suites retain high ports (`UdpTestPorts`).
- **Activation ordering & gates.** UDP/TCP listeners bind and
  health-verify first; NRPT is activated only after a fresh independent
  watchdog heartbeat, no quarantine lock, and a genuine local
  health-probe answer proving loopback:53 reaches OUR resolver. A bind
  failure, failed gate or incompatible DNS environment (e.g. the
  ZoltVPN/sing-box port-53 interception) leaves the feature off for that
  run and Windows DNS untouched.
- **Ownership marker.** Every owned rule carries the display name
  `PathVeer Domain Intelligence (managed)`. Deactivation removes ONLY
  marker-matched rules — unrelated corporate/VPN NRPT rules are never
  touched.
- **Conflict policy.** An existing non-owned `"."` rule is an incompatible
  catch-all: activation FAILS with a clear reason and nothing is
  overwritten. (Windows NRPT resolves the most-specific matching
  namespace, so corporate/VPN rules keep precedence over the catch-all.)
- **Idempotency.** Re-activation with the owned rule present is a no-op;
  deactivation with zero owned rules succeeds.
- **Never exposed externally.** The resolver binds loopback only; a
  non-loopback bind is rejected by construction.

## Crash recovery (Phase 3E.3B.2)

Managed NRPT carries ONLY `127.0.0.1`; crash safety is provided by the
independent watchdog (full design:
`docs/networking/domain-intelligence-recovery.md`):

1. **Independent watchdog** (Task Scheduler, SYSTEM, ~1.5 s cadence):
   a local TXT health probe answered by PathVeer's own resolver with the
   identity marker `pathveer-resolver-health-v1`; no upstream DNS or
   Internet dependency. Verifies transaction ID, QR flag, answer count,
   question correspondence, exact marker and connected source endpoint.
   On 3 consecutive failures (~4.5 s) or Service termination it removes
   ONLY marker-matched owned rules by exact rule `Name` and writes a
   quarantine lock (reason + time). **Targets:** detect ≤5 s, restore
   DNS policy ≤10 s — to be measured in 3E.3C.
2. **Activation gates** (watchdog heartbeat ≤10 s, no quarantine,
   genuine loopback health answer) refuse NRPT activation when the
   watchdog or DNS transport is not ready; the quarantine lock prevents
   uncontrolled reactivation (explicit operator clear required).
3. **Recovery passes on every Service start** (enabled or disabled):
   orphaned owned NRPT rules removed when the feature is disabled;
   coordinator-owned learned routes recorded by a previous run deleted
   (persisted route identities) — BEFORE anything else.
4. **Secondary safeguards:** boot, SCM crash-event and 15-minute periodic
   task triggers (re-arm if the watchdog dies); uninstall disarms the
   task. The 15-minute trigger is NEVER the primary recovery mechanism.

The state store persists only the activation fact, the coordinator's
owned-route identities and the watchdog quarantine/heartbeat metadata
(no browsing data, no learned domains, no credentials). Adapter DNS,
VPN configuration and manual routes are never modified by recovery.

## Emergency manual procedure

If Windows DNS appears routed through a dead PathVeer resolver (rule
present, service gone), run as administrator:

```powershell
# Current Windows builds identify NRPT rules by Name (GUID):
Get-DnsClientNrptRule |
    Where-Object DisplayName -eq 'PathVeer Domain Intelligence (managed)' |
    ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
```

Only rules carrying the PathVeer marker match; unrelated NRPT policy is
unaffected. The independent recovery task and the startup recovery pass
perform the same marker-filtered removal automatically (see
`docs/networking/domain-intelligence-recovery.md`).

## Upstream selection and response handling

Priority: injected resolver func (composition; production passes null) →
`DomainIntelligence:UpstreamResolver` → currently configured adapter DNS
(WireGuard-provided DNS is picked up automatically). The choice is cached
for `UpstreamRefreshSeconds` (30 s) and re-resolved on failure with
recursion re-validation (the upstream may never be the forwarder's own
endpoint).

Forwarding is raw and verbatim: CNAME chains, EDNS OPT records and DNSSEC
proofs are preserved by construction. The hardened reader is fail-open for
classification (an unparseable upstream response is released unchanged
with no route decisions) but strict for response integrity: transaction-ID
mismatch (spoof resistance), question mismatch, non-response, or
oversized payloads are dropped → SERVFAIL.

## Privacy posture

- Queries are forwarded to the operator's own upstream resolver — PathVeer
  adds no third-party DNS dependency.
- What PathVeer retains: registrable-domain family names, verdicts,
  answer IPs and TTLs in the bounded family store — the same class of data
  the routing tables already hold. No browsing history, no query logs.
- The feature is disabled by default and must be explicitly enabled.

## Known limitations

- **DoH/DoT applications** bypass the system resolver and therefore never
  reach the local resolver (Firefox secure-DNS, Chrome secure DNS, etc.).
  Their domains are simply not classified — no harm, no coverage.
- **VPN / Proxifier interplay:** while a VPN or Proxifier manages traffic,
  PathVeer's direct routes are moot for that traffic; the feature's
  routes only matter for direct-mode deployments. The observation merge
  keeps the learned /32s consistent across mode switches.
- **IPv6:** answers for A records are classified and routed; AAAA answers
  are classified but the coordinator currently installs only IPv4 /32s.
- **Non-53 upstream ports** are fine for the forwarder, but NRPT itself
  can only point clients at port 53 — hence the loopback:53 production
  listener.

## Configuration (appsettings.json)

```json
{
  "DomainIntelligence": {
    "Enabled": true,
    "NrptEnabled": true,
    "ListenPort": 53,
    "UpstreamResolver": "",
    "NrptFallbackDnsServer": ""
  }
}
```

All keys are optional; the feature is off unless `Enabled=true`.

- `ListenPort` defaults to **5353** (test-friendly). `NrptEnabled=true`
  **requires** `ListenPort=53` — Windows NRPT always queries rule
  nameservers on port 53 — and composition rejects the combination
  otherwise with an actionable error.
- `NrptFallbackDnsServer`: **DEPRECATED / UNUSED** since 3E.3B.2. The
  managed rule now carries only `127.0.0.1`; this key is ignored (kept
  for configuration compatibility).
- `UpstreamResolver`: explicit upstream (IP, port 53). Empty = the
  currently configured adapter DNS (WireGuard-provided DNS picked up
  automatically).
- Invalid configuration is rejected at composition time (`Validate()`),
  matching the Phase 3B validation conventions — keep the section valid
  BEFORE enabling.

## VPN compatibility policy (3E.3B.2)

- **WireGuard:** loopback UDP/TCP port-53 delivery **VERIFIED** while
  SharedAccess/Hyper-V/WSL remain active (3E.3B.1). Full NRPT
  activation and automatic domain routing remain subject to 3E.3C live
  acceptance.
- **ZoltVPN / sing-box 1.12.12:** the tested configuration
  (`auto_route`, `strict_route`, `hijack-dns` on `protocol: dns` and
  `port: 53`, ZoltVPN "dns outside tunnel" kill-switch WFP filters)
  intercepts or blocks loopback port 53. The activation-time health
  probe detects this and **declines DNS takeover safely**. PathVeer does
  not modify sing-box, ZoltVPN, WFP or kill-switch configuration, does
  not attempt to circumvent third-party DNS protections, and does not
  require disabling Hyper-V, WSL, Docker or SharedAccess.

## Verification status

| Item | Status |
|---|---|
| Pipeline classification, disposition, SERVFAIL-on-unconfirmed | ✅ 62/62 domain unit tests (3E.3B.2 included) |
| Forwarder integrity/SERVFAIL/loopback-only/upstream fallback | ✅ unit tests (loopback sockets) |
| Resolver identity / health verification (genuine vs intercepted/spoofed responses) | ✅ 8 new probe unit tests |
| Coordinator targeted install + confirm, coalescing, expiry, gateway-change invalidation, owned-route recovery, cached-confirmation re-verification | ✅ unit tests + **live DI-graph verification** (fail-closed disposition observed live) |
| NRPT lifecycle (single nameserver, ownership, conflicts, `-Name` removal) | ✅ unit tests + **live**: activation, idempotent re-activation, deactivation, recovery-pass cleanup all executed on the operator host |
| Composition (disabled no-op, coordinator injection, live safety context, IHostedService registration, watchdog/quarantine/loopback gates) | ✅ Service.Tests 150/150 |
| **Live end-to-end activation on the operator host (3E.3B)** | ❌ **BLOCKED — the SharedAccess (Hyper-V/WSL NAT, `ipnathlp.dll`) attribution was REJECTED in 3E.3B.1; the actual cause is the ZoltVPN/sing-box `hijack-dns` + strict_route + kill-switch WFP configuration intercepting/blocking ALL loopback port-53 traffic. Under the operator's WireGuard environment loopback UDP/TCP :53 listeners receive queries normally — PathVeer's DNS architecture works there.** |
| Host preflight (read-only, 3E.3B/3E.3B.1) | ✅ recorded; bind-level port checks are insufficient — the conflict is functional WFP interception, not a bind conflict |
| Installer (3E.3B) | ✅ devsign.14: stale embedded install script fixed (config preservation + Tray quiescence now actually ship); live upgrade executed 4× with config/registration preserved |
| Independent watchdog / deterministic NRPT (3E.3B.2) | ⚠️ IMPLEMENTED, timing targets (≤5 s detect / ≤10 s restore) **NOT YET MEASURED** — deferred to 3E.3C |
| Real route-installation confirmation latency | ⚠️ UNMEASURED — deferred to 3E.3C on an unblocked (WireGuard) host |
| Prototype validation | ✅ 10/10 PASS (`prototypes/domain-routing-poc`, untracked by design) |

**3E.3B / 3E.3B.1 conclusions (corrected attribution):**

1. The implementation behaves correctly wherever it could be exercised
   live: service lifecycle ordering, NRPT activation (create → verify →
   persist), idempotent re-activation, clean deactivation (`-Name`
   removal), recovery passes, normal-disable DNS restoration, and the
   fail-closed coordinator disposition (live DI-graph run).
2. The **activation blocker** is the ZoltVPN/sing-box 1.12.12
   configuration: `auto_route` + `strict_route` + `hijack-dns`
   (`protocol: dns`, `port: 53`) plus ZoltVPN's "dns outside tunnel"
   kill-switch WFP filters intercept/block ALL loopback port-53 traffic.
   **SharedAccess / Hyper-V / WSL were REJECTED as the cause** (3E.3B.1
   comparative matrix: loopback UDP+TCP :53 listeners work under
   WireGuard while SharedAccess remains active). No infrastructure was
   disabled or reconfigured.
3. The secondary NRPT nameserver design had a live-verified cost: after
   primary outages the Windows DNS Client can park on the fallback until
   `Clear-DnsClientCache`/adapter events — non-deterministic coverage.
   Phase 3E.3B.2 therefore replaced it with a single-nameserver rule
   plus an independent health-probe watchdog and quarantine.

**Next step:** the consolidated 20-step live acceptance procedure in
`docs/networking/domain-intelligence-acceptance.md`, on the operator's
WireGuard environment with the approved devsign.15 installer.
