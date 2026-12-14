# Domain Intelligence (Phases 3E.2A–3E.3A — feature-flagged, DISABLED by default)

Domain intelligence teaches PathVeer's routing about **specific destinations
behind Iranian domestic public and private-intranet DNS answers** (for
example `account.tamin.ir` → `10.19.171.120`). It classifies DNS responses
the host already receives, learns the involved /32 destinations, and routes
them directly through the Service's normal gateway — while every safety
invariant of the certified routing runtime is preserved.

**Status:** fully implemented, composition-validated, and **off by
default** (`DomainIntelligence:Enabled=false`). Nothing in this feature
activates on an operator host until the flag is explicitly enabled and an
authorized installer upgrade ships it. The live NRPT activation and
route-installation latency measurements have **not been verified on a
disposable Windows VM** (none available at implementation time) — see
[Verification status](#verification-status).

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
(`Namespace "."`, nameservers `127.0.0.1,<previous DNS>`):

- **Port 53 on loopback.** NRPT sends port-53 DNS to rule nameservers;
  arbitrary ports are not supported by NRPT. The production resolver
  binds loopback:53; test suites retain high ports (`UdpTestPorts`).
- **Activation ordering.** NRPT is only activated AFTER the UDP and TCP
  listeners are bound and health-verified. A bind failure (port conflict)
  leaves the feature off for that run and Windows DNS untouched.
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

## Crash recovery

Three independent layers, so Windows name resolution survives any PathVeer
termination (full design: `docs/networking/domain-intelligence-recovery.md`):

1. **Fallback nameserver inside the rule.** The NRPT rule's nameservers
   are `@('127.0.0.1','<operator's previous DNS>')` (a real PowerShell
   array — 3E.3A corrected the previously generated single-string
   argument, which would have bound ONE invalid nameserver on the live
   cmdlet). If PathVeer dies, Windows fails over to the real resolver —
   DNS keeps working without any extra process. This layer works with
   zero state and zero next-start. Documented Windows behavior:
   failover happens on failure/timeout; whether the fallback receives
   queries while the primary is healthy is a live-test item
   (validation step 10).
2. **Recovery passes on every Service start** (enabled or disabled):
   orphaned owned NRPT rules are removed when the feature is disabled
   but the activation marker says they exist; coordinator-owned learned
   routes recorded by a previous run are deleted (persisted route
   identities) — BEFORE anything else.
3. **Independent Task Scheduler recovery task** (prepared, NOT armed
   until the next phase): removes ONLY marker-matched owned rules when
   the PathVeer Service is not operating — boot, service-crash events
   and a 15-minute catch-all; no resident background process.

The state store persists only the activation fact and the coordinator's
owned-route identities (no browsing data, no learned domains, no
credentials).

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
- `NrptFallbackDnsServer`: the crash-recovery nameserver appended after
  the loopback resolver in the NRPT rule. **Empty = captured
  automatically** from the current adapter DNS at activation time (the
  operator's previous resolver). An explicitly configured address must be
  an IP.
- `UpstreamResolver`: explicit upstream (IP, port 53). Empty = the
  currently configured adapter DNS (WireGuard-provided DNS picked up
  automatically).
- Invalid configuration is rejected at composition time (`Validate()`),
  matching the Phase 3B validation conventions — keep the section valid
  BEFORE enabling.

## Verification status

| Item | Status |
|---|---|
| Pipeline classification, disposition, SERVFAIL-on-unconfirmed | ✅ 54/54 domain unit tests (3E.3A included) |
| Forwarder integrity/SERVFAIL/loopback-only/upstream fallback | ✅ unit tests (loopback sockets) |
| Coordinator targeted install + confirm, coalescing, expiry, gateway-change invalidation, owned-route recovery | ✅ unit tests + **live DI-graph verification** (fail-closed disposition observed live) |
| NRPT lifecycle (ownership, conflicts, `-Name` removal, array nameservers) | ✅ unit tests + **live**: activation, idempotent re-activation, deactivation, recovery-pass cleanup all executed on the operator host |
| Composition (disabled no-op, coordinator injection, live safety context, IHostedService registration) | ✅ Service.Tests 147/147 |
| **Live end-to-end activation on the operator host (3E.3B)** | ❌ **BLOCKED — the SharedAccess (Hyper-V/WSL NAT, `ipnathlp.dll`) DNS proxy intercepts ALL port-53 UDP traffic on this host (packet-proven: source port + transaction ID preserved across `127.0.0.1` → `172.19.0.1` translation; a fresh test listener on 127.0.0.1:53 AND 127.0.0.2:53 never receives its own directly-sent query). PathVeer's loopback:53 resolver can never receive a query while the NAT DNS proxy is active — activation would silently bypass classification.** |
| Host preflight (read-only, 3E.3B) | ✅ recorded; bind-level port checks are insufficient — the conflict is a functional WFP interception, not a bind conflict |
| Installer (3E.3B) | ✅ devsign.14: stale embedded install script fixed (config preservation + Tray quiescence now actually ship); live upgrade executed 4× with config/registration preserved |
| Real route-installation confirmation latency | ⚠️ UNMEASURED — no legitimate private-intranet coordination could be driven through the live pipeline (blocked by the NAT proxy); deferred to 3E.3C on an unblocked host |
| Prototype validation | ✅ 10/10 PASS (`prototypes/domain-routing-poc`, untracked by design) |

**3E.3B live-validation conclusions (operator host):**

1. The corrected implementation behaves correctly wherever it could be
   exercised live: service lifecycle ordering, NRPT activation
   (create → verify → persist), idempotent re-activation, clean
   deactivation (`-Name` removal), recovery passes, the independent
   Task Scheduler task (SYSTEM, boot + crash-event + 15-minute
   triggers, bounded no-op runs), normal-disable DNS restoration, and
   the fail-closed coordinator disposition (live DI-graph run).
2. The **activation blocker** is environmental: the SharedAccess NAT
   DNS proxy (required by Hyper-V "Default Switch"/WSL networking)
   intercepts port 53 host-wide. Resolving it requires an operator/
   Architect decision (disable the NAT DNS proxy, move WSL/Hyper-V
   networking off the default NAT, or validate on a disposable VM) —
   all outside this phase's restrictions.
3. The NRPT fallback-nameserver design ALSO has a live-verified cost:
   after primary outages, the Windows DNS client can park on the
   fallback nameserver until `Clear-DnsClientCache`/adapter events —
   coverage is non-deterministic after failures even where the
   resolver is reachable.

The next step before any operator-host activation is either a
disposable Windows VM run or an operator-authorized decision on the
NAT DNS proxy.
