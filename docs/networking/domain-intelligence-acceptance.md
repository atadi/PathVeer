# Domain Intelligence — Consolidated Final Live Acceptance (Phase 3E.3C)

**NOT EXECUTED in Phase 3E.3B.2/3E.3C.1.** Execute only with the
Architect's explicit next-phase authorization. This is the single
authoritative procedure for the final live Automatic Domain Intelligence
acceptance; it reuses all Phase 3E.3C acceptance requirements.

Preconditions: **`1.0.0-devsign.16`** installer approved and verified
(SHA-256 pinned; immutable — never overwrite devsign.14/15), Domain
Intelligence disabled by default, independent watchdog infrastructure
shipped by the installer (now with automatic task startup + readiness
verification and restart-on-failure supervision), recovery scripts
available, Tamin custom routes preserved, and the **compatible original
WireGuard `wire` profile** established by the operator
(`docs/networking/domain-intelligence-compatibility.md`).

## Procedure (20 steps, in order)

1. **Operator establishes the compatible WireGuard `wire` profile.**
   The operator switches their client themselves; no automatic VPN
   switching. Verify actual adapter identity (`wire`, WireGuard Tunnel),
   DNS servers (1.1.1.1/1.0.0.1), no `Block DNS …` WFP filters, and
   that SharedAccess/Hyper-V/WSL/Docker remain untouched. NOTE: the
   `ZoogVPNWireguard` profile is incompatible (loopback :53 blocked) —
   3E.3C's activation gate correctly refused takeover there.
2. **Verify loopback DNS delivery and current upstream DNS.** Run the
   controlled UDP+TCP loopback:53 listener matrix (from 3E.3B.1):
   `127.0.0.1`/`127.0.0.2` on port 53 plus a high-port control; confirm
   the listener receives queries (WireGuard environment). Record the
   effective adapter DNS (e.g. 1.1.1.1/1.0.0.1) and confirm no NRPT
   rules exist.
3. **Back up configuration and custom routes.** External backup of
   installed appsettings.json, `%ProgramData%\PathVeer` state
   (state.json, route-inventory, journal, custom-routes.json,
   desired-configuration, endpoint-inventory, prefixes), DPAPI
   registration (preserved in place), Service recovery settings, NRPT
   snapshot, and the recorded custom-route identities. Retain
   devsign.14 for rollback.
4. **Upgrade to the approved devsign.16 installer.** Verify installer
   SHA-256, Authenticode signature and package manifest BEFORE run;
   quiesce Service/Tray per the installer; verify version + embedded
   commit, config/registration preservation, and that the watchdog task
   is deployed, **started and readiness-verified** by the installer
   (fresh heartbeat; accurate warning if readiness is absent).
5. **Verify independent watchdog readiness.** Task `PathVeerDnsRecovery`
   State=Running, SYSTEM/Highest, boot + crash-event + **1-minute**
   re-arm triggers, **RestartCount=3 / RestartInterval=PT1M**; fresh
   heartbeat; no quarantine lock; one-shot pass is a bounded no-op
   (3E.3C.1 correction: no `Count` failure); scripts deployed with
   protected ACL. Also verify the Service still refuses NRPT activation
   when readiness is absent (fail-closed heartbeat gate).
6. **Activate Domain Intelligence.** Enable with the supported config
   (`Enabled=true`, `NrptEnabled=true`, `ListenPort=53`), restart the
   Service. Confirm ordered logs: resolver binds UDP+TCP loopback:53 →
   watchdog-heartbeat/quarantine/loopback-compatibility gates pass →
   NRPT activated with the SINGLE nameserver 127.0.0.1. Confirm the
   state marker (`NrptActive=true`) is persisted.
7. **Verify real Windows DNS requests traverse PathVeer.** Use standard
   Windows resolution (`Resolve-DnsName`/`nslookup`) plus packet capture:
   queries must reach `127.0.0.1:53` and be forwarded to the current
   adapter DNS; confirm the production classification pipeline actually
   processes them (classification logs; no silent fallback bypass).
8. **Verify normal DNS operation.** Domestic and foreign names resolve;
   ordinary browsing/DNS latency recorded; no recursive loops, no
   adapter DNS changes, unrelated NRPT rules unchanged.
9. **Verify recovery while the Service remains Running but the resolver
   is unavailable.** Under operator supervision, make the resolver
   unresponsive WITHOUT terminating the Service (controlled, reversible
   method). Measure separately: probe detection time, NRPT removal time,
   actual DNS recovery time. Verify the quarantine lock reason and that
   the watchdog removed ONLY the marker-matched owned rule. Compare
   against the ≤5 s detection / ≤10 s restore targets.
10. **Verify recovery after unexpected termination without successful
    Service restart.** Temporarily (reversibly) prevent automatic restart
    so the Service stays down, then terminate it. Verify the watchdog
    detects termination, removes owned rules, DNS continues normally,
    and no PathVeer startup is required. Restore original Service
    recovery settings afterward.
11. **Restore a healthy activation state.** Operator clears the
    quarantine lock explicitly (documented procedure); with a healthy
    resolver + fresh watchdog heartbeat, reactivate under the controlled
    reactivation policy; verify gates, rule, marker and traversal again.
12. **Establish a clean Tamin classification baseline.** WireGuard
    connected, Domain Intelligence enabled, learned state cleared safely
    (Service restart clears the in-memory family store;
    `Clear-DnsClientCache`), no predefined Tamin family/subdomain
    records, no hardcoded Tamin private IP, no hosts-file override.
13. **Remove only the confirmed Tamin-specific manual custom routes.**
    Remove the manual `account.tamin.ir` custom route entry (and its
    resolved /32s) only after the baseline is confirmed; record their
    exact identities for rollback. Preserve all other custom/country
    routes.
14. **Open tamin.ir through the normal browser workflow.** Operator uses
    the ordinary browser; no DoH/proxy/VPN DNS configuration changes.
15. **Automatically learn the domain family.** Public domestic answer
    establishes the `tamin.ir` DomesticPublic verdict via the live
    country-prefix dataset (classification evidence).
16. **Automatically recognize the previously unknown authentication
    subdomain.** `account.tamin.ir` (or whatever the actual auth
    subdomain is) is learned from the DNS response, not predefined.
17. **Install and confirm the necessary private destination route.**
    Report the ACTUAL live DNS answer (do NOT hardcode 10.19.171.120);
    verify targeted /32 install through `RouteDecisionCoordinator`,
    effective physical/interface route confirmation, correct gateway,
    and that the DNS response was released only AFTER confirmation.
    Record measured `CoordinatorLatency` (sample count, min, median,
    max, timeout count).
18. **Complete manual operator authentication.** The operator logs in
    through the normal browser workflow via the learned direct route.
    This step only counts as successful automatic private-intranet
    routing if the learned route was genuinely necessary and installed
    through Domain Intelligence.
19. **Verify foreign traffic continues through WireGuard.** Foreign
    public answers are not bypassed; no /32 routes installed for them;
    egress remains the WireGuard tunnel.
20. **Verify unrelated connectivity and final host state.** Service,
    Tray, IPC, routing, country prefixes, custom routes, VPN/proxy
    configuration, watchdog, NRPT state and logs; record final state and
    any deviations.

## Rollback / abort gates

- Any failed activation gate → restore ordinary DNS immediately
  (marker-scoped rule removal), stop, report.
- Any material defect → restore connectivity first, report the defect;
  do not expand implementation scope.
- Emergency recovery command: `docs/networking/domain-intelligence-recovery.md`.

## Phase 3E.3C.1 corrections carried into this sequence

- One-shot recovery StrictMode `Count` defect fixed and isolated-fixture
  tested (22/22); no live catch-all policy created for testing.
- Installer now starts the watchdog task and verifies a fresh heartbeat;
  repeated deployment idempotent; DI still disabled by default.
- Watchdog supervision: restart-on-failure (3 × 1 min) + 1-minute
  re-arm replacing the 15-minute-only safeguard; targets still unmeasured.
- devsign.16 is immutable; devsign.15 retained for rollback.
- Compatible-profile preflight uses the established 3E.3B.1 controlled
  diagnostic listener test; no full packet-capture reinvestigation.
