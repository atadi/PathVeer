# Domain Intelligence — Controlled Live Validation and Tamin Acceptance
(Phase 3E.3A preparation; EXECUTED in 3E.3B — see the 3E.3B live
findings at the end. NOTHING below authorizes execution without the
Architect's explicit phase authorization.)

## 0. Preconditions and prepared artifacts

| Artifact | Status |
|---|---|
| Implementation | 3E.2B (`5369633`) + 3E.3A activation-safety corrections |
| Installer | `PathVeerSetup-1.0.0-devsign.14-win-x64.exe` (Development/Signed, verified) |
| Independent recovery task | scripts committed (`deployment/domain-intelligence/`); NOT armed |
| Operator host preflight | performed 3E.3A; see the report's host readiness matrix |
| Feature state | `DomainIntelligence` absent from appsettings.json → disabled |

Known host facts relevant to the sequence:
- DNS (LAN): `192.168.100.1`; applied routing gateway: `172.19.0.2`
  (sing-tun `CyberPort`, ifIndex 80); working custom routes
  `80.191.78.220/32` and `5.160.74.148/32` via that gateway — DO NOT
  TOUCH until step 15 (acceptance) removes them deliberately.
- `SharedAccess` (ICS) holds a wildcard UDP :53 listener; transient
  loopback binds (UDP+TCP, 127.0.0.1:53) were verified to succeed.
- No NRPT rules exist today; no hosts-file Tamin entries; WinINET proxy
  disabled.
- `ExpressVpnWireguard` service is Stopped (VPN offline).

## 1. Controlled live validation sequence

Execute in order; STOP and roll back on any FAILED gate.

1. **Back up configuration and registration.**
   - Copy `%ProgramData%\PathVeer\*` (state.json, route-inventory.json,
     endpoint-inventory.json, DPAPI-protected registration files,
     prefixes/, domain-intelligence-state.json if present) to a
     timestamped backup directory OUTSIDE the install path.
   - Copy `C:\Program Files\PathVeer\Service\appsettings.json` (the
     customized production config) to the same backup.
   - Export the current Tamin custom routes:
     `Get-NetRoute -DestinationPrefix 80.191.78.220/32`,
     `Get-NetRoute -DestinationPrefix 5.160.74.148/32` (record full
     identity for manual rollback).
   - Record the installed version (devsign.13) as the rollback point;
     keep `artifacts\releases\1.0.0-devsign.13\` available.

2. **Arm independent DNS recovery.**
   - `.\deployment\domain-intelligence\Arm-PathVeerDnsRecovery.ps1`
   - Verify with `-Status`; run `-RunNow` once and confirm a bounded
     no-op log entry (no NRPT rules exist yet).

3. **Install devsign.14 with Domain Intelligence disabled.**
   - Expected quiescence: the installer stops the Service and the Tray
     (single-instance mutex); protected external config backup first;
     DPAPI registration preserved.
   - Verify: installed ProductVersion shows
     `1.0.0-devsign.14+<commit>`; Service runs; Tray runs; appsettings
     unchanged (no `DomainIntelligence` section).

4. **Verify ordinary operation (feature disabled).**
   - Service: IPC responsive, routing applied (state.json gateway
     unchanged), normal DNS through 192.168.100.1, no NRPT rules, no
     loopback :53 listener, browsing and foreign traffic unchanged.

5. **Establish the WireGuard baseline.**
   - Connect the VPN (operator action); verify foreign traffic tunnels,
     domestic direct routes still apply, DNS still via adapter config.
   - Record: adapter DNS now (VPN-provided), effective NRPT (none),
     port 53 availability again (loopback bind test).

6. **Enable Domain Intelligence under controlled conditions.**
   - Edit appsettings.json: `"DomainIntelligence": { "Enabled": true,
     "NrptEnabled": true, "ListenPort": 53 }` (config backup exists).
   - Restart the Service (authorized restart).
   - GATE: Service logs show forwarder started on 127.0.0.1:53 (UDP+TCP)
     and NRPT activated; `Get-DnsClientNrptRule` shows exactly ONE owned
     catch-all with nameservers `@('127.0.0.1','<captured previous>')`
     and marker DisplayName. Any failure → feature stays off; Windows
     DNS untouched; investigate before retry.

7. **Verify UDP and TCP listener operation.**
   - `Get-NetUDPEndpoint -LocalPort 53` shows 127.0.0.1 owned by the
     Service; netstat shows 127.0.0.1:53 TCP LISTENING.
   - Direct probe: `Resolve-DnsName example.com -Server 127.0.0.1` (UDP)
     and a TCP-forced query (large TXT lookup) → answers.

8. **Verify actual effective NRPT behavior.**
   - `Get-DnsClientNrptRule` (owned catch-all only); confirm
     more-specific rules (none today) would take precedence by design.
   - nslookup default path: queries now traverse 127.0.0.1 (see step 9
     gate).

9. **Confirm normal DNS requests traverse the PathVeer resolver.**
   - `nslookup <fresh domain>` → server must report 127.0.0.1.
   - Service logs show forwarded queries; classification entries appear
     in the family store logs.

10. **Determine whether fallback DNS bypasses the resolver during
    healthy operation.**
    - From Service logs: count queries answered locally vs any sign of
      direct upstream queries NOT through the forwarder (e.g., query a
      fresh unique subdomain and check whether the Service saw it).
    - Repeat under: healthy upstream, SLOW upstream (simulate with a
      temporary blocked upstream via firewall? NO — do not modify
      firewall/VPN config; instead observe over a longer healthy window
      and, if inconclusive, mark as UNVERIFIED for a disposable VM).
    - GATE (informational): documented Windows behavior says failover
      happens on failure; healthy-path leakage is the assumption under
      test. Record the observed ratio.

11. **Measure real Windows route-installation latency.**
    - Trigger learning of a domestic private-intranet destination (the
      Tamin family, step 15, or a benign domestic test target) and read
      `CoordinatorLatency` from Service logs (the coordinator now
      reports measured install+confirm latency).
    - Record: P50/P95 over ≥ 5 samples; compare with
      `RouteConfirmTimeout` (750 ms) and adjust the option ONLY with
      measured evidence.

12. **Verify unrelated foreign traffic remains tunneled.**
    - Foreign public answers must be rejected by the classifier
      (VPN path preserved). Test: browse a foreign site; verify no /32
      route appears for its IPs (`Get-NetRoute` diff) and traffic stays
      in the tunnel.

13. **Test normal feature disable and DNS restoration.**
    - Set `Enabled=false`, restart Service. GATE: owned NRPT rule
      REMOVED before the resolver stopped (StopAsync ordering), DNS
      back through 192.168.100.1, learned /32s swept (bounded sweep +
      stop-time sweep), activation marker cleared.

14. **Test unexpected Service termination and independent recovery.**
    - Re-enable, confirm NRPT active, then kill the Service process
      (`taskkill /F /IM PathVeer.Service.exe`).
    - Observe: DNS continues via the rule's fallback nameserver
      (immediate layer 2); the recovery task fires on the SCM crash
      event (or ≤ 15 min) and removes the owned rule; log entry in
      dns-recovery.log.
    - Restart the Service (feature enabled): recovery pass runs,
      activation is idempotent, forwarder + NRPT return.

15. **Confirm recovery when automatic Service restart is unavailable.**
    - Disable Service recovery temporarily? NO configuration change is
      allowed to the Service recovery settings in this phase — instead:
      crash the Service, let the recovery task clean DNS, and DO NOT
      restart the Service; confirm DNS stays fully functional (fallback
      + recovery task), then restore the Service normally afterward
      (operator-authorized restart).

Rollback at any point: restore appsettings from backup (feature
disabled), restart Service, verify no owned NRPT rules (recovery pass
handles orphans), optionally `Arm-... -Disarm`.

## 2. Final Tamin acceptance baseline (subsequent phase)

Required clean, reproducible baseline:

- WireGuard connected (tunnel operational).
- Domain Intelligence enabled (`Enabled=true`, `NrptEnabled=true`,
  `ListenPort=53`), resolver healthy, NRPT active.
- The manual `account.tamin.ir` custom routes (`80.191.78.220/32`,
  `5.160.74.148/32`) REMOVED as part of the acceptance setup (recorded
  rollback identities from step 1 restore them if needed).
- No predefined Tamin family or subdomain records: the learned family
  store is in-memory and empty after each Service restart (Phase 3E.3A
  honesty correction) — restart the Service to guarantee a clean store.
- No hardcoded Tamin private IP in any PathVeer component (verified:
  none exists in the codebase).
- No hosts-file override (verified in preflight).
- Learned state cleared safely: Service restart (in-memory store) +
  `ipconfig /flushdns`; owned-route recovery pass cleans stale /32s.

Operator demo (must succeed end-to-end):

1. Operator opens `tamin.ir` and navigates to authentication in a
   browser.
2. **Automatic family learning:** `tamin.ir` public answer establishes
   the DomesticPublic verdict (live country-prefix dataset).
3. **Automatic subdomain discovery:** `account.tamin.ir` private
   intranet answer classified as a direct-route candidate.
4. **Actual private resolution:** the real private destination (e.g.
   `10.19.171.120`) is resolved through the PathVeer resolver.
5. **Targeted /32 installation:** the coordinator installs
   `<private-ip>/32` via the applied gateway (172.19.0.2, ifIndex 80)
   through the Service-owned `IRouteManager` — a targeted install, not
   a reconcile cycle.
6. **Effective route confirmation:** `Get-NetRoute -DestinationPrefix
   <private-ip>/32` shows the route; the coordinator confirmed it
   BEFORE the response was released.
7. **DNS response released after confirmation:** the browser receives
   the answer (no SERVFAIL in logs for this exchange).
8. **Successful operator authentication:** the operator completes
   login normally through the direct path.

Unrelated connectivity must be preserved throughout (foreign traffic
tunneled; other domestic sites unaffected; the protected LAN/VPN
subnets never receive learned routes).

## 3. Phase 3E.3B live findings (operator host, 2026-12-14)

The 15-step sequence was executed through step 5 and the activation
gate (step 6). Outcome: **blocked by an environmental port-53
conflict**; restoration completed per the activation-gate rule.

- **Installation (steps 1–4) — all VERIFIED.** Backup, recovery-task
  arming, 4 upgrade cycles to `devsign.14`, config/registration
  preservation (after fixing two packaging defects: a stale embedded
  install script and Tray quiescence never ported to the canonical
  script), IPC/routing/DNS unchanged with the feature disabled.
- **Activation (step 6) — PARTIALLY VERIFIED then FAILED.** The
  resolver bound loopback:53 (UDP+TCP), health verification passed,
  NRPT activated (create → verify → persist, idempotent re-runs) — but
  **Windows DNS requests never reached PathVeer** (step-6 gate).
- **Root cause (packet-proven):** the SharedAccess NAT DNS proxy
  (`ipnathlp.dll`, required by the Hyper-V "Default Switch"/WSL
  networking on this host) intercepts ALL port-53 UDP traffic via WFP —
  destination address independent (127.0.0.1 AND 127.0.0.2 test
  listeners never receive their own directly-sent queries) — and
  proxies it to its configured resolver (source port + transaction ID
  preserved). PathVeer's classification pipeline can never run.
- **Family classification (step 6/9) — CONDITIONAL:** the DI-graph
  pipeline + runtime safety context were verified live (real prefix
  dataset: 1970 prefixes; Tamin public answers → DomesticPublic;
  private answer → Install decision; fail-closed SERVFAIL disposition
  when the install is refused) — but never through the live forwarder
  (blocked above).
- **Fallback behavior (step 10) — VERIFIED (the concern is real):**
  with two nameservers in the NRPT rule, the Windows DNS client can
  park on the FALLBACK after primary outages until
  `Clear-DnsClientCache`/adapter events — the fallback does not
  guarantee deterministic coverage and does not guarantee
  deterministic recovery either.
- **Latency (step 11) — UNMEASURED:** no live coordination could be
  driven through the pipeline (blocked); deferred to 3E.3C on an
  unblocked host.
- **Disable/recovery (step 13) — VERIFIED:** normal disable removed
  the owned NRPT rule via the service's own teardown (the `-Name`
  fix), left no learned routes, and restored ordinary DNS;
  the independent recovery task executed correctly (bounded no-op
  runs with `LastTaskResult=0`).
- **Final state:** devsign.14 left installed with Domain Intelligence
  DISABLED, no NRPT rules, Service/Tray/IPC/routing/Tamin custom
  routes intact, recovery task left ARMED (harmless no-op without
  owned rules; safety net for the next phase).

**3E.3C cannot run on this host** until the NAT DNS proxy conflict is
resolved (operator decision: disable the Hyper-V/WSL NAT DNS proxy,
change WSL networking mode, or use a disposable VM).
