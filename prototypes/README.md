# PathVeer Prototypes

Throwaway proof-of-concept code preserved for evidence. **Intentionally NOT
committed to git** and not part of any shipped artifact, build, or test run.
Everything validated here was re-implemented properly in the production
projects before integration.

## domain-routing-poc (Phase 3E.2A)

Console prototype for the domain-intelligence routing pipeline: a raw UDP
DNS forwarder with a synchronous classification pipeline and a simulated
route installer, driven by controlled DNS fixtures.

**Result: 10/10 scenarios PASS** (run on the developer workstation,
2026; sources preserved under `domain-routing-poc/`):

| # | Scenario | Verdict |
|---|---|---|
| 1 | Unknown domestic family recognized from upstream response | PASS |
| 2 | Unknown subdomain + private-intranet answer → family verdict + targeted /32 | PASS |
| 3 | Foreign-hosted subdomain NOT bypassed (no route installed) | PASS |
| 4 | DNS-poisoning resistance (foreign answer injection) | PASS |
| 5 | Private IP alone does not establish trust | PASS |
| 6 | Local-network conflict rejection | PASS |
| 7 | CNAME chain + IP rotation handled | PASS |
| 8 | Install-before-response ordering + latency timing | PASS |
| 9 | Resolver failure → SERVFAIL to the app (no fabricated answers) + restoration | PASS |
| 10 | UDP truncation → TCP retry | PASS |

Scope limits of the prototype (all since addressed in production):

- simulated route installer only (no real Windows route confirmation) —
  replaced by the Service-authoritative `RouteDecisionCoordinator` in
  Phase 3E.2B;
- no NRPT integration, no crash recovery, no persistence — production has
  `NrptPolicyManager`, the activation-state store and the observation-merge
  ownership path;
- no response-integrity verification — production adds transaction-ID /
  question-correspondence checks and SERVFAIL-on-unconfirmed disposition.

Live-NRPT and real route-installation latency items remain UNVERIFIED on a
disposable Windows VM (none available) — tracked in
`docs/networking/domain-intelligence.md#verification-status`.
