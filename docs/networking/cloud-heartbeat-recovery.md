# PathVeer Cloud — Heartbeat Automatic Recovery (Phase 4A)

Architecture of the Service's Cloud heartbeat worker after the Phase 4A
defect correction. The worker is best-effort and fully isolated from
routing/reconcile; it never changes networking or desired configuration.

## 1. Defect and correction

`CloudHeartbeatService.BeatOnceAsync` previously returned immediately when
the **persisted** `ConsecutiveHeartbeatFailures` reached
`MaxConsecutiveHeartbeatFailures` (10) — a "quiet period" with no future
retry scheduled. Because the counter is durable, an enrolled device that
suffered ~10 consecutive transient connectivity failures stopped
heartbeating permanently until a fresh enrollment or manual reset; a
Service restart could not recover it.

Correction: the quiet-period check is **removed**. Enrolled devices with a
usable credential attempt heartbeats indefinitely during recoverable
outages, with bounded backoff and jitter. The persisted counter now
influences **health status and retry cadence only**. A successful
heartbeat resets the counter (`RecordHeartbeatSuccessAsync`) and restores
`Connected` status. No Service restart, manual reset, registration edit,
credential replacement or re-enrollment is required.

## 2. Transient versus terminal failures

Classification follows the certified PathVeer.Cloud heartbeat contract
(`app/api/v1/devices/heartbeat/route.ts`, `lib/devices/service.ts`):
the server emits **401 only** for `DeviceError` messages
(`"Unknown device credential."`, `"Device credential has been revoked."`,
`"Device is not active."`, `"Missing device authorization."`); 429/5xx/
transport failures never imply device revocation.

| Failure | Classification | Service behavior |
|---|---|---|
| DNS resolution, connection, TLS/transport, HTTP/SOCKS5 proxy unavailability, timeout | Transient (`HttpRequestException`/`TaskCanceledException` → `CloudHeartbeatException`) | Record failure, bounded backoff, retry indefinitely |
| HTTP 5xx, 3xx, 400, 403 | Transient (`CloudHeartbeatException` with status) | Record failure, bounded backoff, retry; NEVER treated as revocation |
| HTTP 429 | Transient + bounded Retry-After hint | Record failure, honor clamped Retry-After once, then backoff |
| 401 with certified Cloud device-error body | **Terminal credential failure** | Stop heartbeating (no storm); explicit `"revoked"` message → `MarkRevokedAsync` (credential blob cleared, identity preserved) |
| 401 with non-certified body (proxy/WAF, HTML, empty) | **Ambiguous / recoverable** (`CloudHeartbeatAuthFailedException.Ambiguous`) | Record failure, bounded backoff, keep retrying; no revocation marking |
| Successful 200 with complete heartbeat response | Success | Reset counter, restore `Connected`, record `LastHeartbeatUtc` |
| Cancellation / shutdown | Control flow | `OperationCanceledException` propagates; graceful stop, no heartbeat sent |

Device identity (`DeviceId`, `OrganizationId`) and the DPAPI-protected
credential blob are untouched by transient handling; `MarkRevokedAsync`
clears only the blob for a confirmed revocation and preserves identity for
operator diagnostics.

## 3. Retry scheduling, backoff and jitter

- **Immediate first beat:** `ExecuteAsync` sends the first heartbeat
  immediately after startup when enrolled; no cadence wait.
- Subsequent beats: `Task.Delay(NextDelay(), stoppingToken)`.
- `NextDelay()` = `min(HeartbeatInterval × 2^min(failures, cap), HeartbeatMaxBackoff)`
  × jitter factor, clamped to `HeartbeatMaxBackoff` (default 15 min).
  The exponent cap uses `MaxConsecutiveHeartbeatFailures` (default 10,
  hard-limited to 16 to avoid overflow); jitter factors remain the
  configured `[HeartbeatJitterMinFactor, HeartbeatJitterMaxFactor)`
  (default `[0.5, 1.5)`).
- During an extended outage the cadence saturates at ≤15 minutes —
  bounded, no busy loop, no retry storm, no fleet synchronization.
- The in-memory failure mirror is refreshed from the persisted record on
  every beat, so a restart with degraded state keeps the correct cadence
  while remaining eligible for recovery.
- Concurrency: the existing `SemaphoreSlim` heartbeat gate serializes
  beats; cancellation propagates through `Task.Delay` and the client.

## 4. Retry-After handling (429)

`PathVeerCloudClient.ParseRetryAfter` accepts delta-seconds or an
HTTP-date, rejects negatives (→ zero), and hard-caps at 24 hours. The
Service clamps further to `MaxRetryAfter` (default 15 min) and honors the
clamped hint **exactly once** (no extra jitter on an explicit server
instruction), then falls back to normal bounded backoff. No
server-provided interval can cause an unbounded or busy retry.

## 5. Persisted registration compatibility

Records already at the old `MaxConsecutiveHeartbeatFailures` cap (e.g.
the previously identified degraded installed device) are fully supported:
the cap is no longer a stop condition, so the next beat is attempted with
a bounded backoff and recovers automatically when connectivity returns.
No destructive state migration, new persistence architecture or manual
counter reset is involved. `RecordHeartbeatFailureAsync` saturates the
counter at `int.MaxValue` to prevent overflow during very long outages.
The correction takes effect for an installed device after it eventually
receives the corrected application; nothing changes the installed
registration during Phase 4A.

## 6. Upstream transport behavior preserved

Heartbeats continue to use the canonical `pathveer-cloud` named
HttpClient whose primary handler comes from
`UpstreamProxyTransportPolicy.CreateHandler(allowAutoRedirect: false)`.
System / Direct / HTTP proxy / SOCKS5 proxy modes (including remote
hostname resolution through SOCKS5), explicit transport selection and
"no unauthorized direct fallback" are unchanged. Temporary proxy
unavailability is a transient `HttpRequestException` failure. No
networking, routing, VPN, proxy or Cloudflare configuration is changed.

## 7. Experimental Domain Intelligence

Automatic Domain Intelligence is **experimental, disabled by default and
pending live certification**. The Architect separated its certification
from the main product release roadmap because the previously compatible
WireGuard environment is unavailable. Its implementation is unchanged by
Phase 4A; see `docs/networking/domain-intelligence.md` and
`docs/networking/domain-intelligence-compatibility.md`.
