# PathVeer Dedicated Device API Worker — Security Review

Reviewed against the task's security requirements. Findings below.

## Endpoint allowlist

- Only two endpoints are permitted: `POST /api/v1/devices/enroll`,
  `POST /api/v1/devices/heartbeat`.
- Everything else (dashboard, `/api/auth/*`, `/api/v1/devices`,
  `/api/v1/devices/presence`, `/api/v1/devices/[id]`,
  `/api/v1/devices/[id]/revoke`, admin/organization endpoints) is rejected.
- Unsupported HTTP methods (GET, HEAD, PUT, PATCH, DELETE, etc.) are rejected
  with 405.
- Encoded-path bypass attempts (e.g. `%2F`, `%2e%2e`), repeated slashes, and
  unexpected routing forms are rejected by `normalizePathname`.

## Upstream security

- The ONLY permitted upstream origin is the fixed Development Daytona preview
  origin (`https://3000-<SANDBOX_ID>.daytonaproxy01.eu`).
- The origin is never taken from the request. A caller cannot redirect this
  worker at an arbitrary host.
- The request path and query string are carried across.
- The Daytona preview token is read only from the Worker secret binding.
- Cloudflare Access authentication cookies and unrelated browser credentials
  are not forwarded to the upstream.

## Device authentication (unchanged)

- Enrollment requires the original one-time enrollment code.
- Heartbeat requires the device bearer credential.
- No shared static device password is created.
- No tenant isolation, credential validation, revocation checks, or
  enrollment expiration are weakened.

## Secrets

- `DAYTONA_PREVIEW_TOKEN` is read only from the Worker secret binding.
- It is never hardcoded, never logged, never returned to the caller, and never
  exposed in error messages.

## Rate limiting

- Implemented as a bounded in-memory token bucket (documented as a stop-gap).
- Cloudflare-native rate limiting must be enabled before claiming production-
  active. The deployment checklist records the required bindings and limits.

## Response preservation

- Hop-by-hop and proxy-control headers are dropped.
- Status, body, headers, and cookies are preserved (scoped to the device API
  hostname).

## Security review verdict

**PASS** for the current source. Rate limiting is a documented stop-gap and
must be replaced with Cloudflare-native rate limiting before production.
