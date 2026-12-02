# PathVeer Dedicated Device API Worker

Isolated Cloudflare Worker that fronts the Daytona PRIVATE preview for the
Windows PathVeer service's **enrollment + heartbeat** endpoints, **without**
interactive Cloudflare Access authentication.

Development only. Target hostname:

- `https://devices.dev.pathveer.com`

Worker name:

- `pathveer-dev-device-api`

---

## Architecture

```
Browser traffic:
  Browser -> Cloudflare Access -> dev.pathveer.com -> existing DevProxy -> Daytona

Device traffic:
  Windows PathVeer Service -> devices.dev.pathveer.com -> THIS Worker -> Daytona -> PathVeer Cloud API
```

The existing DevProxy and Cloudflare Access configuration remain **unchanged**.

---

## Endpoints permitted (strict allowlist)

Only these two endpoints are permitted:

- `POST /api/v1/devices/enroll`
- `POST /api/v1/devices/heartbeat`

Everything else is rejected, including:

- Dashboard pages
- `/api/auth/*`
- `/api/v1/devices`
- `/api/v1/devices/presence`
- `/api/v1/devices/[id]`
- `/api/v1/devices/[id]/revoke`
- Any administrative or organization endpoints

Unsupported HTTP methods (GET, HEAD, PUT, PATCH, DELETE, etc.) are rejected
with 405. Encoded-path bypass attempts, repeated slashes, and unexpected
routing forms are rejected.

This is **NOT** a general-purpose reverse proxy.

---

## Device authentication (unchanged)

- Enrollment **must** continue to require the original one-time enrollment code.
- Heartbeat **must** continue to require the device bearer credential.
- We do **not** create a shared static device password.
- We do **not** weaken tenant isolation, credential validation, revocation
  checks, or enrollment expiration. These live inside PathVeer Cloud API.

---

## Rate limiting (deployment requirement)

A practical, bounded rate-limiting strategy for enrollment and heartbeat is
implemented as a **stop-gap** in-memory token bucket. It is documented here
as a **contract**, not as a production-grade limiter.

### Stop-gap values (documented)

| Endpoint | Requests per minute | Burst |
|---|---|---|
| `/api/v1/devices/enroll` | 120 | 10 |
| `/api/v1/devices/heartbeat` | 600 | 20 |

### Deployment requirements (must be satisfied before claiming active)

1. Enable **Cloudflare-native rate limiting** on the `pathveer-dev-device-api`
   Worker. Preferred option:
   - Install the `cf-workers-ratelimit` binding (`@cloudflare/workers-ratelimit`)
     via `wrangler.toml` and activate it.
   - OR configure account-level / zone-level rate limits for the worker on
     Cloudflare dashboard for these two endpoints.
2. Replace the in-memory `InMemoryRateLimiter` (stop-gap) with the Cloudflare-
   native `RateLimiter` binding once the binding is active.
3. Verify that the per-endpoint limits are enforced. Until then, the worker may
   **not** claim that rate limiting is production-active.

**Do not use an in-memory Worker variable as the sole rate limiter for
production traffic.** The in-memory limiter is only valid for local CI and
does not survive isolate recycling or scale-out.

---

## Windows client compatibility

The Windows service derives its destination from `CloudOptions.BaseUrl`
(`Cloud:BaseUrl` setting in the service configuration).

- `EnrollAsync` sends `POST {BaseUrl}/api/v1/devices/enroll`.
- `HeartbeatAsync` sends `POST {BaseUrl}/api/v1/devices/heartbeat`.

With `Cloud:BaseUrl = https://devices.dev.pathveer.com`:

- Enrollment requests go to `https://devices.dev.pathveer.com/api/v1/devices/enroll`.
- Heartbeat requests go to `https://devices.dev.pathveer.com/api/v1/devices/heartbeat`.

The client rejects non-HTTPS base URLs, so `https://` is required.

**Do not modify the installed Windows service or its configuration yet.** The
deployment-wide update that flips `Cloud:BaseUrl` will be applied once this
Worker is deployed and verified.

---

## Deployment checklist (manual)

> DO NOT RUN ANY OF THESE STEPS CHRONOMETABLY. They are recorded for the
> operator. All steps are external to this repository.

1. **Create the Worker** (already done): `pathveer-dev-device-api`.
   - `wrangler deploy` (or use the dashboard).
2. **Provision the secret** (names only, no inlined values):
   - `wrangler secret put DAYTONA_PREVIEW_TOKEN`
   - Paste the Daytona preview token (same token used by the existing DevProxy).
3. **Attach the domain** (Cloudflare dashboard or `wrangler domains`):
   - Add `devices.dev.pathveer.com` (custom domain) to the Worker.
   - Ensure DNS points `devices.dev.pathveer.com` to Cloudflare.
4. **Replicate the required-secret declaration** in `wrangler.toml` (already
   present; ensure `[secrets] required = ["DAYTONA_PREVIEW_TOKEN"]`).
5. **Do NOT add Cloudflare Access** to this Worker (it must remain unprotected).
6. **Verify** that the existing DevProxy and Cloudflare Access for
   `dev.pathveer.com` are unchanged.
7. **Update the Windows service configuration** (applied via the deployment
   pipeline, not manually):
   - Set `Cloud:BaseUrl = https://devices.dev.pathveer.com`.
   - Restart the PathVeer service.

---

## Security review summary

- **Strict endpoint allowlist**: 2 endpoints only; every other path/method is
  rejected. No general-purpose reverse proxy.
- **Fixed upstream**: only the Daytona preview origin is reachable. Caller-
  controlled hosts are rejected.
- **Device auth unchanged**: enrollment and heartbeat still require the
  application's existing credentials.
- **Secrets**: the Daytona preview token is read only from the Worker secret
  binding. It is never logged, returned, or exposed.
- **Rate limiting**: documented as a stop-gap (in-memory). Deploy Cloudflare-
  native rate limiting before claiming production-active.

---

## Remaining blockers

None blocking. The only remaining operational items are deployment steps
(documented above) that must be performed by the operator (domain attach,
secret provisioning, Windows config rollout). The Worker source, tests, and
deployment requirements are complete.

---

## Files

- `wrangler.toml` — Cloudflare Worker config (name, secret binding, dev-only).
- `package.json` — devDependencies + scripts.
- `tsconfig.json` — TypeScript config.
- `src/index.ts` — main worker (fetch handler + allowlist + rate limiter + upstream security).
- `src/_test/index.test.ts` — automated tests.
- `README.md` — this file (architecture, deployment, security review).
