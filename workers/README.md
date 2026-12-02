# Development Cloudflare Workers

Two small, **development-only** Cloudflare Workers that front the Daytona-hosted
PathVeer Cloud dev preview. They are separate applications on purpose and must
not be merged: one serves humans behind Cloudflare Access, the other serves the
Windows Service's device API without interactive authentication.

```
Browser  -> Cloudflare Access -> dev.pathveer.com        -> workers/dev-proxy        -> Daytona -> PathVeer Cloud API
Windows  -> devices.dev.pathveer.com                     -> workers/dev-device-proxy -> Daytona -> PathVeer Cloud API
           (no Access; strict allow-list instead)
```

Both Workers fail closed: no routes are declared in their initial profiles, the
Daytona preview token is provisioned via `wrangler secret put`, and nothing
references the staging (`pathveer-cloud-staging`) or production
(`app.pathveer.com`) Cloud environments. See each Worker's `wrangler.toml`
header and README for the exact deployment order of operations.

## workers/dev-proxy

- **Purpose:** browser-facing dev proxy for `dev.pathveer.com`, behind
  Cloudflare Access. Lets a developer's browser reach the Daytona dev preview
  of PathVeer Cloud.
- **Source of truth while un-consolidated:** `C:\codespace\PathVeer.DevProxy`
  (kept intact; this directory is the version-controlled copy).
- **Stack:** TypeScript, `npm` (package-lock.json), Vitest, Wrangler 4.
- **Tests:** `npm install && npx vitest run` (see `test/`).
- **Typecheck:** `npx tsc --noEmit -p tsconfig.json` (tests: `tsconfig.test.json`).
- **Non-deploying validation:** `npx wrangler deploy --dry-run`.
- **Deployment (authorized operator only):** follow `README.md` in this
  directory — deploy without routes first, attach Worker-level Access, then add
  the `dev.pathveer.com` route and redeploy.

## workers/dev-device-proxy

- **Purpose:** device-API allow-list proxy for `devices.dev.pathveer.com`.
  Only `POST /api/v1/devices/enroll` and `POST /api/v1/devices/heartbeat` are
  forwarded; everything else is rejected (404/405). Cloudflare-native rate
  limiting on both endpoints; fails closed (500) if a rate-limit binding is
  missing. The Windows Service authenticates with the existing one-time
  enrollment code (enroll) and device bearer credential (heartbeat) — this
  Worker never adds, replaces, or weakens device authentication.
- **Source of truth while un-consolidated:** `C:\codespace\PathVeer.DevDeviceProxy`.
- **Stack:** TypeScript, `pnpm` (pnpm-lock.yaml), Vitest, Wrangler 4.
- **Tests:** `pnpm install && pnpm exec vitest run` (`src/_test/` and `scripts/*.test.ts`).
- **Typecheck:** `pnpm exec tsc --noEmit -p tsconfig.json`.
- **Non-deploying validation:** `pnpm exec wrangler deploy --dry-run`.
- **Deployment (authorized operator only):** `wrangler deploy` (no routes),
  then add the device hostname manually per its README.

## Secrets (names only — never values)

| Secret | Consumer | Provisioning |
|---|---|---|
| `DAYTONA_PREVIEW_TOKEN` | both Workers | `wrangler secret put DAYTONA_PREVIEW_TOKEN` (required; deploy refuses without it) |

Local-only credential files (never committed; see `.gitignore`):

- `workers/dev-proxy/cf_env.txt` — a single Cloudflare API token line, read by
  `preflight_cloudflare.mjs` (upstream check before deploying). Create it
  locally if you use that script.
- `scripts/credential-helpers.ts` in both Workers resolves the token from
  local deployment state; it never logs or returns token values.

## External dependencies

- **Cloudflare Workers + Wrangler 4** (deploy target), Worker-level
  Cloudflare Access (browser path), Cloudflare-native rate limiting bindings
  (`ENROLL_RATE_LIMITER`, `HEARTBEAT_RATE_LIMITER` — device path).
- **Daytona** preview origin (`UPSTREAM_ORIGIN` var; the only permitted
  upstream — never taken from the request).
- Upstream selection (Blue/Green) is changed only during an authorized,
  coordinated cutover with the matching preview token.

## Consolidation note

These Workers were consolidated from standalone directories in Phase 1B
(see `PathVeer-Phase0-Audit.md`, §D). The original directories remain on disk
as the operator's working copies until the team decides to retire them.
