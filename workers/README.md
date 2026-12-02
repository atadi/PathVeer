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
- **Canonical location (since Phase 1B/1C):** this directory. The former
  standalone working copy `C:\codespace\PathVeer.DevProxy` was retired after
  byte-verification; make all changes here.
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
- **Canonical location (since Phase 1B/1C):** this directory. The former
  standalone working copy `C:\codespace\PathVeer.DevDeviceProxy` was retired
  after byte-verification; make all changes here.
- **Stack:** TypeScript, `pnpm` (pnpm-lock.yaml), Vitest, Wrangler 4.
- **Tests:** `pnpm install && pnpm exec vitest run` (`src/_test/` and `scripts/*.test.ts`).
- **Typecheck:** `pnpm exec tsc --noEmit -p tsconfig.json`.
- **Non-deploying validation:** `pnpm exec wrangler deploy --dry-run`.
- **Deployment (authorized operator only):** `wrangler deploy` (no routes),
  then add the device hostname manually per its README.

## Secrets (names only — never values)

| Secret | Consumer | Provisioning |
|---|---|---|
| `DAYTONA_PREVIEW_TOKEN` (+ `_GREEN` variant) | both Workers | `wrangler secret put DAYTONA_PREVIEW_TOKEN` (required; deploy refuses without it) |

Local-only credential files (never committed; see `.gitignore`):

- `workers/dev-proxy/cf_env.txt` — a single Cloudflare API token line, read by
  `preflight_cloudflare.mjs` (upstream check before deploying). Preferred:
  set the `CLOUDFLARE_API_TOKEN` environment variable instead. The retained
  local copy lives at `%USERPROFILE%\.pathveer\cf_env.txt` (user-only ACL),
  which the script reads as a fallback. NOTE: as of 2026-12-02 the retained
  token returns `401 Invalid API Token` from `/user/tokens/verify` — it is
  expired/revoked; obtain and provision a fresh token before using preflight
  (rotation requires separate authorization).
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

These Workers were consolidated from standalone directories in Phase 1B and
made canonical in Phase 1C (see `PathVeer-Phase0-Audit.md`, §D). The original
standalone directories and their dated backups were retired in Phase 1C after
byte-verification against these committed copies (all active content was
identical; backups contained only superseded pre-cutover versions).
