# PathVeer Device API Worker - AI Agent Handoff

Canonical location: `workers/dev-device-proxy` in the PathVeer repository (consolidated Phase 1B; original standalone copy `C:\codespace\PathVeer.DevDeviceProxy` retired in Phase 1C after byte-verification)

This document is the version-controlled reference for the Device API Worker's local `AGENTS.md`.

## Responsibility

Cloudflare Worker serving `devices.dev.pathveer.com`.

Only these methods and endpoints are permitted:

- POST `/api/v1/devices/enroll`
- POST `/api/v1/devices/heartbeat`

Entrypoint: `src/index.ts`

## Development Commands

- `npm run typecheck`
- `npm test`
- `npx wrangler deploy --dry-run`

## Deployment Baseline

As of October 20, 2026:

- Green v4 is the verified Development deployment.
- Device Worker: `pathveer-dev-device-api`
- Green version: `8694f9c4-d034-4a8b-a5b9-27e09905068e`
- Blue rollback version: `8b2550fe-fa66-421f-a876-42a778d9bbb7`

Verify live deployment state before making operational decisions.

## Security

- Preserve strict endpoint and HTTP-method allowlisting.
- Fail closed when required bindings are missing.
- Never expose Daytona preview tokens.
- Maintain separate Blue and Green preview-token bindings.
- Preserve enrollment rate limiting: 120 requests/60 seconds.
- Preserve heartbeat rate limiting: 600 requests/60 seconds.
- Do not introduce interactive Cloudflare Access requirements for device clients without an approved architectural change.

## Operational Restrictions

Do not deploy, rotate secrets, modify infrastructure, commit, push, or perform migrations without explicit approval.

Do not remove the Blue rollback environment without separate authorization.

## Authoritative Documentation

- [Architecture](../architecture/overview.md)
- [Security](../architecture/authentication-and-security.md)
- [Cloudflare Operations](../operations/cloudflare-workers.md)
- [Rollback](../operations/rollback.md)