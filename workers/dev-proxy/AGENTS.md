# PathVeer Browser Worker - AI Agent Handoff

Canonical location: `workers/dev-proxy` in the PathVeer repository (consolidated Phase 1B; original standalone copy `C:\codespace\PathVeer.DevProxy` retired in Phase 1C after byte-verification)

This document is the version-controlled reference for the Browser Worker's local `AGENTS.md`.

## Responsibility

Cloudflare Worker serving `dev.pathveer.com` behind Cloudflare Access.

Entrypoint: `src/index.ts`

## Development Commands

- `npm run typecheck`
- `npm test`

## Deployment Baseline

As of October 20, 2026:

- Green v4 is the verified Development deployment.
- Browser Worker: `pathveer-dev-proxy`
- Green version: `0d9e528d-08e0-498d-903c-06783011fadc`
- Blue rollback version: `9613b065-17ed-48a6-a435-1cc8178982d2`

Verify live deployment state before making operational decisions.

## Security

- Preserve Cloudflare Access protection.
- Never expose Daytona preview tokens.
- Preserve upstream origin allowlisting.
- Preserve trusted forwarded-host and protocol behavior.
- Maintain separate Blue and Green preview-token bindings.

## Operational Restrictions

Do not deploy, rotate secrets, modify infrastructure, commit, or push without explicit approval.

Do not remove the Blue rollback environment without separate authorization.

## Authoritative Documentation

- [Architecture](../architecture/overview.md)
- [Security](../architecture/authentication-and-security.md)
- [Cloudflare Operations](../operations/cloudflare-workers.md)
- [Rollback](../operations/rollback.md)