# PathVeer Dev Proxy

**DEVELOPMENT ONLY.** A standalone Cloudflare Worker that fronts the Daytona
**private** preview for `dev.pathveer.com` behind Cloudflare Access.

```
Browser → Cloudflare Access → this Worker → Daytona private preview → PathVeer Cloud
```

This project is deliberately **isolated** from `PathVeer.Cloud`. It contains no
Staging or Production routes, no shared bindings, and no shared secrets.

---

## Security architecture

| Property | Implementation |
|---|---|
| **Token storage** | `DAYTONA_PREVIEW_TOKEN` is a Worker **secret** (`wrangler secret put`). Never in code, config, or git. No real value exists in this repo. |
| **Fixed upstream** | The Daytona origin is **allowlisted and hardcoded** (`UPSTREAM_ORIGIN`). A request can never redirect this proxy at an arbitrary host — no open-proxy/SSRF. |
| **Host validation** | Unknown hostnames are rejected (`421`); loopback hosts rejected (`403`). |
| **Token stripping** | Any client-supplied `X-Daytona-Preview-Token` is **stripped** before the trusted value is set. A caller cannot smuggle or observe the token. |
| **Header pinning** | `X-Forwarded-Host` and `X-Daytona-Trust-Forwarded-Host` supplied by the client are stripped and re-set to trusted values, so the app always sees `dev.pathveer.com`. |
| **IP spoofing** | `X-Forwarded-For`, `X-Real-Ip`, `X-Forwarded-Proto`, `Cf-Connecting-Ip` are stripped. |
| **Fail closed** | Missing secret → `500`, request is **not** proxied. |
| **Redirects** | `redirect: "manual"` — 3xx responses are relayed, never followed, so auth callbacks reach the browser intact. |
| **Cookies** | Passed through byte-for-byte (required by Better Auth). |
| **WebSockets** | `Upgrade`/`Connection` re-applied for `101` negotiation. |
| **Streaming** | Response body streamed; hop-by-hop headers dropped. |

### Access bypass controls

Cloudflare's own docs warn that disabling `workers.dev` does **not** disable
Version URLs or Preview URLs. This project therefore relies on:

1. **Attach Cloudflare Access at the WORKER level** — protects every associated
   domain, route, `workers.dev`, and preview URL with one policy.
2. `workers_dev = false` in `wrangler.toml` (belt and braces).
3. Hostname validation in code, so even an unprotected route refuses to serve
   unknown hosts.

### On Access identity headers

This Worker does **not** treat `CF-Access-Authenticated-User-Email` (or any
Access header) as an authentication decision. Enforcement happens in Cloudflare
Access **before** the Worker runs. The Worker never authorises anything itself;
it only proxies. Anyone reusing this pattern must verify header provenance
before trusting it, since header values are only meaningful if Access is
genuinely in front of the Worker on **every** route.

---

## Provisioning the Daytona preview token (NOT yet performed)

### ⚠️ Required-secret declaration

`wrangler.toml` declares:

```toml
[secrets]
required = ["DAYTONA_PREVIEW_TOKEN"]
```

**Wrangler now refuses to deploy this Worker unless the secret is set.** This was
verified empirically: with the declaration present and no secret configured,
`wrangler deploy` fails with
*"The following required secrets have not been set: DAYTONA_PREVIEW_TOKEN"* and
**creates no new version**. The Worker therefore cannot silently lose its token.

Note the name is declared **without a value** — the token itself only ever lives
in Cloudflare's encrypted secret store.

### ⚠️ Provisioning creates a new version AND activates it immediately

**Observed live in D3-B3.185** (not inferred from documentation):

```
DEPLOY id=cc74ffee  created=2026-10-15T17:04:19Z  source=api  strategy=percentage
      annotations={"workers/triggered_by":"secret"}  versions=["100%->4bd8137d"]
```

Cloudflare's own deployment metadata confirms the Secrets API `PUT` creates a
version **and deploys it immediately** — the new version served 100% of traffic
the moment the secret was written.

> ⚠️ An earlier version of this README (and of the script) claimed creation did
> **not** activate the version. That was **wrong**. It was a documentation-based
> assumption, corrected only by observing a real run.

**What this means in practice:**

- Treat `PUT .../secrets` exactly like `wrangler secret put`: version created
  **and deployed immediately**.
- The script therefore **observes** the resulting deployment state after the
  mutation and reports `ACTIVE_DEPLOYMENT`, `ACTIVE_VERSION_ID`,
  `ACTIVE_TRAFFIC_PERCENTAGE`, and `TRIGGERED_BY` from Cloudflare metadata.
- If that metadata cannot be read, the script reports `ACTIVE_DEPLOYMENT:
  "UNVERIFIED"` — it never assumes a version is inactive.

Cloudflare Access is attached at the **Worker level**, so it follows the Worker
across versions and the enforcement verified in D3-B3.176 is preserved.

### ⚠️ Fail-closed response validation

`SECRET_CREATED` is reported as `true` **only** when the script holds a valid,
unambiguous Cloudflare success envelope corroborated by a 2xx status. The
classification lives in `scripts/classify-secret-response.ts` and is unit-tested
directly, so the tests exercise the real production logic.

| Response | Outcome |
|---|---|
| `200` + `{ "success": true }` | **CREATED** |
| `200` + `{ "success": false }` | **REJECTED** (exits non-zero) |
| `200` + malformed/unparseable body | **UNKNOWN** (exits non-zero) |
| `200` + missing or non-boolean `success` | **UNKNOWN** |
| `200` + array / `null` / wrong shape | **UNKNOWN** |
| non-2xx + `{ "success": true }` | **UNKNOWN** |
| network failure after submission | **UNKNOWN** via the outer catch |

**An UNKNOWN outcome is never retried.** A mutation may already have created a
version server-side, so a second attempt could create yet another version and
compound the ambiguity. The script performs exactly one `fetch`.

### ⚠️ The Secrets API echoes the secret back

The `PUT .../secrets` response contains `{ name, text, type }` — and **`text` is
the token itself**. The script therefore reduces the response to a **single
boolean immediately** and never stores, serializes, or logs that object, so a
later debug statement or stack trace cannot leak it.

### Secure procedure (one process, token never exposed)

```bash
node scripts/provision-daytona-secret.mjs
```

The script:

1. Reads `DAYTONA_API_KEY` from **Windows User Scope**, in-process only.
2. Retrieves the preview token via `sandbox.getPreviewLink(3000)`.
3. Sends it **directly to Cloudflare's secrets API** in an in-memory body.
4. **Never** prints, logs, writes, or passes it in argv or environment.
5. Clears all credential references in a `finally` block.
6. Sanitizes errors to a category.

Avoid `wrangler secret bulk <file>` — that writes the token to disk. Avoid the
interactive `wrangler secret put` prompt, which can echo input.

**Token lifecycle:** the preview token is tied to the preview and is **not
durable**. If the sandbox restarts or the preview URL changes, the token must be
re-provisioned or the Worker fails closed with `500` (no leakage).

---

## Fail-closed initial deployment (READ BEFORE DEPLOYING)

`wrangler.toml` ships as a **fail-closed initial profile**: it declares **no
`routes` and no `custom_domain`**, so the first `wrangler deploy` creates a
Worker with **no publicly routable hostname**.

This is deliberate. Worker-level Access requires a `worker_id`, and that ID only
exists **after** the first deploy — so the route must be added *after* Access is
attached, not before.

### Required order of operations

1. **Deploy without a custom domain** (current config):
   ```bash
   wrangler deploy
   ```
   Nothing is publicly reachable at this point.
2. **Capture the `worker_id`** from the deploy output.
3. **Immediately attach Worker-level Access** — Zero Trust → Access →
   Applications, or `POST /accounts/{account_id}/access/apps` with:
   ```json
   { "destinations": [{ "type": "worker", "worker_id": "<captured>" }] }
   ```
   Choose **All traffic** (not "Previews only") and restrict the policy to a
   single authorized email.
4. **Verify Version/Preview URLs are covered.** Worker-level Access protects
   them automatically; `preview_urls = false` and `workers_dev = false` are set
   explicitly as defence in depth. Confirm in
   **Workers & Pages → your Worker → Settings → Domains & Routes** that Version
   URLs are disabled and that the Worker is protected.
5. **Only then** add the route and redeploy:
   ```toml
   routes = [
     { pattern = "dev.pathveer.com", custom_domain = true },
   ]
   ```
6. **Verify fail-closed behaviour**: an unauthenticated request must return
   `302` to `*.cloudflareaccess.com`, never the Daytona preview.

### ⚠️ WebSocket incompatibility

Cloudflare documents that **Worker-level Access policies do not support
WebSockets** — upgrade requests fail with `403`.

The Worker contains WebSocket handling, but it is **inert while Worker-level
Access is attached**. For PathVeer's current HTTP-polling device protocol this
is fine. **However `next dev` uses WebSockets for HMR, which will not work
through this proxy.** Use `next start` (production server) through the proxy, or
accept that HMR is unavailable.

If WebSockets become a requirement, Worker-level Access must be replaced with
hostname-based Access — which **does** support WebSockets but **does not**
protect Version/Preview URLs. That is a deliberate security trade-off.


```bash
cd C:\codespace\PathVeer\workers\dev-proxy
wrangler secret put DAYTONA_PREVIEW_TOKEN
# paste the token from sandbox.getPreviewLink(3000) — never commit it
```

Rotation: fetch a fresh token via the Daytona SDK, re-run the command, redeploy.

### 2. Attach Cloudflare Access to the Worker

In the Cloudflare dashboard (Zero Trust → Access → Applications), create an
application that protects the **Worker itself** (not just the hostname), with a
policy limited to your identity/email. This covers the custom domain, any
`workers.dev` URL, and version/preview URLs.

### 3. Add the DNS record

`dev.pathveer.com` → the Worker as a custom domain (proxied). This is handled by
the `routes` block in `wrangler.toml` on deploy.

### 4. Deploy

```bash
wrangler deploy
```

Deploys `pathveer-dev-proxy` only. It cannot touch `pathveer-cloud-staging` or
any Production Worker.

---

## Better Auth compatibility

The application currently has **no `trustedOrigins`**, so `BETTER_AUTH_URL` is
the sole authoritative origin. Before the app will work through this proxy:

- Set `BETTER_AUTH_URL=https://dev.pathveer.com`
- The proxy pins `X-Forwarded-Host: dev.pathveer.com` and sets
  `X-Daytona-Trust-Forwarded-Host: true`, so the app sees exactly one host and
  generates correct callback URLs.
- Cookies are forwarded unmodified, so `secure`/`SameSite=Lax` session cookies
  survive.

**Residual risk:** if `X-Forwarded-Host` handling changes, Better Auth may emit
callback URLs pointing at the Daytona hostname, causing confusing login loops.
Verify a full sign-in after first deployment.

---

## Verification performed

| Check | Result |
|---|---|
| `npm test` | **20/20 passed** |
| `npm run typecheck` | **PASS** (worker + test configs) |
| Live proxy test against Daytona | **NOT performed** (not authorised) |
| Real Daytona token | **Never retrieved or stored** |

Tests cover: allowlisted upstream, host validation, token stripping and
non-leakage, header pinning, cookie/redirect/streaming preservation, WebSocket
detection, and static guarantees that no secret or Production/Staging route is
present in source or config.

## Known limitations

- No live end-to-end test against Daytona has been run — the Worker → Daytona
  outbound path is **unverified** until deployed.
- PathVeer Cloud is not running, so there is currently nothing to proxy to.
- A database decision is still outstanding for the application itself.
