/**
 * D3-B3.178 — Secure one-process Daytona preview token provisioning.
 *
 * PREPARED, NOT EXECUTED. Run only when SECRET_PROVISIONING and
 * WORKER_DEPLOYMENT are both authorized.
 *
 * Security model
 * --------------
 *  - The Daytona API key is read from Windows User Scope, in-process only.
 *  - The sandbox is resolved by FIXED ID and its identity is verified before
 *    any token is requested, so a renamed or unrelated sandbox can never be
 *    provisioned against.
 *  - The preview token is obtained via the SDK and handed DIRECTLY to the
 *    Cloudflare secret API over an in-memory body.
 *  - The token NEVER touches: stdout, stderr, logs, files, argv, environment
 *    variables, or Hermes output.
 *  - The Cloudflare credential is obtained from `wrangler auth token`, which
 *    refreshes internally. The raw oauth_token in Wrangler's config file
 *    EXPIRES (observed 1-hour lifetime) and must NOT be read directly.
 *  - Errors are sanitized to a category; underlying messages are dropped.
 *  - All credential references are cleared in a finally block.
 *
 * DEPLOYMENT SEMANTICS — CORRECTED IN D3-B3.186 (observed live in D3-B3.185):
 *   PUT /accounts/{id}/workers/scripts/{name}/secrets creates a NEW VERSION
 *   containing the secret AND IMMEDIATELY DEPLOYS IT. The resulting deployment
 *   carries the annotation {"workers/triggered_by":"secret"} at 100% traffic.
 *
 *   An earlier version of this script claimed creation did not activate the
 *   version and hardcoded SECRET_ACTIVE_IN_DEPLOYMENT=false. That was WRONG.
 *   Deployment state is now OBSERVED from Cloudflare deployment metadata and
 *   reported as VERIFIED or UNVERIFIED — never assumed.
 *
 * Cloudflare Access is attached at the WORKER level, so it follows the Worker
 * across versions and its enforcement (verified in D3-B3.176) is preserved.
 */

import { execSync } from "node:child_process";
import { Daytona } from "@daytonaio/sdk";
import { classifySecretResponse } from "./classify-secret-response.ts";
import { readActiveDeployment } from "./deployment-state.ts";
import {
  TARGET_SANDBOX_ID,
  findSandboxById,
  parseWranglerAuthToken,
  parseWranglerTokenType,
  verifySandboxIdentity,
} from "./credential-helpers.ts";

// ---- Fixed targets. Hardcoded constants: no argv, no env override ----
const DAYTONA_KEY_VAR = "DAYTONA_API_KEY";
const ACCOUNT = "e730dbf8280cc663c0f60438977d7e2a";
const WORKER = "pathveer-dev-proxy";
const SECRET = "DAYTONA_PREVIEW_TOKEN";
const PREVIEW_PORT = 3000;

/** Read a user-scope credential from the Windows registry, in memory only. */
function readUserScopeEnv(name) {
  const ps = `
    $v = [Environment]::GetEnvironmentVariable('${name}', 'User')
    if ([string]::IsNullOrEmpty($v)) { exit 3 }
    [Console]::Out.Write($v)
  `.replace(/\n\s*/g, "; ");
  try {
    const out = execSync(
      `powershell -NoProfile -NonInteractive -Command "${ps.replace(/"/g, '\\"')}"`,
      { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], windowsHide: true },
    );
    return out.length ? out : null;
  } catch {
    return null;
  }
}

/**
 * Obtain a CURRENT Cloudflare credential via `wrangler auth token --json`.
 *
 * Two reasons for the `--json` form:
 *  1. It is the documented, machine-readable output (`{ "type": "...",
 *     "token": "..." }`), so no banner scraping is needed.
 *  2. The bare output is an opaque OAuth ACCESS TOKEN — NOT a JWT. It has no
 *     decodable `exp` claim (verified empirically in D3-B3.184), so there is
 *     nothing to inspect for expiry.
 *
 * Wrangler refreshes an expired OAuth token automatically before printing, so a
 * successful call already guarantees a current credential. We additionally
 * REFUSE unexpected credential types rather than using one blindly.
 *
 * The token stays in this process: captured on stdout, parsed in memory, and
 * never written to a file, an env var, or argv.
 */
function fetchCloudflareToken() {
  const raw = execSync("npx wrangler auth token --json", {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    windowsHide: true,
    timeout: 120_000,
  });

  // Accept only single-value credential types this script can use directly.
  const type = parseWranglerTokenType(raw);
  if (type !== "oauth" && type !== "api_token") {
    throw new Error("unsupported credential type");
  }

  const token = parseWranglerAuthToken(raw);
  if (!token) throw new Error("cloudflare token unavailable");
  return token;
}

function sanitize(err) {
  const msg = String(err?.message ?? err ?? "");
  // Bucket into a category; never echo the underlying text.
  if (/401|403|auth|credential/i.test(msg)) return "authentication_failure";
  if (/404|not found/i.test(msg)) return "resource_not_found";
  if (/timeout|network|ECONN|fetch/i.test(msg)) return "network_failure";
  return "unexpected_error";
}

async function main() {
  let daytonaKey = null;
  let cfToken = null;

  try {
    // ---- 1. Daytona API key from Windows User Scope ----
    daytonaKey = readUserScopeEnv(DAYTONA_KEY_VAR);
    if (!daytonaKey) throw new Error("daytona key unavailable");

    // ---- 2. Current Cloudflare credential (auth only, never printed) ----
    cfToken = fetchCloudflareToken();

    // ---- 3. Resolve the sandbox by FIXED ID, then verify identity ----
    const client = new Daytona({ apiKey: daytonaKey });
    const box = await client.get(TARGET_SANDBOX_ID);
    if (!verifySandboxIdentity(box)) throw new Error("sandbox identity mismatch");

    const link = await box.getPreviewLink(PREVIEW_PORT);
    const previewToken = link?.token;
    if (!previewToken) throw new Error("no preview token");

    // ---- 4. Hand the token DIRECTLY to Cloudflare, in memory ----
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/workers/scripts/${WORKER}/secrets`,
      {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${cfToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: SECRET,
          text: previewToken,
          type: "secret_text",
        }),
      },
    );
    // ---- FAIL-CLOSED RESPONSE VALIDATION -------------------------------------
    // The Secrets API echoes { name, text, type } back — `text` IS the token —
    // so the parsed body goes straight to the classifier, which returns ONE
    // classification string. The secret-bearing object is never stored,
    // serialized, or logged, and goes out of scope immediately.
    //
    // SECRET_CREATED is true ONLY for a VALID, unambiguous success response.
    // Malformed JSON, missing/non-boolean success, unexpected shapes, and
    // transport failures classify as UNKNOWN or REJECTED — never CREATED.
    // A mutation may already have created a version server-side, so UNKNOWN is
    // never retried: a second attempt could create yet another version and
    // compound the ambiguity.
    let outcome;
    try {
      outcome = classifySecretResponse(res, await res.json());
    } catch {
      // Body was not valid JSON at all — outcome cannot be determined.
      outcome = "UNKNOWN";
    }

    // ---- 5. OBSERVE the resulting deployment state (read-only) --------------
    // D3-B3.185 proved this endpoint creates a new version AND deploys it
    // immediately: the deployment carries annotation
    // {"workers/triggered_by":"secret"} at 100% traffic. The previous version of
    // this script hardcoded SECRET_ACTIVE_IN_DEPLOYMENT=false, which was wrong.
    //
    // Deployment state is now OBSERVED from Cloudflare metadata, never assumed.
    // If it cannot be read, the field is UNVERIFIED — never a guess.
    let deploymentState;
    try {
      const depRes = await fetch(
        `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/workers/scripts/${WORKER}/deployments`,
        { method: "GET", headers: { Authorization: `Bearer ${cfToken}` } },
      );
      const observed = readActiveDeployment(await depRes.json());
      deploymentState =
        observed.status === "ACTIVE"
          ? {
              ACTIVE_DEPLOYMENT: "VERIFIED",
              ACTIVE_VERSION_ID: observed.versionId,
              ACTIVE_TRAFFIC_PERCENTAGE: observed.percentage,
              TRIGGERED_BY: observed.triggeredBy,
            }
          : { ACTIVE_DEPLOYMENT: "UNVERIFIED" };
    } catch {
      // A failed read must never be reported as "not active".
      deploymentState = { ACTIVE_DEPLOYMENT: "UNVERIFIED" };
    }

    const report = {
      worker: WORKER,
      secret: SECRET,
      http: res.status,
      SECRET_CREATED: outcome === "CREATED",
      // Observed, not assumed. UNVERIFIED means the metadata could not be read.
      SECRET_ACTIVE_IN_DEPLOYMENT: deploymentState.ACTIVE_DEPLOYMENT === "VERIFIED",
      ...deploymentState,
      observed_side_effect:
        "the Secrets API PUT creates a version and deploys it immediately " +
        "(annotation workers/triggered_by=secret) — verified live in D3-B3.185",
    };
    if (outcome === "REJECTED") report.API_REJECTED = true;
    if (outcome === "UNKNOWN") report.OUTCOME_UNKNOWN = true;

    console.log(JSON.stringify(report, null, 2));

    // Non-zero exit for anything that is not a confirmed creation, so callers
    // cannot mistake REJECTED or UNKNOWN for success.
    if (outcome !== "CREATED") process.exitCode = 1;
  } catch (err) {
    // Sanitized: category only. No body, token, header, or SDK object is echoed.
    console.log(JSON.stringify({
      provisioned: false,
      error_category: sanitize(err),
    }, null, 2));
    process.exitCode = 1;
  } finally {
    // ---- 5. Clear every credential reference ----
    daytonaKey = null;
    cfToken = null;
  }
}

// Only runs when explicitly invoked; this file is preparation, not an action.
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop())) {
  await main();
}
