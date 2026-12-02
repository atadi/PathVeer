/**
 * D3-B3.184 — READ-ONLY credential-path dry run.
 *
 * Exercises the SAME credential and sandbox-lookup logic the provisioning
 * script uses, then stops. It deliberately does NOT call getPreviewLink(),
 * getSignedPreviewUrl(), or the Cloudflare Secrets PUT endpoint.
 *
 * Safety properties:
 *  - Read-only Cloudflare requests only (GET). No Worker version is created,
 *    deployed, or activated; no secret is written.
 *  - No preview token is retrieved.
 *  - No credential value, Authorization header, or SDK object is printed.
 *  - Credentials stay in this process: no files, no argv, no env handoff.
 */

import { execSync } from "node:child_process";
import { Daytona } from "@daytonaio/sdk";
import {
  TARGET_SANDBOX_ID,
  parseWranglerAuthToken,
  parseWranglerTokenType,
  verifySandboxIdentity,
} from "./credential-helpers.ts";

const DAYTONA_KEY_VAR = "DAYTONA_API_KEY";
const ACCOUNT = "e730dbf8280cc663c0f60438977d7e2a";
const WORKER = "pathveer-dev-proxy";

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
 * Identical to the provisioning script's fetchCloudflareToken().
 * If this dry run passes, the production path is proven.
 */
function fetchCloudflareToken() {
  const raw = execSync("npx wrangler auth token --json", {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    windowsHide: true,
    timeout: 120_000,
  });

  const type = parseWranglerTokenType(raw);
  if (type !== "oauth" && type !== "api_token") {
    throw new Error("unsupported credential type");
  }

  const token = parseWranglerAuthToken(raw);
  if (!token) throw new Error("cloudflare token unavailable");
  return { token, type };
}

function sanitize(err) {
  const msg = String(err?.message ?? err ?? "");
  if (/401|403|auth|credential/i.test(msg)) return "authentication_failure";
  if (/404|not found/i.test(msg)) return "resource_not_found";
  if (/timeout|network|ECONN|fetch/i.test(msg)) return "network_failure";
  return "unexpected_error";
}

async function main() {
  let cfToken = null;
  let daytonaKey = null;

  // ---- 1. Cloudflare credential path (read-only) ----
  try {
    const cred = fetchCloudflareToken();
    cfToken = cred.token;
    // Prove the credential is current WITHOUT printing it.
    console.log(JSON.stringify({
      CLOUDFLARE_CREDENTIAL_PATH: "PASS",
      credential_obtained: true,
      credential_type: cred.type, // "oauth" | "api_token" — not a secret
      credential_length: cfToken.length, // length only, never the value
    }, null, 2));

    // ---- 2. One read-only Worker metadata request ----
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/workers/scripts/${WORKER}/subdomain`,
      { method: "GET", headers: { Authorization: `Bearer ${cfToken}` } },
    );
    let parsed = null;
    try { parsed = await res.json(); } catch {}
    const ok = parsed?.success === true && res.status >= 200 && res.status < 300;
    console.log(JSON.stringify({
      CLOUDFLARE_READ_ONLY_AUTH: ok ? "PASS" : "FAIL",
      http: res.status,
      worker_name: WORKER,
      workers_dev_enabled: parsed?.result?.enabled ?? null,
      previews_enabled: parsed?.result?.previews_enabled ?? null,
    }, null, 2));
  } catch (err) {
    console.log(JSON.stringify({
      CLOUDFLARE_CREDENTIAL_PATH: "FAIL",
      error_category: sanitize(err),
    }, null, 2));
  }

  // ---- 3. Daytona sandbox lookup by fixed ID (no token retrieval) ----
  try {
    daytonaKey = readUserScopeEnv(DAYTONA_KEY_VAR);
    if (!daytonaKey) throw new Error("daytona key unavailable");

    const client = new Daytona({ apiKey: daytonaKey });
    const box = await client.get(TARGET_SANDBOX_ID);

    const identityOk = verifySandboxIdentity(box);
    const privacy = box?.public === true ? "PUBLIC" : "PRIVATE";
    console.log(JSON.stringify({
      DAYTONA_SANDBOX_LOOKUP: identityOk ? "PASS" : "FAIL",
      sandbox_id_matches: identityOk,
      returned_id: box?.id ?? null,
      DAYTONA_PREVIEW_PRIVACY: privacy,
    }, null, 2));
  } catch (err) {
    console.log(JSON.stringify({
      DAYTONA_SANDBOX_LOOKUP: "FAIL",
      error_category: sanitize(err),
    }, null, 2));
  } finally {
    daytonaKey = null;
    cfToken = null;
  }
}

await main();
