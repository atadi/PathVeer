// D3-B3.190 Gate 1 - READ ONLY preflight checks via Cloudflare API
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
const ACC = "e730dbf8280cc663c0f60438977d7e2a";
const WORKER = "pathveer-dev-proxy";

// Credential loading order (first hit wins; the value is never logged):
//   1. CLOUDFLARE_API_TOKEN process environment variable (preferred)
//   2. local "cf_env.txt" next to this script (legacy; git-ignored)
//   3. %USERPROFILE%\.pathveer\cf_env.txt (consolidated local location;
//      canonical home after the original working directories were retired)
function loadToken() {
  if (process.env.CLOUDFLARE_API_TOKEN?.trim()) {
    return process.env.CLOUDFLARE_API_TOKEN.trim();
  }
  const localCandidates = [
    join(import.meta.dirname ?? ".", "cf_env.txt"),
    join(homedir(), ".pathveer", "cf_env.txt"),
  ];
  for (const candidate of localCandidates) {
    if (existsSync(candidate)) {
      return readFileSync(candidate, "utf8").trim();
    }
  }
  throw new Error(
    "No Cloudflare API token available. Set CLOUDFLARE_API_TOKEN, or create " +
      "cf_env.txt next to this script, or %USERPROFILE%\\.pathveer\\cf_env.txt.",
  );
}
const TOKEN = loadToken();
async function api(path) {
  const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + ACC + path, {
    headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" },
  });
  return { status: r.status, body: await r.json() };
}
(async () => {
  const [wInfo, wSecrets, wDomains] = await Promise.all([
    api("/workers/scripts/" + WORKER),
    api("/workers/scripts/" + WORKER + "/secrets"),
    api("/workers/scripts/" + WORKER + "/domains"),
  ]);
  console.log("=== WORKER INFO ===");
  console.log(JSON.stringify({ name: wInfo.body.name, ownerId: wInfo.body.owner?.id, accountId: wInfo.body.account_id, live: wInfo.body.live, limits: wInfo.body.limits, success: wInfo.body.success }, null, 2));
  console.log("=== SECRETS (names only, never values) ===");
  if (wSecrets.body.success) {
    console.log(JSON.stringify(wSecrets.body.result.map(s => ({ name: s.name, type: s.type })), null, 2));
  } else { console.log(JSON.stringify(wSecrets.body)); }
  console.log("=== DOMAINS ===");
  if (wDomains.body.success) {
    console.log(JSON.stringify(wDomains.body.result, null, 2));
  } else { console.log(JSON.stringify(wDomains.body)); }
})().catch(e => console.log(JSON.stringify({ error: String(e) })));
