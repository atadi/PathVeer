// D3-B3.190 Gate 1 - READ ONLY preflight checks via Cloudflare API
import { readFileSync } from "node:fs";
const ACC = "e730dbf8280cc663c0f60438977d7e2a";
const WORKER = "pathveer-dev-proxy";
const TOKEN = readFileSync("cf_env.txt", "utf8").trim();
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
