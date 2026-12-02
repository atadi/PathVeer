import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * D3-B3.183 — Regression tests for the Daytona SDK iteration and Cloudflare
 * OAuth refresh fixes. Pure-function tests plus source assertions; no live
 * API calls, no real credentials, no token retrieval.
 */

const SCRIPT = fileURLToPath(
  new URL("../scripts/provision-daytona-secret.mjs", import.meta.url),
);
const HELPERS = fileURLToPath(
  new URL("../scripts/credential-helpers.ts", import.meta.url),
);

const src = () => readFileSync(SCRIPT, "utf8");
const helpersSrc = () => readFileSync(HELPERS, "utf8");

/**
 * Source with comments stripped, so assertions about logging or credential
 * handling cannot be fooled by prose inside a comment that merely MENTIONS a
 * token path or a console call.
 */
function srcNoComments(): string {
  return src()
    .split("\n")
    .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
    .join("\n");
}

// Import the REAL helpers the script uses.
import {
  TARGET_SANDBOX_ID,
  findSandboxById,
  parseWranglerAuthToken,
  parseWranglerTokenType,
  verifySandboxIdentity,
} from "../scripts/credential-helpers.ts";

const NOW_MS = 1_792_000_000_000; // fixed clock for deterministic assertions

async function* asyncIter<T>(items: T[]): AsyncIterable<T> {
  for (const i of items) yield i;
}

describe("Daytona SDK async iteration", () => {
  it("findSandboxById consumes an async iterable, not an array", async () => {
    const sandboxes = [
      { id: "aaa-111", name: "other" },
      { id: TARGET_SANDBOX_ID, name: "mylinux" },
      { id: "bbb-222", name: "later" },
    ];
    const found = await findSandboxById(asyncIter(sandboxes));
    expect(found?.id).toBe(TARGET_SANDBOX_ID);
    expect(found?.name).toBe("mylinux");
  });

  it("returns null when the target ID is absent", async () => {
    const found = await findSandboxById(
      asyncIter([
        { id: "aaa-111", name: "x" },
        { id: "bbb-222", name: "y" },
      ]),
    );
    expect(found).toBeNull();
  });

  it("REGRESSION: the script never calls .find/.length on list()", () => {
    const s = src();
    // The D3-B3.182 defect: list() is an AsyncIterableIterator, not an array.
    expect(s).not.toMatch(/client\.list\(\)\.find/);
    expect(s).not.toMatch(/await client\.list\(\)\s*;?\s*\n\s*const\s+\w+\s*=\s*\w*\.find/);
    expect(s).not.toMatch(/list\(\)\.length/);
    // It must resolve the sandbox by the fixed ID instead.
    expect(s).toMatch(/client\.get\(TARGET_SANDBOX_ID\)/);
  });

  it("REGRESSION: the async-iterator helper is unit-tested, not inline", () => {
    const s = src();
    expect(s).toMatch(/findSandboxById/);
    expect(helpersSrc()).toMatch(/for await \(const sb of source\)/);
  });
});

describe("sandbox ID verification", () => {
  it("accepts only the exact target ID", () => {
    expect(verifySandboxIdentity({ id: TARGET_SANDBOX_ID, name: "mylinux" })).toBe(true);
    expect(verifySandboxIdentity({ id: "fd70c335-be59-4fa9-9b11-cd910980bac2", name: "mylinux" })).toBe(false);
  });

  it("REGRESSION: rejects a name match with a different ID", () => {
    // Selection must never be by name alone.
    expect(verifySandboxIdentity({ id: "different-id", name: "mylinux" })).toBe(false);
  });

  it("rejects missing, null, or non-string IDs", () => {
    expect(verifySandboxIdentity(null)).toBe(false);
    expect(verifySandboxIdentity(undefined)).toBe(false);
    expect(verifySandboxIdentity({})).toBe(false);
    expect(verifySandboxIdentity({ id: null, name: "mylinux" })).toBe(false);
    expect(verifySandboxIdentity({ id: 123 as unknown as string })).toBe(false);
  });

  it("the script verifies identity before requesting a token", () => {
    const s = src();
    const verifyIdx = s.indexOf("verifySandboxIdentity(box)");
    const tokenIdx = s.indexOf("getPreviewLink(");
    expect(verifyIdx).toBeGreaterThan(-1);
    expect(tokenIdx).toBeGreaterThan(-1);
    // Verification must precede any token retrieval.
    expect(verifyIdx).toBeLessThan(tokenIdx);
  });
});

describe("Cloudflare OAuth refresh", () => {
  it("does NOT read the raw oauth_token from Wrangler's config file", () => {
    const s = srcNoComments();
    // The D3-B3.182 blocker: that token expires (observed 1-hour lifetime).
    expect(s).not.toMatch(/default\.toml/);
    expect(s).not.toMatch(/oauth_token/);
    expect(s).not.toMatch(/readFileSync/);
  });

  it("obtains a current credential via `wrangler auth token --json`", () => {
    const s = src();
    expect(s).toMatch(/execSync\(\s*"npx wrangler auth token --json"/);
    expect(s).toMatch(/parseWranglerAuthToken/);
  });

  it("parses the token out of `--json` output", () => {
    const raw = `\n ⛅️ wrangler 4.151.0\n────────────────────\n{"type":"oauth","token":"abc.def"}`;
    expect(parseWranglerAuthToken(raw)).toBe("abc.def");
  });

  it("parses an api_token credential", () => {
    const raw = `{"type":"api_token","token":"tok_value"}`;
    expect(parseWranglerAuthToken(raw)).toBe("tok_value");
  });

  it("REGRESSION: never reads the api_key credential pair", () => {
    // An API key/email pair is a two-value credential this script must not
    // assemble. `token` is absent for that type, so parsing yields null.
    const raw = `{"type":"api_key","key":"k","email":"e@example.com"}`;
    expect(parseWranglerAuthToken(raw)).toBeNull();
  });

  it("REGRESSION: returns null when no token is present", () => {
    expect(parseWranglerAuthToken("")).toBeNull();
    expect(parseWranglerAuthToken("\n ⛅️ wrangler 4.151.0\n────────\n")).toBeNull();
    expect(parseWranglerAuthToken("not json at all")).toBeNull();
    expect(parseWranglerAuthToken('{"type":"oauth"}')).toBeNull();
    expect(parseWranglerAuthToken('{"type":"oauth","token":""}')).toBeNull();
    expect(parseWranglerAuthToken(null as unknown as string)).toBeNull();
  });

  it("reports the credential type for the caller to validate", () => {
    expect(parseWranglerTokenType('{"type":"oauth","token":"a.b"}')).toBe("oauth");
    expect(parseWranglerTokenType('{"type":"api_token","token":"t"}')).toBe("api_token");
    expect(parseWranglerTokenType('{"type":"api_key","key":"k","email":"e"}')).toBe("api_key");
    expect(parseWranglerTokenType("garbage")).toBeNull();
    expect(parseWranglerTokenType('{"token":"t"}')).toBeNull();
  });

  it("REGRESSION: the script uses the documented --json form", () => {
    const s = src();
    // The bare output is an opaque OAuth access token, not a JWT; --json is the
    // documented machine-readable format.
    expect(s).toMatch(/execSync\(\s*"npx wrangler auth token --json"/);
    expect(s).toMatch(/parseWranglerTokenType\(raw\)/);
  });

  it("REGRESSION: refuses unexpected credential types", () => {
    const s = src();
    expect(s).toMatch(/type !== "oauth" && type !== "api_token"/);
    expect(s).toMatch(/unsupported credential type/);
  });

  it("REGRESSION: relies on Wrangler's automatic refresh, not local expiry math", () => {
    const s = src();
    // Cloudflare documents that `wrangler auth token` returns the OAuth token
    // "automatically refreshed if expired", so a successful call guarantees
    // currency. Local JWT expiry decoding is both impossible (the token is
    // opaque) and unnecessary.
    expect(s).not.toMatch(/isJwtExpired/);
    expect(s).not.toMatch(/base64url/);
  });
});

describe("credential leakage", () => {
  it("no token file or environment-variable handoff is introduced", () => {
    const s = src();
    // No temp files, no env-var export of the token.
    expect(s).not.toMatch(/writeFileSync/);
    expect(s).not.toMatch(/process\.env\.[A-Z_]*TOKEN\s*=/);
    expect(s).not.toMatch(/\.dev\.vars|secrets\.json/);
  });

  it("the credential is captured on stdout only, never via argv", () => {
    const s = src();
    const execCall = s.slice(s.indexOf('execSync("npx wrangler auth token --json"'));
    expect(execCall).toMatch(/stdio:\s*\["ignore",\s*"pipe",\s*"ignore"\]/);
    // The token must never be interpolated into a command string.
    expect(s).not.toMatch(/execSync\([^)]*\$\{(cfToken|token)\}/);
  });

  it("no console call emits a token, credential, or SDK object", () => {
    const s = srcNoComments();
    const emitLines = s
      .split("\n")
      .filter((l) => /console\.(log|error|warn|info|debug)\(/.test(l))
      .join("\n");
    expect(emitLines).not.toMatch(/cfToken|daytonaKey|previewToken/);
    expect(emitLines).not.toMatch(/\bparsed\b|\benv\b/);
  });

  it("credential references are cleared in a finally block", () => {
    const s = src();
    expect(s).toMatch(/finally\s*\{[\s\S]*?daytonaKey\s*=\s*null/);
    expect(s).toMatch(/finally\s*\{[\s\S]*?cfToken\s*=\s*null/);
  });
});

describe("no automatic retries or deployments", () => {
  it("performs exactly one Cloudflare MUTATION call", () => {
    const s = src();
    // One PUT (the mutation). A read-only GET for deployment verification is
    // permitted and expected (D3-B3.186).
    const puts = (s.match(/method:\s*"PUT"/g) ?? []).length;
    expect(puts).toBe(1);
  });

  it("contains no retry loop and no deployment/activation call", () => {
    const s = src();
    expect(s).not.toMatch(/while\s*\(/);
    expect(s).not.toMatch(/for\s*\([^)]*attempt/);
    // No activation/deployment command anywhere.
    expect(s).not.toContain("versions deploy");
    expect(s).not.toMatch(/wrangler deploy/);
    expect(s).not.toMatch(/POST.*deployment/i);
    // The only /deployments reference is a read-only GET.
    expect(s).toMatch(/\/deployments`,\s*\n\s*\{\s*method:\s*"GET"/);
  });

  it("REGRESSION: a failed identity check aborts before any mutation", () => {
    const s = src();
    // The identity guard throws, which unwinds to the catch — never reaching fetch.
    expect(s).toMatch(/if \(!verifySandboxIdentity\(box\)\) throw new Error/);
  });

  it("REGRESSION: a failed credential refresh aborts before any mutation", () => {
    const s = src();
    // Both guards throw, which unwinds to the catch — never reaching fetch.
    expect(s).toMatch(/if \(!token\) throw new Error\("cloudflare token unavailable"\)/);
    expect(s).toMatch(/if \(type !== "oauth" && type !== "api_token"\) \{[\s\S]{0,80}unsupported credential type/);
  });
});

describe("sanitized errors", () => {
  it("reports only a category, never the underlying message", () => {
    const s = srcNoComments();
    // The error report spans multiple lines, so assert on the whole catch block.
    const catchBlock = s.slice(s.indexOf("} catch (err) {"));
    expect(catchBlock).toMatch(/error_category:\s*sanitize\(err\)/);
    expect(catchBlock).not.toMatch(/err\.message/);
    expect(catchBlock).not.toMatch(/err\.stack/);
    expect(catchBlock).not.toMatch(/JSON\.stringify\(\s*err\s*[,)]/);
  });

  it("preserves the fail-closed classifier", () => {
    const s = src();
    expect(s).toMatch(/classifySecretResponse\(res,\s*await res\.json\(\)\)/);
    expect(s).toMatch(/SECRET_CREATED:\s*outcome === "CREATED"/);
    // Activation is OBSERVED (D3-B3.186), never hardcoded.
    expect(s).toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*deploymentState\.ACTIVE_DEPLOYMENT === "VERIFIED"/);
    expect(s).toMatch(/if \(outcome !== "CREATED"\) process\.exitCode = 1;/);
  });
});
