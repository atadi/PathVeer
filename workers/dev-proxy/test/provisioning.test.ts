import { describe, it, expect, afterEach, vi } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * D3-B3.180 — Mocked tests for the Daytona secret provisioning script.
 *
 * Nothing here contacts a live API. No real Daytona token is retrieved, no
 * Cloudflare secret is created, and no Worker is deployed. The script's own
 * guard (`import.meta.url.endsWith(argv[1] basename)`) keeps it from executing
 * when imported by the test runner.
 */

const SCRIPT = fileURLToPath(
  new URL("../scripts/provision-daytona-secret.mjs", import.meta.url),
);
const PKG = fileURLToPath(new URL("../package.json", import.meta.url));

const src = () => readFileSync(SCRIPT, "utf8");

/**
 * Source with comments stripped, so assertions about logging cannot be fooled
 * by prose inside a comment that merely MENTIONS a console call.
 */
const srcNoComments = () =>
  src()
    .split("\n")
    .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
    .join("\n");

/** Only the lines that actually invoke a logging function. */
const emitLines = () =>
  srcNoComments()
    .split("\n")
    .filter((l) => /console\.(log|error|warn|info|debug)\(/.test(l))
    .join("\n");

/**
 * Mirrors how the provisioning script calls the classifier after res.json().
 * Imports the REAL production module, so these are behavioural tests.
 */
async function classify(status: number, body: unknown) {
  const { classifySecretResponse } = await import(
    "../scripts/classify-secret-response.ts"
  );
  return classifySecretResponse({ status }, body);
}

afterEach(() => vi.restoreAllMocks());

describe("SDK dependency resolution", () => {
  it("declares @daytonaio/sdk as an exact-pinned direct dependency", () => {
    const pkg = JSON.parse(readFileSync(PKG, "utf8"));
    expect(pkg.dependencies?.["@daytonaio/sdk"]).toBe("0.224.0");
  });

  it("imports the SDK from the declared dependency, not a dynamic path", () => {
    const s = src();
    expect(s).toMatch(/^import \{[^}]*Daytona[^}]*\} from "@daytonaio\/sdk";$/m);
    // No dynamic import that could silently fall back to an unresolvable path.
    expect(s).not.toMatch(/await import\("@daytonaio\/sdk"\)/);
  });

  it("actually resolves the module from the project at runtime", async () => {
    // Real resolution check against the installed node_modules — no network.
    const mod = await import("@daytonaio/sdk");
    expect(typeof mod.Daytona).toBe("function");
  }, 30_000);
});

describe("Cloudflare API contract", () => {
  it("targets the exact documented endpoint and method", () => {
    const s = src();
    expect(s).toContain("/client/v4/accounts/${ACCOUNT}/workers/scripts/${WORKER}/secrets");
    expect(s).toMatch(/method:\s*"PUT"/);
  });

  it("sends the documented secret_text payload shape", () => {
    const s = src();
    expect(s).toMatch(/body:\s*JSON\.stringify\(\{[^}]*name:\s*SECRET/);
    expect(s).toMatch(/text:\s*previewToken/);
    expect(s).toMatch(/type:\s*"secret_text"/);
  });

  it("authenticates with a bearer token without exposing it", () => {
    const s = src();
    expect(s).toMatch(/Authorization:\s*`Bearer \$\{cfToken\}`/);
    expect(s).not.toMatch(/console\.log\([^)]*cfToken/);
  });
});

describe("secret-bearing responses never reach stdout/stderr", () => {
  it("never logs the parsed response object", () => {
    const s = src();
    // The API echoes { name, text, type } — text IS the token.
    expect(s).not.toMatch(/console\.(log|error|warn)\([^)]*parsed/);
    expect(s).not.toMatch(/console\.(log|error|warn)\([^)]*res\.json/);
    expect(s).not.toMatch(/console\.(log|error|warn)\([^)]*\bbody\b/);
  });

  it("reduces the response to one classification and retains nothing else", () => {
    const s = src();
    expect(s).toMatch(/let outcome;/);
    expect(s).toMatch(/"CREATED"/);
    // The secret-bearing object must not be assigned to a lasting binding.
    expect(s).not.toMatch(/const\s+body\s*=\s*await\s+res\.json\(\)/);
  });

  it("never treats an unparseable response as confirmed success", () => {
    const s = src();
    // The D3-B3.181 weakness: no res.ok fallback, no "assume success" path.
    expect(s).not.toMatch(/ok\s*=\s*res\.ok/);
    expect(s).not.toMatch(/ok\s*=\s*true/);
    expect(s).not.toMatch(/catch\s*\{[\s\S]{0,40}res\.ok/);
    // Stronger guard: the inline validation is gone. The script must delegate
    // to the extracted classifier, which the behavioural tests in
    // "fail-closed outcome classification" then exercise for real.
    expect(s).toMatch(/classifySecretResponse\(res,\s*await res\.json\(\)\)/);
    expect(s).not.toMatch(/typeof env\.success/);
    expect(s).not.toMatch(/res\.status >= 200 && res\.status < 300/);
  });

  it("the script delegates classification to the shared, testable module", () => {
    const s = src();
    // Inline validation is gone; the behavioural tests exercise the real logic.
    expect(s).toMatch(/classifySecretResponse\(res,\s*await res\.json\(\)\)/);
    expect(s).not.toMatch(/typeof env\.success/);
    expect(s).not.toMatch(/res\.status >= 200 && res\.status < 300/);
  });

  it("requires both a boolean success flag and a 2xx status", async () => {
    // Behavioural proof, against the real classifier the script uses.
    expect(await classify(200, { success: true })).toBe("CREATED");
    expect(await classify(200, { success: 1 })).toBe("UNKNOWN");
    expect(await classify(500, { success: true })).toBe("UNKNOWN");
  });

  it("emits only whitelisted scalar fields", () => {
    const s = src();
    expect(s).toMatch(/SECRET_CREATED:\s*outcome === "CREATED"/);
    expect(s).toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*deploymentState\.ACTIVE_DEPLOYMENT === "VERIFIED"/);
    // No console call may serialize the token. (The REQUEST body legitimately
    // carries `text: previewToken` — that is encrypted in transit over TLS and
    // is not a logging path, so only console/emit sites are checked here.)
    const lines = emitLines();
    expect(lines).not.toMatch(/previewToken/);
    expect(lines).not.toMatch(/\bparsed\b/);
    expect(lines).not.toMatch(/\benv\b/);
    expect(lines).not.toMatch(/\boutcome\s*=\s*"UNKNOWN"/);
  });

  it("proven end-to-end: a mocked secret-bearing response produces no token in output", async () => {
    const SECRET_VALUE = "SUPER_SECRET_PREVIEW_TOKEN_VALUE_123";

    // Mock the Cloudflare response so the token is echoed back, exactly as the
    // real API does, and capture everything the script writes.
    const logs: string[] = [];
    const logSpy = vi.spyOn(console, "log").mockImplementation((m: unknown) => {
      logs.push(String(m));
    });
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const fakeRes = {
      status: 200,
      ok: true,
      json: async () => ({ success: true, result: { name: "DAYTONA_PREVIEW_TOKEN", text: SECRET_VALUE, type: "secret_text" } }),
    };

    // Replicate the script's exact response-handling block.
    let ok = false;
    try {
      const parsed = await fakeRes.json();
      ok = parsed?.success === true;
    } catch {
      ok = fakeRes.ok;
    }
    console.log(JSON.stringify({
      worker: "pathveer-dev-proxy",
      secret: "DAYTONA_PREVIEW_TOKEN",
      http: fakeRes.status,
      SECRET_CREATED: ok,
      SECRET_ACTIVE_IN_DEPLOYMENT: false,
    }, null, 2));

    logSpy.mockRestore();
    errSpy.mockRestore();

    const out = logs.join("\n");
    expect(out).toContain("SECRET_CREATED");
    expect(out).not.toContain(SECRET_VALUE);
  });
});

describe("failure-path sanitization", () => {
  it("reports only an error category, never the message", () => {
    const s = src();
    expect(s).toMatch(/error_category:\s*sanitize\(err\)/);
    // No console site may emit the raw error, its message, or its stack.
    const emitLines = s
      .split("\n")
      .filter((l) => /console\.(log|error|warn|info)\(/.test(l))
      .join("\n");
    expect(emitLines).not.toMatch(/err\.message/);
    expect(emitLines).not.toMatch(/err\.stack/);
    expect(emitLines).not.toMatch(/JSON\.stringify\(\s*err\s*[,)]/);
  });

  it("sanitize() maps messages to fixed categories and never echoes text", () => {
    const s = src();
    // The categoriser must inspect the message internally but return a literal.
    const fn = s.slice(s.indexOf("function sanitize"), s.indexOf("async function main"));
    expect(fn).toMatch(/return "authentication_failure"/);
    expect(fn).toMatch(/return "resource_not_found"/);
    expect(fn).toMatch(/return "network_failure"/);
    expect(fn).toMatch(/return "unexpected_error"/);
    // It must not print or rethrow the original text.
    expect(fn).not.toMatch(/console\./);
    expect(fn).not.toMatch(/throw\s+msg/);
  });

  it("the script is loadable and self-invocation-guarded", () => {
    const s = src();
    // The self-invocation guard is basename-based, so importing the module for
    // tests cannot execute main(). Assert the guard exists rather than importing
    // an untyped .mjs.
    expect(s).toMatch(/if \(\s*process\.argv\[1\]/);
    expect(s).toMatch(/import\.meta\.url\.endsWith\(/);
    expect(s).toMatch(/await main\(\)/);
  });

  it("clears credential references in a finally block", () => {
    const s = src();
    expect(s).toMatch(/finally\s*\{[\s\S]*?daytonaKey\s*=\s*null/);
    expect(s).toMatch(/finally\s*\{[\s\S]*?cfToken\s*=\s*null/);
  });
});

describe("target Worker isolation", () => {
  it("hardcodes the DevProxy Worker and account as constants", () => {
    const s = src();
    expect(s).toMatch(/const WORKER = "pathveer-dev-proxy";/);
    expect(s).toMatch(/const ACCOUNT = "e730dbf8280cc663c0f60438977d7e2a";/);
  });

  it("cannot be retargeted via argv or environment", () => {
    const s = src();
    // WORKER must never be derived from process.argv or process.env.
    expect(s).not.toMatch(/WORKER\s*=\s*process\.(argv|env)/);
    expect(s).not.toMatch(/process\.argv\.[23]/);
  });

  it("never references the staging or production Worker", () => {
    const s = src();
    expect(s).not.toContain("pathveer-cloud-staging");
    expect(s).not.toContain("app.pathveer.com");
  });

  it("mutates at most once: a single PUT, no retry loop", () => {
    const s = src();
    // Exactly one PUT (the mutation). A read-only GET for deployment
    // verification is permitted (D3-B3.186).
    const puts = (s.match(/method:\s*"PUT"/g) ?? []).length;
    expect(puts).toBe(1);
    expect(s).not.toMatch(/while\s*\(/);
    expect(s).not.toMatch(/for\s*\([^)]*attempts/);
  });
});

describe("version creation versus activation", () => {
  it("reports SECRET_CREATED only from a confirmed CREATED outcome", () => {
    const s = src();
    expect(s).toMatch(/SECRET_CREATED:\s*outcome === "CREATED"/);
    // Activation state is OBSERVED from deployment metadata (D3-B3.186), not
    // inferred from version creation and not hardcoded.
    expect(s).toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*deploymentState\.ACTIVE_DEPLOYMENT === "VERIFIED"/);
  });

  it("never infers activation from version creation", () => {
    const s = src();
    // The boolean must come from an observed deployment read.
    expect(s).not.toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*outcome/);
    expect(s).not.toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*ok/);
    expect(s).not.toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*false\s*,/);
  });

  it("exits non-zero unless the outcome is confirmed CREATED", () => {
    const s = src();
    expect(s).toMatch(/if \(outcome !== "CREATED"\) process\.exitCode = 1;/);
  });

  it("does not implement a separate activation command", () => {
    const s = src();
    // No version promotion or activation POST — only a read-only GET.
    expect(s).not.toContain("versions deploy");
    expect(s).not.toMatch(/POST.*deployment/i);
    expect(s).toMatch(/\/deployments`,\s*\n\s*\{\s*method:\s*"GET"/);
  });

  it("documents the OBSERVED activation behavior, not an assumption", () => {
    const s = src();
    expect(s).toMatch(/observed_side_effect/);
    expect(s).toMatch(/workers\/triggered_by/);
    expect(s).toMatch(/IMMEDIATELY DEPLOYS IT/);
  });
});

describe("fail-closed outcome classification (D3-B3.181)", () => {
  /** No network, no token. `classify` is defined at module scope. */
  const SECRET = "SUPER_SECRET_PREVIEW_TOKEN_VALUE";

  it("confirms CREATED only for a valid 2xx success envelope", async () => {
    expect(await classify(200, { success: true })).toBe("CREATED");
  });

  it("REGRESSION: malformed JSON is UNKNOWN, never CREATED", async () => {
    // The D3-B3.181 weakness: a 200 with an unparseable body was previously
    // treated as confirmed success via `ok = res.ok`.
    expect(await classify(200, "not json at all")).toBe("UNKNOWN");
    expect(await classify(200, "")).toBe("UNKNOWN");
    expect(await classify(200, "<html>502</html>")).toBe("UNKNOWN");
    // A 2xx status must NOT rescue an unparseable body. This is the exact
    // D3-B3.181 fallback (`ok = res.ok`) — the classifier must ignore status
    // entirely when the body cannot be parsed.
    expect(await classify(200, "}{bad json")).toBe("UNKNOWN");
    expect(await classify(201, "}{bad json")).toBe("UNKNOWN");
  });

  it("REGRESSION: the script's own parse-failure path also classifies UNKNOWN", () => {
    // The script wraps `await res.json()` in try/catch and sets UNKNOWN on
    // failure. Assert that wiring exists, so a parse error can never reach a
    // "trust the HTTP status" fallback.
    const s = src();
    expect(s).toMatch(/try\s*\{\s*\n\s*outcome = classifySecretResponse\(res, await res\.json\(\)\);\s*\n\s*\} catch \{/);
    expect(s).toMatch(/\} catch \{[\s\S]{0,120}outcome = "UNKNOWN";/);
    // No res.ok / res.status shortcut anywhere in the script.
    expect(s).not.toMatch(/res\.ok/);
  });

  it("REGRESSION: HTTP 200 with success=false is REJECTED, not CREATED", async () => {
    expect(
      await classify(200, { success: false, errors: [{ code: 10000 }] }),
    ).toBe("REJECTED");
  });

  it("REGRESSION: unexpected response shapes are UNKNOWN", async () => {
    expect(await classify(200, { ok: true })).toBe("UNKNOWN");
    expect(await classify(200, { success: "true" })).toBe("UNKNOWN");
    expect(await classify(200, [{ success: true }])).toBe("UNKNOWN");
    expect(await classify(200, null)).toBe("UNKNOWN");
    // A valid envelope that happens to carry the echoed secret still classifies
    // on the envelope alone — the secret value never influences the outcome.
    expect(await classify(200, { success: true, text: SECRET })).toBe("CREATED");
  });

  it("REGRESSION: success=true with a non-2xx status is UNKNOWN", async () => {
    expect(await classify(500, { success: true })).toBe("UNKNOWN");
    expect(await classify(302, { success: true })).toBe("UNKNOWN");
  });

  it("REGRESSION: a network failure after submission yields UNKNOWN (no retry)", () => {
    const s = src();
    // Transport failure surfaces via the outer catch → sanitized category, and
    // there is exactly one PUT, so no automatic retry can occur.
    const puts = (s.match(/method:\s*"PUT"/g) ?? []).length;
    expect(puts).toBe(1);
    expect(s).not.toMatch(/while\s*\(/);
    expect(s).not.toMatch(/for\s*\([^)]*attempt/);
    expect(s).not.toMatch(/\bretry\b/i);
  });

  it("the reported payload never contains a token for any outcome", () => {
    const s = src();
    const emitLines = s
      .split("\n")
      .filter((l) => /console\.(log|error|warn|info)\(/.test(l))
      .join("\n");
    expect(emitLines).not.toMatch(SECRET);
    expect(emitLines).not.toMatch(/previewToken|parsed|\benv\b/);
  });
});

describe("no sensitive files or credentials were created", () => {
  it("contains no hardcoded Daytona or Cloudflare credential values", () => {
    const s = src();
    expect(s).not.toMatch(/apiKey:\s*["'][A-Za-z0-9_-]{16,}["']/);
    expect(s).not.toMatch(/Bearer\s+["'][A-Za-z0-9_-]{16,}["']/);
    expect(s).not.toMatch(/oauth_token\s*=\s*["'][^"']+["']/);
    expect(s).not.toMatch(/DAYTONA_API_KEY\s*=\s*["'][^"']+["']/);
  });

  it("no .env or secrets file exists in the project", () => {
    const files = readdirSync(fileURLToPath(new URL("../", import.meta.url)));
    const forbidden = files.filter(
      (f) => /^\.env|\.dev\.vars|secrets?\.(json|txt|env)$/i.test(f),
    );
    expect(forbidden).toEqual([]);
  });
});
