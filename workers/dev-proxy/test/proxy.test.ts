import { describe, it, expect, vi, afterEach } from "vitest";
import { fileURLToPath } from "node:url";
import {
  resolveUpstream,
  buildUpstreamHeaders,
  buildUpstreamResponse,
} from "../src/index.ts";

/**
 * PathVeer Dev Proxy — security regression tests.
 *
 * These run entirely against mocked upstream responses. No network access, no
 * real Daytona tokens, no live proxy tests.
 */

const TOKEN = "test-preview-token-not-a-real-secret";
const UPSTREAM = "https://3000-fd70c335-be59-4fa9-9b11-cd910980bac1.daytonaproxy01.eu";

afterEach(() => vi.restoreAllMocks());

function hdr(init: Record<string, string> = {}): Headers {
  return new Headers(init);
}

describe("upstream resolution — no open proxy", () => {
  it("always targets the fixed allowlisted Daytona origin", () => {
    const r = resolveUpstream(new URL("https://dev.pathveer.com/api/v1/devices?x=1"));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.upstream.origin).toBe(UPSTREAM);
      expect(r.upstream.pathname).toBe("/api/v1/devices");
      expect(r.upstream.search).toBe("?x=1");
    }
  });

  it("ignores a client-supplied upstream host", () => {
    const r = resolveUpstream(new URL("https://dev.pathveer.com/evil?u=https://attacker.example"));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.upstream.hostname).not.toContain("attacker");
  });

  it("rejects localhost and loopback hosts", () => {
    for (const h of ["localhost", "127.0.0.1", "0.0.0.0"]) {
      expect(resolveUpstream(new URL(`https://${h}/`)).ok).toBe(false);
    }
  });

  it("rejects unknown hostnames", () => {
    const r = resolveUpstream(new URL("https://evil.example.com/"));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(421);
  });

  it("accepts the workers.dev host (protected by Worker-level Access)", () => {
    const r = resolveUpstream(
      new URL("https://pathveer-dev-proxy.some-account.workers.dev/health"),
    );
    expect(r.ok).toBe(true);
  });
});

describe("header handling — token integrity and no leakage", () => {
  it("injects the trusted Daytona preview token", () => {
    const out = buildUpstreamHeaders(hdr(), TOKEN, new URL("https://dev.pathveer.com/"));
    expect(out.get("X-Daytona-Preview-Token")).toBe(TOKEN);
  });

  it("strips a client-supplied preview token instead of forwarding it", () => {
    const out = buildUpstreamHeaders(
      hdr({ "x-daytona-preview-token": "attacker-supplied" }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    expect(out.get("X-Daytona-Preview-Token")).toBe(TOKEN);
    expect(out.get("X-Daytona-Preview-Token")).not.toBe("attacker-supplied");
  });

  it("pins X-Forwarded-Host to the public hostname and strips client value", () => {
    const out = buildUpstreamHeaders(
      hdr({ "x-forwarded-host": "attacker.example", "x-daytona-trust-forwarded-host": "false" }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    expect(out.get("X-Forwarded-Host")).toBe("dev.pathveer.com");
    expect(out.get("X-Daytona-Trust-Forwarded-Host")).toBe("true");
  });

  it("strips spoofable client IP headers", () => {
    const out = buildUpstreamHeaders(
      hdr({
        "x-forwarded-for": "1.2.3.4",
        "x-real-ip": "1.2.3.4",
        "cf-connecting-ip": "1.2.3.4",
        "x-forwarded-proto": "http",
      }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    expect(out.get("X-Forwarded-For")).toBeNull();
    expect(out.get("X-Real-Ip")).toBeNull();
    expect(out.get("Cf-Connecting-Ip")).toBeNull();
    expect(out.get("X-Forwarded-Proto")).toBe("https");
  });

  it("preserves the cookie header exactly for Better Auth", () => {
    const cookie = "better-auth.session_token=abc123; other=1";
    const out = buildUpstreamHeaders(hdr({ cookie }), TOKEN, new URL("https://dev.pathveer.com/"));
    expect(out.get("cookie")).toBe(cookie);
  });

  it("preserves method-relevant headers like content-type and authorization", () => {
    const out = buildUpstreamHeaders(
      hdr({ "content-type": "application/json", authorization: "Bearer xyz" }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    expect(out.get("Content-Type")).toBe("application/json");
    expect(out.get("Authorization")).toBe("Bearer xyz");
  });

  it("sets Host to the upstream, not the public hostname", () => {
    const out = buildUpstreamHeaders(hdr(), TOKEN, new URL("https://dev.pathveer.com/"));
    expect(out.get("Host")).toBe(new URL(UPSTREAM).hostname);
  });

  it("never leaks the token into a client-visible header name position", () => {
    const out = buildUpstreamHeaders(hdr(), TOKEN, new URL("https://dev.pathveer.com/"));
    // The token must appear exactly once, on the upstream header only.
    let count = 0;
    for (const [, v] of out) if (v === TOKEN) count++;
    expect(count).toBe(1);
  });
});

describe("Daytona preview-warning suppression (D3-B3.189)", () => {
  it("sets the official X-Daytona-Skip-Preview-Warning header upstream", () => {
    const out = buildUpstreamHeaders(
      hdr(),
      TOKEN,
      new URL("https://dev.pathveer.com/__devproxy_probe"),
    );
    // Documented value per daytona.io/docs/en/custom-preview-proxy.
    expect(out.get("X-Daytona-Skip-Preview-Warning")).toBe("true");
  });

  it("preserves the browser User-Agent (no UA rewriting)", () => {
    const ua =
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
    const out = buildUpstreamHeaders(
      hdr({ "user-agent": ua }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    // The client's UA must reach the upstream untouched.
    expect(out.get("user-agent")).toBe(ua);
  });

  it("REGRESSION: strips a client-supplied skip-warning header", () => {
    // A client must not decide whether Daytona's warning page is suppressed.
    for (const spoof of ["false", "0", "no", "true "]) {
      const out = buildUpstreamHeaders(
        hdr({ "x-daytona-skip-preview-warning": spoof }),
        TOKEN,
        new URL("https://dev.pathveer.com/"),
      );
      expect(out.get("X-Daytona-Skip-Preview-Warning")).toBe("true");
    }
  });

  it("REGRESSION: strips a client-supplied preview token and trust header", () => {
    const out = buildUpstreamHeaders(
      hdr({
        "x-daytona-preview-token": "attacker-supplied",
        "x-daytona-trust-forwarded-host": "false",
      }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    expect(out.get("X-Daytona-Preview-Token")).toBe(TOKEN);
    expect(out.get("X-Daytona-Trust-Forwarded-Host")).toBe("true");
  });

  it("keeps the fixed upstream host and forwarded-host protections", () => {
    const out = buildUpstreamHeaders(
      hdr(),
      TOKEN,
      new URL("https://dev.pathveer.com/__devproxy_probe"),
    );
    expect(out.get("Host")).toBe(new URL(UPSTREAM).hostname);
    expect(out.get("X-Forwarded-Host")).toBe("dev.pathveer.com");
    expect(out.get("X-Forwarded-Proto")).toBe("https");
  });

  it("REGRESSION: never relays Daytona control headers to the browser", () => {
    const upstream = new Response("ok", {
      headers: {
        "x-daytona-preview-token": "SECRET_TOKEN_VALUE",
        "x-daytona-trust-forwarded-host": "true",
        "x-daytona-skip-preview-warning": "true",
      },
    });
    const out = buildUpstreamResponse(upstream);
    expect(out.headers.get("x-daytona-preview-token")).toBeNull();
    expect(out.headers.get("x-daytona-trust-forwarded-host")).toBeNull();
    expect(out.headers.get("x-daytona-skip-preview-warning")).toBeNull();
  });

  it("REGRESSION: the strip list covers every Daytona control header", async () => {
    const fs = await import("node:fs/promises");
    const src = await fs.readFile(
      fileURLToPath(new URL("../src/index.ts", import.meta.url)),
      "utf8",
    );
    // Every X-Daytona-* header must be stripped from the inbound request. This
    // is defence in depth: the authoritative protection is the unconditional
    // headers.set(...) that overwrites any client value, so a client can never
    // control the value even if a strip entry were removed.
    const daytonaHeaders = [
      ...new Set([...src.matchAll(/"(x-daytona-[a-z-]+)"/gi)].map((m) => m[1])),
    ];
    expect(daytonaHeaders).toContain("x-daytona-preview-token");
    expect(daytonaHeaders).toContain("x-daytona-skip-preview-warning");
    expect(daytonaHeaders).toContain("x-daytona-trust-forwarded-host");

    // The requested header must be declared in the REQUEST strip list
    // specifically. Isolate that array's body so the (also legitimate)
    // response-side list cannot satisfy the match.
    const requestList = src.slice(
      src.indexOf("const STRIPPED_REQUEST_HEADERS"),
      src.indexOf("const STRIPPED_UPSTREAM_RESPONSE_HEADERS"),
    );
    expect(requestList).toMatch(/"x-daytona-skip-preview-warning"/);

    // And the response strip list must also cover it.
    const responseList = src.slice(
      src.indexOf("const STRIPPED_UPSTREAM_RESPONSE_HEADERS"),
    );
    expect(responseList).toMatch(/"x-daytona-skip-preview-warning"/);
  });

  it("REGRESSION: the trusted value overwrites any client value (mechanism)", () => {
    // The authoritative guarantee: buildUpstreamHeaders always SETS the value,
    // so no client-supplied value survives regardless of the strip list.
    const out = buildUpstreamHeaders(
      hdr({ "x-daytona-skip-preview-warning": "false" }),
      TOKEN,
      new URL("https://dev.pathveer.com/"),
    );
    // The client's "false" must not appear as any header VALUE.
    const values = [...out.values()];
    expect(values).not.toContain("false");
    expect(out.get("X-Daytona-Skip-Preview-Warning")).toBe("true");
    // Exactly one header with that name — no duplicate smuggled alongside.
    const names = [...out.keys()].map((n) => n.toLowerCase());
    expect(names.filter((n) => n === "x-daytona-skip-preview-warning")).toHaveLength(1);
  });
});

describe("response handling", () => {
  it("drops hop-by-hop headers", () => {
    const upstream = new Response("ok", {
      headers: { connection: "keep-alive", "transfer-encoding": "chunked", "x-custom": "keep" },
    });
    const out = buildUpstreamResponse(upstream);
    expect(out.headers.get("connection")).toBeNull();
    expect(out.headers.get("transfer-encoding")).toBeNull();
    expect(out.headers.get("x-custom")).toBe("keep");
  });

  it("preserves status and Set-Cookie for auth flows", () => {
    const upstream = new Response("", {
      status: 302,
      headers: { "set-cookie": "session=abc; HttpOnly; Secure; SameSite=Lax", location: "/devices" },
    });
    const out = buildUpstreamResponse(upstream);
    expect(out.status).toBe(302);
    expect(out.headers.get("set-cookie")).toContain("HttpOnly");
    expect(out.headers.get("location")).toBe("/devices");
  });

  it("preserves 401 responses from the private preview", () => {
    const out = buildUpstreamResponse(new Response("Unauthorized", { status: 401 }));
    expect(out.status).toBe(401);
  });

  it("streams the body through unchanged", async () => {
    const upstream = new Response("chunked-body-content");
    const out = buildUpstreamResponse(upstream);
    expect(await out.text()).toBe("chunked-body-content");
  });
});

describe("configuration invariants (static analysis of source)", () => {
  it("contains no hardcoded real-looking token", async () => {
    const fs = await import("node:fs/promises");
    const src = await fs.readFile(fileURLToPath(new URL("../src/index.ts", import.meta.url)), "utf8");
    // No literal assignment of a secret value.
    expect(src).not.toMatch(/DAYTONA_PREVIEW_TOKEN\s*=\s*["'][^"']+["']/);
    expect(src).not.toMatch(/token\s*=\s*["'][A-Za-z0-9_-]{20,}["']/);
  });

  it("references only the private Daytona preview origin", async () => {
    const fs = await import("node:fs/promises");
    const src = await fs.readFile(fileURLToPath(new URL("../src/index.ts", import.meta.url)), "utf8");
    expect(src).toContain("daytonaproxy01.eu");
    expect(src).not.toContain("app.pathveer.com");
    expect(src).not.toContain("pathveer-cloud-staging");
  });

  it("wrangler.toml disables workers.dev and declares no production environment", async () => {
    const fs = await import("node:fs/promises");
    const cfg = await fs.readFile(fileURLToPath(new URL("../wrangler.toml", import.meta.url)), "utf8");
    expect(cfg).toContain("workers_dev = false");

    // A real TOML environment block starts at the beginning of a line.
    // (Comments may legitimately mention the string, so anchor the match.)
    expect(cfg).not.toMatch(/^\[env\.production\]/m);
    expect(cfg).not.toMatch(/^\[env\.staging\]/m);

    // No production or staging routes may be present.
    expect(cfg).not.toMatch(/pattern\s*=\s*"app\.pathveer\.com"/);
    expect(cfg).not.toMatch(/pattern\s*=\s*"pathveer-cloud-staging[^"]*"/);

    // The token must never be inlined as a value.
    expect(cfg).not.toMatch(/^\s*DAYTONA_PREVIEW_TOKEN\s*=/m);
  });

  // -------------------------------------------------------------------------
  // FAIL-CLOSED INITIAL DEPLOYMENT GUARDS (D3-B3.152)
  // -------------------------------------------------------------------------

  /** Strip whole-line comments so only ACTIVE configuration is asserted on. */
  function activeConfig(cfg: string): string {
    return cfg
      .split("\n")
      .filter((line) => !line.trimStart().startsWith("#"))
      .join("\n");
  }

  it("initial profile declares NO active routes or custom domains", () => {
    const fs = require("node:fs");
    const cfg = activeConfig(
      fs.readFileSync(fileURLToPath(new URL("../wrangler.toml", import.meta.url)), "utf8"),
    );

    // No `routes` key and no `custom_domain` key may be active.
    expect(cfg).not.toMatch(/^\s*routes\s*=/m);
    expect(cfg).not.toMatch(/^\s*route\s*=/m);
    expect(cfg).not.toMatch(/custom_domain/);
  });

  it("explicitly disables Version/Preview URLs rather than relying on defaults", () => {
    const fs = require("node:fs");
    const cfg = activeConfig(
      fs.readFileSync(fileURLToPath(new URL("../wrangler.toml", import.meta.url)), "utf8"),
    );
    // workers_dev=false alone does NOT disable Version/Preview URLs.
    expect(cfg).toContain("workers_dev = false");
    expect(cfg).toMatch(/^\s*preview_urls\s*=\s*false\s*$/m);
  });

  it("no active hostname is publicly routable in the initial profile", () => {
    const fs = require("node:fs");
    const cfg = activeConfig(
      fs.readFileSync(fileURLToPath(new URL("../wrangler.toml", import.meta.url)), "utf8"),
    );
    // No active pattern referencing any hostname at all.
    expect(cfg).not.toMatch(/pattern\s*=/);
  });

  // -------------------------------------------------------------------------
  // REQUIRED-SECRET GUARDS (D3-B3.178)
  // -------------------------------------------------------------------------

  it("declares DAYTONA_PREVIEW_TOKEN as a required secret (no value inline)", () => {
    const fs = require("node:fs");
    const cfg = activeConfig(
      fs.readFileSync(fileURLToPath(new URL("../wrangler.toml", import.meta.url)), "utf8"),
    );
    // A [secrets] block listing DAYTONA_PREVIEW_TOKEN in `required`.
    expect(cfg).toMatch(/^\s*\[secrets\]\s*$/m);
    expect(cfg).toMatch(/^\s*required\s*=\s*\[\s*"DAYTONA_PREVIEW_TOKEN"\s*,?\s*\]\s*$/m);
  });

  it("never inlines the token value in the secrets declaration", () => {
    const fs = require("node:fs");
    const cfg = activeConfig(
      fs.readFileSync(fileURLToPath(new URL("../wrangler.toml", import.meta.url)), "utf8"),
    );
    // `required` must be an ARRAY of names, not a name=value mapping.
    expect(cfg).not.toMatch(/^\s*DAYTONA_PREVIEW_TOKEN\s*=\s*["'][^"']+["']\s*$/m);
    expect(cfg).not.toMatch(/^\s*\[secrets\./m);
  });

  it("provisioning script never writes the token to disk, argv, or output", () => {
    const fs = require("node:fs");
    const src = fs.readFileSync(
      fileURLToPath(new URL("../scripts/provision-daytona-secret.mjs", import.meta.url)),
      "utf8",
    );
    // The token must never be logged or written out.
    expect(src).not.toMatch(/console\.log\([^)]*previewToken/);
    expect(src).not.toMatch(/console\.log\([^)]*token/i);
    expect(src).not.toMatch(/writeFileSync\([^)]*token/i);
    expect(src).not.toMatch(/process\.env\.DAYTONA_PREVIEW_TOKEN\s*=/);
    // It must pass through in memory only.
    expect(src).toMatch(/body:\s*JSON\.stringify\(\{[\s\S]*?previewToken/);
    // And it must clear credentials in cleanup.
    expect(src).toMatch(/finally\s*\{[\s\S]*?=\s*null/);
  });
});
