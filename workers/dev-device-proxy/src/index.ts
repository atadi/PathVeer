/**
 * PathVeer Dedicated Device API Worker — Development Only
 * ======================================================
 *
 * An isolated Cloudflare Worker that fronts the Daytona PRIVATE preview for
 * the Windows PathVeer service's enrollment + heartbeat endpoints, WITHOUT
 * interactive Cloudflare Access authentication.
 *
 *   Windows PathVeer Service  -> devices.dev.pathveer.com -> this Worker -> Daytona -> PathVeer Cloud API
 *
 *   Browser traffic:
 *     Browser -> Cloudflare Access -> dev.pathveer.com -> existing DevProxy -> Daytona
 *
 *   Device traffic:
 *     Windows Service -> devices.dev.pathveer.com -> THIS Worker -> Daytona -> PathVeer Cloud API
 *
 * SECURITY MODEL
 * --------------
 * 1. STRICT ENDPOINT ALLOWC LIST:
 *    - Only POST /api/v1/devices/enroll and POST /api/v1/devices/heartbeat
 *      are permitted.
 *    - Everything else (dashboard pages, /api/auth/*, /api/v1/devices,
 *      /api/v1/devices/presence, /api/v1/devices/[id], /api/v1/devices/[id]/revoke,
 *      admin/organization endpoints) is REJECTED with 404/405.
 *    - Unsupported HTTP methods (GET, HEAD, PUT, PATCH, DELETE, etc.) are
 *      rejected with 405.
 *    - Encoded-path bypass attempts (e.g. %2F, %2e%2e), path normalization,
 *      repeated slashes, and unexpected routing forms are rejected.
 *    - This is NOT a general-purpose reverse proxy. There is no wildcard
 *      routing and no fallback.
 *
 * 2. UPSTREAM SECURITY:
 *    - The ONLY permitted upstream is the FIXED Development Daytona preview
 *      origin (https://3000-<SANDBOX_ID>.daytonaproxy01.eu).
 *    - The upstream origin is never taken from the request. A caller cannot
 *      redirect this worker at an arbitrary host.
 *    - The request path and query string are carried across, but nothing else
 *      that could be used for routing or credential leakage.
 *
 * 3. DEVICE AUTHENTICATION (UNCHANGED):
 *    - Enrollment requires the original one-time enrollment code.
 *    - Heartbeat requires the device bearer credential.
 *    - We do not add, replace, weaken, or share any authentication mechanism.
 *    - We do not create a shared static device password.
 *    - We do not weaken tenant isolation, credential validation, revocation
 *      checks, or enrollment expiration. These live inside PathVeer Cloud API.
 *
 * 4. SECRETS:
 *    - The Daytona preview token is read ONLY from the `DAYTONA_PREVIEW_TOKEN`
 *      Worker secret binding.
 *    - It is never hardcoded, never logged, never returned to the caller, and
 *      never exposed in error messages.
 *    - We do not forward Cloudflare Access authentication cookies or unrelated
 *      browser credentials to the upstream.
 *
 * 5. RATE LIMITING:
 *    - Enroll and heartbeat each have a bounded, per-caller, Cloudflare-native
 *      rate limit.
 *    - Cloudflare-native rate limiting is REQUIRED. The worker fails closed
 *      (HTTP 500) if a binding is missing; there is no in-memory fallback.
 *
 * 6. RESPONSE PRESERVATION:
 *    - We preserve the upstream status, body, headers, and cookies.
 *    - We drop hop-by-hop and proxy-control headers that could leak
 *      infrastructure or undermine the security model.
 */


// ---------------------------------------------------------------------------
// Configuration (all values are static, approved constants)
// ---------------------------------------------------------------------------

/** Blue (currently active) Daytona preview origin. */
const UPSTREAM_ORIGIN_BLUE =
  "https://3000-fd70c335-be59-4fa9-9b11-cd910980bac1.daytonaproxy01.eu";

/** Green (validated, not yet active) Daytona preview origin. */
const UPSTREAM_ORIGIN_GREEN =
  "https://3000-3cf2432b-d54c-4bec-985a-8fa3074459a7.daytonaproxy01.eu";

/** Explicitly approved upstream origins. Never derive from client input. */
const ALLOWED_UPSTREAM_ORIGINS = new Set([
  UPSTREAM_ORIGIN_BLUE,
  UPSTREAM_ORIGIN_GREEN,
]);

/**
 * Resolve the upstream origin from explicit configuration. Defaults to Blue.
 * Rejects any origin that is not explicitly approved.
 */
export function resolveUpstreamOrigin(env: Env): string {
  const configured = (env as { UPSTREAM_ORIGIN?: unknown }).UPSTREAM_ORIGIN;
  if (configured === undefined || configured === null || configured === "") {
    return UPSTREAM_ORIGIN_BLUE;
  }
  if (typeof configured !== "string") {
    throw new Error("UPSTREAM_ORIGIN must be a string");
  }
  if (!ALLOWED_UPSTREAM_ORIGINS.has(configured)) {
    throw new Error("UPSTREAM_ORIGIN is not an approved Daytona preview origin");
  }
  return configured;
}

/** The single permitted destination hostname for device API. */
const DEVICE_API_HOSTNAME = "devices.dev.pathveer.com";

/** The single permitted base path for device API. */
const DEVICE_API_BASE = "/api/v1/devices";

/** Strict endpoint allowlist: method + path-relative segments. */
type Endpoint = {
  method: "POST";
  path: string; // e.g. "api/v1/devices/enroll"
};

// Only these two endpoints are allowed. Anything else is rejected.
const ALLOWED_ENDPOINTS: Endpoint[] = [
  { method: "POST", path: "/api/v1/devices/enroll" },
  { method: "POST", path: "/api/v1/devices/heartbeat" },
];

// Secrets declared in wrangler.toml [secrets] required list.
// DO NOT inline the token value anywhere in this file or in the repo.
const REQUIRED_SECRET = "DAYTONA_PREVIEW_TOKEN";

/**
 * Inbound headers that must never be forwarded to Daytona. These include
 * Daytona control headers, forwarded host/proto headers, and client-supplied
 * IP headers. Trusted values are set explicitly below.
 */
const STRIPPED_REQUEST_HEADERS = [
  "x-daytona-preview-token",
  "x-daytona-trust-forwarded-host",
  "x-daytona-skip-preview-warning",
  "x-forwarded-host",
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-real-ip",
  "cf-connecting-ip",
  "true-client-ip",
];

/**
 * Daytona control headers that must never be relayed to the client.
 */
const STRIPPED_UPSTREAM_RESPONSE_HEADERS = [
  "x-daytona-preview-token",
  "x-daytona-trust-forwarded-host",
  "x-daytona-skip-preview-warning",
];

// Rate limiting — Cloudflare native Rate Limiting API.
//
// Two separate bindings, one per endpoint:
//   - ENROLL_RATE_LIMITER: 120 requests/min for enrollment
//   - HEARTBEAT_RATE_LIMITER: 600 requests/min for heartbeat
//
// These bindings are configured in wrangler.toml via [[ratelimits]] entries.
// The worker fails closed if a required binding is missing (deployment
// blocker). No per-isolate counters or in-memory fallback are used.
//
// Declared rate-limit bindings (names only; values configured at deploy time).
// DO NOT inline token values anywhere.
const ENROLL_RATE_LIMIT_BINDING = "ENROLL_RATE_LIMITER" as const;
const HEARTBEAT_RATE_LIMIT_BINDING = "HEARTBEAT_RATE_LIMITER" as const;

// Rate limit configuration (documented contract; see README.md).
export const DEFAULT_RATE_LIMITS = {
  enroll: { requestsPerMinute: 120, burst: 10 },
  heartbeat: { requestsPerMinute: 600, burst: 20 },
} as const;

// Check whether a given ratelimit binding is available.
// Returns true if the binding exists and is ready.
export function hasRatelimitBinding(env: Env, name: string): boolean {
  // The binding is available if it is defined on the env object.
  // Cloudflare Workers type-checks this at deploy time; runtime checks
  // whether the property exists.
  return name in env;
}

// Apply Cloudflare-native rate limiting for a given endpoint.
// Returns true if the request is allowed, false if rate-limited (429).
// Fails closed: throws if the required binding is missing or invalid.
export async function enforceRatelimit(
  env: Env,
  bindingName: string,
  key: string,
): Promise<boolean> {
  if (!hasRatelimitBinding(env, bindingName)) {
    // Fail closed: the deployment is missing the required rate-limit
    // binding. This is a deployment blocker, not a bypass.
    throw new Error(`Missing required rate-limit binding: ${bindingName}`);
  }

  const limiter = env[bindingName];
  // Use a type guard to check that limiter is an object with a limit() method.
  if (
    typeof limiter !== "object" ||
    limiter === null ||
    typeof (limiter as { limit?: unknown }).limit !== "function"
  ) {
    throw new Error(
      `Rate-limit binding ${bindingName} is not a valid limit() callable`,
    );
  }

  const { success } = await (limiter as { limit: (config: { key: string }) => Promise<{ success: boolean }> }).limit({ key });
  return success;
}

/** Worker environment bindings (secrets and rate-limit bindings only).
 *  Declared in wrangler.toml. The `Env` interface is intentionally open for
 *  dynamic binding access (e.g. `env[ENROLL_RATE_LIMIT_BINDING]`). */
export interface Env {
  readonly DAYTONA_PREVIEW_TOKEN: string;
  readonly DAYTONA_PREVIEW_TOKEN_GREEN?: string;
  // Dynamic bindings (ratelimit, etc.) - accessed via env[name].
  [key: string]: unknown;
}

// ── Type-only exports for tests ────────────────────────────────────────────
// export type { Env }; // Env is already exported as interface at line 168.

// ---------------------------------------------------------------------------
// Path validation — prevent encoded-path bypass, path normalization, and
// repeated slashes.
// ---------------------------------------------------------------------------

/**
 * Normalize a URL pathname into a deterministic, comparison-safe form.
 * This function is used to detect and reject path traversal / encoding bypass
 * attempts. The key invariants:
 *  - Percent-decoding is applied (so %2f, %2e%2e, etc. are normalized).
 *  - Repeated slashes are collapsed (so //, ///, etc. are rejected).
 *  - Backslash is treated as a path separator (Windows-safe).
 *  - The result must be a valid URL path (no null bytes, no control chars).
 */
export function normalizePathname(rawPathname: string): string {
  // Reject null bytes and control characters anywhere in the input.
  // This is a defense-in-depth measure: null bytes can bypass some
  // downstream parsers in other runtimes or frameworks.
  if (/\0/.test(rawPathname)) {
    return "";
  }

  // Reject query strings, fragments, and any input containing '?' or '#'.
  // These are not valid pathnames and may indicate bypass attempts.
  if (/[?#]/.test(rawPathname)) {
    return "";
  }

  // Reject backslash path separators outright.
  // Backslashes are treated as path separators in Windows and are used in
  // traversal attacks (e.g. C:\Windows\System32).
  if (/\\/.test(rawPathname)) {
    return "";
  }

  // Reject percent-encoded path separators (%2F, %5C) outright.
  // This prevents encoded-slash bypass attempts from reaching the slash
  // and traversal checks after decoding.
  if (/%(2F|2f|5C|5c)/.test(rawPathname)) {
    return "";
  }

  // Percent-decode (single pass; double-encoding is a bypass attempt and
  // will be caught by the repeated-slash / backslash checks below).
  let decoded = rawPathname.replace(/%([0-9A-Fa-f]{2})/g, (_, hex) => {
    const byte = parseInt(hex, 16);
    return String.fromCharCode(byte);
  });

  // Backslashes are treated as separators (Windows-safe traversal).
  // We replace them with forward slashes for uniform normalization.
  decoded = decoded.replace(/\\/g, "/");

  // Collapse repeated slashes. Any run of 2+ slashes that is NOT the
  // authority separator (i.e. not a host name) is a bypass attempt.
  // Since we process the full pathname (after the host), any repeated slash
  // is suspicious. We reject repeated slashes.
  for (let i = 1; i < decoded.length; i++) {
    if (decoded[i] === "/" && decoded[i - 1] === "/") {
      // Multiple consecutive slashes found.
      return "";
    }
  }

  // Reject path traversal attempts (e.g. ".." segments).
  // Split by "/" and check each segment.
  const segments = decoded.split("/");
  for (const segment of segments) {
    if (segment === ".." || segment === ".") {
      return "";
    }
  }

  // After normalization, the path must start with a single slash and contain
  // no empty segments (e.g. "a//b" is normalized to "a/b", which is fine,
  // but "a///b" is rejected by the repeated-slash check above).
  // Ensure no empty segments remain after collapse (should be impossible if
  // the repeated-slash check passed, but re-assert for safety).
  if (decoded.includes("//")) {
    return "";
  }

  // Reject paths with trailing slashes (except the root "/").
  if (decoded.length > 1 && decoded.endsWith("/")) {
    // The only acceptable trailing slash is the root path "/".
    return "";
  }

  // The path must be relative (no scheme, no host, no query, no fragment).
  // Since this is a pathname only, this is enforced by construction.

  return decoded;
}

/** Check whether the incoming request path (after normalization) resolves to
 *  one of the ALLOWED endpoints. */
export function isAllowedEndpoint(
  method: string,
  pathname: string,
): Endpoint | null {
  const normalized = normalizePathname(pathname);
  if (!normalized) {
    // Empty => rejected.
    return null;
  }

  // The path must start with the base path.
  if (!normalized.startsWith(DEVICE_API_BASE)) {
    return null;
  }

  // Extract the relative path after the base.
  const relative = normalized.slice(DEVICE_API_BASE.length);

  // Reject empty relative paths (e.g. "GET /api/v1/devices").
  if (relative === "") {
    return null;
  }

  // Exactly these two endpoints are allowed.
  const allowed: Endpoint[] = [
    { method: "POST", path: "/api/v1/devices/enroll" },
    { method: "POST", path: "/api/v1/devices/heartbeat" },
  ];

  const match = allowed.find(
    (e) => e.method.toLowerCase() === method.toLowerCase() && e.path === normalized,
  );

  if (match) return match;

  // Fallback: check if the path matches exactly, without the leading slash.
  const match2 = allowed.find(
    (e) => e.method.toLowerCase() === method.toLowerCase() && e.path === relative,
  );

  return match2 ?? null;
}

// ---------------------------------------------------------------------------
// Endpoint matching (exported for tests)
// ---------------------------------------------------------------------------

export function matchEndpoint(
  request: Request,
): Endpoint | null {
  const url = new URL(request.url);
  return isAllowedEndpoint(request.method, url.pathname);
}

// ---------------------------------------------------------------------------
// Rate limiting — Cloudflare-native where possible; in-memory token bucket
// as a documented stop-gap.
// ---------------------------------------------------------------------------

/**
 * A rate limiter keyed by caller identity.
 *
 * NOTE: This is an IN-MEMORY token bucket. It is a stop-gap only. It does NOT
 * provide cross-isolate or cross-instance rate limiting. The deploy
 * checklist requires Cloudflare-native rate limiting (cf-workers-ratelimit or
 * account-level rate limiting) to be enabled before rate limiting can be
 * claimed as production-active.
 */
export class InMemoryRateLimiter {
  private readonly buckets = new Map<string, { lastRefill: number; tokens: number }>();

  private readonly requestsPerMinute: number;
  private readonly burst: number;

  constructor(requestsPerMinute: number, burst: number) {
    this.requestsPerMinute = requestsPerMinute;
    this.burst = burst;
  }

  /** Get the remaining request budget for a given key. */
  acquire(key: string): number {
    const now = Date.now();
    const bucket = this.buckets.get(key) ?? {
      lastRefill: now,
      tokens: this.burst,
    };

    // Refill based on elapsed time since last refill (per minute window).
    const elapsedMs = now - bucket.lastRefill;
    const tokensToAdd = Math.floor((elapsedMs / 60000) * this.requestsPerMinute);
    bucket.tokens = Math.min(
      this.burst,
      bucket.tokens + tokensToAdd,
    );
    bucket.lastRefill = now;

    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      this.buckets.set(key, bucket);
      return bucket.tokens;
    }

    return -1; // Signal: not enough tokens.
  }
}

/**
 * Per-endpoint rate limiter. The caller must instantiate a separate
 * limiter per endpoint, since the rate limit is per endpoint.
 *
 * NOTE: This is a stop-gap. The deploy checklist must enable Cloudflare-native
 * rate limiting before this can be claimed as production-active.
 */
export class PerEndpointRateLimiter {
  private readonly limiters = new Map<string, InMemoryRateLimiter>();

  constructor(
    private readonly enrollLimiter: InMemoryRateLimiter,
    private readonly heartbeatLimiter: InMemoryRateLimiter,
  ) {}

  getLimiter(endpoint: string): InMemoryRateLimiter {
    if (endpoint === "/api/v1/devices/enroll") {
      return this.enrollLimiter;
    }
    if (endpoint === "/api/v1/devices/heartbeat") {
      return this.heartbeatLimiter;
    }
    // Unknown endpoints must never reach here (the allowlist rejects them).
    throw new Error(`Unknown endpoint: ${endpoint}`);
  }

  acquire(endpoint: string, callerIdentity: string): number {
    const limiter = this.getLimiter(endpoint);
    return limiter.acquire(callerIdentity);
  }
}

// ---------------------------------------------------------------------------
// Upstream request building — fixed origin only, no caller control.
// ---------------------------------------------------------------------------

export interface UpstreamRequestOptions {
  body: BodyInit | null;
  headers: Headers;
}

/**
 * Build the upstream request to the fixed Daytona preview endpoint.
 * The upstream origin is ALWAYS the fixed allowlisted origin. The caller
 * cannot control it.
 */
export async function buildUpstreamRequest(
  request: Request,
  env: Env,
): Promise<{ request: Request; token: string; url: URL }> {
  const upstreamOrigin = resolveUpstreamOrigin(env);
  const url = new URL(upstreamOrigin);
  url.pathname = new URL(request.url).pathname;
  url.search = new URL(request.url).search;

  // Read the Daytona preview token from Worker secrets.
  // If the token is missing (deployment not yet provisioned), fail closed.
  const selectedSecret =
    upstreamOrigin === UPSTREAM_ORIGIN_GREEN
      ? "DAYTONA_PREVIEW_TOKEN_GREEN"
      : REQUIRED_SECRET;

  const candidate = env[selectedSecret];
  const token: string = typeof candidate === "string" ? candidate : "";
  if (!token) {
    throw new Error(`Missing required secret: ${selectedSecret}`);
  }

  // Build the default headers.
  const headers = new Headers();

  // Preserve the Authorization header (Bearer device token) for heartbeat.
  // For enrollment, there is no authorization header by design.
  const authorization = request.headers.get("authorization");
  if (authorization) {
    headers.set("authorization", authorization);
  }

  // Preserve the Content-Type header for JSON bodies.
  const contentType = request.headers.get("content-type");
  if (contentType) {
    headers.set("content-type", contentType);
  }

  // Device API endpoints use bearer credentials, not Cloudflare Access.
  // Do NOT forward Cloudflare Access session cookies or unrelated browser
  // credentials to the upstream.
  for (const [name, value] of request.headers.entries()) {
    const lower = name.toLowerCase();

    // Skip hop-by-hop, proxy-control, Daytona control, forwarded, and
    // client IP headers. Trusted values are set explicitly where needed.
    if (
      ["connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-auth"].includes(
        lower,
      ) ||
      STRIPPED_REQUEST_HEADERS.includes(lower) ||
      lower === "cookie"
    ) {
      continue;
    }

    // Preserve all other headers (including authorization, content-type,
    // content-length, etc.). Device API uses bearer credentials, not
    // Cloudflare Access session cookies.
    headers.set(name, value);
  }

  // Set the trusted timezone beacon and the preview token for the upstream
  // (fixed origin). This is a security-control header, not a credential.
  headers.set("X-Daytona-Preview-Token", token);
  headers.set("x-daytona-upstream", "pathveer-dev-device-api");

  // Build the upstream request.
  const upstreamRequest = new Request(
    url.toString(),
    {
      method: request.method,
      headers,
      body: request.body,
      // `duplex: "half"` is a standard Fetch API option. Cloudflare's type
      // definitions may not include it; use `as unknown` to preserve.
      duplex: request.body ? ("half" as unknown) : undefined,
      redirect: "manual",
    } as unknown as RequestInit,
  );

  return { request: upstreamRequest, token, url };
}

// ---------------------------------------------------------------------------
// Response preservation — drop hop-by-hop / proxy-control headers.
// ---------------------------------------------------------------------------

const STRIPPED_RESPONSE_HEADERS = [
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
] as const;

/**
 * Copy the upstream response, dropping hop-by-hop and proxy-control headers.
 */
export function buildUpstreamResponse(
  response: Response,
): Response {
  const headers = new Headers(response.headers);
  for (const h of STRIPPED_RESPONSE_HEADERS) {
    headers.delete(h);
  }
  for (const h of STRIPPED_UPSTREAM_RESPONSE_HEADERS) {
    headers.delete(h);
  }

  // Cookies set by the application must remain scoped to the device API
  // hostname (not the public hostname).
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// ---------------------------------------------------------------------------
// Main handler
// ---------------------------------------------------------------------------

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    // 1. Resolve endpoint.
    const endpoint = matchEndpoint(request);
    if (!endpoint) {
      // Unknown path, method, or path form: reject with 404/405.
      const url = new URL(request.url);
      const isMethodMismatch = ALLOWED_ENDPOINTS.some(
        (e) => e.method === request.method.toUpperCase(),
      );
      // If the method is one of the allowed methods but the path is wrong,
      // return 404. Otherwise, return 405.
      if (
        isMethodMismatch &&
        (url.pathname === "/api/v1/devices/enroll" ||
          url.pathname === "/api/v1/devices/heartbeat")
      ) {
        return new Response("Not found", { status: 404 });
      }
      return new Response("Method or route not allowed", {
        status: isMethodMismatch ? 404 : 405,
      });
    }

    const { method, path } = endpoint;
    const url = new URL(request.url);
    const relativePath = url.pathname.startsWith(DEVICE_API_BASE)
      ? url.pathname.slice(DEVICE_API_BASE.length)
      : "";

    // 2. Rate limiting — Cloudflare native Rate Limiting API.
    //    Two separate bindings, one per endpoint:
    //      - enroll:  120 req/min
    //      - heartbeat: 600 req/min
    //
    // Fail closed: if a required binding is missing, the deployment is a
    // blocker. The request is NOT passed to the upstream.
    // Use trusted Cloudflare request metadata, not client-supplied forwarded
    // headers, for rate-limit identity.
    const clientIp =
      request.headers.get("cf-connecting-ip")?.trim() ||
      (request as { cf?: { connectingIp?: string } }).cf?.connectingIp ||
      "unknown";
    const clientKey = `path:${path}:ip:${clientIp}`;

    try {
      const allowed =
        path === "/api/v1/devices/enroll"
          ? await enforceRatelimit(env, ENROLL_RATE_LIMIT_BINDING, clientKey)
          : await enforceRatelimit(env, HEARTBEAT_RATE_LIMIT_BINDING, clientKey);

      if (!allowed) {
        return new Response(
          JSON.stringify({ error: "Too Many Requests", retryAfter: 60 }),
          {
            status: 429,
            headers: {
              "content-type": "application/json",
              "retry-after": "60",
              "x-ratelimit-limit": String(DEFAULT_RATE_LIMITS[path === "/api/v1/devices/enroll" ? "enroll" : "heartbeat"].requestsPerMinute),
              "x-ratelimit-remaining": "0",
            },
          },
        );
      }
    } catch (e) {
      // Fail closed: missing/misconfigured rate-limit binding is a deployment
      // blocker. Reject the request rather than bypass rate limiting.
      return new Response(
        JSON.stringify({ error: "Rate limiting misconfigured" }),
        { status: 500 },
      );
    }

    // 3. Build upstream request.
    //    If the upstream secret is missing, fail closed.
    let upstreamResult: Awaited<ReturnType<typeof buildUpstreamRequest>>;
    try {
      upstreamResult = await buildUpstreamRequest(request, env);
    } catch (e) {
      // Fail closed: we cannot proxy without the secret.
      return new Response(
        JSON.stringify({ error: "Proxy misconfigured" }),
        { status: 500 },
      );
    }

    const { request: upstreamRequest, token } = upstreamResult;

    // 4. Fetch upstream.
    try {
      const upstreamResponse = await fetch(upstreamRequest);
      return buildUpstreamResponse(upstreamResponse);
    } catch (e) {
      // Upstream unreachable / proxy error. Fail closed but do NOT leak
      // infrastructure secrets (e.g. the URL, IP, or token).
      return new Response(
        JSON.stringify({ error: "Upstream unavailable" }),
        { status: 502 },
      );
    }
  },
};
