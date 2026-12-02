/**
 * PathVeer Dev Proxy — Cloudflare Worker
 * --------------------------------------
 * DEVELOPMENT ONLY. Fronts the Daytona PRIVATE preview for dev.pathveer.com
 * behind Cloudflare Access.
 *
 *   Browser -> Cloudflare Access -> this Worker -> Daytona private preview -> app
 *
 * SECURITY MODEL
 * --------------
 * 1. The Daytona preview token is read ONLY from the `DAYTONA_PREVIEW_TOKEN`
 *    Worker secret. It is never hardcoded, never logged, and never sent to the
 *    client. No real value is present in this repository.
 * 2. The upstream origin is ALLOWLISTED and fixed. A user-controlled Host or
 *    query parameter can never redirect this proxy at an arbitrary host
 *    (no open-proxy / SSRF behaviour).
 * 3. Any client-supplied `X-Daytona-Preview-Token` is STRIPPED before the
 *    trusted value is set, so a caller cannot smuggle their own token or
 *    observe ours.
 * 4. `X-Forwarded-Host` / `X-Daytona-Trust-Forwarded-Host` supplied by the
 *    client are stripped and re-set from the allowlisted public hostname, so
 *    the application always sees the correct origin (required by Better Auth).
 * 5. Cloudflare Access is expected to be attached AT THE WORKER LEVEL so that
 *    every route (custom domain, workers.dev, version + preview URLs) is
 *    covered. `workers_dev` is disabled in wrangler.toml.
 * 6. Daytona's browser warning page is suppressed with the OFFICIAL
 *    `X-Daytona-Skip-Preview-Warning` proxy-control header, set only by this
 *    Worker. A client cannot choose the value: the header is stripped from the
 *    inbound request before the trusted value is set.
 *
 * NOTE ON ACCESS IDENTITY HEADERS
 * -------------------------------
 * This Worker does NOT trust `CF-Access-Authenticated-User-Email` or any other
 * Access identity header as an authentication decision. Enforcement is
 * delegated entirely to Cloudflare Access, which runs BEFORE this Worker. The
 * Worker therefore never authorises anything itself — it only proxies. See
 * README.md for why header provenance must be verified separately.
 */

export interface Env {
  /** Daytona preview token. Provisioned via `wrangler secret put`. */
  readonly DAYTONA_PREVIEW_TOKEN: string;
  readonly DAYTONA_PREVIEW_TOKEN_GREEN?: string;
}

/**
 * The ONLY permitted upstream. Derived from the sandbox id + Daytona preview
 * domain. Fixed by configuration — never taken from the request.
 */
const UPSTREAM_ORIGIN_BLUE =
  "https://3000-fd70c335-be59-4fa9-9b11-cd910980bac1.daytonaproxy01.eu";
const UPSTREAM_ORIGIN_GREEN =
  "https://3000-3cf2432b-d54c-4bec-985a-8fa3074459a7.daytonaproxy01.eu";

const ALLOWED_UPSTREAM_ORIGINS = new Set([
  UPSTREAM_ORIGIN_BLUE,
  UPSTREAM_ORIGIN_GREEN,
]);

export function resolveUpstreamOrigin(env: Env): string {
  const configured = (env as { UPSTREAM_ORIGIN?: unknown }).UPSTREAM_ORIGIN;
  if (configured === undefined || configured === null || configured === "") {
    return UPSTREAM_ORIGIN_BLUE;
  }
  if (typeof configured !== "string" || !ALLOWED_UPSTREAM_ORIGINS.has(configured)) {
    throw new Error("UPSTREAM_ORIGIN is not an approved Daytona preview origin");
  }
  return configured;
}

/** The single public hostname this Worker serves. */
const PUBLIC_HOSTNAME = "dev.pathveer.com";

/** Hostnames we refuse to serve (defence in depth). */
const FORBIDDEN_HOSTS = new Set(["localhost", "127.0.0.1", "0.0.0.0", "[::1]"]);

/**
 * Headers that must never be forwarded from the client.
 *
 * All are Daytona preview-control headers or hop-by-hop headers. Each is either
 * stripped and replaced with a trusted value, or dropped entirely.
 */
const STRIPPED_REQUEST_HEADERS = [
  "x-daytona-preview-token",
  "x-daytona-trust-forwarded-host",
  // Official Daytona proxy-control header. A client MUST NOT be able to choose
  // whether Daytona's browser warning page is suppressed — the Worker decides.
  "x-daytona-skip-preview-warning",
  "x-forwarded-host",
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-real-ip",
  "cf-connecting-ip",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "host",
];

/**
 * Hop-by-hop response headers that must not be relayed verbatim.
 */
const STRIPPED_RESPONSE_HEADERS = [
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
];

/**
 * Daytona control headers that must never be relayed to the browser.
 *
 * These reveal the upstream architecture (and, for the token header, would be a
 * direct credential disclosure). They are consumed by the Worker, never passed
 * on. Note that `X-Daytona-Trust-Forwarded-Host` is documented as never being
 * forwarded to the sandbox in the first place; it is listed here as defence in
 * depth in case that behavior changes.
 */
const STRIPPED_UPSTREAM_RESPONSE_HEADERS = [
  "x-daytona-preview-token",
  "x-daytona-trust-forwarded-host",
  "x-daytona-skip-preview-warning",
];

export type ProxyDecision =
  | { readonly ok: true; readonly upstream: URL }
  | { readonly ok: false; readonly status: number; readonly reason: string };

/**
 * Validate the inbound request and resolve the fixed upstream URL.
 *
 * Rejects unknown hostnames so the Worker cannot be used as an open proxy.
 * The upstream is ALWAYS the allowlisted Daytona origin; only the path and
 * query string are carried across.
 */
export function resolveUpstream(
  incomingUrl: URL,
  upstreamOrigin: string = UPSTREAM_ORIGIN_BLUE,
): ProxyDecision {
  const host = incomingUrl.hostname.toLowerCase();

  if (FORBIDDEN_HOSTS.has(host)) {
    return { ok: false, status: 403, reason: "forbidden host" };
  }

  // Only serve our configured public hostname (or its workers.dev equivalent
  // when Access is attached at Worker level and still protecting it).
  if (host !== PUBLIC_HOSTNAME && !host.endsWith(".workers.dev")) {
    return { ok: false, status: 421, reason: "unknown host" };
  }

  if (!ALLOWED_UPSTREAM_ORIGINS.has(upstreamOrigin)) {
    return { ok: false, status: 500, reason: "invalid upstream origin" };
  }

  const upstream = new URL(upstreamOrigin);
  upstream.pathname = incomingUrl.pathname;
  upstream.search = incomingUrl.search;
  return { ok: true, upstream };
}

/**
 * Build the outbound request headers.
 *
 * Strips everything sensitive, then sets ONLY trusted values:
 *  - the Daytona preview token (from the Worker secret),
 *  - X-Forwarded-Host pinned to the public hostname,
 *  - the Daytona trust flag so the app sees exactly one host.
 */
export function buildUpstreamHeaders(
  incoming: Headers,
  token: string,
  incomingUrl: URL,
  upstreamOrigin: string = UPSTREAM_ORIGIN_BLUE,
): Headers {
  const headers = new Headers();

  for (const [name, value] of incoming) {
    if (!STRIPPED_REQUEST_HEADERS.includes(name.toLowerCase())) {
      headers.set(name, value);
    }
  }

  // Trusted values, always authoritative.
  headers.set("X-Daytona-Preview-Token", token);
  headers.set("X-Forwarded-Host", PUBLIC_HOSTNAME);
  headers.set("X-Forwarded-Proto", "https");
  headers.set("X-Daytona-Trust-Forwarded-Host", "true");
  headers.set("Host", new URL(upstreamOrigin).hostname);

  // Suppress Daytona's browser warning page using the OFFICIAL proxy-control
  // header (daytona.io/docs/en/custom-preview-proxy). The interstitial is shown
  // to browser User-Agents and redirects visitors off dev.pathveer.com to a
  // Daytona-owned host, so it is not acceptable behind a custom domain.
  //
  // This is the documented mechanism, unlike rewriting the browser's
  // User-Agent, which would misrepresent the client to the upstream.
  // The client-supplied value is stripped above, so only this value is sent.
  headers.set("X-Daytona-Skip-Preview-Warning", "true");

  // Preserve the cookie header exactly as sent by the browser so Better Auth
  // session cookies survive the proxy untouched.
  const cookie = incoming.get("cookie");
  if (cookie) headers.set("cookie", cookie);

  // Hint the original host for logging without trusting it for routing.
  headers.set("X-Proxy-Original-Host", incomingUrl.hostname);

  return headers;
}

/** Copy the response, dropping hop-by-hop and upstream-control headers. */
export function buildUpstreamResponse(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const h of STRIPPED_RESPONSE_HEADERS) headers.delete(h);
  for (const h of STRIPPED_UPSTREAM_RESPONSE_HEADERS) headers.delete(h);

  // Cookies set by the application must remain scoped to the public host.
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** WebSocket upgrade requires a 101 response to be passed through intact. */
function isWebSocketUpgrade(request: Request): boolean {
  return (
    request.headers.get("upgrade")?.toLowerCase() === "websocket" ||
    (request.headers.get("connection") ?? "").toLowerCase().includes("upgrade")
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    let incomingUrl: URL;
    try {
      incomingUrl = new URL(request.url);
    } catch {
      return new Response("Bad request", { status: 400 });
    }

    let upstreamOrigin: string;
    try {
      upstreamOrigin = resolveUpstreamOrigin(env);
    } catch {
      return new Response("Proxy misconfigured", { status: 500 });
    }

    const decision = resolveUpstream(incomingUrl, upstreamOrigin);
    if (!decision.ok) {
      return new Response(decision.reason, { status: decision.status });
    }

    const previewToken =
      upstreamOrigin === UPSTREAM_ORIGIN_GREEN
        ? env.DAYTONA_PREVIEW_TOKEN_GREEN
        : env.DAYTONA_PREVIEW_TOKEN;

    if (typeof previewToken !== "string" || !previewToken) {
      // Fail closed: never proxy without the secret configured.
      return new Response("Proxy misconfigured", { status: 500 });
    }

    const headers = buildUpstreamHeaders(
      request.headers,
      previewToken,
      incomingUrl,
      upstreamOrigin,
    );

    // WebSockets: forward the Upgrade/Connection headers explicitly (they were
    // stripped above) and let the runtime negotiate the 101.
    if (isWebSocketUpgrade(request)) {
      headers.set("Upgrade", "websocket");
      headers.set("Connection", "Upgrade");
    }

    const upstreamRequest = new Request(decision.upstream.toString(), {
      method: request.method,
      headers,
      body: request.body,
      redirect: "manual", // relay 3xx to the client, do not follow
    });

    try {
      const upstreamResponse = await fetch(upstreamRequest);
      return buildUpstreamResponse(upstreamResponse);
    } catch {
      return new Response("Upstream unavailable", { status: 502 });
    }
  },
};
