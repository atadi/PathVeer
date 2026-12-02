/**
 * D3-B3.181 — Fail-closed outcome classification, extracted so it can be
 * unit-tested directly. The provisioning script imports this module, so these
 * tests exercise the REAL production logic rather than a copy of it.
 *
 * No network. No token. Pure function.
 */
export type Outcome = "CREATED" | "REJECTED" | "UNKNOWN";

/** Classify a Cloudflare Secrets API response. */
export function classifySecretResponse(
  res: { status: number },
  body: unknown,
): Outcome {
  let parsed: unknown = body;

  // A caller may hand us raw text; parse it exactly as res.json() would.
  if (typeof body === "string") {
    try {
      parsed = JSON.parse(body);
    } catch {
      return "UNKNOWN";
    }
  }

  // Require a plain object envelope (not null, not an array).
  const env =
    parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  if (!env) return "UNKNOWN";

  // `success` must be a real boolean — truthy strings are not accepted.
  if (typeof env.success !== "boolean") return "UNKNOWN";

  if (env.success === false) return "REJECTED";

  // success === true: require 2xx corroboration before confirming creation.
  return res.status >= 200 && res.status < 300 ? "CREATED" : "UNKNOWN";
}
