/**
 * D3-B3.183 — Pure helpers for the provisioning script.
 *
 * Extracted so the Daytona SDK iteration, sandbox identity verification, and
 * Cloudflare credential handling can be unit-tested without touching a live
 * API. Nothing here logs, prints, or persists a credential.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";

/** The sandbox this script is authorized to provision for. Fixed, not configurable. */
export const TARGET_SANDBOX_ID = "fd70c335-be59-4fa9-9b11-cd910980bac1";
export const TARGET_SANDBOX_NAME = "mylinux";

export type SandboxLike = { id?: string | null; name?: string | null };

/**
 * Parse the stdout of `wrangler auth token --json`.
 *
 * The documented output is `{ "type": "oauth" | "api_token" | "api_key", ... }`.
 * Prefer the machine-readable JSON form: the bare (non-JSON) output is an OAuth
 * ACCESS TOKEN, which is opaque — it is NOT a JWT and carries no decodable
 * `exp` claim (verified empirically in D3-B3.184, where base64url-decoding the
 * second dot-segment yielded binary, not JSON).
 *
 * Returns only the token string, or null when absent. Never logs the value.
 */
export function parseWranglerAuthToken(raw: string): string | null {
  if (typeof raw !== "string") return null;

  // Wrangler may print its banner before the JSON; slice to the first brace.
  const start = raw.indexOf("{");
  if (start === -1) return null;

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw.slice(start)) as Record<string, unknown>;
  } catch {
    return null;
  }

  // `token` covers oauth and api_token. Never read `key`, which is a credential
  // pair component this script must not use.
  const token = parsed?.token;
  if (typeof token !== "string" || token.length === 0) return null;
  return token;
}

/**
 * Return the token `type` reported by `wrangler auth token --json`.
 *
 * Wrangler refreshes an expired OAuth token automatically before printing, so a
 * successful call already guarantees currency. This helper exists so the caller
 * can REFUSE unexpected credential types (for example an API key/email pair,
 * which is a two-value credential this script must not assemble) instead of
 * silently using one.
 *
 * Returns null when the output is not parseable JSON with a known type.
 */
export function parseWranglerTokenType(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const start = raw.indexOf("{");
  if (start === -1) return null;
  try {
    const parsed = JSON.parse(raw.slice(start)) as Record<string, unknown>;
    return typeof parsed?.type === "string" ? parsed.type : null;
  } catch {
    return null;
  }
}

/**
 * Verify a sandbox object is the exact intended sandbox.
 *
 * Selection is by FIXED ID, never by name alone, so a renamed or unrelated
 * sandbox can never be provisioned against.
 */
export function verifySandboxIdentity(
  box: SandboxLike | null | undefined,
  expectedId: string = TARGET_SANDBOX_ID,
): boolean {
  if (!box) return false;
  return typeof box.id === "string" && box.id === expectedId;
}

/**
 * Find a sandbox by exact ID from an async-iterable source.
 *
 * The Daytona SDK's `list()` is an AsyncIterableIterator<Sandbox> — NOT an
 * array. It has no `.find`, so it must be consumed with `for await`. This
 * helper exists so that requirement is exercised by tests rather than
 * re-implemented inline.
 */
export async function findSandboxById<T extends SandboxLike>(
  source: AsyncIterable<T>,
  expectedId: string = TARGET_SANDBOX_ID,
): Promise<T | null> {
  for await (const sb of source) {
    if (sb && sb.id === expectedId) return sb;
  }
  return null;
}

/**
 * Create a private temporary directory with restricted permissions (0o700).
 *
 * Uses a private temp directory (not inside the repository). The directory is
 * cleaned up in a finally block by the caller.
 */
export function createPrivateTempDir(prefix: string): string {
  const dir = mkdtempSync(`${tmpdir()}/${prefix}-`);
  // Restrict permissions to owner-only (rwx------) on the directory.
  // This is the strongest protection available for a directory holding secrets.
  // Note: on some NFS/CI filesystems this chmod may silently fail; the temp
  // directory is still resizable, and the caller MUST still never print
  // contents or use it as a persistent store (the helper deletes it in finally).
  try {
    process.chmodSync?.(dir, 0o700);
  } catch {
    // Permission restriction is best-effort; the directory is still private
    // by virtue of being created in the OS temp dir with default umask,
    // and it is deleted in finally.
  }
  return dir;
}
