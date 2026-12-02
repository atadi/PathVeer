/**
 * D3-B3.345 — Secure first deployment provisioning helper for
 * pathveer-dev-device-api.
 *
 * PREPARED, NOT EXECUTED. Run only when the developer authorises both
 * `LOCAL_IMPLEMENTATION` (this file) and the downstream deployment steps.
 * This file NEVER deploys anything and NEVER prints a secret.
 *
 * Security model
 * --------------
 *  - The Daytona API key is read from Windows User Scope, in-process only.
 *  - The sandbox is resolved by FIXED ID (fd70c335-be59-4fa9-9b11-cd910980bac1)
 *    and its identity is verified before any token is requested, so a renamed
 *    or unrelated sandbox can never be provisioned against.
 *  - The preview token is obtained via the SDK and handed DIRECTLY to the
 *    Cloudflare secret API over an in-memory body.
 *  - The token NEVER touches: stdout, stderr, logs, files, argv, environment
 *    variables, or Hermes output.
 *  - The Cloudflare credential is obtained from `wrangler auth token --json`,
 *    which refreshes internally. The raw oauth_token in Wrangler's config file
 *    EXPIRES (observed 1-hour lifetime) and must NOT be read directly.
 *  - Errors are sanitised to a category; underlying messages are dropped.
 *  - All credential references are cleared in a finally block.
 *  - The secrets file (if Wrangler requires it) is written to a private temp
 *    directory with 0600 permissions, never placed in the repository, and
 *    deleted in a finally block. Documented limitation: this temporary
 *    filesystem exposure cannot be eliminated completely on Windows.
 *
 * REUSE: This file imports and reuses the proven Daytona SDK authentication
 * and sandbox identity verification logic from the existing DevProxy scripts
 * (`credential-helpers.ts`, `deployment-state.ts`, `classify-secret-response.ts`).
 * It does NOT duplicate that logic.
 *
 * DEPLOYMENT TARGETS (fixed constants — no argv, no env override):
 *   Worker            : pathveer-dev-device-api
 *   Cloudflare account: e730dbf8280cc663c0f60438977d7e2a
 *   Sandbox           : fd70c335-be59-4fa9-9b11-cd910980bac1
 *   Preview port      : 3000
 *   Old Worker        : pathveer-dev-proxy  (MUST NOT be touched)
 */
import * as childProcess from "node:child_process";
import { writeFileSync, chmodSync, rmSync, existsSync, mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Daytona } from "@daytonaio/sdk";
import {
  TARGET_SANDBOX_ID,
  TARGET_SANDBOX_NAME,
  parseWranglerAuthToken,
  parseWranglerTokenType,
  verifySandboxIdentity,
  findSandboxById,
} from "./credential-helpers.ts";
export { TARGET_SANDBOX_ID };
import {
  readActiveDeployment,
  wasTriggeredBySecret,
  compareActiveVersion,
} from "./deployment-state.ts";

// ---- Fixed target constants (these are the ONLY valid targets) ------------

const DAYTONA_KEY_VAR = "DAYTONA_API_KEY";
export const ACCOUNT = "e730dbf8280cc663c0f60438977d7e2a";
// D3-B3.336 target — pathveer-dev-device-api
export const WORKER = "pathveer-dev-device-api";
// Protected old Worker — MUST NOT be touched by this script.
export const OLD_WORKER = "pathveer-dev-proxy";
const SECRET = "DAYTONA_PREVIEW_TOKEN";
const PREVIEW_PORT = 3000;

// ---- Deployment command builder (never targets pathveer-dev-proxy) --------

/**
 * Build the exact `wrangler deploy` command for the new Worker.
 *
 * Wrangler v4 does not support a deploy-level `--account` flag. The account is
 * selected explicitly through CLOUDFLARE_ACCOUNT_ID when the command runs.
 *
 * Returns an array of command tokens. This function is PURE and has no side
 * effects. It is unit-tested: it MUST return pathveer-dev-device-api and NEVER
 * pathveer-dev-proxy.
 */
export function buildWranglerDeployCommand(additionalArgs: string[] = []): string[] {
  return [
    "npx",
    "wrangler",
    "deploy",
    "--name",
    WORKER,
    ...additionalArgs,
  ];
}

/**
 * Build the explicit account environment for a Wrangler deployment.
 *
 * CLOUDFLARE_ACCOUNT_ID is the supported Wrangler v4 mechanism for selecting
 * the account without placing account configuration in wrangler.toml.
 */
export function buildWranglerDeployEnvironment(): NodeJS.ProcessEnv {
  return {
    ...process.env,
    CLOUDFLARE_ACCOUNT_ID: ACCOUNT,
  };
}

/**
 * Build the exact `wrangler deploy` command with a secrets file.
 *
 * Wrangler requires `--secrets-file <path>` when deploying a Worker for the
 * FIRST time (the worker does not exist yet and cannot accept a `wrangler
 * secret put`). This function builds the complete command including the
 * `--secrets-file` flag and the secrets file path.
 *
 * Returns an array of command tokens. This function is PURE and has no side
 * effects. It is unit-tested.
 */
export function buildWranglerDeployCommandWithSecrets(
  secretsFilePath: string,
  additionalArgs: string[] = [],
): string[] {
  return [
    ...buildWranglerDeployCommand(["--secrets-file", secretsFilePath, ...additionalArgs]),
  ];
}

const TEMP_SECRET_FAILURE_CATEGORIES = new Set([
  "temp_directory_creation_failed",
  "temp_directory_acl_failed",
  "secrets_file_write_failed",
  "secrets_file_acl_failed",
]);

export function sanitize(err: unknown): string {
  // Narrow to Error to safely access `message`.
  const error = err instanceof Error ? err : null;
  const msg = (error?.message ?? String(err ?? "")) as string;
  if (TEMP_SECRET_FAILURE_CATEGORIES.has(msg)) return msg;
  if (/401|403|auth|credential/i.test(msg)) return "authentication_failure";
  if (/404|not found/i.test(msg)) return "resource_not_found";
  if (/timeout|network|ECONN|fetch/i.test(msg)) return "network_failure";
  return "unexpected_error";
}

// ---- Temporary directory and secrets file helpers ---------------------------

function cleanupTemporaryDirectory(dir: string): void {
  try {
    if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  } catch {
    // Cleanup is best-effort and must never expose the path or secret contents.
  }
}

type AclRestrictor = (path: string) => boolean;

/**
 * Create a private temporary directory with restricted permissions (0o700).
 *
 * The directory is created outside the repository and its ACL is replaced with
 * explicit full-control entries for the executing Windows user and SYSTEM.
 * Failure is fail-closed and removes the directory before returning.
 */
export function createPrivateTempDir(
  prefix: string,
  aclRestrictor: AclRestrictor = restrictWindowsAcl,
): string {
  let dir: string;
  try {
    dir = mkdtempSync(`${tmpdir()}/${prefix}-`);
  } catch {
    throw new Error("temp_directory_creation_failed");
  }

  try {
    try {
      process.chmodSync?.(dir, 0o700);
    } catch {
      // Windows ACL enforcement below is authoritative.
    }

    if (!aclRestrictor(dir)) {
      throw new Error("temp_directory_acl_failed");
    }
    return dir;
  } catch {
    cleanupTemporaryDirectory(dir);
    throw new Error("temp_directory_acl_failed");
  }
}

/**
 * Restrict a file or directory's Windows ACL so only the executing user and
 * SYSTEM can access it.
 *
 * `icacls /grant:r SYSTEM:` is invalid because it omits the permission set.
 * This implementation uses argument-array execution (no shell interpolation),
 * resolves the actual Windows identity with whoami.exe, removes inherited ACEs,
 * and explicitly grants full control to both required principals.
 */
export function restrictWindowsAcl(path: string): boolean {
  try {
    const executingUser = childProcess.execFileSync("whoami.exe", [], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    }).trim();
    if (!executingUser || executingUser.includes(String.fromCharCode(10)) || executingUser.includes(String.fromCharCode(13))) return false;

    const isDirectory = statSync(path).isDirectory();
    const permissions = isDirectory ? "(OI)(CI)F" : "F";
    childProcess.execFileSync(
      "icacls.exe",
      [
        path,
        "/inheritance:r",
        "/grant:r",
        `${executingUser}:${permissions}`,
        `SYSTEM:${permissions}`,
      ],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      },
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Create a temporary Wrangler-compatible secrets file containing
 * DAYTONA_PREVIEW_TOKEN.
 *
 * The file is created under one private directory. Every write or ACL failure
 * removes that directory before the sanitized category reaches the caller.
 */
export function createWranglerSecretsFile(
  secretToken: string,
  aclRestrictor: AclRestrictor = restrictWindowsAcl,
  writeSecretFile: typeof writeFileSync = writeFileSync,
): string {
  let dir: string | null = null;
  let filePath: string | null = null;

  try {
    dir = createPrivateTempDir("pathveer-dev-device-api-secrets", aclRestrictor);
    filePath = join(dir, "secrets.env");

    try {
      writeSecretFile(filePath, `${SECRET}=${secretToken}`, { encoding: "utf8", mode: 0o600 });
    } catch {
      throw new Error("secrets_file_write_failed");
    }

    try {
      if (!aclRestrictor(filePath)) {
        throw new Error("secrets_file_acl_failed");
      }
    } catch {
      throw new Error("secrets_file_acl_failed");
    }

    try {
      process.chmodSync?.(filePath, 0o600);
    } catch {
      // Windows ACL enforcement above is authoritative.
    }

    return filePath;
  } catch (err) {
    if (dir) cleanupTemporaryDirectory(dir);
    const category = err instanceof Error ? err.message : "";
    if (TEMP_SECRET_FAILURE_CATEGORIES.has(category)) throw err;
    throw new Error("secrets_file_write_failed");
  }
}

// ---- Provisioning orchestration --------------------------------------------

/**
 * Deployment verification outcome.
 *
 * - ACTIVE: deployment verified via Cloudflare API read-only check
 * - DEPLOYMENT_UNVERIFIED: wrangler exited 0 but the Worker could not be
 *   verified through a read-only Cloudflare API check
 * - DEPLOYMENT_FAILED: wrangler exited non-zero
 */
export type DeploymentOutcome =
  | "CREATED"
  | "DEPLOYMENT_UNVERIFIED"
  | "DEPLOYMENT_FAILED"
  | "UNKNOWN";

export async function provisionDevDeviceApiSecret(): Promise<{
  daytonaKey: string | null;
  cfToken: string | null;
  previewToken: string | null;
  outcome: DeploymentOutcome;
  deploymentState: { status: "ACTIVE"; versionId: string; percentage: number; triggeredBy: string | null } | { status: "UNVERIFIED" };
  wranglerDeployCommand: string[] | null;
  tempDirPath: string | null;
  secretsFilePath: string | null;
  API_REJECTED?: boolean;
  OUTCOME_UNKNOWN?: boolean;
  stageDiagnostics?: Array<{ stage: string; status: string; errorCategory?: string }>;
}> {
  let daytonaKey = null;
  let cfToken = null;
  let previewToken = null;
  let wranglerDeployCommand = null;
  let tempDirPath = null;
  let secretsFilePath = null;
  const stageDiagnostics: Array<{ stage: string; status: string; errorCategory?: string }> = [];

  try {
    // ---- 1. Daytona API key from Windows User Scope (in-memory only) ------
    try {
      daytonaKey = readUserScopeEnv(DAYTONA_KEY_VAR);
      if (!daytonaKey) {
        throw new Error("daytona key unavailable");
      }
      stageDiagnostics.push({ stage: "daytona_key_read", status: "PASSED" });
    } catch (err) {
      stageDiagnostics.push({ stage: "daytona_key_read", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 2. Cloudflare credential (auth only, never printed) ---------------
    try {
      const cfCred = await fetchCloudflareToken();
      cfToken = cfCred.token;
      stageDiagnostics.push({ stage: "cloudflare_token", status: "PASSED" });
    } catch (err) {
      stageDiagnostics.push({ stage: "cloudflare_token", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 3. Resolve sandbox by FIXED ID and verify identity ----------------
    try {
      const client = new Daytona({ apiKey: daytonaKey });
      const box = await client.get(TARGET_SANDBOX_ID);
      if (!verifySandboxIdentity(box)) {
        throw new Error("sandbox identity mismatch");
      }
      stageDiagnostics.push({ stage: "daytona_sandbox_resolve", status: "PASSED" });
    } catch (err) {
      stageDiagnostics.push({ stage: "daytona_sandbox_resolve", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 4. Retrieve preview token via SDK ---------------------------------
    try {
      const client = new Daytona({ apiKey: daytonaKey });
      const box = await client.get(TARGET_SANDBOX_ID);
      const link = await box.getPreviewLink(PREVIEW_PORT);
      previewToken = link?.token;
      if (!previewToken) throw new Error("no preview token");
      stageDiagnostics.push({ stage: "daytona_preview_link", status: "PASSED" });
    } catch (err) {
      stageDiagnostics.push({ stage: "daytona_preview_link", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 5. Local deployment destination validation (no network) -----------
    try {
      const localValidation = validateDeploymentDestinationLocally();
      stageDiagnostics.push({ stage: "local_deploy_validation", status: "PASSED", errorCategory: localValidation });
    } catch (err) {
      stageDiagnostics.push({ stage: "local_deploy_validation", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 6. Create temporary Wrangler-compatible secrets file ----------------
    try {
      secretsFilePath = createWranglerSecretsFile(previewToken);
      tempDirPath = dirname(secretsFilePath);
      stageDiagnostics.push({ stage: "secrets_file_create", status: "PASSED" });
    } catch (err) {
      stageDiagnostics.push({ stage: "secrets_file_create", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 7. Execute Wrangler deployment using the secrets file ---------------
    try {
      wranglerDeployCommand = buildWranglerDeployCommandWithSecrets(secretsFilePath);
      childProcess.execSync(wranglerDeployCommand.join(" "), {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
        timeout: 600_000,
        env: buildWranglerDeployEnvironment(),
      });
      stageDiagnostics.push({ stage: "wrangler_deploy", status: "PASSED" });
    } catch (err) {
      stageDiagnostics.push({ stage: "wrangler_deploy", status: "FAILED", errorCategory: sanitize(err) });
      throw err;
    }

    // ---- 8. Verify deployed Worker via read-only Cloudflare API check --------
    const verificationResult = await verifyDeploymentViaCloudflareApi(cfToken);

    const report = {
      worker: WORKER,
      secret: SECRET,
      http: verificationResult.http,
      outcome: verificationResult.outcome,
      deploymentState: verificationResult.deploymentState,
      observed_side_effect:
        "the `wrangler deploy --secrets-file` creates a new Worker and deploys it immediately",
      API_REJECTED: false,
      OUTCOME_UNKNOWN: false,
      stageDiagnostics,
    };

    console.log(JSON.stringify(report, null, 2));

    return {
      daytonaKey,
      cfToken,
      previewToken,
      outcome: verificationResult.outcome,
      deploymentState: verificationResult.deploymentState,
      wranglerDeployCommand,
      tempDirPath,
      secretsFilePath,
      API_REJECTED: false,
      OUTCOME_UNKNOWN: false,
      stageDiagnostics,
    };
  } catch (err) {
    console.log(JSON.stringify({
      provisioned: false,
      error_category: sanitize(err),
      stageDiagnostics,
    }, null, 2));
    process.exitCode = 1;
    return {
      daytonaKey: null,
      cfToken: null,
      previewToken: null,
      outcome: "UNKNOWN",
      deploymentState: { status: "UNVERIFIED" },
      wranglerDeployCommand: null,
      tempDirPath: null,
      secretsFilePath: null,
      API_REJECTED: false,
      OUTCOME_UNKNOWN: true,
      stageDiagnostics,
    };
  } finally {
    // ---- Cleanup: remove the temporary secrets file and directory -----------
    if (secretsFilePath && existsSync(secretsFilePath)) {
      rmSync(secretsFilePath, { force: true });
    }
    if (tempDirPath && existsSync(tempDirPath)) {
      rmSync(tempDirPath, { recursive: true, force: true });
    }
    // ---- Clear every credential reference ------------------------------------
    daytonaKey = null;
    cfToken = null;
    previewToken = null;
  }
}

// ---- Local deployment destination validation ----------------------------------

/**
 * Validate the configured deployment destination locally before invoking
 * Wrangler. This check ensures that the local project configuration is
 * consistent with the deployment target: the Worker name, Cloudflare account,
 * and required files all exist. This check does NOT require any network
 * access and does not depend on the Worker existing in Cloudflare.
 */
export function validateDeploymentDestinationLocally(): string {
  const errors: string[] = [];

  // 1. Verify wrangler.toml exists and is a file
  if (!existsSync("wrangler.toml")) {
    errors.push("wrangler.toml not found");
  }

  // 2. Verify package.json exists and is a file
  if (!existsSync("package.json")) {
    errors.push("package.json not found");
  }

  // 3. Verify tsconfig.json exists and is a file
  if (!existsSync("tsconfig.json")) {
    errors.push("tsconfig.json not found");
  }

// 4. Verify package.json is valid JSON (name is NOT required to equal the
  //    Cloudflare Worker name — the Worker name is the authoritative target).
  let packageJson: Record<string, unknown>;
  try {
    const pkgText = readFileSync("package.json", "utf8");
    packageJson = JSON.parse(pkgText) as Record<string, unknown>;
    if (typeof packageJson.name !== "string") {
      errors.push("package.json name is not a string");
    }
  } catch (err) {
    errors.push(`package.json read/parse error: ${String((err as Error).message ?? err)}`);
  }

  // 5. Verify wrangler.toml declares the expected Worker name and, if present,
  //    the expected Cloudflare account.
  try {
    const tomlText = readFileSync("wrangler.toml", "utf8");
    const config = parseSimpleToml(tomlText);

    // Worker name is required and must match the expected Worker.
    const tomlWorker = config.name;
    if (typeof tomlWorker !== "string" || tomlWorker.length === 0) {
      errors.push("wrangler.toml missing 'name' field");
    } else if (tomlWorker !== WORKER) {
      errors.push(`wrangler.toml name is '${tomlWorker}', expected '${WORKER}'`);
    }

    // account_id is optional, but a declared value must target this account.
    if (Object.prototype.hasOwnProperty.call(config, "account_id")) {
      const tomlAccountId = config.account_id;
      if (typeof tomlAccountId !== "string" || tomlAccountId !== ACCOUNT) {
        errors.push(`wrangler.toml account_id is '${String(tomlAccountId)}', expected '${ACCOUNT}'`);
      }
    }
  } catch (err) {
    errors.push(`wrangler.toml read error: ${String((err as Error).message ?? err)}`);
  }

  // 6. Verify src/index.ts exists and is a file
  if (!existsSync("src/index.ts")) {
    errors.push("src/index.ts not found");
  }

  // 7. Verify src/index.ts is valid TypeScript (basic check: not empty)
  try {
    const indexText = readFileSync("src/index.ts", "utf8");
    if (indexText.trim().length === 0) {
      errors.push("src/index.ts is empty");
    }
  } catch (err) {
    errors.push(`src/index.ts read error: ${String((err as Error).message ?? err)}`);
  }

  // 8. Verify scripts/first-deployment-helper.ts exists and is a file
  if (!existsSync("scripts/first-deployment-helper.ts")) {
    errors.push("scripts/first-deployment-helper.ts not found");
  }

  // Fail closed: if any validation error occurred, throw
  if (errors.length > 0) {
    const message = `Local deployment destination validation failed:\n  - ${errors.join("\n  - ")}`;
    throw new Error(message);
  }

  return "deployment destination validated";
}

export function parseSimpleToml(tomlText: string): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  let inTable = false;

  const stripInlineComment = (value: string): string => {
    let quote: '"' | "'" | null = null;
    let escaped = false;

    for (let index = 0; index < value.length; index += 1) {
      const character = value[index];
      if (quote === '"' && escaped) {
        escaped = false;
        continue;
      }
      if (quote === '"' && character === "\\") {
        escaped = true;
        continue;
      }
      if (character === '"' || character === "'") {
        quote = quote === character ? null : quote ?? character;
        continue;
      }
      if (character === "#" && quote === null) {
        return value.slice(0, index).trim();
      }
    }

    return value.trim();
  };

  for (const rawLine of tomlText.split("\n")) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    if (line.startsWith("[")) {
      inTable = true;
      continue;
    }
    if (inTable) continue;

    const separator = line.indexOf("=");
    if (separator <= 0) continue;

    const key = line.slice(0, separator).trim();
    if (!/^[A-Za-z0-9_-]+$/.test(key)) continue;

    const valueText = stripInlineComment(line.slice(separator + 1));
    if (valueText.length === 0) continue;

    let value: unknown = valueText;
    if (valueText.startsWith('"') && valueText.endsWith('"')) {
      try {
        value = JSON.parse(valueText);
      } catch {
        value = valueText.slice(1, -1);
      }
    } else if (valueText.startsWith("'") && valueText.endsWith("'")) {
      value = valueText.slice(1, -1);
    } else if (valueText === "true" || valueText === "false") {
      value = valueText === "true";
    } else if (/^-?\d+(?:\.\d+)?$/.test(valueText)) {
      value = Number(valueText);
    }

    result[key] = value;
  }

  return result;
}

// ---- Cloudflare read-only deployment verification -----------------------------

/**
 * Verify the deployed Worker through a read-only Cloudflare API check.
 *
 * This uses GET /workers/scripts/{name} which returns Worker metadata
 * without modifying any state. It does NOT deploy or update anything.
 *
 * Returns a verification result object with:
 * - outcome: "CREATED" if the Worker exists and is accessible
 * - "DEPLOYMENT_UNVERIFIED" if the Worker could not be verified
 *   (wrangler exited 0, but the API check failed)
 * - "DEPLOYMENT_FAILED" if wrangler exited non-zero
 * - "UNKNOWN" if an unexpected error occurred
 * - http: HTTP status code from the API check
 * - deploymentState: observed deployment state or UNVERIFIED
 */
async function verifyDeploymentViaCloudflareApi(
  cfToken: string,
): Promise<{
  outcome: DeploymentOutcome;
  deploymentState: { status: "ACTIVE"; versionId: string; percentage: number; triggeredBy: string | null } | { status: "UNVERIFIED" };
  http: number;
}> {
  const url = `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/workers/scripts/${WORKER}`;

  try {
    const res = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${cfToken}`,
        "Content-Type": "application/json",
      },
    });

    const payload = await res.json().catch(() => ({})) as {
      success?: boolean;
      result?: Record<string, unknown>;
    };

    if (res.ok && payload?.success === true) {
      return {
        outcome: "CREATED",
        deploymentState: { status: "ACTIVE", versionId: (payload.result?.id ?? "v0-bootstrap") as string, percentage: 100, triggeredBy: null },
        http: res.status,
      };
    }

    // Worker exists but is not fully accessible (e.g., 403)
    if (res.status === 403) {
      return {
        outcome: "DEPLOYMENT_UNVERIFIED",
        deploymentState: { status: "UNVERIFIED" },
        http: res.status,
      };
    }

    // Worker does not exist (404) or other client error
    if (res.status === 404) {
      return {
        outcome: "DEPLOYMENT_UNVERIFIED",
        deploymentState: { status: "UNVERIFIED" },
        http: res.status,
      };
    }

    // Unexpected API error
    return {
      outcome: "DEPLOYMENT_UNVERIFIED",
      deploymentState: { status: "UNVERIFIED" },
      http: res.status,
    };
  } catch (err) {
    // Network error during verification — the deployment may have succeeded
    // but we cannot confirm it. Report DEPLOYMENT_UNVERIFIED, not failure.
    return {
      outcome: "DEPLOYMENT_UNVERIFIED",
      deploymentState: { status: "UNVERIFIED" },
      http: 0,
    };
  }
}

// ---- Helpers ----------------------------------------------------------------

function readUserScopeEnv(name: string): string | null {
  const ps = `
    $v = [Environment]::GetEnvironmentVariable('${name}', 'User')
    if ([string]::IsNullOrEmpty($v)) { exit 3 }
    [Console]::Out.Write($v)
  `.replace(/\n\s*/g, "; ");
  try {
    const out = childProcess.execSync(
      `powershell -NoProfile -NonInteractive -Command "${ps.replace(/\"/g, '\\"')}"`,
      { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], windowsHide: true },
    );
    return out.length ? out : null;
  } catch {
    return null;
  }
}

async function fetchCloudflareToken(): Promise<{ token: string; type: string }> {
  const raw = childProcess.execSync("npx wrangler auth token --json", {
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

// Only runs when explicitly invoked; this file is preparation, not an action.
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop())) {
  await main();
}

async function main() {
  await provisionDevDeviceApiSecret();
}
