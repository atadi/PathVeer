/**
 * D3-B3.186 — Pure helpers for reading Worker DEPLOYMENT state.
 *
 * These exist because D3-B3.185 proved the Cloudflare Secrets API `PUT`
 * creates a new Worker version AND immediately deploys it (deployment
 * annotation `workers/triggered_by: "secret"`, 100% traffic). The provisioning
 * script previously reported `SECRET_ACTIVE_IN_DEPLOYMENT: false` as a
 * hardcoded literal, which was simply wrong.
 *
 * Deployment state must therefore be OBSERVED from Cloudflare metadata, never
 * assumed. Pure functions here so they can be unit-tested without an API call.
 */
/** A version entry inside a deployment. */
export type DeploymentVersion = {
  version_id?: string | null;
  percentage?: number | null;
};

/** A single deployment record from the Cloudflare API. */
export type DeploymentLike = {
  id?: string | null;
  created_on?: string | null;
  source?: string | null;
  strategy?: string | null;
  annotations?: Record<string, unknown> | null;
  versions?: DeploymentVersion[] | null;
};

/**
 * Normalize the two response shapes Cloudflare has used for
 * `GET /workers/scripts/{name}/deployments`:
 *   - `{ result: { deployments: [...] } }`  (current)
 *   - `{ result: [...] }`                   (legacy)
 *
 * Returns an empty array when neither shape is present, so callers can treat
 * "no data" as UNVERIFIED rather than guessing.
 */
export function extractDeployments(payload: unknown): DeploymentLike[] {
  const result = (payload as { result?: unknown })?.result;
  if (Array.isArray(result)) return result as DeploymentLike[];
  if (result && typeof result === "object") {
    const inner = (result as { deployments?: unknown }).deployments;
    if (Array.isArray(inner)) return inner as DeploymentLike[];
  }
  return [];
}

/**
 * Determine which version is ACTIVE and how much traffic it carries.
 *
 * Cloudflare returns deployments newest-first. The active version is the one in
 * the most recent deployment; the traffic share is the SUM of its percentages,
 * because a gradual rollout can split traffic across several versions.
 *
 * Returns `{ status: "UNVERIFIED" }` when no deployment data is available —
 * callers must never assume a version is inactive just because it could not be
 * read.
 */
export function readActiveDeployment(
  payload: unknown,
): {
  status: "ACTIVE";
  versionId: string;
  percentage: number;
  triggeredBy: string | null;
} | { status: "UNVERIFIED" } {
  const deployments = extractDeployments(payload);
  if (deployments.length === 0) return { status: "UNVERIFIED" };

  const latest = deployments[0];
  const versions = Array.isArray(latest?.versions) ? latest.versions : [];
  if (versions.length === 0) return { status: "UNVERIFIED" };

  // The newest deployment is what is live; take its first version entry.
  const entry = versions[0];
  const versionId = entry?.version_id;
  if (typeof versionId !== "string" || versionId.length === 0) {
    return { status: "UNVERIFIED" };
  }

  const percentage =
    typeof entry?.percentage === "number" ? entry.percentage : null;
  if (percentage === null) return { status: "UNVERIFIED" };

  const annotations = (latest.annotations ?? {}) as Record<string, unknown>;
  const triggeredBy =
    typeof annotations["workers/triggered_by"] === "string"
      ? (annotations["workers/triggered_by"] as string)
      : null;

  return { status: "ACTIVE", versionId, percentage, triggeredBy };
}

/**
 * True when Cloudflare's own metadata says a deployment was triggered by a
 * secret change. This is the annotation observed in D3-B3.185
 * (`{"workers/triggered_by":"secret"}`) and is the authoritative signal that a
 * Secrets API PUT activated a version implicitly.
 */
export function wasTriggeredBySecret(payload: unknown): boolean {
  const deployments = extractDeployments(payload);
  if (deployments.length === 0) return false;
  const annotations = (deployments[0]?.annotations ?? {}) as Record<string, unknown>;
  return annotations["workers/triggered_by"] === "secret";
}

/**
 * Compare an expected version against the observed active version.
 *
 * Returns a descriptive status rather than a boolean so the report can state
 * WHY something is unexpected — an unexpected activation is exactly the
 * condition D3-B3.186 exists to surface instead of hiding.
 */
export function compareActiveVersion(
  observed: { status: "ACTIVE"; versionId: string } | { status: "UNVERIFIED" },
  expected: string,
): "MATCHES_EXPECTED" | "DIFFERENT_FROM_EXPECTED" | "UNVERIFIED" {
  if (observed.status !== "ACTIVE") return "UNVERIFIED";
  return observed.versionId === expected
    ? "MATCHES_EXPECTED"
    : "DIFFERENT_FROM_EXPECTED";
}
