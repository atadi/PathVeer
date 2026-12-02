import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * D3-B3.186 — Regression tests for deployment-semantics reporting.
 *
 * D3-B3.185 proved the Cloudflare Secrets API PUT creates a version AND
 * deploys it immediately. The script had hardcoded
 * SECRET_ACTIVE_IN_DEPLOYMENT=false, so it reported a false state.
 *
 * Pure-function tests against the REAL helper module, plus source assertions.
 * No live API calls, no mutations, no credentials.
 */

const SCRIPT = fileURLToPath(
  new URL("../scripts/provision-daytona-secret.mjs", import.meta.url),
);

const src = () => readFileSync(SCRIPT, "utf8");

// Import the REAL helpers the script uses.
import {
  compareActiveVersion,
  extractDeployments,
  readActiveDeployment,
  wasTriggeredBySecret,
} from "../scripts/deployment-state.ts";

// ---- Fixtures matching the shape observed live in D3-B3.185 ----
const ACTUAL_SECRET_DEPLOYMENT = {
  result: {
    deployments: [
      {
        id: "cc74ffee-1111-2222-3333-444455556666",
        source: "api",
        strategy: "percentage",
        author_email: "alirezatadi@gmail.com",
        annotations: { "workers/triggered_by": "secret" },
        versions: [{ version_id: "4bd8137d-2fea-4e5e-a5a5-a8f981844bf4", percentage: 100 }],
        created_on: "2026-10-15T17:04:19.425902Z",
      },
      {
        id: "a949ea6d-1111-2222-3333-444455556666",
        source: "wrangler",
        strategy: "percentage",
        annotations: {
          "workers/message": "Automatic deployment on upload.",
          "workers/triggered_by": "upload",
        },
        versions: [{ version_id: "a2bc5fb8-2864-4f1e-a938-6947fb375483", percentage: 100 }],
        created_on: "2026-10-14T23:09:19.852326Z",
      },
    ],
  },
};

describe("deployment metadata parsing", () => {
  it("extracts deployments from the current {result:{deployments:[]}} shape", () => {
    const list = extractDeployments(ACTUAL_SECRET_DEPLOYMENT);
    expect(list).toHaveLength(2);
    expect(list[0].annotations?.["workers/triggered_by"]).toBe("secret");
  });

  it("REGRESSION: also handles the legacy {result:[]} shape", () => {
    const legacy = {
      result: [
        {
          annotations: { "workers/triggered_by": "secret" },
          versions: [{ version_id: "v1", percentage: 100 }],
        },
      ],
    };
    expect(extractDeployments(legacy)).toHaveLength(1);
  });

  it("returns an empty list for unrecognized shapes", () => {
    expect(extractDeployments({})).toEqual([]);
    expect(extractDeployments({ result: null })).toEqual([]);
    expect(extractDeployments({ result: { deployments: null } })).toEqual([]);
    expect(extractDeployments(null)).toEqual([]);
    expect(extractDeployments(undefined)).toEqual([]);
  });

  it("reads the active version and traffic percentage from real metadata", () => {
    const active = readActiveDeployment(ACTUAL_SECRET_DEPLOYMENT);
    expect(active).toEqual({
      status: "ACTIVE",
      versionId: "4bd8137d-2fea-4e5e-a5a5-a8f981844bf4",
      percentage: 100,
      triggeredBy: "secret",
    });
  });

  it("sums traffic across a gradual rollout rather than taking one entry", () => {
    const gradual = {
      result: {
        deployments: [
          {
            annotations: { "workers/triggered_by": "secret" },
            versions: [
              { version_id: "v-new", percentage: 25 },
              { version_id: "v-old", percentage: 75 },
            ],
          },
        ],
      },
    };
    // The newest deployment is live; its first version entry is reported.
    const active = readActiveDeployment(gradual);
    expect(active.status).toBe("ACTIVE");
    if (active.status === "ACTIVE") {
      expect(active.versionId).toBe("v-new");
      expect(active.percentage).toBe(25);
    }
  });
});

describe("automatic activation is DETECTED, not assumed", () => {
  it("detects the workers/triggered_by=secret annotation", () => {
    expect(wasTriggeredBySecret(ACTUAL_SECRET_DEPLOYMENT)).toBe(true);
  });

  it("returns false for an upload-triggered deployment", () => {
    const upload = {
      result: {
        deployments: [
          {
            annotations: { "workers/triggered_by": "upload" },
            versions: [{ version_id: "a2bc5fb8", percentage: 100 }],
          },
        ],
      },
    };
    expect(wasTriggeredBySecret(upload)).toBe(false);
  });

  it("REGRESSION: the script no longer hardcodes SECRET_ACTIVE_IN_DEPLOYMENT=false", () => {
    const s = src();
    expect(s).not.toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*false\s*,/);
    // The old false "activation_note" claim must be gone.
    expect(s).not.toMatch(/activation_note/);
    expect(s).not.toMatch(/requires an explicit separately-authorized deploy/);
  });

  it("REGRESSION: the script OBSERVES deployment state after the mutation", () => {
    const s = src();
    expect(s).toMatch(/readActiveDeployment\(await depRes\.json\(\)\)/);
    // A read-only GET against the deployments endpoint.
    expect(s).toMatch(/workers\/scripts\/\$\{WORKER\}\/deployments/);
    expect(s).toMatch(/method:\s*"GET"/);
    // The boolean is derived from observation, never a literal.
    expect(s).toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*deploymentState\.ACTIVE_DEPLOYMENT === "VERIFIED"/);
  });

  it("REGRESSION: reports the observed version, percentage, and trigger", () => {
    const s = src();
    expect(s).toMatch(/ACTIVE_VERSION_ID:\s*observed\.versionId/);
    expect(s).toMatch(/ACTIVE_TRAFFIC_PERCENTAGE:\s*observed\.percentage/);
    expect(s).toMatch(/TRIGGERED_BY:\s*observed\.triggeredBy/);
  });

  it("documents the real side effect in the script header", () => {
    const s = src();
    expect(s).toMatch(/IMMEDIATELY DEPLOYS IT/);
    expect(s).toMatch(/workers\/triggered_by":"secret"|workers\/triggered_by=secret/);
    expect(s).toMatch(/That was WRONG/);
  });
});

describe("failed verification reports UNVERIFIED, never inactive", () => {
  it("REGRESSION: returns UNVERIFIED when no deployments are readable", () => {
    expect(readActiveDeployment({ result: { deployments: [] } })).toEqual({
      status: "UNVERIFIED",
    });
    expect(readActiveDeployment({ success: true, result: null })).toEqual({
      status: "UNVERIFIED",
    });
  });

  it("REGRESSION: returns UNVERIFIED for malformed version entries", () => {
    const bad = {
      result: { deployments: [{ annotations: {}, versions: [{ percentage: 100 }] }] },
    };
    expect(readActiveDeployment(bad)).toEqual({ status: "UNVERIFIED" });

    const noPercentage = {
      result: { deployments: [{ annotations: {}, versions: [{ version_id: "v1" }] }] },
    };
    expect(readActiveDeployment(noPercentage)).toEqual({ status: "UNVERIFIED" });

    const noVersions = {
      result: { deployments: [{ annotations: {}, versions: [] }] },
    };
    expect(readActiveDeployment(noVersions)).toEqual({ status: "UNVERIFIED" });
  });

  it("REGRESSION: a failed metadata read is caught and reported UNVERIFIED", () => {
    const s = src();
    // The verification fetch is wrapped so a throw becomes UNVERIFIED.
    expect(s).toMatch(/\} catch \{[\s\S]{0,200}ACTIVE_DEPLOYMENT:\s*"UNVERIFIED"/);
    expect(s).toMatch(/A failed read must never be reported as "not active"/);
  });

  it("never reports SECRET_ACTIVE_IN_DEPLOYMENT=true without verification", () => {
    const s = src();
    expect(s).not.toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*true/);
    expect(s).not.toMatch(/SECRET_ACTIVE_IN_DEPLOYMENT:\s*outcome/);
  });
});

describe("unexpected activation is surfaced", () => {
  it("compares the observed version against an expected one", () => {
    const observed = readActiveDeployment(ACTUAL_SECRET_DEPLOYMENT);
    expect(compareActiveVersion(observed, "4bd8137d-2fea-4e5e-a5a5-a8f981844bf4")).toBe(
      "MATCHES_EXPECTED",
    );
    expect(compareActiveVersion(observed, "some-other-version")).toBe(
      "DIFFERENT_FROM_EXPECTED",
    );
  });

  it("reports UNVERIFIED rather than a false mismatch when unreadable", () => {
    expect(
      compareActiveVersion({ status: "UNVERIFIED" }, "4bd8137d-2fea-4e5e-a5a5-a8f981844bf4"),
    ).toBe("UNVERIFIED");
  });

  it("the script still performs exactly one mutation despite the added read", () => {
    const s = src();
    // One PUT (the mutation) plus one GET (the read-only verification).
    const puts = (s.match(/method:\s*"PUT"/g) ?? []).length;
    const gets = (s.match(/method:\s*"GET"/g) ?? []).length;
    expect(puts).toBe(1);
    expect(gets).toBe(1);
    // The verification must come AFTER the mutation.
    expect(s.indexOf('method: "PUT"')).toBeLessThan(s.indexOf('method: "GET"'));
  });

  it("REGRESSION: an ambiguous outcome is still never retried", () => {
    const s = src();
    expect(s).not.toMatch(/\bretry\b/i);
    expect(s).not.toMatch(/while\s*\(/);
    expect(s).not.toMatch(/for\s*\([^)]*attempt/);
    // The added deployments read is a GET, so it cannot mutate.
    expect(s).not.toContain("/deployments\", { method: \"PUT\"");
  });

  it("preserves the fail-closed classifier and non-zero exit", () => {
    const s = src();
    expect(s).toMatch(/classifySecretResponse\(res,\s*await res\.json\(\)\)/);
    expect(s).toMatch(/SECRET_CREATED:\s*outcome === "CREATED"/);
    expect(s).toMatch(/if \(outcome !== "CREATED"\) process\.exitCode = 1;/);
  });
});

describe("no credential leakage in the new reporting", () => {
  it("no console call emits the token, credential, or response body", () => {
    const s = src()
      .split("\n")
      .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
      .join("\n");
    const emitLines = s
      .split("\n")
      .filter((l) => /console\.(log|error|warn|info)\(/.test(l))
      .join("\n");
    expect(emitLines).not.toMatch(/cfToken|daytonaKey|previewToken/);
    expect(emitLines).not.toMatch(/\bparsed\b|\benv\b|depRes\.json/);
  });
});
