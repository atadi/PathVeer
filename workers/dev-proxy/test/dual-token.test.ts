import { describe, it, expect, vi, afterEach } from "vitest";
import worker from "../src/index";

const BLUE = "https://3000-fd70c335-be59-4fa9-9b11-cd910980bac1.daytonaproxy01.eu";
const GREEN = "https://3000-3cf2432b-d54c-4bec-985a-8fa3074459a7.daytonaproxy01.eu";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
  vi.restoreAllMocks();
});

async function exercise(
  origin: string,
  blueToken?: string,
  greenToken?: string,
  incomingToken = "attacker-token",
) {
  const requests: Request[] = [];

  globalThis.fetch = vi.fn(async (input: Request) => {
    requests.push(input as Request);
    return new Response("upstream-ok", { status: 200 });
  }) as typeof fetch;

  const request = new Request("https://dev.pathveer.com/api/health", {
    headers: { "X-Daytona-Preview-Token": incomingToken },
  });

  const env = {
    UPSTREAM_ORIGIN: origin,
    DAYTONA_PREVIEW_TOKEN: blueToken,
    DAYTONA_PREVIEW_TOKEN_GREEN: greenToken,
  };

  const response = await worker.fetch(request, env as any);

  return { response, requests };
}

describe("Browser Worker dual-token routing", () => {
  it("uses the Blue token for Blue", async () => {
    const { response, requests } = await exercise(BLUE, "blue-secret", "green-secret");
    expect(response.status).toBe(200);
    expect(requests).toHaveLength(1);
    expect(requests[0].url.startsWith(BLUE)).toBe(true);
    expect(requests[0].headers.get("X-Daytona-Preview-Token")).toBe("blue-secret");
  });

  it("uses the Green token for Green", async () => {
    const { response, requests } = await exercise(GREEN, "blue-secret", "green-secret");
    expect(response.status).toBe(200);
    expect(requests).toHaveLength(1);
    expect(requests[0].url.startsWith(GREEN)).toBe(true);
    expect(requests[0].headers.get("X-Daytona-Preview-Token")).toBe("green-secret");
  });

  it("fails closed without the Green token", async () => {
    const { response, requests } = await exercise(GREEN, "blue-secret");
    expect(response.status).toBe(500);
    expect(requests).toHaveLength(0);
  });

  it("fails closed without the Blue token", async () => {
    const { response, requests } = await exercise(BLUE, undefined, "green-secret");
    expect(response.status).toBe(500);
    expect(requests).toHaveLength(0);
  });

  it("rejects an unapproved origin before fetching", async () => {
    const { response, requests } = await exercise(
      "https://attacker.example",
      "blue-secret",
      "green-secret",
    );
    expect(response.status).toBe(500);
    expect(requests).toHaveLength(0);
  });

  it("never forwards a client-supplied preview token", async () => {
    const { requests } = await exercise(GREEN, "blue-secret", "green-secret");
    expect(requests).toHaveLength(1);
    expect(requests[0].headers.get("X-Daytona-Preview-Token"))
      .not.toBe("attacker-token");
  });
});