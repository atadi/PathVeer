import { describe, it, expect } from "vitest";
import { buildUpstreamRequest } from "../index";
import type { Env } from "../index";

const BLUE = "https://3000-fd70c335-be59-4fa9-9b11-cd910980bac1.daytonaproxy01.eu";
const GREEN = "https://3000-3cf2432b-d54c-4bec-985a-8fa3074459a7.daytonaproxy01.eu";

function deviceRequest(): Request {
  return new Request(
    "https://devices.dev.pathveer.com/api/v1/devices/heartbeat",
    {
      method: "POST",
      headers: {
        authorization: "Bearer synthetic-device-token",
        "X-Daytona-Preview-Token": "attacker-token",
      },
      body: JSON.stringify({ appVersion: "test" }),
    },
  );
}

function env(origin: string, blue?: string, green?: string): Env {
  return {
    UPSTREAM_ORIGIN: origin,
    DAYTONA_PREVIEW_TOKEN: blue,
    DAYTONA_PREVIEW_TOKEN_GREEN: green,
  } as unknown as Env;
}

describe("Device Worker dual-token routing", () => {
  it("uses the Blue token for Blue", async () => {
    const result = await buildUpstreamRequest(
      deviceRequest(),
      env(BLUE, "blue-secret", "green-secret"),
    );

    expect(result.url.origin).toBe(BLUE);
    expect(result.token).toBe("blue-secret");
  });

  it("uses the Green token for Green", async () => {
    const result = await buildUpstreamRequest(
      deviceRequest(),
      env(GREEN, "blue-secret", "green-secret"),
    );

    expect(result.url.origin).toBe(GREEN);
    expect(result.token).toBe("green-secret");
  });

  it("fails closed without the Green token", async () => {
    await expect(
      buildUpstreamRequest(deviceRequest(), env(GREEN, "blue-secret")),
    ).rejects.toThrow("DAYTONA_PREVIEW_TOKEN_GREEN");
  });

  it("fails closed without the Blue token", async () => {
    await expect(
      buildUpstreamRequest(deviceRequest(), env(BLUE, undefined, "green-secret")),
    ).rejects.toThrow("DAYTONA_PREVIEW_TOKEN");
  });

  it("rejects an unapproved origin", async () => {
    await expect(
      buildUpstreamRequest(
        deviceRequest(),
        env("https://attacker.example", "blue-secret", "green-secret"),
      ),
    ).rejects.toThrow();
  });

  it("never selects a client-supplied preview token", async () => {
    const result = await buildUpstreamRequest(
      deviceRequest(),
      env(GREEN, "blue-secret", "green-secret"),
    );

    expect(result.token).toBe("green-secret");
    expect(result.token).not.toBe("attacker-token");
  });
});