import { describe, it, expect } from "vitest";
import {
  resolveUpstream,
  buildUpstreamHeaders,
  buildUpstreamResponse,
  resolveUpstreamOrigin,
} from "../src/index";

describe("DevProxy upstream", () => {
  it("strips control headers", () => {
    const incoming = new Headers({
      "x-daytona-preview-token": "bad",
      "x-forwarded-host": "evil",
      "cookie": "session=abc",
      "content-type": "text/html",
    });
    const out = buildUpstreamHeaders(incoming, "secret", new URL("https://dev.pathveer.com/"));
    expect(out.get("x-daytona-preview-token")).toBe("secret");
    expect(out.get("x-forwarded-host")).toBe("dev.pathveer.com");
    expect(out.get("content-type")).toBe("text/html");
  });

  it("strips Daytona control headers from responses", () => {
    const res = new Response("ok", {
      status: 200,
      headers: { "x-daytona-preview-token": "leak", "content-type": "text/plain" },
    });
    const out = buildUpstreamResponse(res);
    expect(out.headers.get("x-daytona-preview-token")).toBeNull();
    expect(out.headers.get("content-type")).toBe("text/plain");
  });

  it("resolves only approved upstreams", () => {
    const env = { DAYTONA_PREVIEW_TOKEN: "t", UPSTREAM_ORIGIN: "https://3000-3cf2432b-d54c-4bec-985a-8fa3074459a7.daytonaproxy01.eu" } as any;
    expect(resolveUpstreamOrigin(env)).toContain("3cf2432b");
    const bad = { DAYTONA_PREVIEW_TOKEN: "t", UPSTREAM_ORIGIN: "https://evil.example" } as any;
    expect(() => resolveUpstreamOrigin(bad)).toThrow();
  });
});