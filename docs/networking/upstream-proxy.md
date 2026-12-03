# Upstream Proxy Support (Phase 2, extended by Phase 3B)

PathVeer's **own outbound HTTP(S) clients** can be routed through an explicit
HTTP or SOCKS5 proxy — for example a local v2rayN listener at
`127.0.0.1:10808` — for deployments where direct Internet access is
unavailable or undesired.

**Scope boundary:** this policy applies only to PathVeer's own outbound
requests. It does NOT intercept, redirect, or control third-party
application traffic (that remains the job of routing tables and of tools
like Proxifier), and it does not change PathVeer's certified Windows
routing behavior in any way.

## What uses the policy

| Outbound operation | Host | Client |
|---|---|---|
| Country prefix downloads | Service | `OfficialCountryPrefixSource` |
| Prefix update checks (ETag probes) | Service | `prefix-update-check` named client |
| Cloud enrollment + heartbeat | Service | `pathveer-cloud` named client |
| App update manifest + package retrieval | Tray | Tray update HTTP client |

Named-pipe IPC, route reconciliation, and all local functionality do not use
HTTP and are unaffected by proxy availability.

## Proxy modes

| Mode | Behavior |
|---|---|
| `system` (default) | Platform-default proxy resolution — exactly the pre-Phase-2 behavior; absent configuration always yields this. |
| `direct` | Always connect directly; the system proxy is never consulted. |
| `http` | Route through an explicit HTTP proxy (native `WebProxy`; CONNECT tunneling for https is handled by .NET). |
| `socks5` | Route through an explicit SOCKS5 (RFC 1928) proxy. Destination **hostnames are passed to the proxy for remote resolution** — no local DNS lookup and no direct destination connection. A proxy that demands authentication fails with a clear error (authentication is not supported yet). |

In the explicit proxy modes (`http`, `socks5`) a failed or refused proxy
connection surfaces as a request error. **PathVeer never silently falls back
to direct Internet access.** Operations retry on their normal cadences and
recover automatically once the proxy is reachable again.

## Service configuration (appsettings.json)

The Windows Service reads the `UpstreamProxy` section of its
`appsettings.json` (same file and conventions as the other service options;
installer upgrades preserve the whole file, so the settings survive binary
swaps):

```json
{
  "UpstreamProxy": {
    "Mode": "Socks5",
    "Host": "127.0.0.1",
    "Port": 10808
  }
}
```

- Valid modes: `system`, `direct`, `http` (alias `HttpProxy`, `proxy`),
  `socks5` (alias `Socks5Proxy`, `socks`).
- `Host` must be a hostname or IP without a scheme; `Port` must be 1–65535.
  Both are required for `http`/`socks5` and ignored otherwise.
- Invalid configuration **does not prevent Service startup** (Phase 3B):
  the Service binds and validates the section at composition time; if the
  configuration cannot be parsed or fails validation, the Service still
  starts with routing, IPC, CLI, and Tray fully operational, while every
  affected outbound request fails with an actionable error naming the
  defect and the fix — **no direct or system fallback** (the affected
  requests stay blocked until the configuration is corrected and the
  Service restarted). The invalid state is also observable over IPC
  (see below). Diagnostics log the selected mode and endpoint —
  never credentials, because plaintext proxy credentials are not stored in
  configuration files (authenticated proxies are not supported yet).
- Changes take effect on service restart.

## Tray configuration (canonical: IPC; Phase 3B)

The Tray no longer reads proxy configuration from environment variables in
production. The **Service owns the configuration** and exposes the
effective, non-sensitive policy (mode, host, port, validation status) over
the existing named-pipe `GetConfiguration` IPC contract
(`ServiceResponse.UpstreamProxy`).

Tray behavior:

- Before any outbound update operation, the Tray queries the policy over
  IPC and builds/refreshes its HTTP transport from it. The transport is
  rebuilt whenever the policy descriptor changes, so a stale handler never
  outlives a configuration change.
- **IPC unavailable** (Service down, older Service version without the
  field, or a failed query): the Tray **defers** the operation with an
  actionable message. It performs **no network attempt** and never falls
  back to direct or system connectivity.
- **Invalid Service configuration** reported over IPC: the Tray defers
  with the validation error and the fix in the message.
- The former `PATHVEER_UPSTREAM_PROXY_*` environment-variable surface is a
  **test-only** reader (`UpstreamProxyOptions.FromEnvironment`); no
  production code path uses it.

## Windows Service / LocalSystem considerations

The Service runs as LocalSystem and starts before any user logs on.
A loopback proxy such as v2rayN normally runs **per user session**, so:

- When no user is logged on (or the proxy tool is not running), an explicit
  `socks5`/`http` configuration makes Service outbound requests fail until
  the proxy endpoint is reachable — by design, with no direct fallback.
- Pointing the Service at `127.0.0.1:<port>` only works while that proxy
  listener is up in some session on the same machine. If the proxy tool
  exposes a non-loopback or machine-wide endpoint, use that address
  instead.
- Route reconciliation, IPC, CLI, and Tray keep working with the proxy
  down; only the outbound HTTP operations above fail and retry.

## Difference vs third-party traffic control

Configuring PathVeer's upstream proxy changes where **PathVeer's own
requests** (prefix sync, Cloud, updates) egress from. It does not decide
how the browser or other applications reach the Internet — use the routing
features and tools like Proxifier for that. The two compose: a proxied
application ignores Windows routes for its connections; a Direct rule in
Proxifier hands traffic back to the Windows stack where PathVeer's routes
apply.

## Known limitations

- SOCKS5 authentication (RFC 1929) is not implemented; the proxy must
  accept the no-auth method. Clear error otherwise.
- SOCKS5 destination hostname resolution is delegated to the proxy
  (deliberate: prevents local DNS leakage and direct-connection bypasses).
- PAC/WPAD system-proxy scripts behave however the platform default
  resolution behaves (unchanged legacy behavior in `system` mode).
- Proxy credentials can be supplied only via the environment for HTTP
  proxies (native `WebProxy` credential support); they are never stored in
  configuration files.
- Runtime verification with a live v2rayN instance is a Phase 3 manual
  step (this phase verified against controlled local HTTP/SOCKS5
  fixtures).
