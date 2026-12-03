using System.ComponentModel;
using System.Globalization;

namespace PathVeer.Core.Networking;

/// <summary>
/// Config-binding converter for <see cref="UpstreamProxyMode"/> that
/// accepts the same friendly names as
/// <see cref="UpstreamProxyOptions.ParseMode"/> (e.g. "Socks5", "http"),
/// instead of only exact enum member names.
/// </summary>
public sealed class UpstreamProxyModeConverter : EnumConverter
{
    public UpstreamProxyModeConverter()
        : base(typeof(UpstreamProxyMode))
    {
    }

    public override object ConvertFrom(
        ITypeDescriptorContext? context,
        CultureInfo? culture,
        object value)
    {
        if (value is string text)
        {
            UpstreamProxyMode? mode =
                UpstreamProxyOptions.ParseMode(text);

            if (mode is not null)
            {
                return mode.Value;
            }

            throw new FormatException(
                $"'{text}' is not a valid UpstreamProxyMode. Expected " +
                "system, direct, http (proxy), or socks5.");
        }

        return base.ConvertFrom(context, culture, value);
    }
}

/// <summary>
/// How PathVeer's own outbound HTTP(S) connections reach the Internet.
///
/// This controls ONLY PathVeer's own outbound HTTP clients (prefix downloads,
/// prefix update checks, Cloud enrollment/heartbeat, Tray update retrieval).
/// It does not intercept, redirect, or control third-party application
/// traffic; routing behavior is unchanged.
///
/// Mode semantics:
/// - <see cref="UpstreamProxyMode.System"/>: unchanged legacy behavior — the
///   platform default proxy resolution applies (this is what every client
///   did before this option existed).
/// - <see cref="UpstreamProxyMode.Direct"/>: always connect directly; never
///   consult the system proxy.
/// - <see cref="UpstreamProxyMode.HttpProxy"/>: always send requests through
///   the explicit HTTP proxy at <see cref="Host"/>:<see cref="Port"/>. A
///   failed proxy connection surfaces as an error; there is no silent
///   direct fallback.
/// - <see cref="UpstreamProxyMode.Socks5Proxy"/>: always tunnel connections
///   through the explicit SOCKS5 (RFC 1928) proxy at
///   <see cref="Host"/>:<see cref="Port"/> (no-auth handshake). Destination
///   hostnames are passed to the proxy for remote resolution, so no local
///   DNS lookup or direct destination connection occurs. A failed proxy
///   connection surfaces as an error; there is no silent direct fallback.
/// </summary>
[TypeConverter(typeof(UpstreamProxyModeConverter))]
public enum UpstreamProxyMode
{
    System = 0,
    Direct = 1,
    HttpProxy = 2,
    Socks5Proxy = 3
}

public sealed class UpstreamProxyOptions
{
    public UpstreamProxyMode Mode { get; set; } = UpstreamProxyMode.System;

    /// <summary>Proxy host (IP or hostname, no scheme). Required for the
    /// explicit proxy modes; ignored otherwise.</summary>
    public string Host { get; set; } = "";

    /// <summary>Proxy TCP port (1-65535). Required for the explicit proxy
    /// modes; ignored otherwise.</summary>
    public int Port { get; set; }

    /// <summary>
    /// Validates the options. Throws for invalid explicit-proxy
    /// configuration (missing host, out-of-range port). System/Direct are
    /// always valid; any Host/Port values are ignored in those modes.
    /// </summary>
    public void Validate() => Validate(this);

    /// <summary>Static validation entry point matching the conventions of
    /// the other service option types.</summary>
    public static void Validate(UpstreamProxyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.Mode is not (UpstreamProxyMode.HttpProxy
            or UpstreamProxyMode.Socks5Proxy))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(options.Host)
            || Uri.CheckHostName(options.Host) == UriHostNameType.Unknown)
        {
            throw new InvalidOperationException(
                "UpstreamProxy Host must be a valid hostname or IP " +
                "address when Mode is HttpProxy or Socks5Proxy.");
        }

        if (options.Port is < 1 or > 65535)
        {
            throw new InvalidOperationException(
                "UpstreamProxy Port must be between 1 and 65535 when " +
                "Mode is HttpProxy or Socks5Proxy.");
        }
    }

    /// <summary>
    /// Well-known environment-variable names for hosts that configure the
    /// proxy outside a configuration file (the Tray reads process/user
    /// environment; the Service reads its appsettings section). Absent or
    /// invalid values fall back to <see cref="UpstreamProxyMode.System"/> —
    /// user-surface hosts must never crash over proxy configuration.
    /// </summary>
    public const string ModeEnvironmentVariable =
        "PATHVEER_UPSTREAM_PROXY_MODE";
    public const string HostEnvironmentVariable =
        "PATHVEER_UPSTREAM_PROXY_HOST";
    public const string PortEnvironmentVariable =
        "PATHVEER_UPSTREAM_PROXY_PORT";

    /// <summary>
    /// Reads the options from the PATHVEER_UPSTREAM_PROXY_* environment
    /// variables. Unset values yield System mode. Invalid values are
    /// ignored (falling back to System) by design: this path is used by
    /// user-facing hosts where misconfiguration must degrade, not crash.
    /// Callers that prefer fail-fast validation should bind their own
    /// configuration section and call <see cref="Validate"/> instead.
    /// </summary>
    /// <remarks>
    /// <b>Test-only surface.</b> Since Phase 3B no production host reads
    /// proxy configuration from environment variables: the Windows
    /// Service owns the configuration (appsettings.json) and the Tray
    /// consumes it over IPC. This reader exists so the transport can be
    /// exercised in tests and is deliberately NOT wired into any
    /// production code path.
    /// </remarks>
    public static UpstreamProxyOptions FromEnvironment()
    {
        string? modeRaw =
            Environment.GetEnvironmentVariable(ModeEnvironmentVariable);

        if (string.IsNullOrWhiteSpace(modeRaw))
        {
            return new UpstreamProxyOptions();
        }

        UpstreamProxyMode? mode = ParseMode(modeRaw);

        if (mode is null or UpstreamProxyMode.System
            or UpstreamProxyMode.Direct)
        {
            return new UpstreamProxyOptions
            {
                Mode = mode ?? UpstreamProxyMode.System
            };
        }

        string host =
            Environment.GetEnvironmentVariable(HostEnvironmentVariable)
                ?.Trim() ?? "";
        string? portRaw =
            Environment.GetEnvironmentVariable(PortEnvironmentVariable);

        if (!int.TryParse(portRaw, out int port)
            || port is < 1 or > 65535
            || string.IsNullOrWhiteSpace(host)
            || Uri.CheckHostName(host) == UriHostNameType.Unknown)
        {
            // Invalid explicit-proxy configuration: degrade to System.
            return new UpstreamProxyOptions();
        }

        return new UpstreamProxyOptions
        {
            Mode = mode.Value,
            Host = host,
            Port = port
        };
    }

    /// <summary>
    /// Parses a mode name. Accepts the enum names plus the common aliases
    /// "socks5" and "http"; case-insensitive. Returns null when
    /// unrecognized.
    /// </summary>
    public static UpstreamProxyMode? ParseMode(string value)
    {
        string normalized = value.Trim().Replace("-", "");

        return normalized.ToLowerInvariant() switch
        {
            "system" => UpstreamProxyMode.System,
            "direct" => UpstreamProxyMode.Direct,
            "http" or "httpproxy" or "proxy" => UpstreamProxyMode.HttpProxy,
            "socks5" or "socks5proxy" or "socks" => UpstreamProxyMode.Socks5Proxy,
            _ => null
        };
    }
}
