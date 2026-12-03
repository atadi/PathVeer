namespace PathVeer.Core.Networking;

/// <summary>
/// Non-sensitive, IPC-serializable view of the effective upstream proxy
/// connectivity policy and its validation status. Never contains
/// credentials (none exist) or secrets.
/// </summary>
public sealed record UpstreamProxyConnectivityStatus
{
    /// <summary>
    /// False when the configuration could not be parsed or failed
    /// validation. Affected outbound requests are blocked in that state;
    /// there is no direct or system fallback.
    /// </summary>
    public bool IsValid { get; init; }

    /// <summary>
    /// Effective mode; null when the configuration is invalid (no
    /// trusted mode could be determined).
    /// </summary>
    public UpstreamProxyMode? Mode { get; init; }

    /// <summary>Proxy host; empty for system/direct modes.</summary>
    public string Host { get; init; } = "";

    /// <summary>Proxy port; 0 for system/direct modes.</summary>
    public int Port { get; init; }

    /// <summary>
    /// When invalid: the actionable validation failure reason.
    /// </summary>
    public string? ValidationError { get; init; }

    /// <summary>
    /// Stable, human-readable identity of the effective policy. Clients
    /// compare descriptors to detect configuration changes and rebuild
    /// HTTP transports.
    /// </summary>
    public string Descriptor =>
        !IsValid
            ? $"invalid: {ValidationError}"
            : Mode switch
            {
                UpstreamProxyMode.HttpProxy => $"HttpProxy {Host}:{Port}",
                UpstreamProxyMode.Socks5Proxy =>
                    $"Socks5Proxy {Host}:{Port}",
                UpstreamProxyMode.Direct => "direct",
                _ => "system"
            };
}
