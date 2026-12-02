using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Http;

namespace PathVeer.Core.Networking;

/// <summary>
/// Builds HTTP message handlers for PathVeer's own outbound clients from
/// <see cref="UpstreamProxyOptions"/>.
///
/// Mode mapping:
/// - <see cref="UpstreamProxyMode.System"/>: <see cref="HttpClientHandler"/>
///   with platform-default proxy resolution — byte-for-byte the behavior
///   every client had before this policy existed.
/// - <see cref="UpstreamProxyMode.Direct"/>: <see cref="SocketsHttpHandler"/>
///   with proxying disabled.
/// - <see cref="UpstreamProxyMode.HttpProxy"/>: <see cref="SocketsHttpHandler"/>
///   pointed at the explicit HTTP proxy (CONNECT tunneling for https is
///   handled natively).
/// - <see cref="UpstreamProxyMode.Socks5Proxy"/>: <see cref="SocketsHttpHandler"/>
///   with a <see cref="SocketsHttpHandler.ConnectCallback"/> that opens the
///   RFC 1928 CONNECT tunnel; no proxy library is involved.
///
/// Failure semantics: in the explicit proxy modes a failed or refused proxy
/// connection surfaces as an exception from the request. The factory never
/// substitutes a direct connection as a fallback.
///
/// Client-specific contracts are preserved through
/// <paramref name="allowAutoRedirect"/> (e.g. the Cloud client must never
/// follow redirects, because a redirect could forward the device
/// credential to another host).
/// </summary>
public static class UpstreamProxyTransport
{
    public static HttpMessageHandler CreateHandler(
        UpstreamProxyOptions options,
        bool allowAutoRedirect = true)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        return options.Mode switch
        {
            UpstreamProxyMode.System => new HttpClientHandler
            {
                AllowAutoRedirect = allowAutoRedirect
            },

            UpstreamProxyMode.Direct => new SocketsHttpHandler
            {
                AllowAutoRedirect = allowAutoRedirect,
                UseProxy = false,
                Proxy = null
            },

            UpstreamProxyMode.HttpProxy => new SocketsHttpHandler
            {
                AllowAutoRedirect = allowAutoRedirect,
                UseProxy = true,
                Proxy = new WebProxy(options.Host, options.Port)
            },

            UpstreamProxyMode.Socks5Proxy => CreateSocks5Handler(
                options,
                allowAutoRedirect),

            _ => throw new InvalidOperationException(
                $"Unsupported UpstreamProxy mode '{options.Mode}'.")
        };
    }

    private static SocketsHttpHandler CreateSocks5Handler(
        UpstreamProxyOptions options,
        bool allowAutoRedirect)
    {
        SocketsHttpHandler handler = new()
        {
            AllowAutoRedirect = allowAutoRedirect,

            // The SOCKS5 tunnel replaces normal connection establishment;
            // proxying itself must stay off so the handler never tries to
            // reach the destination directly.
            UseProxy = false,
            Proxy = null
        };

        handler.ConnectCallback = (context, cancellationToken) =>
            Socks5StreamConnector.ConnectAsync(
                context.DnsEndPoint,
                options,
                cancellationToken);

        return handler;
    }
}

/// <summary>
/// DI-facing wrapper around <see cref="UpstreamProxyOptions"/> that emits a
/// single, non-sensitive diagnostics line describing the selected
/// connection mode (the proxy endpoint is included for explicit modes;
/// no credentials exist or are logged).
/// </summary>
public sealed class UpstreamProxyTransportPolicy
{
    public UpstreamProxyOptions Options { get; }

    private readonly ILogger? _logger;

    public UpstreamProxyTransportPolicy(
        UpstreamProxyOptions options,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        Options = options;
        _logger = logger;

        _logger?.LogInformation(
            "Upstream proxy policy: {Mode}{Endpoint}. PathVeer's own " +
            "outbound HTTP clients follow this policy; routing and " +
            "third-party application traffic are unaffected.",
            options.Mode,
            options.Mode is UpstreamProxyMode.HttpProxy
                or UpstreamProxyMode.Socks5Proxy
                ? $" {options.Host}:{options.Port}"
                : "");
    }

    public HttpMessageHandler CreateHandler(
        bool allowAutoRedirect = true) =>
        UpstreamProxyTransport.CreateHandler(
            Options,
            allowAutoRedirect);
}
