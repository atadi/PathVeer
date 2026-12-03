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
/// DI-facing wrapper around the service-owned upstream proxy
/// configuration that emits a single, non-sensitive diagnostics line and
/// builds HTTP message handlers for PathVeer's own outbound clients.
///
/// Two construction states exist (Phase 3B failure isolation):
/// - <see cref="CreateValid"/>: the configuration parsed and validated;
///   handlers behave per <see cref="UpstreamProxyOptions"/>.
/// - <see cref="CreateInvalid"/>: the configuration could not be parsed or
///   failed validation. The Service still starts and local routing, IPC,
///   CLI, and Tray remain fully operational, but every affected outbound
///   HTTP request fails with an actionable error. There is NO direct or
///   system-proxy fallback in this state — explicit proxy semantics are
///   preserved even when the configuration itself is broken.
///
/// Diagnostics never include credentials (none exist) or secrets.
/// </summary>
public sealed class UpstreamProxyTransportPolicy
{
    /// <summary>
    /// The parsed options; null when the configuration is invalid (no
    /// trusted values could be determined).
    /// </summary>
    public UpstreamProxyOptions? Options { get; }

    /// <summary>
    /// When invalid: the actionable validation failure reason.
    /// </summary>
    public string? ValidationError { get; }

    public bool IsValid => ValidationError is null;

    private readonly ILogger? _logger;

    private UpstreamProxyTransportPolicy(
        UpstreamProxyOptions? options,
        string? validationError,
        ILogger? logger)
    {
        Options = options;
        ValidationError = validationError;
        _logger = logger;
    }

    /// <summary>
    /// Creates a policy from validated options. Throws when the options
    /// themselves are invalid (callers that intend fail-fast behavior).
    /// </summary>
    public static UpstreamProxyTransportPolicy CreateValid(
        UpstreamProxyOptions options,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        logger?.LogInformation(
            "Upstream proxy policy: {Mode}{Endpoint}. PathVeer's own " +
            "outbound HTTP clients follow this policy; routing and " +
            "third-party application traffic are unaffected.",
            options.Mode,
            options.Mode is UpstreamProxyMode.HttpProxy
                or UpstreamProxyMode.Socks5Proxy
                ? $" {options.Host}:{options.Port}"
                : "");

        return new UpstreamProxyTransportPolicy(
            options,
            validationError: null,
            logger);
    }

    /// <summary>
    /// Creates the invalid state: the Service keeps running (routing, IPC,
    /// CLI, Tray unaffected) while affected outbound requests fail with an
    /// actionable error and no fallback.
    /// </summary>
    public static UpstreamProxyTransportPolicy CreateInvalid(
        string validationError,
        ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(validationError);

        logger?.LogError(
            "Upstream proxy configuration is INVALID and outbound " +
            "requests using this policy are BLOCKED (no direct or " +
            "system fallback): {ValidationError}. Correct the " +
            "UpstreamProxy configuration and restart the Service.",
            validationError);

        return new UpstreamProxyTransportPolicy(
            options: null,
            validationError,
            logger);
    }

    /// <summary>
    /// Builds a handler for the effective policy.
    ///
    /// In the invalid state this returns a BLOCKED handler: every request
    /// through it fails with the actionable validation error and no
    /// network operation is attempted (no direct or system fallback).
    /// Returning a handler (rather than throwing) keeps client
    /// construction — and therefore IPC and the local runtime — fully
    /// operational while affected requests are blocked per-request.
    /// </summary>
    public HttpMessageHandler CreateHandler(
        bool allowAutoRedirect = true)
    {
        if (!IsValid)
        {
            return new BlockedUpstreamProxyHandler(
                "Upstream proxy configuration is invalid; the request " +
                "was NOT sent (no direct or system fallback is " +
                $"performed): {ValidationError}. Correct the " +
                "UpstreamProxy configuration and restart the Service.");
        }

        return UpstreamProxyTransport.CreateHandler(
            Options!,
            allowAutoRedirect);
    }

    /// <summary>
    /// A handler that fails every request with the policy's actionable
    /// configuration error. Never connects anywhere.
    /// </summary>
    private sealed class BlockedUpstreamProxyHandler :
        HttpMessageHandler
    {
        private readonly string _message;

        public BlockedUpstreamProxyHandler(string message)
        {
            _message = message;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            return Task.FromException<HttpResponseMessage>(
                new InvalidOperationException(_message));
        }
    }

    /// <summary>
    /// Non-sensitive view for IPC exposure (configuration contract).
    /// </summary>
    public UpstreamProxyConnectivityStatus DescribeStatus() =>
        IsValid
            ? new UpstreamProxyConnectivityStatus
            {
                IsValid = true,
                Mode = Options!.Mode,
                Host = Options.Host,
                Port = Options.Port
            }
            : new UpstreamProxyConnectivityStatus
            {
                IsValid = false,
                ValidationError = ValidationError
            };
}
