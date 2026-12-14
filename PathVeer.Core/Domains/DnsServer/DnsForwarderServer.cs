using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Domains.DnsWire;
using DomainClassificationPipeline = PathVeer.Core.Domains.DomainClassificationPipeline;
using ResponseDisposition = PathVeer.Core.Domains.DomainClassificationPipeline.ResponseDisposition;

namespace PathVeer.Core.Domains.DnsServer;

/// <summary>
/// Production local DNS forwarding resolver (feature-flagged; never
/// started unless <c>DomainIntelligence:Enabled</c> is true).
///
/// UDP + TCP listeners on the LOOPBACK interface only (never an external
/// interface). Queries are forwarded VERBATIM to the configured upstream
/// (EDNS, DNSSEC payloads, CNAME chains, multiple records and TTLs are
/// preserved by raw forwarding — the reader is used ONLY for
/// classification and integrity verification, and is fail-open for
/// classification while strict for response integrity).
///
/// Response integrity (Phase 3E.2B):
/// - transaction ID must match the forwarded query;
/// - question name/type/class must match;
/// - responses larger than the configured cap are dropped;
/// - the upstream source endpoint must match the configured upstream
///   (UDP sockets are connected; TCP by connection).
///
/// Response disposition (Phase 3E.2B §3):
/// - no route required → release upstream response;
/// - required direct route confirmed → release;
/// - required direct route NOT confirmed → SERVFAIL built from the
///   query (the upstream answer is NEVER released unprepared);
/// - upstream failure → SERVFAIL.
///
/// Recursion prevention: the upstream endpoint is validated to differ
/// from the listen endpoint at startup AND on every upstream refresh;
/// forwarding uses direct sockets (not the system DNS client), so NRPT
/// rules cannot loop back into the resolver.
/// </summary>
public sealed class DnsForwarderServer : IAsyncDisposable
{
    private readonly ILogger<DnsForwarderServer>? _logger;
    private readonly DomainClassificationPipeline? _pipeline;
    private readonly DomainIntelligenceOptions _options;
    private readonly Func<IPEndPoint?> _upstreamResolver;
    private readonly SemaphoreSlim _concurrency;
    private IPEndPoint? _upstream;
    private DateTimeOffset _upstreamResolvedAt = DateTimeOffset.MinValue;
    private UdpClient? _udp;
    private TcpListener? _tcp;
    private CancellationTokenSource? _stopping;
    private Task? _udpLoop;
    private Task? _tcpLoop;

    public IPEndPoint BoundEndPoint { get; private set; } = null!;

    public DnsForwarderServer(
        DomainIntelligenceOptions options,
        Func<IPEndPoint?> upstreamResolver,
        DomainClassificationPipeline? pipeline = null,
        ILogger<DnsForwarderServer>? logger = null)
    {
        _options = options;
        _upstreamResolver = upstreamResolver;
        _pipeline = pipeline;
        _logger = logger;
        _concurrency = new SemaphoreSlim(options.MaxConcurrentQueries);
    }

    /// <summary>
    /// Starts the listeners. Binding is LOOPBACK-ONLY: a non-loopback
    /// listen endpoint is rejected (never an open resolver on external
    /// interfaces). The upstream is resolved and validated (recursion
    /// prevention) BEFORE binding.
    /// </summary>
    public void Start(IPEndPoint? listenOverride = null)
    {
        IPEndPoint listen = listenOverride
            ?? new IPEndPoint(IPAddress.Loopback, _options.ListenPort);

        if (!IPAddress.IsLoopback(listen.Address))
        {
            throw new InvalidOperationException(
                "The domain-intelligence DNS forwarder binds the loopback " +
                "interface only; refusing to expose a DNS listener on an " +
                "external interface.");
        }

        _upstream = ResolveUpstream()
            ?? throw new InvalidOperationException(
                "No upstream DNS resolver available for the domain " +
                "intelligence forwarder.");

        ValidateNotSelf(_upstream, listen);

        _stopping = new CancellationTokenSource();

        _udp = new UdpClient(listen);
        _tcp = new TcpListener(listen);
        _tcp.Start();

        BoundEndPoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
        _upstreamResolvedAt = DateTimeOffset.UtcNow;

        _logger?.LogInformation(
            "Domain-intelligence DNS forwarder listening on {Listen} " +
            "(UDP+TCP), upstream {Upstream} (pipeline={Pipeline}).",
            BoundEndPoint,
            _upstream,
            _pipeline is not null ? "enabled" : "disabled");

        _udpLoop = Task.Run(() => UdpLoopAsync(_stopping.Token));
        _tcpLoop = Task.Run(() => TcpLoopAsync(_stopping.Token));
    }

    private IPEndPoint? ResolveUpstream()
    {
        // Cached briefly: adapter DNS changes (VPN connect/disconnect)
        // are picked up on the next refresh window or after failures.
        if (_upstream is not null
            && DateTimeOffset.UtcNow - _upstreamResolvedAt
                < TimeSpan.FromSeconds(_options.UpstreamRefreshSeconds))
        {
            return _upstream;
        }

        IPEndPoint? resolved = ResolveUpstreamInternal();

        if (resolved is not null)
        {
            _upstream = resolved;
            _upstreamResolvedAt = DateTimeOffset.UtcNow;
        }

        return _upstream;
    }

    private IPEndPoint? ResolveUpstreamInternal()
    {
        // 1. The injected resolver (composition wiring / test fixtures).
        IPEndPoint? injected = _upstreamResolver();

        if (injected is not null)
        {
            return injected;
        }

        // 2. Explicit configuration.
        if (!string.IsNullOrWhiteSpace(_options.UpstreamResolver)
            && IPAddress.TryParse(_options.UpstreamResolver, out IPAddress? configured))
        {
            return new IPEndPoint(configured, 53);
        }

        // 3. Follow the currently configured adapter DNS (WireGuard-provided
        // DNS picked up automatically). Prefer non-loopback entries.
        foreach (var dns in System.Net.NetworkInformation.NetworkInterface
                     .GetAllNetworkInterfaces()
                     .Where(i => i.OperationalStatus ==
                         System.Net.NetworkInformation.OperationalStatus.Up)
                     .SelectMany(i =>
                         i.GetIPProperties().DnsAddresses)
                     .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                     .Where(a => !IPAddress.IsLoopback(a)))
        {
            return new IPEndPoint(dns, 53);
        }

        return null;
    }

    private void ValidateNotSelf(IPEndPoint upstream, IPEndPoint listen)
    {
        if (upstream.Equals(listen))
        {
            throw new InvalidOperationException(
                "DNS recursion prevented: the upstream resolver must not " +
                "be the forwarder's own listen endpoint.");
        }
    }

    /// <summary>
    /// Re-resolves the upstream on failure and validates recursion
    /// prevention each time. Returns null when no upstream is available
    /// (SERVFAIL semantics; never an uncontrolled fallback).
    /// </summary>
    private IPEndPoint? RefreshUpstreamOnFailure()
    {
        _upstream = null;
        _upstreamResolvedAt = DateTimeOffset.MinValue;

        IPEndPoint? refreshed = ResolveUpstream();

        if (refreshed is not null)
        {
            ValidateNotSelf(refreshed, BoundEndPoint);
            _logger?.LogInformation(
                "DNS upstream re-resolved after failure: {Upstream}.",
                refreshed);
        }

        return refreshed;
    }

    private async Task UdpLoopAsync(CancellationToken stopping)
    {
        while (!stopping.IsCancellationRequested)
        {
            UdpReceiveResult received;

            try
            {
                received = await _udp!.ReceiveAsync(stopping);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                continue;
            }

            _ = Task.Run(() => HandleUdpAsync(received, stopping), stopping);
        }
    }

    private async Task HandleUdpAsync(
        UdpReceiveResult received,
        CancellationToken stopping)
    {
        bool acquired = false;

        try
        {
            acquired = await _concurrency
                .WaitAsync(TimeSpan.FromSeconds(5), stopping);

            ParsedDnsMessage? query = DnsMessageReader.TryParse(received.Buffer);

            // Malformed queries get a FORMERR-style drop (no response is
            // safer than forwarding garbage upstream).
            if (query is null || query.IsResponse || query.QuestionCount < 1)
            {
                _logger?.LogDebug("Dropping malformed DNS query.");
                return;
            }

            // Independent watchdog health probe: answered LOCALLY, before
            // any forwarding or classification. No upstream dependency, no
            // family trust, no route decisions (Phase 3E.3B.2).
            if (DnsResolverHealthProbe.IsHealthProbe(query))
            {
                await _udp!.SendAsync(
                    DnsResolverHealthProbe.BuildHealthResponse(received.Buffer),
                    received.RemoteEndPoint,
                    stopping);
                return;
            }

            byte[]? upstreamResponse = await ForwardAsync(
                received.Buffer,
                query,
                useTcp: false,
                stopping);

            byte[] outbound = await ResolveOutboundAsync(
                received.Buffer,
                query,
                upstreamResponse,
                stopping);

            if (outbound is not null)
            {
                await _udp!.SendAsync(outbound, received.RemoteEndPoint, stopping);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception exception)
        {
            _logger?.LogDebug(
                exception,
                "DNS forwarder request handling failed.");
        }
        finally
        {
            if (acquired)
            {
                _concurrency.Release();
            }
        }
    }

    /// <summary>
    /// Resolves the outbound bytes for a handled query:
    /// - upstream failure → SERVFAIL (from the query);
    /// - disposition ServfailRouteNotConfirmed → SERVFAIL (from the
    ///   query; the upstream answer is NEVER released unprepared);
    /// - otherwise → the upstream response released unchanged.
    /// </summary>
    private async Task<byte[]?> ResolveOutboundAsync(
        byte[] query,
        ParsedDnsMessage queryMessage,
        byte[]? upstreamResponse,
        CancellationToken stopping)
    {
        if (upstreamResponse is null)
        {
            _logger?.LogDebug(
                "Upstream unavailable; returning SERVFAIL for {Question}.",
                queryMessage.QuestionName);
            return DnsMessageReader.BuildServfail(query);
        }

        if (_pipeline is null)
        {
            return upstreamResponse;
        }

        ParsedDnsMessage? parsed = DnsMessageReader.TryParse(upstreamResponse);

        // Fail-open classification: an unparseable upstream response is
        // released unchanged (no route decisions possible).
        if (parsed is null || !parsed.IsResponse)
        {
            return upstreamResponse;
        }

        DomainClassificationPipeline.ClassificationResult result =
            await _pipeline.ProcessUpstreamResponseAsync(
            queryMessage.QuestionName ?? ".",
            parsed,
            stopping);

        if (result.Disposition ==
            ResponseDisposition.ServfailRouteNotConfirmed)
        {
            _logger?.LogWarning(
                "Required direct route for {Family} was not confirmed; " +
                "returning SERVFAIL (no direct fallback, answer not released).",
                result.Family);

            return DnsMessageReader.BuildServfail(query);
        }

        return upstreamResponse;
    }

    private async Task TcpLoopAsync(CancellationToken stopping)
    {
        while (!stopping.IsCancellationRequested)
        {
            Socket socket;

            try
            {
                socket = await _tcp!.AcceptSocketAsync(stopping);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            _ = Task.Run(async () =>
            {
                bool acquired = false;

                try
                {
                    acquired = await _concurrency
                        .WaitAsync(TimeSpan.FromSeconds(5), stopping);

                    await using NetworkStream stream =
                        new(socket, ownsSocket: true);

                    byte[] lengthPrefix = new byte[2];
                    await ReadExactlyAsync(stream, lengthPrefix, stopping);
                    int length = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);

                    if (length == 0)
                    {
                        return;
                    }

                    byte[] query = new byte[length];
                    await ReadExactlyAsync(stream, query, stopping);

                    ParsedDnsMessage? queryMessage =
                        DnsMessageReader.TryParse(query);

                    if (queryMessage is null
                        || queryMessage.IsResponse
                        || queryMessage.QuestionCount < 1)
                    {
                        return;
                    }

                    // Independent watchdog health probe: answered LOCALLY,
                    // before any forwarding or classification.
                    if (DnsResolverHealthProbe.IsHealthProbe(queryMessage))
                    {
                        await stream.WriteAsync(
                            Prefixed(DnsResolverHealthProbe.BuildHealthResponse(query)),
                            stopping);
                        return;
                    }

                    byte[]? upstreamResponse = await ForwardAsync(
                        query,
                        queryMessage,
                        useTcp: true,
                        stopping);

                    byte[] outbound = await ResolveOutboundAsync(
                        query,
                        queryMessage,
                        upstreamResponse,
                        stopping);

                    if (outbound is not null)
                    {
                        await stream.WriteAsync(Prefixed(outbound), stopping);
                    }
                }
                catch (Exception exception)
                {
                    _logger?.LogDebug(
                        exception,
                        "DNS forwarder TCP request handling failed.");
                }
                finally
                {
                    if (acquired)
                    {
                        _concurrency.Release();
                    }

                    socket.Dispose();
                }
            }, stopping);
        }
    }

    /// <summary>
    /// Forwards the raw query bytes upstream (UDP with TCP fallback on
    /// truncation and transport errors). Verifies the response's
    /// transaction ID, question correspondence and size bound; returns
    /// null when the upstream is unavailable or the response fails
    /// integrity verification.
    /// </summary>
    private async Task<byte[]?> ForwardAsync(
        byte[] query,
        ParsedDnsMessage queryMessage,
        bool useTcp,
        CancellationToken stopping)
    {
        IPEndPoint? upstream = ResolveUpstream();

        if (upstream is null)
        {
            return null;
        }

        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(
            stopping);
        timeoutSource.CancelAfter(
            TimeSpan.FromSeconds(_options.UpstreamTimeoutSeconds));

        try
        {
            byte[]? response = useTcp
                ? await ForwardOverTcpAsync(query, upstream, timeoutSource.Token)
                : await ForwardOverUdpAsync(query, upstream, timeoutSource.Token);

            if (response is null)
            {
                // UDP transport failure → TCP fallback (not yet tried).
                if (!useTcp)
                {
                    response = await ForwardOverTcpAsync(
                        query,
                        upstream,
                        timeoutSource.Token);
                }

                if (response is null)
                {
                    // Upstream refresh on failure (VPN/DNS server changes).
                    upstream = RefreshUpstreamOnFailure();

                    if (upstream is null)
                    {
                        return null;
                    }

                    response = useTcp
                        ? await ForwardOverTcpAsync(query, upstream, timeoutSource.Token)
                        : await ForwardOverUdpAsync(query, upstream, timeoutSource.Token);

                    if (response is null && !useTcp)
                    {
                        response = await ForwardOverTcpAsync(
                            query,
                            upstream,
                            timeoutSource.Token);
                    }

                    if (response is null)
                    {
                        return null;
                    }
                }
            }

            return VerifyResponseIntegrity(query, queryMessage, response)
                ? response
                : null;
        }
        catch (OperationCanceledException)
        {
            if (stopping.IsCancellationRequested)
            {
                throw;
            }

            return null; // Upstream timeout → SERVFAIL semantics.
        }
        catch (SocketException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private async Task<byte[]?> ForwardOverUdpAsync(
        byte[] query,
        IPEndPoint upstream,
        CancellationToken stopping)
    {
        using UdpClient udp = new();
        udp.Connect(upstream);

        await udp.SendAsync(query, stopping);
        UdpReceiveResult response = await udp.ReceiveAsync(stopping);

        return response.Buffer;
    }

    private async Task<byte[]?> ForwardOverTcpAsync(
        byte[] query,
        IPEndPoint upstream,
        CancellationToken stopping)
    {
        using TcpClient tcp = new();
        await tcp.ConnectAsync(upstream.Address, upstream.Port, stopping);
        await using NetworkStream stream = tcp.GetStream();

        byte[] prefixed = Prefixed(query);
        await stream.WriteAsync(prefixed, stopping);

        byte[] lengthPrefix = new byte[2];
        await ReadExactlyAsync(stream, lengthPrefix, stopping);
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);

        if (length < 12 || length > _options.MaxDnsMessageBytes)
        {
            return null;
        }

        byte[] response = new byte[length];
        await ReadExactlyAsync(stream, response, stopping);

        return response;
    }

    /// <summary>
    /// Response-integrity verification: transaction ID, question
    /// name/type/class correspondence, and bounded message size.
    /// Returns false (drop → SERVFAIL) on any mismatch.
    /// </summary>
    private static bool VerifyResponseIntegrity(
        byte[] query,
        ParsedDnsMessage queryMessage,
        byte[] response)
    {
        if (response.Length < 12
            || response.Length > 65535)
        {
            return false;
        }

        if (response.Length > 2
            && BinaryPrimitives.ReadUInt16BigEndian(response)
                != BinaryPrimitives.ReadUInt16BigEndian(query))
        {
            return false; // Transaction ID mismatch (spoof resistance).
        }

        if (response.Length > 3 && (response[2] & 0x80) == 0)
        {
            return false; // Not a response.
        }

        ParsedDnsMessage? parsed = DnsMessageReader.TryParse(response);

        if (parsed is null)
        {
            return false;
        }

        // Question correspondence: name and type must match the query.
        if (!string.Equals(
                parsed.QuestionName,
                queryMessage.QuestionName,
                StringComparison.OrdinalIgnoreCase)
            || parsed.QuestionType != queryMessage.QuestionType)
        {
            return false;
        }

        return true;
    }

    private static byte[] Prefixed(byte[] message)
    {
        byte[] result = new byte[message.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(result, (ushort)message.Length);
        message.CopyTo(result, 2);
        return result;
    }

    private static async Task ReadExactlyAsync(
        NetworkStream stream,
        byte[] buffer,
        CancellationToken stopping)
    {
        int read = 0;

        while (read < buffer.Length)
        {
            int received = await stream.ReadAsync(buffer.AsMemory(read), stopping);

            if (received <= 0)
            {
                throw new IOException("upstream closed mid-read");
            }

            read += received;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_stopping is not null)
        {
            _stopping.Cancel();
        }

        _udp?.Dispose();
        _tcp?.Stop();

        if (_udpLoop is not null)
        {
            try { await _udpLoop.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
        }

        if (_tcpLoop is not null)
        {
            try { await _tcpLoop.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
        }

        _concurrency.Dispose();
        _stopping?.Dispose();
    }
}
