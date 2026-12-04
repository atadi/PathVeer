using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Domains.DnsWire;

namespace PathVeer.Core.Domains.DnsServer;

/// <summary>
/// Production local DNS forwarding resolver (feature-flagged; never
/// started unless <c>DomainIntelligence:Enabled</c> is true).
///
/// UDP + TCP listeners. Queries are forwarded VERBATIM to the configured
/// upstream (EDNS, DNSSEC payloads, CNAME chains, multiple records and
/// TTLs are preserved by raw forwarding — the prototype parser is used
/// ONLY for classification, and is fail-open: an unparseable upstream
/// response is released unchanged with no route decisions).
///
/// The upstream RESPONSE passes through the synchronous classification
/// pipeline (family learning + route coordination) BEFORE the bytes are
/// released to the requesting application — the first-connection
/// correctness guarantee validated in Phase 3E.1.
///
/// Recursion prevention: the upstream endpoint is validated to differ
/// from the listen endpoint, and forwarding uses direct sockets (not the
/// system DNS client), so NRPT rules cannot loop back into the resolver.
/// </summary>
public sealed class DnsForwarderServer : IAsyncDisposable
{
    private readonly ILogger<DnsForwarderServer>? _logger;
    private readonly DomainClassificationPipeline? _pipeline;
    private readonly DomainIntelligenceOptions _options;
    private readonly Func<IPEndPoint?> _upstreamResolver;
    private readonly SemaphoreSlim _concurrency;
    private IPEndPoint? _upstream;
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
    /// Starts the listeners. The listen endpoint is loopback on the
    /// configured port; the upstream is resolved from configuration or
    /// the current adapter DNS (WireGuard-provided DNS picked up here).
    /// </summary>
    public void Start(IPEndPoint? listenOverride = null)
    {
        IPEndPoint listen = listenOverride
            ?? new IPEndPoint(IPAddress.Loopback, _options.ListenPort);

        _upstream = ResolveUpstream()
            ?? throw new InvalidOperationException(
                "No upstream DNS resolver available for the domain " +
                "intelligence forwarder.");

        if (_upstream.Equals(listen))
        {
            throw new InvalidOperationException(
                "DNS recursion prevented: the upstream resolver must " +
                "not be the forwarder's own listen endpoint.");
        }

        _stopping = new CancellationTokenSource();

        _udp = new UdpClient(listen);
        _tcp = new TcpListener(listen);
        _tcp.Start();

        BoundEndPoint = (IPEndPoint)_udp.Client.LocalEndPoint!;

        _logger?.LogInformation(
            "Domain-intelligence DNS forwarder listening on {Listen}, " +
            "upstream {Upstream} (feature-flagged, pipeline={Pipeline}).",
            BoundEndPoint,
            _upstream,
            _pipeline is not null ? "enabled" : "disabled");

        _udpLoop = Task.Run(() => UdpLoopAsync(_stopping.Token));
        _tcpLoop = Task.Run(() => TcpLoopAsync(_stopping.Token));
    }

    private IPEndPoint? ResolveUpstream()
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

            byte[]? upstreamResponse = await ForwardAsync(
                received.Buffer,
                useTcp: false,
                stopping);

            if (upstreamResponse is null)
            {
                byte[] servfail = BuildServfail(received.Buffer);
                await _udp!.SendAsync(servfail, received.RemoteEndPoint, stopping);
                return;
            }

            if (_pipeline is not null)
            {
                string question = ExtractQuestionName(received.Buffer);
                ParsedDnsMessage? parsed = DnsMessageReader.TryParse(upstreamResponse);

                if (parsed is not null && parsed.IsResponse)
                {
                    await _pipeline.ProcessUpstreamResponseAsync(
                        question,
                        parsed,
                        stopping);
                }
                // Unparseable: fail-open, response released unchanged.
            }

            await _udp!.SendAsync(
                upstreamResponse,
                received.RemoteEndPoint,
                stopping);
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

                    byte[] query = new byte[length];
                    await ReadExactlyAsync(stream, query, stopping);

                    byte[]? upstreamResponse = await ForwardAsync(
                        query,
                        useTcp: true,
                        stopping);

                    if (upstreamResponse is null)
                    {
                        byte[] servfail = BuildServfail(query);
                        await stream.WriteAsync(Prefixed(servfail), stopping);
                        return;
                    }

                    if (_pipeline is not null)
                    {
                        string question = ExtractQuestionName(query);
                        ParsedDnsMessage? parsed =
                            DnsMessageReader.TryParse(upstreamResponse);

                        if (parsed is not null && parsed.IsResponse)
                        {
                            await _pipeline.ProcessUpstreamResponseAsync(
                                question,
                                parsed,
                                stopping);
                        }
                    }

                    await stream.WriteAsync(
                        Prefixed(upstreamResponse),
                        stopping);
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

    private async Task<byte[]?> ForwardAsync(
        byte[] query,
        bool useTcp,
        CancellationToken stopping)
    {
        IPEndPoint upstream = _upstream
            ?? throw new InvalidOperationException("forwarder not started");

        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(
            stopping);
        timeoutSource.CancelAfter(
            TimeSpan.FromSeconds(_options.UpstreamTimeoutSeconds));

        using UdpClient udp = new();
        udp.Connect(upstream);

        try
        {
            await udp.SendAsync(query, timeoutSource.Token);
            UdpReceiveResult response = await udp.ReceiveAsync(timeoutSource.Token);

            bool truncated = response.Buffer.Length > 12
                && (response.Buffer[2] & 0x02) != 0;

            if (truncated && !useTcp)
            {
                return await ForwardOverTcpAsync(query, timeoutSource.Token);
            }

            return response.Buffer;
        }
        catch (OperationCanceledException)
        {
            if (stopping.IsCancellationRequested)
            {
                throw;
            }

            // Upstream timeout: SERVFAIL semantics (null → caller builds it).
            return null;
        }
        catch (SocketException)
        {
            if (useTcp)
            {
                return null;
            }

            try
            {
                return await ForwardOverTcpAsync(query, timeoutSource.Token);
            }
            catch
            {
                return null;
            }
        }
    }

    private async Task<byte[]?> ForwardOverTcpAsync(
        byte[] query,
        CancellationToken stopping)
    {
        IPEndPoint upstream = _upstream
            ?? throw new InvalidOperationException("forwarder not started");

        using TcpClient tcp = new();
        await tcp.ConnectAsync(upstream.Address, upstream.Port, stopping);
        await using NetworkStream stream = tcp.GetStream();

        byte[] prefixed = Prefixed(query);
        await stream.WriteAsync(prefixed, stopping);

        byte[] lengthPrefix = new byte[2];
        await ReadExactlyAsync(stream, lengthPrefix, stopping);
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);

        byte[] response = new byte[length];
        await ReadExactlyAsync(stream, response, stopping);

        return response;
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

    private static string ExtractQuestionName(byte[] query)
    {
        if (query.Length < 12)
        {
            return ".";
        }

        int offset = 12;
        return DnsMessageReader.TryReadName(query, ref offset) ?? ".";
    }

    private static byte[] BuildServfail(byte[] query)
    {
        if (query.Length < 12)
        {
            return [0, 0, 0, 0];
        }

        byte[] response = (byte[])query.Clone();
        response[2] |= 0x80; // QR
        response[3] |= 0x02; // RCODE=SERVFAIL
        return response;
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
