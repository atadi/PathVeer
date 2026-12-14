using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DomainRoutingPoc.DnsWire;
using DomainRoutingPoc.Pipeline;

namespace DomainRoutingPoc.DnsServer;

/// <summary>
/// Local DNS forwarding resolver prototype: UDP + TCP listeners. Queries
/// are forwarded verbatim to the configured upstream; the upstream
/// RESPONSE passes through the synchronous decision pipeline
/// (classification + route staging) BEFORE the bytes are released to the
/// client. CNAME chains, multiple A records, TTLs and format quirks are
/// preserved automatically because responses are forwarded raw.
/// </summary>
public sealed class DnsForwarderServer : IAsyncDisposable
{
    private IPEndPoint _upstream;
    private readonly DnsDecisionPipeline _pipeline;
    private readonly Func<DateTimeOffset> _clock;
    private UdpClient? _udp;
    private TcpListener? _tcp;
    private CancellationTokenSource? _stopping;
    private Task? _udpLoop;
    private Task? _tcpLoop;

    /// <summary>Set false to simulate an unavailable upstream.</summary>
    public volatile bool UpstreamAvailable = true;

    public int QueriesForwarded { get; private set; }
    public int ResponsesReleased { get; private set; }

    public IPEndPoint BoundEndPoint { get; private set; } = null!;

    /// <summary>Switches the upstream fixture at runtime (poisoning tests).</summary>
    public void SetUpstream(IPEndPoint upstream) => _upstream = upstream;

    public DnsForwarderServer(
        IPEndPoint upstream,
        DnsDecisionPipeline pipeline,
        Func<DateTimeOffset>? clock = null)
    {
        _upstream = upstream;
        _pipeline = pipeline;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public void Start(IPEndPoint listenEndPoint)
    {
        _stopping = new CancellationTokenSource();

        _udp = new UdpClient(listenEndPoint);
        _tcp = new TcpListener(listenEndPoint);
        _tcp.Start();

        BoundEndPoint = (IPEndPoint)_udp.Client.LocalEndPoint!;

        _udpLoop = Task.Run(() => UdpLoopAsync(_stopping.Token));
        _tcpLoop = Task.Run(() => TcpLoopAsync(_stopping.Token));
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

            _ = Task.Run(
                () => HandleUdpAsync(received, stopping),
                stopping);
        }
    }

    private async Task HandleUdpAsync(
        UdpReceiveResult received,
        CancellationToken stopping)
    {
        try
        {
            byte[]? upstreamResponse = await ForwardAsync(
                received.Buffer,
                useTcp: false,
                stopping);

            if (upstreamResponse is null)
            {
                // Upstream unavailable: SERVFAIL, no policy changes, no
                // fabricated answers. Existing routes are untouched.
                byte[] servfail = BuildServfail(received.Buffer);
                await _udp!.SendAsync(
                    servfail,
                    received.RemoteEndPoint,
                    stopping);
                return;
            }

            ParsedDnsResponse parsed =
                MinimalDnsParser.ParseResponse(upstreamResponse);

            string question = ExtractQuestionName(received.Buffer);

            // SYNCHRONOUS decision pipeline before releasing the response.
            _pipeline.ProcessUpstreamResponse(
                question,
                parsed,
                _clock());

            ResponsesReleased++;
            await _udp!.SendAsync(
                upstreamResponse,
                received.RemoteEndPoint,
                stopping);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            // Prototype loop resilience.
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
                try
                {
                    await using NetworkStream stream = new(socket, ownsSocket: true);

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
                        byte[] prefixed = PrefixTcpMessage(servfail);
                        await stream.WriteAsync(prefixed, stopping);
                        return;
                    }

                    string question = ExtractQuestionName(query);
                    ParsedDnsResponse parsed =
                        MinimalDnsParser.ParseResponse(upstreamResponse);

                    _pipeline.ProcessUpstreamResponse(
                        question,
                        parsed,
                        _clock());

                    ResponsesReleased++;
                    await stream.WriteAsync(
                        PrefixTcpMessage(upstreamResponse),
                        stopping);
                }
                catch (Exception)
                {
                    // Prototype loop resilience.
                }
                finally
                {
                    socket.Dispose();
                }
            }, stopping);
        }
    }

    /// <summary>
    /// Forwards the raw query bytes upstream (UDP, falling back to TCP on
    /// truncation) and returns the raw upstream response, or null when
    /// the upstream is unavailable.
    /// </summary>
    private async Task<byte[]?> ForwardAsync(
        byte[] query,
        bool useTcp,
        CancellationToken stopping)
    {
        if (!UpstreamAvailable)
        {
            return null;
        }

        QueriesForwarded++;

        using UdpClient upstream = new();
        upstream.Connect(_upstream);

        try
        {
            await upstream.SendAsync(query, stopping);
            UdpReceiveResult response = await ReceiveWithTimeoutAsync(
                upstream,
                TimeSpan.FromSeconds(5),
                stopping);

            bool truncated =
                response.Buffer.Length > 12
                && (response.Buffer[2] & 0x02) != 0;

            if (truncated && !useTcp)
            {
                return await ForwardOverTcpAsync(query, stopping);
            }

            return response.Buffer;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            if (useTcp)
            {
                return null;
            }

            try
            {
                return await ForwardOverTcpAsync(query, stopping);
            }
            catch
            {
                return null;
            }
        }
    }

    private static async Task<UdpReceiveResult> ReceiveWithTimeoutAsync(
        UdpClient client,
        TimeSpan timeout,
        CancellationToken stopping)
    {
        CancellationTokenSource linked =
            CancellationTokenSource.CreateLinkedTokenSource(stopping);
        linked.CancelAfter(timeout);

        try
        {
            return await client.ReceiveAsync(linked.Token);
        }
        finally
        {
            linked.Dispose();
        }
    }

    private async Task<byte[]?> ForwardOverTcpAsync(
        byte[] query,
        CancellationToken stopping)
    {
        using TcpClient tcp = new();
        await tcp.ConnectAsync(_upstream.Address, _upstream.Port, stopping);
        await using NetworkStream stream = tcp.GetStream();

        byte[] prefixed = PrefixTcpMessage(query);
        await stream.WriteAsync(prefixed, stopping);

        byte[] lengthPrefix = new byte[2];
        await ReadExactlyAsync(stream, lengthPrefix, stopping);
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);

        byte[] response = new byte[length];
        await ReadExactlyAsync(stream, response, stopping);

        return response;
    }

    private static byte[] PrefixTcpMessage(byte[] message)
    {
        byte[] prefixed = new byte[message.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(
            prefixed,
            (ushort)message.Length);
        message.CopyTo(prefixed, 2);
        return prefixed;
    }

    private static async Task ReadExactlyAsync(
        NetworkStream stream,
        byte[] buffer,
        CancellationToken stopping)
    {
        int read = 0;

        while (read < buffer.Length)
        {
            int received = await stream.ReadAsync(
                buffer.AsMemory(read),
                stopping);

            if (received <= 0)
            {
                throw new IOException("stream closed mid-read");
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
        return MinimalDnsParser.ReadName(query, ref offset);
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
            try { await _udpLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }

        if (_tcpLoop is not null)
        {
            try { await _tcpLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }

        _stopping?.Dispose();
    }
}
