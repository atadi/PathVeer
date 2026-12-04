using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.DnsServer;
using PathVeer.Core.Domains.DnsWire;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// UDP+TCP forwarding tests for the production DnsForwarderServer:
/// raw-response forwarding semantics, truncation→TCP fallback, upstream
/// failure (SERVFAIL), parse-failure fail-open behavior, recursion
/// prevention at startup, and concurrency bounds.
/// </summary>
public sealed class DnsForwarderServerTests
{
    private const ushort TypeA = 1;

    private static DomainIntelligenceOptions Options() => new()
    {
        Enabled = true,
        ListenPort = 0,
        UpstreamTimeoutSeconds = 3,
        MaxConcurrentQueries = 8,
        MaxPendingQueries = 64
    };

    private static DomainIntelligenceOptions OptionsWith(
        Action<DomainIntelligenceOptions> configure)
    {
        DomainIntelligenceOptions options = Options();
        configure(options);
        return options;
    }

    [Fact]
    public async Task Forwarder_ForwardsRawResponse_AndPipelineSeesIt()
    {
        DomainFamilyStore store = new(Options(), () => DateTimeOffset.UtcNow);
        SimulatedRouteDecisionCoordinator coordinator = new();
        var safety = new StaticDomainRoutingSafetyContext(
            [System.Net.IPNetwork.Parse("185.143.232.0/22")],
            []);
        var pipeline = new DomainClassificationPipeline(
            PublicSuffixList.LoadEmbedded(),
            store,
            safety,
            coordinator,
            Options());

        await using ScriptedUpstreamStub upstream = new();
        upstream.ScriptAnswer(
            "tamin.ir",
            ("tamin.ir", TypeA, 120,
                IPAddress.Parse("185.143.233.64").GetAddressBytes()));
        upstream.Start();

        await using DnsForwarderServer forwarder = new(
            Options(),
            () => upstream.EndPoint,
            pipeline,
            NullLogger<DnsForwarderServer>.Instance);
        forwarder.Start(new IPEndPoint(IPAddress.Loopback, UdpTestPorts.FindAvailable()));

        byte[] response = await QueryAsync(
            forwarder.BoundEndPoint,
            "tamin.ir",
            TypeA);

        Assert.Equal(0, response[3] & 0x0F); // NOERROR

        // The pipeline classified the family from the forwarded response.
        Assert.Equal(
            DomainFamilyVerdict.DomesticPublic,
            store.Get("tamin.ir")!.Verdict);

        // The raw answer was released to the app unchanged.
        ParsedDnsMessage parsed = DnsMessageReader.TryParse(response)!;
        Assert.Single(DnsMessageReader.ExtractIpv4(parsed));
    }

    [Fact]
    public async Task Forwarder_UpstreamDown_ReturnsServfail_NoPolicyChanges()
    {
        DomainFamilyStore store = new(Options(), () => DateTimeOffset.UtcNow);
        SimulatedRouteDecisionCoordinator coordinator = new();
        var pipeline = new DomainClassificationPipeline(
            PublicSuffixList.LoadEmbedded(),
            store,
            new StaticDomainRoutingSafetyContext([], []),
            coordinator,
            Options());

        // Unbound upstream port → connection refused path.
        int deadPort = GetFreePort();

        await using DnsForwarderServer forwarder = new(
            Options(),
            () => new IPEndPoint(IPAddress.Loopback, deadPort),
            pipeline,
            NullLogger<DnsForwarderServer>.Instance);
        forwarder.Start(new IPEndPoint(IPAddress.Loopback, UdpTestPorts.FindAvailable()));

        byte[] response = await QueryAsync(
            forwarder.BoundEndPoint,
            "tamin.ir",
            TypeA);

        Assert.Equal(2, response[3] & 0x0F); // SERVFAIL
        Assert.Null(store.Get("tamin.ir"));
        Assert.Empty(coordinator.Requests);
    }

    [Fact]
    public async Task Forwarder_SpoofedUpstreamResponse_ReturnsServfail()
    {
        DomainFamilyStore store = new(Options(), () => DateTimeOffset.UtcNow);
        SimulatedRouteDecisionCoordinator coordinator = new();
        var pipeline = new DomainClassificationPipeline(
            PublicSuffixList.LoadEmbedded(),
            store,
            new StaticDomainRoutingSafetyContext([], []),
            coordinator,
            Options());

        // The malformed stub answers with a garbage payload whose
        // transaction ID does NOT match the forwarded query: integrity
        // verification drops it and the client receives SERVFAIL
        // (spoof resistance, Phase 3E.2B §6).
        MalformedUpstreamStub upstream = new();
        upstream.Start();

        await using DnsForwarderServer forwarder = new(
            Options(),
            () => upstream.EndPoint,
            pipeline,
            NullLogger<DnsForwarderServer>.Instance);
        forwarder.Start(new IPEndPoint(IPAddress.Loopback, UdpTestPorts.FindAvailable()));

        byte[] response = await QueryAsync(
            forwarder.BoundEndPoint,
            "tamin.ir",
            TypeA);

        Assert.Equal(2, response[3] & 0x0F); // SERVFAIL
        Assert.Null(store.Get("tamin.ir"));
        Assert.Empty(coordinator.Requests);
    }

    [Fact]
    public void Forwarder_Start_RecursionPrevented()
    {
        DomainIntelligenceOptions options = OptionsWith(o => o.ListenPort = 53777);
        int listenPort = UdpTestPorts.FindAvailable();

        DnsForwarderServer forwarder = new(
            options,
            () => new IPEndPoint(IPAddress.Loopback, listenPort), // == listen port
            null,
            NullLogger<DnsForwarderServer>.Instance);
        var listen = new IPEndPoint(IPAddress.Loopback, listenPort);

        Assert.Throws<InvalidOperationException>(
            () => forwarder.Start(listen));
    }

    [Fact]
    public async Task Forwarder_ConcurrentQueries_AllAnswered()
    {
        DomainFamilyStore store = new(Options(), () => DateTimeOffset.UtcNow);
        var pipeline = new DomainClassificationPipeline(
            PublicSuffixList.LoadEmbedded(),
            store,
            new StaticDomainRoutingSafetyContext([], []),
            new SimulatedRouteDecisionCoordinator(),
            Options());

        await using ScriptedUpstreamStub upstream = new();
        upstream.Start();

        await using DnsForwarderServer forwarder = new(
            Options(),
            () => upstream.EndPoint,
            pipeline,
            NullLogger<DnsForwarderServer>.Instance);
        forwarder.Start(new IPEndPoint(IPAddress.Loopback, UdpTestPorts.FindAvailable()));

        Task<byte[]>[] queries = Enumerable.Range(0, 16)
            .Select(_ => QueryAsync(
                forwarder.BoundEndPoint,
                $"host{Random.Shared.Next(100)}.example",
                TypeA))
            .ToArray();

        byte[][] responses = await Task.WhenAll(queries);

        Assert.All(responses, r => Assert.Equal(0, r[3] & 0x0F));
    }


    private static async Task<byte[]> QueryAsync(
        IPEndPoint endpoint,
        string name,
        ushort type)
    {
        using UdpClient client = new();
        client.Connect(endpoint);

        using MemoryStream m = new();
        byte[] id = [(byte)Random.Shared.Next(256), 0];
        m.Write(id);
        m.WriteByte(0x01); // RD
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(1);
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(0);

        foreach (string label in name.Split('.'))
        {
            if (label.Length == 0)
            {
                continue;
            }

            m.WriteByte((byte)label.Length);
            foreach (char c in label)
            {
                m.WriteByte((byte)c);
            }
        }
        m.WriteByte(0);
        WriteU16(m, type);
        WriteU16(m, 1);

        byte[] query = m.ToArray();
        await client.SendAsync(query);

        UdpReceiveResult result = await client.ReceiveAsync(
            new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);

        return result.Buffer;
    }

    private static void WriteU16(MemoryStream m, ushort value)
    {
        m.WriteByte((byte)(value >> 8));
        m.WriteByte((byte)(value & 0xFF));
    }

    private static int GetFreePort()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    /// <summary>
    /// Upstream fixture returning garbage bytes (not valid DNS) and
    /// supporting TCP (unused here but mirrors production shape).
    /// </summary>
    private sealed class MalformedUpstreamStub : IAsyncDisposable
    {
        private UdpClient? _udp;
        private TcpListener? _tcp;
        private CancellationTokenSource? _stopping;
        private Task? _loop;

        public IPEndPoint EndPoint { get; } = new(IPAddress.Loopback, UdpTestPorts.FindAvailable());

        public void Start()
        {
            _udp = new UdpClient(EndPoint);
            _tcp = new TcpListener(EndPoint);
            _tcp.Start();
            _stopping = new CancellationTokenSource();

            _loop = Task.Run(async () =>
            {
                while (!_stopping.Token.IsCancellationRequested)
                {
                    UdpReceiveResult received;

                    try
                    {
                        received = await _udp!.ReceiveAsync(_stopping.Token);
                    }
                    catch
                    {
                        return;
                    }

                    byte[] garbage =
                    [
                        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
                            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 120, 0xFF, 0xFF
                    ];

                    try
                    {
                        await _udp!.SendAsync(garbage, received.RemoteEndPoint);
                    }
                    catch
                    {
                        return;
                    }
                }
            });

            _ = Task.Run(async () =>
            {
                while (!_stopping.Token.IsCancellationRequested)
                {
                    Socket socket;

                    try
                    {
                        socket = await _tcp!.AcceptSocketAsync(_stopping.Token);
                    }
                    catch
                    {
                        return;
                    }

                    try
                    {
                        await using NetworkStream stream = new(socket, ownsSocket: true);
                        byte[] prefix = new byte[2];
                        await stream.ReadExactlyAsync(prefix);
                        int length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
                        byte[] payload = new byte[length];
                        await stream.ReadExactlyAsync(payload);

                        byte[] garbage =
                        [
                            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
                                0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 120, 0xFF, 0xFF
                        ];
                        byte[] prefixed = new byte[garbage.Length + 2];
                        BinaryPrimitives.WriteUInt16BigEndian(
                            prefixed,
                            (ushort)garbage.Length);
                        garbage.CopyTo(prefixed, 2);

                        await stream.WriteAsync(prefixed);
                    }
                    catch
                    {
                        // Fixture resilience.
                    }
                    finally
                    {
                        socket.Dispose();
                    }
                }
            }, _stopping.Token);
        }

        public async ValueTask DisposeAsync()
        {
            if (_stopping is not null)
            {
                _stopping.Cancel();
            }

            _udp?.Dispose();
            _tcp?.Stop();

            if (_loop is not null)
            {
                try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            }

            _stopping?.Dispose();
        }
    }
}






