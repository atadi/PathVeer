using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DomainRoutingPoc.DnsWire;

namespace DomainRoutingPoc.DnsServer;

/// <summary>
/// Controlled upstream DNS fixture: a scripted UDP **and TCP** server that
/// answers each query name with preprogrammed records (A/AAAA/CNAME with
/// TTLs), optionally truncating to force TCP, refusing or delaying.
/// Deterministic — no real Internet involved.
/// </summary>
public sealed class StubUpstreamDnsServer : IAsyncDisposable
{
    private readonly Dictionary<string, List<MinimalDnsResponseBuilder.AnswerRecord>>
        _answers = new(StringComparer.OrdinalIgnoreCase);

    private UdpClient? _udp;
    private TcpListener? _tcp;
    private CancellationTokenSource? _stopping;
    private Task? _loop;

    public bool Truncate { get; set; }
    public bool Refuse { get; set; }
    public TimeSpan ArtificialDelay { get; set; } = TimeSpan.Zero;
    public int QueriesServed { get; private set; }

    public IPEndPoint EndPoint { get; }

    public StubUpstreamDnsServer(int port = 0)
    {
        _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        EndPoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
    }

    /// <summary>Preprograms answers for a query name.</summary>
    public void ScriptAnswer(
        string name,
        params (string RecordName, ushort Type, uint Ttl, byte[] Rdata)[] records)
    {
        _answers[name.TrimEnd('.')] = records
            .Select(r => new MinimalDnsResponseBuilder.AnswerRecord(
                r.RecordName, r.Type, r.Ttl, r.Rdata))
            .ToList();
    }

    public void Start()
    {
        _stopping = new CancellationTokenSource();

        _tcp = new TcpListener(EndPoint);
        _tcp.Start();

        _loop = Task.Run(() => LoopAsync(_stopping.Token));
        _ = Task.Run(() => TcpLoopAsync(_stopping.Token));
    }

    private async Task LoopAsync(CancellationToken stopping)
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

            _ = Task.Run(
                () => HandleAsync(received.Buffer, received.RemoteEndPoint, stopping),
                stopping);
        }
    }

    private async Task HandleAsync(byte[] query, IPEndPoint client, CancellationToken stopping)
    {
        try
        {
            QueriesServed++;

            if (ArtificialDelay > TimeSpan.Zero)
            {
                await Task.Delay(ArtificialDelay, stopping);
            }

            if (Refuse)
            {
                byte[] refused = (byte[])query.Clone();
                refused[2] |= 0x80;
                refused[3] = (byte)((refused[3] & 0xF0) | 0x05);
                await _udp!.SendAsync(refused, client, stopping);
                return;
            }

            byte[] response = Respond(query);
            await _udp!.SendAsync(response, client, stopping);
        }
        catch (Exception)
        {
            // Fixture loop resilience.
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
                    await using NetworkStream stream =
                        new(socket, ownsSocket: true);

                    byte[] lengthPrefix = new byte[2];
                    await ReadExactlyAsync(stream, lengthPrefix, stopping);
                    int length = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);

                    byte[] query = new byte[length];
                    await ReadExactlyAsync(stream, query, stopping);

                    byte[] response = Respond(query);
                    byte[] prefixed = Prefixed(response);
                    await stream.WriteAsync(prefixed, stopping);
                }
                catch (Exception)
                {
                    // Fixture resilience.
                }
                finally
                {
                    socket.Dispose();
                }
            }, stopping);
        }
    }

    private byte[] Respond(byte[] query)
    {
        QueriesServed++;

        if (ArtificialDelay > TimeSpan.Zero)
        {
            Task.Delay(ArtificialDelay).GetAwaiter().GetResult();
        }

        if (Refuse)
        {
            byte[] refused = (byte[])query.Clone();
            refused[2] |= 0x80;
            refused[3] = (byte)((refused[3] & 0xF0) | 0x05);
            return refused;
        }

        int offset = 12;
        string question = MinimalDnsParser.ReadName(query, ref offset);

        ushort type =
            (ushort)((query[offset] << 8) | query[offset + 1]);

        if (!_answers.TryGetValue(question.TrimEnd('.'), out List<MinimalDnsResponseBuilder.AnswerRecord>? records))
        {
            return MinimalDnsResponseBuilder.BuildResponse(
                (ushort)((query[0] << 8) | query[1]),
                question,
                type,
                []);
        }

        return MinimalDnsResponseBuilder.BuildResponse(
            (ushort)((query[0] << 8) | query[1]),
            question,
            type,
            records,
            truncated: Truncate);
    }

    private static byte[] Prefixed(byte[] message)
    {
        byte[] prefixed = new byte[message.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(prefixed, (ushort)message.Length);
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
            int received = await stream.ReadAsync(buffer.AsMemory(read), stopping);

            if (received <= 0)
            {
                throw new IOException("fixture stream closed mid-read");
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

        if (_loop is not null)
        {
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }

        _stopping?.Dispose();
    }
}


