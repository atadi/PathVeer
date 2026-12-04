using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using PathVeer.Core.Domains.DnsWire;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// Test fixture: scripted DNS upstream (UDP+TCP) with A/AAAA/CNAME
/// records, TTLs, truncation and refuse modes. Deterministic — no
/// Internet involved. Mirrors the Phase 3E.1 prototype fixture.
/// </summary>
public sealed class ScriptedUpstreamStub : IAsyncDisposable
{
    private readonly Dictionary<string, List<DnsAnswerRecord>> _answers =
        new(StringComparer.OrdinalIgnoreCase);

    private UdpClient? _udp;
    private TcpListener? _tcp;
    private CancellationTokenSource? _stopping;
    private Task? _loop;

    public bool Truncate { get; set; }
    public bool Refuse { get; set; }
    public int QueriesServed { get; private set; }

    public IPEndPoint EndPoint { get; }

    public ScriptedUpstreamStub()
    {
        _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        EndPoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
    }

    public void ScriptAnswer(
        string name,
        params (string RecordName, ushort Type, uint Ttl, byte[] Rdata)[] records)
    {
        _answers[name.TrimEnd('.')] = records
            .Select(r => new DnsAnswerRecord(r.RecordName, r.Type, r.Ttl, r.Rdata))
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
            catch
            {
                return;
            }

            _ = Task.Run(() => HandleAsync(received.Buffer, received.RemoteEndPoint, stopping));
        }
    }

    private async Task HandleAsync(byte[] query, IPEndPoint client, CancellationToken stopping)
    {
        QueriesServed++;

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

    private byte[] Respond(byte[] query)
    {
        QueriesServed++;

        if (Refuse)
        {
            byte[] refused = (byte[])query.Clone();
            refused[2] |= 0x80;
            refused[3] = (byte)((refused[3] & 0xF0) | 0x05);
            return refused;
        }

        int offset = 12;
        string? question = DnsMessageReader.TryReadName(query, ref offset);

        if (question is null || offset + 2 > query.Length)
        {
            return query;
        }

        ushort type = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(offset));

        if (!_answers.TryGetValue(question.TrimEnd('.'), out List<DnsAnswerRecord>? records))
        {
            return MinimalResponse(query, question, type, []);
        }

        return MinimalResponse(query, question, type, records, Truncate);
    }

    private static byte[] MinimalResponse(
        byte[] query,
        string question,
        ushort type,
        IReadOnlyList<DnsAnswerRecord> records,
        bool truncate = false)
    {
        using MemoryStream m = new();

        m.WriteByte(query[0]);
        m.WriteByte(query[1]);
        m.WriteByte((byte)(0x81 | (truncate ? 0x02 : 0x00)));
        m.WriteByte(0x80);
        m.WriteByte(0);
        m.WriteByte(1);
        m.WriteByte(0);
        m.WriteByte((byte)records.Count);
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(0);
        m.WriteByte(0);

        foreach (string label in question.Split('.'))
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
        m.WriteByte((byte)(type >> 8));
        m.WriteByte((byte)(type & 0xFF));
        m.WriteByte(0);
        m.WriteByte(1);

        foreach (DnsAnswerRecord record in records)
        {
            foreach (string label in record.Name.Split('.'))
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
            m.WriteByte((byte)(record.Type >> 8));
            m.WriteByte((byte)(record.Type & 0xFF));
            m.WriteByte(0);
            m.WriteByte(1);
            byte[] ttl = BitConverter.GetBytes(record.Ttl);
            Array.Reverse(ttl);
            m.Write(ttl);
            m.WriteByte(0);
            m.WriteByte((byte)record.Rdata.Length);
            m.Write(record.Rdata);
        }

        return m.ToArray();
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
            catch
            {
                return;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await using NetworkStream stream = new(socket, ownsSocket: true);
                    byte[] prefix = new byte[2];
                    await ReadExactly(stream, prefix, stopping);
                    int length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
                    byte[] payload = new byte[length];
                    await ReadExactly(stream, payload, stopping);

                    byte[] response = Respond(payload);
                    byte[] prefixed = new byte[response.Length + 2];
                    BinaryPrimitives.WriteUInt16BigEndian(prefixed, (ushort)response.Length);
                    response.CopyTo(prefixed, 2);

                    await stream.WriteAsync(prefixed, stopping);
                }
                catch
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

    private static async Task ReadExactly(NetworkStream stream, byte[] buffer, CancellationToken stopping)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int received = await stream.ReadAsync(buffer.AsMemory(read), stopping);
            if (received <= 0)
            {
                throw new IOException("fixture stream closed");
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
