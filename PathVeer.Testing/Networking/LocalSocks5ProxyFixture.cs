using System.Net;
using System.Net.Sockets;

namespace PathVeer.Testing.Networking;

/// <summary>
/// Minimal RFC 1928 SOCKS5 proxy fixture over a raw TcpListener.
///
/// Completes the no-auth greeting, records every CONNECT request
/// (address type + host string + port), then either forwards the tunnel
/// to a destination resolved by the injected resolver, or replies with a
/// configured failure code.
///
/// The resolver is what lets tests map a deliberately unresolvable domain
/// name (proving the client sent the hostname to the proxy instead of
/// resolving it locally) onto a local target server.
/// </summary>
public sealed class LocalSocks5ProxyFixture : IAsyncDisposable
{
    /// <summary>A recorded CONNECT request.</summary>
    public sealed record Socks5ConnectRequest(
        byte AddressType,
        string Host,
        int Port);

    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stopping = new();
    private readonly Func<string, int, IPEndPoint?> _resolveDestination;
    private Task? _acceptLoop;
    private readonly List<Socks5ConnectRequest> _requests = [];

    /// <summary>
    /// <paramref name="resolveDestination"/> receives the CONNECT host and
    /// port (the host string exactly as the client sent it). Return the
    /// local endpoint to tunnel to, or null to reply with
    /// <see cref="UnreachableReplyCode"/> (host unreachable).
    /// </summary>
    public LocalSocks5ProxyFixture(
        Func<string, int, IPEndPoint?>? resolveDestination = null)
    {
        _resolveDestination = resolveDestination ?? ((_, _) => null);
        _listener = new TcpListener(IPAddress.Loopback, 0);
    }

    public byte UnreachableReplyCode { get; set; } = 0x04;

    public int Port { get; private set; }

    public IReadOnlyList<Socks5ConnectRequest> Requests => _requests;

    public void Start()
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_stopping.IsCancellationRequested)
        {
            Socket socket;

            try
            {
                socket = await _listener.AcceptSocketAsync(
                    _stopping.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (SocketException)
            {
                return;
            }

            _ = Task.Run(
                () => HandleConnectionAsync(socket),
                _stopping.Token);
        }
    }

    private async Task HandleConnectionAsync(Socket socket)
    {
        try
        {
            await using NetworkStream stream = new(socket, ownsSocket: true);

            // Greeting: expect VER=5, NMETHODS, METHOD=0x00.
            byte[] greeting = await ReadExactlyAsync(stream, 3);

            if (greeting[0] != 0x05
                || greeting[2] != 0x00)
            {
                return;
            }

            await stream.WriteAsync(
                new byte[] { 0x05, 0x00 }.AsMemory(0, 2));

            // CONNECT request: VER, CMD, RSV, ATYP, addr, port.
            byte[] head = await ReadExactlyAsync(stream, 4);

            if (head[0] != 0x05 || head[1] != 0x01)
            {
                return;
            }

            byte addressType = head[3];

            (string host, byte[] addressBytes) = addressType switch
            {
                0x01 => ReadIpv4Async(stream).GetAwaiter().GetResult(),
                0x04 => ReadIpv6Async(stream).GetAwaiter().GetResult(),
                0x03 => ReadDomainAsync(stream).GetAwaiter().GetResult(),
                _ => throw new InvalidOperationException(
                    $"Unexpected ATYP 0x{addressType:X2} in test fixture.")
            };

            byte[] portBytes = await ReadExactlyAsync(stream, 2);
            int port = (portBytes[0] << 8) | portBytes[1];

            lock (_requests)
            {
                _requests.Add(
                    new Socks5ConnectRequest(
                        addressType,
                        host,
                        port));
            }

            IPEndPoint? destination =
                _resolveDestination(host, port);

            if (destination is null)
            {
                await stream.WriteAsync(
                    new byte[]
                    {
                        0x05,
                        UnreachableReplyCode,
                        0x00,
                        0x01,
                        0, 0, 0, 0,
                        0, 0
                    }.AsMemory(0, 10));
                return;
            }

            // Success reply: BND.ADDR 0.0.0.0, BND.PORT 0.
            await stream.WriteAsync(
                new byte[]
                {
                    0x05, 0x00, 0x00, 0x01,
                    0, 0, 0, 0,
                    0, 0
                }.AsMemory(0, 10));

            using Socket upstream = new(SocketType.Stream, ProtocolType.Tcp);
            await upstream.ConnectAsync(destination);

            await using NetworkStream upstreamStream =
                new(upstream, ownsSocket: true);

            await PumpAsync(socket, upstream, stream, upstreamStream);
        }
        catch (Exception)
        {
            // Fixture failures surface through the client side.
        }
        finally
        {
            socket.Dispose();
        }
    }

    private static async Task<(string, byte[])> ReadIpv4Async(
        NetworkStream stream)
    {
        byte[] bytes = await ReadExactlyAsync(stream, 4);
        return (new IPAddress(bytes).ToString(), bytes);
    }

    private static async Task<(string, byte[])> ReadIpv6Async(
        NetworkStream stream)
    {
        byte[] bytes = await ReadExactlyAsync(stream, 16);
        return (new IPAddress(bytes).ToString(), bytes);
    }

    private static async Task<(string, byte[])> ReadDomainAsync(
        NetworkStream stream)
    {
        byte[] length = await ReadExactlyAsync(stream, 1);
        byte[] bytes = await ReadExactlyAsync(stream, length[0]);
        return (System.Text.Encoding.ASCII.GetString(bytes), bytes);
    }

    private static async Task<byte[]> ReadExactlyAsync(
        NetworkStream stream,
        int count)
    {
        byte[] buffer = new byte[count];
        int read = 0;

        while (read < count)
        {
            int received = await stream.ReadAsync(
                buffer.AsMemory(read));

            if (received <= 0)
            {
                throw new InvalidOperationException(
                    "Test SOCKS5 fixture: connection closed mid-request.");
            }

            read += received;
        }

        return buffer;
    }

    private static async Task PumpAsync(
        Socket clientSocket,
        Socket upstreamSocket,
        NetworkStream client,
        NetworkStream upstream)
    {
        Task clientToUpstream = client.CopyToAsync(upstream);
        Task upstreamToClient = upstream.CopyToAsync(client);

        await Task.WhenAny(clientToUpstream, upstreamToClient);

        try { clientSocket.Shutdown(SocketShutdown.Both); }
        catch { }
        try { upstreamSocket.Shutdown(SocketShutdown.Both); }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        _stopping.Cancel();
        _listener.Stop();

        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch
            {
                // Best-effort shutdown.
            }
        }

        _stopping.Dispose();
    }
}
