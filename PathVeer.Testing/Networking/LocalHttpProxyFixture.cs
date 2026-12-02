using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PathVeer.Testing.Networking;

/// <summary>
/// Minimal local HTTP proxy fixture over a raw TcpListener.
///
/// Supports absolute-form plain-HTTP requests (exactly what HttpClient
/// sends through an HTTP proxy for http:// targets). CONNECT requests are
/// rejected with 502 (tests use plain-HTTP targets through the proxy).
/// Every forwarded request is counted by absolute path, so tests can
/// prove which destination received traffic.
/// </summary>
public sealed class LocalHttpProxyFixture : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stopping = new();
    private Task? _acceptLoop;
    private readonly Dictionary<string, int> _hits = [];

    public LocalHttpProxyFixture()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
    }

    public int Port { get; private set; }

    public IReadOnlyDictionary<string, int> Hits => _hits;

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

            string head = await ReadHeadAsync(stream);

            string requestLine = head.Split("\r\n")[0].TrimEnd();
            string[] parts = requestLine.Split(' ');

            if (parts.Length < 2 || parts[0] == "CONNECT")
            {
                await WriteResponseAsync(
                    stream,
                    "HTTP/1.1 502 Not supported by test fixture\r\n" +
                    "Content-Length: 0\r\n" +
                    "\r\n");
                return;
            }

            if (!Uri.TryCreate(parts[1], UriKind.Absolute, out Uri? target))
            {
                await WriteResponseAsync(
                    stream,
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                return;
            }

            lock (_hits)
            {
                string path = target.AbsolutePath;
                _hits[path] = _hits.GetValueOrDefault(path) + 1;
            }

            // Rewrite the request line to origin-form and forward.
            string rewritten =
                $"{parts[0]} {target.PathAndQuery} HTTP/1.1\r\n" +
                string.Join(
                    "\r\n",
                    head.Split("\r\n").Skip(1).Where(l => l.Length > 0)
                        .Where(l => !l.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase)))
                + "\r\n\r\n";

            using Socket upstream = new(SocketType.Stream, ProtocolType.Tcp);
            await upstream.ConnectAsync(
                new IPEndPoint(await ResolveAsync(target.Host, target.Port), target.Port));

            await using NetworkStream upstreamStream =
                new(upstream, ownsSocket: true);

            byte[] requestBytes = Encoding.ASCII.GetBytes(rewritten);
            await upstreamStream.WriteAsync(requestBytes);

            await PumpAsync(socket, upstream, stream, upstreamStream);
        }
        catch (Exception)
        {
            // Fixture connection failures surface through the client side.
        }
        finally
        {
            socket.Dispose();
        }
    }

    private static async Task<IPAddress> ResolveAsync(
        string host,
        int port)
    {
        if (IPAddress.TryParse(host, out IPAddress? direct))
        {
            return direct;
        }

        IPAddress[] addresses =
            await Dns.GetHostAddressesAsync(host);

        return addresses.First(
            a => a.AddressFamily == AddressFamily.InterNetwork);
    }

    private static async Task<string> ReadHeadAsync(
        NetworkStream stream)
    {
        StringBuilder head = new();

        while (true)
        {
            int b = stream.ReadByte();

            if (b < 0)
            {
                break;
            }

            head.Append((char)b);

            if (head.Length >= 4 && head.ToString()[^4..] == "\r\n\r\n")
            {
                break;
            }
        }

        return head.ToString();
    }

    private static async Task WriteResponseAsync(
        NetworkStream stream,
        string response)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(response);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();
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

        try { clientSocket.Shutdown(SocketShutdown.Both); } catch { }
        try { upstreamSocket.Shutdown(SocketShutdown.Both); } catch { }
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
