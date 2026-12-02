using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PathVeer.Testing.Networking;

/// <summary>
/// Minimal local HTTP origin server over a raw TcpListener (no HttpListener
/// URLACL requirements). Routes:
///   GET /          -> 200 "PATHVEER-FINAL"
///   GET /redirect  -> 302 with Location: /
///   anything else  -> 404
/// Every request head is counted per absolute path.
/// Responses are sent with Connection: close; the connection closes after
/// each response to keep the fixture stateless.
/// </summary>
public sealed class LocalHttpTargetServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stopping = new();
    private Task? _acceptLoop;
    private readonly Dictionary<string, int> _hits = [];

    public LocalHttpTargetServer()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
    }

    public int Port { get; private set; }

    public string BaseUrl => $"http://127.0.0.1:{Port}";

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

            string requestHead = await ReadHeadAsync(stream);

            string path = ParsePath(requestHead);

            lock (_hits)
            {
                _hits[path] = _hits.GetValueOrDefault(path) + 1;
            }

            if (path == "/redirect")
            {
                await WriteResponseAsync(
                    stream,
                    "HTTP/1.1 302 Found\r\n" +
                    "Location: /\r\n" +
                    "Content-Length: 0\r\n" +
                    "Connection: close\r\n" +
                    "\r\n");
                return;
            }

            if (path == "/")
            {
                await WriteResponseAsync(
                    stream,
                    "HTTP/1.1 200 OK\r\n" +
                    "Content-Type: text/plain\r\n" +
                    "Connection: close\r\n" +
                    "\r\n" +
                    "PATHVEER-FINAL");
                return;
            }

            await WriteResponseAsync(
                stream,
                "HTTP/1.1 404 Not Found\r\n" +
                "Content-Length: 0\r\n" +
                "Connection: close\r\n" +
                "\r\n");
        }
        catch (Exception)
        {
            // Fixture connection failures are not test failures; the client
            // side surfaces transport problems to the test assertion.
        }
        finally
        {
            socket.Dispose();
        }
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

            if (head.Length >= 4
                && head.ToString()[^4..] == "\r\n\r\n")
            {
                break;
            }
        }

        return head.ToString();
    }

    private static string ParsePath(string requestHead)
    {
        string requestLine = requestHead
            .Split("\r\n")[0]
            .TrimEnd();

        string[] parts = requestLine.Split(' ');

        return parts.Length >= 2
            ? new Uri(parts[1], UriKind.RelativeOrAbsolute)
                .IsAbsoluteUri
                ? new Uri(parts[1]).AbsolutePath
                : parts[1].Split('?')[0]
            : "/";
    }

    private static async Task WriteResponseAsync(
        NetworkStream stream,
        string response)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(response);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();
    }

    public async ValueTask DisposeAsync()
    {
        _stopping.Cancel();
        _listener.Stop();

        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop.WaitAsync(
                    TimeSpan.FromSeconds(2));
            }
            catch
            {
                // Best-effort shutdown.
            }
        }

        _stopping.Dispose();
    }
}
