using PathVeer.Core.Networking;
using PathVeer.Testing.Networking;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace PathVeer.Core.Tests.Networking;

/// <summary>
/// Behavioral tests for the shared upstream proxy transport policy, using
/// real local target/proxy fixtures to verify actual traffic traversal —
/// not just configuration objects.
/// </summary>
public sealed class UpstreamProxyTransportTests
{
    // Deliberately unresolvable locally: if the handler resolved this
    // hostname itself (local DNS / direct connection), the request would
    // fail with a DNS error instead of reaching the SOCKS fixture, which
    // maps it onto the local target.
    private const string FakeDomain = "pathveer-traversal.invalid";

    [Fact]
    public async Task SystemMode_UsesHttpClientHandlerWithSystemDefaults()
    {
        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(new UpstreamProxyOptions());

        HttpClientHandler httpClientHandler =
            Assert.IsType<HttpClientHandler>(handler);

        // Platform-default proxy semantics, unchanged from legacy behavior.
        Assert.True(httpClientHandler.UseProxy);
        Assert.Null(httpClientHandler.Proxy);
    }

    [Fact]
    public async Task DirectMode_ReachesTargetWithoutProxy()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Direct
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        string body = await client.GetStringAsync(
            $"{target.BaseUrl}/");

        Assert.Equal("PATHVEER-FINAL", body);
        Assert.Equal(1, target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task HttpProxyMode_TrafficTraversesProxy()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();
        await using LocalHttpProxyFixture proxy = new();
        proxy.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.HttpProxy,
                    Host = "127.0.0.1",
                    Port = proxy.Port
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        string body = await client.GetStringAsync(
            $"{target.BaseUrl}/");

        Assert.Equal("PATHVEER-FINAL", body);
        Assert.Equal(1, proxy.Hits.GetValueOrDefault("/"));
        Assert.Equal(1, target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task HttpProxyMode_UnreachableProxy_ThrowsWithoutDirectFallback()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();
        int deadPort = GetFreePort();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.HttpProxy,
                    Host = "127.0.0.1",
                    Port = deadPort
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        await Assert.ThrowsAnyAsync<HttpRequestException>(
            () => client.GetStringAsync($"{target.BaseUrl}/"));

        // The target must never be contacted directly.
        Assert.Equal(0, target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task Socks5Mode_TrafficTraversesProxyWithDomainAddressType()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();
        await using LocalSocks5ProxyFixture proxy = new(
            (host, _) => host == FakeDomain
                ? new IPEndPoint(IPAddress.Loopback, target.Port)
                : null);
        proxy.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = proxy.Port
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        string body = await client.GetStringAsync(
            $"http://{FakeDomain}:{target.Port}/");

        Assert.Equal("PATHVEER-FINAL", body);
        Assert.Equal(1, target.Hits.GetValueOrDefault("/"));

        LocalSocks5ProxyFixture.Socks5ConnectRequest request =
            Assert.Single(proxy.Requests);

        // The hostname went to the proxy as a domain (remote resolution):
        // no local DNS lookup, no direct destination connection.
        Assert.Equal(0x03, request.AddressType);
        Assert.Equal(FakeDomain, request.Host);
    }

    [Fact]
    public async Task Socks5Mode_IpLiteralDestination_UsesIpv4AddressType()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();
        await using LocalSocks5ProxyFixture proxy = new(
            (_, _) => new IPEndPoint(IPAddress.Loopback, target.Port));
        proxy.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = proxy.Port
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        string body = await client.GetStringAsync(
            $"http://127.0.0.1:{target.Port}/");

        Assert.Equal("PATHVEER-FINAL", body);

        LocalSocks5ProxyFixture.Socks5ConnectRequest request =
            Assert.Single(proxy.Requests);

        Assert.Equal(0x01, request.AddressType);
        Assert.Equal("127.0.0.1", request.Host);
    }

    [Fact]
    public async Task Socks5Mode_UnreachableProxy_ThrowsWithoutDirectFallback()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();
        int deadPort = GetFreePort();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = deadPort
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        await Assert.ThrowsAnyAsync<Exception>(
            () => client.GetStringAsync($"{target.BaseUrl}/"));

        Assert.Equal(0, target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task Socks5Mode_ProxyRejectsConnect_Throws()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();

        // A fixture that always refuses the CONNECT (host unreachable).
        await using LocalSocks5ProxyFixture proxy = new();
        proxy.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = proxy.Port
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        await Assert.ThrowsAnyAsync<Exception>(
            () => client.GetStringAsync($"http://127.0.0.1:{target.Port}/"));

        Assert.Equal(0, target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task Socks5Mode_ProxyRequiresAuthentication_ThrowsClearError()
    {
        // A fixture that answers the greeting with "username/password
        // required" (method 0x02), which the transport must reject.
        await using RejectingAuthSocks5Fixture proxy = new();
        proxy.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = proxy.Port
                });

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        Exception exception = await Record.ExceptionAsync(
            () => client.GetStringAsync("http://127.0.0.1:1/"));

        Assert.NotNull(exception);
        Assert.Contains(
            "authentication",
            exception.Message,
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CloudLikeNoRedirect_SystemMode_SurfacesRedirectResponse()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions(),
                allowAutoRedirect: false);

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        using HttpResponseMessage response = await client.GetAsync(
            $"{target.BaseUrl}/redirect");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(0, target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task CloudLikeNoRedirect_Socks5Mode_SurfacesRedirectResponse()
    {
        await using LocalHttpTargetServer target = new();
        target.Start();
        await using LocalSocks5ProxyFixture proxy = new(
            (_, _) => new IPEndPoint(IPAddress.Loopback, target.Port));
        proxy.Start();

        using HttpMessageHandler handler =
            UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = proxy.Port
                },
                allowAutoRedirect: false);

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };

        using HttpResponseMessage response = await client.GetAsync(
            $"{target.BaseUrl}/redirect");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(0, target.Hits.GetValueOrDefault("/"));
        Assert.Single(proxy.Requests);
    }

    [Fact]
    public void CreateHandler_NullOptions_Throws()
    {
        Assert.Throws<ArgumentNullException>(
            () => UpstreamProxyTransport.CreateHandler(null!));
    }

    [Fact]
    public void CreateHandler_InvalidOptions_Throws()
    {
        Assert.Throws<InvalidOperationException>(
            () => UpstreamProxyTransport.CreateHandler(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "",
                    Port = 0
                }));
    }

    private static int GetFreePort()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    /// <summary>SOCKS5 fixture that demands username/password auth.</summary>
    private sealed class RejectingAuthSocks5Fixture : IAsyncDisposable
    {
        private readonly TcpListener _listener =
            new(IPAddress.Loopback, 0);

        public int Port { get; private set; }

        public void Start()
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;

            Task.Run(async () =>
            {
                while (true)
                {
                    Socket socket =
                        await _listener.AcceptSocketAsync();

                    await using NetworkStream stream =
                        new(socket, ownsSocket: true);

                    byte[] greeting = new byte[3];
                    await ReadExactly(stream, greeting);

                    // Server selects username/password (0x02).
                    await stream.WriteAsync(
                        new byte[] { 0x05, 0x02 }.AsMemory(0, 2));
                }
            });
        }

        private static async Task ReadExactly(
            NetworkStream stream,
            byte[] buffer)
        {
            int read = 0;

            while (read < buffer.Length)
            {
                int received = await stream.ReadAsync(
                    buffer.AsMemory(read));

                if (received <= 0)
                {
                    return;
                }

                read += received;
            }
        }

        public ValueTask DisposeAsync()
        {
            _listener.Stop();
            return ValueTask.CompletedTask;
        }
    }
}
