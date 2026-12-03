using PathVeer.Core.Networking;
using PathVeer.Service;
using PathVeer.Testing.Networking;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace PathVeer.Service.Tests;

/// <summary>
/// Composition-root tests for the shared upstream proxy transport policy
/// (Phase 2). These exercise the ACTUAL service registrations — the named
/// HttpClient clients the Service uses for prefix update checks and Cloud
/// communication — against local proxy fixtures, proving real traffic
/// traversal and preserving client-specific security contracts.
///
/// Local routing, IPC, and the Windows routing runtime are untouched by
/// this policy; these tests do not exercise them.
/// </summary>
public sealed class UpstreamProxyCompositionTests : IDisposable
{
    // Deliberately unresolvable locally: if any client resolved the
    // hostname itself, the request would fail with a DNS error instead of
    // traversing the SOCKS fixture, which maps it onto the local target.
    private const string FakeDomain = "pathveer-composition.invalid";

    private readonly string _dataDirectory;
    private readonly LocalHttpTargetServer _target = new();

    public UpstreamProxyCompositionTests()
    {
        _dataDirectory = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.CompositionTests",
            Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(_dataDirectory);

        _target.Start();
    }

    public void Dispose()
    {
        _target.DisposeAsync().AsTask().GetAwaiter().GetResult();

        try
        {
            if (Directory.Exists(_dataDirectory))
            {
                Directory.Delete(_dataDirectory, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort temp cleanup.
        }
    }

    private ServiceProvider BuildProvider(
        IReadOnlyDictionary<string, string?> configuration)
    {
        IConfiguration config =
            new ConfigurationBuilder()
                .AddInMemoryCollection(configuration)
                .Build();

        ServiceCollection services = new();
        services.AddLogging();
        services.AddPathVeerServiceComposition(
            config,
            _dataDirectory);

        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true
            });
    }

    [Fact]
    public async Task DefaultConfiguration_SystemMode_ClientsReachTargetsDirectly()
    {
        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>());

        IHttpClientFactory factory =
            provider.GetRequiredService<IHttpClientFactory>();

        using HttpClient client =
            factory.CreateClient("prefix-update-check");

        string body = await client.GetStringAsync(
            $"{_target.BaseUrl}/");

        Assert.Equal("PATHVEER-FINAL", body);
        Assert.Equal(1, _target.Hits.GetValueOrDefault("/"));
    }

    [Fact]
    public async Task Socks5Configuration_PrefixUpdateCheckClient_TraversesProxy()
    {
        await using LocalSocks5ProxyFixture proxy = new(
            (host, _) => host == FakeDomain
                ? new IPEndPoint(IPAddress.Loopback, _target.Port)
                : null);
        proxy.Start();

        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = proxy.Port.ToString()
            });

        IHttpClientFactory factory =
            provider.GetRequiredService<IHttpClientFactory>();

        using HttpClient client =
            factory.CreateClient("prefix-update-check");

        string body = await client.GetStringAsync(
            $"http://{FakeDomain}:{_target.Port}/");

        Assert.Equal("PATHVEER-FINAL", body);
        Assert.Equal(1, _target.Hits.GetValueOrDefault("/"));

        LocalSocks5ProxyFixture.Socks5ConnectRequest request =
            Assert.Single(proxy.Requests);

        Assert.Equal(0x03, request.AddressType);
        Assert.Equal(FakeDomain, request.Host);
    }

    [Fact]
    public async Task Socks5Configuration_UnreachableProxy_NoSilentDirectFallback()
    {
        int deadPort = GetFreePort();

        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = deadPort.ToString()
            });

        IHttpClientFactory factory =
            provider.GetRequiredService<IHttpClientFactory>();

        using HttpClient client =
            factory.CreateClient("prefix-update-check");

        await Assert.ThrowsAnyAsync<Exception>(
            () => client.GetStringAsync($"{_target.BaseUrl}/"));

        // The target must never be contacted directly.
        Assert.Equal(0, _target.Hits.GetValueOrDefault("/"));
    }

    [Theory]
    [InlineData(false)] // no config -> System mode -> HttpClientHandler
    [InlineData(true)]  // Socks5 mode -> SocketsHttpHandler
    public async Task CloudClient_NeverFollowsRedirects_RegardlessOfPolicy(
        bool useSocks5)
    {
        Dictionary<string, string?> configuration = [];

        LocalSocks5ProxyFixture? proxy = null;

        try
        {
            if (useSocks5)
            {
                proxy = new LocalSocks5ProxyFixture(
                    (_, _) => new IPEndPoint(
                        IPAddress.Loopback,
                        _target.Port));
                proxy.Start();

                configuration["UpstreamProxy:Mode"] = "Socks5";
                configuration["UpstreamProxy:Host"] = "127.0.0.1";
                configuration["UpstreamProxy:Port"] =
                    proxy.Port.ToString();
            }

            await using ServiceProvider provider = BuildProvider(
                configuration);

            IHttpClientFactory factory =
                provider.GetRequiredService<IHttpClientFactory>();

            using HttpClient client =
                factory.CreateClient("pathveer-cloud");

            using HttpResponseMessage response = await client.GetAsync(
                $"{_target.BaseUrl}/redirect");

            // The 3xx must surface; the device credential is never
            // forwarded to a redirected host.
            Assert.Equal(
                System.Net.HttpStatusCode.Found,
                response.StatusCode);
            Assert.Equal(0, _target.Hits.GetValueOrDefault("/"));

            if (proxy is not null)
            {
                Assert.Single(proxy.Requests);
            }
        }
        finally
        {
            if (proxy is not null)
            {
                await proxy.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task InvalidProxyConfiguration_CompositionSucceeds_AndRequestsAreBlocked()
    {
        // Phase 3B: invalid configuration no longer fails composition —
        // the Service stays up and affected requests are blocked with
        // actionable diagnostics (see UpstreamProxyFailureIsolationTests).
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "HttpProxy",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "0"
            });

        UpstreamProxyTransportPolicy policy =
            provider.GetRequiredService<UpstreamProxyTransportPolicy>();

        Assert.False(policy.IsValid);

        using HttpMessageHandler handler = policy.CreateHandler();
        using HttpClient client = new(handler);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.GetAsync("https://cloud.pathveer.invalid/"));
    }

    [Fact]
    public void ValidSocks5Configuration_PolicyResolvesFromContainer()
    {
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "10808"
            });

        UpstreamProxyTransportPolicy policy =
            provider.GetRequiredService<UpstreamProxyTransportPolicy>();

        UpstreamProxyOptions options = policy.Options
            ?? throw new InvalidOperationException(
                "Expected a valid policy with parsed options.");

        Assert.Equal(UpstreamProxyMode.Socks5Proxy, options.Mode);
        Assert.Equal("127.0.0.1", options.Host);
        Assert.Equal(10808, options.Port);

        using HttpMessageHandler handler = policy.CreateHandler();
        Assert.IsNotType<HttpClientHandler>(handler);
    }

    private static int GetFreePort()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}
