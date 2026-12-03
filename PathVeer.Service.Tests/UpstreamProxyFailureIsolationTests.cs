using PathVeer.Core.Configuration;
using PathVeer.Core.Ipc;
using PathVeer.Core.Networking;
using PathVeer.Service;
using PathVeer.Service.Ipc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using System.Net.Http;

namespace PathVeer.Service.Tests;

/// <summary>
/// Phase 3B failure isolation: invalid upstream proxy configuration must
/// NOT prevent Service composition or local runtime operation, while all
/// affected outbound HTTP requests fail with actionable diagnostics and
/// never fall back to direct or system connectivity.
/// </summary>
public sealed class UpstreamProxyFailureIsolationTests : IDisposable
{
    private readonly string _dataDirectory;

    public UpstreamProxyFailureIsolationTests()
    {
        _dataDirectory = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.FailureIsolationTests",
            Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(_dataDirectory);
    }

    public void Dispose()
    {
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

    [Theory]
    [InlineData("UpstreamProxy:Mode", "v2ray")]            // unparseable mode (bind error)
    [InlineData("UpstreamProxy:Port", "not-a-port")]       // unparseable port (bind error)
    public void InvalidProxyBinding_CompositionSucceedsAndRuntimeResolves(
        string key,
        string value)
    {
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                [key] = value
            });

        // Local runtime pieces are fully constructible and resolvable.
        Assert.NotNull(
            provider.GetRequiredService<DesiredConfigurationService>());
        Assert.NotNull(
            provider.GetRequiredService<NamedPipeCommandServer>());

        UpstreamProxyTransportPolicy policy =
            provider.GetRequiredService<UpstreamProxyTransportPolicy>();

        Assert.False(policy.IsValid);
        Assert.Null(policy.Options);
        Assert.False(policy.DescribeStatus().IsValid);
    }

    [Fact]
    public void InvalidProxyPort_CompositionSucceedsAndRuntimeResolves()
    {
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "0"
            });

        Assert.NotNull(
            provider.GetRequiredService<NamedPipeCommandServer>());

        UpstreamProxyTransportPolicy policy =
            provider.GetRequiredService<UpstreamProxyTransportPolicy>();

        Assert.False(policy.IsValid);
        Assert.Contains(
            "Port",
            policy.ValidationError,
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InvalidConfiguration_BlockedHandlerFailsRequestsWithActionableError()
    {
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "0"
            });

        UpstreamProxyTransportPolicy policy =
            provider.GetRequiredService<UpstreamProxyTransportPolicy>();

        // Handler construction succeeds (keeps the runtime operational);
        // requests through it are blocked with actionable diagnostics.
        using HttpMessageHandler handler = policy.CreateHandler();
        using HttpClient client = new(handler);

        InvalidOperationException exception =
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => client.GetAsync("https://cloud.pathveer.invalid/"));

        Assert.Contains(
            "no direct or system fallback",
            exception.Message,
            StringComparison.OrdinalIgnoreCase);
        Assert.Contains(
            "restart the Service",
            exception.Message,
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InvalidConfiguration_CloudClientRequestFailsWithoutFallback()
    {
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "0"
            });

        IHttpClientFactory factory =
            provider.GetRequiredService<IHttpClientFactory>();

        using HttpClient client =
            factory.CreateClient("pathveer-cloud");

        // Any request through the blocked policy must fail with the
        // policy's actionable error — not a connection error that could
        // indicate a direct attempt.
        InvalidOperationException exception =
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => client.GetAsync("https://cloud.pathveer.invalid/"));

        Assert.Contains(
            "no direct or system fallback",
            exception.Message,
            StringComparison.OrdinalIgnoreCase);
    }
}
