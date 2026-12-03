using PathVeer.Core.Ipc;
using PathVeer.Core.Networking;
using PathVeer.Service;
using PathVeer.Service.Ipc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using System.IO.Pipes;
using Xunit;
using System.Text.Json;

namespace PathVeer.Service.Tests;

/// <summary>
/// Live named-pipe round trip for the Phase 3B configuration contract:
/// the Service's GetConfiguration response exposes the effective,
/// non-sensitive upstream proxy connectivity policy and validation
/// status, for both valid and INVALID proxy configurations.
///
/// Uses a test-scoped pipe name so the test never touches the production
/// control pipe (the real Service may be running on this machine).
/// </summary>
public sealed class UpstreamProxyIpcRoundTripTests : IDisposable
{
    private readonly string _dataDirectory;

    private const string ValidDesiredConfiguration =
        """
        {
          "SchemaVersion": 1,
          "Enabled": false,
          "VpnProvider": "OpenVpn",
          "VpnProfilePath": "vpn-profile.ovpn",
          "AutoRepair": true,
          "RepairInterval": "00:00:30",
          "AutoUpdatePrefixes": true,
          "PrefixUpdateInterval": "1.00:00:00",
          "DirectCountryCode": "IR"
        }
        """;

    public UpstreamProxyIpcRoundTripTests()
    {
        _dataDirectory = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.IpcRoundTripTests",
            Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(_dataDirectory);

        File.WriteAllText(
            Path.Combine(_dataDirectory, "desired-configuration.json"),
            ValidDesiredConfiguration);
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

    private static string TestPipeName() =>
        $"PathVeer.Test.Control.{Guid.NewGuid():n}";

    private static async Task<ServiceResponse> SendGetConfigurationAsync(
        ServiceProvider provider,
        string pipeName)
    {
        NamedPipeCommandServer server =
            provider.GetRequiredService<NamedPipeCommandServer>();

        using CancellationTokenSource serverLifetime = new();

        Task serverTask = server.RunAsync(
            new[] { pipeName },
            serverLifetime.Token);

        try
        {
            // The client connects only to the test pipe.
            PathVeerServiceClient client = new(
                new TestPipeClientFactory(pipeName));

            // Retry while the server pipe spins up.
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    return await client.SendAsync(
                        PathVeerCommand.GetConfiguration);
                }
                catch (Exception) when (attempt < 20)
                {
                    await Task.Delay(100);
                }
            }
        }
        finally
        {
            serverLifetime.Cancel();

            try
            {
                await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch
            {
                // Best-effort server shutdown.
            }
        }
    }

    [Fact]
    public async Task ValidSocks5Configuration_ExposesEffectivePolicyOverIpc()
    {
        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "Socks5",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "10808"
            });

        ServiceResponse response =
            await SendGetConfigurationAsync(provider, TestPipeName());

        Assert.True(response.Success);

        UpstreamProxyConnectivityStatus? status = response.UpstreamProxy;
        Assert.NotNull(status);

        Assert.True(status.IsValid);
        Assert.Equal(UpstreamProxyMode.Socks5Proxy, status.Mode);
        Assert.Equal("127.0.0.1", status.Host);
        Assert.Equal(10808, status.Port);
        Assert.Null(status.ValidationError);
        Assert.Equal("Socks5Proxy 127.0.0.1:10808", status.Descriptor);
    }

    [Fact]
    public async Task InvalidConfiguration_ExposesValidationFailureOverIpc()
    {
        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["UpstreamProxy:Mode"] = "HttpProxy",
                ["UpstreamProxy:Host"] = "127.0.0.1",
                ["UpstreamProxy:Port"] = "0"
            });

        ServiceResponse response =
            await SendGetConfigurationAsync(provider, TestPipeName());

        UpstreamProxyConnectivityStatus? status = response.UpstreamProxy;
        Assert.NotNull(status);

        Assert.False(status.IsValid);
        Assert.Null(status.Mode);
        Assert.NotNull(status.ValidationError);
        Assert.Contains(
            "Port",
            status.ValidationError,
            StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Connects only to the test-scoped pipe.</summary>
    private sealed class TestPipeClientFactory(string pipeName)
        : INamedPipeClientFactory
    {
        public async Task<INamedPipeClientConnection> ConnectAsync(
            CancellationToken cancellationToken)
        {
            NamedPipeClientStream pipe = new(
                ".",
                pipeName,
                System.IO.Pipes.PipeDirection.InOut,
                System.IO.Pipes.PipeOptions.Asynchronous);

            try
            {
                await pipe.ConnectAsync(cancellationToken);
            }
            catch
            {
                await pipe.DisposeAsync();
                throw;
            }

            return new NamedPipeClientConnection(pipe);
        }
    }
}
