using PathVeer.Core.Configuration;
using PathVeer.Core.CustomRoutes;
using PathVeer.Core.Ipc;
using PathVeer.Core.Networking;
using PathVeer.Core.Prefixes;
using PathVeer.Service;
using PathVeer.Service.Ipc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using System.IO.Pipes;
using Xunit;

namespace PathVeer.Service.Tests;

/// <summary>
/// Live named-pipe round trip for the Phase 3C direct-targets export
/// command: the Service returns an authoritative snapshot of the active
/// country prefixes plus configured custom routes, excludes disabled
/// routes, and fails actionably when prefix data is unavailable.
/// Uses a test-scoped pipe name (the real Service may be running here).
/// </summary>
public sealed class DirectTargetsExportIpcTests : IDisposable
{
    private readonly string _dataDirectory;

    private const string DesiredConfiguration =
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

    public DirectTargetsExportIpcTests()
    {
        _dataDirectory = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.DirectTargetsExportTests",
            Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(_dataDirectory);

        File.WriteAllText(
            Path.Combine(_dataDirectory, "desired-configuration.json"),
            DesiredConfiguration);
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

    private ServiceProvider BuildProvider()
    {
        IConfiguration config =
            new ConfigurationBuilder()
                .AddInMemoryCollection(
                    new Dictionary<string, string?>())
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

    private void SeedPrefixes(params string[] prefixes)
    {
        CountryPrefixStore store = new(_dataDirectory);
        store.SavePrefixesAsync(
            DirectCountryCode.Parse("IR"),
            prefixes).GetAwaiter().GetResult();
    }

    private void SeedCustomRoutes(params CustomRouteEntry[] entries)
    {
        CustomRouteStore store = new(
            Path.Combine(_dataDirectory, "custom-routes.json"));
        store.SaveAsync(
            new CustomRouteCollection
            {
                SchemaVersion = 1,
                Entries = entries
            }).GetAwaiter().GetResult();
    }

    private static CustomRouteEntry Route(
        CustomRouteEntryType type,
        string value,
        bool enabled = true) =>
        new()
        {
            Id = Guid.NewGuid(),
            Type = type,
            Value = value,
            Enabled = enabled,
            CreatedAt = DateTimeOffset.UtcNow,
            ModifiedAt = DateTimeOffset.UtcNow
        };

    private static async Task<ServiceResponse> SendExportAsync(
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
            PathVeerServiceClient client = new(
                new TestPipeClientFactory(pipeName));

            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    return await client.SendAsync(
                        PathVeerCommand.DirectTargetsExport);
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
    public async Task Export_ReturnsPrefixesAndEnabledCustomRoutes()
    {
        SeedPrefixes("2.144.0.0/14", "2.176.0.0/12", "5.22.0.0/17");
        SeedCustomRoutes(
            Route(CustomRouteEntryType.Domain, "tamin.ir"),
            Route(CustomRouteEntryType.IpAddress, "185.143.233.64"),
            Route(CustomRouteEntryType.Cidr, "185.143.234.0/24"),
            Route(CustomRouteEntryType.Domain, "disabled.example",
                enabled: false));

        await using ServiceProvider provider = BuildProvider();

        ServiceResponse response =
            await SendExportAsync(provider, $"PathVeer.Test.Control.{Guid.NewGuid():n}");

        Assert.True(response.Success);

        DirectTargetsSnapshot? snapshot = response.DirectTargets;
        Assert.NotNull(snapshot);

        Assert.Equal("IR", snapshot.CountryCode);
        Assert.Equal(
            new[] { "2.144.0.0/14", "2.176.0.0/12", "5.22.0.0/17" },
            snapshot.CountryPrefixes);
        Assert.Equal(4, snapshot.CustomRoutes.Count);

        // The formatter applies the enabled filter; the snapshot itself
        // carries all configured routes so the caller can distinguish.
        string export = ProxifierTargetHostsBuilder.Build(snapshot);
        Assert.Contains("tamin.ir", export);
        Assert.Contains("185.143.233.64", export);
        Assert.Contains("185.143.234.0/24", export);
        Assert.Contains("2.144.0.0/14", export);
        Assert.DoesNotContain("disabled.example", export);
    }

    [Fact]
    public async Task Export_WithoutPrefixData_ReturnsActionableFailure()
    {
        await using ServiceProvider provider = BuildProvider();

        ServiceResponse response =
            await SendExportAsync(provider, $"PathVeer.Test.Control.{Guid.NewGuid():n}");

        Assert.False(response.Success);
        Assert.Equal("PREFIX_DATA_UNAVAILABLE", response.ErrorCode);
        Assert.Contains(
            "prefix update",
            response.Message,
            StringComparison.OrdinalIgnoreCase);
        Assert.Null(response.DirectTargets);
    }

    [Fact]
    public async Task Export_WithEmptyCustomRoutes_Succeeds()
    {
        SeedPrefixes("2.144.0.0/14");

        await using ServiceProvider provider = BuildProvider();

        ServiceResponse response =
            await SendExportAsync(provider, $"PathVeer.Test.Control.{Guid.NewGuid():n}");

        Assert.True(response.Success);
        Assert.NotNull(response.DirectTargets);
        Assert.Empty(response.DirectTargets.CustomRoutes);
        Assert.Single(response.DirectTargets.CountryPrefixes);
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
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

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
