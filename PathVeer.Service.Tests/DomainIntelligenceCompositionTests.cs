using System.Net;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.DnsServer;
using PathVeer.Core.Domains.Nrpt;
using PathVeer.Core.Routing;
using PathVeer.Core.State;
using PathVeer.Service;
using PathVeer.Service.Domains;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace PathVeer.Service.Tests;

/// <summary>
/// Composition-root tests for the domain-intelligence feature
/// (Phase 3E.2B):
///
/// - the feature is DISABLED by default: the DI graph builds and the
///   hosted service starts/stops as a no-op (no DNS socket, no NRPT
///   change, no state written);
/// - the enabled graph is fully wired (pipeline, NRPT manager, route
///   coordinator, policy source) — but is NEVER started here, so no live
///   host NRPT policy or port-53 binding is touched by tests;
/// - crash recovery: a disabled feature with a persisted NRPT-active
///   marker removes orphaned owned rules on the next start.
/// </summary>
public sealed class DomainIntelligenceCompositionTests : IDisposable
{
    private readonly string _dataDirectory;

    public DomainIntelligenceCompositionTests()
    {
        _dataDirectory = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.DomainIntelligenceCompositionTests",
            Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(_dataDirectory);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dataDirectory, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort temp cleanup; never fail a test on this.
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
    public async Task DisabledByDefault_HostedServiceIsNoOp()
    {
        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>());

        DomainIntelligenceOptions options =
            provider.GetRequiredService<DomainIntelligenceOptions>();

        Assert.False(options.Enabled);

        DomainIntelligenceHostedService hostedService =
            provider.GetRequiredService<DomainIntelligenceHostedService>();

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(10));

        await hostedService.StartAsync(cts.Token);
        await hostedService.StopAsync(cts.Token);

        // No activation-state was written by the disabled no-op path.
        DomainIntelligenceState state = provider
            .GetRequiredService<DomainIntelligenceStateStore>()
            .Load();

        Assert.False(state.NrptActive);
    }

    [Fact]
    public async Task DisabledByDefault_PipelineAndComponentsStillResolvable()
    {
        await using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>());

        // The full enabled graph is registered and constructible even
        // while disabled (ValidateOnBuild passed during construction).
        Assert.NotNull(provider.GetRequiredService<DomainClassificationPipeline>());
        Assert.NotNull(provider.GetRequiredService<NrptPolicyManager>());
        Assert.NotNull(provider.GetRequiredService<IRouteDecisionCoordinator>());
        Assert.NotNull(provider.GetRequiredService<IDomainRoutePolicySource>());
        Assert.NotNull(provider.GetRequiredService<DomainIntelligenceHostedService>());

        await Task.CompletedTask;
    }

    [Fact]
    public void HostedService_IsConstructedWithTheRouteCoordinator()
    {
        // Regression guard (Phase 3E.3A): the hosted service's full
        // constructor takes the CONCRETE RouteDecisionCoordinator. When
        // only the interface was registered, MS DI silently fell back to
        // the shorter constructor and the hosted service ran with NO
        // coordinator (no expiry sweep, no route recovery). The concrete
        // registration must make the full constructor resolvable.
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>());

        DomainIntelligenceHostedService hostedService =
            provider.GetRequiredService<DomainIntelligenceHostedService>();

        System.Reflection.FieldInfo? coordinatorField =
            typeof(DomainIntelligenceHostedService).GetField(
                "_routeCoordinator",
                System.Reflection.BindingFlags.Instance
                | System.Reflection.BindingFlags.NonPublic);

        Assert.NotNull(coordinatorField);

        RouteDecisionCoordinator? injected =
            (RouteDecisionCoordinator?)coordinatorField!.GetValue(hostedService);

        Assert.Same(
            provider.GetRequiredService<IRouteDecisionCoordinator>(),
            injected);
    }

    [Fact]
    public void HostedService_IsRegisteredAsIHostedService()
    {
        // Regression guard (Phase 3E.3B live finding): a bare
        // AddSingleton does NOT surface IHostedService, so the HOST never
        // started the domain-intelligence lifecycle — activation
        // silently no-op'd on the operator host while component-level
        // tests stayed green. The host's hosted-service enumeration must
        // include it.
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>());

        System.Type[] hostedServiceTypes = provider
            .GetServices<IHostedService>()
            .Select(s => s.GetType())
            .ToArray();

        Assert.Contains(hostedServiceTypes, type =>
            type == typeof(DomainIntelligenceHostedService));
    }

    [Fact]
    public async Task Activation_Proceeds_WhenWatchdogReadyAndLoopbackHealthy()
    {
        // Phase 3E.3B.2 activation gates: fresh watchdog heartbeat, no
        // quarantine, and a genuine local health-probe answer (proving
        // loopback DNS reaches OUR resolver). With all gates satisfied the
        // single-nameserver catch-all is created.
        string statePath = Path.Combine(
            _dataDirectory, "domain-intelligence-state.json");
        DomainIntelligenceStateStore stateStore = new(statePath);

        // Fresh independent watchdog heartbeat.
        File.WriteAllText(
            stateStore.WatchdogHeartbeatPath,
            DateTimeOffset.UtcNow.ToString("o"));
        Assert.True(stateStore.IsWatchdogReady(TimeSpan.FromSeconds(10)));

        DomainIntelligenceOptions options = new()
        {
            Enabled = true,
            NrptEnabled = true,
            ListenPort = ReserveFreeLoopbackPort()
        };

        RecordingNrptRunner runner = new();
        DomainIntelligenceHostedService hostedService = BuildHostedService(
            options, stateStore, runner);

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(30));
        await hostedService.StartAsync(cts.Token);

        Assert.Contains(runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));
        Assert.True(stateStore.Load().NrptActive);

        await hostedService.StopAsync(cts.Token);
    }

    [Fact]
    public async Task Activation_Refused_WhenWatchdogHeartbeatMissing()
    {
        // Watchdog readiness is mandatory: no fresh heartbeat means the
        // feature must refuse DNS policy activation (Windows DNS unchanged).
        string statePath = Path.Combine(
            _dataDirectory, "domain-intelligence-state.json");
        DomainIntelligenceStateStore stateStore = new(statePath);

        DomainIntelligenceOptions options = new()
        {
            Enabled = true,
            NrptEnabled = true,
            ListenPort = ReserveFreeLoopbackPort()
        };

        RecordingNrptRunner runner = new();
        DomainIntelligenceHostedService hostedService = BuildHostedService(
            options, stateStore, runner);

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(30));
        await hostedService.StartAsync(cts.Token);

        Assert.DoesNotContain(runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));
        Assert.False(stateStore.Load().NrptActive);

        await hostedService.StopAsync(cts.Token);
    }

    [Fact]
    public async Task Activation_Refused_WhenPolicyQuarantined()
    {
        // After verified resolver failure the independent watchdog writes
        // a quarantine lock. No uncontrolled reactivation: the Service
        // must refuse NRPT activation even with a fresh heartbeat.
        string statePath = Path.Combine(
            _dataDirectory, "domain-intelligence-state.json");
        DomainIntelligenceStateStore stateStore = new(statePath);
        File.WriteAllText(
            stateStore.WatchdogHeartbeatPath,
            DateTimeOffset.UtcNow.ToString("o"));

        File.WriteAllText(
            stateStore.RecoveryLockPath,
            "{\"Reason\":\"resolver-unresponsive-with-service-running\"," +
            "\"RecoveredAtUtc\":\"2026-12-14T00:00:00Z\"," +
            "\"RemovedRuleNames\":[]}");

        DomainIntelligenceOptions options = new()
        {
            Enabled = true,
            NrptEnabled = true,
            ListenPort = ReserveFreeLoopbackPort()
        };

        RecordingNrptRunner runner = new();
        DomainIntelligenceHostedService hostedService = BuildHostedService(
            options, stateStore, runner);

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(30));
        await hostedService.StartAsync(cts.Token);

        Assert.DoesNotContain(runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));
        Assert.False(stateStore.Load().NrptActive);

        await hostedService.StopAsync(cts.Token);
    }

    [Fact]
    public void SafetyContext_IsLiveRuntimeContext()
    {
        // Activation-safety correction (Phase 3E.3A): production must        // NOT register the static EMPTY safety context — with empty
        // country prefixes no domestic family can ever be trusted (the
        // Tamin case could never be learned) and no LAN/VPN subnet was
        // protected.
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>());

        IDomainRoutingSafetyContext context =
            provider.GetRequiredService<IDomainRoutingSafetyContext>();

        Assert.IsType<RuntimeDomainRoutingSafetyContext>(context);
    }

    [Fact]
    public void EnabledConfiguration_GraphBuildsFullyWired()
    {
        // Composition only: the hosted service is never STARTED with the
        // feature enabled in tests (that would bind loopback:53 and touch
        // live NRPT policy on the operator host — deferred to authorized
        // activation, Phase 3E.2C).
        using ServiceProvider provider = BuildProvider(
            new Dictionary<string, string?>
            {
                ["DomainIntelligence:Enabled"] = "true"
            });

        DomainIntelligenceOptions options =
            provider.GetRequiredService<DomainIntelligenceOptions>();

        Assert.True(options.Enabled);

        // The pipeline shares the same family store the policy source
        // reads (single classification authority).
        DomainClassificationPipeline pipeline =
            provider.GetRequiredService<DomainClassificationPipeline>();
        DomainFamilyStore familyStore =
            provider.GetRequiredService<DomainFamilyStore>();

        Assert.Same(familyStore, pipeline.Store);

        Assert.IsType<RouteDecisionCoordinator>(
            provider.GetRequiredService<IRouteDecisionCoordinator>());
    }

    [Fact]
    public async Task RecoveryPass_DisabledFeatureWithOrphanedMarker_RemovesOwnedRules()
    {
        // Simulate a crash while NRPT was active: the state store carries
        // the activation marker; the feature is now disabled. The next
        // service start must remove the orphaned owned rules BEFORE
        // anything else.
        string statePath = Path.Combine(
            _dataDirectory,
            "domain-intelligence-state.json");

        DomainIntelligenceStateStore stateStore = new(statePath);
        stateStore.Save(new DomainIntelligenceState
        {
            NrptActive = true,
            ActivatedAtUtc = DateTimeOffset.UtcNow.AddHours(-1),
            OwnedNamespaces = ["."]
        });

        RecordingNrptRunner runner = new();
        runner.SeedOwnedCatchAll();

        DomainIntelligenceOptions options = new()
        {
            Enabled = false,
            NrptEnabled = false
        };

        DomainIntelligenceHostedService hostedService = BuildHostedService(
            options,
            stateStore,
            runner);

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(10));

        await hostedService.StartAsync(cts.Token);

        Assert.Contains(
            runner.ExecutedCommands,
            c => c.Contains("Remove-DnsClientNrptRule"));
        Assert.DoesNotContain(
            runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));

        // The activation marker was cleared.
        Assert.False(stateStore.Load().NrptActive);
    }

    [Fact]
    public async Task Activation_PreservesPersistedOwnedRouteIdentities()
    {
        // Regression (Phase 3E.3B live finding): the activation save used
        // to construct a FRESH state record, clobbering the coordinator's
        // persisted OwnedRouteIdentities and orphaning the previous
        // run's learned routes.
        string statePath = Path.Combine(
            _dataDirectory,
            "domain-intelligence-state.json");
        DomainIntelligenceStateStore stateStore = new(statePath);
        stateStore.Save(new DomainIntelligenceState
        {
            NrptActive = false,
            OwnedRouteIdentities = ["10.19.171.220/32|172.19.0.2|80"]
        });

        // Phase 3E.3B.2 gate: a fresh independent watchdog heartbeat is
        // required before any NRPT activation.
        File.WriteAllText(
            stateStore.WatchdogHeartbeatPath,
            DateTimeOffset.UtcNow.ToString("o"));

        RecordingNrptRunner runner = new();
        DomainIntelligenceOptions options = new()
        {
            Enabled = true,
            NrptEnabled = true,
            // A free high test port (5353 collides with the system's
            // native mDNS listener on real hosts; NrptEnabled's port-53
            // requirement is enforced by Validate() in composition, not
            // needed for this lifecycle test).
            ListenPort = ReserveFreeLoopbackPort(),
            NrptFallbackDnsServer = "192.168.100.1"
        };

        DomainIntelligenceHostedService hostedService = BuildHostedService(
            options,
            stateStore,
            runner);

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(30));
        await hostedService.StartAsync(cts.Token);

        // Diagnostics on failure: what did the runner execute, and what
        // state actually landed?
        if (!stateStore.Load().NrptActive)
        {
            Assert.Fail(
                "activation did not persist NrptActive. Commands: " +
                string.Join(" || ", runner.ExecutedCommands));
        }

        DomainIntelligenceState saved = stateStore.Load();

        Assert.True(saved.NrptActive);
        Assert.Contains(
            "10.19.171.220/32|172.19.0.2|80",
            saved.OwnedRouteIdentities);
    }

    [Fact]
    public async Task Stop_RemovesOwnedLearnedRoutes_BeforeClearingState()
    {
        // Normal stop must delete the coordinator-owned learned routes
        // (the family store is memory-only; they would be orphaned) and
        // only clear the state marker when deactivation succeeded.
        string statePath = Path.Combine(
            _dataDirectory,
            "domain-intelligence-state.json");
        DomainIntelligenceStateStore stateStore = new(statePath);

        DomainFamilyStore familyStore = new(new DomainIntelligenceOptions());
        var routeManager = new TrackingFakeRouteManager();
        string serviceStatePath = Path.Combine(
            _dataDirectory,
            "runtime-state.json");
        var stateRepository = new StateRepository(serviceStatePath);

        var coordinator = new RouteDecisionCoordinator(
            routeManager,
            stateRepository,
            familyStore,
            stateStore,
            null);

        // Install a learned route, then verify the state store carries it.
        Directory.CreateDirectory(_dataDirectory);
        File.WriteAllText(serviceStatePath, System.Text.Json.JsonSerializer.Serialize(
            new PathVeerState
            {
                Enabled = true,
                Gateway = "172.19.0.2",
                InterfaceIndex = 80
            }));

        RouteDecisionResult installed = await coordinator.RequestDirectRouteAsync(
            new DirectRouteRequest(
                "tamin.ir",
                "account.tamin.ir",
                System.Net.IPAddress.Parse("10.19.171.220"),
                "domain-intelligence",
                DateTimeOffset.UtcNow));

        Assert.True(installed.Confirmed);
        Assert.Single(
            stateStore.Load().OwnedRouteIdentities,
            identity => identity.Contains("10.19.171.220/32"));

        DomainIntelligenceOptions options = new()
        {
            Enabled = true,
            NrptEnabled = true,
            ListenPort = ReserveFreeLoopbackPort(),
            NrptFallbackDnsServer = "192.168.100.1"
        };

        RecordingNrptRunner runner = new();
        DomainIntelligenceHostedService hostedService = BuildHostedService(
            options,
            stateStore,
            runner,
            coordinator);

        CancellationTokenSource cts = new(TimeSpan.FromSeconds(30));
        await hostedService.StartAsync(cts.Token);
        await hostedService.StopAsync(cts.Token);

        // The learned route was removed with the live configuration.
        Assert.DoesNotContain(
            routeManager.Routes,
            r => r.DestinationPrefix == "10.19.171.220/32");
        Assert.Empty(stateStore.Load().OwnedRouteIdentities);
        Assert.False(stateStore.Load().NrptActive);
    }

    private static DomainIntelligenceHostedService BuildHostedService(
        DomainIntelligenceOptions options,
        DomainIntelligenceStateStore stateStore,
        INrptCommandRunner nrptRunner,
        RouteDecisionCoordinator? coordinator = null)
    {
        DomainFamilyStore familyStore = new(options);
        var stateRepository = new StateRepository(Path.Combine(
            Path.GetTempPath(),
            "PathVeer.DomainIntelligenceCompositionTests",
            Guid.NewGuid().ToString("n"),
            "state.json"));

        coordinator ??= new RouteDecisionCoordinator(
            new TrackingFakeRouteManager(),
            stateRepository,
            familyStore,
            stateStore,
            null);

        var pipeline = new DomainClassificationPipeline(
            PublicSuffixList.LoadEmbedded(),
            familyStore,
            new StaticDomainRoutingSafetyContext([], []),
            coordinator,
            options);

        var nrptManager = new NrptPolicyManager(options, nrptRunner);

        return new DomainIntelligenceHostedService(
            options,
            stateStore,
            pipeline,
            nrptManager,
            coordinator,
            () => null,
            NullLogger<DomainIntelligenceHostedService>.Instance);
    }

    /// <summary>
    /// Reserves a free loopback port for the forwarder under test: binds
    /// a socket to 127.0.0.1:0, records the assigned port, releases.
    /// </summary>
    private static int ReserveFreeLoopbackPort()
    {
        System.Net.Sockets.TcpListener listener =
            new(System.Net.IPAddress.Loopback, 0);

        listener.Start();
        int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        return port;
    }

    /// <summary>
    /// Tracking fake route manager (mirrors the Core.Tests fake): records
    /// installs/deletes in an in-memory table so tests can observe the
    /// coordinator's targeted mutations.
    /// </summary>
    private sealed class TrackingFakeRouteManager : IRouteManager
    {
        public List<SystemRoute> Routes { get; } = [];

        public Task<IReadOnlyList<SystemRoute>> GetIpv4RoutesAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SystemRoute>>([.. Routes]);

        public Task AddRoutesAsync(
            IReadOnlyCollection<ManagedRoute> routes,
            CancellationToken cancellationToken = default)
        {
            foreach (ManagedRoute route in routes)
            {
                Routes.RemoveAll(r =>
                    r.DestinationPrefix == route.DestinationPrefix);

                Routes.Add(new SystemRoute
                {
                    DestinationPrefix = route.DestinationPrefix,
                    NextHop = route.Gateway,
                    InterfaceIndex = route.InterfaceIndex,
                    RouteMetric = route.Metric
                });
            }

            return Task.CompletedTask;
        }

        public Task DeleteRoutesAsync(
            IReadOnlyCollection<ManagedRoute> routes,
            CancellationToken cancellationToken = default)
        {
            foreach (ManagedRoute route in routes)
            {
                Routes.RemoveAll(r =>
                    r.DestinationPrefix == route.DestinationPrefix);
            }

            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// Fake NRPT runner: an in-memory rule table mirroring
    /// Get/Add/Remove semantics so recovery can be proven without any
    /// live Windows DNS policy change.
    /// </summary>
    private sealed class RecordingNrptRunner : INrptCommandRunner
    {
        private const string Marker = "PathVeer Domain Intelligence (managed)";
        private bool _ownedRulePresent;

        public List<string> ExecutedCommands { get; } = [];

        public void SeedOwnedCatchAll() => _ownedRulePresent = true;

        public Task<string> RunAsync(
            string command,
            CancellationToken cancellationToken = default)
        {
            ExecutedCommands.Add(command);

            if (command.Contains("Add-DnsClientNrptRule"))
            {
                _ownedRulePresent = true;
            }

            if (command.Contains("Remove-DnsClientNrptRule"))
            {
                _ownedRulePresent = false;
            }

            if (command.Contains("Get-DnsClientNrptRule"))
            {
                return Task.FromResult(_ownedRulePresent
                    ? $$"""{"Namespace":".","NameServers":"127.0.0.1","DisplayName":"{{Marker}}"}"""
                    : string.Empty);
            }

            return Task.FromResult(string.Empty);
        }
    }
}
