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
    public void SafetyContext_IsLiveRuntimeContext()
    {
        // Activation-safety correction (Phase 3E.3A): production must
        // NOT register the static EMPTY safety context — with empty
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

    private static DomainIntelligenceHostedService BuildHostedService(
        DomainIntelligenceOptions options,
        DomainIntelligenceStateStore stateStore,
        INrptCommandRunner nrptRunner)
    {
        DomainFamilyStore familyStore = new(options);
        var routeManager = new FakeRouteManager();
        var stateRepository = new StateRepository(Path.Combine(
            Path.GetTempPath(),
            "PathVeer.DomainIntelligenceCompositionTests",
            Guid.NewGuid().ToString("n"),
            "state.json"));

        var coordinator = new RouteDecisionCoordinator(
            routeManager,
            stateRepository,
            familyStore,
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

    private sealed class FakeRouteManager : IRouteManager
    {
        public Task<IReadOnlyList<SystemRoute>> GetIpv4RoutesAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SystemRoute>>([]);

        public Task AddRoutesAsync(
            IReadOnlyCollection<ManagedRoute> routes,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task DeleteRoutesAsync(
            IReadOnlyCollection<ManagedRoute> routes,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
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
