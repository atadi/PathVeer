using System.Net;
using PathVeer.Core.Domains;
using PathVeer.Core.Routing;
using PathVeer.Core.State;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// Route-coordination tests for the production coordinator with a FAKE
/// route manager (in-memory route table): targeted install + confirmation,
/// concurrent coalescing, confirm-failure semantics, expiry sweep.
/// No live Windows routes are touched.
/// </summary>
public sealed class RouteDecisionCoordinatorTests
{
    private sealed class FakeRouteManager : IRouteManager
    {
        public List<SystemRoute> Routes { get; } = [];
        public bool FailInstalls { get; set; }
        public bool ConfirmRoutes { get; set; } = true;
        public int InstallCalls { get; private set; }
        public int DeleteCalls { get; private set; }

        public Task<IReadOnlyList<SystemRoute>> GetIpv4RoutesAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SystemRoute>>([.. Routes]);

        public Task AddRoutesAsync(
            IReadOnlyCollection<ManagedRoute> routes,
            CancellationToken cancellationToken = default)
        {
            InstallCalls++;

            if (FailInstalls)
            {
                throw new InvalidOperationException(
                    "simulated install failure");
            }

            foreach (ManagedRoute route in routes)
            {
                Routes.RemoveAll(r =>
                    r.DestinationPrefix == route.DestinationPrefix);

                if (ConfirmRoutes)
                {
                    Routes.Add(new SystemRoute
                    {
                        DestinationPrefix = route.DestinationPrefix,
                        NextHop = route.Gateway,
                        InterfaceIndex = route.InterfaceIndex,
                        RouteMetric = route.Metric
                    });
                }
            }

            return Task.CompletedTask;
        }

        public Task DeleteRoutesAsync(
            IReadOnlyCollection<ManagedRoute> routes,
            CancellationToken cancellationToken = default)
        {
            DeleteCalls++;

            foreach (ManagedRoute route in routes)
            {
                Routes.RemoveAll(r =>
                    r.DestinationPrefix == route.DestinationPrefix);
            }

            return Task.CompletedTask;
        }
    }

    private static string SeedState(
        string gateway,
        uint interfaceIndex)
    {
        string dir = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.RouteCoordinatorTests",
            Guid.NewGuid().ToString("n"));

        Directory.CreateDirectory(dir);

        string path = Path.Combine(dir, "state.json");

        File.WriteAllText(path, System.Text.Json.JsonSerializer.Serialize(
            new PathVeerState
            {
                Enabled = true,
                Gateway = gateway,
                InterfaceIndex = interfaceIndex
            }));

        return path;
    }

    private sealed class MutableClock
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
    }

    private static DomainFamilyStore CreateStore(MutableClock? clock = null)
    {
        MutableClock mutable = clock ?? new MutableClock();

        return new DomainFamilyStore(
            new DomainIntelligenceOptions { Enabled = true },
            () => mutable.Now);
    }

    private static (RouteDecisionCoordinator, FakeRouteManager)
        CreateCoordinator(
        DomainFamilyStore store,
        string gateway = "192.168.100.1",
        uint interfaceIndex = 25,
        FakeRouteManager? routeManager = null)
    {
        string statePath = SeedState(gateway, interfaceIndex);
        FakeRouteManager manager = routeManager ?? new FakeRouteManager();
        var stateRepo = new StateRepository(statePath);

        var coordinator = new RouteDecisionCoordinator(
            manager,
            stateRepo,
            store,
            null);

        return (coordinator, manager);
    }

    private static DirectRouteRequest Request(string address) =>
        new(
            "tamin.ir",
            "account.tamin.ir",
            IPAddress.Parse(address),
            "domain-intelligence",
            DateTimeOffset.UtcNow);

    [Fact]
    public async Task RequestDirectRoute_InstallsTargeted32_AndConfirms()
    {
        DomainFamilyStore store = CreateStore();
        (RouteDecisionCoordinator coordinator, FakeRouteManager manager) =
            CreateCoordinator(store);

        RouteDecisionResult result = await coordinator.RequestDirectRouteAsync(
            Request("10.19.171.120"));

        Assert.True(result.Confirmed);
        Assert.Equal(1, manager.InstallCalls);
        Assert.Contains(
            manager.Routes,
            r => r.DestinationPrefix == "10.19.171.120/32"
                && r.NextHop.Equals(IPAddress.Parse("192.168.100.1"))
                && r.InterfaceIndex == 25
                && r.RouteMetric == 5);
    }

    [Fact]
    public async Task ConcurrentSameDestination_CoalescesIntoSingleInstall()
    {
        DomainFamilyStore store = CreateStore();
        (RouteDecisionCoordinator coordinator, FakeRouteManager manager) =
            CreateCoordinator(store);

        Task<RouteDecisionResult>[] requests = Enumerable.Range(0, 8)
            .Select(_ => coordinator.RequestDirectRouteAsync(
                Request("10.19.171.120")))
            .ToArray();

        RouteDecisionResult[] results = await Task.WhenAll(requests);

        Assert.All(results, r => Assert.True(r.Confirmed));
        Assert.Equal(1, manager.InstallCalls);
    }

    [Fact]
    public async Task RepeatedSequentialQueries_ShortCircuit_NoReinstall()
    {
        DomainFamilyStore store = CreateStore();
        (RouteDecisionCoordinator coordinator, FakeRouteManager manager) =
            CreateCoordinator(store);

        for (int i = 0; i < 5; i++)
        {
            RouteDecisionResult result =
                await coordinator.RequestDirectRouteAsync(
                    Request("10.19.171.120"));

            Assert.True(result.Confirmed);
        }

        Assert.Equal(1, manager.InstallCalls);
    }

    [Fact]
    public async Task InstallFailure_ReturnsNotConfirmed()
    {
        DomainFamilyStore store = CreateStore();
        FakeRouteManager manager = new() { FailInstalls = true };
        (RouteDecisionCoordinator coordinator, _) =
            CreateCoordinator(store, routeManager: manager);

        RouteDecisionResult result = await coordinator.RequestDirectRouteAsync(
            Request("10.19.171.120"));

        Assert.False(result.Confirmed);
        Assert.Contains(
            "simulated install failure",
            result.Reason,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConfirmationFailure_SweepRetriesOnNextQuery()
    {
        // Install succeeds but the route never appears in the effective
        // table → not confirmed → SERVFAIL downstream. A later query
        // retries (failures are not cached).
        DomainFamilyStore store = CreateStore();
        FakeRouteManager manager = new() { ConfirmRoutes = false };
        (RouteDecisionCoordinator coordinator, _) =
            CreateCoordinator(store, routeManager: manager);

        RouteDecisionResult first = await coordinator
            .RequestDirectRouteAsync(Request("10.19.171.120"));

        Assert.False(first.Confirmed);
        Assert.Contains(
            "not observed",
            first.Reason,
            StringComparison.Ordinal);

        manager.ConfirmRoutes = true;

        RouteDecisionResult second = await coordinator
            .RequestDirectRouteAsync(Request("10.19.171.120"));

        Assert.True(second.Confirmed);
        Assert.Equal(2, manager.InstallCalls);
    }

    [Fact]
    public async Task RemoveExpired_DeletesExpiredRoutes()
    {
        MutableClock clock = new();
        DomainFamilyStore store = CreateStore(clock);
        (RouteDecisionCoordinator coordinator, FakeRouteManager manager) =
            CreateCoordinator(store);

        store.Upsert(
            "gone.example",
            DomainFamilyVerdict.DomesticPublic,
            IPAddress.Parse("10.19.171.121"),
            0); // TTL 0 → effective lifetime 1 second

        // Install the learned route (the route exists because the
        // coordinator installed it — ownership evidence is recorded).
        RouteDecisionResult installed = await coordinator
            .RequestDirectRouteAsync(Request("10.19.171.121"));

        Assert.True(installed.Confirmed);

        // Nothing expired yet.
        Assert.Equal(0, await coordinator.RemoveExpiredAsync());

        clock.Now = clock.Now.AddMinutes(5);

        int removed = await coordinator.RemoveExpiredAsync();

        Assert.Equal(1, removed);
        Assert.Equal(1, manager.DeleteCalls);
        Assert.DoesNotContain(
            manager.Routes,
            r => r.DestinationPrefix == "10.19.171.121/32");

        // The cached confirmation was dropped: the next request for the
        // same address installs again (post-expiry behavior).
        RouteDecisionResult reRequest = await coordinator
            .RequestDirectRouteAsync(Request("10.19.171.121"));

        Assert.True(reRequest.Confirmed);
        Assert.Equal(2, manager.InstallCalls);
    }

    [Fact]
    public async Task RemoveExpired_SkipsAddressesWithRemainingClaims()
    {
        // Shared CDN address claimed by TWO trusted families: one
        // expires, the other still claims it — the route must survive.
        MutableClock clock = new();
        DomainFamilyStore store = CreateStore(clock);
        (RouteDecisionCoordinator coordinator, FakeRouteManager manager) =
            CreateCoordinator(store);

        store.Upsert(
            "gone.example",
            DomainFamilyVerdict.DomesticPublic,
            IPAddress.Parse("10.19.171.122"),
            0);
        store.Upsert(
            "shared.example",
            DomainFamilyVerdict.DomesticPublic,
            IPAddress.Parse("10.19.171.122"),
            3600); // long-lived claim on the SAME address

        await coordinator.RequestDirectRouteAsync(Request("10.19.171.122"));

        clock.Now = clock.Now.AddMinutes(5);

        Assert.Equal(0, await coordinator.RemoveExpiredAsync());

        // The route survives (valid remaining claim).
        Assert.Contains(
            manager.Routes,
            r => r.DestinationPrefix == "10.19.171.122/32");
        Assert.Equal(0, manager.DeleteCalls);
    }

    [Fact]
    public async Task RemoveExpired_DoesNotTouchUntrackedRoutes()
    {
        // A /32 for an expired address that the coordinator did NOT
        // install (e.g., a manually configured route) must never be
        // deleted by the sweep.
        MutableClock clock = new();
        DomainFamilyStore store = CreateStore(clock);
        FakeRouteManager manager = new();
        (RouteDecisionCoordinator coordinator, _) =
            CreateCoordinator(store, routeManager: manager);

        store.Upsert(
            "gone.example",
            DomainFamilyVerdict.DomesticPublic,
            IPAddress.Parse("10.19.171.123"),
            0);

        // A route for the same prefix installed by something else.
        manager.Routes.Add(new SystemRoute
        {
            DestinationPrefix = "10.19.171.123/32",
            NextHop = IPAddress.Parse("192.168.100.1"),
            InterfaceIndex = 25,
            RouteMetric = 5
        });

        clock.Now = clock.Now.AddMinutes(5);

        Assert.Equal(0, await coordinator.RemoveExpiredAsync());

        // The untracked route survives.
        Assert.Contains(
            manager.Routes,
            r => r.DestinationPrefix == "10.19.171.123/32");
        Assert.Equal(0, manager.DeleteCalls);
    }

    [Fact]
    public async Task GatewayChange_InvalidatesConfirmations_AndRemovesOldGatewayRoutes()
    {
        MutableClock clock = new();
        DomainFamilyStore store = CreateStore(clock);
        (RouteDecisionCoordinator coordinator, FakeRouteManager manager) =
            CreateCoordinator(store);

        RouteDecisionResult confirmed = await coordinator
            .RequestDirectRouteAsync(Request("10.19.171.120"));

        Assert.True(confirmed.Confirmed);

        // The applied gateway changes (VPN/network change) and the
        // effective table no longer holds the old-gateway route.
        string newStatePath = SeedState("192.168.100.254", 26);
        ReplaceCoordinatorState(coordinator, newStatePath);
        manager.Routes.Clear();

        // Cached confirmations MUST NOT certify the outdated route: the
        // sweep invalidates them, so the next request re-installs under
        // the current gateway instead of short-circuiting.
        await coordinator.RemoveExpiredAsync();

        RouteDecisionResult reConfirmed = await coordinator
            .RequestDirectRouteAsync(Request("10.19.171.120"));

        Assert.True(reConfirmed.Confirmed);
        Assert.Equal(2, manager.InstallCalls);

        SystemRoute installed = Assert.Single(
            manager.Routes,
            r => r.DestinationPrefix == "10.19.171.120/32");
        Assert.Equal("192.168.100.254", installed.NextHop.ToString());
        Assert.Equal(26u, (uint)installed.InterfaceIndex);
    }

    [Fact]
    public async Task Install_ReportsMeasuredCoordinatorLatency()
    {
        DomainFamilyStore store = CreateStore();
        (RouteDecisionCoordinator coordinator, _) = CreateCoordinator(store);

        RouteDecisionResult result = await coordinator.RequestDirectRouteAsync(
            Request("10.19.171.120"));

        Assert.True(result.Confirmed);
        Assert.True(
            result.CoordinatorLatency > TimeSpan.Zero,
            "the coordinator must report the measured install+confirm " +
            "latency (used for the live route-installation measurement)");
    }

    [Fact]
    public async Task RecoverOwnedRoutes_RemovesRoutesLeftByPreviousRun()
    {
        // Run 1: install a learned route; ownership is persisted in the
        // domain-intelligence state store.
        DomainFamilyStore store = CreateStore();
        string dataDirectory = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.RouteCoordinatorTests",
            Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dataDirectory);

        string statePath = Path.Combine(dataDirectory, "state.json");
        File.WriteAllText(statePath, System.Text.Json.JsonSerializer.Serialize(
            new PathVeerState
            {
                Enabled = true,
                Gateway = "192.168.100.1",
                InterfaceIndex = 25
            }));

        string domainStatePath = Path.Combine(
            dataDirectory,
            "domain-intelligence-state.json");
        var domainStateStore = new DomainIntelligenceStateStore(domainStatePath);

        FakeRouteManager manager = new();
        RouteDecisionCoordinator first = new(
            manager,
            new StateRepository(statePath),
            store,
            domainStateStore);

        RouteDecisionResult installed = await first.RequestDirectRouteAsync(
            Request("10.19.171.124"));

        Assert.True(installed.Confirmed);
        Assert.Single(
            domainStateStore.Load().OwnedRouteIdentities,
            identity => identity.Contains("10.19.171.124/32"));

        // Run 2 (fresh coordinator, empty family store — restart):
        // recovery must remove the route left behind.
        FakeRouteManager restartedManager = new();
        restartedManager.Routes.Add(new SystemRoute
        {
            DestinationPrefix = "10.19.171.124/32",
            NextHop = IPAddress.Parse("192.168.100.1"),
            InterfaceIndex = 25,
            RouteMetric = 5
        });

        RouteDecisionCoordinator second = new(
            restartedManager,
            new StateRepository(statePath),
            CreateStore(),
            domainStateStore);

        int recovered = await second.RecoverOwnedRoutesAsync();

        Assert.Equal(1, recovered);
        Assert.DoesNotContain(
            restartedManager.Routes,
            r => r.DestinationPrefix == "10.19.171.124/32");
        Assert.Empty(domainStateStore.Load().OwnedRouteIdentities);
    }

    private static void ReplaceCoordinatorState(
        RouteDecisionCoordinator coordinator,
        string statePath)
    {
        System.Reflection.FieldInfo? field = typeof(RouteDecisionCoordinator)
            .GetField("_stateRepository", System.Reflection.BindingFlags.Instance
                | System.Reflection.BindingFlags.NonPublic);

        Assert.NotNull(field);
        field!.SetValue(coordinator, new StateRepository(statePath));
    }

    [Fact]
    public async Task Install_WithoutAppliedState_FailsWithActionableReason()
    {
        DomainFamilyStore store = CreateStore();
        FakeRouteManager manager = new();
        string statePath = SeedState("", 0);
        var stateRepo = new StateRepository(statePath);

        var coordinator = new RouteDecisionCoordinator(
            manager,
            stateRepo,
            store,
            null);

        RouteDecisionResult result = await coordinator.RequestDirectRouteAsync(
            Request("10.19.171.120"));

        Assert.False(result.Confirmed);
        Assert.Contains(
            "gateway",
            result.Reason,
            StringComparison.OrdinalIgnoreCase);
    }
}
