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
        Assert.Equal(1, manager.InstallCalls);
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
