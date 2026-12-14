using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Domains;
using PathVeer.Core.Routing;
using PathVeer.Core.State;

namespace PathVeer.Core.Domains;

/// <summary>
/// Production <see cref="IRouteDecisionCoordinator"/>: DNS route
/// decisions are executed INSIDE the Service through the SAME
/// <see cref="IRouteManager"/> mutation authority the runtime executor
/// uses — the DNS forwarder itself never mutates routes.
///
/// Semantics:
/// - <b>Targeted</b> installation: adds exactly one /32 via
///   AddRoutesAsync (never a full reconciliation cycle per request).
/// - <b>Coalescing</b>: concurrent decisions for the same destination
///   share one install (per-address Lazy in-flight map; the Lazy wrapper
///   guarantees the factory runs exactly once under race).
/// - <b>Confirmation</b>: the effective Windows route is verified via
///   GetIpv4RoutesAsync BEFORE the confirmation is returned, so the DNS
///   pipeline only releases the response when the route exists.
/// - <b>Ownership</b>: the learned /32 joins the desired-prefix merge
///   through IDomainRoutePolicySource, so the existing reconcile/ownership
///   machinery maintains it. Targeted installs intentionally bypass the
///   RouteMutationJournal (they are NOT reconcile-owned), so the
///   coordinator records the installed identities and removes its own
///   routes when they expire — no other component deletes them.
/// - <b>Persistence</b>: owned route identities are persisted in the
///   domain-intelligence state store (minimal recovery metadata), so an
///   interrupted run's learned routes can be cleaned up on the next
///   start even when the family store (in-memory) is empty.
/// - <b>Gateway changes</b> (VPN connect/disconnect, network change):
///   cached confirmations certified under the previous gateway/interface
///   are cleared, and owned routes observed under the previous gateway
///   are deleted (the desired-state merge re-installs them under the
///   current gateway on the next reconcile cycle).
/// - <b>Failure</b>: install/confirmation failures return
///   Confirmed=false with a reason; the DNS pipeline then returns
///   SERVFAIL (no direct fallback, no partial delivery).
///
/// Deadlock avoidance: no reconcile call on this path, no lock held
/// across the AddRoutesAsync call, bounded in-flight map.
/// </summary>
public sealed class RouteDecisionCoordinator(
    IRouteManager routeManager,
    StateRepository stateRepository,
    DomainFamilyStore familyStore,
    DomainIntelligenceStateStore? ownedRouteStore = null,
    ILogger<RouteDecisionCoordinator>? logger = null)
    : IRouteDecisionCoordinator
{
    private readonly IRouteManager _routeManager = routeManager;
    private readonly StateRepository _stateRepository = stateRepository;
    private readonly DomainFamilyStore _familyStore = familyStore;
    private readonly DomainIntelligenceStateStore? _ownedRouteStore = ownedRouteStore;
    private readonly ILogger<RouteDecisionCoordinator>? _logger = logger;

    private readonly ConcurrentDictionary<
        string,
        Lazy<Task<RouteDecisionResult>>> _inFlight =
        new(StringComparer.Ordinal);

    /// <summary>
    /// Identities (prefix|nexthop|ifindex — the runtime identity format)
    /// of the routes THIS coordinator installed and has not yet removed.
    /// Sweeps delete ONLY routes whose identity is recorded here, so a
    /// manually configured route or country-prefix route for the same
    /// address is never touched.
    /// </summary>
    private readonly ConcurrentDictionary<string, byte> _ownedInstalls =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly object _persistLock = new();
    private bool _ownedRoutesLoaded;

    private IPAddress? _lastGateway;
    private uint _lastInterfaceIndex;

    public async Task<RouteDecisionResult> RequestDirectRouteAsync(
        DirectRouteRequest request,
        CancellationToken cancellationToken = default)
    {
        string key = request.Address.ToString();

        // A cached confirmation must NEVER certify a route that has
        // disappeared or become invalid (Windows active-store routes can
        // vanish on interface bounce — Phase 3E.3B live finding). Bounded
        // single retry: re-install + confirm when the cached route is gone.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            bool cached = _inFlight.TryGetValue(key, out Lazy<Task<RouteDecisionResult>>? existing);

            Lazy<Task<RouteDecisionResult>> lazy = existing
                ?? _inFlight.GetOrAdd(
                    key,
                    new Lazy<Task<RouteDecisionResult>>(
                        () => ExecuteInstallAsync(request)));

            RouteDecisionResult result = await lazy.Value.WaitAsync(
                CancellationToken.None);

            if (cached
                && result.Confirmed
                && !await RouteStillExistsAsync(request.Address))
            {
                _inFlight.TryRemove(key, out _);
                continue; // fresh install + effective-route confirmation
            }

            if (!result.Confirmed
                && _inFlight.TryRemove(key, out Lazy<Task<RouteDecisionResult>>? removed)
                && !ReferenceEquals(removed, lazy))
            {
                // A newer decision raced in while this one failed; keep it.
                _inFlight[key] = removed;
            }

            // Confirmed entries stay cached: repeated DNS responses for the
            // same destination short-circuit without re-installing; the
            // bounded sweep clears them when the address expires or the
            // applied gateway changes.
            return result;
        }

        // Unreachable (the loop always returns on the second attempt).
        return new RouteDecisionResult(
            Confirmed: false,
            Reason: "route confirmation retry exhausted",
            CoordinatorLatency: TimeSpan.Zero);
    }

    /// <summary>
    /// Targeted effective-route check (NOT a reconcile) for a cached
    /// confirmation: the /32 must still exist via the APPLIED gateway and
    /// interface. Failures are conservative (route treated as gone).
    /// </summary>
    private async Task<bool> RouteStillExistsAsync(IPAddress address)
    {
        try
        {
            (IPAddress gateway, uint interfaceIndex) = await ResolveGatewayAsync();
            string prefix = $"{address}/32";

            IReadOnlyList<SystemRoute> effective =
                await _routeManager.GetIpv4RoutesAsync();

            return effective.Any(r =>
                r.DestinationPrefix == prefix
                && r.InterfaceIndex == interfaceIndex
                && r.NextHop.Equals(gateway));
        }
        catch (Exception exception)
        {
            _logger?.LogDebug(
                exception,
                "Cached route confirmation could not be re-verified; " +
                "re-installing the learned route.");
            return false;
        }
    }

    private async Task<RouteDecisionResult> ExecuteInstallAsync(
        DirectRouteRequest request)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();

        try
        {
            (IPAddress gateway, uint interfaceIndex) =
                await ResolveGatewayAsync();

            _lastGateway = gateway;
            _lastInterfaceIndex = interfaceIndex;

            ManagedRoute route = new()
            {
                DestinationPrefix = $"{request.Address}/32",
                Gateway = gateway,
                InterfaceIndex = interfaceIndex,
                Metric = 5
            };

            await _routeManager.AddRoutesAsync([route]);

            // Confirm: the effective route must exist before returning.
            IReadOnlyList<SystemRoute> effective =
                await _routeManager.GetIpv4RoutesAsync();

            bool confirmed = effective.Any(r =>
                r.DestinationPrefix == route.DestinationPrefix
                && r.InterfaceIndex == interfaceIndex
                && r.NextHop.Equals(gateway));

            if (!confirmed)
            {
                _logger?.LogWarning(
                    "Domain route {Route} was installed but not observed " +
                    "in the effective route table.",
                    route.DestinationPrefix);

                return new RouteDecisionResult(
                    Confirmed: false,
                    Reason: "installed route not observed in the effective route table",
                    CoordinatorLatency: stopwatch.Elapsed);
            }

            _ownedInstalls.TryAdd(route.Identity, 0);
            PersistOwnedRoutes();

            _logger?.LogInformation(
                "Domain-intelligence route confirmed: {Route} via {Gateway} " +
                "in {LatencyMs} ms.",
                route.DestinationPrefix,
                gateway,
                stopwatch.ElapsedMilliseconds);

            return new RouteDecisionResult(
                Confirmed: true,
                Reason: null,
                CoordinatorLatency: stopwatch.Elapsed);
        }
        catch (Exception exception)
        {
            _logger?.LogWarning(
                exception,
                "Domain route installation failed for {Address}.",
                request.Address);

            return new RouteDecisionResult(
                Confirmed: false,
                Reason: exception.Message,
                CoordinatorLatency: stopwatch.Elapsed);
        }
    }

    private async Task<(IPAddress Gateway, uint InterfaceIndex)>
        ResolveGatewayAsync()
    {
        PathVeer.Core.State.PathVeerState? state =
            await _stateRepository.LoadAsync();

        if (!string.IsNullOrWhiteSpace(state.Gateway)
            && IPAddress.TryParse(state.Gateway, out IPAddress? gateway)
            && state.InterfaceIndex is > 0)
        {
            return (gateway, (uint)state.InterfaceIndex);
        }

        throw new InvalidOperationException(
            "No applied gateway/interface in runtime state; the domain " +
            "route cannot be installed (routing is not currently applied).");
    }

    /// <summary>
    /// Startup recovery: deletes the routes a PREVIOUS run installed and
    /// never removed (persisted owned identities). Runs before the
    /// resolver binds, on every Service start, enabled or disabled — the
    /// family store is in-memory and empty at this point, so recorded
    /// routes are stale by definition unless re-learned.
    /// </summary>
    public async Task<int> RecoverOwnedRoutesAsync(
        CancellationToken cancellationToken = default)
    {
        if (_ownedRouteStore is null)
        {
            return 0;
        }

        EnsureOwnedRoutesLoaded();
        _inFlight.Clear();

        if (_ownedInstalls.IsEmpty)
        {
            return 0;
        }

        try
        {
            IReadOnlyList<SystemRoute> effective =
                await _routeManager.GetIpv4RoutesAsync(cancellationToken);

            List<ManagedRoute> stale = effective
                .Where(r => _ownedInstalls.ContainsKey(Identity(r)))
                .Where(r => !HasActiveClaimPrefix(r.DestinationPrefix))
                .Select(r => new ManagedRoute
                {
                    DestinationPrefix = r.DestinationPrefix,
                    Gateway = r.NextHop,
                    InterfaceIndex = r.InterfaceIndex,
                    Metric = r.RouteMetric
                })
                .ToList();

            if (stale.Count == 0)
            {
                return 0;
            }

            await _routeManager.DeleteRoutesAsync(stale, cancellationToken);

            foreach (ManagedRoute route in stale)
            {
                _ownedInstalls.TryRemove(route.Identity, out _);
            }

            PersistOwnedRoutes();

            _logger?.LogInformation(
                "RECOVERY: removed {Count} learned route(s) left by a " +
                "previous domain-intelligence run.",
                stale.Count);

            return stale.Count;
        }
        catch (Exception exception)
        {
            _logger?.LogWarning(
                exception,
                "RECOVERY: learned-route cleanup failed; stale routes may " +
                "remain until the next successful run.");
            return 0;
        }
    }

    /// <summary>
    /// Removes ALL routes this coordinator (or a previous run, via the
    /// persisted identities) installed and has not yet removed. Used on
    /// the normal stop path: the family store is memory-only, so learned
    /// routes cannot be maintained after a restart — leaving them would
    /// orphan them. Only tracked identities are deleted; manual and
    /// country-prefix routes are never touched.
    /// </summary>
    public async Task<int> RemoveAllOwnedRoutesAsync(
        CancellationToken cancellationToken = default)
    {
        EnsureOwnedRoutesLoaded();

        if (_ownedInstalls.IsEmpty)
        {
            return 0;
        }

        try
        {
            IReadOnlyList<SystemRoute> effective =
                await _routeManager.GetIpv4RoutesAsync(cancellationToken);

            List<ManagedRoute> routes = effective
                .Where(r => _ownedInstalls.ContainsKey(Identity(r)))
                .Select(r => new ManagedRoute
                {
                    DestinationPrefix = r.DestinationPrefix,
                    Gateway = r.NextHop,
                    InterfaceIndex = r.InterfaceIndex,
                    Metric = r.RouteMetric
                })
                .ToList();

            if (routes.Count == 0)
            {
                return 0;
            }

            await _routeManager.DeleteRoutesAsync(routes, cancellationToken);

            foreach (ManagedRoute route in routes)
            {
                _ownedInstalls.TryRemove(route.Identity, out _);
            }

            PersistOwnedRoutes();

            _logger?.LogInformation(
                "Removed {Count} owned learned route(s) on shutdown.",
                routes.Count);

            return routes.Count;
        }
        catch (Exception exception)
        {
            _logger?.LogWarning(
                exception,
                "Owned learned-route cleanup on shutdown failed; the next " +
                "start's recovery pass retries (persisted identities).");
            return 0;
        }
    }

    /// <summary>
    /// Bounded sweep (invoked periodically by the hosted service — never
    /// a full reconcile):
    /// 1. invalidates confirmations and coordinator-owned routes when the
    ///    applied gateway/interface changed;
    /// 2. expires family-store entries past their TTL and deletes ONLY
    ///    coordinator-owned routes for addresses with no remaining valid
    ///    claim.
    /// Returns the number of route deletions performed.
    /// </summary>
    public async Task<int> RemoveExpiredAsync()
    {
        int removed = await InvalidateStaleGatewayStateAsync();

        IReadOnlyList<(string Family, IPAddress Address)> expired =
            _familyStore.Expire();

        if (expired.Count == 0)
        {
            return removed;
        }

        // Drop cached confirmations BEFORE deleting routes: an address
        // re-claimed between expiry and deletion re-coordinates with a
        // fresh install + confirmation instead of short-circuiting on a
        // stale confirmed entry.
        foreach ((_, IPAddress address) in expired)
        {
            _inFlight.TryRemove(address.ToString(), out _);
        }

        // Expiration cannot remove routes with valid remaining claims:
        // a shared address still claimed by a trusted family (and still
        // part of the desired-state merge) is never deleted here.
        List<IPAddress> deletable = expired
            .Select(entry => entry.Address)
            .Distinct()
            .Where(address => !HasActiveClaim(address))
            .ToList();

        removed += await DeleteOwnedRoutesAsync(deletable);

        return removed;
    }

    /// <summary>
    /// Detects a change of the applied gateway/interface and invalidates
    /// the state certified under the previous one: cached confirmations
    /// are cleared (they must never certify a route that no longer
    /// matches the applied routing), and owned routes observed under the
    /// previous gateway are deleted — the desired-state merge re-adds
    /// them under the current gateway on the next reconcile cycle.
    /// </summary>
    private async Task<int> InvalidateStaleGatewayStateAsync()
    {
        IPAddress gateway;
        uint interfaceIndex;

        try
        {
            (gateway, interfaceIndex) = await ResolveGatewayAsync();
        }
        catch
        {
            // No applied state: nothing to invalidate against.
            return 0;
        }

        IPAddress? previousGateway = _lastGateway;
        uint previousInterfaceIndex = _lastInterfaceIndex;

        _lastGateway = gateway;
        _lastInterfaceIndex = interfaceIndex;

        if (previousGateway is null
            || (gateway.Equals(previousGateway)
                && interfaceIndex == previousInterfaceIndex))
        {
            return 0;
        }

        _logger?.LogInformation(
            "Applied gateway changed ({Previous} -> {Current}); " +
            "invalidating cached domain-route confirmations.",
            previousGateway,
            gateway);

        _inFlight.Clear();

        try
        {
            IReadOnlyList<SystemRoute> effective =
                await _routeManager.GetIpv4RoutesAsync();

            List<ManagedRoute> stale = effective
                .Where(r => r.InterfaceIndex == previousInterfaceIndex
                    && r.NextHop.Equals(previousGateway)
                    && _ownedInstalls.ContainsKey(Identity(r)))
                .Select(r => new ManagedRoute
                {
                    DestinationPrefix = r.DestinationPrefix,
                    Gateway = r.NextHop,
                    InterfaceIndex = r.InterfaceIndex,
                    Metric = r.RouteMetric
                })
                .ToList();

            if (stale.Count == 0)
            {
                return 0;
            }

            await _routeManager.DeleteRoutesAsync(stale);

            foreach (ManagedRoute route in stale)
            {
                _ownedInstalls.TryRemove(route.Identity, out _);
            }

            PersistOwnedRoutes();

            _logger?.LogInformation(
                "Removed {Count} learned route(s) certified under the " +
                "previous gateway; they are re-installed under the " +
                "current gateway by the desired-state merge.",
                stale.Count);

            return stale.Count;
        }
        catch (Exception exception)
        {
            _logger?.LogDebug(
                exception,
                "Learned-route cleanup after a gateway change failed; " +
                "the next sweep retries.");
            return 0;
        }
    }

    private async Task<int> DeleteOwnedRoutesAsync(
        IReadOnlyList<IPAddress> addresses)
    {
        if (addresses.Count == 0)
        {
            return 0;
        }

        try
        {
            IReadOnlyList<SystemRoute> effective =
                await _routeManager.GetIpv4RoutesAsync();

            HashSet<string> prefixes = addresses
                .Select(address => $"{address}/32")
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            List<ManagedRoute> routes = effective
                .Where(r => prefixes.Contains(r.DestinationPrefix))
                .Where(r => _ownedInstalls.ContainsKey(Identity(r)))
                .Select(r => new ManagedRoute
                {
                    DestinationPrefix = r.DestinationPrefix,
                    Gateway = r.NextHop,
                    InterfaceIndex = r.InterfaceIndex,
                    Metric = r.RouteMetric
                })
                .ToList();

            if (routes.Count == 0)
            {
                return 0;
            }

            await _routeManager.DeleteRoutesAsync(routes);

            foreach (ManagedRoute route in routes)
            {
                _ownedInstalls.TryRemove(route.Identity, out _);
            }

            PersistOwnedRoutes();

            _logger?.LogInformation(
                "Removed {Count} expired domain route(s).",
                routes.Count);

            return routes.Count;
        }
        catch (Exception exception)
        {
            _logger?.LogDebug(
                exception,
                "Expired domain-route removal failed.");
            return 0;
        }
    }

    private bool HasActiveClaim(IPAddress address)
    {
        string addressText = address.ToString();

        return _familyStore.Snapshot().Values.Any(family =>
            family.Verdict == DomainFamilyVerdict.DomesticPublic
            && family.Addresses.Any(entry =>
                string.Equals(
                    entry.Address,
                    addressText,
                    StringComparison.Ordinal)));
    }

    private bool HasActiveClaimPrefix(string destinationPrefix)
    {
        string address = destinationPrefix.EndsWith("/32", StringComparison.Ordinal)
            ? destinationPrefix[..^3]
            : destinationPrefix;

        return IPAddress.TryParse(address, out IPAddress? parsed)
            && HasActiveClaim(parsed);
    }

    private static string Identity(SystemRoute route) =>
        $"{route.DestinationPrefix}|{route.NextHop}|{route.InterfaceIndex}";

    /// <summary>
    /// Loads persisted owned-route identities once (startup recovery).
    /// </summary>
    private void EnsureOwnedRoutesLoaded()
    {
        if (_ownedRoutesLoaded || _ownedRouteStore is null)
        {
            return;
        }

        lock (_persistLock)
        {
            if (_ownedRoutesLoaded)
            {
                return;
            }

            try
            {
                DomainIntelligenceState state = _ownedRouteStore.Load();

                foreach (string identity in state.OwnedRouteIdentities)
                {
                    if (!string.IsNullOrWhiteSpace(identity))
                    {
                        _ownedInstalls.TryAdd(identity.Trim(), 0);
                    }
                }
            }
            catch (Exception exception)
            {
                _logger?.LogWarning(
                    exception,
                    "Could not load persisted domain-route ownership; " +
                    "stale routes will be cleaned on the next sweep.");
            }

            _ownedRoutesLoaded = true;
        }
    }

    /// <summary>
    /// Persists the owned-route identities (minimal recovery metadata:
    /// route identities only — no browsing data, no domains). Other
    /// state fields are preserved by loading the current record first.
    /// </summary>
    private void PersistOwnedRoutes()
    {
        if (_ownedRouteStore is null)
        {
            return;
        }

        lock (_persistLock)
        {
            try
            {
                DomainIntelligenceState current = _ownedRouteStore.Load();

                _ownedRouteStore.Save(new DomainIntelligenceState
                {
                    NrptActive = current.NrptActive,
                    ActivatedAtUtc = current.ActivatedAtUtc,
                    OwnedNamespaces = current.OwnedNamespaces,
                    OwnedRouteIdentities = [.. _ownedInstalls.Keys]
                });
            }
            catch (Exception exception)
            {
                _logger?.LogDebug(
                    exception,
                    "Could not persist domain-route ownership metadata; " +
                    "route cleanup falls back to the next sweep.");
            }
        }
    }
}
