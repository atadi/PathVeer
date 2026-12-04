using System.Collections.Concurrent;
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
///   machinery maintains it; expired routes are removed by the store
///   expiry + a bounded sweep (never a full reconcile).
/// - <b>Gateway/interface</b>: taken from the applied runtime state
///   (the same gateway the country-prefix routes use).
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
    ILogger<RouteDecisionCoordinator>? logger = null)
    : IRouteDecisionCoordinator
{
    private readonly IRouteManager _routeManager = routeManager;
    private readonly StateRepository _stateRepository = stateRepository;
    private readonly DomainFamilyStore _familyStore = familyStore;
    private readonly ILogger<RouteDecisionCoordinator>? _logger = logger;

    private readonly ConcurrentDictionary<
        string,
        Lazy<Task<RouteDecisionResult>>> _inFlight =
        new(StringComparer.Ordinal);

    public async Task<RouteDecisionResult> RequestDirectRouteAsync(
        DirectRouteRequest request,
        CancellationToken cancellationToken = default)
    {
        string key = request.Address.ToString();

        Lazy<Task<RouteDecisionResult>> lazy = _inFlight.GetOrAdd(
            key,
            new Lazy<Task<RouteDecisionResult>>(
                () => ExecuteInstallAsync(request)));

        RouteDecisionResult result = await lazy.Value.WaitAsync(
            CancellationToken.None);

        if (!result.Confirmed
            && _inFlight.TryRemove(key, out Lazy<Task<RouteDecisionResult>>? removed)
            && !ReferenceEquals(removed, lazy))
        {
            // A newer decision raced in while this one failed; keep it.
            _inFlight[key] = removed;
        }

        // Confirmed entries stay cached: repeated DNS responses for the
        // same destination short-circuit without re-installing, and
        // RemoveExpiredAsync clears them when the address expires.
        return result;
    }

    private async Task<RouteDecisionResult> ExecuteInstallAsync(
        DirectRouteRequest request)
    {
        try
        {
            (IPAddress gateway, uint interfaceIndex) =
                await ResolveGatewayAsync();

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
                && r.InterfaceIndex == interfaceIndex);

            if (!confirmed)
            {
                _logger?.LogWarning(
                    "Domain route {Route} was installed but not observed " +
                    "in the effective route table.",
                    route.DestinationPrefix);

                return new RouteDecisionResult(
                    Confirmed: false,
                    Reason: "installed route not observed in the effective route table",
                    CoordinatorLatency: TimeSpan.Zero);
            }

            _logger?.LogInformation(
                "Domain-intelligence route confirmed: {Route} via {Gateway}.",
                route.DestinationPrefix,
                gateway);

            return new RouteDecisionResult(
                Confirmed: true,
                Reason: null,
                CoordinatorLatency: TimeSpan.Zero);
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
                CoordinatorLatency: TimeSpan.Zero);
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
    /// Removes routes for expired learned addresses. Called
    /// opportunistically by the hosted service (bounded, never a full
    /// reconcile). Uses the family store's expiry evaluation + targeted
    /// deletion through the SAME route manager.
    /// </summary>
    public async Task<int> RemoveExpiredAsync()
    {
        var expired = _familyStore.Expire();

        if (expired.Count == 0)
        {
            return 0;
        }

        IPAddress gateway;
        uint interfaceIndex;

        try
        {
            (gateway, interfaceIndex) = await ResolveGatewayAsync();
        }
        catch
        {
            return 0;
        }

        ManagedRoute[] routes = expired
            .Select(e => new ManagedRoute
            {
                DestinationPrefix = $"{e.Address}/32",
                Gateway = gateway,
                InterfaceIndex = interfaceIndex,
                Metric = 5
            })
            .ToArray();

        try
        {
            await _routeManager.DeleteRoutesAsync(routes);
            _logger?.LogInformation(
                "Removed {Count} expired domain route(s).",
                routes.Length);

            // Drop cached confirmations for expired addresses so later
            // queries do not short-circuit on a deleted route.
            foreach ((_, IPAddress address) in expired)
            {
                _inFlight.TryRemove(address.ToString(), out _);
            }

            return routes.Length;
        }
        catch (Exception exception)
        {
            _logger?.LogDebug(
                exception,
                "Expired domain-route removal failed.");
            return 0;
        }
    }
}
