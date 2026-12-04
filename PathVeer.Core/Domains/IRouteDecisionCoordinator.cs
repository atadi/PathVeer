namespace PathVeer.Core.Domains;

/// <summary>
/// Coordination interface between the DNS classification pipeline and
/// the Service routing authority. There is NO second route-mutation
/// authority: the coordinator runs INSIDE the Service and forwards the
/// decision to the existing route pipeline (the production
/// implementation executes a targeted install through the Service-owned
/// route manager and CONFIRMS the effective Windows route before
/// returning).
///
/// Contract: the DNS pipeline awaits the confirmation (bounded by
/// <see cref="DomainIntelligenceOptions.RouteConfirmTimeout"/>) so the
/// route is in place before the DNS response is released when possible.
/// Implementations must never block unboundedly and must never run a
/// full reconciliation cycle per request (targeted installation only).
/// The request/result records live in <see cref="DomainFamilyModels"/>.
/// </summary>
public interface IRouteDecisionCoordinator
{
    Task<RouteDecisionResult> RequestDirectRouteAsync(
        DirectRouteRequest request,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Simulated coordinator for isolated testing: records requests and
/// confirms immediately. Production wiring uses
/// <see cref="RouteDecisionCoordinator"/> (targeted install + effective-
/// route confirmation through the Service-owned route manager).
/// </summary>
public sealed class SimulatedRouteDecisionCoordinator :
    IRouteDecisionCoordinator
{
    private readonly List<DirectRouteRequest> _requests = [];
    private readonly object _lock = new();
    private readonly Func<DirectRouteRequest, bool>? _confirmOverride;

    public SimulatedRouteDecisionCoordinator(
        Func<DirectRouteRequest, bool>? confirmOverride = null)
    {
        _confirmOverride = confirmOverride;
    }

    public IReadOnlyList<DirectRouteRequest> Requests
    {
        get
        {
            lock (_lock)
            {
                return [.. _requests];
            }
        }
    }

    public Task<RouteDecisionResult> RequestDirectRouteAsync(
        DirectRouteRequest request,
        CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _requests.Add(request);
        }

        bool confirmed = _confirmOverride?.Invoke(request) ?? true;

        return Task.FromResult(new RouteDecisionResult(
            Confirmed: confirmed,
            Reason: confirmed ? null : "simulated route-installation failure",
            CoordinatorLatency: TimeSpan.Zero));
    }
}
