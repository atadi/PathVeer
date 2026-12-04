using System.Net;

namespace PathVeer.Core.Domains;

/// <summary>
/// Coordination interface between the DNS classification pipeline and
/// the Service routing authority. There is NO second route-mutation
/// authority: the coordinator runs INSIDE the Service and forwards the
/// decision to the existing route pipeline (simulated in this phase).
///
/// Contract: the DNS pipeline awaits the confirmation (bounded by
/// <see cref="DomainIntelligenceOptions.RouteConfirmTimeout"/>) so the
/// route is in place before the DNS response is released when possible.
/// Implementations must never block unboundedly and must never run a
/// full reconciliation cycle per request (targeted installation only).
/// </summary>
public interface IRouteDecisionCoordinator
{
    Task<RouteDecisionResult> RequestDirectRouteAsync(
        DirectRouteRequest request,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Simulated coordinator for this phase: records requests and confirms
/// immediately. Production integration replaces this with an in-process
/// targeted route-installation path inside the Service authority.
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

/// <summary>
/// Supplies the safety context the pipeline evaluates against:
/// the effective country-prefix routes (for redundant-route
/// suppression) and the protected local/VPN-adapter subnets.
/// </summary>
public interface IDomainRoutingSafetyContext
{
    IReadOnlyList<IPNetwork> GetEffectiveCountryPrefixes();

    IReadOnlyList<IPNetwork> GetProtectedLocalSubnets();
}

/// <summary>Supplies manually configured domains (highest precedence).</summary>
public interface IManualDomainOverrideSource
{
    /// <summary>
    /// Returns the set of registrable domains that are explicitly
    /// managed by the operator (manual custom routes). Auto-learning
    /// never touches these.
    /// </summary>
    IReadOnlyCollection<string> GetManuallyManagedDomains();
}
