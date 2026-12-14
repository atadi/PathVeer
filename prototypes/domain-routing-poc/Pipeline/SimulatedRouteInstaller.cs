using System.Net;
using System.Net.Sockets;

namespace DomainRoutingPoc.Pipeline;

/// <summary>
/// Safety rules the decision pipeline enforces. These are the PoC form of
/// the production routing-safety constraints (§4 of the discovery):
/// /32-only, no local/VPN-adapter subnets, no broadening.
/// </summary>
public sealed class RoutingSafetyRules
{
    /// <summary>
    /// Simulated country prefix set (production: the live dataset). Used
    /// to recognize domestic public answers.
    /// </summary>
    public required IReadOnlyList<IPNetwork> CountryPrefixes { get; init; }

    /// <summary>
    /// Simulated local/VPN-adapter subnets that must never receive direct
    /// routes (LAN, Docker/WSL/Hyper-V, VPN-adapter subnets).
    /// </summary>
    public required IReadOnlyList<IPNetwork> ProtectedLocalSubnets { get; init; }

    public bool IsDomesticPublic(IPAddress address) =>
        CountryPrefixes.Any(n =>
            n.Contains(address)
            && n.PrefixLength is > 0 and <= 32);

    public bool IsPrivateIntranet(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork
        && !IsDomesticPublic(address)
        && (IsRfc1918(address) || IsLoopbackRange(address));

    public bool IsProtectedLocal(IPAddress address) =>
        ProtectedLocalSubnets.Any(n => n.Contains(address));

    public bool IsForeignPublic(IPAddress address) =>
        !IsDomesticPublic(address) && !IsPrivateIntranet(address);

    private static bool IsRfc1918(IPAddress a) =>
        a.ToString().StartsWith("10.")
        || a.ToString().StartsWith("192.168.")
        || (a.ToString().StartsWith("172.") && int.TryParse(
                a.ToString().Split('.')[1],
                out int second)
            && second is >= 16 and <= 31);

    private static bool IsLoopbackRange(IPAddress a) =>
        a.ToString().StartsWith("127.");
}

/// <summary>Simulated route installer: records decisions in order.</summary>
public sealed class SimulatedRouteInstaller
{
    private readonly List<RouteDecision> _decisions = [];
    private readonly HashSet<string> _installed = [];

    public IReadOnlyList<RouteDecision> Decisions => _decisions;

    public IReadOnlyCollection<string> InstalledRoutes => _installed;

    /// <summary>Applies a decision. Returns false when the decision was
    /// rejected by a safety rule.</summary>
    public bool Apply(RouteDecision decision)
    {
        _decisions.Add(decision);

        switch (decision.Action)
        {
            case RouteAction.Install:
            case RouteAction.Refresh:
                _installed.Add(decision.Address.ToString());
                return true;
            case RouteAction.Expire:
                _installed.Remove(decision.Address.ToString());
                return true;
            default:
                return false;
        }
    }

    public bool IsInstalled(IPAddress address) =>
        _installed.Contains(address.ToString());

    public void Reset() => _decisions.Clear();
}
