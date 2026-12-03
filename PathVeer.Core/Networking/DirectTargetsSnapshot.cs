using PathVeer.Core.CustomRoutes;

namespace PathVeer.Core.Networking;

/// <summary>
/// Authoritative snapshot of every destination PathVeer currently routes
/// through the direct (ISP) path, gathered Service-side:
///
/// - the active country's IPv4 prefixes (canonical CIDR notation), and
/// - the configured custom routes (hostnames, IPv4 addresses, CIDRs).
///
/// Deliberately EXCLUDED: VPN endpoint-protection routes, unrelated
/// Windows routing entries, and disabled custom routes.
/// </summary>
public sealed record DirectTargetsSnapshot
{
    /// <summary>Active direct-country code (e.g. "IR").</summary>
    public string CountryCode { get; init; } = "";

    public IReadOnlyList<string> CountryPrefixes { get; init; } = [];

    /// <summary>All configured custom routes (enabled and disabled);
    /// the export builder applies the enabled filter.</summary>
    public IReadOnlyList<CustomRouteEntry> CustomRoutes { get; init; } = [];
}
