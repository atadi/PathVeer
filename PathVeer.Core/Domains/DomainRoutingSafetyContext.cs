using System.Net;

namespace PathVeer.Core.Domains;

/// <summary>
/// Static safety context (configuration-driven). Production wiring
/// replaces this with live providers reading the effective country
/// prefix dataset and the current local/VPN-adapter subnets.
/// </summary>
public sealed class StaticDomainRoutingSafetyContext(
    IReadOnlyList<System.Net.IPNetwork> countryPrefixes,
    IReadOnlyList<System.Net.IPNetwork> protectedSubnets)
    : IDomainRoutingSafetyContext
{
    private readonly IReadOnlyList<System.Net.IPNetwork> _countryPrefixes =
        countryPrefixes;

    private readonly IReadOnlyList<System.Net.IPNetwork> _protectedSubnets =
        protectedSubnets;

    public IReadOnlyList<System.Net.IPNetwork> GetEffectiveCountryPrefixes() =>
        _countryPrefixes;

    public IReadOnlyList<System.Net.IPNetwork> GetProtectedLocalSubnets() =>
        _protectedSubnets;
}

/// <summary>Empty override source: no operator-managed families.</summary>
public sealed class EmptyManualDomainOverrideSource : IManualDomainOverrideSource
{
    public IReadOnlyCollection<string> GetManuallyManagedDomains() => [];
}
