using System.Net;
using PathVeer.Core.Domains;
using PathVeer.Core.Routing;

namespace PathVeer.Core.Domains;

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

/// <summary>
/// Supplies learned /32 prefixes for the routing observation source:
/// domain-intelligence routes join the SAME desired-prefix merge as
/// country prefixes and custom routes, so reconciliation owns and
/// maintains them through the existing machinery.
/// </summary>
public interface IDomainRoutePolicySource
{
    Task<IReadOnlyList<string>> GetLearnedPrefixesAsync(
        CancellationToken cancellationToken = default);
}
