using System.Net;
using System.Net.Sockets;

namespace PathVeer.Core.Domains;

/// <summary>
/// Read-only bridge from the DomainFamilyStore into the routing
/// observation pipeline: returns each learned address of a family with
/// a trusted (DomesticPublic) verdict as an "ip/32" prefix, exactly like
/// custom-route resolutions. Addresses of invalidated or expired
/// families are excluded; private-intranet addresses are included (that
/// is the Tamin authentication case).
///
/// Expiry correctness (Phase 3E.3A): addresses past their effective
/// lifetime are EXCLUDED even before the coordinator's bounded sweep
/// removes their routes — the desired-state merge therefore never
/// advertises an expired address, and reconciliation cannot re-install
/// a route the coordinator is about to delete.
///
/// Route safety: these are /32 prefixes only — the classifier has
/// already rejected protected local/VPN/corporate subnets — so they join
/// the desired-prefix merge through the SAME ownership path as custom
/// routes, and reconciliation maintains/removes them through existing
/// ownership machinery.
/// </summary>
public sealed class DomainRoutePolicySource(
    DomainFamilyStore store)
    : IDomainRoutePolicySource
{
    private readonly DomainFamilyStore _store = store;

    public Task<IReadOnlyList<string>> GetLearnedPrefixesAsync(
        CancellationToken cancellationToken = default)
    {
        List<string> prefixes = [];
        HashSet<string> seen = new(StringComparer.Ordinal);

        HashSet<string> expired = _store.PeekExpiredAddresses()
            .Select(address => address.ToString())
            .ToHashSet(StringComparer.Ordinal);

        foreach (DomainFamily family in _store.Snapshot().Values)
        {
            if (family.Verdict != DomainFamilyVerdict.DomesticPublic)
            {
                continue;
            }

            foreach (DomainFamilyAddress address in family.Addresses)
            {
                if (expired.Contains(address.Address))
                {
                    continue;
                }

                if (!IPAddress.TryParse(address.Address, out IPAddress? parsed)
                    || parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    continue;
                }

                string prefix = $"{address.Address}/32";

                if (seen.Add(prefix))
                {
                    prefixes.Add(prefix);
                }
            }
        }

        return Task.FromResult<IReadOnlyList<string>>(prefixes);
    }
}
