using PathVeer.Core.CustomRoutes;

namespace PathVeer.Core.Networking;

/// <summary>
/// Formats a <see cref="DirectTargetsSnapshot"/> as a Proxifier v4
/// Target Hosts list: entries separated by "; ".
///
/// Syntax verified against the official Proxifier v4 documentation
/// (https://www.proxifier.com/docs/win-v4/rules.html): Target hosts accept
/// hostnames (with * / ? wildcards), IPv4/IPv6 addresses, IPv4 CIDR
/// notation (e.g. 192.168.0.0/24), and minus-sign ranges, separated by
/// semicolons.
///
/// Ordering (deterministic): enabled custom-route hostnames, then custom
/// IPv4 addresses, then custom CIDRs (each sorted and de-duplicated), then
/// the country prefixes in the Service's canonical numeric CIDR order
/// (de-duplicated). Operator-curated custom routes come first because
/// they are the most intentional entries.
///
/// Exclusions: disabled custom routes are never emitted. There are no
/// wildcard domains invented from prefixes and no unrelated system or VPN
/// endpoint routes — the snapshot carries only country prefixes and
/// custom routes by construction.
/// </summary>
public static class ProxifierTargetHostsBuilder
{
    public static string Build(DirectTargetsSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        List<string> targets = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        void Add(string value)
        {
            string trimmed = value.Trim();

            if (trimmed.Length == 0)
            {
                return;
            }

            if (seen.Add(trimmed))
            {
                targets.Add(trimmed);
            }
        }

        foreach (string hostname in SelectSorted(
            snapshot.CustomRoutes,
            CustomRouteEntryType.Domain,
            StringComparer.OrdinalIgnoreCase))
        {
            Add(hostname);
        }

        foreach (string address in SelectSorted(
            snapshot.CustomRoutes,
            CustomRouteEntryType.IpAddress,
            StringComparer.Ordinal))
        {
            Add(address);
        }

        foreach (string cidr in SelectSorted(
            snapshot.CustomRoutes,
            CustomRouteEntryType.Cidr,
            StringComparer.Ordinal))
        {
            Add(cidr);
        }

        // Country prefixes arrive in the Service's canonical numeric
        // sort (address, then prefix length); preserve that deterministic
        // order and only remove duplicates.
        foreach (string prefix in snapshot.CountryPrefixes)
        {
            Add(prefix);
        }

        return string.Join("; ", targets);
    }

    private static IEnumerable<string> SelectSorted(
        IReadOnlyList<CustomRouteEntry> routes,
        CustomRouteEntryType type,
        StringComparer comparer) =>
        routes
            .Where(route => route.Enabled && route.Type == type)
            .Select(route => route.Value.Trim())
            .Where(value => value.Length > 0)
            .Distinct(comparer)
            .OrderBy(value => value, comparer);
}
