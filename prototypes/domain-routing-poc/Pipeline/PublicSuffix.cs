using System.Net;

namespace DomainRoutingPoc.Pipeline;

/// <summary>
/// Public Suffix List semantics, reduced to a small embedded suffix set for
/// the proof of concept (production bundles the full publicsuffix.org list
/// and refreshes it periodically).
/// </summary>
public sealed class PublicSuffix
{
    private readonly HashSet<string> _suffixes;

    public PublicSuffix(IEnumerable<string> suffixes)
    {
        _suffixes = suffixes
            .Select(s => s.TrimStart('*').TrimStart('.').Trim().ToLowerInvariant())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public static PublicSuffix CreateDefault() => new(
    [
        "com", "net", "org", "edu", "gov", "info",
        "ir", "co.ir", "gov.ir", "org.ir", "id.ir", "net.ir", "sch.ir", "ac.ir",
        "uk", "co.uk", "de", "nl", "ru"
    ]);

    /// <summary>
    /// Extracts the registrable domain (eTLD+1): the public suffix plus one
    /// label. "account.tamin.ir" → "tamin.ir"; "a.b.co.uk" → "b.co.uk".
    /// Unknown TLDs are treated as a single public suffix (PSL default rule).
    /// </summary>
    public string RegistrableDomain(string host)
    {
        string normalized = host.Trim().TrimEnd('.').ToLowerInvariant();

        if (IPAddress.TryParse(normalized, out _))
        {
            return normalized; // IP literals are their own family key.
        }

        string[] labels = normalized.Split('.');

        for (int i = 0; i < labels.Length - 1; i++)
        {
            string candidate = string.Join('.', labels[i..]);

            if (_suffixes.Contains(candidate) && i > 0)
            {
                // candidate itself is a suffix → eTLD+1 is one label above.
                return string.Join('.', labels[(i - 1)..]);
            }
        }

        // No known multi-label suffix matched: the last label is the TLD.
        if (labels.Length >= 2)
        {
            return string.Join('.', labels[^2..]);
        }

        return normalized;
    }
}
