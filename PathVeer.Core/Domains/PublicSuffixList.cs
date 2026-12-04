using System.Buffers;

namespace PathVeer.Core.Domains;

/// <summary>
/// Registrable-domain (eTLD+1) extraction using the full
/// <see href="https://publicsuffix.org/">Public Suffix List</see> embedded
/// as a resource (list revision bundled at build time; MPL-2.0 licensed).
///
/// Handles standard rules, wildcard rules ("*.ck") and exception rules
/// ("!www.ck") per the PSL algorithm.
/// </summary>
public sealed class PublicSuffixList
{
    private readonly HashSet<string> _rules;
    private readonly HashSet<string> _wildcardRules;
    private readonly HashSet<string> _exceptionRules;

    private const string EmbeddedResourceName =
        "PathVeer.Core.Domains.Resources.public_suffix_list.dat";

    private PublicSuffixList(
        HashSet<string> rules,
        HashSet<string> wildcardRules,
        HashSet<string> exceptionRules)
    {
        _rules = rules;
        _wildcardRules = wildcardRules;
        _exceptionRules = exceptionRules;
    }

    public static PublicSuffixList LoadEmbedded()
    {
        System.Reflection.Assembly assembly =
            typeof(PublicSuffixList).Assembly;

        using System.IO.Stream stream =
            assembly.GetManifestResourceStream(EmbeddedResourceName)
            ?? throw new InvalidOperationException(
                "Embedded Public Suffix List resource is missing.");

        using var reader =
            new System.IO.StreamReader(stream, System.Text.Encoding.UTF8);

        HashSet<string> rules = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> wildcards = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> exceptions = new(StringComparer.OrdinalIgnoreCase);

        string? line;

        while ((line = reader.ReadLine()) is not null)
        {
            string trimmed = line.Trim();

            if (trimmed.Length == 0 || trimmed.StartsWith("//"))
            {
                continue;
            }

            // IDN entries are unicode already in the bundled file; the
            // punycode block is skipped by the leading-comment separation.
            if (trimmed.StartsWith("!", StringComparison.Ordinal))
            {
                exceptions.Add(trimmed[1..]);
            }
            else if (trimmed.StartsWith("*.", StringComparison.Ordinal))
            {
                wildcards.Add(trimmed[2..]);
            }
            else
            {
                rules.Add(trimmed);
            }
        }

        return new PublicSuffixList(rules, wildcards, exceptions);
    }

    /// <summary>
    /// Returns the registrable domain (public suffix + one label) for the
    /// host, per PSL semantics. IP literals and single-label hosts return
    /// the input unchanged. Null host/empty returns the input.
    /// </summary>
    public string RegistrableDomain(string host)
    {
        string normalized = host.Trim().TrimEnd('.').ToLowerInvariant();

        if (normalized.Length == 0
            || System.Net.IPAddress.TryParse(normalized, out _))
        {
            return normalized;
        }

        string[] labels = normalized.Split('.');

        for (int i = 0; i < labels.Length; i++)
        {
            string candidate = string.Join('.', labels[i..]);

            if (_exceptionRules.Contains(candidate))
            {
                // Exception rule: the registrable domain is the rule
                // itself minus its leftmost label.
                return string.Join('.', labels[i..]) is string ex && labels.Length - i >= 2
                    ? string.Join('.', labels[(i + 1)..])
                    : candidate;
            }

            if (_wildcardRules.Contains(candidate))
            {
                // "*.ck": the label LEFT of the candidate is part of the
                // public suffix → registrable domain is one label above.
                return i > 0
                    ? string.Join('.', labels[(i - 1)..])
                    : normalized;
            }

            if (_rules.Contains(candidate))
            {
                return i > 0
                    ? string.Join('.', labels[(i - 1)..])
                    : normalized; // The host IS a public suffix.
            }
        }

        // Unknown TLD: PSL default rule — the TLD is the public suffix.
        return labels.Length >= 2
            ? string.Join('.', labels[^2..])
            : normalized;
    }

    public bool IsPublicSuffix(string candidate)
    {
        string normalized = candidate.Trim().TrimEnd('.').ToLowerInvariant();
        return _rules.Contains(normalized)
            || _wildcardRules.Contains(normalized)
            || _exceptionRules.Contains(normalized);
    }
}
