using System.Net;

namespace PathVeer.Core.Domains.Nrpt;

/// <summary>An NRPT rule as reported by Windows (Get-DnsClientNrptRule).</summary>
public sealed record NrptRuleInfo(
    string Namespace,
    IReadOnlyList<string> NameServers,
    string? DisplayName,
    bool Enabled);

/// <summary>Activation result for the catch-all NRPT policy.</summary>
public sealed record NrptActivationResult(
    bool Success,
    string? FailureReason,
    bool AlreadyActive,
    IReadOnlyList<string> OwnedNamespaces);

public sealed record NrptDeactivationResult(
    bool Success,
    int RemovedRules,
    string? FailureReason);

/// <summary>
/// Abstraction over the PowerShell NRPT cmdlets so the policy manager can
/// be tested without touching Windows DNS policy.
/// </summary>
public interface INrptCommandRunner
{
    /// <summary>
    /// Runs a PowerShell command and returns stdout. Non-zero exit or
    /// stderr output throws.
    /// </summary>
    Task<string> RunAsync(string command, CancellationToken cancellationToken = default);
}

/// <summary>
/// PathVeer-owned NRPT lifecycle management for the domain-intelligence
/// catch-all policy.
///
/// Ownership model: every rule the feature creates carries a
/// <see cref="DomainIntelligenceOptions.NrptOwnedRuleMarker"/> display
/// name. Deactivation removes ONLY marker-matched rules — unrelated NRPT
/// rules (corporate, VPN) are never touched.
///
/// Catch-all semantics: Windows NRPT resolves the MOST-SPECIFIC matching
/// namespace, so a "." rule is the least-specific policy and existing
/// more-specific corporate/VPN rules retain precedence automatically.
/// An existing NON-owned "." rule is an incompatible catch-all that must
/// NOT be overwritten (activation fails with a clear reason).
///
/// NRPT nameservers: Windows sends port-53 DNS queries to the rule's
/// nameservers — arbitrary ports are NOT supported by NRPT, hence the
/// production resolver listens on loopback:53.
/// </summary>
public sealed class NrptPolicyManager(
    DomainIntelligenceOptions options,
    INrptCommandRunner commandRunner)
{
    private readonly DomainIntelligenceOptions _options = options;
    private readonly INrptCommandRunner _commandRunner = commandRunner;

    private const string OwnedMarkerPrefix = "DisplayName";

    /// <summary>
    /// Enumerates current NRPT rules via Get-DnsClientNrptRule (JSON).
    ///
    /// Phase 3E.3B live finding: the raw cmdlet objects are CIM instances;
    /// ConvertTo-Json serializes them with a huge CimClass schema block
    /// whose FIRST "Namespace"/"DisplayName" occurrences are schema
    /// metadata (null values), and the actual Namespace/NameServers are
    /// ARRAYS. The project rule parser therefore normalizes the projection
    /// first (Select-Object Namespace, NameServers, DisplayName) so the
    /// JSON carries exactly the properties we parse, in a stable shape
    /// across PowerShell 5.1 and 7.
    /// </summary>
    public async Task<IReadOnlyList<NrptRuleInfo>> GetRulesAsync(
        CancellationToken cancellationToken = default)
    {
        string output = await _commandRunner.RunAsync(
            "Get-DnsClientNrptRule | " +
            "Select-Object Namespace, NameServers, DisplayName | " +
            "ConvertTo-Json -Depth 4 -Compress",
            cancellationToken);

        if (string.IsNullOrWhiteSpace(output)
            || output.Contains("No MSFT_DNSClientNrptRule objects", StringComparison.OrdinalIgnoreCase)
            || output.Trim() == "[]")
        {
            return [];
        }

        List<NrptRuleInfo> rules = [];

        if (output.TrimStart().StartsWith('{'))
        {
            // Single rule serialized as an object.
            NrptRuleInfo? rule = ParseRule(output);
            if (rule is not null)
            {
                rules.Add(rule);
            }
            return rules;
        }

        return ParseRules(output);
    }

    private static List<NrptRuleInfo> ParseRules(string json)
    {
        List<NrptRuleInfo> rules = [];

        // Lightweight split on rule objects: ConvertTo-Json array elements.
        int index = 0;

        while (true)
        {
            int start = json.IndexOf('{', index);

            if (start < 0)
            {
                break;
            }

            int end = json.IndexOf('}', start);

            if (end < 0)
            {
                break;
            }

            string chunk = json[start..(end + 1)];
            NrptRuleInfo? rule = ParseRule(chunk);

            if (rule is not null)
            {
                rules.Add(rule);
            }

            index = end + 1;
        }

        return rules;
    }

    private static NrptRuleInfo? ParseRule(string json)
    {
        // With the Select-Object normalization the shape is stable:
        //   {"Namespace":["."],"NameServers":["127.0.0.1","172.19.0.2"],
        //    "DisplayName":"PathVeer Domain Intelligence (managed)"}
        // Namespace/NameServers are string[] (always JSON arrays even for
        // a single element); DisplayName is a string or null.
        string ns = ExtractFirstValue(json, "Namespace");
        string? displayName = ExtractOptionalString(json, "DisplayName");
        List<string> servers = ExtractNameServers(json);

        if (string.IsNullOrEmpty(ns))
        {
            return null;
        }

        return new NrptRuleInfo(
            Namespace: ns.Trim('"'),
            NameServers: servers,
            DisplayName: displayName,
            Enabled: true);
    }

    /// <summary>
    /// Extracts the FIRST string element of a JSON-array property value
    /// (falls back to the plain string form for older shapes).
    /// </summary>
    private static string ExtractFirstValue(string json, string property)
    {
        const string propertyKey = "\"";
        string needle = propertyKey + property + "\"";

        int nameIndex = json.IndexOf(
            needle,
            StringComparison.OrdinalIgnoreCase);

        if (nameIndex < 0)
        {
            return "";
        }

        int colon = json.IndexOf(':', nameIndex + needle.Length);

        if (colon < 0)
        {
            return "";
        }

        // Array form: ["value", ...] (or ["value"]).
        int openBracket = json.IndexOf('[', colon);
        int openQuote = json.IndexOf('"', colon);

        if (openBracket >= 0 && (openQuote < 0 || openBracket < openQuote))
        {
            int firstElementStart = json.IndexOf('"', openBracket);
            int closeBracket = json.IndexOf(']', openBracket);

            if (firstElementStart >= 0
                && (closeBracket < 0 || firstElementStart < closeBracket))
            {
                int elementEnd = json.IndexOf('"', firstElementStart + 1);

                if (elementEnd > firstElementStart)
                {
                    return json[(firstElementStart + 1)..elementEnd];
                }
            }

            return "";
        }

        return ExtractString(json, property);
    }

    /// <summary>
    /// Extracts the nameserver list from a Get-DnsClientNrptRule JSON
    /// property. ConvertTo-Json serializes the string[] either as a JSON
    /// array (multi-element or single-element) or — for older shapes —
    /// as a space/comma-separated string. Both forms are handled; a JSON
    /// array yields every element (the first-quote/second-quote string
    /// form would truncate multi-element lists to the first server).
    /// </summary>
    private static List<string> ExtractNameServers(string json)
    {
        const string property = "\"NameServers\"";

        int nameIndex = json.IndexOf(
            property,
            StringComparison.OrdinalIgnoreCase);

        if (nameIndex < 0)
        {
            return [];
        }

        int colon = json.IndexOf(':', nameIndex + property.Length);

        if (colon < 0)
        {
            return [];
        }

        int openBracket = json.IndexOf('[', colon);
        int openQuote = json.IndexOf('"', colon);

        if (openBracket >= 0 && (openQuote < 0 || openBracket < openQuote))
        {
            // JSON array form: collect every quoted element until ']'.
            List<string> elements = [];
            int cursor = openBracket + 1;

            while (cursor < json.Length)
            {
                int closeBracket = json.IndexOf(']', cursor);

                int start = json.IndexOf('"', cursor);

                if (start < 0 || (closeBracket >= 0 && closeBracket < start))
                {
                    break;
                }

                int end = json.IndexOf('"', start + 1);

                if (end < 0)
                {
                    break;
                }

                string element = json[(start + 1)..end];

                if (element.Length > 0)
                {
                    elements.Add(element);
                }

                cursor = end + 1;
            }

            return elements;
        }

        // Plain string form (space- and/or comma-separated).
        string value = openQuote >= 0
            ? ExtractString(json, "NameServers")
            : string.Empty;

        if (string.IsNullOrEmpty(value) || value == "null")
        {
            return [];
        }

        List<string> servers = [];

        foreach (string server in value.Split(
            [' ', ','],
            StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = server.Trim().Trim('"', '[', ']');

            if (trimmed.Length > 0 && trimmed != "null")
            {
                servers.Add(trimmed);
            }
        }

        return servers;
    }

    private static string ExtractString(string json, string property)
    {
        int nameIndex = json.IndexOf(
            '"' + property + '"',
            StringComparison.OrdinalIgnoreCase);

        if (nameIndex < 0)
        {
            return "";
        }

        int colon = json.IndexOf(':', nameIndex);
        int valueStart = json.IndexOf('"', colon);

        if (valueStart < 0)
        {
            return "";
        }

        int valueEnd = json.IndexOf('"', valueStart + 1);

        return valueEnd < 0 ? "" : json[(valueStart + 1)..valueEnd];
    }

    private static string? ExtractOptionalString(string json, string property)
    {
        string value = ExtractString(json, property);

        return string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>
    /// Activates the PathVeer catch-all rule. Idempotent. Fails without
    /// changes when an incompatible non-owned "." rule exists.
    /// </summary>
    public async Task<NrptActivationResult> ActivateAsync(
        IPAddress localResolverAddress,
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<NrptRuleInfo> rules =
            await GetRulesAsync(cancellationToken);

        // Existing owned rule → idempotent no-op.
        IReadOnlyList<NrptRuleInfo> owned = GetOwnedRules(rules);

        if (owned.Count > 0)
        {
            return new NrptActivationResult(
                Success: true,
                FailureReason: null,
                AlreadyActive: true,
                OwnedNamespaces: owned.Select(r => r.Namespace).ToArray());
        }

        // Incompatible catch-all detection: a non-owned "." rule must not
        // be overwritten.
        foreach (NrptRuleInfo rule in rules)
        {
            if (rule.Namespace == "." || rule.Namespace == "")
            {
                return new NrptActivationResult(
                    Success: false,
                    FailureReason:
                        $"An existing NRPT catch-all rule (namespace '{rule.Namespace}', " +
                        $"display name '{rule.DisplayName ?? "unnamed"}') is present. " +
                        "PathVeer will not overwrite unrelated DNS policy.",
                    AlreadyActive: false,
                    OwnedNamespaces: []);
            }
        }

        string marker = _options.NrptOwnedRuleMarker.Replace('\'', ' ');

        // Nameservers: the local loopback resolver FIRST, then the
        // operator's previous DNS server as FALLBACK (crash recovery:
        // if the PathVeer resolver dies, Windows fails over to the
        // fallback nameserver and DNS keeps working — no extra process).
        //
        // PowerShell array binding: the -NameServers parameter is a
        // string[]. A single quoted string ('a,b') binds as ONE element
        // ("a,b" — an invalid server); the list must be passed as a
        // real PowerShell array @('a','b') so each nameserver binds as
        // its own element.
        string servers = string.IsNullOrWhiteSpace(_options.NrptFallbackDnsServer)
            ? $"@('{localResolverAddress}')"
            : $"@('{localResolverAddress}','{_options.NrptFallbackDnsServer}')";

        await _commandRunner.RunAsync(
            "Add-DnsClientNrptRule -Namespace '.' " +
            $"-NameServers {servers} " +
            $"-DisplayName '{marker}' -Comment 'managed; safe to remove'",
            cancellationToken);

        // Verify. The NRPT provider writes through the WMI/CIM stack; the
        // new rule can be briefly invisible to a fresh Get-DnsClientNrptRule
        // process (observed live, Phase 3E.3B) — retry bounded.
        NrptRuleInfo? verifiedOwned = null;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (attempt > 0)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
            }

            IReadOnlyList<NrptRuleInfo> verify =
                await GetRulesAsync(cancellationToken);

            verifiedOwned = GetOwnedRules(verify).FirstOrDefault();

            if (verifiedOwned is not null)
            {
                break;
            }
        }

        if (verifiedOwned is null)
        {
            return new NrptActivationResult(
                Success: false,
                FailureReason:
                    "The owned NRPT rule was not found after creation " +
                    "(bounded retry exhausted).",
                AlreadyActive: false,
                OwnedNamespaces: []);
        }

        return new NrptActivationResult(
            Success: true,
            FailureReason: null,
            AlreadyActive: false,
            OwnedNamespaces: [verifiedOwned.Namespace]);
    }

    /// <summary>
    /// Removes ONLY PathVeer-owned rules. Idempotent (zero owned rules is
    /// success).
    /// </summary>
    public async Task<NrptDeactivationResult> DeactivateAsync(
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<NrptRuleInfo> rules =
            await GetRulesAsync(cancellationToken);

        IReadOnlyList<NrptRuleInfo> owned = GetOwnedRules(rules);
        int removed = 0;

        foreach (NrptRuleInfo rule in owned)
        {
            string escaped = rule.Namespace.Replace('\'', ' ');

            await _commandRunner.RunAsync(
                $"Remove-DnsClientNrptRule -Namespace '{escaped}' -Force",
                cancellationToken);
            removed++;
        }

        // Verify.
        IReadOnlyList<NrptRuleInfo> verify =
            await GetRulesAsync(cancellationToken);

        int remaining = GetOwnedRules(verify).Count;

        if (remaining > 0)
        {
            return new NrptDeactivationResult(
                Success: false,
                RemovedRules: removed,
                FailureReason: $"{remaining} owned NRPT rule(s) remain after removal.");
        }

        return new NrptDeactivationResult(
            Success: true,
            RemovedRules: removed,
            FailureReason: null);
    }

    /// <summary>Rules carrying the PathVeer ownership marker.</summary>
    public IReadOnlyList<NrptRuleInfo> GetOwnedRules(
        IReadOnlyList<NrptRuleInfo> rules)
    {
        string marker = _options.NrptOwnedRuleMarker;

        return rules
            .Where(r => string.Equals(
                r.DisplayName,
                marker,
                StringComparison.OrdinalIgnoreCase))
            .ToList();
    }
}
