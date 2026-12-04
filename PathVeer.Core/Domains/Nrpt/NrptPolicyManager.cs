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
    /// </summary>
    public async Task<IReadOnlyList<NrptRuleInfo>> GetRulesAsync(
        CancellationToken cancellationToken = default)
    {
        string output = await _commandRunner.RunAsync(
            "Get-DnsClientNrptRule | ConvertTo-Json -Depth 4 -Compress",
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
        string ns = ExtractString(json, "Namespace");
        string? displayName = ExtractOptionalString(json, "DisplayName");
        string nameServers = ExtractString(json, "NameServers");

        if (string.IsNullOrEmpty(ns))
        {
            return null;
        }

        List<string> servers = [];

        if (!string.IsNullOrEmpty(nameServers) && nameServers != "null")
        {
            foreach (string server in nameServers.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = server.Trim().Trim('"', ',', '[', ']');

                if (trimmed.Length > 0 && trimmed != "null")
                {
                    servers.Add(trimmed);
                }
            }
        }

        return new NrptRuleInfo(
            Namespace: ns.Trim('"'),
            NameServers: servers,
            DisplayName: displayName,
            Enabled: true);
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
        string servers = string.IsNullOrWhiteSpace(_options.NrptFallbackDnsServer)
            ? localResolverAddress.ToString()
            : $"{localResolverAddress},{_options.NrptFallbackDnsServer}";

        await _commandRunner.RunAsync(
            "Add-DnsClientNrptRule -Namespace '.' " +
            $"-NameServers '{servers}' " +
            $"-DisplayName '{marker}' -Comment 'managed; safe to remove'",
            cancellationToken);

        // Verify.
        IReadOnlyList<NrptRuleInfo> verify =
            await GetRulesAsync(cancellationToken);

        IReadOnlyList<NrptRuleInfo> verifiedOwned = GetOwnedRules(verify);

        if (verifiedOwned.Count == 0)
        {
            return new NrptActivationResult(
                Success: false,
                FailureReason: "The owned NRPT rule was not found after creation.",
                AlreadyActive: false,
                OwnedNamespaces: []);
        }

        return new NrptActivationResult(
            Success: true,
            FailureReason: null,
            AlreadyActive: false,
            OwnedNamespaces: verifiedOwned.Select(r => r.Namespace).ToArray());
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
