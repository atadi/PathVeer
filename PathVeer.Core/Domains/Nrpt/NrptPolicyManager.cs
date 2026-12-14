using System.Net;
using System.Text.Json;

namespace PathVeer.Core.Domains.Nrpt;

/// <summary>An NRPT rule as reported by Windows (Get-DnsClientNrptRule).</summary>
public sealed record NrptRuleInfo(
    string Namespace,
    IReadOnlyList<string> NameServers,
    string? DisplayName,
    bool Enabled,
    string? Name = null);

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
/// NRPT nameservers (Phase 3E.3B.2): the managed rule carries ONLY
/// 127.0.0.1. A secondary ordinary nameserver let the Windows DNS Client
/// bypass the classification pipeline entirely after primary outages
/// (live-verified in 3E.3B.1). Crash safety is provided instead by the
/// independent watchdog (health probe + marker-scoped rule removal),
/// never by a silently-bypassing fallback. NRPT always queries rule
/// nameservers on port 53, hence the loopback:53 production listener.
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
    /// Phase 3E.3B live findings baked into this method:
    /// 1. the raw cmdlet objects are CIM instances — ConvertTo-Json wraps
    ///    them in a CimClass schema block whose FIRST "Name"/"Namespace"/
    ///    "DisplayName" occurrences are schema metadata, and the actual
    ///    values are ARRAYS; the projection is therefore normalized with
    ///    Select-Object first, giving a small stable shape across
    ///    PowerShell 5.1 (the Service runner) and pwsh 7;
    /// 2. rule Names are GUIDs WITH braces ({...}) — a naive '{'…'}'
    ///    string split truncates objects mid-rule, so the output is
    ///    parsed with System.Text.Json, never string surgery;
    /// 3. Name/Namespace/NameServers are always JSON arrays (even when a
    ///    single element); DisplayName is a string or null.
    /// </summary>
    public async Task<IReadOnlyList<NrptRuleInfo>> GetRulesAsync(
        CancellationToken cancellationToken = default)
    {
        string output = await _commandRunner.RunAsync(
            "Get-DnsClientNrptRule | " +
            "Select-Object Name, Namespace, NameServers, DisplayName | " +
            "ConvertTo-Json -Depth 4 -Compress",
            cancellationToken);

        if (string.IsNullOrWhiteSpace(output)
            || output.Contains("No MSFT_DNSClientNrptRule objects", StringComparison.OrdinalIgnoreCase)
            || output.Trim() == "[]")
        {
            return [];
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(output);
            JsonElement root = document.RootElement;

            List<NrptRuleInfo> rules = [];

            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement element in root.EnumerateArray())
                {
                    NrptRuleInfo? rule = ParseRuleElement(element);

                    if (rule is not null)
                    {
                        rules.Add(rule);
                    }
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                NrptRuleInfo? rule = ParseRuleElement(root);

                if (rule is not null)
                {
                    rules.Add(rule);
                }
            }

            return rules;
        }
        catch (JsonException)
        {
            // Unparseable output must never break activation/deactivation;
            // callers treat an empty list as "no rules" and verify their
            // mutations accordingly.
            return [];
        }
    }

    private static NrptRuleInfo? ParseRuleElement(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        string? name = GetStringArrayFirst(element, "Name");
        string ns = GetStringArrayFirst(element, "Namespace") ?? "";

        string? displayName = null;

        if (element.TryGetProperty("DisplayName", out JsonElement display)
            && display.ValueKind == JsonValueKind.String)
        {
            displayName = display.GetString();
        }

        List<string> servers = GetStringArray(element, "NameServers");

        // Legacy shape: NameServers serialized as one plain string.
        if (servers.Count == 0
            && element.TryGetProperty("NameServers", out JsonElement serversElement)
            && serversElement.ValueKind == JsonValueKind.String)
        {
            servers = serversElement
                .GetString()!
                .Split([' ', ','], StringSplitOptions.RemoveEmptyEntries)
                .Select(server => server.Trim().Trim('"', '[', ']'))
                .Where(server => server.Length > 0 && server != "null")
                .ToList();
        }

        if (string.IsNullOrEmpty(ns))
        {
            return null;
        }

        return new NrptRuleInfo(
            Namespace: ns,
            NameServers: servers,
            DisplayName: displayName,
            Enabled: true,
            Name: name);
    }

    private static string? GetStringArrayFirst(
        JsonElement element,
        string property)
    {
        if (!element.TryGetProperty(property, out JsonElement value))
        {
            return null;
        }

        if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in value.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    return item.GetString();
                }
            }

            return null;
        }

        if (value.ValueKind == JsonValueKind.String)
        {
            return value.GetString();
        }

        return null;
    }

    private static List<string> GetStringArray(
        JsonElement element,
        string property)
    {
        if (!element.TryGetProperty(property, out JsonElement value)
            || value.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        List<string> items = [];

        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String
                && !string.IsNullOrEmpty(item.GetString()))
            {
                items.Add(item.GetString()!);
            }
        }

        return items;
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

        // DETERMINISTIC SELECTION: the loopback resolver is the ONLY
        // nameserver. A secondary ordinary nameserver can become the
        // Windows DNS Client's preferred server after primary outages,
        // silently bypassing classification (Phase 3E.3B.1 live finding).
        // Crash safety comes from the independent watchdog instead.
        //
        // PowerShell array binding: -NameServers is string[], so a real
        // array @('127.0.0.1') is required (a quoted 'a,b' would bind as
        // ONE invalid element).
        string servers = $"@('{localResolverAddress}')";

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
    ///
    /// Phase 3E.3B live finding: on current Windows builds
    /// (Remove-DnsClientNrptRule has NO -Namespace parameter — the rule
    /// identity is its Name GUID), so removal is by -Name with a
    /// -Namespace fallback for older builds.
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
            await RemoveOwnedRuleAsync(rule, cancellationToken);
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

    private async Task RemoveOwnedRuleAsync(
        NrptRuleInfo rule,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(rule.Name))
        {
            string name = rule.Name.Replace('\'', ' ');

            await _commandRunner.RunAsync(
                $"Remove-DnsClientNrptRule -Name '{name}' -Force",
                cancellationToken);

            return;
        }

        // Legacy fallback (builds where -Name is unavailable in Get
        // output): remove by namespace.
        string escaped = rule.Namespace.Replace('\'', ' ');

        await _commandRunner.RunAsync(
            $"Remove-DnsClientNrptRule -Namespace '{escaped}' -Force",
            cancellationToken);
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
