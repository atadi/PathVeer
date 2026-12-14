using System.Net;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.Nrpt;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// NRPT lifecycle tests with a FAKE command runner (an in-memory rule
/// table that mirrors Add/Get/Remove semantics): rule parsing, ownership
/// detection, catch-all conflict detection, idempotent activation,
/// precision removal (unrelated rules preserved). No live NRPT changes.
/// </summary>
public sealed class NrptPolicyManagerTests
{
    private const string Marker = "PathVeer Domain Intelligence (managed)";

    /// <summary>
    /// Stateful fake: holds NRPT rule objects (namespace, servers, display
    /// name) and applies Add/Remove commands so Get reflects mutations,
    /// exactly like a real NRPT policy table.
    /// </summary>
    private sealed class FakeNrptCommandRunner : INrptCommandRunner
    {
        private readonly List<NrptRuleObject> _rules;

        public FakeNrptCommandRunner(params NrptRuleObject[] initial)
        {
            _rules = [.. initial];
        }

        public List<string> ExecutedCommands { get; } = [];

        public Task<string> RunAsync(
            string command,
            CancellationToken cancellationToken = default)
        {
            ExecutedCommands.Add(command);

            if (command.Contains("Get-DnsClientNrptRule"))
            {
                return Task.FromResult(Serialize());
            }

            if (command.Contains("Add-DnsClientNrptRule"))
            {
                // Parse Namespace/NameServers/DisplayName from the command.
                _rules.Add(new NrptRuleObject(
                    Guid.NewGuid().ToString("B").ToUpperInvariant(),
                    Extract(command, "Namespace"),
                    ExtractNameServersArgument(command),
                    Extract(command, "DisplayName")));
            }

            if (command.Contains("Remove-DnsClientNrptRule"))
            {
                if (command.Contains("-Name '"))
                {
                    string name = Extract(command, "Name");
                    _rules.RemoveAll(r => r.Name == name);
                }
                else
                {
                    string ns = Extract(command, "Namespace");
                    _rules.RemoveAll(r => r.Namespace == ns);
                }
            }

            return Task.FromResult(string.Empty);
        }

        private static string Extract(string command, string parameter)
        {
            int index = command.IndexOf(
                $"-{parameter} '",
                StringComparison.Ordinal);

            if (index < 0)
            {
                return string.Empty;
            }

            int start = index + parameter.Length + 3;
            int end = command.IndexOf('\'', start);

            return end < 0 ? string.Empty : command[start..end];
        }

        /// <summary>
        /// Mirrors real PowerShell binding: -NameServers @('a','b') is a
        /// string[] with one element per quoted entry; a single quoted
        /// string ('a,b') would bind as ONE element ("a,b") — the defect
        /// the production command must avoid.
        /// </summary>
        private static string ExtractNameServersArgument(string command)
        {
            int arrayStart = command.IndexOf(
                "-NameServers @(",
                StringComparison.Ordinal);

            if (arrayStart >= 0)
            {
                int contentStart = arrayStart + "-NameServers @(".Length;
                int contentEnd = command.IndexOf(')', contentStart);

                if (contentEnd < 0)
                {
                    return string.Empty;
                }

                string content = command[contentStart..contentEnd];

                return string.Join(" ", content.Split(
                    "',",
                    StringSplitOptions.RemoveEmptyEntries)
                    .Select(element => element.Trim().Trim('\''))
                    .Where(element => element.Length > 0));
            }

            // Quoted single-string form (the OLD, defective command
            // shape): binds as ONE element containing the comma.
            return Extract(command, "NameServers");
        }

        private string Serialize()
        {
            if (_rules.Count == 0)
            {
                return "[]";
            }

            // Mirrors the REAL Get-DnsClientNrptRule output AFTER the
            // Select-Object normalization: Name/Namespace/NameServers are
            // ALWAYS JSON string arrays (even single-element),
            // DisplayName a string or null.
            string[] objects = [.. _rules.Select(r =>
            {
                string[] servers = r.NameServers.Split(
                    [' ', ','],
                    StringSplitOptions.RemoveEmptyEntries);

                string serversJson = string.Join(",", servers
                    .Select(server => $"\"{server}\""));

                string nameJson = $"[\"{r.Name}\"]";
                string namespaceJson = $"[\"{r.Namespace}\"]";
                string displayJson = r.DisplayName is null
                    ? "null"
                    : $"\"{r.DisplayName}\"";

                return $$"""{"Name":{{nameJson}},"Namespace":{{namespaceJson}},"NameServers":[{{serversJson}}],"DisplayName":{{displayJson}}}""";
            })];

            return "[" + string.Join(",", objects) + "]";
        }
    }

    private sealed record NrptRuleObject(
        string Name,
        string Namespace,
        string NameServers,
        string DisplayName);

    private static DomainIntelligenceOptions Options() => new()
    {
        Enabled = true,
        NrptEnabled = true,
        NrptOwnedRuleMarker = Marker,
        NrptFallbackDnsServer = "192.168.100.1"
    };

    [Fact]
    public async Task ActivateAsync_EmptyPolicy_CreatesOwnedCatchAll()
    {
        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(Options(), runner);

        NrptActivationResult result = await manager.ActivateAsync(
            IPAddress.Loopback);

        Assert.True(result.Success);
        Assert.False(result.AlreadyActive);
        Assert.Contains(
            runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));
    }

    [Fact]
    public async Task ActivateAsync_OwnedRuleAlreadyPresent_Idempotent()
    {
        FakeNrptCommandRunner runner = new(
            new NrptRuleObject(
                "{308B098E-FCEC-40CA-BEFC-3C4EA14EE836}",
                ".",
                "127.0.0.1 192.168.100.1",
                Marker));

        NrptPolicyManager manager = new(Options(), runner);

        NrptActivationResult result = await manager.ActivateAsync(
            IPAddress.Loopback);

        Assert.True(result.Success);
        Assert.True(result.AlreadyActive);
        Assert.DoesNotContain(
            runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));
    }

    [Fact]
    public async Task ActivateAsync_UsesOnlyLoopbackNameserver()
    {
        // DETERMINISTIC SELECTION (Phase 3E.3B.2): the managed rule
        // carries ONLY 127.0.0.1 — even when a fallback is configured
        // (the option is deprecated/ignored). A secondary nameserver can
        // silently bypass the classification pipeline after primary
        // outages (live-verified, 3E.3B.1).
        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(Options(), runner);

        await manager.ActivateAsync(IPAddress.Loopback);

        string addCommand = Assert.Single(
            runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));

        // The nameservers MUST be a real PowerShell array with exactly
        // one element: a single quoted string ('a,b') would bind as ONE
        // invalid nameserver element on the live cmdlet.
        Assert.Contains(
            "-NameServers @('127.0.0.1')",
            addCommand,
            StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.100.1", addCommand);
        Assert.DoesNotContain(",", addCommand.Split("-NameServers")[1].Split("-DisplayName")[0]);
    }

    [Fact]
    public async Task ActivateAsync_NameserversAreProperlyBoundElements()
    {
        // Regression guard for the live-cmdlet binding defect: with the
        // old command ('127.0.0.1,192.168.100.1') the fake binds ONE
        // invalid server; with the array form each entry binds as its
        // own element and the round-trip rule carries only the loopback
        // resolver (deterministic selection).
        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(Options(), runner);

        await manager.ActivateAsync(IPAddress.Loopback);

        IReadOnlyList<NrptRuleInfo> rules = await manager.GetRulesAsync();

        NrptRuleInfo rule = Assert.Single(rules);
        Assert.Single(rule.NameServers);
        Assert.Equal("127.0.0.1", rule.NameServers[0]);
    }

    [Fact]
    public async Task ActivateAsync_NoFallbackConfigured_LoopbackOnly()
    {
        DomainIntelligenceOptions options = Options();
        options.NrptFallbackDnsServer = "";

        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(options, runner);

        await manager.ActivateAsync(IPAddress.Loopback);

        string addCommand = Assert.Single(
            runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));

        Assert.Contains(
            "-NameServers @('127.0.0.1')",
            addCommand,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task ActivateAsync_UnrelatedCatchAll_FailsWithoutChanges()
    {
        FakeNrptCommandRunner runner = new(
            new NrptRuleObject(
                "{AAAAAAAA-0000-0000-0000-000000000000}",
                ".",
                "10.0.0.53",
                "Corporate VPN DNS"));

        NrptPolicyManager manager = new(Options(), runner);

        NrptActivationResult result = await manager.ActivateAsync(
            IPAddress.Loopback);

        Assert.False(result.Success);
        Assert.Contains(
            "will not overwrite",
            result.FailureReason,
            StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(
            runner.ExecutedCommands,
            c => c.Contains("Add-DnsClientNrptRule"));
    }

    [Fact]
    public async Task DeactivateAsync_RemovesByRuleName()
    {
        // Current Windows builds: Remove-DnsClientNrptRule has NO
        // -Namespace parameter — removal must target the rule's Name.
        FakeNrptCommandRunner runner = new(
            new NrptRuleObject("{AAAA1111-0000-0000-0000-000000000000}", ".", "127.0.0.1", Marker),
            new NrptRuleObject("{BBBB2222-0000-0000-0000-000000000000}", "corp.example", "10.0.0.53", "Corporate VPN DNS"),
            new NrptRuleObject("{CCCC3333-0000-0000-0000-000000000000}", "vpn.internal", "10.0.0.54", "Corporate VPN DNS"));

        NrptPolicyManager manager = new(Options(), runner);

        NrptDeactivationResult result = await manager.DeactivateAsync();

        Assert.True(result.Success);
        Assert.Equal(1, result.RemovedRules);
        Assert.Contains(
            runner.ExecutedCommands,
            c => c.Contains("Remove-DnsClientNrptRule -Name '{AAAA1111-0000-0000-0000-000000000000}'"));
        Assert.DoesNotContain(
            runner.ExecutedCommands,
            c => c.Contains("corp.example"));
        Assert.DoesNotContain(
            runner.ExecutedCommands,
            c => c.Contains("vpn.internal"));

        // Unrelated rules survive.
        IReadOnlyList<NrptRuleInfo> remaining = await manager.GetRulesAsync();
        Assert.Equal(2, remaining.Count);
    }

    [Fact]
    public async Task DeactivateAsync_NoOwnedRules_Idempotent()
    {
        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(Options(), runner);

        NrptDeactivationResult result = await manager.DeactivateAsync();

        Assert.True(result.Success);
        Assert.Equal(0, result.RemovedRules);
    }

    [Fact]
    public async Task GetRulesAsync_EmptyOutput_ReturnsEmpty()
    {
        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(Options(), runner);

        Assert.Empty(await manager.GetRulesAsync());
    }

    [Fact]
    public async Task GetRulesAsync_ParsesNameServersAndNamespaces()
    {
        FakeNrptCommandRunner runner = new(
            new NrptRuleObject(
                "{308B098E-FCEC-40CA-BEFC-3C4EA14EE836}",
                ".",
                "127.0.0.1 192.168.100.1",
                Marker));

        NrptPolicyManager manager = new(Options(), runner);

        IReadOnlyList<NrptRuleInfo> rules = await manager.GetRulesAsync();

        NrptRuleInfo rule = Assert.Single(rules);
        Assert.Equal(".", rule.Namespace);
        Assert.Equal(2, rule.NameServers.Count);
        Assert.Contains("127.0.0.1", rule.NameServers);
        Assert.Contains("192.168.100.1", rule.NameServers);
    }

    [Fact]
    public async Task ActivateAndDeactivate_RoundTrip_LeavesNoOwnedRules()
    {
        FakeNrptCommandRunner runner = new();
        NrptPolicyManager manager = new(Options(), runner);

        NrptActivationResult activation = await manager.ActivateAsync(
            IPAddress.Loopback);
        NrptDeactivationResult deactivation = await manager.DeactivateAsync();

        Assert.True(activation.Success);
        Assert.True(deactivation.Success);
        Assert.Empty(await manager.GetRulesAsync());
    }
}
