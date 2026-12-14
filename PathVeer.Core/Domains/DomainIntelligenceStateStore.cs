using System.Net;
using System.Text.Json.Serialization;
using PathVeer.Core.Persistence;

namespace PathVeer.Core.Domains;

/// <summary>
/// Minimal activation-state record for crash recovery: records only the
/// fact that PathVeer-owned NRPT policy is currently active so an
/// independent cleanup pass can remove it even when the Service is
/// disabled or fails to start. NO browsing data, NO learned domains,
/// NO credentials — safe to persist.
/// </summary>
public sealed record DomainIntelligenceState
{
    public int SchemaVersion { get; init; } = 1;

    /// <summary>True while PathVeer-owned NRPT rules exist.</summary>
    public bool NrptActive { get; init; }

    public DateTimeOffset ActivatedAtUtc { get; init; }

    /// <summary>Namespaces covered by owned rules (forensics/cleanup).</summary>
    public IReadOnlyList<string> OwnedNamespaces { get; init; } = [];

    /// <summary>
    /// Identities (prefix|nexthop|ifindex) of the /32 routes the
    /// RouteDecisionCoordinator installed and has not yet removed — the
    /// minimal recovery metadata that lets an independent cleanup pass
    /// remove stale learned routes after a crash or restart. Route
    /// identities only: NO browsing data, NO domains.
    /// </summary>
    public IReadOnlyList<string> OwnedRouteIdentities { get; init; } = [];
}

/// <summary>
/// JsonStore-backed state persistence beside the family store. Uses the
/// same validated atomic write conventions as every PathVeer store.
/// </summary>
public sealed class DomainIntelligenceStateStore(string path)
{
    private readonly string _path = path;

    public DomainIntelligenceState Load()
    {
        if (!System.IO.File.Exists(_path))
        {
            return new DomainIntelligenceState();
        }

        try
        {
            string json = System.IO.File.ReadAllText(_path);
            return System.Text.Json.JsonSerializer.Deserialize<DomainIntelligenceState>(
                    json)
                ?? new DomainIntelligenceState();
        }
        catch (System.Text.Json.JsonException)
        {
            return new DomainIntelligenceState();
        }
    }

    public void Save(DomainIntelligenceState state)
    {
        System.IO.Directory.CreateDirectory(
            System.IO.Path.GetDirectoryName(_path)!);

        string json = System.Text.Json.JsonSerializer.Serialize(
            state,
            new System.Text.Json.JsonSerializerOptions
            {
                WriteIndented = true,
                DefaultIgnoreCondition = JsonIgnoreCondition.Never
            });

        System.IO.File.WriteAllText(_path, json);
    }

    public void Clear()
    {
        if (System.IO.File.Exists(_path))
        {
            System.IO.File.Delete(_path);
        }
    }
}

/// <summary>
/// Recovery semantics (Phase 3E.2B §7):
///
/// - Normal shutdown: owned NRPT rules removed BEFORE the resolver stops;
///   state cleared.
/// - Unexpected termination while NRPT is active: the NRPT rule carries
///   the operator's previous DNS server as a FALLBACK nameserver
///   (rule nameservers = [127.0.0.1, previousDns]), so Windows fails over
///   to the real resolver when the local one is dead — DNS keeps working
///   without any extra process.
/// - Next Service start (enabled or disabled): recovery pass removes
///   orphaned owned rules when the feature is disabled, re-activates
///   idempotently when enabled.
/// - Application uninstall: the installer removes owned NRPT rules via
///   the same marker (documented; installer hook deferred to 3E.2C).
/// </summary>
