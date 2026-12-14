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

    private string StateDirectory =>
        System.IO.Path.GetDirectoryName(_path)!;

    /// <summary>
    /// Quarantine written by the INDEPENDENT watchdog on verified resolver
    /// failure. While present, the Service must not reactivate managed NRPT
    /// policy — prevents repeated automatic activation of a failed policy.
    /// Cleared only by an explicit operator-controlled reactivation.
    /// </summary>
    public string RecoveryLockPath =>
        System.IO.Path.Combine(StateDirectory,
            "domain-intelligence-recovery.lock");

    /// <summary>
    /// Freshness file touched by the independent watchdog (~every 5 s).
    /// The Service requires a recent heartbeat before activating NRPT.
    /// </summary>
    public string WatchdogHeartbeatPath =>
        System.IO.Path.Combine(StateDirectory,
            "domain-intelligence-watchdog.heartbeat");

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

    /// <summary>Loads the watchdog quarantine lock, if present.</summary>
    public DomainIntelligenceRecoveryLock? LoadRecoveryLock()
    {
        if (!System.IO.File.Exists(RecoveryLockPath))
        {
            return null;
        }

        try
        {
            return System.Text.Json.JsonSerializer
                .Deserialize<DomainIntelligenceRecoveryLock>(
                    System.IO.File.ReadAllText(RecoveryLockPath))
                ?? new DomainIntelligenceRecoveryLock("unknown", default, []);
        }
        catch (System.Text.Json.JsonException)
        {
            return new DomainIntelligenceRecoveryLock("unreadable", default, []);
        }
    }

    /// <summary>
    /// True when the independent watchdog has touched its heartbeat within
    /// <paramref name="maxAge"/> — proof the watchdog process is actually
    /// running (not merely that a Task Scheduler task is registered).
    /// </summary>
    public bool IsWatchdogReady(TimeSpan maxAge)
    {
        try
        {
            if (!System.IO.File.Exists(WatchdogHeartbeatPath))
            {
                return false;
            }

            DateTimeOffset touched = System.IO.File
                .GetLastWriteTimeUtc(WatchdogHeartbeatPath);

            return DateTimeOffset.UtcNow - touched <= maxAge
                && touched <= DateTimeOffset.UtcNow.AddSeconds(5);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}

/// <summary>
/// Minimal watchdog quarantine record: reason + time + exact rule names
/// removed. No browsing data, no credentials.
/// </summary>
public sealed record DomainIntelligenceRecoveryLock(
    string Reason,
    DateTimeOffset RecoveredAtUtc,
    IReadOnlyList<string> RemovedRuleNames);

/// <summary>
/// Recovery semantics (Phase 3E.3B.2 — deterministic selection + watchdog):
///
/// - Managed NRPT rule carries ONLY 127.0.0.1 (no bypassing fallback).
/// - An independent Task Scheduler watchdog monitors every ~1.5 s while
///   the owned rule is active: it probes the loopback resolver with a
///   PathVeer-specific TXT query, verifies the transaction ID, response
///   shape and exact health marker, and requires consecutive failures
///   before acting. Service termination is detected independently via
///   SCM status, but SCM "Running" alone is never trusted.
/// - On verified failure the watchdog removes ONLY marker-matched owned
///   rules (by exact rule Name), writes a quarantine lock (reason + time)
///   and logs the reason. The Service refuses NRPT activation while the
///   quarantine lock exists — no uncontrolled reactivation.
/// - Normal shutdown: owned rules removed BEFORE the resolver stops;
///   state cleared; quarantine is NOT cleared by the Service.
/// - Boot / SCM crash-event / periodic triggers remain secondary
///   safeguards for watchdog failure, system restart and uninstall.
/// </summary>
