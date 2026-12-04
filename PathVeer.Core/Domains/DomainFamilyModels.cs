using System.Net;

namespace PathVeer.Core.Domains;

public enum DomainFamilyVerdict
{
    /// <summary>No trusted classification.</summary>
    Unknown = 0,

    /// <summary>A domestic public-prefix answer was observed for the
    /// family: subdomains inherit the direct-routing policy.</summary>
    DomesticPublic = 1,

    /// <summary>Only private intranet answers were observed: recorded but
    /// NOT trusted for bypass until a domestic public answer confirms the
    /// family.</summary>
    IntranetCandidate = 2,

    /// <summary>Repeated conflicting/rebinding answers invalidated the
    /// family. Manual override required to re-enable.</summary>
    Invalidated = 3
}

public enum DomainRouteAction
{
    Install = 0,
    Refresh = 1,
    Reject = 2,
    Expire = 3,
    SuppressRedundant = 4
}

/// <summary>
/// A persisted learned domain family: the registrable domain, its
/// verdict, per-address state and lifetime bounds.
/// </summary>
public sealed record DomainFamily
{
    public string Family { get; init; } = "";
    public DomainFamilyVerdict Verdict { get; init; }
    public int DomesticObservations { get; init; }
    public int ConsecutiveForeignAnswers { get; init; }
    public DateTimeOffset LearnedAtUtc { get; init; }
    public DateTimeOffset LastUsedAtUtc { get; init; }
    public string? InvalidatedReason { get; init; }
    public IReadOnlyList<DomainFamilyAddress> Addresses { get; init; } = [];
}

public sealed record DomainFamilyAddress
{
    public string Address { get; init; } = "";
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastResolvedUtc { get; init; }
    public uint LastDnsTtlSeconds { get; init; }
}

/// <summary>
/// A route decision emitted by the classification pipeline. Decisions
/// are coordinated with the Service routing authority IN ORDER, before
/// the DNS response is released.
/// </summary>
public sealed record DomainRouteDecision
{
    public string Family { get; init; } = "";
    public string Host { get; init; } = "";
    public IPAddress Address { get; init; } = IPAddress.None;
    public DomainRouteAction Action { get; init; }
    public string Reason { get; init; } = "";
    public DateTimeOffset Timestamp { get; init; }
}

/// <summary>Request to the Service routing authority.</summary>
public sealed record DirectRouteRequest(
    string Family,
    string Host,
    IPAddress Address,
    string Source,
    DateTimeOffset RequestedAt);

/// <summary>Result of a route-decision coordination attempt.</summary>
public sealed record RouteDecisionResult(
    bool Confirmed,
    string? Reason,
    TimeSpan CoordinatorLatency);
