using System.Net;

namespace DomainRoutingPoc.Pipeline;

public enum FamilyVerdict
{
    DomesticPublic,
    IntranetCandidate
}

public enum RouteAction
{
    Install,
    Refresh,
    Reject,
    Expire
}

/// <summary>
/// A route decision emitted by the pipeline. The simulated route installer
/// records these IN ORDER relative to the DNS response release, which is
/// how the prototype proves "route installed before the DNS response".
/// </summary>
public sealed record RouteDecision(
    DateTimeOffset Timestamp,
    string Family,
    string Host,
    IPAddress Address,
    RouteAction Action,
    string Reason);

/// <summary>
/// In-memory family policy store: family → verdict, learned from
/// qualifying DNS answers. Deliberately minimal for the PoC.
/// </summary>
public sealed class FamilyPolicyStore
{
    private sealed record FamilyPolicy(FamilyVerdict Verdict, DateTimeOffset LearnedAt, int DomesticObservations);

    private readonly Dictionary<string, FamilyPolicy> _policies = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeSpan _policyTtl;

    public FamilyPolicyStore(TimeSpan? policyTtl = null)
    {
        _policyTtl = policyTtl ?? TimeSpan.FromDays(14);
    }

    /// <summary>
    /// A private intranet answer alone must NEVER establish a trusted
    /// domestic family: trust requires a domestic PUBLIC answer
    /// observation for the same family first (or manual pinning).
    /// </summary>
    public FamilyVerdict? GetVerdict(string family, DateTimeOffset now)
    {
        if (!_policies.TryGetValue(family, out FamilyPolicy? policy))
        {
            return null;
        }

        if (now - policy.LearnedAt > _policyTtl)
        {
            _policies.Remove(family);
            return null;
        }

        return policy.Verdict;
    }

    public void LearnFromDomesticAnswer(string family, DateTimeOffset now)
    {
        _policies.TryGetValue(family, out FamilyPolicy? existing);

        _policies[family] = existing is null
            ? new FamilyPolicy(FamilyVerdict.DomesticPublic, now, 1)
            : existing with { DomesticObservations = existing.DomesticObservations + 1 };
    }

    /// <summary>
    /// Intranet candidates are recorded WITHOUT granting bypass trust:
    /// they only become routable when the family already holds a
    /// DomesticPublic verdict (i.e., a public domestic answer was seen
    /// first, as in the Tamin flow).
    /// </summary>
    public bool IsIntranetCandidateRecorded(string family)
    {
        return _policies.TryGetValue(family, out FamilyPolicy? policy)
            && policy.Verdict == FamilyVerdict.IntranetCandidate;
    }

    public void RecordIntranetObservation(string family, DateTimeOffset now)
    {
        if (!_policies.TryGetValue(family, out FamilyPolicy? existing))
        {
            _policies[family] = new FamilyPolicy(FamilyVerdict.IntranetCandidate, now, 0);
        }
    }

    public IReadOnlyDictionary<string, string> Snapshot() =>
        _policies.ToDictionary(
            p => p.Key,
            p => $"{p.Value.Verdict} (domestic observations: {p.Value.DomesticObservations})",
            StringComparer.OrdinalIgnoreCase);
}
