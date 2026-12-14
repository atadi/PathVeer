using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Domains.DnsWire;
using PathVeer.Core.Networking;

namespace PathVeer.Core.Domains;

/// <summary>
/// Production classification pipeline (promoted from the Phase 3E.1
/// proof of concept). For each upstream DNS response:
///
/// 1. classify the registrable domain family (PSL);
/// 2. apply trust rules (domestic public answers establish provisional
///    families; private answers alone never do);
/// 3. evaluate every A answer against the routing-safety context;
/// 4. emit route decisions and coordinate them with the Service routing
///    authority (bounded await) BEFORE the caller releases the response.
///
/// Approved policies implemented here:
/// - domestic public answer ⇒ provisional domestic family;
/// - private answer alone ⇒ never trusted;
/// - unknown subdomains inherit the family verdict;
/// - foreign public answers never bypass;
/// - private intranet answers of qualifying families become direct-route
///   candidates;
/// - protected LAN/corporate/virtual/VPN subnets are rejected;
/// - automatic routes are /32 only;
/// - redundant /32s for addresses already covered by an effective
///   country route are suppressed (family still learned);
/// - manual overrides win (families under manual management are
///   untouched);
/// - rebinding defense: consecutive foreign answers invalidate a family.
/// </summary>
public sealed class DomainClassificationPipeline
{
    private readonly PublicSuffixList _publicSuffix;
    private readonly DomainFamilyStore _store;
    private readonly IDomainRoutingSafetyContext _safety;
    private readonly IRouteDecisionCoordinator _coordinator;
    private readonly IManualDomainOverrideSource? _manualOverrides;
    private readonly DomainIntelligenceOptions _options;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ILogger<DomainClassificationPipeline>? _logger;

    /// <summary>
    /// The family store this pipeline classifies into (single
    /// classification authority shared with the route policy source).
    /// </summary>
    public DomainFamilyStore Store => _store;

    public DomainClassificationPipeline(
        PublicSuffixList publicSuffix,
        DomainFamilyStore store,
        IDomainRoutingSafetyContext safety,
        IRouteDecisionCoordinator coordinator,
        DomainIntelligenceOptions options,
        IManualDomainOverrideSource? manualOverrides = null,
        Func<DateTimeOffset>? clock = null,
        ILogger<DomainClassificationPipeline>? logger = null)
    {
        _publicSuffix = publicSuffix;
        _store = store;
        _safety = safety;
        _coordinator = coordinator;
        _options = options;
        _manualOverrides = manualOverrides;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _logger = logger;
    }

    public enum ResponseDisposition
    {
        /// <summary>No new route was required: release the response.</summary>
        Release = 0,

        /// <summary>A required direct route was confirmed: release.</summary>
        ReleaseRouteConfirmed = 1,

        /// <summary>
        /// A required direct route could not be confirmed within the
        /// bounded deadline: the caller MUST return SERVFAIL instead of
        /// releasing the answer (first-connection correctness).
        /// </summary>
        ServfailRouteNotConfirmed = 2
    }

    public sealed record ClassificationResult(
        string Family,
        DomainFamilyVerdict Verdict,
        IReadOnlyList<DomainRouteDecision> Decisions,
        IReadOnlyList<RouteDecisionResult> Confirmations,
        ResponseDisposition Disposition);

    /// <summary>
    /// Processes an upstream response. Returns the emitted decisions and
    /// their coordination results; the caller releases the DNS response
    /// only after this returns.
    /// </summary>
    public async Task<ClassificationResult> ProcessUpstreamResponseAsync(
        string questionName,
        ParsedDnsMessage upstreamResponse,
        CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _clock();
        string family = _publicSuffix.RegistrableDomain(questionName);

        List<DomainRouteDecision> decisions = [];
        List<RouteDecisionResult> confirmations = [];

        if (string.IsNullOrWhiteSpace(family)
            || _manualOverrides?.GetManuallyManagedDomains()
                .Contains(family, StringComparer.OrdinalIgnoreCase) == true)
        {
            // Manual overrides retain precedence: no auto-learning and no
            // automatic route decisions for operator-managed families.
            return new ClassificationResult(
                family,
                DomainFamilyVerdict.Unknown,
                decisions,
                confirmations,
                ResponseDisposition.Release);
        }

        var ipv4 = DnsMessageReader.ExtractIpv4(upstreamResponse);

        if (ipv4.Count == 0)
        {
            return new ClassificationResult(
                family,
                _store.Get(family)?.Verdict ?? DomainFamilyVerdict.Unknown,
                decisions,
                confirmations,
                ResponseDisposition.Release);
        }

        bool hasDomestic = ipv4.Any(a => _safety.GetEffectiveCountryPrefixes()
            .Any(n => n.Contains(a.Address) && n.PrefixLength > 0));
        bool hasIntranet = ipv4.Any(a => IsPrivateIntranet(a.Address));

        _logger?.LogInformation(
            "Domain classification: family={Family} answers={AnswerCount} " +
            "countryPrefixes={PrefixCount} hasDomestic={HasDomestic} " +
            "hasIntranet={HasIntranet}",
            family,
            ipv4.Count,
            _safety.GetEffectiveCountryPrefixes().Count,
            hasDomestic,
            hasIntranet);

        if (hasDomestic)
        {
            DomainFamily? updated = _store.Upsert(
                family,
                DomainFamilyVerdict.DomesticPublic,
                ipv4[0].Address,
                ipv4[0].Ttl);
        }
        else if (hasIntranet)
        {
            _store.Upsert(
                family,
                DomainFamilyVerdict.IntranetCandidate,
                ipv4[0].Address,
                ipv4[0].Ttl);
        }

        DomainFamily? familyState = _store.Get(family);

        foreach ((string answerName, IPAddress address, uint ttl) in ipv4)
        {
            DomainRouteDecision decision = EvaluateAnswer(
                family,
                familyState,
                answerName,
                address,
                ttl,
                now);

            decisions.Add(decision);

            if (decision.Action is DomainRouteAction.Install
                or DomainRouteAction.Refresh)
            {
                cancellationToken.ThrowIfCancellationRequested();

                RouteDecisionResult confirmation =
                    await CoordinateAsync(decision, cancellationToken);

                confirmations.Add(confirmation);

                if (!confirmation.Confirmed)
                {
                    // A REQUIRED direct route could not be confirmed within
                    // the bounded deadline: the pipeline mandates SERVFAIL
                    // (first-connection correctness — the private-intranet
                    // answer must never be released as "prepared for direct
                    // routing" without its route).
                    return new ClassificationResult(
                        family,
                        familyState?.Verdict ?? DomainFamilyVerdict.Unknown,
                        decisions,
                        confirmations,
                        ResponseDisposition.ServfailRouteNotConfirmed);
                }
            }
        }

        return new ClassificationResult(
            family,
            familyState?.Verdict ?? DomainFamilyVerdict.Unknown,
            decisions,
            confirmations,
            ResponseDisposition.Release);
    }

    private DomainRouteDecision EvaluateAnswer(
        string family,
        DomainFamily? familyState,
        string answerName,
        IPAddress address,
        uint ttl,
        DateTimeOffset now)
    {
        bool domestic = _safety.GetEffectiveCountryPrefixes()
            .Any(n => n.Contains(address) && n.PrefixLength > 0);

        bool protectedLocal = _safety.GetProtectedLocalSubnets()
            .Any(n => n.Contains(address));

        if (protectedLocal)
        {
            return Decision(
                family, answerName, address,
                DomainRouteAction.Reject,
                "answer inside a protected local/VPN/corporate subnet",
                now);
        }

        if (domestic)
        {
            return Decision(
                family, answerName, address,
                DomainRouteAction.SuppressRedundant,
                "domestic public answer already covered by an effective " +
                "country route (family learned; no redundant /32)",
                now);
        }

        bool privateIntranet = IsPrivateIntranet(address);

        if (privateIntranet)
        {
            if (familyState?.Verdict == DomainFamilyVerdict.DomesticPublic)
            {
                return Decision(
                    family, answerName, address,
                    DomainRouteAction.Install,
                    "inherited domestic family + private intranet answer",
                    now);
            }

            return Decision(
                family, answerName, address,
                DomainRouteAction.Reject,
                "private intranet answer without a trusted domestic family",
                now);
        }

        // Foreign public answer: never bypassed. Rebinding defense.
        DomainFamily? afterForeign = _store.RecordForeignAnswer(
            family,
            _options.MaxConsecutiveForeignAnswers);

        return Decision(
            family, answerName, address,
            DomainRouteAction.Reject,
            afterForeign?.Verdict == DomainFamilyVerdict.Invalidated
                ? "foreign answer; family INVALIDATED (rebinding defense)"
                : "foreign public answer - VPN path preserved",
            now);
    }

    private async Task<RouteDecisionResult> CoordinateAsync(
        DomainRouteDecision decision,
        CancellationToken cancellationToken)
    {
        try
        {
            return await _coordinator
                .RequestDirectRouteAsync(
                    new DirectRouteRequest(
                        decision.Family,
                        decision.Host,
                        decision.Address,
                        "domain-intelligence",
                        decision.Timestamp),
                    cancellationToken)
                .WaitAsync(
                    _options.RouteConfirmTimeout,
                    cancellationToken);
        }
        catch (TimeoutException)
        {
            // Bounded confirmation deadline exceeded: the pipeline treats
            // this as NOT CONFIRMED — the caller releases SERVFAIL for
            // the response (fail-CLOSED; never a fail-open release of an
            // unprepared private-intranet answer).
            return new RouteDecisionResult(
                Confirmed: false,
                Reason: "route-confirmation deadline exceeded (fail-closed: SERVFAIL)",
                CoordinatorLatency: _options.RouteConfirmTimeout);
        }
    }

    private static bool IsPrivateIntranet(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        byte first = address.GetAddressBytes()[0];
        byte second = address.GetAddressBytes()[1];

        return first == 10
            || (first == 192 && second == 168)
            || (first == 172 && second is >= 16 and <= 31);
    }

    private static DomainRouteDecision Decision(
        string family,
        string host,
        IPAddress address,
        DomainRouteAction action,
        string reason,
        DateTimeOffset now) =>
        new()
        {
            Family = family,
            Host = host,
            Address = address,
            Action = action,
            Reason = reason,
            Timestamp = now
        };
}
