using System.Net;
using DomainRoutingPoc.DnsWire;

namespace DomainRoutingPoc.Pipeline;

/// <summary>
/// The synchronous DNS decision pipeline: when the forwarder receives an
/// upstream DNS response, this pipeline classifies the answers and emits
/// route decisions BEFORE the response bytes are released to the
/// requesting application. This ordering is the first-connection
/// correctness guarantee the prototype validates.
/// </summary>
public sealed class DnsDecisionPipeline(
    PublicSuffix publicSuffix,
    FamilyPolicyStore policies,
    RoutingSafetyRules safety,
    SimulatedRouteInstaller installer)
{
    private readonly PublicSuffix _publicSuffix = publicSuffix;
    private readonly FamilyPolicyStore _policies = policies;
    private readonly RoutingSafetyRules _safety = safety;
    private readonly SimulatedRouteInstaller _installer = installer;

    public sealed record PipelineResult(
        string Family,
        string? Verdict,
        IReadOnlyList<RouteDecision> Decisions,
        bool ResponseAllowed);

    /// <summary>
    /// Runs classification + route decisions for an upstream response.
    /// Decisions are appended to the installer in deterministic order; the
    /// caller releases the DNS response only after this method returns.
    /// </summary>
    public PipelineResult ProcessUpstreamResponse(
        string questionName,
        ParsedDnsResponse upstreamResponse,
        DateTimeOffset now)
    {
        string family = _publicSuffix.RegistrableDomain(questionName);
        List<RouteDecision> decisions = [];

        var ipv4Answers =
            MinimalDnsParser.ExtractIpv4(upstreamResponse);

        if (ipv4Answers.Count == 0)
        {
            return new PipelineResult(family, null, decisions, true);
        }

        FamilyVerdict? verdict = _policies.GetVerdict(family, now);
        bool hasDomesticAnswer = ipv4Answers.Any(a => _safety.IsDomesticPublic(a.Address));
        bool hasIntranetAnswer = ipv4Answers.Any(a => _safety.IsPrivateIntranet(a.Address));

        // Learning: a domestic PUBLIC answer establishes (or strengthens)
        // the family verdict. A private intranet answer alone only records
        // an untrusted candidate observation.
        if (hasDomesticAnswer)
        {
            _policies.LearnFromDomesticAnswer(family, now);
            verdict = FamilyVerdict.DomesticPublic;
        }
        else if (hasIntranetAnswer && verdict is null)
        {
            _policies.RecordIntranetObservation(family, now);
        }

        foreach ((string answerName, IPAddress address, uint ttl) in ipv4Answers)
        {
            if (_safety.IsProtectedLocal(address))
            {
                // LAN / Docker / WSL / VPN-adapter subnets: never routed.
                decisions.Add(Emit(
                    family, answerName, address,
                    RouteAction.Reject,
                    "answer inside a protected local/VPN subnet",
                    now));
            }
            else if (_safety.IsDomesticPublic(address))
            {
                decisions.Add(Emit(
                    family, answerName, address,
                    _installer.IsInstalled(address) ? RouteAction.Refresh : RouteAction.Install,
                    $"domestic public answer (prefix member), dnsTtl={ttl}s",
                    now));
            }
            else if (_safety.IsPrivateIntranet(address))
            {
                if (verdict == FamilyVerdict.DomesticPublic)
                {
                    // Inherited family policy: a trusted domestic family
                    // whose subdomain resolves to a private intranet
                    // address gets the direct /32 (the Tamin case).
                    decisions.Add(Emit(
                        family, answerName, address,
                        _installer.IsInstalled(address) ? RouteAction.Refresh : RouteAction.Install,
                        "inherited domestic family + private intranet answer",
                        now));
                }
                else
                {
                    decisions.Add(Emit(
                        family, answerName, address,
                        RouteAction.Reject,
                        "private intranet answer without a trusted domestic family",
                        now));
                }
            }
            else
            {
                // Foreign public answer: never bypassed, regardless of the
                // parent domain. A domestic family answering foreign also
                // marks an anomaly, but the family verdict is NOT flipped
                // by a single foreign answer (poisoning resistance).
                decisions.Add(Emit(
                    family, answerName, address,
                    RouteAction.Reject,
                    "foreign public answer - VPN path preserved",
                    now));
            }
        }

        foreach (RouteDecision decision in decisions)
        {
            _installer.Apply(decision);
        }

        return new PipelineResult(
            family,
            verdict?.ToString(),
            decisions,
            true);
    }

    private RouteDecision Emit(
        string family,
        string host,
        IPAddress address,
        RouteAction action,
        string reason,
        DateTimeOffset now) =>
        new(now, family, host, address, action, reason);
}
