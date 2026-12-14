using System.Net;

namespace PathVeer.Core.Domains;

/// <summary>
/// Bounded, validated configuration for the domain-intelligence DNS
/// feature. DISABLED BY DEFAULT: no DNS interception, no NRPT rules and
/// no DNS sockets exist unless an operator explicitly enables it.
/// </summary>
public sealed class DomainIntelligenceOptions
{
    /// <summary>Master feature flag. Default false.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Local UDP/TCP listen port for the resolver. Production integration
    /// uses 53 (NRPT nameservers are always queried on port 53 —
    /// arbitrary ports are not supported by Windows NRPT); higher ports
    /// are retained for automated tests.
    /// </summary>
    public int ListenPort { get; set; } = 5353;

    /// <summary>
    /// Upstream resolver endpoint. Empty means "forward to the currently
    /// configured adapter DNS" (resolved at runtime; WireGuard-provided
    /// DNS is picked up automatically).
    /// </summary>
    public string UpstreamResolver { get; set; } = "";

    public int UpstreamTimeoutSeconds { get; set; } = 5;

    public int MaxConcurrentQueries { get; set; } = 64;

    public int MaxPendingQueries { get; set; } = 256;

    public int MaxFamilies { get; set; } = 500;

    public int MaxAddressesPerFamily { get; set; } = 8;

    public int MaxTotalAddresses { get; set; } = 2000;

    public int MaxConsecutiveForeignAnswers { get; set; } = 5;

    /// <summary>How long an unused family policy is kept.</summary>
    public TimeSpan FamilyLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>Upper bound for any learned address lifetime, in
    /// addition to its DNS TTL.</summary>
    public TimeSpan MaxAddressLifetime { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// How long the pipeline waits for the routing authority to confirm a
    /// new direct route. Exceeding it returns SERVFAIL for that response
    /// (no fail-open release of private-intranet answers). Production
    /// default sized from the disposable-VM route-installation measurement
    /// plan; increase only with measured evidence.
    /// </summary>
    public TimeSpan RouteConfirmTimeout { get; set; } =
        TimeSpan.FromMilliseconds(750);

    /// <summary>
    /// How often the upstream resolver is re-resolved (adapter DNS /
    /// VPN-provided DNS changes) and after upstream failures.
    /// </summary>
    public int UpstreamRefreshSeconds { get; set; } = 30;

    /// <summary>
    /// How often the bounded expiry sweep runs (family-store TTL
    /// expiration + coordinator-owned route cleanup + gateway-change
    /// invalidation). Bounded and targeted — never a full reconcile
    /// cycle. Zero/negative values fall back to the default.
    /// </summary>
    public int ExpirySweepSeconds { get; set; } = 60;

    /// <summary>Maximum forwarded DNS message size (bytes).</summary>
    public int MaxDnsMessageBytes { get; set; } = 65535;

    /// <summary>
    /// Whether the NRPT catch-all policy is managed by the feature.
    /// Separate from <see cref="Enabled"/> so the resolver can run in
    /// test/manual mode without touching Windows DNS policy.
    /// Default false.
    /// </summary>
    public bool NrptEnabled { get; set; }

    /// <summary>Display-name marker stamped on PathVeer-owned NRPT
    /// rules (ownership identification for cleanup).</summary>
    public string NrptOwnedRuleMarker { get; set; } =
        "PathVeer Domain Intelligence (managed)";

    /// <summary>
    /// DEPRECATED / UNUSED since Phase 3E.3B.2: the managed NRPT rule now
    /// carries ONLY 127.0.0.1. A secondary ordinary nameserver let the
    /// Windows DNS Client bypass the classification pipeline after primary
    /// outages (live-verified, 3E.3B.1). Retained so existing operator
    /// configuration still binds/validates without a startup failure;
    /// it has NO effect on NRPT generation or crash recovery (the
    /// independent watchdog provides that now).
    /// </summary>
    public string NrptFallbackDnsServer { get; set; } = "";

    public void Validate()
    {
        if (!Enabled)
        {
            return;
        }

        if (ListenPort is < 1 or > 65535)
        {
            throw new InvalidOperationException(
                "DomainIntelligence ListenPort must be between 1 and 65535.");
        }

        if (UpstreamTimeoutSeconds <= 0)
        {
            throw new InvalidOperationException(
                "DomainIntelligence UpstreamTimeoutSeconds must be positive.");
        }

        if (MaxConcurrentQueries < 1 || MaxPendingQueries < 1)
        {
            throw new InvalidOperationException(
                "DomainIntelligence concurrency limits must be positive.");
        }

        if (MaxFamilies < 1
            || MaxAddressesPerFamily < 1
            || MaxTotalAddresses < 1)
        {
            throw new InvalidOperationException(
                "DomainIntelligence capacity limits must be positive.");
        }

        if (MaxConsecutiveForeignAnswers < 1)
        {
            throw new InvalidOperationException(
                "DomainIntelligence MaxConsecutiveForeignAnswers must be positive.");
        }

        if (FamilyLifetime <= TimeSpan.Zero
            || MaxAddressLifetime <= TimeSpan.Zero
            || RouteConfirmTimeout <= TimeSpan.Zero)
        {
            throw new InvalidOperationException(
                "DomainIntelligence lifetimes must be positive.");
        }

        if (UpstreamRefreshSeconds <= 0 || MaxDnsMessageBytes < 12)
        {
            throw new InvalidOperationException(
                "DomainIntelligence upstream-refresh/message-size limits " +
                "are invalid.");
        }

        // NRPT sends port-53 DNS queries to the rule's nameservers —
        // arbitrary ports are NOT supported by Windows NRPT — so a
        // managed NRPT policy requires the resolver to listen on 53.
        if (NrptEnabled && ListenPort != 53)
        {
            throw new InvalidOperationException(
                "DomainIntelligence NrptEnabled requires ListenPort 53 " +
                "(Windows NRPT always queries nameservers on port 53); " +
                "higher ports are reserved for automated tests.");
        }

        if (NrptEnabled
            && !string.IsNullOrWhiteSpace(NrptFallbackDnsServer)
            && !IPAddress.TryParse(NrptFallbackDnsServer, out _))
        {
            throw new InvalidOperationException(
                "DomainIntelligence NrptFallbackDnsServer must be an IP " +
                "address when set.");
        }
    }
}
