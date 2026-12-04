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

    /// <summary>Local UDP/TCP listen port for the resolver.</summary>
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
    /// new direct route before releasing the DNS response anyway
    /// (fail-open, documented: the route may lag the response).
    /// </summary>
    public TimeSpan RouteConfirmTimeout { get; set; } =
        TimeSpan.FromMilliseconds(250);

    /// <summary>How long a learned policy supersedes manual handling
    /// check intervals.</summary>
    public int ManualOverrideRefreshSeconds { get; set; } = 30;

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
    }
}
