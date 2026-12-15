namespace PathVeer.Core.Cloud;

/// <summary>
/// Configuration for the PathVeer Cloud client.
///
/// The base URL is configuration-only and defaults to nothing. Production is
/// NOT deployed yet; normal production builds must explicitly set this in
/// configuration. Development/test may point at staging or a local endpoint.
///
/// REQUIREMENT: the URL must be https://. The client rejects anything else,
/// so a misconfiguration can never silently fall back to cleartext or to the
/// staging endpoint in production.
/// </summary>
public sealed class CloudOptions
{
    /// <summary>
    /// Absolute https:// base URL of PathVeer Cloud. Empty means "cloud
    /// disabled / not configured" — PathVeer remains fully operational
    /// offline. No default to staging.
    /// </summary>
    public string BaseUrl { get; set; } = string.Empty;

    /// <summary>Per-request timeout for Cloud calls.</summary>
    public TimeSpan RequestTimeout { get; set; } =
        TimeSpan.FromSeconds(20);

    /// <summary>
    /// Heartbeat cadence. Configurable; randomized jitter is applied by the
    /// heartbeat worker to avoid synchronized storms across a fleet.
    /// Default: 30 seconds.
    /// </summary>
    public TimeSpan HeartbeatInterval { get; set; } =
        TimeSpan.FromSeconds(30);

    /// <summary>
    /// Lower bound of the heartbeat jitter factor (fraction of
    /// <see cref="HeartbeatInterval"/>). Default 0.5 (50%).
    /// </summary>
    public double HeartbeatJitterMinFactor { get; set; } = 0.5;

    /// <summary>
    /// Upper bound of the heartbeat jitter factor (fraction of
    /// <see cref="HeartbeatInterval"/>). Default 1.5 (150%).
    /// </summary>
    public double HeartbeatJitterMaxFactor { get; set; } = 1.5;

    /// <summary>
    /// Upper bound for the jittered retry interval during prolonged
    /// transient outages (exponential backoff, capped). Default 15 minutes.
    /// Heartbeat attempts continue INDEFINITELY at this bounded cadence;
    /// this cap must never turn into a stop condition.
    /// </summary>
    public TimeSpan HeartbeatMaxBackoff { get; set; } =
        TimeSpan.FromMinutes(15);

    /// <summary>
    /// Upper bound applied to a server-provided Retry-After interval
    /// (HTTP 429). Server hint is validated and clamped to this value.
    /// Default 15 minutes.
    /// </summary>
    public TimeSpan MaxRetryAfter { get; set; } =
        TimeSpan.FromMinutes(15);

    /// <summary>
    /// Failure-count threshold at which backoff reaches its cap. The
    /// persisted counter influences health status and retry cadence ONLY —
    /// it must NEVER permanently suppress heartbeat attempts. A successful
    /// heartbeat resets the counter. Default 10.
    /// </summary>
    public int MaxConsecutiveHeartbeatFailures { get; set; } = 10;

    /// <summary>
    /// Validates configuration values. Throws on invalid settings.
    /// </summary>
    public void Validate()
    {
        if (HeartbeatInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HeartbeatInterval),
                "HeartbeatInterval must be greater than zero.");
        }

        if (RequestTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(RequestTimeout),
                "RequestTimeout must be greater than zero.");
        }

        if (MaxConsecutiveHeartbeatFailures < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxConsecutiveHeartbeatFailures),
                "MaxConsecutiveHeartbeatFailures must be non-negative.");
        }

        if (HeartbeatMaxBackoff <= TimeSpan.Zero
            || HeartbeatMaxBackoff < HeartbeatInterval)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HeartbeatMaxBackoff),
                "HeartbeatMaxBackoff must be positive and at least HeartbeatInterval.");
        }

        if (MaxRetryAfter <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxRetryAfter),
                "MaxRetryAfter must be greater than zero.");
        }

        if (HeartbeatJitterMinFactor <= 0 ||
            HeartbeatJitterMaxFactor <= HeartbeatJitterMinFactor)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HeartbeatJitterMinFactor),
                "Heartbeat jitter factors must satisfy 0 < min < max.");
        }
    }
}
