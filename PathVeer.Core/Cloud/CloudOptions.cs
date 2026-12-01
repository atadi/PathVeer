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
    /// Maximum consecutive heartbeat failures before the loop goes quiet and
    /// stops trying (transient-outage backoff). A successful heartbeat resets
    /// the counter. An auth failure (401) is terminal and bypasses this.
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

        if (HeartbeatJitterMinFactor <= 0 ||
            HeartbeatJitterMaxFactor <= HeartbeatJitterMinFactor)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HeartbeatJitterMinFactor),
                "Heartbeat jitter factors must satisfy 0 < min < max.");
        }
    }
}
