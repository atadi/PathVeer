using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Cloud;
using PathVeer.Core.Installation;

namespace PathVeer.Service.Cloud;

/// <summary>
/// Background worker that periodically heartbeats PathVeer Cloud using the
/// enrolled device credential.
///
/// DESIGN SAFETY (per D2):
/// - Best-effort only. A Cloud outage, auth failure, or any exception MUST
///   NOT block Service startup, stop routing, restart networking, or change
///   desired configuration. This worker is fully isolated from the
///   runtime/reconcile cycle.
/// - The only telemetry sent is appVersion + protocolVersion. No IPs, routes,
///   hostnames, usernames, machine identifiers, or hardware data.
/// - On a CONFIRMED terminal credential failure (certified Cloud 401
///   device-error contract) it stops heartbeating and, for explicit
///   revocation, marks local state Revoked. It never creates a new Cloud
///   device. An AMBIGUOUS 401 (not matching the certified contract, e.g.
///   an intermediary proxy/WAF) is treated as recoverable.
/// - Transient failures NEVER permanently suppress attempts: the worker
///   retries indefinitely with bounded exponential backoff and jitter
///   (cap: HeartbeatMaxBackoff). A 429 Retry-After hint is validated and
///   clamped to MaxRetryAfter. A successful heartbeat resets the failure
///   counter and restores healthy status; no Service restart is needed.
/// - The persisted failure counter influences health status and retry
///   cadence ONLY. Records at the old MaxConsecutiveHeartbeatFailures cap
///   are fully eligible for automatic recovery (Phase 4A defect fix).
/// - Jittered interval avoids synchronized fleet heartbeat storms.
/// - If the machine is not enrolled, the worker does nothing (no
///   authenticated heartbeat is ever sent from an un-enrolled install).
/// </summary>
public sealed class CloudHeartbeatService : BackgroundService
{
    private static readonly Random Jitter = new();

    private readonly CloudRegistrationStore _store;
    private readonly PathVeerCloudClient _client;
    private readonly CloudOptions _options;
    private readonly ILogger<CloudHeartbeatService> _logger;
    private readonly string _appVersion;

    private volatile bool _stopHeartbeating;
    private readonly SemaphoreSlim _heartbeatGate = new(1, 1);

    // In-memory mirror of the persisted failure counter (refreshed from the
    // store on every beat so a restart with degraded state is compatible).
    private int _consecutiveFailures;

    // One-shot bounded server hint for the next retry (HTTP 429).
    private TimeSpan? _retryAfter;

    public CloudHeartbeatService(
        CloudRegistrationStore store,
        PathVeerCloudClient client,
        CloudOptions options,
        ILogger<CloudHeartbeatService> logger)
    {
        _store = store;
        _client = client;
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
        _logger = logger;
        _appVersion = ProductIdentity.Version;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_options.BaseUrl))
        {
            // Cloud not configured. PathVeer remains fully operational
            // offline. The heartbeat worker simply idles.
            _logger.LogInformation(
                "PathVeer Cloud base URL is not configured; heartbeat " +
                "is disabled. PathVeer remains fully operational offline.");
            return;
        }

        // The first heartbeat is sent immediately after startup when the
        // device is enrolled. Subsequent heartbeats use the jittered,
        // bounded-backoff cadence. Startup is not blocked: BeatOnceAsync
        // is best-effort and returns quickly for un-enrolled installations.
        bool firstBeat = true;
        while (!stoppingToken.IsCancellationRequested
               && !_stopHeartbeating)
        {
            if (!firstBeat)
            {
                try
                {
                    await Task.Delay(
                        NextDelay(),
                        stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                if (_stopHeartbeating)
                {
                    break;
                }
            }
            firstBeat = false;

            await BeatOnceAsync(stoppingToken);
        }
    }

    /// <summary>
    /// Computes the next bounded, jittered retry delay. Exposed internally
    /// for focused bounds tests (InternalsVisibleTo Service.Tests).
    /// </summary>
    internal TimeSpan NextDelay()
    {
        if (_retryAfter is { } serverHint)
        {
            _retryAfter = null; // one-shot

            // A positive server hint is a real waiting instruction and is
            // honored exactly (bounded by MaxRetryAfter; no extra jitter).
            //
            // Zero, negative or already-expired HTTP-date hints carry NO
            // waiting instruction. Returning zero would busy-loop at network
            // speed while the server keeps answering 429, so they fall through
            // to the bounded exponential backoff below instead. Relationship:
            // a valid hint may be shorter or longer than the client's backoff,
            // but it is never allowed to exceed MaxRetryAfter (the client's
            // retry cap) and a useless hint never bypasses the backoff.
            if (serverHint > TimeSpan.Zero)
            {
                return serverHint > _options.MaxRetryAfter
                    ? _options.MaxRetryAfter
                    : serverHint;
            }
        }

        // Bounded exponential backoff: interval * 2^min(failures, cap),
        // clamped to HeartbeatMaxBackoff. Jitter around that value.
        int exponent = Math.Clamp(
            _consecutiveFailures,
            0,
            Math.Min(_options.MaxConsecutiveHeartbeatFailures, 16));

        double multiplier = Math.Pow(2, exponent);
        double baseMs = Math.Min(
            _options.HeartbeatInterval.TotalMilliseconds * multiplier,
            _options.HeartbeatMaxBackoff.TotalMilliseconds);

        double span = _options.HeartbeatJitterMaxFactor
            - _options.HeartbeatJitterMinFactor;
        double jitterFactor = _options.HeartbeatJitterMinFactor
            + (span * Jitter.NextDouble());

        double delayMs = Math.Min(
            baseMs * jitterFactor,
            _options.HeartbeatMaxBackoff.TotalMilliseconds);

        return TimeSpan.FromMilliseconds(Math.Max(delayMs, 1));
    }

    public async Task BeatOnceAsync(
        CancellationToken cancellationToken)
    {
        await _heartbeatGate.WaitAsync(cancellationToken);
        try
        {
            CloudRegistrationRecord record =
                await _store.LoadRegistrationAsync(cancellationToken);

            // Refresh from persisted state: a restart with degraded state
            // must adopt the existing counter for cadence, while remaining
            // fully eligible for automatic recovery.
            _consecutiveFailures = Math.Clamp(
                record.ConsecutiveHeartbeatFailures, 0, int.MaxValue);

            if (!record.IsEnrolled || record.CredentialRevoked)
            {
                // Nothing to heartbeat (not enrolled, or already revoked).
                if (record.CredentialRevoked)
                {
                    _stopHeartbeating = true;
                }
                return;
            }

            // NO QUIET PERIOD: a high persisted failure counter must never
            // permanently suppress heartbeat attempts. Transient outages
            // are recovered automatically with bounded backoff above.
            string? credential =
                await _store.GetCredentialAsync(cancellationToken);
            if (credential is null)
            {
                return;
            }

            try
            {
                HeartbeatResponse response =
                    await _client.HeartbeatAsync(
                        credential,
                        _appVersion,
                        cancellationToken);

                await _store.RecordHeartbeatSuccessAsync(
                    DateTimeOffset.UtcNow,
                    cancellationToken);

                _consecutiveFailures = 0;
                _retryAfter = null;

                _logger.LogDebug(
                    "PathVeer Cloud heartbeat succeeded. Device={DeviceId}",
                    response.DeviceId);
            }
            catch (CloudHeartbeatAuthFailedException ex)
            {
                if (ex.Ambiguous)
                {
                    // Not the certified Cloud device-error contract (e.g. a
                    // proxy/WAF 401). Recoverable: keep retrying.
                    await RecordTransientFailureAsync(
                        ex, "ambiguous 401 response", cancellationToken);
                }
                else if (ex.Revoked)
                {
                    await _store.MarkRevokedAsync(cancellationToken);
                    _stopHeartbeating = true;
                    _logger.LogWarning(
                        "PathVeer Cloud device credential revoked. Local " +
                        "functionality is preserved; re-enrollment is required.");
                }
                else
                {
                    // Certified terminal credential rejection. Never storm
                    // the same credential; re-enrollment is required.
                    _stopHeartbeating = true;
                    _logger.LogWarning(
                        "PathVeer Cloud heartbeat rejected the credential. " +
                        "Stopping heartbeat for this credential.");
                }
            }
            catch (CloudHeartbeatException ex)
            {
                if (ex.RetryAfter is { } hint)
                {
                    _retryAfter = hint < TimeSpan.Zero
                        ? TimeSpan.Zero
                        : hint > _options.MaxRetryAfter
                            ? _options.MaxRetryAfter
                            : hint;
                }

                await RecordTransientFailureAsync(
                    ex, "transient Cloud failure", cancellationToken);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                await RecordTransientFailureAsync(
                    ex, "unexpected heartbeat failure", cancellationToken);
            }
        }
        finally
        {
            _heartbeatGate.Release();
        }
    }

    private async Task RecordTransientFailureAsync(
        Exception exception,
        string description,
        CancellationToken cancellationToken)
    {
        await _store.RecordHeartbeatFailureAsync(cancellationToken);
        _consecutiveFailures = _consecutiveFailures == int.MaxValue
            ? int.MaxValue
            : _consecutiveFailures + 1;

        _logger.LogWarning(
            exception,
            "PathVeer Cloud heartbeat failed ({Description}). " +
            "Will retry with bounded backoff (consecutive failures: {Failures}).",
            description,
            _consecutiveFailures);
    }
}
