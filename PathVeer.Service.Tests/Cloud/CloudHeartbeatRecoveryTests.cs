using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using Microsoft.Extensions.Logging.Abstractions;
using PathVeer.Core.Cloud;
using PathVeer.Service.Cloud;
using PathVeer.TestSupport.Http;
using Xunit;

namespace PathVeer.Service.Tests.Cloud;

/// <summary>
/// Phase 4A: the persisted failure counter must never permanently suppress
/// heartbeat attempts. Enrolled devices recover automatically when Cloud
/// connectivity returns — no restart, no counter reset, no re-enrollment.
/// </summary>
public sealed class CloudHeartbeatRecoveryTests
{
    private const string BaseUrl = "https://cloud.pathveer.test";
    private const int PreviousCap = 10;

    private const string SuccessBody =
        "{\"deviceId\":\"device-1\",\"organizationId\":\"org-1\"," +
        "\"status\":\"active\",\"serverTime\":\"2026-01-01T00:00:00Z\"}";

    private static CloudOptions Options(
        TimeSpan? interval = null,
        TimeSpan? maxBackoff = null,
        TimeSpan? maxRetryAfter = null) =>
        new()
        {
            BaseUrl = BaseUrl,
            HeartbeatInterval = interval ?? TimeSpan.FromMilliseconds(30),
            HeartbeatMaxBackoff = maxBackoff ?? TimeSpan.FromSeconds(2),
            MaxRetryAfter = maxRetryAfter ?? TimeSpan.FromSeconds(3),
            MaxConsecutiveHeartbeatFailures = PreviousCap
        };

    private static CloudHeartbeatService Service(
        CloudRegistrationStore store,
        StubHttpMessageHandler stub,
        CloudOptions? options = null) =>
        new(
            store,
            new PathVeerCloudClient(
                BaseUrl, stub, TimeSpan.FromSeconds(10)),
            options ?? Options(),
            NullLogger<CloudHeartbeatService>.Instance);

    private static async Task<CloudRegistrationStore> EnrolledStore(
        string path)
    {
        CloudRegistrationStore store =
            new(path, new InMemoryCloudSecretProtector());
        await store.SaveEnrolledAsync(
            "device-1", "org-1", "cred", null,
            DateTimeOffset.UtcNow);
        return store;
    }

    private static async Task DegradeAsync(
        CloudRegistrationStore store,
        int failures)
    {
        for (int i = 0; i < failures; i++)
        {
            await store.RecordHeartbeatFailureAsync();
        }
    }

    private static StubHttpMessageHandler SuccessStub(
        Action? onCall = null) =>
        new(_ =>
        {
            onCall?.Invoke();
            return StubHttpMessageHandler.Json(
                HttpStatusCode.OK, SuccessBody);
        });

    private static StubHttpMessageHandler StatusStub(
        HttpStatusCode status,
        Action? onCall = null,
        string body = "{}") =>
        new(_ =>
        {
            onCall?.Invoke();
            return StubHttpMessageHandler.Json(status, body);
        });

    // 1. Persisted failure count already at the previous cap.
    [Fact]
    public async Task RecordAtPreviousCap_StillAttemptsAndRecovers()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            await DegradeAsync(store, PreviousCap);

            int calls = 0;
            CloudHeartbeatService svc = Service(
                store, SuccessStub(() => Interlocked.Increment(ref calls)));

            await svc.BeatOnceAsync(CancellationToken.None);

            Assert.Equal(1, calls);
            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);
            Assert.NotNull(record.LastHeartbeatUtc);
        }
        finally { File.Delete(path); }
    }

    // 2. Transient failures beyond the previous cap keep attempting.
    [Fact]
    public async Task TransientFailuresBeyondCap_ContinueAttempting()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            CloudHeartbeatService svc = Service(
                store,
                StatusStub(HttpStatusCode.ServiceUnavailable,
                    () => Interlocked.Increment(ref calls)));

            for (int i = 0; i < PreviousCap + 5; i++)
            {
                await svc.BeatOnceAsync(CancellationToken.None);
            }

            Assert.Equal(PreviousCap + 5, calls);
            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(PreviousCap + 5,
                record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Degraded, record.State);
        }
        finally { File.Delete(path); }
    }

    // 3 + 15. Bounded retry delay, backoff and jitter bounds.
    [Fact]
    public async Task NextDelay_IsBoundedAndJitteredDuringExtendedFailure()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromMilliseconds(100),
                maxBackoff: TimeSpan.FromSeconds(2));
            CloudRegistrationStore store = await EnrolledStore(path);
            CloudHeartbeatService svc = Service(
                store,
                StatusStub(HttpStatusCode.ServiceUnavailable),
                options);

            // Healthy: jitter around the configured cadence [50ms,150ms).
            for (int i = 0; i < 20; i++)
            {
                TimeSpan healthy = svc.NextDelay();
                Assert.InRange(healthy.TotalMilliseconds, 50, 150);
            }

            // Degrade past the cap; every subsequent delay remains bounded.
            await DegradeAsync(store, PreviousCap);
            await svc.BeatOnceAsync(CancellationToken.None);

            HashSet<double> samples = [];
            for (int i = 0; i < 20; i++)
            {
                TimeSpan delay = svc.NextDelay();
                Assert.InRange(delay.TotalMilliseconds, 1, 2000);
                samples.Add(delay.TotalMilliseconds);
            }

            Assert.True(samples.Count > 1, "jitter must vary");
        }
        finally { File.Delete(path); }
    }

    // 4. Automatic recovery after repeated failures.
    [Fact]
    public async Task AutomaticRecovery_AfterRepeatedFailures()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            StubHttpMessageHandler stub = new(_ =>
            {
                int n = Interlocked.Increment(ref calls);
                return n <= 12
                    ? StubHttpMessageHandler.NoContent(
                        HttpStatusCode.ServiceUnavailable)
                    : StubHttpMessageHandler.Json(
                        HttpStatusCode.OK, SuccessBody);
            });
            CloudHeartbeatService svc = Service(store, stub);

            for (int i = 0; i < 13; i++)
            {
                await svc.BeatOnceAsync(CancellationToken.None);
            }

            Assert.Equal(13, calls);
            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);
        }
        finally { File.Delete(path); }
    }

    // 5. Failure counter reset following successful heartbeat.
    [Fact]
    public async Task Success_ResetsFailureCounterAndRestoresHealthyStatus()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            await DegradeAsync(store, 5);
            Assert.Equal(CloudConnectionState.Degraded,
                (await store.LoadRegistrationAsync()).State);

            CloudHeartbeatService svc = Service(store, SuccessStub());
            await svc.BeatOnceAsync(CancellationToken.None);

            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);
        }
        finally { File.Delete(path); }
    }

    // 6. Service restart with persisted degraded state recovers.
    [Fact]
    public async Task ServiceRestart_WithPersistedDegradedState_Recovers()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            await DegradeAsync(store, PreviousCap);
            CloudHeartbeatService first = Service(
                store, StatusStub(HttpStatusCode.ServiceUnavailable));
            await first.BeatOnceAsync(CancellationToken.None);

            // Fresh service instance over the SAME store = restart.
            TaskCompletionSource beat = new(
                TaskCreationOptions.RunContinuationsAsynchronously);
            CloudHeartbeatService restarted = Service(
                store, SuccessStub(() => beat.TrySetResult()));

            await restarted.StartAsync(CancellationToken.None);
            try
            {
                await beat.Task.WaitAsync(TimeSpan.FromSeconds(5));

                // The responder fires before the success record is written;
                // wait for the persisted recovery (bounded).
                DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(2);
                while ((await store.LoadRegistrationAsync())
                        .ConsecutiveHeartbeatFailures != 0
                       && DateTimeOffset.UtcNow < deadline)
                {
                    await Task.Delay(20);
                }
            }
            finally
            {
                await restarted.StopAsync(CancellationToken.None);
            }

            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);
        }
        finally { File.Delete(path); }
    }

    // 7. DNS / proxy failures are recoverable.
    [Fact]
    public async Task TransportFailures_AreRecoverableAndDoNotStopLoop()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            StubHttpMessageHandler stub = new(_ =>
            {
                Interlocked.Increment(ref calls);
                throw new HttpRequestException("proxy/DNS unavailable");
            });
            CloudHeartbeatService svc = Service(store, stub);

            await svc.BeatOnceAsync(CancellationToken.None);
            await svc.BeatOnceAsync(CancellationToken.None);
            await svc.BeatOnceAsync(CancellationToken.None);

            Assert.Equal(3, calls);
            CloudRegistrationRecord degraded =
                await store.LoadRegistrationAsync();
            Assert.Equal(3, degraded.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Degraded, degraded.State);

            // Connectivity returns: recovery without restart/reset.
            CloudHeartbeatService recovered =
                Service(store, SuccessStub());
            await recovered.BeatOnceAsync(CancellationToken.None);

            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);
        }
        finally { File.Delete(path); }
    }

    // 8. HTTP 429 with bounded Retry-After handling.
    [Fact]
    public async Task Http429_RetryAfterIsHonoredAndBounded()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                maxRetryAfter: TimeSpan.FromSeconds(3));
            CloudRegistrationStore store = await EnrolledStore(path);
            StubHttpMessageHandler absurd = new(_ =>
            {
                HttpResponseMessage r = StubHttpMessageHandler.Json(
                    HttpStatusCode.TooManyRequests, "{}");
                r.Headers.RetryAfter =
                    new RetryConditionHeaderValue(TimeSpan.FromDays(30));
                return r;
            });
            CloudHeartbeatService svc = Service(store, absurd, options);

            await svc.BeatOnceAsync(CancellationToken.None);

            // Server hint clamped to MaxRetryAfter, honored exactly once.
            Assert.Equal(TimeSpan.FromSeconds(3), svc.NextDelay());
            Assert.InRange(svc.NextDelay().TotalMilliseconds, 1, 2000);
        }
        finally { File.Delete(path); }
    }

    // 9. Temporary HTTP 5xx responses recover.
    [Fact]
    public async Task Temporary5xx_Recovers()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            StubHttpMessageHandler stub = new(_ =>
            {
                int n = Interlocked.Increment(ref calls);
                return n <= 4
                    ? StubHttpMessageHandler.NoContent(
                        HttpStatusCode.BadGateway)
                    : StubHttpMessageHandler.Json(
                        HttpStatusCode.OK, SuccessBody);
            });
            CloudHeartbeatService svc = Service(store, stub);

            for (int i = 0; i < 5; i++)
            {
                await svc.BeatOnceAsync(CancellationToken.None);
            }

            Assert.Equal(5, calls);
            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);
        }
        finally { File.Delete(path); }
    }

    // 10. Confirmed terminal credential failure stops without a storm.
    [Fact]
    public async Task ConfirmedTerminalCredentialFailure_StopsHeartbeating()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            CloudHeartbeatService svc = Service(
                store,
                StatusStub(HttpStatusCode.Unauthorized,
                    () => Interlocked.Increment(ref calls),
                    "{\"error\":\"Device credential has been revoked.\"}"));

            await svc.BeatOnceAsync(CancellationToken.None);
            await svc.BeatOnceAsync(CancellationToken.None);

            Assert.Equal(1, calls); // no retry storm
            CloudRegistrationView view = await store.GetViewAsync();
            Assert.Equal(CloudConnectionState.Revoked, view.State);
            Assert.False(view.HasCredential);
        }
        finally { File.Delete(path); }
    }

    // 11. Ambiguous authentication responses are recoverable.
    [Fact]
    public async Task Ambiguous401_DoesNotStopHeartbeating()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            CloudHeartbeatService svc = Service(
                store,
                StatusStub(HttpStatusCode.Unauthorized,
                    () => Interlocked.Increment(ref calls),
                    "{\"error\":\"Proxy authentication required\"}"));

            await svc.BeatOnceAsync(CancellationToken.None);
            await svc.BeatOnceAsync(CancellationToken.None);

            Assert.Equal(2, calls); // kept retrying
            CloudRegistrationRecord degraded =
                await store.LoadRegistrationAsync();
            Assert.Equal(2, degraded.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Degraded, degraded.State);

            CloudHeartbeatService recovered =
                Service(store, SuccessStub());
            await recovered.BeatOnceAsync(CancellationToken.None);
            Assert.Equal(0,
                (await store.LoadRegistrationAsync())
                    .ConsecutiveHeartbeatFailures);
        }
        finally { File.Delete(path); }
    }

    // 12. Cancellation and shutdown.
    [Fact]
    public async Task Cancellation_PropagatesAndDoesNotSendHeartbeat()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int calls = 0;
            CloudHeartbeatService svc = Service(
                store, SuccessStub(() => Interlocked.Increment(ref calls)));
            using CancellationTokenSource cts = new();
            cts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => svc.BeatOnceAsync(cts.Token));

            Assert.Equal(0, calls);
        }
        finally { File.Delete(path); }
    }

    // 13. Immediate-first-heartbeat behavior.
    [Fact]
    public async Task ExecuteAsync_SendsFirstHeartbeatImmediately()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            TaskCompletionSource beat = new(
                TaskCreationOptions.RunContinuationsAsynchronously);
            // Long cadence: only an immediate first beat can fire in time.
            CloudOptions options = Options(
                interval: TimeSpan.FromSeconds(30),
                maxBackoff: TimeSpan.FromMinutes(15));
            CloudHeartbeatService svc = Service(
                store, SuccessStub(() => beat.TrySetResult()), options);

            await svc.StartAsync(CancellationToken.None);
            try
            {
                await beat.Task.WaitAsync(TimeSpan.FromSeconds(2));
            }
            finally
            {
                await svc.StopAsync(CancellationToken.None);
            }
        }
        finally { File.Delete(path); }
    }

    // 14. Existing concurrency-gate behavior preserved.
    [Fact]
    public async Task ConcurrencyGate_SerializesBeats()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            int concurrent = 0;
            int maxConcurrent = 0;
            int calls = 0;

            StubHttpMessageHandler stub = new(_ =>
            {
                int now = Interlocked.Increment(ref concurrent);
                InterlockedMax(ref maxConcurrent, now);
                Interlocked.Increment(ref calls);
                Thread.Sleep(40);
                Interlocked.Decrement(ref concurrent);
                return StubHttpMessageHandler.Json(
                    HttpStatusCode.OK, SuccessBody);
            });

            CloudHeartbeatService svc = Service(store, stub);

            Task[] beats = Enumerable.Range(0, 4)
                .Select(_ => svc.BeatOnceAsync(CancellationToken.None))
                .ToArray();
            await Task.WhenAll(beats);

            Assert.Equal(4, calls);
            Assert.Equal(1, maxConcurrent);
        }
        finally { File.Delete(path); }
    }

    // 16. Counter saturation / overflow behavior.
    [Fact]
    public async Task SaturatedCounter_DoesNotOverflowOrStopRecovery()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = await EnrolledStore(path);
            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            record.ConsecutiveHeartbeatFailures = int.MaxValue;
            await store.SaveAsync(record);

            int calls = 0;
            CloudHeartbeatService svc = Service(
                store,
                StatusStub(HttpStatusCode.ServiceUnavailable,
                    () => Interlocked.Increment(ref calls)));

            await svc.BeatOnceAsync(CancellationToken.None);

            Assert.Equal(1, calls);
            Assert.Equal(int.MaxValue,
                (await store.LoadRegistrationAsync())
                    .ConsecutiveHeartbeatFailures);
            Assert.InRange(svc.NextDelay().TotalMilliseconds, 1, 2000);

            CloudHeartbeatService recovered =
                Service(store, SuccessStub());
            await recovered.BeatOnceAsync(CancellationToken.None);
            Assert.Equal(0,
                (await store.LoadRegistrationAsync())
                    .ConsecutiveHeartbeatFailures);
        }
        finally { File.Delete(path); }
    }

    // 10. Phase 4E.1: useless Retry-After hints must never busy-loop.
    [Theory]
    [InlineData(0)]      // zero-second
    [InlineData(-30)]    // negative
    public async Task Http429_NonPositiveRetryAfterFallsBackToBoundedBackoff(
        int seconds)
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromSeconds(1),
                maxBackoff: TimeSpan.FromSeconds(60),
                maxRetryAfter: TimeSpan.FromSeconds(5));
            CloudRegistrationStore store = await EnrolledStore(path);
            StubHttpMessageHandler stub = new(_ =>
            {
                HttpResponseMessage r = StubHttpMessageHandler.Json(
                    HttpStatusCode.TooManyRequests, "{}");
                r.Headers.RetryAfter =
                    new RetryConditionHeaderValue(
                        TimeSpan.FromSeconds(seconds));
                return r;
            });
            CloudHeartbeatService svc = Service(store, stub, options);

            await svc.BeatOnceAsync(CancellationToken.None);

            // Not zero: a useless hint falls back to the exponential
            // backoff (>= interval * jitterMin after the incremented
            // failure count), so retries cannot spin at network speed.
            TimeSpan delay = svc.NextDelay();
            Assert.True(delay > TimeSpan.Zero);
            Assert.InRange(
                delay.TotalMilliseconds,
                options.HeartbeatInterval.TotalMilliseconds * 0.5,
                options.HeartbeatMaxBackoff.TotalMilliseconds);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Http429_ExpiredHttpDateFallsBackToBoundedBackoff()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromSeconds(1),
                maxBackoff: TimeSpan.FromSeconds(60),
                maxRetryAfter: TimeSpan.FromSeconds(5));
            CloudRegistrationStore store = await EnrolledStore(path);
            StubHttpMessageHandler stub = new(_ =>
            {
                HttpResponseMessage r = StubHttpMessageHandler.Json(
                    HttpStatusCode.TooManyRequests, "{}");
                r.Headers.RetryAfter =
                    new RetryConditionHeaderValue(
                        DateTimeOffset.UtcNow.AddMinutes(-5));
                return r;
            });
            CloudHeartbeatService svc = Service(store, stub, options);

            await svc.BeatOnceAsync(CancellationToken.None);

            TimeSpan delay = svc.NextDelay();
            Assert.True(delay > TimeSpan.Zero);
            Assert.InRange(
                delay.TotalMilliseconds,
                options.HeartbeatInterval.TotalMilliseconds * 0.5,
                options.HeartbeatMaxBackoff.TotalMilliseconds);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Http429_MalformedRetryAfterFallsBackToBoundedBackoff()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromSeconds(1),
                maxBackoff: TimeSpan.FromSeconds(60),
                maxRetryAfter: TimeSpan.FromSeconds(5));
            CloudRegistrationStore store = await EnrolledStore(path);
            StubHttpMessageHandler stub = new(_ =>
            {
                HttpResponseMessage r = StubHttpMessageHandler.Json(
                    HttpStatusCode.TooManyRequests, "{}");
                r.Headers.TryAddWithoutValidation(
                    "Retry-After", "not-a-number-or-date");
                return r;
            });
            CloudHeartbeatService svc = Service(store, stub, options);

            await svc.BeatOnceAsync(CancellationToken.None);

            Assert.True(svc.NextDelay() > TimeSpan.Zero);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task SustainedHttp429_BacksOffInsteadOfBusyLooping()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromSeconds(1),
                maxBackoff: TimeSpan.FromSeconds(60),
                maxRetryAfter: TimeSpan.FromSeconds(5));
            CloudRegistrationStore store = await EnrolledStore(path);
            // Sustained 429 with a zero hint on every response.
            StubHttpMessageHandler stub = new(_ =>
            {
                HttpResponseMessage r = StubHttpMessageHandler.Json(
                    HttpStatusCode.TooManyRequests, "{}");
                r.Headers.RetryAfter =
                    new RetryConditionHeaderValue(TimeSpan.Zero);
                return r;
            });
            CloudHeartbeatService svc = Service(store, stub, options);

            TimeSpan last = TimeSpan.Zero;
            for (int attempt = 0; attempt < 6; attempt++)
            {
                await svc.BeatOnceAsync(CancellationToken.None);
                TimeSpan delay = svc.NextDelay();
                // Every useless hint still yields a real wait, bounded by
                // the configured backoff cap (never zero, never unbounded).
                Assert.True(delay > TimeSpan.Zero);
                Assert.True(delay <= options.HeartbeatMaxBackoff);
                last = delay;
            }

            // After sustained failures the delay has grown well beyond the
            // first backoff step (exponential growth, not a busy loop).
            Assert.True(last.TotalMilliseconds >= 8_000);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Http429_ValidSmallHintIsHonoredExactlyOnce()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromSeconds(1),
                maxBackoff: TimeSpan.FromSeconds(60),
                maxRetryAfter: TimeSpan.FromSeconds(5));
            CloudRegistrationStore store = await EnrolledStore(path);
            StubHttpMessageHandler stub = new(_ =>
            {
                HttpResponseMessage r = StubHttpMessageHandler.Json(
                    HttpStatusCode.TooManyRequests, "{}");
                r.Headers.RetryAfter =
                    new RetryConditionHeaderValue(TimeSpan.FromSeconds(2));
                return r;
            });
            CloudHeartbeatService svc = Service(store, stub, options);

            await svc.BeatOnceAsync(CancellationToken.None);

            // Positive hint honored exactly (below the cap), then cleared.
            Assert.Equal(TimeSpan.FromSeconds(2), svc.NextDelay());
            Assert.True(svc.NextDelay() > TimeSpan.Zero);
        }
        finally { File.Delete(path); }
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int current = Volatile.Read(ref target);
        while (value > current)
        {
            int observed = Interlocked.CompareExchange(
                ref target, value, current);
            if (observed == current)
            {
                return;
            }
            current = observed;
        }
    }

    private static string TempFile() =>
        Path.Combine(
            Path.GetTempPath(),
            "pvcloud-hb-recovery-" + Guid.NewGuid().ToString("N") + ".json");
}
