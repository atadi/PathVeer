using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using Microsoft.Extensions.Logging.Abstractions;
using PathVeer.Core.Cloud;
using PathVeer.Service.Cloud;
using Xunit;

namespace PathVeer.Service.Tests.Cloud;

/// <summary>
/// Phase 4E.2A: terminal credential rejection must suppress only the rejected
/// registration generation, never the hosted heartbeat worker. A supported
/// reset + re-enrollment resumes heartbeats in the SAME continuously running
/// worker instance (no restart, no re-creation).
/// </summary>
public sealed class CloudHeartbeatLifecycleTests
{
    private const string BaseUrl = "https://cloud.pathveer.test";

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
            HeartbeatInterval = interval ?? TimeSpan.FromMilliseconds(25),
            HeartbeatMaxBackoff = maxBackoff ?? TimeSpan.FromMilliseconds(100),
            MaxRetryAfter = maxRetryAfter ?? TimeSpan.FromMilliseconds(100)
        };

    private static CloudHeartbeatService Service(
        CloudRegistrationStore store,
        HttpMessageHandler handler,
        CloudOptions? options = null) =>
        new(
            store,
            new PathVeerCloudClient(
                BaseUrl, handler, TimeSpan.FromSeconds(10)),
            options ?? Options(),
            NullLogger<CloudHeartbeatService>.Instance);

    private static CloudRegistrationStore Store(string path) =>
        new(path, new InMemoryCloudSecretProtector());

    private static string TempFile() =>
        Path.Combine(
            Path.GetTempPath(),
            "pvcloud-hb-lifecycle-" + Guid.NewGuid().ToString("N") + ".json");

    private static HttpResponseMessage Terminal401() =>
        Json(HttpStatusCode.Unauthorized,
            "{\"error\":\"Unknown device credential.\"}");

    private static HttpResponseMessage Ambiguous401() =>
        Json(HttpStatusCode.Unauthorized, "{\"error\":\"proxy says no\"}");

    private static HttpResponseMessage Success() =>
        Json(HttpStatusCode.OK, SuccessBody);

    private static HttpResponseMessage Json(
        HttpStatusCode status, string body) =>
        new(status)
        {
            Content = new StringContent(
                body, System.Text.Encoding.UTF8, "application/json")
        };

    private static async Task WaitUntil(
        Func<bool> condition, int timeoutMs = 10000)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (!condition())
        {
            if (sw.ElapsedMilliseconds > timeoutMs)
            {
                throw new TimeoutException("Condition was not reached in time.");
            }

            await Task.Delay(10);
        }
    }

    private static string CredentialOf(HttpRequestMessage request) =>
        request.Headers.Authorization?.Parameter ?? string.Empty;

    // 1-7 + 12 + 13 + 18: ONE continuously running worker through terminal
    // rejection, reset, re-enrollment and successful heartbeat.
    [Fact]
    public async Task ContinuousWorker_ResumesAfterCredentialReplacement()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options();
            CloudRegistrationStore store = Store(path);
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);

            int aRequests = 0;
            int bRequests = 0;
            StubHandler handler = new(request =>
            {
                string credential = CredentialOf(request);
                if (credential == "cred-a")
                {
                    Interlocked.Increment(ref aRequests);
                    return Terminal401();
                }

                if (credential == "cred-b")
                {
                    Interlocked.Increment(ref bRequests);
                    return Success();
                }

                return Ambiguous401();
            });

            CloudHeartbeatService svc = Service(store, handler, options);
            using CancellationTokenSource cts = new();
            await svc.StartAsync(cts.Token);

            // 1-2. Terminal rejection of A, then no repeated A requests.
            await WaitUntil(() => Volatile.Read(ref aRequests) >= 1);
            int aAfterRejection = Volatile.Read(ref aRequests);
            await Task.Delay(300);
            Assert.Equal(aAfterRejection, Volatile.Read(ref aRequests));

            // 3. Worker remains alive after terminal rejection.
            Assert.NotNull(svc.ExecuteTask);
            Assert.False(svc.ExecuteTask!.IsCompleted);

            // 4-5. Reset + enroll B; the SAME worker must heartbeat B.
            await store.ClearAsync();
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-b", null, DateTimeOffset.UtcNow);
            await WaitUntil(() => Volatile.Read(ref bRequests) >= 1);

            // 6. Successful heartbeat persisted.
            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.NotNull(record.LastHeartbeatUtc);
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Equal(CloudConnectionState.Connected, record.State);

            // 7 + 18. B was not suppressed and no second worker exists.
            Assert.False(svc.ExecuteTask.IsCompleted);

            await svc.StopAsync(cts.Token);
            Assert.True(svc.ExecuteTask.IsCompletedSuccessfully);
        }
        finally { File.Delete(path); }
    }

    // 11. Enrollment when the worker is idle and unregistered.
    [Fact]
    public async Task IdleWorker_WakesOnEnrollment()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = Store(path);
            int requests = 0;
            StubHandler handler = new(_ =>
            {
                Interlocked.Increment(ref requests);
                return Success();
            });
            CloudHeartbeatService svc = Service(store, handler);
            using CancellationTokenSource cts = new();
            await svc.StartAsync(cts.Token);

            await Task.Delay(200);
            Assert.Equal(0, Volatile.Read(ref requests));

            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);
            await WaitUntil(() => Volatile.Read(ref requests) >= 1);

            await svc.StopAsync(cts.Token);
        }
        finally { File.Delete(path); }
    }

    // 8 + 9. Replacement must not inherit Retry-After or backoff state.
    [Fact]
    public async Task Replacement_DoesNotInheritRetryAfterOrBackoff()
    {
        string path = TempFile();
        try
        {
            CloudOptions options = Options(
                interval: TimeSpan.FromMilliseconds(25),
                maxBackoff: TimeSpan.FromMilliseconds(100),
                maxRetryAfter: TimeSpan.FromSeconds(5));
            CloudRegistrationStore store = Store(path);
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);

            int aRequests = 0;
            int bRequests = 0;
            StubHandler handler = new(request =>
            {
                if (CredentialOf(request) == "cred-a")
                {
                    Interlocked.Increment(ref aRequests);
                    HttpResponseMessage limited = Json(
                        HttpStatusCode.TooManyRequests, "{}");
                    limited.Headers.RetryAfter =
                        new RetryConditionHeaderValue(TimeSpan.FromSeconds(5));
                    return limited;
                }

                Interlocked.Increment(ref bRequests);
                return Success();
            });

            CloudHeartbeatService svc = Service(store, handler, options);
            using CancellationTokenSource cts = new();
            await svc.StartAsync(cts.Token);

            // Let A consume the 429, then let the worker enter its 5 s wait.
            await WaitUntil(() => Volatile.Read(ref aRequests) >= 1);
            await Task.Delay(150);

            Stopwatch sinceReplacement = Stopwatch.StartNew();
            await store.ClearAsync();
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-b", null, DateTimeOffset.UtcNow);

            await WaitUntil(() => Volatile.Read(ref bRequests) >= 1);
            // Far below the inherited 5 s hint: state was dropped.
            Assert.True(sinceReplacement.Elapsed < TimeSpan.FromSeconds(3));

            // After success, next delay is the normal jittered interval.
            TimeSpan next = svc.NextDelay();
            Assert.InRange(
                next.TotalMilliseconds,
                options.HeartbeatInterval.TotalMilliseconds * 0.5,
                options.HeartbeatInterval.TotalMilliseconds * 1.5);

            await svc.StopAsync(cts.Token);
        }
        finally { File.Delete(path); }
    }

    // 12. Multiple consecutive replacements on the same worker.
    [Fact]
    public async Task MultipleConsecutiveReplacements_AllHeartbeat()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = Store(path);
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);

            int bRequests = 0;
            int cRequests = 0;
            StubHandler handler = new(request =>
            {
                string credential = CredentialOf(request);
                if (credential == "cred-a") return Terminal401();
                if (credential == "cred-b")
                {
                    Interlocked.Increment(ref bRequests);
                    return Success();
                }
                if (credential == "cred-c")
                {
                    Interlocked.Increment(ref cRequests);
                    return Success();
                }
                return Ambiguous401();
            });

            CloudHeartbeatService svc = Service(store, handler);
            using CancellationTokenSource cts = new();
            await svc.StartAsync(cts.Token);

            await store.ClearAsync();
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-b", null, DateTimeOffset.UtcNow);
            await WaitUntil(() => Volatile.Read(ref bRequests) >= 1);

            await store.ClearAsync();
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-c", null, DateTimeOffset.UtcNow);
            await WaitUntil(() => Volatile.Read(ref cRequests) >= 1);

            Assert.False(svc.ExecuteTask!.IsCompleted);
            await svc.StopAsync(cts.Token);
        }
        finally { File.Delete(path); }
    }

    // 14-17. In-flight results must not affect a replacement registration.
    [Theory]
    [InlineData("success")]
    [InlineData("transient")]
    [InlineData("terminal")]
    public async Task InFlightResult_DoesNotAffectReplacementRegistration(
        string inFlightKind)
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = Store(path);
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);

            HttpResponseMessage inFlight = inFlightKind switch
            {
                "success" => Success(),
                "transient" => Json(HttpStatusCode.ServiceUnavailable, "{}"),
                _ => Terminal401()
            };

            // First request is gated; later requests (credential B) succeed.
            SequencedGatedHandler handler = new(inFlight);
            CloudHeartbeatService svc = Service(store, handler);

            Task beat = svc.BeatOnceAsync(CancellationToken.None);
            await handler.Started.WaitAsync(TimeSpan.FromSeconds(10));

            await store.ClearAsync();
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-b", null, DateTimeOffset.UtcNow);

            handler.Release();
            await beat;

            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.Equal("device-1", record.DeviceId);
            Assert.Equal(CloudConnectionState.Connected, record.State);
            Assert.False(record.CredentialRevoked);
            Assert.Null(record.LastHeartbeatUtc);
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);

            // B must still be eligible: the next beat succeeds.
            await svc.BeatOnceAsync(CancellationToken.None);
            record = await store.LoadRegistrationAsync();
            Assert.NotNull(record.LastHeartbeatUtc);
        }
        finally { File.Delete(path); }
    }

    // 17. Reset during an in-flight heartbeat must not resurrect state.
    [Fact]
    public async Task ResetDuringInFlightHeartbeat_LeavesRegistrationCleared()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = Store(path);
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);

            SequencedGatedHandler handler = new(Success());
            CloudHeartbeatService svc = Service(store, handler);

            Task beat = svc.BeatOnceAsync(CancellationToken.None);
            await handler.Started.WaitAsync(TimeSpan.FromSeconds(10));

            await store.ClearAsync();
            handler.Release();
            await beat;

            CloudRegistrationRecord record =
                await store.LoadRegistrationAsync();
            Assert.False(record.IsEnrolled);
            Assert.Null(record.LastHeartbeatUtc);
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
        }
        finally { File.Delete(path); }
    }

    // 19. No excessive requests while unregistered or terminally rejected.
    [Fact]
    public async Task NoRequestsWhileUnregisteredOrSuppressed()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = Store(path);
            int requests = 0;
            StubHandler handler = new(_ =>
            {
                Interlocked.Increment(ref requests);
                return Terminal401();
            });
            CloudHeartbeatService svc = Service(store, handler);
            using CancellationTokenSource cts = new();
            await svc.StartAsync(cts.Token);

            await Task.Delay(250);
            Assert.Equal(0, Volatile.Read(ref requests)); // unregistered

            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);
            await WaitUntil(() => Volatile.Read(ref requests) >= 1);
            int afterRejection = Volatile.Read(ref requests);

            await Task.Delay(300);
            Assert.Equal(afterRejection, Volatile.Read(ref requests));

            await svc.StopAsync(cts.Token);
        }
        finally { File.Delete(path); }
    }

    // 20. Service cancellation while awaiting a registration change.
    [Fact]
    public async Task CancellationWhileIdle_StopsPromptly()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = Store(path);
            CloudHeartbeatService svc = Service(store, new StubHandler(_ => Success()));
            using CancellationTokenSource cts = new();
            await svc.StartAsync(cts.Token);
            await Task.Delay(100);

            Stopwatch sw = Stopwatch.StartNew();
            await svc.StopAsync(CancellationToken.None);
            sw.Stop();

            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));
            Assert.True(svc.ExecuteTask!.IsCompleted);
        }
        finally { File.Delete(path); }
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_responder(request));
    }

    /// <summary>
    /// First request is held until <see cref="Release"/>; every later request
    /// returns a successful heartbeat.
    /// </summary>
    private sealed class SequencedGatedHandler : HttpMessageHandler
    {
        private readonly TaskCompletionSource _started =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _gate =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly HttpResponseMessage _gatedResponse;
        private int _calls;

        public SequencedGatedHandler(HttpResponseMessage gatedResponse)
        {
            _gatedResponse = gatedResponse;
        }

        public Task Started => _started.Task;

        public void Release() => _gate.TrySetResult();

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                _started.TrySetResult();
                await _gate.Task.WaitAsync(cancellationToken);
                return _gatedResponse;
            }

            return Json(HttpStatusCode.OK, SuccessBody);
        }
    }
}
