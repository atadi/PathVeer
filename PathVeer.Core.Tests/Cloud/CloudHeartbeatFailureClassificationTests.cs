using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using PathVeer.Core.Cloud;
using PathVeer.TestSupport.Http;
using Xunit;

namespace PathVeer.Core.Tests.Cloud;

/// <summary>
/// Phase 4A: heartbeat failure classification at the Cloud API boundary.
/// Uses the certified PathVeer.Cloud heartbeat contract (401 DeviceError
/// messages only; 429/5xx/transport are recoverable).
/// </summary>
public sealed class CloudHeartbeatFailureClassificationTests
{
    private const string BaseUrl = "https://cloud.pathveer.test";

    private static PathVeerCloudClient CreateClient(
        StubHttpMessageHandler stub) =>
        new(BaseUrl, stub, TimeSpan.FromSeconds(10));

    [Fact]
    public async Task TransportFailure_IsRecoverable()
    {
        // DNS, connection, TLS, HTTP/SOCKS5 proxy unavailability and
        // temporary Internet outages all surface as HttpRequestException.
        StubHttpMessageHandler stub = new(_ =>
            throw new HttpRequestException("proxy unavailable"));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Null(ex.StatusCode);
        Assert.Null(ex.RetryAfter);
    }

    [Fact]
    public async Task Timeout_IsRecoverable()
    {
        StubHttpMessageHandler stub = new(_ =>
            throw new TaskCanceledException("timeout"));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Null(ex.StatusCode);
        Assert.Null(ex.RetryAfter);
    }

    [Fact]
    public async Task ConfiguredHttpClientTimeout_IsEnforced()
    {
        // The production client receives an HttpClient whose Timeout is set
        // from CloudOptions.RequestTimeout (ServiceCompositionRoot). A request
        // exceeding that timeout must surface as a recoverable heartbeat
        // failure, not hang or be misclassified as credential rejection.
        using HttpClient http = new(new SlowHandler())
        {
            Timeout = TimeSpan.FromMilliseconds(100)
        };
        PathVeerCloudClient client = new(BaseUrl, http);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Null(ex.StatusCode);
    }

    [Fact]
    public async Task Cancellation_PropagatesForGracefulShutdown()
    {
        StubHttpMessageHandler stub = new(_ =>
            StubHttpMessageHandler.NoContent(HttpStatusCode.OK));
        PathVeerCloudClient client = CreateClient(stub);
        using CancellationTokenSource cts = new();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.HeartbeatAsync("cred", "1.0.0", cts.Token));
    }

    [Fact]
    public async Task Http429_ParsesRetryAfter()
    {
        StubHttpMessageHandler stub = new(_ =>
        {
            HttpResponseMessage response =
                StubHttpMessageHandler.Json(HttpStatusCode.TooManyRequests, "{}");
            response.Headers.RetryAfter =
                new RetryConditionHeaderValue(TimeSpan.FromSeconds(120));
            return response;
        });
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(HttpStatusCode.TooManyRequests, ex.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(120), ex.RetryAfter);
    }

    [Fact]
    public async Task Http429_AbsurdRetryAfterIsBounded()
    {
        StubHttpMessageHandler stub = new(_ =>
        {
            HttpResponseMessage response =
                StubHttpMessageHandler.Json(HttpStatusCode.TooManyRequests, "{}");
            response.Headers.RetryAfter =
                new RetryConditionHeaderValue(TimeSpan.FromDays(30));
            return response;
        });
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(TimeSpan.FromHours(24), ex.RetryAfter);
    }

    [Fact]
    public async Task Http429_NegativeRetryAfterBecomesZero()
    {
        StubHttpMessageHandler stub = new(_ =>
        {
            HttpResponseMessage response =
                StubHttpMessageHandler.Json(HttpStatusCode.TooManyRequests, "{}");
            response.Headers.RetryAfter =
                new RetryConditionHeaderValue(TimeSpan.FromSeconds(-5));
            return response;
        });
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(TimeSpan.Zero, ex.RetryAfter);
    }

    [Fact]
    public async Task Http429_ZeroRetryAfterStaysZero()
    {
        // Parser contract: a non-positive hint is reported as zero. The
        // heartbeat service treats zero as "no instruction" and falls back
        // to its bounded exponential backoff (see service recovery tests).
        StubHttpMessageHandler stub = new(_ =>
        {
            HttpResponseMessage response =
                StubHttpMessageHandler.Json(HttpStatusCode.TooManyRequests, "{}");
            response.Headers.RetryAfter =
                new RetryConditionHeaderValue(TimeSpan.Zero);
            return response;
        });
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(TimeSpan.Zero, ex.RetryAfter);
    }

    [Fact]
    public async Task Http429_ExpiredHttpDateBecomesZero()
    {
        StubHttpMessageHandler stub = new(_ =>
        {
            HttpResponseMessage response =
                StubHttpMessageHandler.Json(HttpStatusCode.TooManyRequests, "{}");
            response.Headers.RetryAfter =
                new RetryConditionHeaderValue(
                    DateTimeOffset.UtcNow.AddHours(-1));
            return response;
        });
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(TimeSpan.Zero, ex.RetryAfter);
    }

    [Fact]
    public async Task Http5xx_IsRecoverable()
    {
        StubHttpMessageHandler stub = new(_ =>
            StubHttpMessageHandler.NoContent(HttpStatusCode.ServiceUnavailable));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, ex.StatusCode);
        Assert.Null(ex.RetryAfter);
    }

    [Fact]
    public async Task Http403_IsRecoverableNotRevocation()
    {
        StubHttpMessageHandler stub = new(_ =>
            StubHttpMessageHandler.NoContent(HttpStatusCode.Forbidden));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(HttpStatusCode.Forbidden, ex.StatusCode);
    }

    [Theory]
    [InlineData("{\"error\":\"Device credential has been revoked.\"}", true)]
    [InlineData("{\"error\":\"Unknown device credential.\"}", false)]
    [InlineData("{\"error\":\"Device is not active.\"}", false)]
    [InlineData("{\"error\":\"Missing device authorization.\"}", false)]
    public async Task Certified401_IsTerminalCredentialFailure(
        string body,
        bool revoked)
    {
        StubHttpMessageHandler stub = new(_ =>
            StubHttpMessageHandler.Json(HttpStatusCode.Unauthorized, body));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatAuthFailedException ex =
            await Assert.ThrowsAsync<CloudHeartbeatAuthFailedException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(revoked, ex.Revoked);
        Assert.False(ex.Ambiguous);
    }

    [Fact]
    public async Task Ambiguous401_IsRecoverable()
    {
        // An intermediary proxy/WAF 401 does NOT match the certified Cloud
        // device-error contract and must not be treated as revocation.
        StubHttpMessageHandler stub = new(_ =>
            StubHttpMessageHandler.Json(
                HttpStatusCode.Unauthorized,
                "{\"error\":\"Proxy authentication required\"}"));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatAuthFailedException ex =
            await Assert.ThrowsAsync<CloudHeartbeatAuthFailedException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.True(ex.Ambiguous);
        Assert.False(ex.Revoked);
    }

    [Fact]
    public async Task Redirect_IsRecoverableFailure()
    {
        StubHttpMessageHandler stub = new(_ =>
            StubHttpMessageHandler.NoContent(HttpStatusCode.Redirect));
        PathVeerCloudClient client = CreateClient(stub);

        CloudHeartbeatException ex =
            await Assert.ThrowsAsync<CloudHeartbeatException>(
                () => client.HeartbeatAsync("cred", "1.0.0"));

        Assert.Equal(HttpStatusCode.Redirect, ex.StatusCode);
    }

    /// <summary>Never answers before the client timeout fires.</summary>
    private sealed class SlowHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
