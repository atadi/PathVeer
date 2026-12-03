using PathVeer.Core.Networking;
using Microsoft.Extensions.Logging.Abstractions;

namespace PathVeer.Core.Tests.Networking;

/// <summary>
/// Phase 3B failure-isolation behavior of the transport policy: an
/// invalid configuration yields a policy whose handler creation fails
/// with actionable diagnostics — and which can never produce a network
/// request or a direct/system fallback.
/// </summary>
public sealed class UpstreamProxyPolicyTests
{
    [Fact]
    public void CreateValid_ExposesOptionsAndStatus()
    {
        UpstreamProxyTransportPolicy policy =
            UpstreamProxyTransportPolicy.CreateValid(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "127.0.0.1",
                    Port = 10808
                },
                NullLogger.Instance);

        Assert.True(policy.IsValid);
        Assert.Null(policy.ValidationError);
        Assert.NotNull(policy.Options);

        UpstreamProxyConnectivityStatus status =
            policy.DescribeStatus();

        Assert.True(status.IsValid);
        Assert.Equal(UpstreamProxyMode.Socks5Proxy, status.Mode);
        Assert.Equal("127.0.0.1", status.Host);
        Assert.Equal(10808, status.Port);
        Assert.Null(status.ValidationError);
        Assert.Equal("Socks5Proxy 127.0.0.1:10808", status.Descriptor);
    }

    [Fact]
    public void CreateValid_SystemMode_DescriptorIsSystem()
    {
        UpstreamProxyTransportPolicy policy =
            UpstreamProxyTransportPolicy.CreateValid(
                new UpstreamProxyOptions(),
                NullLogger.Instance);

        Assert.Equal("system", policy.DescribeStatus().Descriptor);
    }

    [Fact]
    public void CreateValid_RejectsInvalidOptions()
    {
        Assert.Throws<InvalidOperationException>(
            () => UpstreamProxyTransportPolicy.CreateValid(
                new UpstreamProxyOptions
                {
                    Mode = UpstreamProxyMode.Socks5Proxy,
                    Host = "",
                    Port = 0
                }));
    }

    [Fact]
    public async Task CreateInvalid_PolicyBlocksRequestsWithActionableError()
    {
        UpstreamProxyTransportPolicy policy =
            UpstreamProxyTransportPolicy.CreateInvalid(
                "UpstreamProxy Port must be between 1 and 65535.",
                NullLogger.Instance);

        Assert.False(policy.IsValid);
        Assert.Null(policy.Options);

        // Client and handler construction SUCCEED (so IPC and the local
        // runtime stay operational); every REQUEST fails with the
        // actionable error and never attempts a connection.
        using HttpMessageHandler handler = policy.CreateHandler();
        using HttpClient client = new(handler);

        InvalidOperationException exception =
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => client.GetAsync("https://cloud.pathveer.invalid/"));

        Assert.Contains(
            "no direct or system fallback",
            exception.Message,
            StringComparison.OrdinalIgnoreCase);
        Assert.Contains(
            "UpstreamProxy Port must be between 1 and 65535.",
            exception.Message,
            StringComparison.Ordinal);
        Assert.Contains(
            "restart the Service",
            exception.Message,
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CreateInvalid_StatusCarriesValidationError()
    {
        UpstreamProxyTransportPolicy policy =
            UpstreamProxyTransportPolicy.CreateInvalid(
                "Mode is not recognized.",
                NullLogger.Instance);

        UpstreamProxyConnectivityStatus status =
            policy.DescribeStatus();

        Assert.False(status.IsValid);
        Assert.Null(status.Mode);
        Assert.Equal("", status.Host);
        Assert.Equal(0, status.Port);
        Assert.Equal("Mode is not recognized.", status.ValidationError);
        Assert.Equal(
            "invalid: Mode is not recognized.",
            status.Descriptor);
    }

    [Fact]
    public void CreateInvalid_EmptyError_Throws()
    {
        Assert.Throws<ArgumentException>(
            () => UpstreamProxyTransportPolicy.CreateInvalid(
                "   ",
                NullLogger.Instance));
    }
}
