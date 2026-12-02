using PathVeer.Core.Networking;

namespace PathVeer.Core.Tests.Networking;

public sealed class UpstreamProxyOptionsTests
{
    [Fact]
    public void Defaults_AreSystemMode()
    {
        UpstreamProxyOptions options = new();

        Assert.Equal(UpstreamProxyMode.System, options.Mode);
        Assert.Equal("", options.Host);
        Assert.Equal(0, options.Port);

        options.Validate();
    }

    [Theory]
    [InlineData(UpstreamProxyMode.System)]
    [InlineData(UpstreamProxyMode.Direct)]
    public void Validate_SystemAndDirect_IgnoreHostAndPort(
        UpstreamProxyMode mode)
    {
        UpstreamProxyOptions options = new()
        {
            Mode = mode,
            Host = "not a host!",
            Port = 0
        };

        options.Validate();
    }

    [Fact]
    public void Validate_Socks5_WithValidEndpoint_Passes()
    {
        UpstreamProxyOptions options = new()
        {
            Mode = UpstreamProxyMode.Socks5Proxy,
            Host = "127.0.0.1",
            Port = 10808
        };

        options.Validate();
    }

    [Fact]
    public void Validate_HttpProxy_WithValidEndpoint_Passes()
    {
        UpstreamProxyOptions options = new()
        {
            Mode = UpstreamProxyMode.HttpProxy,
            Host = "proxy.example.com",
            Port = 8080
        };

        options.Validate();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("bad host name!")]
    public void Validate_ProxyModes_WithInvalidHost_Throws(string host)
    {
        UpstreamProxyOptions options = new()
        {
            Mode = UpstreamProxyMode.Socks5Proxy,
            Host = host,
            Port = 10808
        };

        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void Validate_ProxyModes_WithOutOfRangePort_Throws(int port)
    {
        UpstreamProxyOptions options = new()
        {
            Mode = UpstreamProxyMode.HttpProxy,
            Host = "127.0.0.1",
            Port = port
        };

        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    [Fact]
    public void Validate_NullOptions_Throws()
    {
        Assert.Throws<ArgumentNullException>(
            () => UpstreamProxyOptions.Validate(null!));
    }

    [Theory]
    [InlineData("system", UpstreamProxyMode.System)]
    [InlineData("Direct", UpstreamProxyMode.Direct)]
    [InlineData("http", UpstreamProxyMode.HttpProxy)]
    [InlineData("HttpProxy", UpstreamProxyMode.HttpProxy)]
    [InlineData("proxy", UpstreamProxyMode.HttpProxy)]
    [InlineData("socks5", UpstreamProxyMode.Socks5Proxy)]
    [InlineData("SOCKS5", UpstreamProxyMode.Socks5Proxy)]
    [InlineData("socks5-proxy", UpstreamProxyMode.Socks5Proxy)]
    public void ParseMode_AcceptsKnownNamesAndAliases(
        string value,
        UpstreamProxyMode expected)
    {
        Assert.Equal(expected, UpstreamProxyOptions.ParseMode(value));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("v2ray")]
    [InlineData("socks4")]
    public void ParseMode_RejectsUnknownNames(string value)
    {
        Assert.Null(UpstreamProxyOptions.ParseMode(value));
    }

    [Fact]
    public void FromEnvironment_UnsetVariables_YieldsSystem()
    {
        Assert.Equal(
            UpstreamProxyMode.System,
            UpstreamProxyOptions.FromEnvironment().Mode);
    }

    [Fact]
    public void FromEnvironment_Socks5Variables_YieldSocks5()
    {
        try
        {
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.ModeEnvironmentVariable,
                "socks5");
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.HostEnvironmentVariable,
                "127.0.0.1");
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.PortEnvironmentVariable,
                "10808");

            UpstreamProxyOptions options =
                UpstreamProxyOptions.FromEnvironment();

            Assert.Equal(
                UpstreamProxyMode.Socks5Proxy,
                options.Mode);
            Assert.Equal("127.0.0.1", options.Host);
            Assert.Equal(10808, options.Port);
        }
        finally
        {
            ClearEnvironment();
        }
    }

    [Fact]
    public void FromEnvironment_DirectVariable_YieldsDirect()
    {
        try
        {
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.ModeEnvironmentVariable,
                "Direct");

            UpstreamProxyOptions options =
                UpstreamProxyOptions.FromEnvironment();

            Assert.Equal(UpstreamProxyMode.Direct, options.Mode);
        }
        finally
        {
            ClearEnvironment();
        }
    }

    [Theory]
    [InlineData("garbage-mode")]
    [InlineData("socks5")]           // mode without host/port
    [InlineData("http")]             // mode without host/port
    public void FromEnvironment_InvalidConfiguration_DegradesToSystem(
        string mode)
    {
        try
        {
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.ModeEnvironmentVariable,
                mode);
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.HostEnvironmentVariable, null);
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.PortEnvironmentVariable, null);

            Assert.Equal(
                UpstreamProxyMode.System,
                UpstreamProxyOptions.FromEnvironment().Mode);
        }
        finally
        {
            ClearEnvironment();
        }
    }

    [Fact]
    public void FromEnvironment_Socks5WithBadPort_DegradesToSystem()
    {
        try
        {
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.ModeEnvironmentVariable,
                "socks5");
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.HostEnvironmentVariable,
                "127.0.0.1");
            Environment.SetEnvironmentVariable(
                UpstreamProxyOptions.PortEnvironmentVariable,
                "70000");

            Assert.Equal(
                UpstreamProxyMode.System,
                UpstreamProxyOptions.FromEnvironment().Mode);
        }
        finally
        {
            ClearEnvironment();
        }
    }

    private static void ClearEnvironment()
    {
        Environment.SetEnvironmentVariable(
            UpstreamProxyOptions.ModeEnvironmentVariable, null);
        Environment.SetEnvironmentVariable(
            UpstreamProxyOptions.HostEnvironmentVariable, null);
        Environment.SetEnvironmentVariable(
            UpstreamProxyOptions.PortEnvironmentVariable, null);
    }
}
