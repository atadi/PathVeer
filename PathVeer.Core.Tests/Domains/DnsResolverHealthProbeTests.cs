using PathVeer.Core.Domains.DnsWire;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// Phase 3E.3B.2: resolver identity / health-verification tests.
/// The independent watchdog and the Service activation gate depend on a
/// genuine, PathVeer-generated local answer — no upstream DNS, no
/// classification, no route decisions.
/// </summary>
public sealed class DnsResolverHealthProbeTests
{
    [Fact]
    public void ProbeQuery_IsRecognizedAsHealthProbe()
    {
        byte[] query = DnsResolverHealthProbe.BuildProbeQuery(0xBEEF);
        ParsedDnsMessage parsed = DnsMessageReader.TryParse(query)!;

        Assert.NotNull(parsed);
        Assert.False(parsed.IsResponse);
        Assert.Equal("health.pathveer.local", parsed.QuestionName);
        Assert.True(DnsResolverHealthProbe.IsHealthProbe(parsed));
    }

    [Fact]
    public void OrdinaryQuery_IsNotAHealthProbe()
    {
        // A normal A query for a domain must never be mistaken for a
        // health probe (it must be forwarded + classified as usual).
        var query = new ParsedDnsMessage(
            Id: 1,
            IsResponse: false,
            QuestionCount: 1,
            AnswerCount: 0,
            RecursionAvailable: false,
            Rcode: 0,
            Answers: [],
            QuestionName: "account.tamin.ir",
            QuestionType: DnsMessageReader.TypeA,
            QuestionClass: 1);

        Assert.False(DnsResolverHealthProbe.IsHealthProbe(query));
    }

    [Fact]
    public void GenuineHealthResponse_Verifies()
    {
        byte[] query = DnsResolverHealthProbe.BuildProbeQuery(0x1234);
        byte[] response = DnsResolverHealthProbe.BuildHealthResponse(query);

        Assert.True(DnsResolverHealthProbe.VerifyResponse(query, response));
        Assert.True(DnsMessageReader.TryParse(response)!.IsResponse);
    }

    [Fact]
    public void WrongTransactionId_IsRejected()
    {
        byte[] query = DnsResolverHealthProbe.BuildProbeQuery(0x1234);
        byte[] response = DnsResolverHealthProbe.BuildHealthResponse(query);
        response[0] ^= 0xFF; // spoofed / mismatched transaction ID

        Assert.False(DnsResolverHealthProbe.VerifyResponse(query, response));
    }

    [Fact]
    public void InterceptedOrUnrelatedResponse_IsRejected()
    {
        // A third-party DNS interceptor (e.g. sing-box hijack-dns) or an
        // ordinary upstream resolver answers with a normal NXDOMAIN-like
        // response: correct transaction ID and QR flag but NO PathVeer
        // identity marker.
        byte[] query = DnsResolverHealthProbe.BuildProbeQuery(0x4321);
        byte[] unrelated = (byte[])query.Clone();
        unrelated[2] = 0x81; // QR
        unrelated[3] = 0x83; // NXDOMAIN
        unrelated[7] = 0x00; // AN=0
        byte[] padded = new byte[unrelated.Length + 16];
        unrelated.CopyTo(padded, 0);

        Assert.False(DnsResolverHealthProbe.VerifyResponse(query, padded));
    }

    [Fact]
    public void TamperedMarker_IsRejected()
    {
        byte[] query = DnsResolverHealthProbe.BuildProbeQuery(0x5555);
        byte[] response = DnsResolverHealthProbe.BuildHealthResponse(query);

        // An attacker that guesses the transaction ID and echoes the
        // question but supplies a different TXT answer fails identity.
        int markerIndex = response.Length -
            System.Text.Encoding.ASCII.GetByteCount(
                DnsResolverHealthProbe.HealthMarker);
        response[markerIndex] ^= 0x20;

        Assert.False(DnsResolverHealthProbe.VerifyResponse(query, response));
    }

    [Fact]
    public void QuestionMismatch_IsRejected()
    {
        byte[] query = DnsResolverHealthProbe.BuildProbeQuery(0x7777);
        byte[] response = DnsResolverHealthProbe.BuildHealthResponse(query);
        response[13] ^= 0x01; // corrupt question name label

        Assert.False(DnsResolverHealthProbe.VerifyResponse(query, response));
    }

    [Fact]
    public void ProbeAsync_RequiresTheRealResolverAnswer()
    {
        // No listener on a free loopback port: the probe must fail closed
        // (never treat a bind/TCP connect or a stray packet as healthy).
        int port;
        var reservation = new System.Net.Sockets.TcpListener(
            System.Net.IPAddress.Loopback, 0);
        reservation.Start();
        port = ((System.Net.IPEndPoint)reservation.LocalEndpoint).Port;
        reservation.Stop();

        bool healthy = DnsResolverHealthProbe.ProbeAsync(
            new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, port),
            TimeSpan.FromMilliseconds(250)).GetAwaiter().GetResult();

        Assert.False(healthy);
    }
}
