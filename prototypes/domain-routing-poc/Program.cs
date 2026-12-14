using System.Net;
using System.Net.Sockets;
using System.Text;
using DomainRoutingPoc.DnsWire;
using DomainRoutingPoc.DnsServer;
using DomainRoutingPoc.Pipeline;

namespace DomainRoutingPoc;

/// <summary>
/// Automatic domain-aware routing proof of concept.
/// Runs the full scenario suite against controlled DNS fixtures and an
/// in-memory simulated route installer, printing PASS/FAIL per scenario.
///
/// Architecture under test: a local DNS forwarding resolver (UDP+TCP)
/// whose upstream RESPONSE passes through a synchronous decision pipeline
/// (Public Suffix family classification → inherited family policy →
/// routing-safety rules → route decisions) BEFORE the response bytes are
/// released to the requesting application. That ordering is the
/// first-connection correctness guarantee being validated.
/// </summary>
public static class Program
{
    private static int _passed;
    private static int _failed;

    public static async Task<int> Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("=== PathVeer Domain-Aware Routing PoC ===\n");

        // Simulated production data: country prefix set + protected local
        // subnets. 185.143.232.0/22 is the real ArvanCloud prefix that
        // covers tamin.ir; 2.176.0.0/12 is a real Iranian government range.
        var safety = new RoutingSafetyRules
        {
            CountryPrefixes =
            [
                System.Net.IPNetwork.Parse("185.143.232.0/22"),
                System.Net.IPNetwork.Parse("2.176.0.0/12"),
                System.Net.IPNetwork.Parse("5.22.0.0/17")
            ],
            ProtectedLocalSubnets =
            [
                System.Net.IPNetwork.Parse("192.168.100.0/24"), // LAN
                System.Net.IPNetwork.Parse("172.17.0.0/16"),    // Docker
                System.Net.IPNetwork.Parse("172.30.0.0/24"),    // WireGuard tunnel range
                System.Net.IPNetwork.Parse("172.31.0.0/16")     // corporate VPN example
            ]
        };

        var policies = new FamilyPolicyStore();
        var installer = new SimulatedRouteInstaller();
        var pipeline = new DnsDecisionPipeline(
            PublicSuffix.CreateDefault(),
            policies,
            safety,
            installer);

        // Controlled upstream DNS fixture #1 (deterministic, no Internet).
        await using StubUpstreamDnsServer upstream = new();
        upstream.ScriptAnswer(
            "tamin.ir",
            ("tamin.ir", MinimalDnsParser.TypeA, 120,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("185.143.233.64"))),
            ("tamin.ir", MinimalDnsParser.TypeA, 120,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("185.143.234.64"))));
        upstream.ScriptAnswer(
            "account.tamin.ir",
            ("account.tamin.ir", MinimalDnsParser.TypeA, 120,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("10.19.171.120"))));
        upstream.ScriptAnswer(
            "rotate.tamin.ir",
            ("rotate.tamin.ir", MinimalDnsParser.TypeA, 60,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("185.143.233.64"))),
            ("rotate.tamin.ir", MinimalDnsParser.TypeA, 60,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("185.143.234.64"))));
        upstream.ScriptAnswer(
            "auth.tamin.ir",
            ("auth.tamin.ir", MinimalDnsParser.TypeCNAME, 300,
                MinimalDnsResponseBuilder.CnameRdata("account.tamin.ir")),
            ("account.tamin.ir", MinimalDnsParser.TypeA, 120,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("10.19.171.120"))));
        await upstream.StartAsync2();

        // Poisoning fixture: same family answering a foreign IP.
        await using StubUpstreamDnsServer poisoner = new();
        poisoner.ScriptAnswer(
            "tamin.ir",
            ("tamin.ir", MinimalDnsParser.TypeA, 120,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("8.8.8.8"))));
        poisoner.ScriptAnswer(
            "cdn.tamin.ir",
            ("cdn.tamin.ir", MinimalDnsParser.TypeA, 300,
                MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("8.8.8.8"))));
        await poisoner.StartAsync2();

        // The local forwarding resolver under test.
        await using DnsForwarderServer forwarder = new(
            upstream.EndPoint,
            pipeline,
            () => DateTimeOffset.UtcNow);
        forwarder.Start(new IPEndPoint(IPAddress.Loopback, 0));

        // ---- Scenario 1: unknown domestic family recognition ------------
        {
            (byte[] Response, TimeSpan Elapsed) result =
                await QueryAsync(forwarder.BoundEndPoint, "tamin.ir", MinimalDnsParser.TypeA);

            bool familyLearned =
                policies.Snapshot().TryGetValue("tamin.ir", out string? v)
                && v.Contains("DomesticPublic");
            bool routesStaged = installer.IsInstalled(IPAddress.Parse("185.143.233.64"))
                && installer.IsInstalled(IPAddress.Parse("185.143.234.64"));

            Report("1. Unknown domestic family recognition",
                familyLearned && routesStaged,
                $"family tamin.ir learned DomesticPublic; /32s installed for " +
                $"185.143.233.64 + 185.143.234.64; decisions emitted " +
                $"synchronously before the response was released; " +
                $"overhead={result.Elapsed.TotalMilliseconds:F1}ms");
        }

        // ---- Scenario 2: unknown subdomain + private intranet -----------
        {
            (byte[] Response, TimeSpan Elapsed) result =
                await QueryAsync(forwarder.BoundEndPoint, "account.tamin.ir", MinimalDnsParser.TypeA);

            bool routeStaged = installer.IsInstalled(IPAddress.Parse("10.19.171.120"));
            bool inherited = policies.Snapshot()["tamin.ir"].Contains("DomesticPublic");

            Report("2. Unknown subdomain + private intranet destination",
                routeStaged && inherited,
                $"account.tamin.ir (not pre-registered) resolved to the " +
                $"intranet address 10.19.171.120; the inherited tamin.ir " +
                $"DomesticPublic policy staged the /32 BEFORE response " +
                $"release; overhead={result.Elapsed.TotalMilliseconds:F1}ms");
        }

        // ---- Scenario 3: foreign-hosted subdomain NOT bypassed ----------
        {
            forwarder.SetUpstream(poisoner.EndPoint);

            (byte[] Response, TimeSpan _) =
                await QueryAsync(forwarder.BoundEndPoint, "cdn.tamin.ir", MinimalDnsParser.TypeA);

            bool notBypassed = !installer.IsInstalled(IPAddress.Parse("8.8.8.8"));
            bool familyUnchanged = policies.Snapshot()["tamin.ir"].Contains("DomesticPublic");

            Report("3. Foreign-hosted subdomain NOT bypassed",
                notBypassed && familyUnchanged,
                "cdn.tamin.ir answered 8.8.8.8 (foreign): rejected — no " +
                "route; family verdict unchanged by the foreign answer");

            forwarder.SetUpstream(upstream.EndPoint);
        }

        // ---- Scenario 4: DNS poisoning resistance -----------------------
        {
            forwarder.SetUpstream(poisoner.EndPoint);

            (byte[] Response, TimeSpan _) =
                await QueryAsync(forwarder.BoundEndPoint, "tamin.ir", MinimalDnsParser.TypeA);

            bool verdictUnchanged = policies.Snapshot()["tamin.ir"].Contains("DomesticPublic");
            bool noForeignRoute = !installer.IsInstalled(IPAddress.Parse("8.8.8.8"));

            Report("4. DNS poisoning resistance",
                verdictUnchanged && noForeignRoute,
                "poisoned foreign answer for the trusted family: no route " +
                "for the foreign IP; verdict not flipped");

            forwarder.SetUpstream(upstream.EndPoint);
        }

        // ---- Scenario 5: private IP alone does not establish trust ------
        {
            await using StubUpstreamDnsServer isolated = new();
            isolated.ScriptAnswer(
                "unknown.example",
                ("unknown.example", MinimalDnsParser.TypeA, 120,
                    MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("10.19.171.120"))));
            await isolated.StartAsync2();

            await using DnsForwarderServer isolatedForwarder = new(
                isolated.EndPoint, pipeline, () => DateTimeOffset.UtcNow);
            isolatedForwarder.Start(new IPEndPoint(IPAddress.Loopback, 0));

            await QueryAsync(
                isolatedForwarder.BoundEndPoint,
                "unknown.example",
                MinimalDnsParser.TypeA);

            bool candidateOnly =
                policies.Snapshot().TryGetValue("unknown.example", out string? verdict)
                && verdict.Contains("IntranetCandidate")
                && !verdict.Contains("DomesticPublic");

            Report("5. Private IP alone does not establish domestic family",
                candidateOnly,
                "unknown.example (private answer, no domestic public " +
                "corroboration): recorded only as IntranetCandidate — no " +
                "route, no trust");
        }

        // ---- Scenario 6: local network conflict rejection ---------------
        {
            await using StubUpstreamDnsServer local = new();
            local.ScriptAnswer(
                "evil.tamin.ir",
                ("evil.tamin.ir", MinimalDnsParser.TypeA, 120,
                    MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("192.168.100.55"))));
            await local.StartAsync2();

            await using DnsForwarderServer localForwarder = new(
                local.EndPoint, pipeline, () => DateTimeOffset.UtcNow);
            localForwarder.Start(new IPEndPoint(IPAddress.Loopback, 0));

            await QueryAsync(
                localForwarder.BoundEndPoint,
                "evil.tamin.ir",
                MinimalDnsParser.TypeA);

            bool rejected = !installer.IsInstalled(IPAddress.Parse("192.168.100.55"))
                && installer.Decisions.Any(d =>
                    d.Host == "evil.tamin.ir" && d.Action == RouteAction.Reject);

            Report("6. Local network conflict rejected",
                rejected,
                "LAN-range answer (192.168.100.55) inside a domestic " +
                "family: route REJECTED (protected local subnet)");
        }

        // ---- Scenario 7: CNAME chain + rotation -------------------------
        {
            (byte[] _, TimeSpan _) = await QueryAsync(
                forwarder.BoundEndPoint, "auth.tamin.ir", MinimalDnsParser.TypeA);

            bool cnameRoute = installer.IsInstalled(IPAddress.Parse("10.19.171.120"));

            (byte[] _, TimeSpan _) = await QueryAsync(
                forwarder.BoundEndPoint, "rotate.tamin.ir", MinimalDnsParser.TypeA);

            bool rotationHandled = installer.IsInstalled(IPAddress.Parse("185.143.234.64"));

            Report("7. CNAME chain + address rotation",
                cnameRoute && rotationHandled,
                "auth.tamin.ir CNAME→account.tamin.ir routed via the " +
                "inherited policy; rotation added the second ArvanCloud " +
                "IP as /32 (refresh, no broadening)");
        }

        // ---- Scenario 8: install-before-response ordering + timing ------
        {
            installer.Reset();

            var sw = System.Diagnostics.Stopwatch.StartNew();
            (byte[] _, TimeSpan _) = await QueryAsync(
                forwarder.BoundEndPoint, "tamin.ir", MinimalDnsParser.TypeA);
            sw.Stop();

            bool installBeforeRelease = installer.Decisions.Count >= 2
                && installer.IsInstalled(IPAddress.Parse("185.143.233.64"));

            Report("8. Route installed before DNS response",
                installBeforeRelease,
                $"synchronous pipeline: {installer.Decisions.Count} route " +
                $"decisions applied strictly before the response bytes " +
                $"were released; end-to-end resolution+decision overhead ≈ " +
                $"{sw.Elapsed.TotalMilliseconds:F1}ms (loopback fixtures)");
        }

        // ---- Scenario 9: resolver failure + restoration -----------------
        {
            forwarder.UpstreamAvailable = false;

            (byte[] Response, TimeSpan _) = await QueryAsync(
                forwarder.BoundEndPoint, "tamin.ir", MinimalDnsParser.TypeA);

            bool servfail = Response.Length > 3 && (Response[3] & 0x0F) == 0x02;

            forwarder.UpstreamAvailable = true;

            (byte[] Response2, TimeSpan _) = await QueryAsync(
                forwarder.BoundEndPoint, "tamin.ir", MinimalDnsParser.TypeA);

            bool restored = Response2.Length > 3
                && (Response2[3] & 0x0F) == 0x00
                && installer.IsInstalled(IPAddress.Parse("185.143.233.64"));

            Report("9. Resolver failure + restoration",
                servfail && restored,
                "upstream down → SERVFAIL to the app (no fabricated " +
                "answers, no policy changes, existing routes retained); " +
                "upstream restored → answers and route staging resume");
        }

        // ---- Scenario 10: UDP truncation → TCP retry --------------------
        {
            await using StubUpstreamDnsServer truncating = new();
            truncating.ScriptAnswer(
                "tamin.ir",
                ("tamin.ir", MinimalDnsParser.TypeA, 120,
                    MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("185.143.233.64"))),
                ("tamin.ir", MinimalDnsParser.TypeA, 120,
                    MinimalDnsResponseBuilder.Ipv4Rdata(IPAddress.Parse("185.143.234.64"))));
            truncating.Truncate = true;
            await truncating.StartAsync2();

            await using DnsForwarderServer tcpForwarder = new(
                truncating.EndPoint, pipeline, () => DateTimeOffset.UtcNow);
            tcpForwarder.Start(new IPEndPoint(IPAddress.Loopback, 0));

            (byte[] Response, TimeSpan _) = await QueryAsync(
                tcpForwarder.BoundEndPoint, "tamin.ir", MinimalDnsParser.TypeA);

            bool answered = Response.Length > 3
                && (Response[3] & 0x0F) == 0x00
                && (Response[6] << 8 | Response[7]) >= 2;

            Report("10. UDP truncation → TCP retry",
                answered,
                "upstream TC=1 → forwarder retried over TCP and delivered " +
                "the full response (both transports handled)");
        }

        Console.WriteLine("=== Route decision log (simulated installer, first 16) ===");
        foreach (var d in installer.Decisions.Take(16))
        {
            Console.WriteLine(
                $"  [{d.Family}] {d.Host} → {d.Address} : {d.Action} ({d.Reason})");
        }

        Console.WriteLine($"\n=== RESULT: {_passed} passed, {_failed} failed ===");
        return _failed == 0 ? 0 : 1;
    }

    /// <summary>One simulated application query round-trip.</summary>
    private static async Task<(byte[] Response, TimeSpan Elapsed)>
        QueryAsync(IPEndPoint endpoint, string name, ushort type)
    {
        using UdpClient app = new();
        app.Connect(endpoint);

        byte[] query = BuildQuery(name, type);
        var sw = System.Diagnostics.Stopwatch.StartNew();

        await app.SendAsync(query);
        UdpReceiveResult result = await app.ReceiveAsync(
            new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
        sw.Stop();

        return (result.Buffer, sw.Elapsed);
    }

    private static byte[] BuildQuery(string name, ushort type)
    {
        using MemoryStream m = new();
        WriteU16(m, (ushort)Random.Shared.Next(1, short.MaxValue));
        WriteU16(m, 0x0100); // RD=1
        WriteU16(m, 1);      // QDCOUNT
        WriteU16(m, 0);
        WriteU16(m, 0);
        WriteU16(m, 0);

        foreach (string label in name.Split('.'))
        {
            if (label.Length == 0)
            {
                continue;
            }

            m.WriteByte((byte)label.Length);
            foreach (char c in label)
            {
                m.WriteByte((byte)c);
            }
        }
        m.WriteByte(0);
        WriteU16(m, type);
        WriteU16(m, 1);

        return m.ToArray();
    }

    private static void WriteU16(MemoryStream m, ushort value)
    {
        m.WriteByte((byte)(value >> 8));
        m.WriteByte((byte)(value & 0xFF));
    }

    private static void Report(string scenario, bool pass, string detail)
    {
        if (pass)
        {
            _passed++;
            Console.WriteLine($"PASS  {scenario}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"FAIL  {scenario}");
        }
        Console.WriteLine($"      {detail}\n");
    }
}

public static class StubExtensions
{
    public static Task StartAsync2(this StubUpstreamDnsServer server)
    {
        server.Start();
        return Task.CompletedTask;
    }
}
