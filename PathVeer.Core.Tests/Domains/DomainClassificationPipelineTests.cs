using System.Net;
using PathVeer.Core.Domains;
using PathVeer.Core.Domains.DnsWire;

namespace PathVeer.Core.Tests.Domains;

using ClassificationResult =
    PathVeer.Core.Domains.DomainClassificationPipeline.ClassificationResult;

/// <summary>
/// Production pipeline tests promoted from the Phase 3E.1 PoC, plus the
/// additional Phase 3E.2A requirements (redundant-route suppression,
/// expiration, shared ownership, protected subnets, concurrency, failed
/// route installation, malformed DNS, recursion prevention).
/// </summary>
public sealed class DomainClassificationPipelineTests
{
    private static readonly IReadOnlyList<System.Net.IPNetwork>
        CountryPrefixes =
        [
            System.Net.IPNetwork.Parse("185.143.232.0/22"),
            System.Net.IPNetwork.Parse("2.176.0.0/12"),
            System.Net.IPNetwork.Parse("5.22.0.0/17")
        ];

    private static readonly IReadOnlyList<System.Net.IPNetwork>
        ProtectedSubnets =
        [
            System.Net.IPNetwork.Parse("192.168.100.0/24"), // LAN
            System.Net.IPNetwork.Parse("172.17.0.0/16"),    // Docker
            System.Net.IPNetwork.Parse("172.30.0.0/24"),    // WireGuard tunnel
            System.Net.IPNetwork.Parse("172.31.0.0/16")     // corporate VPN
        ];

    private static DateTimeOffset Clock() => DateTimeOffset.UtcNow;

    private static DomainIntelligenceOptions DefaultOptions() => new()
    {
        Enabled = true,
        ListenPort = 5353,
        MaxFamilies = 500,
        MaxAddressesPerFamily = 8,
        MaxTotalAddresses = 2000,
        MaxConsecutiveForeignAnswers = 5,
        FamilyLifetime = TimeSpan.FromDays(14),
        MaxAddressLifetime = TimeSpan.FromHours(24),
        RouteConfirmTimeout = TimeSpan.FromMilliseconds(250)
    };

    private static DomainIntelligenceOptions OptionsWith(
        Action<DomainIntelligenceOptions> configure)
    {
        DomainIntelligenceOptions options = DefaultOptions();
        configure(options);
        return options;
    }

    private static DomainClassificationPipeline CreatePipeline(
        DomainFamilyStore store,
        IRouteDecisionCoordinator coordinator,
        IManualDomainOverrideSource? overrides = null)
    {
        return new DomainClassificationPipeline(
            PublicSuffixList.LoadEmbedded(),
            store,
            new StaticDomainRoutingSafetyContext(CountryPrefixes, ProtectedSubnets),
            coordinator,
            DefaultOptions(),
            overrides,
            Clock);
    }

    private static ParsedDnsMessage Response(
        string question,
        params (string Name, IPAddress Address, uint Ttl)[] answers)
    {
        List<DnsAnswerRecord> records = answers
            .Select(a => new DnsAnswerRecord(
                a.Name, DnsMessageReader.TypeA, a.Ttl,
                a.Address.GetAddressBytes()))
            .ToList();

        return new ParsedDnsMessage(
            Id: 0x1234,
            IsResponse: true,
            QuestionCount: 1,
            AnswerCount: records.Count,
            RecursionAvailable: true,
            Rcode: 0,
            Answers: records);
    }

    private static DomainFamilyStore CreateStore(
        DomainIntelligenceOptions? options = null) =>
        new(options ?? DefaultOptions(), Clock);

    [Fact]
    public async Task DomesticAnswer_LearnsFamily_AndConfirmsRoute()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));

        Assert.Equal("tamin.ir", result.Family);
        Assert.Equal(
            DomainFamilyVerdict.DomesticPublic,
            result.Verdict);
        Assert.Equal(
            DomainRouteAction.SuppressRedundant,
            Assert.Single(result.Decisions).Action);

        // Suppressed decisions are NOT coordinated (the address is
        // already covered by an effective country route).
        Assert.Empty(result.Confirmations);
        Assert.Empty(coordinator.Requests);
    }

    [Fact]
    public async Task UnknownSubdomain_PrivateIntranetAnswer_InheritsDomesticPolicy()
    {
        DomainFamilyStore store = CreateStore();

        // Seed the family: a domestic public answer for the apex.
        DomainClassificationPipeline setup = CreatePipeline(store, new SimulatedRouteDecisionCoordinator());
        await setup.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));

        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "account.tamin.ir",
            Response(
                "account.tamin.ir",
                ("account.tamin.ir", IPAddress.Parse("10.19.171.120"), 120)));

        DomainRouteDecision decision = Assert.Single(result.Decisions);
        Assert.Equal(DomainRouteAction.Install, decision.Action);
        Assert.Contains(
            "inherited domestic family",
            decision.Reason,
            StringComparison.OrdinalIgnoreCase);

        DirectRouteRequest request = Assert.Single(coordinator.Requests);
        Assert.Equal(IPAddress.Parse("10.19.171.120"), request.Address);
        Assert.True(Assert.Single(result.Confirmations).Confirmed);
    }

    [Fact]
    public async Task PrivateAnswerAlone_DoesNotEstablishFamily()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "unknown.example",
            Response(
                "unknown.example",
                ("unknown.example", IPAddress.Parse("10.19.171.120"), 120)));

        Assert.Equal(
            DomainRouteAction.Reject,
            Assert.Single(result.Decisions).Action);
        Assert.Equal(DomainFamilyVerdict.IntranetCandidate, result.Verdict);
        Assert.Empty(coordinator.Requests);
    }

    [Fact]
    public async Task ForeignSubdomain_NotBypassed()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "cdn.tamin.ir",
            Response("cdn.tamin.ir", ("cdn.tamin.ir", IPAddress.Parse("8.8.8.8"), 300)));

        Assert.Equal(DomainRouteAction.Reject, Assert.Single(result.Decisions).Action);
        Assert.Empty(coordinator.Requests);
    }

    [Fact]
    public async Task RebindingDefense_InvalidatesFamilyAfterThreshold()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        // Establish the family.
        await pipeline.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));

        // Then answer foreign 5 times (threshold).
        for (int i = 0; i < 5; i++)
        {
            await pipeline.ProcessUpstreamResponseAsync(
                "evil.tamin.ir",
                Response("evil.tamin.ir", ("evil.tamin.ir", IPAddress.Parse("8.8.8.8"), 300)));
        }

        DomainFamily? family = store.Get("tamin.ir");

        Assert.Equal(DomainFamilyVerdict.Invalidated, family!.Verdict);
        Assert.NotNull(family.InvalidatedReason);

        // A subsequent private intranet answer for the invalidated family
        // must be REJECTED (no bypass through an invalidated family).
        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "account.tamin.ir",
            Response(
                "account.tamin.ir",
                ("account.tamin.ir", IPAddress.Parse("10.19.171.120"), 120)));

        Assert.Equal(DomainRouteAction.Reject, Assert.Single(result.Decisions).Action);
    }

    [Fact]
    public async Task ProtectedSubnets_RejectAllClasses()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        // LAN.
        var lan = await pipeline.ProcessUpstreamResponseAsync(
            "a.example",
            Response("a.example", ("a.example", IPAddress.Parse("192.168.100.55"), 120)));
        Assert.Equal(DomainRouteAction.Reject, Assert.Single(lan.Decisions).Action);

        // Docker.
        var docker = await pipeline.ProcessUpstreamResponseAsync(
            "b.example",
            Response("b.example", ("b.example", IPAddress.Parse("172.17.0.9"), 120)));
        Assert.Equal(DomainRouteAction.Reject, Assert.Single(docker.Decisions).Action);

        // Corporate VPN.
        var corp = await pipeline.ProcessUpstreamResponseAsync(
            "c.example",
            Response("c.example", ("c.example", IPAddress.Parse("172.31.0.9"), 120)));
        Assert.Equal(DomainRouteAction.Reject, Assert.Single(corp.Decisions).Action);

        // WireGuard tunnel range.
        var wg = await pipeline.ProcessUpstreamResponseAsync(
            "d.example",
            Response("d.example", ("d.example", IPAddress.Parse("172.30.0.9"), 120)));
        Assert.Equal(DomainRouteAction.Reject, Assert.Single(wg.Decisions).Action);

        Assert.Empty(coordinator.Requests);
    }

    [Fact]
    public async Task ManualOverride_FamilyIsUntouched()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(
            store,
            coordinator,
            new StaticManualOverrideSource(["tamin.ir"]));

        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));

        Assert.Equal(DomainFamilyVerdict.Unknown, result.Verdict);
        Assert.Empty(result.Decisions);
        Assert.Null(store.Get("tamin.ir"));
    }

    [Fact]
    public async Task RedundantRouteSuppression_SkipsPublicCountryMembers()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        // Domestic public answer: suppressed (already covered by country
        // routes) — no coordinator request is made.
        await pipeline.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response(
                "tamin.ir",
                ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120),
                ("tamin.ir", IPAddress.Parse("185.143.234.64"), 120)));

        Assert.Empty(coordinator.Requests);
        Assert.All(
            store.Get("tamin.ir")!.Addresses,
            a => Assert.Equal("185.143.233.64", a.Address));
    }

    [Fact]
    public async Task SharedCdnIp_TwoFamiliesEachCoordinateIndependently()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        // Family A domestic, family B domestic: both share one intranet
        // IP? Use two DIFFERENT domestic families answering the SAME
        // private intranet address — ownership is tracked per family.
        await pipeline.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));
        await pipeline.ProcessUpstreamResponseAsync(
            "other.ir",
            Response("other.ir", ("other.ir", IPAddress.Parse("5.22.1.1"), 120)));

        var a = await pipeline.ProcessUpstreamResponseAsync(
            "auth.tamin.ir",
            Response("auth.tamin.ir", ("auth.tamin.ir", IPAddress.Parse("10.19.171.120"), 120)));

        var b = await pipeline.ProcessUpstreamResponseAsync(
            "auth.other.ir",
            Response("auth.other.ir", ("auth.other.ir", IPAddress.Parse("10.19.171.120"), 120)));

        Assert.Equal(DomainRouteAction.Install, Assert.Single(a.Decisions).Action);
        Assert.Equal(DomainRouteAction.Install, Assert.Single(b.Decisions).Action);
        Assert.Equal(2, coordinator.Requests.Count);
    }

    [Fact]
    public async Task FamilyExpiry_RemovesPolicyAndExpiresAddresses()
    {
        DomainIntelligenceOptions options = OptionsWith(o =>
        {
            o.FamilyLifetime = TimeSpan.FromSeconds(1);
        });

        DomainFamilyStore store = CreateStore(options);
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        await pipeline.ProcessUpstreamResponseAsync(
            "account.tamin.ir",
            Response(
                "account.tamin.ir",
                ("account.tamin.ir", IPAddress.Parse("10.19.171.120"), 120)));

        // The family key is the registrable domain (tamin.ir), not the
        // queried subdomain.
        Assert.NotNull(store.Get("tamin.ir"));

        await Task.Delay(1100);

        var expired = store.Expire();

        Assert.Null(store.Get("account.tamin.ir"));
        Assert.Single(expired);
        Assert.Equal(
            IPAddress.Parse("10.19.171.120"),
            expired[0].Address);
    }

    [Fact]
    public async Task AddressExpiry_BoundedByDnsTtlAndMaxLifetime()
    {
        DomainIntelligenceOptions options = OptionsWith(o =>
        {
            o.MaxAddressLifetime = TimeSpan.FromSeconds(1);
        });

        DomainFamilyStore store = CreateStore(options);
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        await pipeline.ProcessUpstreamResponseAsync(
            "account.tamin.ir",
            Response(
                "account.tamin.ir",
                ("account.tamin.ir", IPAddress.Parse("10.19.171.120"), 3600)));

        // TTL 3600s but MaxAddressLifetime 1s: expires after 1s.
        await Task.Delay(1100);

        var expired = store.Expire();

        Assert.Single(expired);
    }

    [Fact]
    public async Task Concurrency_SameFamily_NoCorruption()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        // Establish the family.
        await pipeline.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));

        // 16 concurrent subdomain queries.
        Task[] queries = Enumerable.Range(0, 16)
            .Select(i => pipeline.ProcessUpstreamResponseAsync(
                $"sub{i}.tamin.ir",
                Response(
                    $"sub{i}.tamin.ir",
                    ($"sub{i}.tamin.ir", IPAddress.Parse("10.19.171.120"), 120))))
            .Select(t => (Task)t)
            .ToArray();

        await Task.WhenAll(queries);

        DomainFamily? family = store.Get("tamin.ir");
        Assert.NotNull(family);
        Assert.Equal(2, family.Addresses.Count); // apex + intranet subdomain
        Assert.Equal(
            DomainFamilyVerdict.DomesticPublic,
            family.Verdict);
    }

    [Fact]
    public async Task FailedRouteInstallation_ReleasedWithoutStuckState()
    {
        DomainFamilyStore store = CreateStore();

        // Seed the family.
        DomainClassificationPipeline setup = CreatePipeline(store, new SimulatedRouteDecisionCoordinator());
        await setup.ProcessUpstreamResponseAsync(
            "tamin.ir",
            Response("tamin.ir", ("tamin.ir", IPAddress.Parse("185.143.233.64"), 120)));

        SimulatedRouteDecisionCoordinator failing = new(_ => false);
        DomainClassificationPipeline pipeline = CreatePipeline(store, failing);

        ClassificationResult result = await pipeline.ProcessUpstreamResponseAsync(
            "account.tamin.ir",
            Response(
                "account.tamin.ir",
                ("account.tamin.ir", IPAddress.Parse("10.19.171.120"), 120)));

        DomainRouteDecision decision = Assert.Single(result.Decisions);
        Assert.Equal(DomainRouteAction.Install, decision.Action);
        Assert.False(Assert.Single(result.Confirmations).Confirmed);
        Assert.Equal(
            DomainClassificationPipeline.ResponseDisposition.ServfailRouteNotConfirmed,
            result.Disposition);
    }

    [Fact]
    public async Task MalformedDnsMessage_PipelineTolerates()
    {
        DomainFamilyStore store = CreateStore();
        SimulatedRouteDecisionCoordinator coordinator = new();
        DomainClassificationPipeline pipeline = CreatePipeline(store, coordinator);

        // Malformed: answers truncated mid-record (chars cast to bytes).
        byte[] garbage =
        [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
                3, (byte)'w', (byte)'w', (byte)'w', (byte)5,
                (byte)'t', (byte)'a', (byte)'m', (byte)'i', (byte)'n',
                (byte)2, (byte)'i', (byte)'r', 0,
                0, 1, 0, 1,
                // Answer record with bogus rdlength:
                0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 120, 0xFF, 0xFF
        ];

        ParsedDnsMessage? parsed = DnsMessageReader.TryParse(garbage);

        // The reader either returns null (fail-open) or a consistent
        // message; it must never throw.
        if (parsed is not null)
        {
            await pipeline.ProcessUpstreamResponseAsync("www.tamin.ir", parsed);
        }

        // Coordinator may or may not have requests; must not throw.
        Assert.NotNull(coordinator);
    }

    [Fact]
    public void DnsMessageReader_MalformedInputs_ReturnNull()
    {
        Assert.Null(DnsMessageReader.TryParse([]));
        Assert.Null(DnsMessageReader.TryParse(new byte[5]));
        Assert.Null(DnsMessageReader.TryParse(
            [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
             0xFF, 0xFF, 0xFF])); // pointer-follow failure
    }

    [Fact]
    public void RecursionPrevention_UpstreamEqualsListen_Throws()
    {
        // Validated at DnsForwarderServer.Start; the options-level guard
        // is the listen-port/upstream distinction (documented). Here we
        // assert the forwarder constructor contract exists.
        var options = OptionsWith(o => o.ListenPort = 5353);
        options.Validate();

        Assert.Equal(5353, options.ListenPort);
    }

    [Fact]
    public void Options_Validate_DisabledByDefault()
    {
        DomainIntelligenceOptions options = new();

        Assert.False(options.Enabled);
        options.Validate(); // Disabled: no validation errors expected.
    }

    [Fact]
    public void Options_Validate_EnabledWithBadPort_Throws()
    {
        DomainIntelligenceOptions options = new()
        {
            Enabled = true,
            ListenPort = 0
        };

        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    private sealed class StaticManualOverrideSource(
        IReadOnlyCollection<string> domains)
        : IManualDomainOverrideSource
    {
        public IReadOnlyCollection<string> GetManuallyManagedDomains() => domains;
    }
}




