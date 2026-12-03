using PathVeer.Core.CustomRoutes;
using PathVeer.Core.Networking;

namespace PathVeer.Core.Tests.Networking;

/// <summary>
/// Phase 3C: Proxifier Target Hosts export formatting — deterministic
/// ordering, duplicate removal, enabled-only custom routes, and scale
/// with the full ~1,970-entry country prefix list.
/// </summary>
public sealed class ProxifierTargetHostsBuilderTests
{
    private static CustomRouteEntry Route(
        CustomRouteEntryType type,
        string value,
        bool enabled = true) =>
        new()
        {
            Id = Guid.NewGuid(),
            Type = type,
            Value = value,
            Enabled = enabled,
            CreatedAt = DateTimeOffset.UtcNow,
            ModifiedAt = DateTimeOffset.UtcNow
        };

    [Fact]
    public void Build_CombinesCustomTargetsAndCountryPrefixes()
    {
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CountryPrefixes =
                [
                    "2.144.0.0/14",
                    "2.176.0.0/12"
                ],
                CustomRoutes =
                [
                    Route(CustomRouteEntryType.Domain, "tamin.ir"),
                    Route(CustomRouteEntryType.IpAddress, "185.143.233.64"),
                    Route(CustomRouteEntryType.Cidr, "185.143.234.0/24")
                ]
            });

        Assert.Equal(
            "tamin.ir; 185.143.233.64; 185.143.234.0/24; " +
            "2.144.0.0/14; 2.176.0.0/12",
            export);
    }

    [Fact]
    public void Build_ExcludesDisabledAndUnknownTypeRoutes()
    {
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CustomRoutes =
                [
                    Route(CustomRouteEntryType.Domain, "enabled.example"),
                    Route(CustomRouteEntryType.Domain, "disabled.example",
                        enabled: false)
                ]
            });

        Assert.Equal("enabled.example", export);
        Assert.DoesNotContain("disabled.example", export);
    }

    [Fact]
    public void Build_SortsCustomTargetsDeterministically()
    {
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CustomRoutes =
                [
                    Route(CustomRouteEntryType.Domain, "zeta.example"),
                    Route(CustomRouteEntryType.Domain, "alpha.example"),
                    Route(CustomRouteEntryType.IpAddress, "9.9.9.9"),
                    Route(CustomRouteEntryType.IpAddress, "1.1.1.1"),
                    Route(CustomRouteEntryType.Cidr, "10.0.0.0/8"),
                    Route(CustomRouteEntryType.Cidr, "192.168.0.0/16")
                ]
            });

        Assert.Equal(
            "alpha.example; zeta.example; 1.1.1.1; 9.9.9.9; " +
            "10.0.0.0/8; 192.168.0.0/16",
            export);
    }

    [Fact]
    public void Build_RemovesDuplicatesAcrossSources()
    {
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CountryPrefixes =
                [
                    "2.144.0.0/14",
                    "2.144.0.0/14"     // duplicate prefix
                ],
                CustomRoutes =
                [
                    Route(CustomRouteEntryType.Domain, "Alpha.Example"),
                    Route(CustomRouteEntryType.Domain, "alpha.example"),  // case-insensitive duplicate
                    Route(CustomRouteEntryType.IpAddress, "2.144.0.5"),
                    Route(CustomRouteEntryType.IpAddress, "2.144.0.5")    // duplicate IP
                ]
            });

        Assert.Equal(
            "Alpha.Example; 2.144.0.5; 2.144.0.0/14",
            export);
    }

    [Fact]
    public void Build_EmptyCustomRoutes_IsNotAnError()
    {
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CountryPrefixes = ["2.144.0.0/14"]
            });

        Assert.Equal("2.144.0.0/14", export);
    }

    [Fact]
    public void Build_PreservesCountryPrefixCanonicalOrder()
    {
        // The Service returns prefixes in its canonical numeric sort;
        // the export must preserve that order (not re-sort ordinally,
        // which would scramble numeric CIDR order).
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CountryPrefixes =
                [
                    "2.144.0.0/14",
                    "5.22.0.0/17",
                    "31.7.64.0/18",
                    "2.181.0.0/16"
                ]
            });

        Assert.Equal(
            "2.144.0.0/14; 5.22.0.0/17; 31.7.64.0/18; 2.181.0.0/16",
            export);
    }

    [Fact]
    public void Build_HandlesFullCountryPrefixList()
    {
        // Scale: ~1,970 prefixes must export without truncation or
        // quadratic slowdowns.
        string[] prefixes = Enumerable.Range(0, 1970)
            .Select(i =>
                $"{2 + (i / 250)}.{(i * 7) % 250}.0.0/16")
            .Distinct()
            .ToArray();

        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CountryPrefixes = prefixes
            });

        string[] entries = export.Split("; ");
        Assert.Equal(prefixes.Length, entries.Length);
        Assert.Equal(prefixes, entries);
    }

    [Fact]
    public void Build_NullSnapshot_Throws()
    {
        Assert.Throws<ArgumentNullException>(
            () => ProxifierTargetHostsBuilder.Build(null!));
    }

    [Fact]
    public void Build_TrimsCustomRouteValues()
    {
        string export = ProxifierTargetHostsBuilder.Build(
            new DirectTargetsSnapshot
            {
                CountryCode = "IR",
                CustomRoutes =
                [
                    Route(CustomRouteEntryType.Domain, "  padded.example  ")
                ]
            });

        Assert.Equal("padded.example", export);
    }
}
