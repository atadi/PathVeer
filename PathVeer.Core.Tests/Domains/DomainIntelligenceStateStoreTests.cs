using PathVeer.Core.Domains;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// DomainIntelligenceStateStore persistence tests: round-trip, corrupt
/// JSON tolerance, clear. The store persists ONLY the minimal
/// NRPT-active activation marker (no browsing data, no learned domains)
/// used by the startup recovery pass (Phase 3E.2B §7).
/// </summary>
public sealed class DomainIntelligenceStateStoreTests
{
    private static string TempPath()
    {
        string dir = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.StateStoreTests",
            Guid.NewGuid().ToString("n"));

        Directory.CreateDirectory(dir);

        return Path.Combine(dir, "domain-intelligence-state.json");
    }

    [Fact]
    public void Load_MissingFile_ReturnsDefaultState()
    {
        DomainIntelligenceStateStore store = new(TempPath());

        DomainIntelligenceState state = store.Load();

        Assert.False(state.NrptActive);
        Assert.Empty(state.OwnedNamespaces);
    }

    [Fact]
    public void SaveThenLoad_RoundTripsActivationMarker()
    {
        string path = TempPath();
        DomainIntelligenceStateStore store = new(path);

        store.Save(new DomainIntelligenceState
        {
            NrptActive = true,
            ActivatedAtUtc = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            OwnedNamespaces = ["."]
        });

        DomainIntelligenceState loaded = new DomainIntelligenceStateStore(path)
            .Load();

        Assert.True(loaded.NrptActive);
        Assert.Equal(
            new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            loaded.ActivatedAtUtc);
        Assert.Equal(["."], loaded.OwnedNamespaces);
    }

    [Fact]
    public void Load_CorruptJson_ReturnsDefaultState()
    {
        string path = TempPath();

        File.WriteAllText(path, "{ not valid json ][");

        DomainIntelligenceState state = new DomainIntelligenceStateStore(path)
            .Load();

        Assert.False(state.NrptActive);
    }

    [Fact]
    public void Clear_RemovesMarkerFile()
    {
        string path = TempPath();
        DomainIntelligenceStateStore store = new(path);

        store.Save(new DomainIntelligenceState { NrptActive = true });
        store.Clear();

        Assert.False(File.Exists(path));
        Assert.False(store.Load().NrptActive);
    }

    [Fact]
    public void Clear_NoFile_IsIdempotent()
    {
        DomainIntelligenceStateStore store = new(TempPath());

        store.Clear();

        Assert.False(store.Load().NrptActive);
    }
}
