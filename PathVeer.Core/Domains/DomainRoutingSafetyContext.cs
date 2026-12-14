using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using PathVeer.Core.Configuration;
using PathVeer.Core.Prefixes;

namespace PathVeer.Core.Domains;

/// <summary>
/// Static safety context (configuration-driven). Used by automated
/// tests; production wiring uses
/// <see cref="RuntimeDomainRoutingSafetyContext"/>, which reads the live
/// effective country prefix dataset and the current on-link subnets.
/// </summary>
public sealed class StaticDomainRoutingSafetyContext(
    IReadOnlyList<System.Net.IPNetwork> countryPrefixes,
    IReadOnlyList<System.Net.IPNetwork> protectedSubnets)
    : IDomainRoutingSafetyContext
{
    private readonly IReadOnlyList<System.Net.IPNetwork> _countryPrefixes =
        countryPrefixes;

    private readonly IReadOnlyList<System.Net.IPNetwork> _protectedSubnets =
        protectedSubnets;

    public IReadOnlyList<System.Net.IPNetwork> GetEffectiveCountryPrefixes() =>
        _countryPrefixes;

    public IReadOnlyList<System.Net.IPNetwork> GetProtectedLocalSubnets() =>
        _protectedSubnets;
}

/// <summary>
/// Live production safety context for the domain-intelligence
/// classification pipeline:
///
/// - <b>Effective country prefixes</b>: parsed from the same
///   <see cref="CountryPrefixStore"/> dataset the runtime observation
///   merge uses (per-country directory, legacy IR migration applied).
///   Cached and re-parsed only when the prefix file changes on disk —
///   classification stays on an in-memory snapshot. An unavailable or
///   empty dataset yields NO domestic trust (the pipeline then treats
///   answers conservatively as foreign — no auto routes).
///
/// - <b>Protected local subnets</b>: the on-link IPv4 subnets of every
///   Up network interface (LAN adapters, WireGuard tunnels, virtual
///   adapters). Answers inside these subnets are rejected BEFORE any
///   route decision, so PathVeer never installs a /32 into a directly
///   attached LAN/VPN/corporate subnet. Cached briefly (30 s) because
///   interface enumeration is not free.
///
/// Refreshes are synchronous but bounded (local file reads / interface
/// enumeration only — no network I/O on the DNS request path).
/// </summary>
public sealed class RuntimeDomainRoutingSafetyContext(
    CountryPrefixStore prefixStore,
    Func<DirectCountryCode> countryResolver,
    ILogger<RuntimeDomainRoutingSafetyContext>? logger = null)
    : IDomainRoutingSafetyContext
{
    private const int CountryMetadataCheckSeconds = 10;
    private const int CountryMaxStalenessSeconds = 300;
    private const int SubnetRefreshSeconds = 30;

    private readonly CountryPrefixStore _prefixStore = prefixStore;
    private readonly Func<DirectCountryCode> _countryResolver = countryResolver;
    private readonly ILogger<RuntimeDomainRoutingSafetyContext>? _logger = logger;
    private readonly object _lock = new();

    private IReadOnlyList<IPNetwork> _countryPrefixes = [];
    private IReadOnlyList<IPNetwork> _protectedSubnets = [];
    private DateTimeOffset _countryCheckedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _countryLoadedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _subnetsLoadedAt = DateTimeOffset.MinValue;
    private DateTimeOffset? _prefixFileModified;

    public IReadOnlyList<IPNetwork> GetEffectiveCountryPrefixes()
    {
        EnsureCountryPrefixes();
        return _countryPrefixes;
    }

    public IReadOnlyList<IPNetwork> GetProtectedLocalSubnets()
    {
        lock (_lock)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;

            if (_protectedSubnets.Count == 0
                || now - _subnetsLoadedAt
                    > TimeSpan.FromSeconds(SubnetRefreshSeconds))
            {
                IReadOnlyList<IPNetwork> enumerated = EnumerateProtectedSubnets();

                if (enumerated.Count > 0)
                {
                    _protectedSubnets = enumerated;
                    _subnetsLoadedAt = now;
                }
                else if (_protectedSubnets.Count == 0)
                {
                    // Keep the empty snapshot (no Up IPv4 interfaces —
                    // nothing to protect yet); retry on the next call.
                    _subnetsLoadedAt = now;
                }
            }

            return _protectedSubnets;
        }
    }

    private void EnsureCountryPrefixes()
    {
        lock (_lock)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            TimeSpan sinceCheck = now - _countryCheckedAt;

            bool staleBeyondCap = now - _countryLoadedAt
                > TimeSpan.FromSeconds(CountryMaxStalenessSeconds);

            if (_countryLoadedAt != DateTimeOffset.MinValue
                && !staleBeyondCap
                && sinceCheck < TimeSpan.FromSeconds(CountryMetadataCheckSeconds))
            {
                return; // Inside the metadata re-check window.
            }

            _countryCheckedAt = now;

            try
            {
                DirectCountryCode country = _countryResolver();
                DateTimeOffset? modified = _prefixStore.GetPrefixLastModified(country);

                bool unchanged = modified is not null
                    && _prefixFileModified is not null
                    && modified == _prefixFileModified
                    && _countryPrefixes.Count > 0;

                if (unchanged)
                {
                    _countryLoadedAt = now;
                    return;
                }

                IReadOnlyList<string> prefixes = _prefixStore
                    .LoadPrefixesAsync(country)
                    .GetAwaiter()
                    .GetResult();

                List<IPNetwork> parsed = [];

                foreach (string prefix in prefixes)
                {
                    if (IPNetwork.TryParse(prefix, out IPNetwork network)
                        && network.PrefixLength > 0)
                    {
                        parsed.Add(network);
                    }
                }

                _countryPrefixes = parsed;
                _prefixFileModified = modified;
                _countryLoadedAt = now;

                _logger?.LogDebug(
                    "Domain-intelligence safety context loaded {Count} " +
                    "effective country prefixes for {Country}.",
                    parsed.Count,
                    country.Code);
            }
            catch (Exception exception)
            {
                // Keep the last known snapshot (if any); an empty
                // snapshot yields conservative (foreign) classification.
                _logger?.LogWarning(
                    exception,
                    "Domain-intelligence safety context could not refresh " +
                    "the country prefix dataset.");
            }
        }
    }

    private static IReadOnlyList<IPNetwork> EnumerateProtectedSubnets()
    {
        List<IPNetwork> subnets = [];

        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            foreach (UnicastIPAddressInformation unicast in nic
                .GetIPProperties()
                .UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork
                    || unicast.IPv4Mask is null)
                {
                    continue;
                }

                byte[] addressBytes = unicast.Address.GetAddressBytes();
                byte[] maskBytes = unicast.IPv4Mask.GetAddressBytes();

                if (addressBytes.Length != 4 || maskBytes.Length != 4)
                {
                    continue;
                }

                int prefixLength = maskBytes.Sum(b =>
                    System.Numerics.BitOperations.PopCount(b));

                // A zero mask cannot define an on-link subnet (some
                // tunnel adapters report 0.0.0.0); skipping it avoids a
                // /0 network that would reject every private answer.
                if (prefixLength == 0)
                {
                    continue;
                }

                byte[] networkBytes = new byte[4];

                for (int i = 0; i < 4; i++)
                {
                    networkBytes[i] = (byte)(addressBytes[i] & maskBytes[i]);
                }

                subnets.Add(new IPNetwork(new IPAddress(networkBytes), prefixLength));
            }
        }

        return subnets;
    }
}

/// <summary>Empty override source: no operator-managed families.</summary>
public sealed class EmptyManualDomainOverrideSource : IManualDomainOverrideSource
{
    public IReadOnlyCollection<string> GetManuallyManagedDomains() => [];
}
