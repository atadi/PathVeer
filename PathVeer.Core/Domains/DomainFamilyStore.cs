using System.Net;
using System.Text.Json.Serialization;
using PathVeer.Core.Persistence;

namespace PathVeer.Core.Domains;

/// <summary>Persisted domain-family collection (bounded).</summary>
public sealed record DomainFamilyCollection
{
    public int SchemaVersion { get; init; } = 1;
    public IReadOnlyList<DomainFamily> Families { get; init; } = [];
}

/// <summary>
/// Bounded in-memory ownership for learned domain families.
///
/// NOTE (Phase 3E.3A honesty correction): the store is INTENTIONALLY
/// memory-only — nothing is written to disk. Learned families and
/// addresses are re-learned from DNS traffic after a Service restart;
/// the persisted recovery metadata lives in
/// <see cref="DomainIntelligenceStateStore"/> (activation marker +
/// coordinator-owned route identities only). This keeps restarts and
/// feature-disable cycles naturally clean (no stale learned state) and
/// matches the "clean baseline" requirement for controlled validation.
///
/// Route-ownership semantics: an address may be claimed by multiple
/// families (shared CDN); a family losing its claim only removes the
/// route when it was the LAST claimant.
/// </summary>
public sealed class DomainFamilyStore
{
    private readonly object _lock = new();
    private readonly DomainIntelligenceOptions _options;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<string, DomainFamily> _families =
        new(StringComparer.OrdinalIgnoreCase);

    public DomainFamilyStore(
        DomainIntelligenceOptions options,
        Func<DateTimeOffset>? clock = null)
    {
        _options = options;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public DomainIntelligenceOptions Options => _options;

    public IReadOnlyDictionary<string, DomainFamily> Snapshot()
    {
        lock (_lock)
        {
            return _families.ToDictionary(
                p => p.Key,
                p => p.Value,
                StringComparer.OrdinalIgnoreCase);
        }
    }

    public DomainFamily? Get(string family)
    {
        lock (_lock)
        {
            return _families.TryGetValue(family, out DomainFamily? value)
                ? value
                : null;
        }
    }

    /// <summary>
    /// Upserts a family from a classification step. Enforces the family
    /// cap (oldest-eviction) and address cap per family.
    /// </summary>
    public DomainFamily Upsert(
        string family,
        DomainFamilyVerdict verdict,
        IPAddress address,
        uint dnsTtlSeconds)
    {
        lock (_lock)
        {
            DateTimeOffset now = _clock();

            _families.TryGetValue(family, out DomainFamily? existing);
            existing ??= new DomainFamily
            {
                Family = family,
                Verdict = DomainFamilyVerdict.Unknown,
                LearnedAtUtc = now,
                LastUsedAtUtc = now
            };

            DomainFamilyVerdict nextVerdict = existing.Verdict;

            if (verdict == DomainFamilyVerdict.DomesticPublic
                && existing.Verdict != DomainFamilyVerdict.Invalidated)
            {
                nextVerdict = DomainFamilyVerdict.DomesticPublic;
            }
            else if (verdict == DomainFamilyVerdict.IntranetCandidate
                && existing.Verdict == DomainFamilyVerdict.Unknown)
            {
                nextVerdict = DomainFamilyVerdict.IntranetCandidate;
            }

            List<DomainFamilyAddress> addresses =
                [.. existing.Addresses];

            DomainFamilyAddress? addressState = addresses.FirstOrDefault(a =>
                string.Equals(
                    a.Address,
                    address.ToString(),
                    StringComparison.Ordinal));

            if (addressState is null)
            {
                // Global address cap: evict the least-recently-resolved
                // address across families when full.
                int totalAddresses = _families.Values
                    .Sum(f => f.Addresses.Count);

                if (totalAddresses >= _options.MaxTotalAddresses)
                {
                    EvictOldestAddress();
                }

                if (addresses.Count >= _options.MaxAddressesPerFamily)
                {
                    addresses.RemoveAt(addresses.Count - 1);
                }

                addresses.Add(new DomainFamilyAddress
                {
                    Address = address.ToString(),
                    FirstSeenUtc = now,
                    LastResolvedUtc = now,
                    LastDnsTtlSeconds = dnsTtlSeconds
                });
            }
            else
            {
                addressState = addressState with
                {
                    LastResolvedUtc = now,
                    LastDnsTtlSeconds = dnsTtlSeconds
                };
            }

            DomainFamily updated = existing with
            {
                Verdict = nextVerdict,
                DomesticObservations = existing.DomesticObservations
                    + (verdict == DomainFamilyVerdict.DomesticPublic ? 1 : 0),
                LastUsedAtUtc = now,
                Addresses = addresses
            };

            EnforceFamilyCap(updated);
            _families[family] = updated;

            return updated;
        }
    }

    /// <summary>
    /// Records consecutive foreign answers for rebinding defense.
    /// Reaches Invalidated at the configured threshold.
    /// </summary>
    public DomainFamily? RecordForeignAnswer(
        string family,
        int invalidationThreshold)
    {
        lock (_lock)
        {
            if (!_families.TryGetValue(family, out DomainFamily? existing))
            {
                return null;
            }

            int consecutive = existing.ConsecutiveForeignAnswers + 1;

            DomainFamily updated = existing with
            {
                ConsecutiveForeignAnswers = consecutive
            };

            if (consecutive >= invalidationThreshold
                && existing.Verdict != DomainFamilyVerdict.Invalidated)
            {
                updated = updated with
                {
                    Verdict = DomainFamilyVerdict.Invalidated,
                    InvalidatedReason =
                        $"{consecutive} consecutive foreign/rebinding answers"
                };
            }

            _families[family] = updated;
            return updated;
        }
    }

    /// <summary>Explicit manual/forget action: permanent suppression.</summary>
    public void Remove(string family)
    {
        lock (_lock)
        {
            _families.Remove(family);
        }
    }

    /// <summary>
    /// Expires families past their lifetime and stale addresses past
    /// their effective lifetime (DNS TTL bounded by the maximum address
    /// lifetime). Returns the addresses whose ownership expired.
    /// </summary>
    public IReadOnlyList<(string Family, IPAddress Address)> Expire()
    {
        lock (_lock)
        {
            DateTimeOffset now = _clock();
            List<(string, IPAddress)> expired = [];

            foreach (string family in _families.Keys.ToList())
            {
                DomainFamily value = _families[family];

                if (now - value.LastUsedAtUtc > _options.FamilyLifetime)
                {
                    foreach (DomainFamilyAddress address in value.Addresses)
                    {
                        if (IPAddress.TryParse(address.Address, out IPAddress? parsed))
                        {
                            expired.Add((family, parsed));
                        }
                    }

                    _families.Remove(family);
                    continue;
                }

                List<DomainFamilyAddress> kept = [];

                foreach (DomainFamilyAddress address in value.Addresses)
                {
                    TimeSpan lifetime = TimeSpan.FromSeconds(
                        Math.Max(
                            address.LastDnsTtlSeconds,
                            1));

                    if (lifetime > _options.MaxAddressLifetime)
                    {
                        lifetime = _options.MaxAddressLifetime;
                    }

                    if (now - address.LastResolvedUtc > lifetime)
                    {
                        if (IPAddress.TryParse(address.Address, out IPAddress? parsed))
                        {
                            expired.Add((family, parsed));
                        }
                        continue;
                    }

                    kept.Add(address);
                }

                if (kept.Count != value.Addresses.Count)
                {
                    _families[family] = value with { Addresses = kept };
                }
            }

            return expired;
        }
    }

    /// <summary>
    /// Non-mutating snapshot of the addresses that WOULD expire right
    /// now (same lifetime evaluation as <see cref="Expire"/>). Used by
    /// the route policy source so the desired-state merge never
    /// advertises an expired address in the window before the bounded
    /// sweep removes it — reconciliation therefore cannot re-install an
    /// address the coordinator is about to delete.
    /// </summary>
    public IReadOnlyList<IPAddress> PeekExpiredAddresses()
    {
        lock (_lock)
        {
            DateTimeOffset now = _clock();
            List<IPAddress> expired = [];

            foreach (DomainFamily value in _families.Values)
            {
                bool familyExpired = now - value.LastUsedAtUtc
                    > _options.FamilyLifetime;

                foreach (DomainFamilyAddress address in value.Addresses)
                {
                    if (familyExpired)
                    {
                        if (IPAddress.TryParse(address.Address, out IPAddress? familyParsed))
                        {
                            expired.Add(familyParsed);
                        }

                        continue;
                    }

                    TimeSpan lifetime = TimeSpan.FromSeconds(
                        Math.Max(
                            address.LastDnsTtlSeconds,
                            1));

                    if (lifetime > _options.MaxAddressLifetime)
                    {
                        lifetime = _options.MaxAddressLifetime;
                    }

                    if (now - address.LastResolvedUtc > lifetime
                        && IPAddress.TryParse(address.Address, out IPAddress? parsed))
                    {
                        expired.Add(parsed);
                    }
                }
            }

            return expired;
        }
    }

    private void EnforceFamilyCap(DomainFamily incoming)
    {
        while (_families.Count >= _options.MaxFamilies)
        {
            string? oldest = _families
                .Where(p => !string.Equals(
                    p.Key,
                    incoming.Family,
                    StringComparison.OrdinalIgnoreCase))
                .OrderBy(p => p.Value.LastUsedAtUtc)
                .Select(p => p.Key)
                .FirstOrDefault();

            if (oldest is null)
            {
                break;
            }

            _families.Remove(oldest);
        }
    }

    private void EvictOldestAddress()
    {
        DomainFamilyAddress? oldest = null;
        string? oldestFamily = null;

        foreach (DomainFamily family in _families.Values)
        {
            foreach (DomainFamilyAddress address in family.Addresses)
            {
                if (oldest is null
                    || address.LastResolvedUtc < oldest.LastResolvedUtc)
                {
                    oldest = address;
                    oldestFamily = family.Family;
                }
            }
        }

        if (oldest is null || oldestFamily is null)
        {
            return;
        }

        DomainFamily family2 = _families[oldestFamily];
        _families[oldestFamily] = family2 with
        {
            Addresses = family2.Addresses
                .Where(a => a.Address != oldest.Address)
                .ToList()
        };
    }
}
