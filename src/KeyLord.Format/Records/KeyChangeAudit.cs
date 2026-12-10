// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// The changed-key check a device makes when it takes a newer version of a record: either a descendant of its own version or the
/// winner of a conflict. Key-bearing parts are compared by fingerprint, value pair by value pair as the writer pairs them, so a
/// comment-only edit of a public-key line or a re-encoded certificate marks nothing; a byte difference in the <c>key_text</c>
/// field also marks a changed key. For a descendant, the key-change log is also checked, per field and key-bearing part, as a
/// multiset replay with no pairing: the entries appended since the device's own version, replayed in appended order over the
/// multiset of the held version's fingerprints, must each apply and must end at the newer version's multiset; and none of the
/// entries the device had may be missing other than the oldest, dropped at the cap of 64. When none of them remains in a newer
/// list at the cap (also when the device's list is empty), continuity can't be judged and the record is only marked. The check
/// is a pure function that runs in time linear in the entries; nothing it computes is stored.
/// </summary>
public static class KeyChangeAudit
{
    /// <summary>Compares the device's own version of a record with a newer one.</summary>
    /// <param name="held">The version the device holds.</param>
    /// <param name="newer">The newer version the device takes.</param>
    /// <param name="catalog">The card catalog: its registry gives the group format of each field.</param>
    /// <param name="newerDescendsFromHeld">
    /// <see langword="true"/> when <paramref name="newer"/> descends from <paramref name="held"/>; <see langword="false"/> when it
    /// is the winner of a conflict, whose losing side's entries live in the conflict copy, so that no alert is raised.
    /// </param>
    /// <returns>The verdict.</returns>
    public static KeyChangeVerdict Compare(RecordBody held, RecordBody newer, CardCatalog catalog, bool newerDescendsFromHeld)
    {
        ArgumentNullException.ThrowIfNull(held);
        ArgumentNullException.ThrowIfNull(newer);
        ArgumentNullException.ThrowIfNull(catalog);
        var changedParts = new List<ChangedKeyPart>();
        var checks = new List<ReplayCheck>();
        foreach (var fieldId in held.Fields.Concat(newer.Fields).Select(static f => f.FieldId).Distinct(StringComparer.Ordinal))
        {
            var heldValues = ValuesOf(held, fieldId);
            var newerValues = ValuesOf(newer, fieldId);
            if (string.Equals(fieldId, HistoryTrimmer.KeyTextFieldId, StringComparison.Ordinal))
            {
                CompareKeyText(heldValues, newerValues, changedParts);
                continue;
            }

            catalog.Registry.TryGetValue(fieldId, out var entry);
            if (entry is not { Storage: StorageKind.Group, GroupFormat: { } format })
            {
                continue;
            }

            foreach (var part in KeyFingerprint.KeyBearingParts(format))
            {
                checks.Add(new ReplayCheck(fieldId, part.PartId, Fingerprints(format, part, heldValues), Fingerprints(format, part, newerValues)));
            }

            foreach (var (heldIndex, newerIndex) in KeyValueMatcher.Pair(format, heldValues, newerValues))
            {
                var heldValue = heldIndex is { } h ? heldValues[h] : null;
                var newerValue = newerIndex is { } n ? newerValues[n] : null;
                foreach (var part in KeyFingerprint.KeyBearingParts(format))
                {
                    var before = heldValue is null ? null : KeyFingerprint.Of(format, part, heldValue);
                    var after = newerValue is null ? null : KeyFingerprint.Of(format, part, newerValue);
                    if (!SameFingerprint(before, after))
                    {
                        changedParts.Add(new ChangedKeyPart(fieldId, newerIndex ?? heldIndex!.Value, part.PartId));
                    }
                }
            }
        }

        var alert = newerDescendsFromHeld && !LogIsContinuous(held, newer, catalog, checks);
        return new KeyChangeVerdict(changedParts.Count > 0, alert, changedParts);
    }

    /// <summary>
    /// Checks the key-change log of a descendant: <paramref name="held"/>'s entries must still be there (other than the oldest,
    /// dropped because <paramref name="newer"/> holds 64), and the entries appended after them must replay every check. The
    /// checks are every key-bearing part of every group field either version holds, plus every (field, part) pair an appended
    /// entry names, even for a field neither version holds; an entry naming a part that is not key-bearing in its field's group
    /// format, or a field without a group format, cannot be applied. When <paramref name="newer"/> holds 64 entries and none of
    /// <paramref name="held"/>'s entries remains (also when <paramref name="held"/> has none), continuity cannot be judged and
    /// the log passes.
    /// </summary>
    private static bool LogIsContinuous(RecordBody held, RecordBody newer, CardCatalog catalog, List<ReplayCheck> checks)
    {
        if (KeptHeldEntries(held.KeyChanges, newer.KeyChanges) is not { } kept)
        {
            return false;
        }

        // None of the device's own entries remains in a newer list at the cap (including a device whose list is empty): the
        // cap may have dropped appended entries too, so continuity can't be judged and the record is only marked. When some of
        // the device's entries remain, only entries it already had were dropped and the replay is complete.
        if (kept == 0 && newer.KeyChanges.Count >= FormatLimits.MaxKeyChanges)
        {
            return true;
        }

        var remaining = newer.KeyChanges.Skip(kept).ToArray();
        var checkedPairs = checks.Select(static c => (c.FieldId, c.PartId)).ToHashSet();
        foreach (var entry in remaining)
        {
            if (checkedPairs.Contains((entry.FieldId, entry.PartId)))
            {
                continue;
            }

            catalog.Registry.TryGetValue(entry.FieldId, out var registryEntry);
            if (registryEntry is not { Storage: StorageKind.Group, GroupFormat: { } format }
                || KeyFingerprint.KeyBearingParts(format).FirstOrDefault(p => string.Equals(p.PartId, entry.PartId, StringComparison.Ordinal)) is not { } part)
            {
                return false;
            }

            checks.Add(new ReplayCheck(
                entry.FieldId,
                entry.PartId,
                Fingerprints(format, part, ValuesOf(held, entry.FieldId)),
                Fingerprints(format, part, ValuesOf(newer, entry.FieldId))));
            checkedPairs.Add((entry.FieldId, entry.PartId));
        }

        var entriesByPair = remaining
            .GroupBy(static e => (e.FieldId, e.PartId))
            .ToDictionary(static g => g.Key, static g => g.ToArray());
        foreach (var check in checks)
        {
            var entries = entriesByPair.GetValueOrDefault((check.FieldId, check.PartId), []);
            if (!Replay(entries, check.Held, check.Newer))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Returns how many of <paramref name="held"/>'s entries begin <paramref name="newer"/>: all of them, or, when
    /// <paramref name="newer"/> holds 64 entries, the newest ones after the fewest oldest were dropped (possibly none left).
    /// Returns null when entries are missing otherwise.
    /// </summary>
    private static int? KeptHeldEntries(IReadOnlyList<KeyChange> held, IReadOnlyList<KeyChange> newer)
    {
        var atCap = newer.Count >= FormatLimits.MaxKeyChanges;
        for (var dropped = 0; dropped <= held.Count; dropped++)
        {
            if (dropped > 0 && !atCap)
            {
                return null;
            }

            var kept = held.Count - dropped;
            if (kept > newer.Count)
            {
                continue;
            }

            var match = true;
            for (var i = 0; i < kept && match; i++)
            {
                match = SameEntry(held[dropped + i], newer[i]);
            }

            if (match)
            {
                return kept;
            }
        }

        return null;
    }

    /// <summary>
    /// Replays the entries for one field and part, in appended order and each exactly once, over the multiset of the held
    /// fingerprints: an entry without an old fingerprint adds its new one; any other entry removes one occurrence of its old
    /// fingerprint, which must be present, and adds its new one unless it has none. The replay holds when every entry applies and
    /// the result equals the multiset of the newer fingerprints.
    /// </summary>
    private static bool Replay(KeyChange[] entries, List<byte[]> held, List<byte[]> newer)
    {
        var multiset = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var fingerprint in held)
        {
            Add(multiset, Convert.ToHexString(fingerprint), 1);
        }

        foreach (var entry in entries)
        {
            if (entry.OldFingerprint is { } old)
            {
                var key = Convert.ToHexString(old.Span);
                if (!multiset.TryGetValue(key, out var count) || count == 0)
                {
                    return false;
                }

                Add(multiset, key, -1);
            }

            if (entry.NewFingerprint is { } added)
            {
                Add(multiset, Convert.ToHexString(added.Span), 1);
            }
        }

        foreach (var fingerprint in newer)
        {
            var key = Convert.ToHexString(fingerprint);
            if (!multiset.TryGetValue(key, out var count) || count == 0)
            {
                return false;
            }

            Add(multiset, key, -1);
        }

        return multiset.Values.All(static c => c == 0);
    }

    private static void Add(Dictionary<string, int> multiset, string key, int delta) =>
        multiset[key] = multiset.GetValueOrDefault(key) + delta;

    /// <summary>The fingerprints of a key-bearing part over all values of a field that hold it, as a list (a multiset).</summary>
    private static List<byte[]> Fingerprints(FieldFormat format, GroupPartDefinition part, FieldValue[] values)
    {
        var result = new List<byte[]>(values.Length);
        foreach (var value in values)
        {
            if (KeyFingerprint.Of(format, part, value) is { } fingerprint)
            {
                result.Add(fingerprint);
            }
        }

        return result;
    }

    /// <summary>Marks every position at which the ordered <c>key_text</c> value lists differ byte for byte.</summary>
    private static void CompareKeyText(FieldValue[] held, FieldValue[] newer, List<ChangedKeyPart> changedParts)
    {
        for (var i = 0; i < Math.Max(held.Length, newer.Length); i++)
        {
            if (i >= held.Length || i >= newer.Length || !FieldValueComparer.Equal(held[i], newer[i]))
            {
                changedParts.Add(new ChangedKeyPart(HistoryTrimmer.KeyTextFieldId, i, string.Empty));
            }
        }
    }

    private static FieldValue[] ValuesOf(RecordBody body, string fieldId) =>
        body.Fields.Where(f => string.Equals(f.FieldId, fieldId, StringComparison.Ordinal)).Select(static f => f.Value).ToArray();

    private static bool SameFingerprint(ReadOnlyMemory<byte>? a, ReadOnlyMemory<byte>? b) =>
        a is null ? b is null : b is not null && a.Value.Span.SequenceEqual(b.Value.Span);

    private static bool SameFingerprint(byte[]? a, byte[]? b) =>
        a is null ? b is null : b is not null && a.AsSpan().SequenceEqual(b);

    private static bool SameEntry(KeyChange a, KeyChange b) =>
        a.ChangedAt == b.ChangedAt
        && string.Equals(a.FieldId, b.FieldId, StringComparison.Ordinal)
        && string.Equals(a.PartId, b.PartId, StringComparison.Ordinal)
        && SameFingerprint(a.OldFingerprint, b.OldFingerprint)
        && SameFingerprint(a.NewFingerprint, b.NewFingerprint)
        && FieldValueComparer.ElementsEqual(a.UnknownElements, b.UnknownElements);

    /// <summary>One replay: a field and key-bearing part, with the fingerprint multisets of the held and the newer version.</summary>
    private sealed record ReplayCheck(string FieldId, string PartId, List<byte[]> Held, List<byte[]> Newer);
}

/// <summary>The outcome of the changed-key check for one newer version of a record.</summary>
/// <param name="ChangedKey">
/// Whether the record is to be marked as having a changed key: a key-bearing part's fingerprint differs within a value pair, a
/// value with key-bearing parts was added or removed, or the <c>key_text</c> values differ.
/// </param>
/// <param name="Alert">
/// Whether an integrity alert is due: only for a descendant, when the appended key-change entries do not replay to the newer
/// fingerprints, or when the log lacks entries of the held version that the cap did not drop.
/// </param>
/// <param name="ChangedParts">The changed parts, in field order, then value pair order, then part order.</param>
public sealed record KeyChangeVerdict(bool ChangedKey, bool Alert, IReadOnlyList<ChangedKeyPart> ChangedParts);

/// <summary>One changed key part.</summary>
/// <param name="FieldId">The field identifier.</param>
/// <param name="ValueIndex">
/// The position of the value among the field's values in the newer version, or in the held version when the value was removed.
/// For <c>key_text</c>, the position at which the ordered value lists differ.
/// </param>
/// <param name="PartId">The key-bearing part; empty for <c>key_text</c>, which is not a group.</param>
public sealed record ChangedKeyPart(string FieldId, int ValueIndex, string PartId);
