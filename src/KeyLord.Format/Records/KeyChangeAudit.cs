// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// The changed-key check a device makes when it takes a newer version of a record: either a descendant of its own version or the
/// winner of a conflict. Key-bearing parts are compared by fingerprint, so a comment-only edit of a public-key line or a
/// re-encoded certificate marks nothing; a byte difference in the <c>key_text</c> field also marks a changed key. For a
/// descendant, the key-change log is also checked: the entries appended since the device's own version must lead from each of
/// its fingerprints to the newer one, and none of the entries it had may be missing other than the oldest, dropped at the cap of
/// 64. The check is a pure function; nothing it computes is stored.
/// </summary>
public static class KeyChangeAudit
{
    /// <summary>Compares the device's own version of a record with a newer one.</summary>
    /// <param name="held">The version the device holds.</param>
    /// <param name="newer">The newer version the device takes.</param>
    /// <param name="catalog">The card catalog: its registry gives the group format of each field, its cards the value counts.</param>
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
        var checks = new List<(string FieldId, string PartId, byte[]? From, byte[]? To)>();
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

            var checkable = heldValues.Length <= MaxCount(catalog, held, fieldId) && newerValues.Length <= MaxCount(catalog, newer, fieldId);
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

                    if (checkable)
                    {
                        checks.Add((fieldId, part.PartId, before, after));
                    }
                }
            }
        }

        var alert = newerDescendsFromHeld && !LogIsContinuous(held.KeyChanges, newer.KeyChanges, checks);
        return new KeyChangeVerdict(changedParts.Count > 0, alert, changedParts);
    }

    /// <summary>
    /// Checks the key-change log of a descendant: <paramref name="held"/>'s entries must still be there (other than the oldest,
    /// dropped because <paramref name="newer"/> holds 64), and the entries appended after them must hold a path for every check.
    /// When the cap removed all of <paramref name="held"/>'s entries, continuity cannot be judged and the log passes.
    /// </summary>
    private static bool LogIsContinuous(
        IReadOnlyList<KeyChange> held,
        IReadOnlyList<KeyChange> newer,
        List<(string FieldId, string PartId, byte[]? From, byte[]? To)> checks)
    {
        if (KeptHeldEntries(held, newer) is not { } kept)
        {
            return false;
        }

        if (held.Count > 0 && kept == 0)
        {
            return true;
        }

        var remaining = newer.Skip(kept).ToArray();
        var consumed = new bool[remaining.Length];
        foreach (var (fieldId, partId, from, to) in checks)
        {
            if (!FollowPath(remaining, consumed, fieldId, partId, from, to))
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
    /// Follows the fixed path procedure for one key-bearing part of one value pair: from <paramref name="from"/>, repeatedly
    /// consume the latest-appended remaining entry for the field and part, after the last one consumed, whose old fingerprint
    /// equals the current one and from which <paramref name="to"/> is still reachable through later remaining entries.
    /// </summary>
    private static bool FollowPath(KeyChange[] remaining, bool[] consumed, string fieldId, string partId, byte[]? from, byte[]? to)
    {
        var current = from;
        var position = -1;
        while (!SameFingerprint(current, to))
        {
            var reachable = Reachability(remaining, consumed, fieldId, partId, to);
            var next = -1;
            for (var j = remaining.Length - 1; j > position; j--)
            {
                if (reachable[j] && SameFingerprint(Old(remaining[j]), current))
                {
                    next = j;
                    break;
                }
            }

            if (next < 0)
            {
                return false;
            }

            consumed[next] = true;
            current = New(remaining[next]);
            position = next;
        }

        return true;
    }

    /// <summary>
    /// For each remaining entry for the field and part, tells whether the target is reachable from it: its new fingerprint is the
    /// target, or a later remaining entry starts at its new fingerprint and reaches the target. Consumed entries and entries for
    /// other parts are never reachable.
    /// </summary>
    private static bool[] Reachability(KeyChange[] remaining, bool[] consumed, string fieldId, string partId, byte[]? target)
    {
        var reachable = new bool[remaining.Length];
        for (var j = remaining.Length - 1; j >= 0; j--)
        {
            if (consumed[j] || !IsFor(remaining[j], fieldId, partId))
            {
                continue;
            }

            var end = New(remaining[j]);
            if (SameFingerprint(end, target))
            {
                reachable[j] = true;
                continue;
            }

            for (var k = j + 1; k < remaining.Length; k++)
            {
                if (reachable[k] && SameFingerprint(Old(remaining[k]), end))
                {
                    reachable[j] = true;
                    break;
                }
            }
        }

        return reachable;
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

    /// <summary>
    /// The largest number of values of a field that the check follows: the card's maximum for a repeatable field, 1 for a field
    /// the card does not mark repeatable or does not define.
    /// </summary>
    private static int MaxCount(CardCatalog catalog, RecordBody record, string fieldId)
    {
        var definition = catalog.FindCard(record.CardType)?.Fields.FirstOrDefault(f => string.Equals(f.Id, fieldId, StringComparison.Ordinal));
        return definition is { Repeatable: true } ? definition.EffectiveMaxCount : 1;
    }

    private static FieldValue[] ValuesOf(RecordBody body, string fieldId) =>
        body.Fields.Where(f => string.Equals(f.FieldId, fieldId, StringComparison.Ordinal)).Select(static f => f.Value).ToArray();

    private static bool IsFor(KeyChange entry, string fieldId, string partId) =>
        string.Equals(entry.FieldId, fieldId, StringComparison.Ordinal) && string.Equals(entry.PartId, partId, StringComparison.Ordinal);

    private static byte[]? Old(KeyChange entry) => entry.OldFingerprint?.ToArray();

    private static byte[]? New(KeyChange entry) => entry.NewFingerprint?.ToArray();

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
}

/// <summary>The outcome of the changed-key check for one newer version of a record.</summary>
/// <param name="ChangedKey">
/// Whether the record is to be marked as having a changed key: a key-bearing part's fingerprint differs within a value pair, a
/// value with key-bearing parts was added or removed, or the <c>key_text</c> values differ.
/// </param>
/// <param name="Alert">
/// Whether an integrity alert is due: only for a descendant, when the key-change log does not lead to the newer fingerprints or
/// lacks entries of the held version that the cap did not drop.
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
