// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// Writes the change log of a record edit by comparing the stored version with the edited one: the history of fields whose
/// registry entry keeps it, and the key changes of every group field with key-bearing parts. Neither is ever copied from the
/// edit's input, except that the edited history list is the base the new items are appended to, because the user may purge it.
/// </summary>
internal static class RecordChangeLog
{
    /// <summary>Builds the edited record with its history and key-change log brought up to date.</summary>
    /// <param name="stored">The stored version.</param>
    /// <param name="edited">The edited version, as the caller supplied it.</param>
    /// <param name="catalog">The card catalog whose registry decides history and group formats.</param>
    /// <param name="now">The time of the edit.</param>
    /// <returns>
    /// The edited version, with the edited history plus at most one new <see cref="HistoryItem"/> per 32 changed fields (oldest
    /// items dropped above 1,000), and the stored key-change log plus the new entries (oldest dropped above 64); the key-change
    /// container's unknown elements come from the stored version.
    /// </returns>
    public static RecordBody Apply(RecordBody stored, RecordBody edited, CardCatalog catalog, VaultTimestamp now)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(edited);
        ArgumentNullException.ThrowIfNull(catalog);
        var historyFields = new List<RecordField>();
        var keyChanges = new List<KeyChange>();
        foreach (var fieldId in FieldOrder(stored, edited))
        {
            var oldFields = FieldsOf(stored, fieldId);
            var oldValues = oldFields.Select(static f => f.Value).ToArray();
            var newValues = FieldsOf(edited, fieldId).Select(static f => f.Value).ToArray();
            catalog.Registry.TryGetValue(fieldId, out var entry);
            var keepsHistory = entry?.History == true;
            if (GroupFormatOf(entry) is not { } format)
            {
                if (keepsHistory && !FieldValueComparer.ListsEqual(oldValues, newValues))
                {
                    historyFields.AddRange(oldFields);
                }

                continue;
            }

            var changed = new bool[oldValues.Length];
            foreach (var (oldIndex, newIndex) in KeyValueMatcher.Pair(format, oldValues, newValues))
            {
                var oldValue = oldIndex is { } o ? oldValues[o] : null;
                var newValue = newIndex is { } n ? newValues[n] : null;
                foreach (var part in KeyFingerprint.KeyBearingParts(format))
                {
                    var before = oldValue is null ? null : KeyFingerprint.Of(format, part, oldValue);
                    var after = newValue is null ? null : KeyFingerprint.Of(format, part, newValue);
                    if ((before is null && after is null) || (before is not null && after is not null && before.AsSpan().SequenceEqual(after)))
                    {
                        continue;
                    }

                    keyChanges.Add(new KeyChange(
                        now,
                        fieldId,
                        part.PartId,
                        before is null ? (ReadOnlyMemory<byte>?)null : before,
                        after is null ? (ReadOnlyMemory<byte>?)null : after));
                }

                // A removed value counts as changed; an added one has no previous value.
                if (oldIndex is { } index && (newValue is null || HistoryPartChanged(format, oldValues[index], newValue)))
                {
                    changed[index] = true;
                }
            }

            if (keepsHistory)
            {
                for (var i = 0; i < oldFields.Length; i++)
                {
                    if (changed[i])
                    {
                        historyFields.Add(oldFields[i]);
                    }
                }
            }
        }

        return edited with
        {
            History = AppendHistory(edited.History, historyFields, now),
            KeyChanges = AppendKeyChanges(stored.KeyChanges, keyChanges),
            KeyChangesUnknownElements = stored.KeyChangesUnknownElements,
        };
    }

    /// <summary>
    /// Tells whether an edit holds a key-bearing part that is new, or whose value changed, and does not decode. Parts that are
    /// unchanged from the stored version are never checked, so values another application wrote stay acceptable.
    /// </summary>
    /// <param name="stored">The stored version; null for a new record.</param>
    /// <param name="edited">The edited version.</param>
    /// <param name="catalog">The card catalog whose registry gives the group formats.</param>
    /// <returns><see langword="true"/> when the edit must be refused.</returns>
    public static bool HasUndecodableKeyValue(RecordBody? stored, RecordBody edited, CardCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(edited);
        ArgumentNullException.ThrowIfNull(catalog);
        foreach (var fieldId in FieldOrder(stored, edited))
        {
            catalog.Registry.TryGetValue(fieldId, out var entry);
            if (GroupFormatOf(entry) is not { } format)
            {
                continue;
            }

            var oldValues = stored is null ? [] : FieldsOf(stored, fieldId).Select(static f => f.Value).ToArray();
            var newValues = FieldsOf(edited, fieldId).Select(static f => f.Value).ToArray();
            foreach (var (oldIndex, newIndex) in KeyValueMatcher.Pair(format, oldValues, newValues))
            {
                if (newIndex is not { } n)
                {
                    continue;
                }

                foreach (var part in KeyFingerprint.KeyBearingParts(format))
                {
                    if (KeyFingerprint.PartOf(newValues[n], part) is not { } after)
                    {
                        continue;
                    }

                    if (oldIndex is { } o && KeyFingerprint.PartOf(oldValues[o], part) is { } before && FieldValueComparer.Equal(before, after))
                    {
                        continue;
                    }

                    if (!KeyMaterialFormat.IsDecodable(format, part.PartId, after))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static FieldFormat? GroupFormatOf(FieldRegistryEntry? entry) =>
        entry is { Storage: StorageKind.Group, GroupFormat: { } format } ? format : null;

    /// <summary>The field identifiers in record order: those of the stored version first, then those only the edited one has.</summary>
    private static IEnumerable<string> FieldOrder(RecordBody? stored, RecordBody edited) =>
        (stored?.Fields ?? []).Concat(edited.Fields).Select(static f => f.FieldId).Distinct(StringComparer.Ordinal);

    private static RecordField[] FieldsOf(RecordBody body, string fieldId) =>
        body.Fields.Where(f => string.Equals(f.FieldId, fieldId, StringComparison.Ordinal)).ToArray();

    /// <summary>
    /// Tells whether a pair of group values differs in a secret part or a key-bearing part. A value that is not a well-formed
    /// group is compared as a whole.
    /// </summary>
    private static bool HistoryPartChanged(FieldFormat format, FieldValue oldValue, FieldValue newValue)
    {
        if (oldValue is not GroupValue oldGroup || newValue is not GroupValue newGroup)
        {
            return !FieldValueComparer.Equal(oldValue, newValue);
        }

        foreach (var part in GroupFormats.PartsOf(format))
        {
            if (!part.Secret && !part.KeyBearing)
            {
                continue;
            }

            var before = oldGroup.Parts.FirstOrDefault(p => p.PartId == part.PartId)?.Value;
            var after = newGroup.Parts.FirstOrDefault(p => p.PartId == part.PartId)?.Value;
            if (before is null != after is null || (before is not null && after is not null && !FieldValueComparer.Equal(before, after)))
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<HistoryItem> AppendHistory(IReadOnlyList<HistoryItem> history, List<RecordField> fields, VaultTimestamp now)
    {
        if (fields.Count == 0)
        {
            return history;
        }

        var items = history.ToList();
        items.AddRange(fields.Chunk(FormatLimits.MaxFieldsPerHistoryItem).Select(chunk => new HistoryItem(now, chunk)));
        if (items.Count > FormatLimits.MaxHistoryItems)
        {
            items.RemoveRange(0, items.Count - FormatLimits.MaxHistoryItems);
        }

        return items;
    }

    private static IReadOnlyList<KeyChange> AppendKeyChanges(IReadOnlyList<KeyChange> stored, List<KeyChange> appended)
    {
        if (appended.Count == 0)
        {
            return stored;
        }

        var log = stored.Concat(appended).ToList();
        if (log.Count > FormatLimits.MaxKeyChanges)
        {
            log.RemoveRange(0, log.Count - FormatLimits.MaxKeyChanges);
        }

        return log;
    }
}
