// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>
/// Keeps a record within the object limit: drops its oldest history items that hold a group value (well-formed or malformed) or
/// a <c>key_text</c> value, one at a time, oldest first, until the record fits. The key-change log and every other history item
/// stay as they are. The result depends only on the input, so every device that trims the same record builds the same one.
/// </summary>
internal static class HistoryTrimmer
{
    /// <summary>The field that holds key material that does not decode.</summary>
    internal const string KeyTextFieldId = "key_text";

    /// <summary>
    /// Trims the history of a record until it fits the object limit. The result is that of dropping the droppable items one at a
    /// time, oldest first, and stopping as soon as the record fits. Dropping items never makes a record longer, so the smallest
    /// number of oldest droppable items to drop is found by a binary search: <paramref name="unpaddedLength"/> is called at most
    /// 2 + ceil(log2(n)) times for n droppable items, whatever the size of the record.
    /// </summary>
    /// <param name="body">The record.</param>
    /// <param name="unpaddedLength">Computes the encoded length of the object plaintext of a record version, without padding.</param>
    /// <param name="dropped">The number of history items dropped; 0 when the result is null.</param>
    /// <returns>
    /// The record as it is when it fits; otherwise the record without its oldest key history items; null when it does not fit
    /// even without any of them.
    /// </returns>
    public static RecordBody? TrimKeyHistory(RecordBody body, Func<RecordBody, long> unpaddedLength, out int dropped)
    {
        ArgumentNullException.ThrowIfNull(body);
        ArgumentNullException.ThrowIfNull(unpaddedLength);
        dropped = 0;
        if (Fits(body, unpaddedLength))
        {
            return body;
        }

        var droppable = new List<int>();
        for (var i = 0; i < body.History.Count; i++)
        {
            if (HoldsKeyHistory(body.History[i]))
            {
                droppable.Add(i);
            }
        }

        if (droppable.Count == 0)
        {
            return null;
        }

        var withoutAll = Without(body, droppable, droppable.Count);
        if (!Fits(withoutAll, unpaddedLength))
        {
            return null;
        }

        // Invariant: dropping the oldest 'high' droppable items fits; dropping the oldest 'low' does not.
        var low = 0;
        var high = droppable.Count;
        var best = withoutAll;
        while (high - low > 1)
        {
            var middle = low + ((high - low) / 2);
            var candidate = Without(body, droppable, middle);
            if (Fits(candidate, unpaddedLength))
            {
                high = middle;
                best = candidate;
            }
            else
            {
                low = middle;
            }
        }

        dropped = high;
        return best;
    }

    /// <summary>Tells whether a history item holds a group value, a malformed group or a <c>key_text</c> value.</summary>
    /// <param name="item">The history item.</param>
    /// <returns><see langword="true"/> when the trimming may drop the item.</returns>
    internal static bool HoldsKeyHistory(HistoryItem item) =>
        item.Fields.Any(static f => f.Value is GroupValue or MalformedGroupValue || string.Equals(f.FieldId, KeyTextFieldId, StringComparison.Ordinal));

    /// <summary>Returns the record without the oldest <paramref name="count"/> droppable history items.</summary>
    private static RecordBody Without(RecordBody body, List<int> droppable, int count)
    {
        var removed = new HashSet<int>(droppable.Take(count));
        return body with { History = body.History.Where((_, i) => !removed.Contains(i)).ToArray() };
    }

    private static bool Fits(RecordBody body, Func<RecordBody, long> unpaddedLength) =>
        unpaddedLength(body) + TlvHeader.Size <= FormatLimits.MaxObjectPlaintextLength;
}
