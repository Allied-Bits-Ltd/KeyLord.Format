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

    /// <summary>Trims the history of a record until it fits the object limit.</summary>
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

        var history = body.History.ToList();
        var count = 0;
        for (var i = 0; i < history.Count;)
        {
            if (!HoldsKeyHistory(history[i]))
            {
                i++;
                continue;
            }

            history.RemoveAt(i);
            count++;
            var trimmed = body with { History = history.ToArray() };
            if (Fits(trimmed, unpaddedLength))
            {
                dropped = count;
                return trimmed;
            }
        }

        return null;
    }

    /// <summary>Tells whether a history item holds a group value, a malformed group or a <c>key_text</c> value.</summary>
    /// <param name="item">The history item.</param>
    /// <returns><see langword="true"/> when the trimming may drop the item.</returns>
    internal static bool HoldsKeyHistory(HistoryItem item) =>
        item.Fields.Any(static f => f.Value is GroupValue or MalformedGroupValue || string.Equals(f.FieldId, KeyTextFieldId, StringComparison.Ordinal));

    private static bool Fits(RecordBody body, Func<RecordBody, long> unpaddedLength) =>
        unpaddedLength(body) + TlvHeader.Size <= FormatLimits.MaxObjectPlaintextLength;
}
