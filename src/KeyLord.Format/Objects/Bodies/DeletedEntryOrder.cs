// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

/// <summary>
/// Chooses between different deleted-set entries for the same object: the greatest by <c>DeletedAt</c>, then by
/// <c>FinalChangeId</c> as raw bytes. Merges, repair salvage and re-ID rebuilds all use it, so the result never depends on the
/// order of the inputs.
/// </summary>
internal static class DeletedEntryOrder
{
    /// <summary>Compares two entries by <c>DeletedAt</c>, then by <c>FinalChangeId</c> as raw bytes.</summary>
    /// <param name="a">The first entry.</param>
    /// <param name="b">The second entry.</param>
    /// <returns>A negative number, zero or a positive number as <paramref name="a"/> is smaller, equal or greater.</returns>
    internal static int Compare(DeletedEntry a, DeletedEntry b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        var result = a.DeletedAt.UnixMilliseconds.CompareTo(b.DeletedAt.UnixMilliseconds);
        return result != 0 ? result : a.FinalChangeId.CompareTo(b.FinalChangeId);
    }

    /// <summary>Returns the greater of two entries for the same object; <paramref name="kept"/> when they are equal by the order.</summary>
    /// <param name="kept">The entry held so far.</param>
    /// <param name="candidate">The other entry.</param>
    /// <returns>The entry to keep.</returns>
    internal static DeletedEntry Greater(DeletedEntry kept, DeletedEntry candidate) => Compare(candidate, kept) > 0 ? candidate : kept;

    /// <summary>
    /// Merges an entry into a map keyed by object identifier with the greatest-entry rule.
    /// </summary>
    /// <param name="entries">The entries so far.</param>
    /// <param name="entry">The entry to merge.</param>
    /// <returns>True when the map changed: the entry was added or replaced a smaller one.</returns>
    internal static bool Merge(IDictionary<Id16, DeletedEntry> entries, DeletedEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(entry);
        if (!entries.TryGetValue(entry.ObjectId, out var kept))
        {
            entries[entry.ObjectId] = entry;
            return true;
        }

        if (Compare(entry, kept) > 0)
        {
            entries[entry.ObjectId] = entry;
            return true;
        }

        return false;
    }
}
