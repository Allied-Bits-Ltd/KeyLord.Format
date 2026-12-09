// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.ReId;

using KeyLord.Format.Objects.Bodies;

/// <summary>An old-epoch deleted-set shard that feeds the rebuild of the shards under re-ID. All identifiers are unmapped.</summary>
/// <param name="ChangeId">The change identifier of the version.</param>
/// <param name="Lamport">Its Lamport value, 0 to 2^62 (0 only for a damaged shard of which no valid version is held).</param>
/// <param name="DeviceId">Its device; the nil UUID for a damaged shard.</param>
/// <param name="ChangedAt">Its time stamp; null for a damaged shard of which no valid version is held.</param>
/// <param name="Entries">Its entries.</param>
internal sealed record ShardInput(Id16 ChangeId, long Lamport, Id16 DeviceId, VaultTimestamp? ChangedAt, IReadOnlyList<DeletedEntry> Entries)
{
    /// <summary>
    /// Builds the one input that stands for a damaged shard (quarantined, over the unknown-data limit, or squatted). No
    /// intermediate repaired version is built: its entries are those of the last valid version held merged with every salvaged
    /// entry, where different entries for one object resolve to the greatest by <c>DeletedAt</c>, then <c>FinalChangeId</c>; its
    /// change identifier is the damaged version's; its Lamport and time stamp are those
    /// of the last valid version held (0 and none without one); its device is the nil UUID. When the salvage adds no entry
    /// beyond the last valid version (none added and none replaced), that valid version itself is the input, so a device holding the damaged shard and one
    /// holding only the valid version rebuild the same shard.
    /// </summary>
    /// <param name="damagedChangeId">The change identifier of the damaged version.</param>
    /// <param name="lastValid">The last valid version of that shard the device holds, or null.</param>
    /// <param name="salvaged">The entries of the damaged version that still parse on their own.</param>
    /// <param name="derivedIds">
    /// The old epoch's derived identifiers. Salvaged entries naming one are left out: the rebuild drops them anyway, so they
    /// must not make the damaged shard an input in place of the valid version.
    /// </param>
    /// <returns>The input. Without a valid version and without salvaged entries it has no entries, so it is not an input of any rebuilt shard.</returns>
    internal static ShardInput Damaged(Id16 damagedChangeId, ShardInput? lastValid, IReadOnlyList<DeletedEntry> salvaged, IReadOnlySet<Id16> derivedIds)
    {
        ArgumentNullException.ThrowIfNull(salvaged);
        ArgumentNullException.ThrowIfNull(derivedIds);
        var entries = new Dictionary<Id16, DeletedEntry>();
        foreach (var entry in lastValid?.Entries ?? [])
        {
            if (entry is not null)
            {
                DeletedEntryOrder.Merge(entries, entry);
            }
        }

        var changed = false;
        foreach (var entry in salvaged)
        {
            if (entry is not null && !derivedIds.Contains(entry.ObjectId))
            {
                changed |= DeletedEntryOrder.Merge(entries, entry);
            }
        }

        if (lastValid is not null && !changed)
        {
            return lastValid;
        }

        return new ShardInput(damagedChangeId, lastValid?.Lamport ?? 0, Id16.Nil, lastValid?.ChangedAt, entries.Values.OrderBy(static e => e.ObjectId).ToArray());
    }
}
