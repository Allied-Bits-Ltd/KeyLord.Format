// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.ReId;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>
/// Rebuilds the deleted-set shards under re-ID. Entries are mapped (<c>ObjectId</c> through <see cref="ReIdMap.MapId"/>,
/// <c>FinalChangeId</c> through <see cref="ReIdMap.MapChange"/>) and regrouped by the first byte of their new identifier. A
/// shard is built only for the numbers that receive entries. The result depends only on the inputs, the new entries, the clock
/// values and the mapping, never on their order.
/// </summary>
internal static class ShardRebuilder
{
    /// <summary>Rebuilds the shards.</summary>
    /// <param name="inputs">The old shards, unmapped: valid versions and one input per damaged shard (see <see cref="ShardInput.Damaged"/>).</param>
    /// <param name="newEntries">
    /// Entries added at this ChangeProtection, unmapped (consented deletions of quarantined content objects, chunks of deleted
    /// attachments). They contribute entries but no inputs; an object already listed by an input keeps that input's entry.
    /// </param>
    /// <param name="now">The time stamp of a rebuilt shard that receives new entries or has no inputs.</param>
    /// <param name="coreCreated">
    /// The <c>Created</c> time of the new core: the time stamp of a rebuilt shard whose inputs have none (damaged shards of which
    /// no valid version is held) and that receives no new entry. Every device holds it, so the rebuild stays byte-identical.
    /// </param>
    /// <param name="map">The mapping of the re-ID epoch.</param>
    /// <param name="derivedIds">
    /// The old epoch's derived identifiers; entries naming one are dropped, so an input that lists only such entries is not an
    /// input. Required, because every device must drop the same entries to build the same bytes.
    /// </param>
    /// <returns>The rebuilt shards in ascending shard order.</returns>
    /// <exception cref="ArgumentException">An input is null or its Lamport value is outside 0 to 2^62.</exception>
    internal static IReadOnlyList<RebuiltShard> Rebuild(
        IReadOnlyList<ShardInput> inputs,
        IReadOnlyList<DeletedEntry> newEntries,
        VaultTimestamp now,
        VaultTimestamp coreCreated,
        ReIdMap map,
        IReadOnlySet<Id16> derivedIds)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        ArgumentNullException.ThrowIfNull(newEntries);
        ArgumentNullException.ThrowIfNull(map);
        ArgumentNullException.ThrowIfNull(derivedIds);

        var shards = new SortedDictionary<byte, ShardBuild>();
        ShardBuild For(byte shard)
        {
            if (!shards.TryGetValue(shard, out var build))
            {
                shards[shard] = build = new ShardBuild();
            }

            return build;
        }

        foreach (var input in inputs)
        {
            if (input is null || input.Entries is null)
            {
                throw new ArgumentException("An input or its entries are null.", nameof(inputs));
            }

            if (input.Lamport < 0 || input.Lamport > FormatLimits.MaxLamport)
            {
                throw new ArgumentException("An input's Lamport value is out of range.", nameof(inputs));
            }

            var mappedChange = map.MapChange(input.ChangeId);
            foreach (var entry in input.Entries)
            {
                if (Mapped(entry, map, derivedIds) is not { } mapped)
                {
                    continue;
                }

                var build = For(FirstByte(mapped.ObjectId));
                build.AddInput(mappedChange, input);
                build.Offer(mapped);
            }
        }

        // New entries never displace an input's entry; among themselves the same order-free rule applies.
        var added = new Dictionary<Id16, DeletedEntry>();
        foreach (var entry in newEntries)
        {
            if (Mapped(entry ?? throw new ArgumentException("A new entry is null.", nameof(newEntries)), map, derivedIds) is { } mapped)
            {
                added[mapped.ObjectId] = added.TryGetValue(mapped.ObjectId, out var other) ? Preferred(other, mapped) : mapped;
            }
        }

        foreach (var entry in added.Values)
        {
            For(FirstByte(entry.ObjectId)).AddNew(entry);
        }

        var result = new List<RebuiltShard>(shards.Count);
        foreach (var (shard, build) in shards)
        {
            result.Add(build.Finish(shard, now, coreCreated, map));
        }

        return result;
    }

    private static DeletedEntry? Mapped(DeletedEntry entry, ReIdMap map, IReadOnlySet<Id16> derivedIds)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return derivedIds.Contains(entry.ObjectId)
            ? null
            : new DeletedEntry(map.MapId(entry.ObjectId), map.MapChange(entry.FinalChangeId), entry.DeletedAt);
    }

    /// <summary>Chooses between two entries for the same object without regard to their order: the smaller final change, then the earlier time.</summary>
    private static DeletedEntry Preferred(DeletedEntry a, DeletedEntry b)
    {
        var order = a.FinalChangeId.CompareTo(b.FinalChangeId);
        if (order == 0)
        {
            order = a.DeletedAt.UnixMilliseconds.CompareTo(b.DeletedAt.UnixMilliseconds);
        }

        return order <= 0 ? a : b;
    }

    private static byte FirstByte(Id16 id)
    {
        Span<byte> bytes = stackalloc byte[16];
        id.WriteTo(bytes);
        return bytes[0];
    }

    /// <summary>The entries and inputs collected for one new shard number.</summary>
    private sealed class ShardBuild
    {
        private readonly Dictionary<Id16, DeletedEntry> _entries = [];
        private readonly Dictionary<Id16, (long Lamport, Id16 DeviceId, VaultTimestamp? ChangedAt)> _inputs = [];
        private bool _receivesNew;

        /// <summary>Records an input that contributes an entry, by its mapped change identifier. Inputs sharing one count once.</summary>
        public void AddInput(Id16 mappedChange, ShardInput input)
        {
            if (_inputs.TryGetValue(mappedChange, out var known))
            {
                var newer = VersionOrder.Compare(input.Lamport, input.DeviceId, mappedChange, known.Lamport, known.DeviceId, mappedChange) > 0;
                _inputs[mappedChange] = (
                    newer ? input.Lamport : known.Lamport,
                    newer ? input.DeviceId : known.DeviceId,
                    Later(known.ChangedAt, input.ChangedAt));
                return;
            }

            _inputs[mappedChange] = (input.Lamport, input.DeviceId, input.ChangedAt);
        }

        /// <summary>Adds an entry of an input.</summary>
        public void Offer(DeletedEntry entry)
            => _entries[entry.ObjectId] = _entries.TryGetValue(entry.ObjectId, out var other) ? Preferred(other, entry) : entry;

        /// <summary>Adds a new entry unless an input lists the object.</summary>
        public void AddNew(DeletedEntry entry)
        {
            if (_entries.TryAdd(entry.ObjectId, entry))
            {
                _receivesNew = true;
            }
        }

        public RebuiltShard Finish(byte shard, VaultTimestamp now, VaultTimestamp coreCreated, ReIdMap map)
        {
            long lamport = 1;
            VaultTimestamp? changedAt = null;
            foreach (var input in _inputs.Values)
            {
                var next = input.Lamport >= FormatLimits.MaxLamport ? FormatLimits.MaxLamport : input.Lamport + 1;
                lamport = Math.Max(lamport, next);
                changedAt = Later(changedAt, input.ChangedAt);
            }

            if (_receivesNew || _inputs.Count == 0)
            {
                changedAt = now;
            }
            else
            {
                changedAt ??= coreCreated;
            }

            var ancestors = VersionOrder.NewestFirst(_inputs.Select(static i => (i.Value.Lamport, i.Value.DeviceId, i.Key)));
            var body = new DeletedSetShardBody(_entries.Values.OrderBy(static e => e.ObjectId).ToArray());
            var info = new ObjectInfo(ObjectKind.DeletedSetShard, lamport, Id16.Nil, changedAt.Value, ancestors, null, null, null);
            var changeId = map.RebuiltShardChangeId(
                shard,
                _inputs.Keys,
                TlvEncoder.Encode([ObjectPlaintextCodec.InfoElement(info)]),
                TlvEncoder.Encode([BodyCodec.Encode(body)]));
            return new RebuiltShard(shard, body, changeId, lamport, changedAt.Value, ancestors);
        }

        private static VaultTimestamp? Later(VaultTimestamp? a, VaultTimestamp? b)
            => a is not { } x ? b : b is not { } y ? a : x.UnixMilliseconds >= y.UnixMilliseconds ? x : y;
    }
}
