// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.ReId;

/// <content>
/// The device-owned objects: the writer's own device state, regenerated at every save and repaired when damaged, and the
/// deleted-set shards (verbatim copies, extensions and the repair of damaged shards).
/// </content>
internal sealed partial class SaveEngine
{
    /// <summary>Returns the Lamport value after <paramref name="basis"/>, held at the maximum once it is reached.</summary>
    private static long NextLamport(long basis)
        => basis >= FormatLimits.MaxLamport ? FormatLimits.MaxLamport : Math.Max(basis, 0) + 1;

    /// <summary>
    /// Returns the manifest revision after <paramref name="stored"/>, held at the Int64 maximum once it is reached. The revision is
    /// informational and any member can write it, so it is never a reason to refuse a save.
    /// </summary>
    private static long NextRevision(long stored)
        => stored >= long.MaxValue ? long.MaxValue : stored + 1;

    /// <summary>
    /// Builds the new versions of deleted-set shards. A shard gets a new version only when entries are added to it, or when it
    /// is damaged; a damaged shard is repaired at every save, whether or not entries are added. Every other shard is copied
    /// verbatim. A shard is never a reason to refuse a save.
    /// </summary>
    private List<VaultObject> BuildShards()
    {
        var added = new SortedDictionary<byte, List<DeletedEntry>>();
        foreach (var entry in NewDeletedEntries())
        {
            var shard = FirstByte(entry.ObjectId);
            if (!added.TryGetValue(shard, out var list))
            {
                added[shard] = list = [];
            }

            list.Add(entry);
        }

        var damaged = FindDamagedShards();
        var result = new List<VaultObject>();
        foreach (var shard in added.Keys.Union(damaged.Keys).Order())
        {
            var newEntries = added.GetValueOrDefault(shard) ?? [];
            if (damaged.TryGetValue(shard, out var damage))
            {
                result.Add(RepairShard(damage, newEntries));
            }
            else if (ExtendShard(shard, newEntries) is { } extended)
            {
                result.Add(extended);
            }
        }

        return result;
    }

    /// <summary>
    /// Collects what the shards of a re-ID epoch are rebuilt from, instead of building shard versions: every valid shard as an
    /// input, one input per damaged shard, and the entries this change adds. No intermediate repaired version is built. A damaged
    /// shard's input holds the entries of the last valid version this device holds and those salvaged from it, with the damaged
    /// change identifier and the clock of that valid version; when the salvage adds nothing, the valid version itself is the
    /// input. A shard that is valid but over the unknown-data limit is itself the last valid version held, so it is its own
    /// input and a version from <see cref="SaveOptions.LastValidShard"/> is not used for it; only that reading lets every device
    /// holding the file build the same shard. (Without re-ID such a shard is repaired instead, merging both.) Every damaged shard
    /// is reported as repaired, and live objects that its entries name are reported.
    /// </summary>
    private ReIdShardWork CollectReIdShards()
    {
        var shardIds = new Dictionary<Id16, byte>(256);
        for (var shard = 0; shard <= byte.MaxValue; shard++)
        {
            shardIds[DerivedIds.DeletedShard(_keys, (byte)shard)] = (byte)shard;
        }

        var damaged = FindDamagedShards();
        var inputs = new List<ShardInput>();
        foreach (var stored in _stored.Values)
        {
            if (stored.Kind == ObjectKind.DeletedSetShard
                && shardIds.TryGetValue(stored.ObjectId, out var shard)
                && !damaged.ContainsKey(shard))
            {
                inputs.Add(InputOf(stored));
            }
        }

        foreach (var (shard, damage) in damaged)
        {
            ShardInput? lastValid;
            if (damage.ValidLamport is not null)
            {
                lastValid = InputOf(_stored[damage.Id]);
            }
            else if (_options.LastValidShard?.Invoke(shard) is { } held)
            {
                var entries = held.Entries
                    .Where(e => e is not null && FirstByte(e.ObjectId) == shard)
                    .Select(static e => new DeletedEntry(e.ObjectId, e.FinalChangeId, e.DeletedAt))
                    .ToArray();
                lastValid = new ShardInput(held.ChangeId, held.Lamport, held.DeviceId, held.ChangedAt, entries);
            }
            else
            {
                lastValid = null;
            }

            NoteLiveObjects(lastValid?.Entries ?? []);
            NoteLiveObjects(damage.Recovered);
            inputs.Add(ShardInput.Damaged(damage.ChangeId, lastValid, damage.Recovered, DerivedIdentifiers));
            _repairs.Add(new RepairNotice(damage.Id, RepairTarget.DeletedSetShard, damage.Cause) { SalvagedEntries = damage.Recovered.Count });
            _repaired.Add(damage.Id);
        }

        return new ReIdShardWork(inputs, NewDeletedEntries());

        static ShardInput InputOf(VaultObject stored)
            => new(
                stored.ChangeId,
                stored.Info.Lamport,
                stored.Info.DeviceId,
                stored.Info.ChangedAt,
                ((DeletedSetShardBody)stored.Body).Entries.Select(static e => new DeletedEntry(e.ObjectId, e.FinalChangeId, e.DeletedAt)).ToArray());
    }

    /// <summary>The deleted-set entries this save adds: the chunks it removes and the quarantined objects it deletes.</summary>
    private List<DeletedEntry> NewDeletedEntries()
        => _removedChunks.Values.Select(static c => (c.ObjectId, c.ChangeId))
            .Concat(_removedQuarantined.Values.Select(static q => (q.ObjectId, q.ChangeId)))
            .Select(r => new DeletedEntry(r.ObjectId, r.ChangeId, _now))
            .ToList();

    /// <summary>
    /// Builds this device's own state, regenerated from scratch. Its counter is one more than the highest of the trust store's
    /// counter and the counter of the valid version in the file, held at 2^62 with an alert; when the file holds no state, the
    /// new one names the last known state change as its ancestor: no unknown element of an earlier version is carried. When the
    /// object at the state identifier is quarantined, holds more than 64 KiB of unknown data, or is an object of another Kind,
    /// the state is repaired instead of refusing the save: its counter and Lamport value come only from valid versions and the
    /// trust store, and it descends from the damaged version through its ancestors.
    /// </summary>
    /// <param name="heads">The heads of every object after the save, the state itself excluded.</param>
    /// <param name="introduced">The changes this save introduced.</param>
    /// <returns>The new version of the state.</returns>
    private VaultObject BuildOwnState(IReadOnlyList<(Id16 ObjectId, Id16 ChangeId, ObjectKind Kind)> heads, IReadOnlyList<IntroducedPair> introduced)
    {
        var id = _ownStateId;
        var stored = _stored.GetValueOrDefault(id);
        var seen = _options.HighestSeenLamport?.Invoke(id);
        RepairCause? cause = null;
        Id16 damagedChange = default;
        DeviceStateBody? previous = null;
        long validLamport = 0;
        if (_quarantined.Contains(id))
        {
            // Nothing of a quarantined version is used except its change identifier: a member may have set any value in it.
            var quarantined = _vault.Quarantined.First(q => q.ObjectId == id);
            cause = QuarantinedCause(quarantined, ObjectKind.DeviceState);
            damagedChange = quarantined.ChangeId;
        }
        else if (stored is not null && stored.Body is not DeviceStateBody)
        {
            // A valid object of another Kind: open cannot tell it from a legitimate object, because it does not know this device.
            cause = RepairCause.OtherKind;
            damagedChange = stored.ChangeId;
            validLamport = stored.Info.Lamport;
        }
        else if (stored?.Body is DeviceStateBody body)
        {
            previous = body;
            if (stored.UnknownBytes > FormatLimits.MaxUnknownBytesPerObject)
            {
                // Valid, so its values count.
                cause = RepairCause.UnknownDataTooLarge;
                damagedChange = stored.ChangeId;
                validLamport = stored.Info.Lamport;
            }
        }

        // The counter continues from the highest of the trust store and the valid version in the file, so that neither a removed
        // nor a rolled-back state lowers it. Open has bounded a valid version's counter to 0..2^62; at 2^62 it stays there.
        var basis = Math.Max(_options.OwnLastCounter ?? 0, previous?.Counter ?? 0);
        _ownCounterAtCap = basis >= FormatLimits.MaxDeviceCounter;
        var state = DeviceStateComputer.Next(previous, _keys.Epoch, _now, heads, introduced, _writer.DeviceLabel) with
        {
            Counter = DeviceStateComputer.NextCounter(basis),
            Merged = ComputeMerged(previous),
        };
        long lamport;
        IReadOnlyList<Id16> ancestors;
        if (cause is { } repairCause)
        {
            lamport = NextLamport(Math.Max(seen ?? 0, validLamport));
            var list = new List<Id16> { damagedChange };
            if (_options.OwnLastStateChangeId is { } lastKnown && lastKnown != damagedChange)
            {
                list.Add(lastKnown);
            }

            ancestors = list;
            _repairs.Add(new RepairNotice(id, RepairTarget.OwnDeviceState, repairCause));
            _repaired.Add(id);
        }
        else if (stored is not null)
        {
            lamport = NextLamport(Math.Max(stored.Info.Lamport, seen ?? 0));
            ancestors = new[] { stored.ChangeId }.Concat(stored.Info.Ancestors).Take(FormatLimits.MaxAncestors).ToArray();
        }
        else
        {
            // No state in the file: it is written anew and descends from the last one this device knows of.
            lamport = NextLamport(seen ?? 0);
            ancestors = _options.OwnLastStateChangeId is { } lastKnown ? [lastKnown] : [];
        }

        // Sealed directly, with a fresh header: the state is never an edit of what sat at the identifier, so a squatter of
        // another Kind is replaced without a Kind change of a valid predecessor, and no unknown element is carried.
        var info = new ObjectInfo(ObjectKind.DeviceState, lamport, _writer.DeviceId, _now, ancestors, null, _writer.WriterVersion, null);
        return VaultAssembler.SealVersion(_keys, _keyBlockId, id, Id16.Random(_random), info, state, [], _random);
    }

    /// <summary>
    /// Returns why a quarantined object at a device-owned identifier is repaired: <see cref="RepairCause.OtherKind"/> when it
    /// authenticated and its Kind is readable and not <paramref name="expected"/>, otherwise <see cref="RepairCause.Quarantined"/>.
    /// </summary>
    private RepairCause QuarantinedCause(QuarantinedObject quarantined, ObjectKind expected)
        => ReadableKind(quarantined) is { } kind && kind != expected ? RepairCause.OtherKind : RepairCause.Quarantined;

    /// <summary>Returns the Kind of a quarantined object when it authenticated and its ObjectInfo still names one; otherwise null.</summary>
    private ObjectKind? ReadableKind(QuarantinedObject quarantined)
    {
        if (!quarantined.AuthenticationPassed || !quarantined.Sealed.TryUnseal(_keys, out var plaintext))
        {
            return null;
        }

        try
        {
            return ShardSalvage.Kind(plaintext) is { } kind ? (ObjectKind)kind : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Finds the damaged shards: a quarantined object at a shard identifier, of any Kind, and a valid shard that holds more than
    /// 64 KiB of unknown data.
    /// </summary>
    private SortedDictionary<byte, DamagedShard> FindDamagedShards()
    {
        var damaged = new SortedDictionary<byte, DamagedShard>();
        var overLimit = _stored.Values
            .Where(static o => o.Kind == ObjectKind.DeletedSetShard && o.UnknownBytes > FormatLimits.MaxUnknownBytesPerObject)
            .ToArray();
        if (_vault.Quarantined.Count == 0 && overLimit.Length == 0)
        {
            return damaged;
        }

        var shardIds = new Dictionary<Id16, byte>(256);
        for (var shard = 0; shard <= byte.MaxValue; shard++)
        {
            shardIds[DerivedIds.DeletedShard(_keys, (byte)shard)] = (byte)shard;
        }

        foreach (var quarantined in _vault.Quarantined)
        {
            if (shardIds.TryGetValue(quarantined.ObjectId, out var shard))
            {
                damaged[shard] = Salvage(quarantined, shard);
            }
        }

        foreach (var stored in overLimit)
        {
            // Open accepts a Kind 5 object only at the derived identifier of the shard its entries belong to.
            if (shardIds.TryGetValue(stored.ObjectId, out var shard))
            {
                var entries = ((DeletedSetShardBody)stored.Body).Entries
                    .Select(static e => new DeletedEntry(e.ObjectId, e.FinalChangeId, e.DeletedAt))
                    .ToArray();
                damaged[shard] = new DamagedShard(shard, stored.ObjectId, stored.ChangeId, RepairCause.UnknownDataTooLarge, entries)
                {
                    ValidLamport = stored.Info.Lamport,
                };
            }
        }

        return damaged;
    }

    /// <summary>
    /// Recovers the entries of a quarantined object at a shard identifier. Only a version that passed AEAD is unsealed again;
    /// its Kind, when readable and not that of a shard, makes the cause <see cref="RepairCause.OtherKind"/>.
    /// </summary>
    private DamagedShard Salvage(QuarantinedObject quarantined, byte shard)
    {
        var cause = RepairCause.Quarantined;
        IReadOnlyList<DeletedEntry> entries = [];
        if (quarantined.AuthenticationPassed && quarantined.Sealed.TryUnseal(_keys, out var plaintext))
        {
            try
            {
                if (ShardSalvage.Kind(plaintext) is { } kind && kind != (long)ObjectKind.DeletedSetShard)
                {
                    cause = RepairCause.OtherKind;
                }

                entries = ShardSalvage.Entries(plaintext, shard);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        return new DamagedShard(shard, quarantined.ObjectId, quarantined.ChangeId, cause, entries);
    }

    /// <summary>
    /// Rebuilds a damaged shard from the last valid version this device holds, what was recovered from the damaged version and
    /// the new entries. Different entries for one object resolve to the greatest by <c>DeletedAt</c>, then
    /// <c>FinalChangeId</c>, whatever their source. Unknown elements are dropped. No value of the damaged version is used
    /// except its change identifier, which becomes the first ancestor.
    /// </summary>
    private VaultObject RepairShard(DamagedShard damage, IReadOnlyList<DeletedEntry> newEntries)
    {
        var held = _options.LastValidShard?.Invoke(damage.Shard);
        var heldEntries = (held?.Entries ?? [])
            .Where(e => e is not null && FirstByte(e.ObjectId) == damage.Shard)
            .ToArray();
        NoteLiveObjects(heldEntries);
        NoteLiveObjects(damage.Recovered);

        var entries = new Dictionary<Id16, DeletedEntry>();
        foreach (var entry in heldEntries.Concat(damage.Recovered).Concat(newEntries))
        {
            DeletedEntryOrder.Merge(entries, new DeletedEntry(entry.ObjectId, entry.FinalChangeId, entry.DeletedAt));
        }

        // Lamport from valid versions only: a quarantined version's value may be anything a member chose. A version over the
        // unknown-data limit is valid, so its value counts, and so does the held valid version's. The new version descends from
        // the damaged one through Ancestors, so it is taken regardless of Lamport.
        var seen = Math.Max(Math.Max(_options.HighestSeenLamport?.Invoke(damage.Id) ?? 0, damage.ValidLamport ?? 0), held?.Lamport ?? 0);
        var lamport = NextLamport(seen);
        var ancestors = new List<Id16> { damage.ChangeId };
        if (held is not null && held.ChangeId != damage.ChangeId)
        {
            ancestors.Add(held.ChangeId);
        }

        var info = new ObjectInfo(ObjectKind.DeletedSetShard, lamport, _writer.DeviceId, _now, ancestors, null, _writer.WriterVersion, null);
        var body = new DeletedSetShardBody(entries.Values.OrderBy(static e => e.ObjectId).ToArray());
        var version = VaultAssembler.SealVersion(_keys, _keyBlockId, damage.Id, Id16.Random(_random), info, body, [], _random);
        _repairs.Add(new RepairNotice(damage.Id, RepairTarget.DeletedSetShard, damage.Cause) { SalvagedEntries = damage.Recovered.Count });
        _repaired.Add(damage.Id);
        return version;
    }

    /// <summary>
    /// Adds entries to a valid shard. A new entry for an object already listed replaces the stored one only when it is greater
    /// by <c>DeletedAt</c>, then <c>FinalChangeId</c>. Returns null when nothing is added or replaced, so that the shard is copied
    /// verbatim.
    /// </summary>
    private VaultObject? ExtendShard(byte shard, IReadOnlyList<DeletedEntry> newEntries)
    {
        var shardId = DerivedIds.DeletedShard(_keys, shard);
        var stored = _stored.GetValueOrDefault(shardId);
        var existing = stored?.Body as DeletedSetShardBody;
        var merged = new Dictionary<Id16, DeletedEntry>();
        foreach (var entry in existing?.Entries ?? [])
        {
            merged[entry.ObjectId] = entry;
        }

        var changed = false;
        foreach (var entry in newEntries)
        {
            changed |= DeletedEntryOrder.Merge(merged, entry);
        }

        if (!changed)
        {
            return null;
        }

        var entries = merged.Values.OrderBy(static e => e.ObjectId).ToList();
        var body = existing is null ? new DeletedSetShardBody(entries) : existing with { Entries = entries };
        return Seal(stored, shardId, ObjectKind.DeletedSetShard, body, stored?.Info.Parent, clampLamport: true);
    }

    /// <summary>
    /// Records the live objects that salvaged entries name. They stay live and unchanged; the caller asks the user, as for a
    /// tombstone against a concurrent edit. Objects at a derived identifier are never subject to the deleted set. A live chunk
    /// is reported as its live attachment, once; a chunk without a live attachment is not reported.
    /// </summary>
    private void NoteLiveObjects(IEnumerable<DeletedEntry> salvaged)
    {
        foreach (var entry in salvaged)
        {
            if (LiveKind(entry.ObjectId) is not { } kind || ObjectKindRules.IsDerivedId(kind))
            {
                continue;
            }

            if (kind != ObjectKind.AttachmentChunk)
            {
                _liveInSalvagedEntries.Add(entry.ObjectId);
            }
            else if (CurrentParent(entry.ObjectId) is { } attachment && LiveKind(attachment) == ObjectKind.Attachment)
            {
                // The prompt for a chunk belongs to its attachment; the chunk itself is kept as it is.
                _liveInSalvagedEntries.Add(attachment);
            }
        }
    }

    /// <summary>A damaged shard and what could be recovered from it.</summary>
    /// <param name="Shard">The shard number.</param>
    /// <param name="Id">The derived identifier of the shard.</param>
    /// <param name="ChangeId">The change identifier of the damaged version.</param>
    /// <param name="Cause">Why it is repaired.</param>
    /// <param name="Recovered">The entries recovered from the damaged version, without unknown elements.</param>
    private sealed record DamagedShard(byte Shard, Id16 Id, Id16 ChangeId, RepairCause Cause, IReadOnlyList<DeletedEntry> Recovered)
    {
        /// <summary>Gets the Lamport value of the damaged version when it is valid (over the unknown-data limit); otherwise null.</summary>
        public long? ValidLamport { get; init; }
    }
}
