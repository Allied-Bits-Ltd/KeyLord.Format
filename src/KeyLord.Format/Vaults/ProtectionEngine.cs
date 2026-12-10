// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.ReId;
using KeyLord.Format.Tlv;

/// <summary>
/// Builds the file of a new epoch for a ChangeProtection, entirely in memory, and reads it back before anything is written. It
/// never changes the vault it starts from.
/// </summary>
/// <remarks>
/// <para>
/// The order follows the procedure: the slot plan; the repairs and deletions a save would make, still in the old epoch (damaged
/// deleted-set shards and the writer's own state repaired, unreadable quarantined content deleted on request); a fresh data key
/// and the key block of the next epoch; every object resealed under it, derived-ID objects under their new identifiers, with a
/// new epoch-recipients object and the writer's state regenerated for the new file; the manifest; and a read-back of the
/// complete file with the new data key.
/// </para>
/// <para>
/// When the change removes a recipient (or a passphrase change counts as one), the new epoch re-IDs the vault: every object
/// identifier and change identifier is renamed under the new epoch's ID key, in the headers and in place in every plaintext
/// (quarantined objects only in their headers); the deleted-set shards are rebuilt from their mapped entries, damaged shards
/// included, with no intermediate repaired version; and the re-ID key history gets a new version with the new epoch's key.
/// </para>
/// </remarks>
internal sealed class ProtectionEngine
{
    private readonly UnlockedVault _vault;
    private readonly ProtectionChange _change;
    private readonly WriterIdentity _writer;
    private readonly IRandomSource _random;
    private readonly VaultKeys _oldKeys;

    private ProtectionEngine(UnlockedVault vault, ProtectionChange change, WriterIdentity writer)
    {
        _vault = vault;
        _change = change;
        _writer = writer;
        _random = vault.Context.Random;
        _oldKeys = vault.Keys;
    }

    /// <summary>Builds and verifies the file of the new epoch. Nothing is written and the vault is not changed.</summary>
    /// <param name="vault">The open vault.</param>
    /// <param name="change">The protection change.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="options">Device-local state, as for a save.</param>
    /// <param name="deriveKey">The key derivation function of the passphrase slots.</param>
    /// <param name="maxKeyBlockLength">The longest key block allowed; 8 MiB unless a test sets less.</param>
    /// <param name="maxObjects">The most objects the new file may hold; 500,000 unless a test sets less.</param>
    /// <param name="alterSealed">Changes the sealed objects before the file is assembled; null outside tests, which inject sealing faults with it.</param>
    /// <returns>The bytes of the new file, the vault read back from them and the report; the caller disposes the vault.</returns>
    /// <exception cref="ProtectionChangeException">The change was refused.</exception>
    /// <exception cref="ArgumentException">A new or changed slot or a writer value breaks a format rule.</exception>
    internal static ProtectionBuild Build(
        UnlockedVault vault,
        ProtectionChange change,
        WriterIdentity writer,
        SaveOptions options,
        KdfFunction deriveKey,
        int maxKeyBlockLength,
        int maxObjects = FormatLimits.MaxObjects,
        Func<SealedObject[], SealedObject[]>? alterSealed = null)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(deriveKey);
        writer.Validate();
        return new ProtectionEngine(vault, change, writer).Run(options, deriveKey, maxKeyBlockLength, maxObjects, alterSealed);
    }

    private static Id16[] NewSlotIds(IRandomSource random, IEnumerable<Id16> taken, int count)
    {
        var used = taken.ToHashSet();
        var result = new Id16[count];
        for (var i = 0; i < count; i++)
        {
            Id16 id;
            do
            {
                id = Id16.NewUuidV4(random);
            }
            while (!used.Add(id));
            result[i] = id;
        }

        return result;
    }

    private static bool HasKeyBlockUnknowns(KeyBlock keyBlock)
        => keyBlock.UnknownElements.Count > 0
            || keyBlock.LineageUnknownElements.Count > 0
            || keyBlock.Lineage.Any(static l => l.UnknownElements.Count > 0);

    /// <summary>
    /// Checks the read-back against what was sealed: exactly the objects sealed, with their identifiers and change identifiers,
    /// and as quarantined only the authenticated quarantined objects that were carried on purpose. An object sealed under a
    /// wrong key would read back as quarantined, so any other quarantine is a bug and nothing may be written.
    /// </summary>
    private static void CheckReadBack(UnlockedVault reopened, IReadOnlyList<SealedObject> sealedInOrder, IReadOnlySet<Id16> carriedQuarantined)
    {
        if (!reopened.SealedInOrder.Select(static s => (s.ObjectId, s.ChangeId)).SequenceEqual(sealedInOrder.Select(static s => (s.ObjectId, s.ChangeId))))
        {
            throw new InvalidOperationException("The file of the new epoch does not hold the objects that were sealed; nothing was written.");
        }

        var quarantined = reopened.Quarantined;
        if (quarantined.Count != carriedQuarantined.Count
            || quarantined.Any(q => !q.AuthenticationPassed || !carriedQuarantined.Contains(q.ObjectId)))
        {
            throw new InvalidOperationException("An object of the new epoch did not read back as it was sealed; nothing was written.");
        }
    }

    private static ProtectionChangeReport Report(
        SaveResult saved,
        BuiltKeyBlock built,
        Moved move,
        VaultObject recipients,
        IReadOnlyList<SealedObject> sealedInOrder,
        ProtectionPlan plan,
        Id16[] addedIds,
        KeyBlockUnknownsOutcome outcome,
        ReIdMap? map)
    {
        var written = saved.Report.Written
            .Select(w => new ObjectChange(move.IdMap.GetValueOrDefault(w.ObjectId, w.ObjectId), w.ChangeId))
            .Concat(move.NewVersions)
            .Append(new ObjectChange(recipients.ObjectId, recipients.ChangeId))
            .OrderBy(static w => w.ObjectId)
            .ToArray();
        var save = saved.Report with
        {
            Head = built.KeyBlock.Lineage[^1].Identity,
            KeyBlockId = built.KeyBlock.KeyBlockId,
            Written = written,
            Seen = sealedInOrder.Select(static s => new ObjectChange(s.ObjectId, s.ChangeId)).ToArray(),
            LiveObjectsInSalvagedEntries = map is null
                ? saved.Report.LiveObjectsInSalvagedEntries
                : saved.Report.LiveObjectsInSalvagedEntries.Select(map.MapId).Order().ToArray(),
        };
        var epoch = built.KeyBlock.Core.Epoch;
        return new ProtectionChangeReport(epoch, map is not null, ProtectionRules.IsNearEpochCap(epoch), addedIds, plan.RemovedSlotIds, plan.ChangedSlotIds, save)
        {
            KeyBlockUnknowns = outcome,
            DroppedDerivedIdQuarantined = move.Dropped,
            ObjectIdMap = move.ReIdObjects,
            ChangeIdMap = move.ReIdChanges,
        };
    }

    private ProtectionBuild Run(SaveOptions options, KdfFunction deriveKey, int maxKeyBlockLength, int maxObjects, Func<SealedObject[], SealedObject[]>? alterSealed)
    {
        // What sits at a derived identifier of the old epoch is never resealed: the writer's own state and the shards are
        // repaired by the save step below (under re-ID the shards are rebuilt instead), everything else there is dropped with
        // its identifier.
        var oldDerived = DerivedIdSet.For(_oldKeys, _vault, _writer.DeviceId);
        var unreadable = _vault.Quarantined
            .Where(q => !q.AuthenticationPassed && !oldDerived.Contains(q.ObjectId))
            .Select(static q => q.ObjectId)
            .ToArray();

        // The planner's own checks (the lineage first) come before this refusal, and this refusal comes before any key
        // derivation, so a refused change costs no Argon2id run and the consented retry pays for them only once.
        using var plan = ProtectionPlanner.Plan(_vault, _change, deriveKey, beforeDerivation: () =>
        {
            if (unreadable.Length > 0 && !_change.DeleteUnreadableQuarantined)
            {
                throw new ProtectionChangeException(ProtectionRefusal.UnreadableQuarantined, objectIds: unreadable);
            }
        });

        // The repairs and deletions of a save, in the old epoch and in memory only; their result is moved to the new epoch.
        var changes = _vault.BeginChanges();
        foreach (var id in unreadable)
        {
            changes.DeleteQuarantined(id);
        }

        var saved = SaveEngine.Build(_vault, changes, _writer, options, shardsForReId: plan.ReId);

        using var vdk = SecretBuffer.Allocate(32);
        _random.Fill(vdk.Span);
        var addedIds = NewSlotIds(_random, _vault.KeyBlock.Core.Slots.Select(static s => s.SlotId), plan.AddedSlots.Count);
        using var built = BuildKeyBlock(plan, addedIds, vdk, saved.Report.SavedAt, deriveKey, maxKeyBlockLength);
        var outcome = !HasKeyBlockUnknowns(_vault.KeyBlock) ? KeyBlockUnknownsOutcome.None
            : _change.PurgeKeyBlockUnknowns ? KeyBlockUnknownsOutcome.Purged
            : built.UnknownsDropped ? KeyBlockUnknownsOutcome.DroppedOverLimit
            : KeyBlockUnknownsOutcome.Carried;

        using var map = plan.ReId ? new ReIdMap(built.KeyBlock.Core.Epoch, built.Keys.IdKey()) : null;
        var move = map is null ? Move(saved, built, oldDerived) : MoveReId(saved, built, oldDerived, map);
        var recipients = SealRecipients(plan, addedIds, built, saved.Report.SavedAt);
        move.AddHead(recipients.ObjectId, recipients.ChangeId, ObjectKind.EpochRecipients);
        var ownState = SealOwnState(move, built, map);
        var sealedInOrder = move.Sealed.Append(recipients.Sealed).Append(ownState).OrderBy(static s => s.ObjectId).ToArray();
        if (sealedInOrder.Length > maxObjects)
        {
            throw new ProtectionChangeException(ProtectionRefusal.TooManyObjects);
        }

        var assembled = alterSealed?.Invoke(sealedInOrder) ?? sealedInOrder;

        var headerBytes = new byte[VaultHeader.Length];
        built.Header.WriteTo(headerBytes);
        var manifest = VaultAssembler.BuildManifest(saved.Manifest.Info, headerBytes, built.KeyBlockBytes, assembled, []);
        var sealedManifest = VaultAssembler.SealManifest(built.Keys, built.KeyBlock.KeyBlockId, manifest, _random);
        byte[] bytes;
        using (var file = new MemoryStream())
        {
            VaultAssembler.Write(file, headerBytes, built.KeyBlockBytes, sealedManifest, assembled);
            bytes = file.ToArray();
        }

        var reopened = ReadBack(bytes, vdk);
        try
        {
            CheckReadBack(reopened, sealedInOrder, move.CarriedQuarantined);
            return new ProtectionBuild(bytes, reopened, Report(saved, built, move, recipients, sealedInOrder, plan, addedIds, outcome, map));
        }
        catch
        {
            reopened.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Builds the key block of the next epoch: kept slots rewrapped from their slot secrets, added slots derived from their
    /// passphrases, the previous links as read, and the new link signed with the current epoch key. The header keeps
    /// <c>format_minor</c> and the informational flags; no attribution is written. Unsigned unknown elements of the root, the
    /// <c>Lineage</c> container and the links are carried unless purged; the builder drops them all when they do not fit.
    /// </summary>
    private BuiltKeyBlock BuildKeyBlock(ProtectionPlan plan, Id16[] addedIds, SecretBuffer vdk, VaultTimestamp now, KdfFunction deriveKey, int maxKeyBlockLength)
    {
        var keyBlock = _vault.KeyBlock;
        var header = _vault.Header;
        var purge = _change.PurgeKeyBlockUnknowns;
        var links = purge
            ? keyBlock.Lineage.Select(static l => l.UnknownElements.Count == 0 ? l : l with { UnknownElements = [] }).ToArray()
            : keyBlock.Lineage;

        IReadOnlyList<Slot> CreateSlots(SlotBuildContext context)
        {
            var slots = new List<Slot>(plan.KeptSlots.Count + plan.AddedSlots.Count);
            foreach (var kept in plan.KeptSlots)
            {
                slots.Add(PassphraseSlot.CreateFromSecret(kept.SlotId, kept.KdfSalt, kept.Kdf, kept.Hint, kept.SlotSecret, context, _random));
            }

            for (var i = 0; i < plan.AddedSlots.Count; i++)
            {
                var spec = plan.AddedSlots[i];
                slots.Add(PassphraseSlot.Create(
                    addedIds[i],
                    spec.Passphrase,
                    spec.Hint,
                    spec.ResolvedKdf,
                    context.Vdk,
                    context.VaultId,
                    context.Epoch,
                    context.EpochVerifyKey.Span,
                    _random,
                    deriveKey: deriveKey));
            }

            return slots;
        }

        return KeyBlockBuilder.Build(
            header.VaultId,
            keyBlock.Core.Epoch + 1,
            now,
            vdk,
            CreateSlots,
            links,
            _oldKeys.EpochKey,
            plan.ReId,
            _random,
            header.FormatMinor,
            (ushort)(header.Flags & ~VaultHeader.AttributionFlag),
            purge ? [] : keyBlock.UnknownElements,
            purge ? [] : keyBlock.LineageUnknownElements,
            maxKeyBlockLength);
    }

    /// <summary>
    /// Reseals every object of the saved state under the new key block, except the epoch recipients and the writer's own state,
    /// which are rebuilt. Content objects and quarantined objects that authenticated keep their identifiers; derived-ID objects
    /// (shards, other devices' states, the re-ID key history) move to their new derived identifiers. Plaintexts and change
    /// identifiers never change. Quarantined objects at a derived identifier of the old epoch are dropped and reported.
    /// </summary>
    private Moved Move(SaveResult saved, BuiltKeyBlock built, IReadOnlySet<Id16> oldDerived)
    {
        var newKeys = built.Keys;
        var oldShards = new Dictionary<Id16, byte>(256);
        for (var shard = 0; shard <= byte.MaxValue; shard++)
        {
            oldShards[DerivedIds.DeletedShard(_oldKeys, (byte)shard)] = (byte)shard;
        }

        var ownOld = DerivedIds.DeviceState(_oldKeys, _writer.DeviceId);
        var quarantined = saved.Quarantined.ToDictionary(static q => q.ObjectId);
        var decoded = saved.Objects.ToDictionary(static o => o.ObjectId);
        var result = new Moved();
        foreach (var sealedObject in saved.SealedInOrder)
        {
            var id = sealedObject.ObjectId;
            if (id == ownOld)
            {
                result.OwnState = decoded[id];
                result.IdMap[id] = DerivedIds.DeviceState(newKeys, _writer.DeviceId);
                continue;
            }

            if (quarantined.TryGetValue(id, out var damaged))
            {
                if (oldDerived.Contains(id))
                {
                    result.Dropped.Add(new DroppedQuarantined(id, damaged.ChangeId, damaged.AuthenticationPassed));
                }
                else if (damaged.AuthenticationPassed)
                {
                    // Its contents may not parse, so they are carried exactly; it stays quarantined in the new file.
                    result.Add(Reseal(sealedObject, id, built), default);
                    result.CarriedQuarantined.Add(id);
                }
                else
                {
                    throw new InvalidOperationException("An unreadable quarantined object was neither deleted nor refused.");
                }

                continue;
            }

            var current = decoded[id];
            Id16? newId = current.Kind switch
            {
                ObjectKind.EpochRecipients => null,
                ObjectKind.ReIdKeyHistory => DerivedIds.ReIdKeyHistory(newKeys),
                ObjectKind.DeletedSetShard => DerivedIds.DeletedShard(newKeys, oldShards[id]),
                ObjectKind.DeviceState => DerivedIds.DeviceState(newKeys, current.Info.DeviceId),
                _ => id,
            };
            if (newId is not { } target)
            {
                continue;
            }

            result.Add(Reseal(sealedObject, target, built), current.Kind);
            if (target != id)
            {
                result.IdMap[id] = target;
            }
        }

        if (result.OwnState is null)
        {
            throw new InvalidOperationException("The saved state has no device state of the writer.");
        }

        return result;
    }

    /// <summary>
    /// Moves every object to a re-ID epoch. Content objects that decoded (Kinds 1 to 4 and 7, and unknown Kinds) are renamed
    /// through the mapping and their plaintexts mapped in place; quarantined objects that authenticated only get their header
    /// identifiers mapped. Other devices' states get their new derived identifiers, mapped change identifiers and plaintexts
    /// mapped in place. The writer's state, the epoch recipients and the shards are rebuilt; the re-ID key history gets a new
    /// version. Quarantined objects at a derived identifier of the old epoch are dropped and reported.
    /// </summary>
    private Moved MoveReId(SaveResult saved, BuiltKeyBlock built, IReadOnlySet<Id16> oldDerived, ReIdMap map)
    {
        var newKeys = built.Keys;
        var oldShards = new HashSet<Id16>(256);
        for (var shard = 0; shard <= byte.MaxValue; shard++)
        {
            oldShards.Add(DerivedIds.DeletedShard(_oldKeys, (byte)shard));
        }

        var ownOld = DerivedIds.DeviceState(_oldKeys, _writer.DeviceId);
        var quarantined = saved.Quarantined.ToDictionary(static q => q.ObjectId);
        var decoded = saved.Objects.ToDictionary(static o => o.ObjectId);
        var result = new Moved();
        SealedObject? oldHistory = null;
        foreach (var sealedObject in saved.SealedInOrder)
        {
            var id = sealedObject.ObjectId;
            if (id == ownOld)
            {
                result.OwnState = decoded[id];
                result.IdMap[id] = DerivedIds.DeviceState(newKeys, _writer.DeviceId);
                continue;
            }

            if (oldShards.Contains(id))
            {
                // Valid or damaged, every old shard is an input of the rebuild below.
                continue;
            }

            if (quarantined.TryGetValue(id, out var damaged))
            {
                if (oldDerived.Contains(id))
                {
                    result.Dropped.Add(new DroppedQuarantined(id, damaged.ChangeId, damaged.AuthenticationPassed));
                }
                else if (damaged.AuthenticationPassed)
                {
                    // Its contents may not parse, so only its header identifiers are mapped; it stays quarantined.
                    var target = map.MapId(id);
                    result.AddMapped(Reseal(sealedObject, target, built, map, mapPlaintext: false), default, sealedObject);
                    result.CarriedQuarantined.Add(target);
                }
                else
                {
                    throw new InvalidOperationException("An unreadable quarantined object was neither deleted nor refused.");
                }

                continue;
            }

            var current = decoded[id];
            switch (current.Kind)
            {
                case ObjectKind.EpochRecipients:
                    break;
                case ObjectKind.ReIdKeyHistory:
                    oldHistory = sealedObject;
                    break;
                case ObjectKind.DeviceState:
                    result.AddMapped(Reseal(sealedObject, DerivedIds.DeviceState(newKeys, current.Info.DeviceId), built, map), current.Kind, sealedObject);
                    break;
                case ObjectKind.DeletedSetShard:
                    throw new InvalidOperationException("A deleted-set shard sits outside the shard identifiers.");
                default:
                    result.AddMapped(Reseal(sealedObject, map.MapId(id), built, map), current.Kind, sealedObject);
                    break;
            }
        }

        if (result.OwnState is null)
        {
            throw new InvalidOperationException("The saved state has no device state of the writer.");
        }

        var history = SealHistory(oldHistory, built, map, saved.Report.SavedAt);
        result.Add(history.Sealed, ObjectKind.ReIdKeyHistory);
        result.NewVersions.Add(new ObjectChange(history.ObjectId, history.ChangeId));

        // The decoded copy holds every ID key of the history; only its sealed bytes are kept.
        DecodedContentWiper.Wipe(history);

        var work = saved.ReIdShards ?? throw new InvalidOperationException("The saved state has no shard inputs for the re-ID.");
        foreach (var shard in ShardRebuilder.Rebuild(work.Inputs, work.NewEntries, saved.Report.SavedAt, built.KeyBlock.Core.Created, map, oldDerived))
        {
            // Sealed with exactly the closed header the change identifier covers.
            var shardId = DerivedIds.DeletedShard(newKeys, shard.Shard);
            var sealedShard = VaultAssembler.SealObject(newKeys, built.KeyBlock.KeyBlockId, shardId, shard.ChangeId, shard.Info, shard.Body, [], _random);
            result.Add(sealedShard, ObjectKind.DeletedSetShard);
            result.NewVersions.Add(new ObjectChange(shardId, shard.ChangeId));
        }

        return result;
    }

    /// <summary>
    /// Seals the new version of the re-ID key history: the old entries (when there is a history) and the new epoch's ID key,
    /// Lamport one above the old version's (1 without one), the mapped old change identifier as the only ancestor, and a random
    /// change identifier. The old version's plaintext is mapped in place first, so carried unknown elements keep no old
    /// reference.
    /// </summary>
    private VaultObject SealHistory(SealedObject? oldHistory, BuiltKeyBlock built, ReIdMap map, VaultTimestamp now)
    {
        var epoch = built.KeyBlock.Core.Epoch;
        var newKey = built.Keys.IdKey();
        var keyBytes = newKey.Span.ToArray();
        newKey.Dispose();
        byte[]? plaintext = null;
        ReIdKeyHistoryBody? old = null;
        try
        {
            ObjectInfo info;
            ReIdKeyHistoryBody body;
            IReadOnlyList<TlvElement> unknownRoot;
            if (oldHistory is null)
            {
                info = new ObjectInfo(ObjectKind.ReIdKeyHistory, 1, _writer.DeviceId, now, [], null, _writer.WriterVersion, null);
                body = new ReIdKeyHistoryBody([new ReIdKeyEntry(epoch, keyBytes)]);
                unknownRoot = [];
            }
            else
            {
                if (!oldHistory.TryUnseal(_oldKeys, out plaintext))
                {
                    throw new InvalidOperationException("An object that authenticated on open no longer unseals.");
                }

                ReIdRewriter.MapInPlace(plaintext, map);
                var decoded = ObjectPlaintextCodec.Decode(plaintext);
                old = (ReIdKeyHistoryBody)BodyCodec.Decode(ObjectKind.ReIdKeyHistory, decoded.Body);
                var lamport = decoded.Info.Lamport >= FormatLimits.MaxLamport ? FormatLimits.MaxLamport : decoded.Info.Lamport + 1;
                info = decoded.Info with
                {
                    Lamport = lamport,
                    DeviceId = _writer.DeviceId,
                    ChangedAt = now,
                    Ancestors = [map.MapChange(oldHistory.ChangeId)],
                    WriterVersion = _writer.WriterVersion,
                };
                body = old with { Entries = [.. old.Entries, new ReIdKeyEntry(epoch, keyBytes)] };
                unknownRoot = decoded.UnknownRootElements;
            }

            return VaultAssembler.SealVersion(
                built.Keys,
                built.KeyBlock.KeyBlockId,
                DerivedIds.ReIdKeyHistory(built.Keys),
                Id16.Random(_random),
                info,
                body,
                unknownRoot,
                _random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);

            // The decoder copied every old ID key out of the plaintext; the new version shares those copies.
            foreach (var entry in old?.Entries ?? [])
            {
                if (MemoryMarshal.TryGetArray(entry.IdKey, out var segment))
                {
                    CryptographicOperations.ZeroMemory(segment.AsSpan());
                }
            }

            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    /// <summary>
    /// Unseals an object with the old keys and seals it under the new key block at <paramref name="objectId"/>. Without a
    /// mapping the plaintext and change identifier are unchanged. With one, the change identifier is mapped, and so is every
    /// reference in the plaintext unless <paramref name="mapPlaintext"/> is false (a quarantined object, whose contents may not
    /// parse).
    /// </summary>
    private SealedObject Reseal(SealedObject sealedObject, Id16 objectId, BuiltKeyBlock built, ReIdMap? map = null, bool mapPlaintext = true)
    {
        if (!sealedObject.TryUnseal(_oldKeys, out var plaintext))
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidOperationException("An object that authenticated on open no longer unseals.");
        }

        try
        {
            var changeId = sealedObject.ChangeId;
            if (map is not null)
            {
                changeId = map.MapChange(changeId);
                if (mapPlaintext)
                {
                    ReIdRewriter.MapInPlace(plaintext, map);
                }
            }

            return SealedObject.Seal(built.Keys, built.KeyBlock.KeyBlockId, objectId, changeId, plaintext, _random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Seals the epoch recipients of the new epoch as a new object: Lamport 1, no ancestors, a random change identifier, the new
    /// core digest and one entry per passphrase slot with its label.
    /// </summary>
    private VaultObject SealRecipients(ProtectionPlan plan, Id16[] addedIds, BuiltKeyBlock built, VaultTimestamp now)
    {
        var entries = plan.KeptSlots.Select(static k => new RecipientEntry(k.SlotId, k.Label))
            .Concat(plan.AddedSlots.Select((spec, i) => new RecipientEntry(addedIds[i], string.IsNullOrEmpty(spec.Label) ? null : spec.Label)))
            .OrderBy(static r => r.SlotId)
            .ToArray();
        var info = new ObjectInfo(ObjectKind.EpochRecipients, 1, _writer.DeviceId, now, [], null, _writer.WriterVersion, null);
        return VaultAssembler.SealVersion(
            built.Keys,
            built.KeyBlock.KeyBlockId,
            DerivedIds.EpochRecipients(built.Keys),
            Id16.Random(_random),
            info,
            new EpochRecipientsBody(built.KeyBlock.CoreDigest, entries),
            [],
            _random);
    }

    /// <summary>
    /// Seals the writer's state at its new derived identifier. The save step regenerated it (counter, Lamport, ancestors and
    /// repair); its epoch, heads digest and object count are set here for the new file. Under re-ID its references (the
    /// ancestors and the introduced pairs) are mapped in place; its own change identifier is new and stays as it is.
    /// </summary>
    private SealedObject SealOwnState(Moved move, BuiltKeyBlock built, ReIdMap? map)
    {
        var own = move.OwnState!;
        var heads = move.Heads.ToArray();
        var body = (DeviceStateBody)own.Body with
        {
            Epoch = built.KeyBlock.Core.Epoch,
            HeadsDigest = HeadsDigest.Compute(heads),
            ObjectCount = heads.LongCount(static h => h.Kind != ObjectKind.DeviceState),
        };
        var objectId = DerivedIds.DeviceState(built.Keys, _writer.DeviceId);
        if (map is null)
        {
            return VaultAssembler.SealObject(built.Keys, built.KeyBlock.KeyBlockId, objectId, own.ChangeId, own.Info, body, [], _random);
        }

        var plaintext = ObjectPlaintextCodec.Encode(own.Info, BodyCodec.Encode(body));
        try
        {
            ReIdRewriter.MapInPlace(plaintext, map);
            return SealedObject.Seal(built.Keys, built.KeyBlock.KeyBlockId, objectId, own.ChangeId, plaintext, _random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private UnlockedVault ReadBack(byte[] bytes, SecretBuffer vdk)
    {
        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            return VaultFile.ReadLocked(stream, _vault.Context).UnlockWithVdk(vdk);
        }
        catch (VaultFormatException ex)
        {
            throw new InvalidOperationException("The file of the new epoch did not read back; nothing was written.", ex);
        }
    }

    /// <summary>The objects moved to the new epoch.</summary>
    private sealed class Moved
    {
        private readonly List<(Id16 ObjectId, Id16 ChangeId, ObjectKind Kind)> _heads = [];

        public List<SealedObject> Sealed { get; } = [];

        public Dictionary<Id16, Id16> IdMap { get; } = [];

        public List<DroppedQuarantined> Dropped { get; } = [];

        /// <summary>Gets the authenticated quarantined objects carried into the new epoch; they read back as quarantined.</summary>
        public HashSet<Id16> CarriedQuarantined { get; } = [];

        public VaultObject? OwnState { get; set; }

        /// <summary>Gets the heads of the new file except the writer's state; quarantined objects have no Kind.</summary>
        public IEnumerable<(Id16 ObjectId, Id16 ChangeId, ObjectKind Kind)> Heads => _heads;

        /// <summary>Gets the new versions written besides the writer's state and the epoch recipients: under re-ID, the re-ID key history and the rebuilt shards.</summary>
        public List<ObjectChange> NewVersions { get; } = [];

        /// <summary>Gets the renaming of the objects a re-ID carried (old to new identifier); empty without re-ID.</summary>
        public Dictionary<Id16, Id16> ReIdObjects { get; } = [];

        /// <summary>Gets the renaming of the change identifiers of the objects a re-ID carried; empty without re-ID.</summary>
        public Dictionary<Id16, Id16> ReIdChanges { get; } = [];

        public void Add(SealedObject sealedObject, ObjectKind kind)
        {
            Sealed.Add(sealedObject);
            _heads.Add((sealedObject.ObjectId, sealedObject.ChangeId, kind));
        }

        /// <summary>Adds an object carried by a re-ID and records its renaming.</summary>
        public void AddMapped(SealedObject sealedObject, ObjectKind kind, SealedObject old)
        {
            Add(sealedObject, kind);
            IdMap[old.ObjectId] = sealedObject.ObjectId;
            ReIdObjects[old.ObjectId] = sealedObject.ObjectId;
            ReIdChanges[old.ChangeId] = sealedObject.ChangeId;
        }

        public void AddHead(Id16 objectId, Id16 changeId, ObjectKind kind) => _heads.Add((objectId, changeId, kind));
    }
}

/// <summary>The verified result of a ChangeProtection before it is written.</summary>
/// <param name="Bytes">The complete new file.</param>
/// <param name="Vault">The vault read back from <paramref name="Bytes"/> with the new data key.</param>
/// <param name="Report">The report, without the backup outcome.</param>
internal sealed record ProtectionBuild(byte[] Bytes, UnlockedVault Vault, ProtectionChangeReport Report);
