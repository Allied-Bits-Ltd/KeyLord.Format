// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
using KeyLord.Format.Attachments;
using KeyLord.Format.Catalog;
using KeyLord.Format.Crypto;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.ReId;
using KeyLord.Format.Tlv;

/// <summary>
/// Builds the complete next state of a vault from a change set: the new and changed objects, the device state of the writer,
/// the manifest and the file layout. It never touches the vault; the caller writes the result and commits it.
/// </summary>
internal sealed partial class SaveEngine
{
    private static readonly TimeSpan GoneDevicePruneAge = TimeSpan.FromDays(180);

    private readonly UnlockedVault _vault;
    private readonly VaultKeys _keys;
    private readonly Id16 _keyBlockId;
    private readonly WriterIdentity _writer;
    private readonly SaveOptions _options;
    private readonly CardCatalog _catalog;
    private readonly IRandomSource _random;
    private readonly DateTimeOffset _clock;
    private readonly List<Id16> _devicesNoticedAbsent = [];
    private readonly VaultTimestamp _now;
    private readonly Dictionary<Id16, VaultObject> _stored;
    private readonly Dictionary<Id16, SealedObject> _sealed;
    private readonly HashSet<Id16> _quarantined;
    private readonly Dictionary<Id16, List<Id16>> _children = [];
    private readonly Dictionary<Id16, Pending> _pending = [];
    private readonly List<Id16> _order = [];
    private readonly Dictionary<Id16, VaultObject> _removedChunks = [];
    private readonly Dictionary<Id16, QuarantinedObject> _removedQuarantined = [];
    private readonly List<RepairNotice> _repairs = [];
    private readonly List<HistoryTrim> _historyTrims = [];
    private readonly HashSet<Id16> _repaired = [];
    private readonly SortedSet<Id16> _liveInSalvagedEntries = [];
    private readonly Id16 _ownStateId;
    private readonly bool _shardsForReId;
    private IReadOnlySet<Id16>? _derivedIds;
    private bool _ownCounterAtCap;

    private SaveEngine(UnlockedVault vault, WriterIdentity writer, SaveOptions options, bool shardsForReId)
    {
        _shardsForReId = shardsForReId;
        _vault = vault;
        _keys = vault.Keys;
        _keyBlockId = vault.KeyBlock.KeyBlockId;
        _writer = writer;
        _options = options;
        _catalog = options.Catalog ?? CardCatalog.Default;
        _random = vault.Context.Random;
        _clock = vault.Context.Time.GetUtcNow();
        _now = VaultTimestamp.FromDateTimeOffset(_clock);
        _sealed = vault.SealedInOrder.ToDictionary(static s => s.ObjectId);
        _quarantined = vault.Quarantined.Select(static q => q.ObjectId).ToHashSet();
        _ownStateId = DerivedIds.DeviceState(_keys, writer.DeviceId);
        _stored = new Dictionary<Id16, VaultObject>(vault.Objects.Count);
        foreach (var stored in vault.Objects)
        {
            // The sealed bytes the vault read or wrote are the only source of truth for an unchanged object.
            if (!_sealed.TryGetValue(stored.ObjectId, out var sealedObject) || sealedObject.ChangeId != stored.ChangeId)
            {
                throw new InvalidOperationException("The vault's objects do not match its sealed objects.");
            }

            _stored.Add(stored.ObjectId, stored);

            // The object at this device's state identifier is never part of the tree here: whatever sits there is replaced
            // by the device state, so a cascade must not reach it.
            if (stored.Info.Parent is { } parent && stored.ObjectId != _ownStateId)
            {
                AddChild(parent, stored.ObjectId);
            }
        }
    }

    /// <summary>Checks the object cap.</summary>
    /// <param name="objectCountAfterSave">The number of objects the file would hold, the manifest excluded.</param>
    /// <exception cref="EditRefusedException">More than 500,000 objects (<see cref="EditRefusal.TooManyObjects"/>).</exception>
    internal static void CheckObjectCount(int objectCountAfterSave)
    {
        if (objectCountAfterSave > FormatLimits.MaxObjects)
        {
            throw new EditRefusedException(EditRefusal.TooManyObjects);
        }
    }

    /// <summary>Builds the next state of the vault. Nothing is written and the vault is not changed.</summary>
    /// <param name="vault">The vault.</param>
    /// <param name="changes">The change set of this vault.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="options">Device-local state.</param>
    /// <param name="shardsForReId">
    /// True for a ChangeProtection that re-IDs the vault: no shard version is built; the shards are described instead as the
    /// inputs and new entries of their rebuild (<see cref="SaveResult.ReIdShards"/>), and damaged shards are reported as repaired.
    /// </param>
    /// <returns>The next state.</returns>
    /// <exception cref="EditRefusedException">A change is not allowed.</exception>
    internal static SaveResult Build(UnlockedVault vault, VaultChangeSet changes, WriterIdentity writer, SaveOptions options, bool shardsForReId = false)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(changes);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(options);
        if (!ReferenceEquals(changes.Vault, vault))
        {
            throw new ArgumentException("The change set belongs to another vault.", nameof(changes));
        }

        if (!vault.IsLineageFullyVerified)
        {
            throw new EditRefusedException(EditRefusal.LineageNotVerified);
        }

        if (changes.IsSaved)
        {
            throw new InvalidOperationException("The change set has already been saved; begin a new one.");
        }

        writer.Validate();
        NewVaultSpec.CheckString(changes.VaultName, nameof(changes.VaultName));
        var engine = new SaveEngine(vault, writer, options, shardsForReId);
        foreach (var operation in changes.Operations)
        {
            engine.Apply(operation);
        }

        return engine.Finish(changes.VaultName);
    }

    /// <summary>
    /// Gets the identifiers derived from the current epoch that this device can compute; computed on first use, because it
    /// costs a few hundred HMACs.
    /// </summary>
    private IReadOnlySet<Id16> DerivedIdentifiers => _derivedIds ??= DerivedIdSet.For(_keys, _vault, _writer.DeviceId);

    private static EditRefusedException Refused(EditRefusal reason, Id16 objectId) => new(reason, objectId);

    private static byte FirstByte(Id16 id)
    {
        Span<byte> bytes = stackalloc byte[16];
        id.WriteTo(bytes);
        return bytes[0];
    }

    private void Apply(ChangeOperation operation)
    {
        switch (operation)
        {
            case AddOperation add:
                RequireSuitableParent(add.Body.Kind, add.Parent, add.ObjectId);
                var body = add.Body;
                if (body is RecordBody record)
                {
                    if (RecordChangeLog.HasUndecodableKeyValue(null, record, _catalog))
                    {
                        throw Refused(EditRefusal.UndecodableKeyValue, add.ObjectId);
                    }

                    // A new record starts with empty logs; the caller's are ignored.
                    body = RecordChangeLog.ForNewRecord(record);
                }

                AddPending(new Pending(add.ObjectId, null, body.Kind, body, add.Parent));
                break;
            case AddAttachmentOperation add:
                RequireSuitableParent(ObjectKind.Attachment, add.RecordId, add.ObjectId);
                var placeholder = new AttachmentBody(add.Name, 0, new byte[32], [], add.MediaType, _now);
                AddPending(new Pending(add.ObjectId, null, ObjectKind.Attachment, placeholder, add.RecordId) { Content = add.Content });
                break;
            case UpdateOperation update:
                ApplyUpdate(update);
                break;
            case MoveOperation move:
                ApplyMove(move);
                break;
            case DeleteOperation delete:
                ApplyDelete(delete.ObjectId);
                break;
            case ReplaceContentOperation replace:
                ApplyReplace(replace);
                break;
            case DeleteQuarantinedOperation deleteQuarantined:
                ApplyDeleteQuarantined(deleteQuarantined.ObjectId);
                break;
            default:
                throw new InvalidOperationException("Unknown change.");
        }
    }

    private void ApplyUpdate(UpdateOperation update)
    {
        var id = update.ObjectId;
        var kind = RequireLive(id);
        if (!ObjectKindRules.IsKnown(kind) || ObjectKindRules.IsDerivedId(kind) || kind == ObjectKind.AttachmentChunk)
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        RequireEditableData(id);
        if (update.Body.Kind != kind)
        {
            throw Refused(EditRefusal.KindChange, id);
        }

        var pending = Edit(id);
        if (update.Body is not RecordBody edited)
        {
            pending.Body = update.Body;
            return;
        }

        // A record edit is compared with the stored version, never with an earlier edit in this change set, so several updates of
        // one record log the net change once. A record added in this change set has no stored version: it is written as a new
        // record, with empty logs. New or changed key values must decode, and the logs are written here, never taken from the
        // caller.
        var stored = pending.Stored?.Body as RecordBody;
        if (RecordChangeLog.HasUndecodableKeyValue(stored, edited, _catalog))
        {
            throw Refused(EditRefusal.UndecodableKeyValue, id);
        }

        pending.Body = stored is null ? RecordChangeLog.ForNewRecord(edited) : RecordChangeLog.Apply(stored, edited, _catalog, _now);
    }

    private void ApplyMove(MoveOperation move)
    {
        var id = move.ObjectId;
        var kind = RequireLive(id);
        if (kind is not (ObjectKind.Folder or ObjectKind.Record or ObjectKind.Attachment))
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        RequireEditableData(id);
        RequireSuitableParent(kind, move.NewParent, id);

        // A folder must not end up below itself.
        var visited = new HashSet<Id16>();
        for (var current = move.NewParent; current is { } ancestor && visited.Add(ancestor); current = CurrentParent(ancestor))
        {
            if (ancestor == id)
            {
                throw Refused(EditRefusal.UnsuitableParent, id);
            }
        }

        var pending = Edit(id);
        if (pending.Parent is { } oldParent)
        {
            RemoveChild(oldParent, id);
        }

        pending.Parent = move.NewParent;
        if (move.NewParent is { } newParent)
        {
            AddChild(newParent, id);
        }
    }

    private void ApplyDelete(Id16 id)
    {
        var kind = RequireLive(id);
        if (!ObjectKindRules.CanBeTombstoned(kind))
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        // Every descendant along Parent, of any Kind. Quarantined objects are not in the index: their Parent is not trusted.
        var queue = new Queue<Id16>();
        var visited = new HashSet<Id16> { id };
        queue.Enqueue(id);
        var subtree = new List<Id16>();
        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            subtree.Add(current);
            if (_children.TryGetValue(current, out var below))
            {
                foreach (var child in below)
                {
                    if (visited.Add(child))
                    {
                        queue.Enqueue(child);
                    }
                }
            }
        }

        foreach (var current in subtree)
        {
            if (_pending.TryGetValue(current, out var pending) && pending.Stored is null)
            {
                // Added in this change set: it is simply not written.
                _pending.Remove(current);
                _order.Remove(current);
                continue;
            }

            if (_removedChunks.ContainsKey(current) || !_stored.TryGetValue(current, out var stored))
            {
                continue;
            }

            var currentKind = pending?.Kind ?? stored.Kind;
            if (currentKind == ObjectKind.AttachmentChunk)
            {
                RemoveChunk(stored);
            }
            else if (currentKind != ObjectKind.Tombstone && ObjectKindRules.CanBeTombstoned(currentKind))
            {
                // Tombstoning is not a body edit: neither the Kind nor the amount of unknown data limits it.
                var tombstone = Edit(current);
                tombstone.Kind = ObjectKind.Tombstone;
                tombstone.Body = new TombstoneBody(_now, stored.Kind);
                tombstone.Content = null;
            }
        }
    }

    private void ApplyReplace(ReplaceContentOperation replace)
    {
        var id = replace.ObjectId;
        if (RequireLive(id) != ObjectKind.Attachment)
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        RequireEditableData(id);
        if (_stored.ContainsKey(id) && _children.TryGetValue(id, out var below))
        {
            foreach (var child in below.ToArray())
            {
                if (_stored.TryGetValue(child, out var chunk) && chunk.Kind == ObjectKind.AttachmentChunk && !_pending.ContainsKey(child))
                {
                    RemoveChunk(chunk);
                }
            }
        }

        Edit(id).Content = replace.Content;
    }

    /// <summary>
    /// Removes a quarantined content object with the user's consent; it goes into the deleted set. Nothing below it is deleted,
    /// except the decoded chunks whose parent it is, which leave the file and go into the deleted set too.
    /// </summary>
    private void ApplyDeleteQuarantined(Id16 id)
    {
        // Derived identifiers are never entered in the deleted set, whatever sits at them.
        if (DerivedIdentifiers.Contains(id))
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        if (!_quarantined.Contains(id) || _removedQuarantined.ContainsKey(id))
        {
            throw Refused(EditRefusal.UnknownObject, id);
        }

        // Only content objects: a readable Kind of a tombstone or a derived-ID Kind is refused. An unreadable Kind is allowed.
        var quarantined = _vault.Quarantined.First(q => q.ObjectId == id);
        if (ReadableKind(quarantined) is ObjectKind.Tombstone or ObjectKind.DeletedSetShard or ObjectKind.DeviceState
            or ObjectKind.EpochRecipients or ObjectKind.ReIdKeyHistory)
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        _removedQuarantined.Add(id, quarantined);
        if (_children.TryGetValue(id, out var below))
        {
            foreach (var child in below.ToArray())
            {
                if (!_removedChunks.ContainsKey(child) && _stored.TryGetValue(child, out var chunk) && chunk.Kind == ObjectKind.AttachmentChunk)
                {
                    RemoveChunk(chunk);
                }
            }
        }
    }

    private SaveResult Finish(string? vaultName)
    {
        var introduced = new List<IntroducedPair>();
        var changed = new Dictionary<Id16, VaultObject>();
        foreach (var id in _order)
        {
            var pending = _pending[id];
            var chunks = new List<VaultObject>();
            var body = pending.Kind == ObjectKind.Attachment ? AttachmentBodyFor(pending, chunks) : pending.Body;
            var version = Seal(pending.Stored, id, pending.Kind, body, pending.Parent);
            changed.Add(id, version);
            introduced.Add(new IntroducedPair(id, version.ChangeId));
            foreach (var chunk in chunks)
            {
                changed.Add(chunk.ObjectId, chunk);
                introduced.Add(new IntroducedPair(chunk.ObjectId, chunk.ChangeId));
            }
        }

        // Shards are derived-ID objects (Kind 5): an ObjectRef never names them, so they are not listed as introduced. A shard
        // to which nothing is added is copied verbatim; a damaged one is repaired at every save. Under re-ID no version is built
        // here: the shards are rebuilt in the new epoch from the inputs collected instead.
        var reIdShards = _shardsForReId ? CollectReIdShards() : null;
        foreach (var shard in _shardsForReId ? [] : BuildShards())
        {
            changed.Add(shard.ObjectId, shard);
        }

        // The device state is regenerated below. When it is damaged (quarantined, over the unknown-data limit, or replaced by an
        // object of another Kind), it is repaired rather than refused.
        var stateId = _ownStateId;

        // The file after the save: unchanged objects (quarantined ones included) as stored, then the new versions.
        var sealedAfter = new Dictionary<Id16, SealedObject>(_sealed);
        foreach (var id in _removedChunks.Keys.Concat(_removedQuarantined.Keys))
        {
            sealedAfter.Remove(id);
        }

        foreach (var (id, version) in changed)
        {
            sealedAfter[id] = version.Sealed;
        }

        CheckObjectCount(sealedAfter.Count + (sealedAfter.ContainsKey(stateId) ? 0 : 1));

        var kinds = new Dictionary<Id16, ObjectKind>(_stored.Count);
        foreach (var (id, stored) in _stored)
        {
            kinds[id] = stored.Kind;
        }

        foreach (var (id, version) in changed)
        {
            kinds[id] = version.Kind;
        }

        var heads = sealedAfter.Values
            .Where(s => s.ObjectId != stateId)
            .Select(s => (s.ObjectId, s.ChangeId, kinds.TryGetValue(s.ObjectId, out var kind) ? kind : default))
            .ToArray();
        var stateObject = BuildOwnState(heads, introduced);
        changed[stateId] = stateObject;
        sealedAfter[stateId] = stateObject.Sealed;

        var sealedInOrder = sealedAfter.Values.OrderBy(static s => s.ObjectId).ToArray();
        var objects = _stored.Values
            .Where(o => !changed.ContainsKey(o.ObjectId) && !_removedChunks.ContainsKey(o.ObjectId))
            .Concat(changed.Values)
            .OrderBy(static o => o.ObjectId)
            .ToArray();

        // The manifest is regenerated from scratch: unknown elements of the stored one are not carried (spec section 4).
        var info = new ManifestInfo(NextRevision(_vault.Manifest.Revision), _now, _writer.WriterName, _writer.DeviceId, vaultName);
        var manifest = VaultAssembler.BuildManifest(info, _vault.HeaderBytes, _vault.KeyBlockBytes, sealedInOrder, []);
        var sealedManifest = VaultAssembler.SealManifest(_keys, _keyBlockId, manifest, _random);
        var report = new SaveReport(
            _vault.KeyBlock.Lineage[^1].Identity,
            _keyBlockId,
            _now,
            changed.Values.Select(static v => new ObjectChange(v.ObjectId, v.ChangeId)).OrderBy(static c => c.ObjectId).ToArray(),
            sealedInOrder.Select(static s => new ObjectChange(s.ObjectId, s.ChangeId)).ToArray())
        {
            DevicesNoticedAbsent = _devicesNoticedAbsent.Order().ToArray(),
            Repairs = _repairs.ToArray(),
            HistoryTrims = _historyTrims.OrderBy(static t => t.ObjectId).ToArray(),
            OwnCounterAtCap = _ownCounterAtCap,
            OwnCounter = ((DeviceStateBody)stateObject.Body).Counter,
            OwnStateChangeId = stateObject.ChangeId,
            LiveObjectsInSalvagedEntries = _liveInSalvagedEntries.ToArray(),
        };
        var quarantinedAfter = _vault.Quarantined
            .Where(q => !_repaired.Contains(q.ObjectId) && !_removedQuarantined.ContainsKey(q.ObjectId))
            .ToArray();
        return new SaveResult(manifest, sealedManifest, sealedInOrder, objects, UnlockedVault.BuildTree(objects), report, quarantinedAfter)
        {
            ReIdShards = reIdShards,
        };
    }

    private AttachmentBody AttachmentBodyFor(Pending pending, List<VaultObject> chunks)
    {
        var body = (AttachmentBody)pending.Body;
        if (pending.Content is null)
        {
            // The content stays as stored; only the descriptive fields come from the change set.
            var stored = (AttachmentBody)pending.Stored!.Body;
            return body with
            {
                Size = stored.Size,
                Sha256 = stored.Sha256,
                Chunks = stored.Chunks,
                ChunkListUnknownElements = stored.ChunkListUnknownElements,
            };
        }

        var ids = new List<Id16>();
        using var reader = new AttachmentChunkReader(new NonClosingStream(pending.Content.Open()));
        var index = 0L;
        foreach (var data in reader.ReadChunks())
        {
            try
            {
                var chunkId = NewObjectId();
                var info = new ObjectInfo(ObjectKind.AttachmentChunk, 1, _writer.DeviceId, _now, [], pending.Id, null, null);
                chunks.Add(VaultAssembler.SealVersion(_keys, _keyBlockId, chunkId, Id16.Random(_random), info, new ChunkBody(index++, data), [], _random));
                ids.Add(chunkId);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }

        return body with { Size = reader.Size, Sha256 = reader.Sha256, Chunks = ids, ChunkListUnknownElements = [] };
    }

    /// <summary>
    /// Advances <c>Merged</c> for every other device whose state this device holds completely, and prunes entries of devices
    /// whose state has been gone for 180 days.
    /// </summary>
    private MergedEntry[] ComputeMerged(DeviceStateBody? previous)
    {
        // Unknown elements of the entries are not carried: the state is regenerated from scratch.
        var merged = new Dictionary<Id16, MergedEntry>();
        foreach (var entry in previous?.Merged ?? [])
        {
            merged[entry.DeviceId] = new MergedEntry(entry.DeviceId, entry.Counter);
        }

        DeletedSetView? deleted = null;
        foreach (var other in _stored.Values)
        {
            if (other.Body is not DeviceStateBody state || other.Info.DeviceId == _writer.DeviceId)
            {
                continue;
            }

            var device = other.Info.DeviceId;
            var known = merged.GetValueOrDefault(device);
            if (known is not null && known.Counter >= state.Counter)
            {
                continue;
            }

            deleted ??= new DeletedSetView(_stored.Values, DerivedIdentifiers);
            if (state.IntroducedTruncated || state.Introduced.All(p => Holds(p, deleted)))
            {
                merged[device] = known is null ? new MergedEntry(device, state.Counter) : known with { Counter = state.Counter };
            }
        }

        foreach (var device in merged.Keys.ToArray())
        {
            if (_sealed.ContainsKey(DerivedIds.DeviceState(_keys, device)))
            {
                continue;
            }

            if (_options.DeviceStateGoneSince?.Invoke(device) is not { } goneSince)
            {
                // No record yet: keep the entry and let the caller store the save time as the first-noticed time.
                _devicesNoticedAbsent.Add(device);
            }
            else if (_clock - goneSince >= GoneDevicePruneAge)
            {
                merged.Remove(device);
            }
        }

        return merged.Values.OrderBy(static m => m.DeviceId).ToArray();
    }

    /// <summary>
    /// Tells whether this device holds a change: as the head or an ancestor of the object, or the object as deleted. A
    /// deleted-set entry for a derived identifier does not count.
    /// </summary>
    private bool Holds(IntroducedPair pair, DeletedSetView deleted)
    {
        if (_stored.TryGetValue(pair.Object, out var stored))
        {
            return stored.ChangeId == pair.Change || stored.Info.Ancestors.Contains(pair.Change);
        }

        if (_quarantined.Contains(pair.Object))
        {
            return _sealed[pair.Object].ChangeId == pair.Change;
        }

        return deleted.Contains(pair.Object);
    }

    /// <summary>
    /// Seals a new version: a new object when <paramref name="stored"/> is null, otherwise an edit of it. With
    /// <paramref name="clampLamport"/>, a clock that cannot advance stays at its maximum instead of refusing the save; shards use
    /// this, because a shard is never a reason to refuse a save.
    /// </summary>
    private VaultObject Seal(VaultObject? stored, Id16 id, ObjectKind kind, IObjectBody body, Id16? parent, bool clampLamport = false)
    {
        ObjectInfo info;
        IReadOnlyList<TlvElement> unknownRoot;
        if (stored is null)
        {
            info = new ObjectInfo(kind, 1, _writer.DeviceId, _now, [], parent, _writer.WriterVersion, null);
            unknownRoot = [];
        }
        else
        {
            // Only a valid stored version is a predecessor; a quarantined one never is.
            if (!_quarantined.Contains(id)
                && !ObjectKindRules.IsAllowedSuccessor(stored.Kind, kind, (body as TombstoneBody)?.PreviousKind))
            {
                throw new InvalidOperationException("A new version may not change the Kind of an object.");
            }

            var seen = _options.HighestSeenLamport?.Invoke(id) ?? stored.Info.Lamport;
            var basis = Math.Max(stored.Info.Lamport, seen);
            if (basis >= FormatLimits.MaxLamport && !clampLamport)
            {
                throw Refused(EditRefusal.LamportOverflow, id);
            }

            info = stored.Info with
            {
                Kind = kind,
                Lamport = NextLamport(basis),
                DeviceId = _writer.DeviceId,
                ChangedAt = _now,
                Ancestors = new[] { stored.ChangeId }.Concat(stored.Info.Ancestors ?? []).Take(FormatLimits.MaxAncestors).ToArray(),
                Parent = parent,
                WriterVersion = _writer.WriterVersion,
                UnknownElements = stored.Info.UnknownElements ?? [],
            };
            unknownRoot = stored.UnknownRootElements ?? [];
        }

        if (body is RecordBody record)
        {
            body = FitObjectLimit(id, record, info, unknownRoot);
        }

        return VaultAssembler.SealVersion(_keys, _keyBlockId, id, Id16.Random(_random), info, body, unknownRoot, _random);
    }

    /// <summary>
    /// Keeps a record version within the object limit, after its change log was written: drops its oldest history items that
    /// hold group values or key text and reports how many, or refuses the edit when it does not fit even without them.
    /// </summary>
    private RecordBody FitObjectLimit(Id16 id, RecordBody record, ObjectInfo info, IReadOnlyList<TlvElement> unknownRoot)
    {
        var trimmed = HistoryTrimmer.TrimKeyHistory(record, r => VaultAssembler.UnpaddedPlaintextLength(info, r, unknownRoot), out var dropped)
            ?? throw Refused(EditRefusal.RecordTooLarge, id);
        if (dropped > 0)
        {
            _historyTrims.Add(new HistoryTrim(id, dropped));
        }

        return trimmed;
    }

    private Id16 NewObjectId()
    {
        Id16 id;
        do
        {
            id = Id16.NewUuidV4(_random);
        }
        while (_sealed.ContainsKey(id) || _pending.ContainsKey(id) || _vault.HoldsObject(id));

        return id;
    }

    /// <summary>Returns the Kind of a live object as it stands in this save, or refuses the change.</summary>
    private ObjectKind RequireLive(Id16 id)
    {
        if (_quarantined.Contains(id))
        {
            // Only a quarantined content object refuses as quarantined; one at a derived identifier is not editable at all.
            throw Refused(
                _removedQuarantined.ContainsKey(id) ? EditRefusal.UnknownObject
                : DerivedIdentifiers.Contains(id) ? EditRefusal.NotEditableKind
                : EditRefusal.QuarantinedObject,
                id);
        }

        // Whatever sits at this device's state identifier is replaced by the device state.
        if (id == _ownStateId)
        {
            throw Refused(EditRefusal.NotEditableKind, id);
        }

        return LiveKind(id) ?? throw Refused(EditRefusal.UnknownObject, id);
    }

    private ObjectKind? LiveKind(Id16 id)
    {
        if (id == _ownStateId)
        {
            return null;
        }

        ObjectKind kind;
        if (_pending.TryGetValue(id, out var pending))
        {
            kind = pending.Kind;
        }
        else if (!_removedChunks.ContainsKey(id) && _stored.TryGetValue(id, out var stored))
        {
            kind = stored.Kind;
        }
        else
        {
            return null;
        }

        return kind == ObjectKind.Tombstone ? null : kind;
    }

    private Id16? CurrentParent(Id16 id)
        => _pending.TryGetValue(id, out var pending) ? pending.Parent : _stored.GetValueOrDefault(id)?.Info.Parent;

    private void RequireEditableData(Id16 id)
    {
        if (_stored.TryGetValue(id, out var stored) && stored.UnknownBytes > FormatLimits.MaxUnknownBytesPerObject)
        {
            throw Refused(EditRefusal.UnknownDataTooLarge, id);
        }
    }

    private void RequireSuitableParent(ObjectKind kind, Id16? parent, Id16 objectId)
    {
        var required = kind == ObjectKind.Attachment ? ObjectKind.Record : ObjectKind.Folder;
        if (parent is null)
        {
            if (kind == ObjectKind.Attachment)
            {
                throw Refused(EditRefusal.UnsuitableParent, objectId);
            }

            return;
        }

        if (_quarantined.Contains(parent.Value) || LiveKind(parent.Value) != required)
        {
            throw Refused(EditRefusal.UnsuitableParent, objectId);
        }
    }

    /// <summary>Returns the pending version of a stored or new object, creating an edit of the stored version if needed.</summary>
    private Pending Edit(Id16 id)
    {
        if (_pending.TryGetValue(id, out var pending))
        {
            return pending;
        }

        var stored = _stored[id];
        pending = new Pending(id, stored, stored.Kind, stored.Body, stored.Info.Parent);
        _pending.Add(id, pending);
        _order.Add(id);
        return pending;
    }

    private void AddPending(Pending pending)
    {
        _pending.Add(pending.Id, pending);
        _order.Add(pending.Id);
        if (pending.Parent is { } parent)
        {
            AddChild(parent, pending.Id);
        }
    }

    private void RemoveChunk(VaultObject chunk)
    {
        _removedChunks[chunk.ObjectId] = chunk;
        if (chunk.Info.Parent is { } parent)
        {
            RemoveChild(parent, chunk.ObjectId);
        }
    }

    private void AddChild(Id16 parent, Id16 child)
    {
        if (!_children.TryGetValue(parent, out var list))
        {
            _children[parent] = list = [];
        }

        list.Add(child);
    }

    private void RemoveChild(Id16 parent, Id16 child)
    {
        if (_children.TryGetValue(parent, out var list))
        {
            list.Remove(child);
        }
    }

    /// <summary>The next version of one object in this save.</summary>
    private sealed class Pending(Id16 id, VaultObject? stored, ObjectKind kind, IObjectBody body, Id16? parent)
    {
        public Id16 Id { get; } = id;

        /// <summary>Gets the stored version this edits; null for a new object.</summary>
        public VaultObject? Stored { get; } = stored;

        public ObjectKind Kind { get; set; } = kind;

        public IObjectBody Body { get; set; } = body;

        public Id16? Parent { get; set; } = parent;

        /// <summary>Gets or sets the new content of an attachment; null keeps the stored content.</summary>
        public AttachmentContent? Content { get; set; }
    }

    /// <summary>Hands a caller's stream to a reader that disposes it, without closing it.</summary>
    private sealed class NonClosingStream(Stream inner) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) => inner.Read(buffer);

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

/// <summary>The complete next state of a vault, built by <see cref="SaveEngine"/>.</summary>
/// <param name="Manifest">The manifest.</param>
/// <param name="SealedManifest">The sealed manifest.</param>
/// <param name="SealedInOrder">The sealed objects, ascending by identifier, quarantined ones included.</param>
/// <param name="Objects">The decoded objects, ascending by identifier.</param>
/// <param name="Tree">The tree view of the objects.</param>
/// <param name="Report">What the save wrote and saw; handed to the caller once the write succeeded.</param>
/// <param name="Quarantined">The quarantined objects after the save: those before it, without the repaired ones.</param>
internal sealed record SaveResult(
    Manifest Manifest,
    SealedObject SealedManifest,
    IReadOnlyList<SealedObject> SealedInOrder,
    IReadOnlyList<VaultObject> Objects,
    VaultTree Tree,
    SaveReport Report,
    IReadOnlyList<QuarantinedObject> Quarantined)
{
    /// <summary>
    /// Gets the inputs and new entries of the shard rebuild of a ChangeProtection that re-IDs the vault; null for any other save.
    /// When it is set, the result holds no new shard version and the old shards stay in it unchanged.
    /// </summary>
    public ReIdShardWork? ReIdShards { get; init; }
}

/// <summary>What the shards of a re-ID epoch are rebuilt from. Every identifier is unmapped.</summary>
/// <param name="Inputs">
/// One input per old shard: each valid shard as it is, and one per damaged shard (its last valid version held and what was
/// salvaged), or that valid version when the salvage adds nothing.
/// </param>
/// <param name="NewEntries">The entries added by this change: deleted quarantined content objects and the chunks deleted with them.</param>
internal sealed record ReIdShardWork(IReadOnlyList<ShardInput> Inputs, IReadOnlyList<DeletedEntry> NewEntries);
