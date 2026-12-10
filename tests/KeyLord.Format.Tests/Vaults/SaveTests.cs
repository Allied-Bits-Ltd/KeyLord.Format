// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using KeyLord.Format.Attachments;
using KeyLord.Format.Crypto;
using KeyLord.Format.IO;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class SaveTests
{
    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    private static readonly Id16 OtherDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000002");

    [Fact]
    public void Save_EmptyChangeSet_HeaderKeyBlockIdentical_RevisionPlus1_CounterPlus1()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);

        var saved = SaveBytes(vault, vault.BeginChanges());

        var prefix = PrefixLength(file);
        Assert.Equal(file.AsSpan(0, prefix).ToArray(), saved.AsSpan(0, prefix).ToArray());
        Assert.Equal(2, vault.Manifest.Revision);
        using var reopened = Open(saved);
        Assert.Equal(2, reopened.Manifest.Revision);
        Assert.Equal(Now, reopened.Manifest.SavedAt);
        Assert.Equal(TestVaults.WriterName, reopened.Manifest.Writer);
        Assert.Equal(TestVaults.DeviceId, reopened.Manifest.WriterDeviceId);
        Assert.Equal(2, OwnState(reopened).Counter);
        Assert.Equal(2, OwnState(vault).Counter);
    }

    [Fact]
    public void Save_ManifestRevisionAtInt64Max_SavesAndStaysAtMax()
    {
        using var tv = TestVaults.Build();
        tv.ManifestInfo = new ManifestInfo(long.MaxValue, Now, TestVaults.WriterName, OtherDevice, tv.Options.VaultName);
        using var vault = Open(tv.ToBytes());
        Assert.Equal(long.MaxValue, vault.Manifest.Revision);

        var saved = SaveBytes(vault, vault.BeginChanges());

        Assert.Equal(long.MaxValue, vault.Manifest.Revision);
        using var reopened = Open(saved);
        Assert.Equal(long.MaxValue, reopened.Manifest.Revision);
        using var again = Open(SaveBytes(reopened, reopened.BeginChanges()));
        Assert.Equal(long.MaxValue, again.Manifest.Revision);
    }

    [Fact]
    public void Save_ManifestUnknownElements_NotCarried()
    {
        using var tv = TestVaults.Build();
        tv.ManifestInfo = new ManifestInfo(1, Now, TestVaults.WriterName, TestVaults.DeviceId, tv.Options.VaultName)
        {
            UnknownElements = [TlvElement.OfBytes(0x8410, new byte[] { 5, 5 })],
        };
        tv.ManifestUnknownElements = [TlvElement.OfBytes(0x8400, new byte[] { 4, 4 })];
        using var vault = Open(tv.ToBytes());
        Assert.Single(vault.FullManifest.UnknownElements);
        Assert.Single(vault.Manifest.UnknownElements);

        var saved = SaveBytes(vault, vault.BeginChanges());

        Assert.Empty(vault.FullManifest.UnknownElements);
        Assert.Empty(vault.Manifest.UnknownElements);
        using var reopened = Open(saved);
        Assert.Empty(reopened.FullManifest.UnknownElements);
        Assert.Empty(reopened.Manifest.UnknownElements);
    }

    [Fact]
    public void Save_EditRecord_NewChange_AncestorsHeadIsOld_LamportPlus1()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record, lamport: 7), NewRecord("old"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var old = vault.Find(recordId)!;

        var changes = vault.BeginChanges();
        changes.Update(recordId, (RecordBody)old.Body with { Title = "new" });
        using var reopened = Open(SaveBytes(vault, changes, TestVaults.Writer(deviceId: OtherDevice)));

        var edited = reopened.Find(recordId)!;
        Assert.NotEqual(old.ChangeId, edited.ChangeId);
        Assert.Equal(old.ChangeId, edited.Info.Ancestors[0]);
        Assert.Single(edited.Info.Ancestors);
        Assert.Equal(8, edited.Info.Lamport);
        Assert.Equal(OtherDevice, edited.Info.DeviceId);
        Assert.Equal(Now, edited.Info.ChangedAt);
        Assert.Equal(TestVaults.WriterVersion, edited.Info.WriterVersion);
        Assert.Equal("new", Assert.IsType<RecordBody>(edited.Body).Title);
        Assert.Equal(edited.ChangeId, vault.Find(recordId)!.ChangeId);
    }

    [Fact]
    public void Save_UnchangedObjects_ByteIdentical()
    {
        using var tv = TestVaults.Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("folder"));
        var edited = tv.Add(tv.Info(ObjectKind.Record, parent: folder), NewRecord("edited"));
        tv.Add(tv.Info(ObjectKind.Record, parent: folder), NewRecord("kept"));
        tv.Add(tv.Info(ObjectKind.Record), NewRecord("other"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = vault.SealedInOrder.ToDictionary(static s => s.ObjectId, static s => s.Bytes.ToArray());

        var changes = vault.BeginChanges();
        changes.Update(edited, (RecordBody)vault.Find(edited)!.Body with { Notes = "notes" });
        using var reopened = Open(SaveBytes(vault, changes));

        var ownState = tv.DeviceStateId;
        Assert.Equal(before.Count, reopened.SealedInOrder.Count);
        foreach (var sealedObject in reopened.SealedInOrder)
        {
            if (sealedObject.ObjectId == edited || sealedObject.ObjectId == ownState)
            {
                Assert.NotEqual(before[sealedObject.ObjectId], sealedObject.Bytes.ToArray());
            }
            else
            {
                Assert.Equal(before[sealedObject.ObjectId], sealedObject.Bytes.ToArray());
            }
        }

        Assert.Equal(
            reopened.SealedInOrder.Select(static s => s.Bytes.ToArray()),
            vault.SealedInOrder.Select(static s => s.Bytes.ToArray()));
    }

    [Fact]
    public void Save_41EditsOfOneRecord_ExactlyThe32NewestAncestors()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var history = new List<Id16> { vault.Find(recordId)!.ChangeId };
        byte[] last = [];
        for (var i = 1; i <= 41; i++)
        {
            var changes = vault.BeginChanges();
            changes.Update(recordId, (RecordBody)vault.Find(recordId)!.Body with { Title = "r" + i });
            last = SaveBytes(vault, changes);
            history.Add(vault.Find(recordId)!.ChangeId);
        }

        using var reopened = Open(last);
        var record = reopened.Find(recordId)!;
        Assert.Equal(history[^1], record.ChangeId);
        Assert.Equal(42, record.Info.Lamport);
        var expected = Enumerable.Range(0, 32).Select(i => history[history.Count - 2 - i]).ToArray();
        Assert.Equal(expected, record.Info.Ancestors);
        Assert.Equal(42, OwnState(reopened).Counter);
    }

    [Fact]
    public void Save_LamportUsesHighestSeen()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record, lamport: 5), NewRecord("r"));
        var otherId = tv.Add(tv.Info(ObjectKind.Record, lamport: 5), NewRecord("o"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Update(recordId, (RecordBody)vault.Find(recordId)!.Body with { Title = "x" });
        changes.Update(otherId, (RecordBody)vault.Find(otherId)!.Body with { Title = "y" });
        var options = new SaveOptions(id => id == recordId ? 100 : id == otherId ? 2 : null);
        using var reopened = Open(SaveBytes(vault, changes, options: options));

        Assert.Equal(101, reopened.Find(recordId)!.Info.Lamport);
        Assert.Equal(6, reopened.Find(otherId)!.Info.Lamport);
    }

    [Fact]
    public void Save_DeleteFolder_CascadesTombstones_IncludingUnknownKind_ParentKept_PreviousKindSet()
    {
        using var tv = TestVaults.Build();
        var top = tv.Add(tv.Info(ObjectKind.Folder), Folder("top"));
        var sub = tv.Add(tv.Info(ObjectKind.Folder, parent: top), Folder("sub"));
        var record = tv.Add(tv.Info(ObjectKind.Record, parent: sub, lamport: 3), NewRecord("r"));
        var unknownInfo = tv.Info((ObjectKind)42, parent: record) with { UnknownElements = [TlvElement.OfBytes(0x8100, new byte[] { 4, 5 })] };
        var unknown = tv.Add(unknownInfo, UnknownKind42(), [TlvElement.OfBytes(0x8200, new byte[] { 6, 7 })]);
        var outside = tv.Add(tv.Info(ObjectKind.Record), NewRecord("outside"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = vault.Objects.ToDictionary(static o => o.ObjectId);

        var changes = vault.BeginChanges();
        changes.Delete(top);
        using var reopened = Open(SaveBytes(vault, changes));

        var expectedParents = new Dictionary<Id16, Id16?> { [top] = null, [sub] = top, [record] = sub, [unknown] = record };
        foreach (var (id, parent) in expectedParents)
        {
            var tombstone = reopened.Find(id)!;
            Assert.Equal(ObjectKind.Tombstone, tombstone.Kind);
            Assert.Equal(parent, tombstone.Info.Parent);
            Assert.Equal(before[id].ChangeId, tombstone.Info.Ancestors[0]);
            Assert.Equal(before[id].Info.Lamport + 1, tombstone.Info.Lamport);
            var body = Assert.IsType<TombstoneBody>(tombstone.Body);
            Assert.Equal(before[id].Kind, body.PreviousKind);
            Assert.Equal(Now, body.DeletedAt);
            Assert.Empty(body.UnknownElements);
        }

        var unknownTombstone = reopened.Find(unknown)!;
        Assert.Equal(new byte[] { 4, 5 }, Assert.Single(unknownTombstone.Info.UnknownElements).Value.ToArray());
        Assert.Equal(new byte[] { 6, 7 }, Assert.Single(unknownTombstone.UnknownRootElements).Value.ToArray());
        Assert.Equal(ObjectKind.Record, reopened.Find(outside)!.Kind);
        Assert.Equal(before[outside].ChangeId, reopened.Find(outside)!.ChangeId);
    }

    [Fact]
    public void Save_DeleteFolder_TombstonesDescendantWithOver64KiBUnknownData()
    {
        using var tv = TestVaults.Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("f"));
        var big = new byte[70_000];
        var record = tv.Add(tv.Info(ObjectKind.Record, parent: folder), NewRecord("r"), [TlvElement.OfBytes(0x8200, big)]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.False(vault.Find(record)!.IsEditable);

        var changes = vault.BeginChanges();
        changes.Delete(folder);
        using var reopened = Open(SaveBytes(vault, changes));

        var tombstone = reopened.Find(record)!;
        Assert.Equal(ObjectKind.Tombstone, tombstone.Kind);
        Assert.Equal(ObjectKind.Record, Assert.IsType<TombstoneBody>(tombstone.Body).PreviousKind);
        Assert.Equal(big.Length, Assert.Single(tombstone.UnknownRootElements).Value.Length);
    }

    [Fact]
    public void Save_DeleteAttachment_TombstonesAttachment_ChunksRemovedAndInDeletedSet_NoChunkTombstone()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var (attachment, chunks, _) = AddAttachment(tv, record, FormatLimits.ChunkSize + 10);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var chunkChanges = chunks.ToDictionary(id => id, id => vault.Find(id)!.ChangeId);

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        using var reopened = Open(SaveBytes(vault, changes));

        var tombstone = reopened.Find(attachment)!;
        Assert.Equal(ObjectKind.Tombstone, tombstone.Kind);
        Assert.Equal(ObjectKind.Attachment, Assert.IsType<TombstoneBody>(tombstone.Body).PreviousKind);
        Assert.Equal(record, tombstone.Info.Parent);
        Assert.Equal(ObjectKind.Record, reopened.Find(record)!.Kind);
        foreach (var chunk in chunks)
        {
            Assert.Null(reopened.Find(chunk));
            Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == chunk);
            var entry = Assert.Single(ShardEntries(reopened, chunk), e => e.ObjectId == chunk);
            Assert.Equal(chunkChanges[chunk], entry.FinalChangeId);
            Assert.Equal(Now, entry.DeletedAt);
        }

        Assert.DoesNotContain(
            reopened.Objects,
            static o => o.Body is TombstoneBody { PreviousKind: ObjectKind.AttachmentChunk });
    }

    [Fact]
    public void Save_DeleteDerivedIdObject_Refused()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);
        var recipients = vault.Objects.Single(static o => o.Kind == ObjectKind.EpochRecipients).ObjectId;

        var changes = vault.BeginChanges();
        changes.Delete(recipients);
        AssertRefused(EditRefusal.NotEditableKind, vault, changes);
    }

    [Fact]
    public void Save_UpdateWithKindChange_Refused()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Update(recordId, Folder("now a folder"));
        AssertRefused(EditRefusal.KindChange, vault, changes);
    }

    [Fact]
    public void Save_UpdateObjectOver64KiBUnknown_Refused()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"), [TlvElement.OfBytes(0x8200, new byte[70_000])]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Update(recordId, NewRecord("edited"));
        AssertRefused(EditRefusal.UnknownDataTooLarge, vault, changes);
    }

    [Fact]
    public void Save_UpdateUnknownKind_Refused()
    {
        using var tv = TestVaults.Build();
        var unknownId = tv.Add(tv.Info((ObjectKind)42), UnknownKind42());
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Update(unknownId, UnknownKind42());
        AssertRefused(EditRefusal.NotEditableKind, vault, changes);
    }

    [Fact]
    public void Save_UpdateUnknownId_Refused()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);

        var changes = vault.BeginChanges();
        changes.Update(Id16.Parse("abababab-0000-4000-8000-000000000001"), NewRecord("r"));
        AssertRefused(EditRefusal.UnknownObject, vault, changes);
    }

    [Fact]
    public void Save_UpdateOrDeleteQuarantinedObject_Refused()
    {
        using var tv = TestVaults.Build();
        var quarantined = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(quarantined, new byte[] { 1, 2, 3, 4 }));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(quarantined, Assert.Single(vault.Quarantined).ObjectId);

        var update = vault.BeginChanges();
        update.Update(quarantined, NewRecord("r"));
        AssertRefused(EditRefusal.QuarantinedObject, vault, update);

        var delete = vault.BeginChanges();
        delete.Delete(quarantined);
        AssertRefused(EditRefusal.QuarantinedObject, vault, delete);
    }

    [Fact]
    public void Save_QuarantinedContentObjectUpdate_StillRefused()
    {
        using var tv = TestVaults.Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("f"));
        var quarantined = tv.NewObjectId();
        PlantAeadFailed(tv, quarantined, tv.Info(ObjectKind.Record), NewRecord("q"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(quarantined, Assert.Single(vault.Quarantined).ObjectId);

        var update = vault.BeginChanges();
        update.Update(quarantined, NewRecord("r"));
        AssertRefused(EditRefusal.QuarantinedObject, quarantined, vault, update);

        var move = vault.BeginChanges();
        move.Move(quarantined, folder);
        AssertRefused(EditRefusal.QuarantinedObject, quarantined, vault, move);

        var delete = vault.BeginChanges();
        delete.Delete(quarantined);
        AssertRefused(EditRefusal.QuarantinedObject, quarantined, vault, delete);
    }

    [Fact]
    public void Save_DeleteQuarantined_RemovedAndRecordedInDeletedSet()
    {
        using var tv = TestVaults.Build();
        var quarantined = IdStartingWith(0x42, 7);
        var change = tv.NewChangeId();
        tv.Put(tv.SealPlaintext(quarantined, new byte[] { 1, 2, 3, 4 }, change));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(quarantined, Assert.Single(vault.Quarantined).ObjectId);
        Assert.False(vault.DeletedSetContains(quarantined, TestVaults.DeviceId));

        var changes = vault.BeginChanges();
        changes.DeleteQuarantined(quarantined);
        var (bytes, report) = SaveWithReport(vault, changes);

        var shardId = DerivedIds.DeletedShard(vault.Keys, 0x42);
        Assert.Empty(vault.Quarantined);
        Assert.Empty(report.Repairs);
        Assert.Contains(report.Written, w => w.ObjectId == shardId);
        Assert.DoesNotContain(report.Written, w => w.ObjectId == quarantined);
        Assert.DoesNotContain(report.Seen, w => w.ObjectId == quarantined);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == quarantined);
        Assert.Equal(new[] { new DeletedEntry(quarantined, change, Now) }, Assert.IsType<DeletedSetShardBody>(reopened.Find(shardId)!.Body).Entries);
        Assert.True(reopened.DeletedSetContains(quarantined, TestVaults.DeviceId));
        Assert.DoesNotContain(OwnState(reopened).Introduced, p => p.Object == quarantined || p.Object == shardId);
    }

    [Fact]
    public void Save_DeleteQuarantinedFolder_ChildrenKeptAsOrphansAtRoot()
    {
        using var tv = TestVaults.Build();
        var folder = tv.NewObjectId();
        var change = PlantAeadFailed(tv, folder, tv.Info(ObjectKind.Folder), Folder("q"));
        var record = tv.Add(tv.Info(ObjectKind.Record, parent: folder), NewRecord("r"));
        var sub = tv.Add(tv.Info(ObjectKind.Folder, parent: folder), Folder("sub"));
        var below = tv.Add(tv.Info(ObjectKind.Record, parent: sub), NewRecord("below"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(folder, Assert.Single(vault.Quarantined).ObjectId);
        var before = new[] { record, sub, below }.ToDictionary(id => id, id => SealedBytes(vault, id));

        var changes = vault.BeginChanges();
        changes.DeleteQuarantined(folder);
        var (bytes, report) = SaveWithReport(vault, changes);

        foreach (var id in before.Keys)
        {
            Assert.DoesNotContain(report.Written, w => w.ObjectId == id);
        }

        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.Null(reopened.Find(folder));
        foreach (var (id, sealedBytes) in before)
        {
            Assert.Equal(sealedBytes, SealedBytes(reopened, id));
        }

        Assert.Null(reopened.Tree.EffectiveParent(record));
        Assert.Null(reopened.Tree.EffectiveParent(sub));
        Assert.Equal(sub, reopened.Tree.EffectiveParent(below));
        Assert.Equal(folder, reopened.Find(record)!.Info.Parent);
        Assert.True(reopened.DeletedSetContains(folder, TestVaults.DeviceId));
        var shard = Assert.IsType<DeletedSetShardBody>(reopened.Find(DerivedIds.DeletedShard(reopened.Keys, folder.ToArray()[0]))!.Body);
        Assert.Contains(new DeletedEntry(folder, change, Now), shard.Entries);
    }

    [Fact]
    public void Save_DeleteQuarantinedAttachment_ChunksInDeletedSet()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var (attachment, chunks, _) = AddAttachment(tv, record, FormatLimits.ChunkSize + 10);
        var attachmentChange = PlantAeadFailed(
            tv,
            attachment,
            tv.Info(ObjectKind.Attachment, parent: record),
            Assert.IsType<AttachmentBody>(BodyOf(tv, attachment)));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(attachment, Assert.Single(vault.Quarantined).ObjectId);
        var chunkChanges = chunks.ToDictionary(id => id, id => vault.Find(id)!.ChangeId);
        var recordBytes = SealedBytes(vault, record);

        var changes = vault.BeginChanges();
        changes.DeleteQuarantined(attachment);
        using var reopened = Open(SaveBytes(vault, changes));

        Assert.Empty(reopened.Quarantined);
        Assert.Null(reopened.Find(attachment));
        Assert.Equal(recordBytes, SealedBytes(reopened, record));
        Assert.True(reopened.DeletedSetContains(attachment, TestVaults.DeviceId));
        Assert.Contains(new DeletedEntry(attachment, attachmentChange, Now), ShardEntries(reopened, attachment));
        foreach (var (chunk, chunkChange) in chunkChanges)
        {
            Assert.Null(reopened.Find(chunk));
            Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == chunk);
            Assert.Contains(new DeletedEntry(chunk, chunkChange, Now), ShardEntries(reopened, chunk));
        }
    }

    [Theory]
    [InlineData("bad_counter")]
    [InlineData("other_kind")]
    public void Save_DeleteQuarantined_AuthenticatedAtItsOwnDeviceStateId_RefusedNotEditableKind(string which)
    {
        // The device is known only from the quarantined object itself: its readable DeviceId names the identifier it sits at.
        using var tv = TestVaults.Build();
        var stateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        if (which == "bad_counter")
        {
            tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), new DeviceStateBody(5_000_000, 1, new byte[32], 0, Now, [], [], false, null)));
        }
        else
        {
            tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.Record, deviceId: OtherDevice), NewRecord("squatter")));
        }

        tv.RefreshDeviceState();
        var locked = VaultFile.ReadLocked(new MemoryStream(tv.ToBytes()), TestVaults.Context("save tests"));
        locked.RecordedDeviceCounter = _ => 1;
        using var vault = locked.UnlockWithPassphrase(FirstPassphraseSlot(locked), TestVaults.Passphrase, CachedKdf);
        var quarantined = Assert.Single(vault.Quarantined);
        Assert.Equal(stateId, quarantined.ObjectId);
        Assert.Equal(which == "bad_counter" ? QuarantineReason.InvalidCounter : QuarantineReason.InvalidObjectId, quarantined.Reason);
        Assert.DoesNotContain(vault.DeviceStates, s => s.DeviceId == OtherDevice);

        var changes = vault.BeginChanges();
        changes.DeleteQuarantined(stateId);
        AssertRefused(EditRefusal.NotEditableKind, stateId, vault, changes);
    }

    [Theory]
    [InlineData("shard")]
    [InlineData("own_state")]
    [InlineData("kind9_id")]
    [InlineData("other_device_state")]
    [InlineData("merged_entry_device_state")]
    public void Save_DeleteQuarantined_DerivedId_RefusedNotEditableKind(string which)
    {
        using var tv = TestVaults.Build();
        var thirdDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000003");
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        var otherState = new DeviceStateBody(2, 1, new byte[32], 0, Now, [new MergedEntry(thirdDevice, 1)], [], false, null);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), otherState));
        tv.RefreshDeviceState();
        var target = which switch
        {
            "shard" => DerivedIds.DeletedShard(tv.Keys, 0x42),
            "own_state" => tv.DeviceStateId,
            "kind9_id" => tv.ReIdHistoryId,
            "other_device_state" => otherStateId,
            "merged_entry_device_state" => DerivedIds.DeviceState(tv.Keys, thirdDevice),
            _ => throw new ArgumentOutOfRangeException(nameof(which)),
        };
        if (which != "other_device_state")
        {
            tv.Put(tv.SealPlaintext(target, new byte[] { 1, 2, 3, 4 }));
        }

        using var vault = Open(tv.ToBytes());
        Assert.Equal(which != "other_device_state", vault.Quarantined.Any(q => q.ObjectId == target));
        var file = SealedBytes(vault, target);

        var changes = vault.BeginChanges();
        changes.DeleteQuarantined(target);
        AssertRefused(EditRefusal.NotEditableKind, target, vault, changes);
        Assert.Equal(file, SealedBytes(vault, target));
    }

    [Theory]
    [InlineData(4L, true)]
    [InlineData(5L, true)]
    [InlineData(6L, true)]
    [InlineData(8L, true)]
    [InlineData(9L, true)]
    [InlineData(2L, false)]
    [InlineData(7L, false)]
    public void Save_DeleteQuarantined_ReadableNonContentKind_RefusedNotEditableKind(long kind, bool refused)
    {
        using var tv = TestVaults.Build();
        var quarantined = tv.NewObjectId();
        var plaintext = ObjectPlaintextCodec.Encode(
            tv.Info((ObjectKind)kind),
            TlvElement.OfContainer(0x0002, [TlvElement.OfBytes(0x0001, new byte[] { 1 })]));
        tv.Put(tv.SealPlaintext(quarantined, plaintext));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var entry = Assert.Single(vault.Quarantined);
        Assert.Equal(quarantined, entry.ObjectId);
        Assert.True(entry.AuthenticationPassed);

        var changes = vault.BeginChanges();
        changes.DeleteQuarantined(quarantined);
        if (refused)
        {
            AssertRefused(EditRefusal.NotEditableKind, quarantined, vault, changes);
            Assert.Single(vault.Quarantined);
        }
        else
        {
            using var reopened = Open(SaveBytes(vault, changes));
            Assert.Empty(reopened.Quarantined);
            Assert.True(reopened.DeletedSetContains(quarantined, TestVaults.DeviceId));
        }
    }

    [Fact]
    public void Save_DeleteQuarantined_IdNotQuarantined_RefusedUnknownObject()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var live = vault.BeginChanges();
        live.DeleteQuarantined(record);
        AssertRefused(EditRefusal.UnknownObject, record, vault, live);

        var absent = IdStartingWith(0xab, 1);
        var missing = vault.BeginChanges();
        missing.DeleteQuarantined(absent);
        AssertRefused(EditRefusal.UnknownObject, absent, vault, missing);
    }

    [Fact]
    public void Save_RestoredFromCarriedByUpdateMoveAndTombstone()
    {
        using var tv = TestVaults.Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("f"));
        var restoredFrom = TlvElement.OfId(0x8009, TlvType.ChangeRef, IdStartingWith(0x55, 1));
        var record = tv.Add(tv.Info(ObjectKind.Record) with { UnknownElements = [restoredFrom] }, NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var update = vault.BeginChanges();
        update.Update(record, (RecordBody)vault.Find(record)!.Body with { Title = "edited" });
        using var updated = Open(SaveBytes(vault, update));
        AssertRestoredFrom(updated);

        var move = updated.BeginChanges();
        move.Move(record, folder);
        using var moved = Open(SaveBytes(updated, move));
        AssertRestoredFrom(moved);
        Assert.Equal(folder, moved.Find(record)!.Info.Parent);

        var delete = moved.BeginChanges();
        delete.Delete(folder);
        using var deleted = Open(SaveBytes(moved, delete));
        AssertRestoredFrom(deleted);
        Assert.Equal(ObjectKind.Tombstone, deleted.Find(record)!.Kind);

        void AssertRestoredFrom(UnlockedVault v)
        {
            var element = Assert.Single(PlaintextOf(v, record).Info.UnknownElements);
            Assert.Equal(restoredFrom.Tag, element.Tag);
            Assert.Equal(restoredFrom.Type, element.Type);
            Assert.Equal(restoredFrom.Value.ToArray(), element.Value.ToArray());
        }
    }

    [Fact]
    public void Save_ObjectAtOwnStateId_NotEditableAndNotAParent()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.Folder, deviceId: OtherDevice), Folder("planted")));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(ObjectKind.Folder, vault.Find(stateId)!.Kind);

        var update = vault.BeginChanges();
        update.Update(stateId, Folder("edited"));
        AssertRefused(EditRefusal.NotEditableKind, stateId, vault, update);

        var delete = vault.BeginChanges();
        delete.Delete(stateId);
        AssertRefused(EditRefusal.NotEditableKind, stateId, vault, delete);

        var add = vault.BeginChanges();
        var child = add.AddRecord(NewRecord("child"), stateId);
        AssertRefused(EditRefusal.UnsuitableParent, child, vault, add);
    }

    [Fact]
    public void Save_MoveRecordUnderRecord_Refused()
    {
        using var tv = TestVaults.Build();
        var first = tv.Add(tv.Info(ObjectKind.Record), NewRecord("a"));
        var second = tv.Add(tv.Info(ObjectKind.Record), NewRecord("b"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Move(first, second);
        AssertRefused(EditRefusal.UnsuitableParent, vault, changes);
    }

    [Fact]
    public void Save_MoveFolderUnderItsOwnDescendant_Refused()
    {
        using var tv = TestVaults.Build();
        var top = tv.Add(tv.Info(ObjectKind.Folder), Folder("top"));
        var sub = tv.Add(tv.Info(ObjectKind.Folder, parent: top), Folder("sub"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Move(top, sub);
        AssertRefused(EditRefusal.UnsuitableParent, vault, changes);
    }

    [Fact]
    public void Save_MoveRecordToOtherFolder_ParentChanged()
    {
        using var tv = TestVaults.Build();
        var from = tv.Add(tv.Info(ObjectKind.Folder), Folder("from"));
        var to = tv.Add(tv.Info(ObjectKind.Folder), Folder("to"));
        var record = tv.Add(tv.Info(ObjectKind.Record, parent: from), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var old = vault.Find(record)!;

        var changes = vault.BeginChanges();
        changes.Move(record, to);
        using var reopened = Open(SaveBytes(vault, changes));

        var moved = reopened.Find(record)!;
        Assert.Equal(to, moved.Info.Parent);
        Assert.Equal(old.ChangeId, moved.Info.Ancestors[0]);
        Assert.Equal(to, reopened.Tree.EffectiveParent(record));
        Assert.Equal(to, vault.Tree.EffectiveParent(record));
    }

    [Fact]
    public void Save_AddAttachmentUnderFolder_Refused()
    {
        using var tv = TestVaults.Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("f"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.AddAttachment(folder, "a.bin", new MemoryStream(new byte[] { 1 }), null);
        AssertRefused(EditRefusal.UnsuitableParent, vault, changes);
    }

    [Fact]
    public void Save_HighestSeenLamportAt2Pow62_Refused()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Update(recordId, NewRecord("x"));
        var options = new SaveOptions(id => id == recordId ? FormatLimits.MaxLamport : null);
        using var destination = new MemoryStream();
        var ex = Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination, options));
        Assert.Equal(EditRefusal.LamportOverflow, ex.Reason);
        Assert.Equal(0, destination.Length);
    }

    [Fact]
    public void CheckObjectCount_500001_RefusedTooManyObjects()
    {
        SaveEngine.CheckObjectCount(500_000);
        var ex = Assert.Throws<EditRefusedException>(() => SaveEngine.CheckObjectCount(500_001));
        Assert.Equal(EditRefusal.TooManyObjects, ex.Reason);
        Assert.IsAssignableFrom<InvalidOperationException>(ex);
    }

    [Fact]
    public void Save_RefusalWritesNothing_StateUnchanged()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var objects = vault.Objects;
        var sealedObjects = vault.SealedInOrder;
        var manifest = vault.Manifest;

        var changes = vault.BeginChanges();
        changes.AddFolder(Folder("new"), null);
        changes.Update(recordId, NewRecord("edited"));
        changes.Move(recordId, recordId);
        using var destination = new MemoryStream();
        Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination));

        Assert.Equal(0, destination.Length);
        Assert.Same(objects, vault.Objects);
        Assert.Same(sealedObjects, vault.SealedInOrder);
        Assert.Same(manifest, vault.Manifest);
        Assert.Equal("r", Assert.IsType<RecordBody>(vault.Find(recordId)!.Body).Title);

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges()));
        Assert.Equal(2, reopened.Manifest.Revision);
    }

    [Fact]
    public void Save_AddAttachment2_5MiB_ThreeChunks_ExtractsIdentically()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);
        var content = new byte[2_621_440];
        new DeterministicRandom("attachment").Fill(content);

        var changes = vault.BeginChanges();
        var folder = changes.AddFolder(Folder("f"), null);
        var record = changes.AddRecord(NewRecord("r"), folder);
        var attachment = changes.AddAttachment(record, "big.bin", new MemoryStream(content), "application/octet-stream");
        using var reopened = Open(SaveBytes(vault, changes));

        var stored = reopened.Find(attachment)!;
        Assert.Equal(record, stored.Info.Parent);
        Assert.Equal(1, stored.Info.Lamport);
        Assert.Empty(stored.Info.Ancestors);
        var body = Assert.IsType<AttachmentBody>(stored.Body);
        Assert.Equal("big.bin", body.Name);
        Assert.Equal("application/octet-stream", body.MediaType);
        Assert.Equal(content.Length, body.Size);
        Assert.Equal(SHA256.HashData(content), body.Sha256.ToArray());
        Assert.Equal(Now, body.Created);
        Assert.Equal(3, body.Chunks.Count);
        var sizes = new List<int>();
        for (var i = 0; i < body.Chunks.Count; i++)
        {
            var chunk = reopened.Find(body.Chunks[i])!;
            Assert.Equal(ObjectKind.AttachmentChunk, chunk.Kind);
            Assert.Equal(attachment, chunk.Info.Parent);
            Assert.Equal(1, chunk.Info.Lamport);
            Assert.Empty(chunk.Info.Ancestors);
            Assert.Null(chunk.Info.WriterVersion);
            var decoded = Assert.IsType<ChunkBody>(BodyOf(reopened, body.Chunks[i]));
            Assert.Equal(i, decoded.Index);
            sizes.Add(decoded.Data.Length);
        }

        Assert.Equal([1_047_552, 1_047_552, 526_336], sizes);
        Assert.Equal(folder, reopened.Tree.EffectiveParent(record));
        AssertExtracts(reopened, attachment, content);
        AssertExtracts(vault, attachment, content);
    }

    [Fact]
    public void Save_ReplaceAttachmentContent_OldChunksGone_RecordedInShard()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var earlierDeleted = IdStartingWith(0x42, 9);
        var shardId = DerivedIds.DeletedShard(tv.Keys, 0x42);
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(earlierDeleted, IdStartingWith(0x99, 1), Now)])));
        var (attachment, chunks, _) = AddAttachment(tv, record, FormatLimits.ChunkSize + 10, [IdStartingWith(0x42, 1), IdStartingWith(0x42, 2)]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var oldAttachment = vault.Find(attachment)!;
        var oldShard = vault.Find(shardId)!;
        var chunkChanges = chunks.ToDictionary(id => id, id => vault.Find(id)!.ChangeId);
        var content = new byte[100];
        new DeterministicRandom("replacement").Fill(content);

        var changes = vault.BeginChanges();
        changes.ReplaceAttachmentContent(attachment, new MemoryStream(content));
        using var reopened = Open(SaveBytes(vault, changes));

        var replaced = reopened.Find(attachment)!;
        Assert.Equal(oldAttachment.ChangeId, replaced.Info.Ancestors[0]);
        Assert.Equal(record, replaced.Info.Parent);
        var body = Assert.IsType<AttachmentBody>(replaced.Body);
        Assert.Equal(content.Length, body.Size);
        Assert.Equal("file.bin", body.Name);
        var newChunk = Assert.Single(body.Chunks);
        Assert.DoesNotContain(newChunk, chunks);
        foreach (var chunk in chunks)
        {
            Assert.Null(reopened.Find(chunk));
            Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == chunk);
        }

        var shard = reopened.Find(shardId)!;
        Assert.Equal(oldShard.ChangeId, shard.Info.Ancestors[0]);
        Assert.Equal(2, shard.Info.Lamport);
        var entries = Assert.IsType<DeletedSetShardBody>(shard.Body).Entries;
        Assert.Equal(new[] { earlierDeleted }.Concat(chunks).Order().ToArray(), entries.Select(static e => e.ObjectId).ToArray());
        Assert.All(chunks, c => Assert.Equal(chunkChanges[c], entries.Single(e => e.ObjectId == c).FinalChangeId));
        AssertExtracts(reopened, attachment, content);
    }

    [Fact]
    public void Save_ReplaceAttachmentContent_CreatesShardWithLamport1()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var (attachment, chunks, _) = AddAttachment(tv, record, 10, [IdStartingWith(0x43, 1)]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.ReplaceAttachmentContent(attachment, new MemoryStream(new byte[] { 1, 2, 3 }));
        using var reopened = Open(SaveBytes(vault, changes));

        var shard = reopened.Find(DerivedIds.DeletedShard(reopened.Keys, 0x43))!;
        Assert.Equal(1, shard.Info.Lamport);
        Assert.Empty(shard.Info.Ancestors);
        Assert.Equal(chunks, Assert.IsType<DeletedSetShardBody>(shard.Body).Entries.Select(static e => e.ObjectId).ToArray());
    }

    [Fact]
    public void Save_Report_HeadIsCurrentLinkAndKeyBlockId()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        Assert.Equal(vault.KeyBlock.Lineage[^1].Identity, report.Head);
        Assert.Equal(vault.KeyBlock.KeyBlockId, report.KeyBlockId);
        Assert.Equal(Now, report.SavedAt);
        Assert.Empty(report.Repairs);
        Assert.Empty(report.HistoryTrims);
        Assert.Empty(report.DevicesNoticedAbsent);
        Assert.Empty(report.LiveObjectsInSalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Equal(reopened.KeyBlock.Lineage[^1].Identity, report.Head);
    }

    [Fact]
    public void Save_RecordOver4MiBThroughGroupHistory_OldestGroupItemsDropped_Reported()
    {
        using var tv = TestVaults.Build();
        var history = Enumerable.Range(0, 16)
            .Select(static i => new HistoryItem(new VaultTimestamp(1_000 + i), [new RecordField("certificate", LargeCertificateGroup(i))]))
            .ToArray();
        var stored = new RecordBody("cert", Now, Now, null, "kl.certificate", null, [CertificateField(TestKeyMaterial.CertificateDer())], [], null, null, history);
        var recordId = tv.Add(tv.Info(ObjectKind.Record), stored);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Fields = [CertificateField(TestKeyMaterial.SecondCertificateDer())], Notes = new string('n', 600_000) });

        var (bytes, report) = SaveWithReport(vault, changes);

        Assert.Equal([new HistoryTrim(recordId, 2)], report.HistoryTrims);
        using var reopened = Open(bytes);
        var body = Assert.IsType<RecordBody>(reopened.Find(recordId)!.Body);
        Assert.Equal(15, body.History.Count);
        Assert.Equal(Enumerable.Range(2, 14).Select(static i => (VaultTimestamp?)new VaultTimestamp(1_000 + i)), body.History.Take(14).Select(static h => h.ChangedAt));
        Assert.Equal(Now, body.History[^1].ChangedAt);
        Assert.Single(body.KeyChanges);
        Assert.Equal(600_000, body.Notes!.Length);
    }

    [Fact]
    public void Save_RecordOver4MiBWithoutGroupHistory_RefusedRecordTooLarge_NothingWritten()
    {
        using var tv = TestVaults.Build();
        var passwordItem = new HistoryItem(new VaultTimestamp(1_000), [new RecordField("password", new TextValue("old"))]);
        var stored = NewRecord("big") with { History = [passwordItem] };
        var recordId = tv.Add(tv.Info(ObjectKind.Record), stored);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var changes = vault.BeginChanges();
        var large = Enumerable.Range(0, 70).Select(static i => new RecordField("username", new TextValue(new string((char)('a' + (i % 26)), 60_000)))).ToArray();
        changes.Update(recordId, stored with { Fields = large });

        AssertRefused(EditRefusal.RecordTooLarge, recordId, vault, changes);
    }

    [Fact]
    public void Save_NewRecordOver4MiB_RefusedRecordTooLarge()
    {
        using var tv = TestVaults.Build();
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var changes = vault.BeginChanges();
        var large = Enumerable.Range(0, 70).Select(static i => new RecordField("username", new TextValue(new string('u', 60_000)))).ToArray();
        var id = changes.AddRecord(NewRecord("big") with { Fields = large }, null);

        AssertRefused(EditRefusal.RecordTooLarge, id, vault, changes);
    }

    [Fact]
    public void Save_Report_WrittenListsEveryNewVersion()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var (attachment, _, _) = AddAttachment(tv, record, 10, [IdStartingWith(0x44, 1)]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var content = new byte[(2 * FormatLimits.ChunkSize) + 100];
        new DeterministicRandom("report content").Fill(content);

        var changes = vault.BeginChanges();
        changes.Update(record, (RecordBody)vault.Find(record)!.Body with { Title = "edited" });
        changes.ReplaceAttachmentContent(attachment, new MemoryStream(content));
        var (bytes, report) = SaveWithReport(vault, changes);

        using var reopened = Open(bytes);
        var newChunks = Assert.IsType<AttachmentBody>(reopened.Find(attachment)!.Body).Chunks;
        Assert.Equal(3, newChunks.Count);
        var shardId = DerivedIds.DeletedShard(reopened.Keys, 0x44);
        var stateId = DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId);
        var expected = new[] { record, attachment, shardId, stateId }.Concat(newChunks).Order().ToArray();
        Assert.Equal(expected, report.Written.Select(static w => w.ObjectId).Order().ToArray());
        var heads = reopened.SealedInOrder.ToDictionary(static s => s.ObjectId, static s => s.ChangeId);
        Assert.All(report.Written, w => Assert.Equal(heads[w.ObjectId], w.ChangeId));
    }

    [Fact]
    public void Save_Report_SeenIsHeadOfEveryObjectInFile_QuarantinedIncluded()
    {
        using var tv = TestVaults.Build();
        tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var quarantined = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(quarantined, new byte[] { 9, 9 }));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.AddFolder(Folder("new"), null);
        var (bytes, report) = SaveWithReport(vault, changes);

        using var reopened = Open(bytes);
        Assert.Contains(report.Seen, s => s.ObjectId == quarantined);
        Assert.Equal(
            reopened.SealedInOrder.Select(static s => (s.ObjectId, s.ChangeId)).Order().ToArray(),
            report.Seen.Select(static s => (s.ObjectId, s.ChangeId)).Order().ToArray());
    }

    [Fact]
    public void Save_Introduced_ExcludesShards()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var (attachment, _, _) = AddAttachment(tv, record, 10, [IdStartingWith(0x45, 1)]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.ReplaceAttachmentContent(attachment, new MemoryStream(new byte[] { 1, 2, 3 }));
        var (bytes, report) = SaveWithReport(vault, changes);

        using var reopened = Open(bytes);
        var shardId = DerivedIds.DeletedShard(reopened.Keys, 0x45);
        Assert.Contains(report.Written, w => w.ObjectId == shardId);
        var state = OwnState(reopened);
        Assert.DoesNotContain(state.Introduced, p => p.Object == shardId);
        Assert.DoesNotContain(state.Introduced, p => p.Object == DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId));
        Assert.Contains(state.Introduced, p => p.Object == attachment);
        var heads = reopened.SealedInOrder.Select(s => (s.ObjectId, s.ChangeId, reopened.Find(s.ObjectId)?.Kind ?? ObjectKind.Record)).ToArray();
        Assert.Equal(HeadsDigest.Compute(heads), state.HeadsDigest.ToArray());
        Assert.Contains(heads, h => h.ObjectId == shardId);
    }

    [Fact]
    public void Save_DeviceState_IntroducedAndHeadsDigestMatchRecomputation()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var doomed = tv.Add(tv.Info(ObjectKind.Folder), Folder("doomed"));
        var quarantined = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(quarantined, new byte[] { 9, 9 }));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        var folder = changes.AddFolder(Folder("new"), null);
        changes.Update(recordId, NewRecord("edited"));
        changes.Delete(doomed);
        using var reopened = Open(SaveBytes(vault, changes));

        var state = OwnState(reopened);
        var expectedIntroduced = new[] { folder, recordId, doomed }.Select(id => new IntroducedPair(id, reopened.Find(id)!.ChangeId)).ToArray();
        Assert.Equal(
            expectedIntroduced.Select(static p => (p.Object, p.Change)),
            state.Introduced.Select(static p => (p.Object, p.Change)));
        Assert.False(state.IntroducedTruncated);

        var kinds = reopened.Objects.ToDictionary(static o => o.ObjectId, static o => o.Kind);
        var heads = reopened.SealedInOrder
            .Select(s => (s.ObjectId, s.ChangeId, kinds.TryGetValue(s.ObjectId, out var k) ? k : ObjectKind.Record))
            .ToArray();
        Assert.Contains(heads, h => h.ObjectId == quarantined);
        Assert.Equal(HeadsDigest.Compute(heads), state.HeadsDigest.ToArray());
        Assert.Equal(heads.LongCount(static h => h.Item3 != ObjectKind.DeviceState), state.ObjectCount);
        Assert.Equal(1L, state.Epoch);
        Assert.Equal(Now, state.SavedAt);
        Assert.Equal(TestVaults.DeviceLabel, state.DeviceLabel);
    }

    [Fact]
    public void Save_SecondDevice_AddsSecondState_FirstStateByteIdentical()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);
        var firstStateId = DerivedIds.DeviceState(vault.Keys, TestVaults.DeviceId);
        var firstState = vault.SealedInOrder.Single(s => s.ObjectId == firstStateId).Bytes.ToArray();

        var saved = SaveBytes(vault, vault.BeginChanges(), TestVaults.Writer("second", OtherDevice));
        using var reopened = Open(saved);

        Assert.Equal(2, reopened.DeviceStates.Count);
        Assert.Equal(firstState, reopened.SealedInOrder.Single(s => s.ObjectId == firstStateId).Bytes.ToArray());
        var second = reopened.DeviceStates.Single(static s => s.DeviceId == OtherDevice).State;
        Assert.Equal(1, second.Counter);
        Assert.Equal("second", second.DeviceLabel);
        var merged = Assert.Single(second.Merged);
        Assert.Equal(TestVaults.DeviceId, merged.DeviceId);
        Assert.Equal(1, merged.Counter);
        Assert.Equal(OtherDevice, reopened.Manifest.WriterDeviceId);
        var stateObject = reopened.Find(DerivedIds.DeviceState(reopened.Keys, OtherDevice))!;
        Assert.Equal(1, stateObject.Info.Lamport);
        Assert.Empty(stateObject.Info.Ancestors);
    }

    [Fact]
    public void Save_MergedNotAdvancedWhenAnIntroducedPairIsMissing()
    {
        using var tv = TestVaults.Build();
        var missing = tv.NewObjectId();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        var otherState = new DeviceStateBody(5, 1, new byte[32], 0, Now, [], [new IntroducedPair(missing, tv.NewChangeId())], false, null);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), otherState));
        var heldId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("held"));
        var thirdDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000003");
        var thirdStateId = DerivedIds.DeviceState(tv.Keys, thirdDevice);
        var thirdState = new DeviceStateBody(3, 1, new byte[32], 0, Now, [], [new IntroducedPair(heldId, tv.Get(heldId).ChangeId)], false, null);
        tv.Put(tv.Seal(thirdStateId, tv.Info(ObjectKind.DeviceState, deviceId: thirdDevice), thirdState));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges()));

        var merged = OwnState(reopened).Merged;
        Assert.Equal(thirdDevice, Assert.Single(merged).DeviceId);
        Assert.Equal(3, merged[0].Counter);
    }

    [Fact]
    public void Save_MergedEntryOfLongGoneDevice_Pruned()
    {
        var gone = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000009");
        var recent = Id16.Parse("d0d0d0d0-0000-4000-8000-00000000000a");
        var unknown = Id16.Parse("d0d0d0d0-0000-4000-8000-00000000000b");
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        var state = Assert.IsType<DeviceStateBody>(BodyOf(tv, stateId)) with
        {
            Merged = [new MergedEntry(gone, 4), new MergedEntry(recent, 2), new MergedEntry(unknown, 1)],
        };
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), state));
        using var vault = Open(tv.ToBytes());
        var options = new SaveOptions(
            DeviceStateGoneSince: id => id == gone ? TestVaults.Now.AddDays(-180) : id == recent ? TestVaults.Now.AddDays(-179) : null);

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), options: options));

        Assert.Equal(new[] { recent, unknown }, OwnState(reopened).Merged.Select(static m => m.DeviceId).ToArray());
    }

    private static (UnlockedVault Vault, Id16[] Devices) VaultWithMergedEntries(int count)
    {
        var devices = Enumerable.Range(0, count)
            .Select(static i => Id16.Parse("d0d0d0d0-0000-4000-8000-0000000001" + i.ToString("x2", System.Globalization.CultureInfo.InvariantCulture)))
            .ToArray();
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        var state = Assert.IsType<DeviceStateBody>(BodyOf(tv, stateId)) with
        {
            Merged = devices.Select(static d => new MergedEntry(d, 1)).ToArray(),
        };
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), state));
        return (Open(tv.ToBytes()), devices);
    }

    [Fact]
    public void Save_AbsentDevice_NoRecord_KeptAndReportedNoticed()
    {
        var (vault, devices) = VaultWithMergedEntries(1);
        using (vault)
        {
            var options = new SaveOptions(DeviceStateGoneSince: static _ => null);

            var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

            Assert.Equal(devices, report.DevicesNoticedAbsent.ToArray());
            using var reopened = Open(bytes);
            Assert.Equal(devices, OwnState(reopened).Merged.Select(static m => m.DeviceId).ToArray());
        }
    }

    [Theory]
    [InlineData(179, true)]
    [InlineData(180, false)]
    public void Save_AbsentDevice_PrunedAfter180Days(int days, bool kept)
    {
        var (vault, devices) = VaultWithMergedEntries(1);
        using (vault)
        {
            var options = new SaveOptions(DeviceStateGoneSince: _ => TestVaults.Now.AddDays(-days));

            var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

            Assert.Empty(report.DevicesNoticedAbsent);
            using var reopened = Open(bytes);
            Assert.Equal(kept ? devices : [], OwnState(reopened).Merged.Select(static m => m.DeviceId).ToArray());
        }
    }

    [Fact]
    public void Save_NullDelegate_EveryAbsentDeviceReported_NoneLost()
    {
        var (vault, devices) = VaultWithMergedEntries(3);
        using (vault)
        {
            var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

            Assert.Equal(devices, report.DevicesNoticedAbsent.OrderBy(static d => d).ToArray());
            using var reopened = Open(bytes);
            Assert.Equal(3, OwnState(reopened).Merged.Count);
        }
    }

    [Fact]
    public void Save_PresentDevice_NeverReportedOrPruned()
    {
        var other = Id16.Parse("d0d0d0d0-0000-4000-8000-00000000000c");
        using var tv = TestVaults.Build();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, other);
        var otherState = Assert.IsType<DeviceStateBody>(BodyOf(tv, tv.DeviceStateId)) with { Merged = [], Counter = 1 };
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: other), otherState));
        var stateId = tv.DeviceStateId;
        var state = Assert.IsType<DeviceStateBody>(BodyOf(tv, stateId)) with { Merged = [new MergedEntry(other, 1)] };
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), state));
        using var vault = Open(tv.ToBytes());
        var options = new SaveOptions(DeviceStateGoneSince: _ => TestVaults.Now.AddDays(-400));

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.Empty(report.DevicesNoticedAbsent);
        using var reopened = Open(bytes);
        Assert.Equal(other, Assert.Single(OwnState(reopened).Merged).DeviceId);
    }

    [Fact]
    public void Save_PreservesNewerWriterContentByteIdentically()
    {
        var opaqueId = Id16.Parse("e0e0e0e0-0000-4000-8000-000000000007");
        using var tv = TestVaults.Build(new TestVaultOptions
        {
            FormatMinor = 3,
            OpaqueSlots = [new TestOpaqueSlot(opaqueId, 7, [TlvElement.OfBytes(0x0010, new byte[] { 5 })], new RecipientEntry(opaqueId, "future"))],
        });
        var recordInfo = tv.Info(ObjectKind.Record) with { UnknownElements = [TlvElement.OfBytes(0x8100, new byte[] { 1, 1 })] };
        var recordBody = NewRecord("r") with { UnknownElements = [TlvElement.OfBytes(0x8300, new byte[] { 3, 3 })] };
        var recordId = tv.Add(recordInfo, recordBody, [TlvElement.OfBytes(0x8200, new byte[] { 2, 2 })]);
        var unknownId = tv.Add(tv.Info((ObjectKind)42), UnknownKind42());
        var ancestorsId = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(ancestorsId, PlaintextWithUnknownAncestorsChild(tv)));
        tv.ManifestUnknownElements = [TlvElement.OfBytes(0x8400, new byte[] { 4, 4 })];
        tv.RefreshDeviceState();
        var file = tv.ToBytes();
        using var vault = Open(file);
        Assert.Empty(vault.Quarantined);
        var before = vault.SealedInOrder.ToDictionary(static s => s.ObjectId, static s => s.Bytes.ToArray());

        var empty = SaveBytes(vault, vault.BeginChanges());
        var prefix = PrefixLength(file);
        Assert.Equal(file.AsSpan(0, prefix).ToArray(), empty.AsSpan(0, prefix).ToArray());
        using (var reopened = Open(empty))
        {
            Assert.Equal(before[unknownId], SealedBytes(reopened, unknownId));
            Assert.Equal(before[ancestorsId], SealedBytes(reopened, ancestorsId));
            Assert.Equal(before[recordId], SealedBytes(reopened, recordId));
            Assert.Equal(before[tv.RecipientsId], SealedBytes(reopened, tv.RecipientsId));
            Assert.DoesNotContain(reopened.FullManifest.UnknownElements, static e => e.Tag == 0x8400);
        }

        var changes = vault.BeginChanges();
        changes.Update(recordId, (RecordBody)vault.Find(recordId)!.Body with { Title = "renamed" });
        var edited = SaveBytes(vault, changes);
        Assert.Equal(file.AsSpan(0, prefix).ToArray(), edited.AsSpan(0, prefix).ToArray());
        using var afterEdit = Open(edited);
        Assert.Equal(before[unknownId], SealedBytes(afterEdit, unknownId));
        Assert.Equal(before[ancestorsId], SealedBytes(afterEdit, ancestorsId));
        Assert.DoesNotContain(afterEdit.FullManifest.UnknownElements, static e => e.Tag == 0x8400);
        var plaintext = PlaintextOf(afterEdit, recordId);
        Assert.Equal(new byte[] { 2, 2 }, Assert.Single(plaintext.UnknownRootElements).Value.ToArray());
        Assert.Equal(new byte[] { 1, 1 }, Assert.Single(plaintext.Info.UnknownElements).Value.ToArray());
        var body = Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, plaintext.Body));
        Assert.Equal("renamed", body.Title);
        Assert.Equal(new byte[] { 3, 3 }, Assert.Single(body.UnknownElements).Value.ToArray());
    }

    [Theory]
    [InlineData("Update")]
    [InlineData("Move")]
    [InlineData("Delete")]
    public void Save_EditKeepsUnknownChildOfAncestors(string edit)
    {
        using var tv = TestVaults.Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("f"));
        var recordId = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(recordId, PlaintextWithUnknownAncestorsChild(tv)));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var old = vault.Find(recordId)!;
        Assert.Single(old.Info.AncestorsUnknownElements);

        var changes = vault.BeginChanges();
        switch (edit)
        {
            case "Update":
                changes.Update(recordId, (RecordBody)old.Body with { Title = "edited" });
                break;
            case "Move":
                changes.Move(recordId, folder);
                break;
            default:
                changes.Delete(recordId);
                break;
        }

        using var reopened = Open(SaveBytes(vault, changes));
        var info = PlaintextOf(reopened, recordId).Info;
        Assert.NotEqual(old.ChangeId, reopened.Find(recordId)!.ChangeId);
        Assert.Equal(new[] { old.ChangeId, old.Info.Ancestors[0] }, info.Ancestors);
        var unknown = Assert.Single(info.AncestorsUnknownElements);
        Assert.Equal(0x8001, unknown.Tag);
        Assert.Equal(new byte[] { 8, 8 }, unknown.Value.ToArray());
        Assert.Equal(edit == "Delete" ? ObjectKind.Tombstone : ObjectKind.Record, info.Kind);
    }

    [Fact]
    public void Save_DestinationThrowsMidWrite_VaultStateUnchanged()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var objects = vault.Objects;
        var manifest = vault.Manifest;

        var changes = vault.BeginChanges();
        changes.Update(recordId, NewRecord("edited"));
        using (var failing = new FailingStream(100))
        {
            Assert.Throws<IOException>(() => vault.Save(changes, TestVaults.Writer(), failing));
        }

        Assert.Same(objects, vault.Objects);
        Assert.Same(manifest, vault.Manifest);
        Assert.Equal("r", Assert.IsType<RecordBody>(vault.Find(recordId)!.Body).Title);

        using var reopened = Open(SaveBytes(vault, changes));
        Assert.Equal("edited", Assert.IsType<RecordBody>(reopened.Find(recordId)!.Body).Title);
        Assert.Equal(2, reopened.Manifest.Revision);
        Assert.Equal(2, OwnState(reopened).Counter);
    }

    [Fact]
    public void Save_ChangeSetAlreadySaved_Throws()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);
        var changes = vault.BeginChanges();
        changes.AddFolder(Folder("f"), null);
        SaveBytes(vault, changes);

        Assert.Throws<InvalidOperationException>(() => SaveBytes(vault, changes));
        Assert.Throws<InvalidOperationException>(() => changes.AddFolder(Folder("g"), null));
    }

    [Fact]
    public void Save_AddThenDeleteInOneChangeSet_NothingWritten()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);
        var count = vault.Objects.Count;

        var changes = vault.BeginChanges();
        var folder = changes.AddFolder(Folder("f"), null);
        changes.AddRecord(NewRecord("r"), folder);
        changes.Delete(folder);
        using var reopened = Open(SaveBytes(vault, changes));

        Assert.Equal(count, reopened.Objects.Count);
        Assert.Null(reopened.Find(folder));
        Assert.Empty(OwnState(reopened).Introduced);
    }

    [Fact]
    public void Save_VaultName_ChangedOrKept()
    {
        var file = TestVaults.CreateNewBytes(out var created, vaultName: "first");
        created.Dispose();
        using var vault = Open(file);

        var kept = vault.BeginChanges();
        Assert.Equal("first", kept.VaultName);
        SaveBytes(vault, kept);
        Assert.Equal("first", vault.Manifest.VaultName);

        var renamed = vault.BeginChanges();
        renamed.VaultName = "second";
        using var reopened = Open(SaveBytes(vault, renamed));
        Assert.Equal("second", reopened.Manifest.VaultName);
        Assert.Equal(3, reopened.Manifest.Revision);
    }

    [Fact]
    public void SaveToFile_ReplaceFails_ThrowsWithoutReport_VaultUnchanged()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        var directory = Directory.CreateTempSubdirectory("klv-save-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            File.WriteAllBytes(target, file);
            using var vault = Open(file);
            var manifest = vault.Manifest;
            var objects = vault.Objects;
            var changes = vault.BeginChanges();
            changes.AddFolder(Folder("f"), null);

            if (OperatingSystem.IsWindows())
            {
                using var held = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.None);
                SaveReport? report = null;
                var ex = Record.Exception(() => report = vault.SaveToFile(changes, TestVaults.Writer(), target));
                Assert.True(ex is IOException or UnauthorizedAccessException, ex?.ToString() ?? "no exception");
                Assert.Null(report);
            }
            else
            {
                Assert.SkipWhen(IsRootUser(), "Directory permissions do not bind the superuser.");
                File.SetUnixFileMode(directory.FullName, UnixFileMode.UserRead | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
                try
                {
                    SaveReport? report = null;
                    var ex = Record.Exception(() => report = vault.SaveToFile(changes, TestVaults.Writer(), target));
                    Assert.True(ex is IOException or UnauthorizedAccessException, ex?.ToString() ?? "no exception");
                    Assert.Null(report);
                }
                finally
                {
                    File.SetUnixFileMode(directory.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
            }

            Assert.Same(manifest, vault.Manifest);
            Assert.Same(objects, vault.Objects);
            Assert.Equal(file, File.ReadAllBytes(target));

            var saved = vault.SaveToFile(changes, TestVaults.Writer(), target);
            Assert.Equal(vault.KeyBlock.Lineage[^1].Identity, saved.Head);
            Assert.Equal(2, vault.Manifest.Revision);
            using var reopened = Open(File.ReadAllBytes(target));
            Assert.Equal(2, reopened.Manifest.Revision);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void SaveToFile_ThenReadLockedAndUnlock_SameObjects()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        var directory = Directory.CreateTempSubdirectory("klv-save-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            using var vault = Open(tv.ToBytes());
            var changes = vault.BeginChanges();
            var folder = changes.AddFolder(Folder("f"), null);
            changes.Move(recordId, folder);
            vault.SaveToFile(changes, TestVaults.Writer(), target, new AtomicWriteOptions());

            using var stream = File.OpenRead(target);
            var locked = VaultFile.ReadLocked(stream, TestVaults.Context("save tests"));
            using var reopened = locked.UnlockWithPassphrase(FirstPassphraseSlot(locked), TestVaults.Passphrase, CachedKdf);
            Assert.Equal(
                vault.Objects.Select(static o => (o.ObjectId, o.ChangeId, o.Kind)),
                reopened.Objects.Select(static o => (o.ObjectId, o.ChangeId, o.Kind)));
            Assert.Equal(
                vault.SealedInOrder.Select(static s => s.Bytes.ToArray()),
                reopened.SealedInOrder.Select(static s => s.Bytes.ToArray()));
            Assert.Equal(folder, reopened.Find(recordId)!.Info.Parent);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CreateNewAndSave_DeviceState_ComputedBySameRules()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        DeviceStateBody first;
        using (created)
        {
            first = OwnState(created);
        }

        using var vault = Open(file);
        using var reopened = Open(SaveBytes(vault, vault.BeginChanges()));

        var state = OwnState(reopened);
        var heads = reopened.Objects.Select(static o => (o.ObjectId, o.ChangeId, o.Kind)).ToArray();
        var expected = DeviceStateComputer.Next(first, 1, Now, heads, [], TestVaults.DeviceLabel);
        Assert.Equal(2, state.Counter);
        Assert.Equal(first.Merged, state.Merged);
        Assert.Empty(state.Merged);
        Assert.Equal(expected.HeadsDigest.ToArray(), state.HeadsDigest.ToArray());
        Assert.Equal(HeadsDigest.Compute(heads), state.HeadsDigest.ToArray());
        Assert.Equal(expected.ObjectCount, state.ObjectCount);
        Assert.Equal(1, state.ObjectCount);
        Assert.Empty(state.Introduced);
        Assert.False(state.IntroducedTruncated);
        var stateObject = reopened.Find(DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId))!;
        Assert.Equal(2, stateObject.Info.Lamport);
        Assert.Single(stateObject.Info.Ancestors);
    }

    [Fact]
    public void Save_AfterPinnedRead_RefusedLineageNotVerified_ThenVerifyLineage_Saves()
    {
        using var tv = TestVaults.Build(new TestVaultOptions { ReIdThirdEpoch = true });
        using var vault = OpenPinned(tv, 3);
        Assert.False(vault.IsLineageFullyVerified);
        AssertRefused(EditRefusal.LineageNotVerified, vault, vault.BeginChanges());
        var path = Path.Combine(Path.GetTempPath(), "kl-pinned-" + Guid.NewGuid().ToString("N") + ".vault");
        try
        {
            var ex = Assert.Throws<EditRefusedException>(() => vault.SaveToFile(vault.BeginChanges(), TestVaults.Writer(), path));
            Assert.Equal(EditRefusal.LineageNotVerified, ex.Reason);
            Assert.False(File.Exists(path));
        }
        finally
        {
            File.Delete(path);
        }

        vault.VerifyLineage();
        Assert.True(vault.IsLineageFullyVerified);
        using var reopened = Open(SaveBytes(vault, vault.BeginChanges()));
        Assert.Equal(2, reopened.Manifest.Revision);
    }

    [Fact]
    public void VerifyLineage_TamperedOldSignature_Throws_SaveStillRefused()
    {
        using var tv = TestVaults.Build(new TestVaultOptions { ReIdThirdEpoch = true });
        var signature = tv.KeyBlock.Lineage.Single(static l => l.Epoch == 1).LinkSignature;
        tv.KeyBlockBytes[tv.KeyBlockBytes.AsSpan().IndexOf(signature) + 5] ^= 0x01;
        using var vault = OpenPinned(tv, 3);
        Assert.False(vault.IsLineageFullyVerified);
        var ex = Assert.Throws<VaultFormatException>(() => vault.VerifyLineage());
        Assert.Equal(FormatError.Tampered, ex.Category);
        Assert.False(vault.IsLineageFullyVerified);
        AssertRefused(EditRefusal.LineageNotVerified, vault, vault.BeginChanges());
    }

    private static UnlockedVault OpenPinned(TestVault tv, uint epoch)
    {
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var pin = new LineagePin(epoch, LineageDigest.Compute(tv.Header.VaultId, links, epoch));
        var locked = VaultFile.ReadLocked(new MemoryStream(tv.ToBytes()), pin);
        Assert.Equal(LineageVerification.AfterPin, locked.KeyBlock.LineageVerification);
        return locked.UnlockWithPassphrase(FirstPassphraseSlot(locked), TestVaults.Passphrase, CachedKdf);
    }

    [Fact]
    public void Save_ReportsOwnCounterAndStateChangeId()
    {
        var file = TestVaults.CreateNewBytes(out var created);
        created.Dispose();
        using var vault = Open(file);
        Assert.Equal(1, OwnState(vault).Counter);

        var (_, first) = SaveWithReport(vault, vault.BeginChanges());
        Assert.Equal(2, first.OwnCounter);
        var (bytes2, second) = SaveWithReport(vault, vault.BeginChanges());
        Assert.Equal(3, second.OwnCounter);
        Assert.Equal(3, OwnState(vault).Counter);

        using var reopened = Open(bytes2);
        Assert.Equal(3, OwnState(reopened).Counter);
        var state = reopened.Objects.Single(o => o.Body is DeviceStateBody && o.Info.DeviceId == TestVaults.DeviceId);
        Assert.Equal(state.ChangeId, second.OwnStateChangeId);
        Assert.NotEqual(first.OwnStateChangeId, second.OwnStateChangeId);
    }

    private static UnlockedVault Open(byte[] file)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("save tests"));
        return locked.UnlockWithPassphrase(FirstPassphraseSlot(locked), TestVaults.Passphrase, CachedKdf);
    }

    private static (byte[] Bytes, SaveReport Report) SaveWithReport(UnlockedVault vault, VaultChangeSet changes, WriterIdentity? writer = null, SaveOptions? options = null)
    {
        using var destination = new MemoryStream();
        var report = vault.Save(changes, writer ?? TestVaults.Writer(), destination, options);
        return (destination.ToArray(), report);
    }

    private static byte[] SaveBytes(UnlockedVault vault, VaultChangeSet changes, WriterIdentity? writer = null, SaveOptions? options = null)
    {
        using var destination = new MemoryStream();
        vault.Save(changes, writer ?? TestVaults.Writer(), destination, options);
        return destination.ToArray();
    }

    private static void AssertRefused(EditRefusal reason, UnlockedVault vault, VaultChangeSet changes)
    {
        using var destination = new MemoryStream();
        var ex = Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination));
        Assert.Equal(reason, ex.Reason);
        Assert.Equal(0, destination.Length);
    }

    private static void AssertRefused(EditRefusal reason, Id16 objectId, UnlockedVault vault, VaultChangeSet changes)
    {
        using var destination = new MemoryStream();
        var ex = Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination));
        Assert.Equal(reason, ex.Reason);
        Assert.Equal(objectId, ex.ObjectId);
        Assert.Equal(0, destination.Length);
    }

    private static Id16 PlantAeadFailed(TestVault tv, Id16 objectId, ObjectInfo info, IObjectBody body)
    {
        var changeId = tv.NewChangeId();
        var bytes = tv.Seal(objectId, info, body, changeId: changeId).Bytes.ToArray();
        bytes[SealedObject.PrefixLength + 3] ^= 0x01;
        tv.Put(SealedObject.Parse(bytes));
        return changeId;
    }

    private static int PrefixLength(byte[] file) => 32 + (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(28));

    private static DeviceStateBody OwnState(UnlockedVault vault)
        => vault.DeviceStates.Single(static s => s.DeviceId == TestVaults.DeviceId).State;

    private static byte[] SealedBytes(UnlockedVault vault, Id16 objectId)
        => vault.SealedInOrder.Single(s => s.ObjectId == objectId).Bytes.ToArray();

    private static ObjectPlaintext PlaintextOf(UnlockedVault vault, Id16 objectId)
    {
        Assert.True(vault.SealedInOrder.Single(s => s.ObjectId == objectId).TryUnseal(vault.Keys, out var plaintext));
        return ObjectPlaintextCodec.Decode(plaintext);
    }

    private static IObjectBody BodyOf(UnlockedVault vault, Id16 objectId)
    {
        var plaintext = PlaintextOf(vault, objectId);
        return BodyCodec.Decode(plaintext.Info.Kind, plaintext.Body);
    }

    private static IObjectBody BodyOf(TestVault tv, Id16 objectId)
    {
        Assert.True(tv.Get(objectId).TryUnseal(tv.Keys, out var plaintext));
        var decoded = ObjectPlaintextCodec.Decode(plaintext);
        return BodyCodec.Decode(decoded.Info.Kind, decoded.Body);
    }

    private static IReadOnlyList<DeletedEntry> ShardEntries(UnlockedVault vault, Id16 deletedId)
    {
        var shard = vault.Find(DerivedIds.DeletedShard(vault.Keys, deletedId.ToArray()[0]))!;
        return Assert.IsType<DeletedSetShardBody>(shard.Body).Entries;
    }

    private static void AssertExtracts(UnlockedVault vault, Id16 attachmentId, byte[] content)
    {
        var directory = Directory.CreateTempSubdirectory("klv-save-");
        try
        {
            var path = Path.Combine(directory.FullName, "out.bin");
            Assert.Equal(AttachmentExtractStatus.Ok, vault.ExtractAttachment(attachmentId, path));
            Assert.Equal(content, File.ReadAllBytes(path));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static (Id16 Attachment, Id16[] Chunks, byte[] Content) AddAttachment(TestVault tv, Id16 record, int length, Id16[]? chunkIds = null)
    {
        var content = new byte[length];
        tv.Context.Random.Fill(content);
        var attachmentId = tv.NewObjectId();
        var count = AttachmentChunkReader.ChunkCount(length);
        var ids = chunkIds ?? Enumerable.Range(0, count).Select(_ => tv.NewObjectId()).ToArray();
        for (var i = 0; i < count; i++)
        {
            var start = i * FormatLimits.ChunkSize;
            var data = content.AsMemory(start, Math.Min(FormatLimits.ChunkSize, length - start)).ToArray();
            tv.Put(tv.Seal(ids[i], tv.Info(ObjectKind.AttachmentChunk, parent: attachmentId) with { WriterVersion = null }, new ChunkBody(i, data)));
        }

        tv.Put(tv.Seal(
            attachmentId,
            tv.Info(ObjectKind.Attachment, parent: record),
            new AttachmentBody("file.bin", length, SHA256.HashData(content), ids, null, Now)));
        return (attachmentId, ids, content);
    }

    /// <summary>An object plaintext for a Kind 2 record whose Ancestors container holds an unknown ignorable child.</summary>
    private static byte[] PlaintextWithUnknownAncestorsChild(TestVault tv)
    {
        var info = TlvElement.OfContainer(
            0x0001,
            [
                TlvElement.OfInt64(0x0001, (long)ObjectKind.Record),
                TlvElement.OfInt64(0x0002, 2),
                TlvElement.OfId(0x0003, TlvType.Uuid, OtherDevice),
                TlvElement.OfTimestamp(0x0004, Now),
                TlvElement.OfContainer(0x0005, [TlvElement.OfId(0x0001, TlvType.ChangeRef, tv.NewChangeId()), TlvElement.OfBytes(0x8001, new byte[] { 8, 8 })]),
            ]);
        var root = new List<TlvElement> { info, BodyCodec.Encode(NewRecord("ancestors")) };
        root.Add(Padding.Create(TlvEncoder.EncodedLength(root), FormatLimits.MaxObjectPlaintextLength));
        return TlvEncoder.Encode(root);
    }

    private static FolderBody Folder(string title) => new(title, Now, Now, null);

    private static RecordBody NewRecord(string title) => new(title, Now, Now, null, "login", null, [], [], null, null, []);

    private static RecordField CertificateField(byte[] der) =>
        new("certificate", new GroupValue([new GroupPart("certificate", new BinaryValue(der))]));

    /// <summary>An <c>x509_certificate</c> group of four 60 KiB parts, as history holds it (history values are never checked).</summary>
    private static GroupValue LargeCertificateGroup(int seed) => new(
    [
        new GroupPart("certificate", new BinaryValue(TestKeyMaterial.Bytes(61_440, seed))),
        new GroupPart("chain", new BinaryValue(TestKeyMaterial.Bytes(61_440, seed + 100))),
        new GroupPart("key_password", new TextValue(new string('k', 61_440))),
        new GroupPart("private_key", new BinaryValue(TestKeyMaterial.Bytes(61_440, seed + 200))),
    ]);

    private static UnknownBody UnknownKind42()
        => new((ObjectKind)42, TlvElement.OfContainer(0x0002, [TlvElement.OfBytes(0x0001, new byte[] { 1, 2, 3 })]));

    private static Id16 IdStartingWith(byte first, byte last)
    {
        var bytes = new byte[16];
        bytes[0] = first;
        bytes[15] = last;
        return Id16.WithUuidV4Bits(bytes);
    }

    private static Id16 FirstPassphraseSlot(LockedVault locked)
        => locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId;

    private static SecretBuffer CachedKdf(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
    {
        var key = string.Join('|', Convert.ToHexString(password), Convert.ToHexString(salt), p.ToString(), tagLength.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (!KdfCache.TryGetValue(key, out var value))
        {
            using var derived = Argon2id.Derive(password, salt, p, tagLength);
            value = KdfCache.GetOrAdd(key, derived.Span.ToArray());
        }

        return SecretBuffer.CopyOf(value);
    }

    private static bool IsRootUser()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("id", "-u") { RedirectStandardOutput = true });
            return p!.StandardOutput.ReadToEnd().Trim() == "0";
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    /// <summary>A destination that fails once more than a given number of bytes have been written.</summary>
    private sealed class FailingStream : MemoryStream
    {
        private readonly int _limit;

        public FailingStream(int limit)
        {
            _limit = limit;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (Length + count > _limit)
            {
                throw new IOException("The disk is full.");
            }

            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer) => Write(buffer.ToArray(), 0, buffer.Length);
    }
}
