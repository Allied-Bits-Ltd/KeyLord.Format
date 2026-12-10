// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Collections.Concurrent;
using System.Security.Cryptography;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Crypto;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class RepairTests
{
    private const byte Shard = 0x42;

    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    private static readonly VaultTimestamp Earlier = new(1_700_000_000_000);

    private static readonly VaultTimestamp Later = new(Now.UnixMilliseconds + 86_400_000L);

    private static readonly Id16 OtherDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000002");

    [Fact]
    public void Save_ShardWithNothingAdded_CopiedVerbatim()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(Shard, 1);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);

        // The stored entry is greater than the one the deletion adds (a later DeletedAt), so nothing changes.
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(chunk, IdStartingWith(0x99, 1), Later)])));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = SealedBytes(vault, shardId);

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        var (bytes, report) = SaveWithReport(vault, changes);

        Assert.DoesNotContain(report.Written, w => w.ObjectId == shardId);
        Assert.Empty(report.Repairs);
        using var reopened = Open(bytes);
        Assert.Equal(before, SealedBytes(reopened, shardId));
        Assert.Null(reopened.Find(chunk));
        Assert.Equal(ObjectKind.Tombstone, reopened.Find(attachment)!.Kind);
    }

    [Fact]
    public void Save_ShardEntryReplacedByGreaterNewEntry_NewChangeWritten()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(Shard, 1);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(chunk, IdStartingWith(0x99, 1), Earlier)])));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var chunkChange = vault.Find(chunk)!.ChangeId;

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        var (bytes, report) = SaveWithReport(vault, changes);

        Assert.Contains(report.Written, w => w.ObjectId == shardId);
        using var reopened = Open(bytes);
        Assert.Equal(new[] { new DeletedEntry(chunk, chunkChange, Now) }, Entries(reopened, shardId));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Save_RepairedShard_DuplicateAcrossHeldAndSalvaged_GreatestKept(bool heldIsGreater)
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var x = IdStartingWith(Shard, 1);
        var small = new DeletedEntry(x, IdStartingWith(0x99, 1), Earlier);
        var great = new DeletedEntry(x, IdStartingWith(0x99, 2), Later);
        var (held, salvaged) = heldIsGreater ? (great, small) : (small, great);
        var plaintext = ShardPlaintext(tv.Info(ObjectKind.DeletedSetShard, lamport: 5, deviceId: OtherDevice), [EntryElement(salvaged), ShortObjectIdEntry()]);
        tv.Put(tv.SealPlaintext(shardId, plaintext));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Single(vault.Quarantined);
        var options = new SaveOptions { LastValidShard = s => s == Shard ? new HeldShardVersion(IdStartingWith(0x77, 1), [held], 1, OtherDevice, Earlier) : null };

        var (bytes, _) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        using var reopened = Open(bytes);
        Assert.Equal(new[] { great }, Entries(reopened, shardId));
    }

    [Fact]
    public void ShardSalvage_DuplicateEntries_GreatestKept()
    {
        var x = IdStartingWith(Shard, 1);
        var y = IdStartingWith(Shard, 2);
        var small = new DeletedEntry(x, IdStartingWith(0x99, 9), Earlier);
        var great = new DeletedEntry(x, IdStartingWith(0x99, 1), Later);
        var sameTimeSmall = new DeletedEntry(y, IdStartingWith(0x99, 1), Earlier);
        var sameTimeGreat = new DeletedEntry(y, IdStartingWith(0x99, 2), Earlier);
        var plaintext = TlvEncoder.Encode([TlvElement.OfContainer(
            0x0002,
            [EntryElement(small), EntryElement(sameTimeGreat), EntryElement(great), EntryElement(sameTimeSmall)])]);

        Assert.Equal(new[] { great, sameTimeGreat }, ShardSalvage.Entries(plaintext, Shard));
    }

    [Fact]
    public void Save_QuarantinedShardAeadFailed_RebuiltFromNewEntries_Reported()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(Shard, 1);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var damagedChange = PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 9));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(QuarantineReason.AuthenticationFailed, Assert.Single(vault.Quarantined).Reason);
        var chunkChange = vault.Find(chunk)!.ChangeId;

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        var (bytes, report) = SaveWithReport(vault, changes);

        var repair = Assert.Single(report.Repairs);
        Assert.Equal(new RepairNotice(shardId, RepairTarget.DeletedSetShard, RepairCause.Quarantined), repair);
        Assert.Equal(0, repair.SalvagedEntries);
        Assert.Contains(report.Written, w => w.ObjectId == shardId);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var shard = reopened.Find(shardId)!;
        Assert.Equal(new[] { damagedChange }, shard.Info.Ancestors);
        var entry = Assert.Single(Assert.IsType<DeletedSetShardBody>(shard.Body).Entries);
        Assert.Equal(new DeletedEntry(chunk, chunkChange, Now), entry);
        Assert.Empty(report.LiveObjectsInSalvagedEntries);
    }

    [Fact]
    public void Save_QuarantinedShardAeadPassed_SalvagesParseableEntriesOnly()
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var good1 = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        var good2 = new DeletedEntry(IdStartingWith(Shard, 2), IdStartingWith(0x99, 2), Earlier);
        var wrongShard = new DeletedEntry(IdStartingWith(0x43, 3), IdStartingWith(0x99, 3), Earlier);
        var plaintext = ShardPlaintext(
            tv.Info(ObjectKind.DeletedSetShard, lamport: 5, deviceId: OtherDevice),
            [EntryElement(good1), ShortObjectIdEntry(), EntryElement(good2), EntryElement(wrongShard)]);
        tv.Put(tv.SealPlaintext(shardId, plaintext));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var quarantined = Assert.Single(vault.Quarantined);
        Assert.True(quarantined.AuthenticationPassed);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        var repair = Assert.Single(report.Repairs);
        Assert.Equal(RepairCause.Quarantined, repair.Cause);
        Assert.Equal(2, repair.SalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.Equal(new[] { good1, good2 }, Entries(reopened, shardId));
    }

    [Fact]
    public void Save_ShardOver64KiBUnknown_RepairedUnknownDropped_EntriesKept()
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var entries = new[]
        {
            new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier)
            {
                UnknownElements = [TlvElement.OfBytes(0x8101, new byte[] { 1, 2, 3 })],
            },
            new DeletedEntry(IdStartingWith(Shard, 2), IdStartingWith(0x99, 2), Earlier),
        };
        var body = new DeletedSetShardBody(entries) { UnknownElements = [TlvElement.OfBytes(0x8100, new byte[70_000])] };
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard, lamport: 4), body, [TlvElement.OfBytes(0x8200, new byte[] { 7 })]));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var stored = vault.Find(shardId)!;
        Assert.True(stored.UnknownBytes > FormatLimits.MaxUnknownBytesPerObject);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        var repair = Assert.Single(report.Repairs);
        Assert.Equal(new RepairNotice(shardId, RepairTarget.DeletedSetShard, RepairCause.UnknownDataTooLarge) { SalvagedEntries = 2 }, repair);
        using var reopened = Open(bytes);
        var shard = reopened.Find(shardId)!;
        Assert.Equal(0, shard.UnknownBytes);
        Assert.Empty(shard.UnknownRootElements);
        var repaired = Assert.IsType<DeletedSetShardBody>(shard.Body);
        Assert.Empty(repaired.UnknownElements);
        Assert.All(repaired.Entries, static e => Assert.Empty(e.UnknownElements));
        Assert.Equal(entries.Select(static e => (e.ObjectId, e.FinalChangeId, e.DeletedAt)), repaired.Entries.Select(static e => (e.ObjectId, e.FinalChangeId, e.DeletedAt)));
        Assert.Equal(new[] { stored.ChangeId }, shard.Info.Ancestors);
        Assert.Equal(5, shard.Info.Lamport);
    }

    [Theory]
    [InlineData(3, 5)]
    [InlineData(9, 10)]
    public void Save_ShardOver64KiBUnknown_LamportFromStoredAndHighestSeen(long highestSeen, long expected)
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var body = new DeletedSetShardBody([new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier)])
        {
            UnknownElements = [TlvElement.OfBytes(0x8100, new byte[70_000])],
        };
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard, lamport: 4), body));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var options = new SaveOptions(HighestSeenLamport: id => id == shardId ? highestSeen : null);

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), options: options));

        Assert.Equal(expected, reopened.Find(shardId)!.Info.Lamport);
    }

    [Fact]
    public void Save_ValidShardAtMaxLamport_ExtendedWithoutRefusal()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(Shard, 1);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var earlier = new DeletedEntry(IdStartingWith(Shard, 9), IdStartingWith(0x99, 9), Earlier);
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard, lamport: FormatLimits.MaxLamport, deviceId: OtherDevice), new DeletedSetShardBody([earlier])));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var stored = vault.Find(shardId)!;

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        var (bytes, report) = SaveWithReport(vault, changes);

        Assert.Contains(report.Written, w => w.ObjectId == shardId);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var shard = reopened.Find(shardId)!;
        Assert.Equal(FormatLimits.MaxLamport, shard.Info.Lamport);
        Assert.Equal(stored.ChangeId, shard.Info.Ancestors[0]);
        Assert.Equal(new[] { chunk, earlier.ObjectId }, Entries(reopened, shardId).Select(static e => e.ObjectId).ToArray());
    }

    [Theory]
    [InlineData("salvaged")]
    [InlineData("held")]
    [InlineData("overLimit")]
    public void Save_EntriesNameLiveChunks_ParentAttachmentReportedOnce_ChunksKept(string source)
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk1 = IdStartingWith(Shard, 1);
        var chunk2 = IdStartingWith(Shard, 2);
        var attachment = AddAttachmentWithChunks(tv, record, chunk1, chunk2);
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var entries = new[]
        {
            new DeletedEntry(chunk1, IdStartingWith(0x99, 1), Earlier),
            new DeletedEntry(chunk2, IdStartingWith(0x99, 2), Earlier),
        };
        SaveOptions? options = null;
        switch (source)
        {
            case "salvaged":
                tv.Put(tv.SealPlaintext(shardId, ShardPlaintext(
                    tv.Info(ObjectKind.DeletedSetShard, deviceId: OtherDevice),
                    [.. entries.Select(EntryElement), EntryElement(new DeletedEntry(IdStartingWith(0x43, 1), IdStartingWith(0x99, 3), Earlier))])));
                break;
            case "held":
                PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 9));
                options = new SaveOptions { LastValidShard = _ => new HeldShardVersion(IdStartingWith(0x77, 1), entries, 1, OtherDevice, Earlier) };
                break;
            default:
                tv.Put(tv.Seal(
                    shardId,
                    tv.Info(ObjectKind.DeletedSetShard),
                    new DeletedSetShardBody(entries) { UnknownElements = [TlvElement.OfBytes(0x8100, new byte[70_000])] }));
                break;
        }

        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var chunkBytes = new[] { SealedBytes(vault, chunk1), SealedBytes(vault, chunk2) };

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.Equal(new[] { attachment }, report.LiveObjectsInSalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Equal(chunkBytes[0], SealedBytes(reopened, chunk1));
        Assert.Equal(chunkBytes[1], SealedBytes(reopened, chunk2));
        Assert.Equal(new[] { chunk1, chunk2 }, Entries(reopened, shardId).Select(static e => e.ObjectId).ToArray());
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("tombstoned")]
    public void Save_SalvagedEntryNamesChunkWithoutLiveAttachment_NothingReported(string parent)
    {
        using var tv = TestVaults.Build();
        var chunk = IdStartingWith(Shard, 1);
        var attachmentId = tv.NewObjectId();
        tv.Put(tv.Seal(chunk, tv.Info(ObjectKind.AttachmentChunk, parent: attachmentId) with { WriterVersion = null }, new ChunkBody(0, new byte[] { 1, 2, 3 })));
        if (parent == "tombstoned")
        {
            tv.Put(tv.Seal(attachmentId, tv.Info(ObjectKind.Tombstone), new TombstoneBody(Earlier, ObjectKind.Attachment)));
        }

        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 9));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var options = new SaveOptions { LastValidShard = _ => new HeldShardVersion(IdStartingWith(0x77, 1), [new DeletedEntry(chunk, IdStartingWith(0x99, 1), Earlier)], 1, OtherDevice, Earlier) };

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.Empty(report.LiveObjectsInSalvagedEntries);
        using var reopened = Open(bytes);
        Assert.NotNull(reopened.Find(chunk));
    }

    [Fact]
    public void Save_OtherKindAtShardId_RepairedCauseOtherKind()
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, 0x10);
        var squatterChange = tv.NewChangeId();
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.Folder, lamport: 9), Folder("squatter"), changeId: squatterChange));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(shardId, Assert.Single(vault.Quarantined).ObjectId);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        var repair = Assert.Single(report.Repairs);
        Assert.Equal(new RepairNotice(shardId, RepairTarget.DeletedSetShard, RepairCause.OtherKind), repair);
        Assert.Equal(0, repair.SalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var shard = reopened.Find(shardId)!;
        Assert.Equal(ObjectKind.DeletedSetShard, shard.Kind);
        Assert.Empty(Assert.IsType<DeletedSetShardBody>(shard.Body).Entries);
        Assert.Equal(new[] { squatterChange }, shard.Info.Ancestors);
        Assert.Equal(1, shard.Info.Lamport);
    }

    [Fact]
    public void Save_RepairedShard_AncestorsDamagedChangeId_LamportFromHighestSeen()
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var damagedChange = tv.NewChangeId();
        var plaintext = ShardPlaintext(
            tv.Info(ObjectKind.DeletedSetShard, lamport: 50, deviceId: OtherDevice) with { Ancestors = [tv.NewChangeId()] },
            [EntryElement(new DeletedEntry(IdStartingWith(0x43, 1), IdStartingWith(0x99, 1), Earlier))]);
        tv.Put(tv.SealPlaintext(shardId, plaintext, damagedChange));
        tv.RefreshDeviceState();
        var file = tv.ToBytes();
        var options = new SaveOptions(HighestSeenLamport: id => id == shardId ? 7 : null);

        using var vault = Open(file);
        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), TestVaults.Writer(deviceId: OtherDevice), options));
        var shard = reopened.Find(shardId)!;
        Assert.Equal(new[] { damagedChange }, shard.Info.Ancestors);
        Assert.Equal(8, shard.Info.Lamport);
        Assert.Equal(OtherDevice, shard.Info.DeviceId);
        Assert.Equal(Now, shard.Info.ChangedAt);
        Assert.Equal(TestVaults.WriterVersion, shard.Info.WriterVersion);
        Assert.Null(shard.Info.Parent);

        using var again = Open(file);
        using var withoutRecord = Open(SaveBytes(again, again.BeginChanges()));
        Assert.Equal(1, withoutRecord.Find(shardId)!.Info.Lamport);
    }

    [Theory]
    [InlineData(9L, 7L, 10L)]
    [InlineData(3L, 7L, 8L)]
    [InlineData(4_611_686_018_427_387_904L, 0L, 4_611_686_018_427_387_904L)]
    public void Save_RepairedShard_LamportCountsHeldVersion(long heldLamport, long highestSeen, long expected)
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 9));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var held = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        var options = new SaveOptions(HighestSeenLamport: id => id == shardId ? highestSeen : null)
        {
            LastValidShard = s => s == Shard ? new HeldShardVersion(IdStartingWith(0x77, 1), [held], heldLamport, OtherDevice, Earlier) : null,
        };

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), options: options));

        Assert.Equal(expected, reopened.Find(shardId)!.Info.Lamport);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(4_611_686_018_427_387_905L)]
    public void HeldShardVersion_LamportOutsideRange_ArgumentException(long lamport)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => new HeldShardVersion(IdStartingWith(0x77, 1), [], lamport, OtherDevice, Earlier));
        Assert.Equal("lamport", ex.ParamName);
    }

    [Fact]
    public void HeldShardVersion_ValidValues_Kept_NullEntriesRefused()
    {
        var held = new HeldShardVersion(IdStartingWith(0x77, 1), [], FormatLimits.MaxLamport, OtherDevice, Earlier);
        Assert.Equal((FormatLimits.MaxLamport, OtherDevice, Earlier), (held.Lamport, held.DeviceId, held.ChangedAt));
        Assert.Throws<ArgumentNullException>(() => new HeldShardVersion(IdStartingWith(0x77, 1), null!, 1, OtherDevice, Earlier));
    }

    [Fact]
    public void Save_LastValidShardEntries_Merged()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(Shard, 3);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var damagedChange = PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 9));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var lastValidChange = IdStartingWith(0x77, 1);
        var held1 = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        var held2 = new DeletedEntry(IdStartingWith(Shard, 5), IdStartingWith(0x99, 5), Earlier);
        var heldElsewhere = new DeletedEntry(IdStartingWith(0x43, 1), IdStartingWith(0x99, 6), Earlier);
        var options = new SaveOptions
        {
            LastValidShard = s => s == Shard ? new HeldShardVersion(lastValidChange, [held2, heldElsewhere, held1], 1, OtherDevice, Earlier) : null,
        };

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        var (bytes, report) = SaveWithReport(vault, changes, options: options);

        Assert.Equal(0, Assert.Single(report.Repairs).SalvagedEntries);
        using var reopened = Open(bytes);
        var shard = reopened.Find(shardId)!;
        Assert.Equal(new[] { damagedChange, lastValidChange }, shard.Info.Ancestors);
        Assert.Equal(
            new[] { held1.ObjectId, chunk, held2.ObjectId },
            Assert.IsType<DeletedSetShardBody>(shard.Body).Entries.Select(static e => e.ObjectId).ToArray());
        Assert.Equal(held1, Entries(reopened, shardId)[0]);
    }

    [Fact]
    public void Save_DamagedShard_RepairedEvenWithoutNewEntries_ReopensWithoutQuarantine()
    {
        using var tv = TestVaults.Build();
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 1));
        var otherQuarantined = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(otherQuarantined, new byte[] { 9, 9 }));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(2, vault.Quarantined.Count);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        Assert.Equal(shardId, Assert.Single(report.Repairs).ObjectId);
        Assert.Equal(otherQuarantined, Assert.Single(vault.Quarantined).ObjectId);
        Assert.Equal(ObjectKind.DeletedSetShard, vault.Find(shardId)!.Kind);
        using var reopened = Open(bytes);
        Assert.Equal(otherQuarantined, Assert.Single(reopened.Quarantined).ObjectId);
        Assert.Empty(Assert.IsType<DeletedSetShardBody>(reopened.Find(shardId)!.Body).Entries);

        var (_, second) = SaveWithReport(reopened, reopened.BeginChanges());
        Assert.Empty(second.Repairs);
        Assert.DoesNotContain(second.Written, w => w.ObjectId == shardId);
    }

    [Fact]
    public void ShardSalvage_GarbagePlaintext_ReturnsEmptyWithoutThrowing()
    {
        var random = new byte[4096];
        new DeterministicRandom("salvage garbage").Fill(random);
        var bodyNotContainer = TlvEncoder.Encode([TlvElement.OfBytes(0x0002, new byte[] { 1, 2, 3 })]);
        var wellFormed = TlvEncoder.Encode([TlvElement.OfContainer(0x0002, [EntryElement(new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier))])]);
        var lengthTooLong = wellFormed.ToArray();
        lengthTooLong[3] = 0xFF;
        var entryNotContainer = TlvEncoder.Encode([TlvElement.OfContainer(0x0002, [TlvElement.OfBytes(0x0001, new byte[40])])]);
        var entryMissingDeletedAt = TlvEncoder.Encode([TlvElement.OfContainer(
            0x0002,
            [TlvElement.OfContainer(0x0001, [TlvElement.OfId(0x0001, TlvType.ObjectRef, IdStartingWith(Shard, 1)), TlvElement.OfId(0x0002, TlvType.ChangeRef, IdStartingWith(0x99, 1))])])]);
        var entryWithTwoObjectIds = TlvEncoder.Encode([TlvElement.OfContainer(
            0x0002,
            [TlvElement.OfContainer(
                0x0001,
                [
                    TlvElement.OfId(0x0001, TlvType.ObjectRef, IdStartingWith(Shard, 1)),
                    TlvElement.OfId(0x0001, TlvType.ObjectRef, IdStartingWith(Shard, 2)),
                    TlvElement.OfId(0x0002, TlvType.ChangeRef, IdStartingWith(0x99, 1)),
                    TlvElement.OfTimestamp(0x0003, Earlier),
                ])])]);

        foreach (var garbage in new[] { Array.Empty<byte>(), new byte[] { 2, 0 }, random, bodyNotContainer, lengthTooLong, wellFormed[..^3], entryNotContainer, entryMissingDeletedAt, entryWithTwoObjectIds })
        {
            Assert.Empty(ShardSalvage.Entries(garbage, Shard));
        }

        var entry = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        Assert.Equal(new[] { entry }, ShardSalvage.Entries(wellFormed, Shard));
        Assert.Empty(ShardSalvage.Entries(wellFormed, 0x43));
    }

    [Fact]
    public void Save_SalvagedEntryNamesLiveRecord_RecordStaysLive_EntryKept_Reported()
    {
        using var tv = TestVaults.Build();
        var recordId = IdStartingWith(Shard, 7);
        tv.Put(tv.Seal(recordId, tv.Info(ObjectKind.Record), NewRecord("live")));
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var salvaged = new DeletedEntry(recordId, IdStartingWith(0x99, 7), Earlier);
        var plaintext = ShardPlaintext(
            tv.Info(ObjectKind.DeletedSetShard, deviceId: OtherDevice),
            [EntryElement(salvaged), EntryElement(new DeletedEntry(IdStartingWith(0x43, 1), IdStartingWith(0x99, 1), Earlier))]);
        tv.Put(tv.SealPlaintext(shardId, plaintext));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var recordChange = vault.Find(recordId)!.ChangeId;
        var recordBytes = SealedBytes(vault, recordId);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        Assert.Equal(new[] { recordId }, report.LiveObjectsInSalvagedEntries);
        Assert.DoesNotContain(report.Written, w => w.ObjectId == recordId);
        using var reopened = Open(bytes);
        Assert.Equal(recordChange, reopened.Find(recordId)!.ChangeId);
        Assert.Equal(recordBytes, SealedBytes(reopened, recordId));
        Assert.Equal(new[] { salvaged }, Entries(reopened, shardId));
    }

    [Fact]
    public void Save_LastValidShardEntryNamesLiveRecord_RecordStaysLive_Reported()
    {
        using var tv = TestVaults.Build();
        var recordId = IdStartingWith(Shard, 7);
        tv.Put(tv.Seal(recordId, tv.Info(ObjectKind.Record), NewRecord("live")));
        var tombstoned = IdStartingWith(Shard, 8);
        tv.Put(tv.Seal(tombstoned, tv.Info(ObjectKind.Tombstone), new TombstoneBody(Earlier, ObjectKind.Record)));
        var shardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        PlantAeadFailedShard(tv, shardId, IdStartingWith(Shard, 1));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var recordChange = vault.Find(recordId)!.ChangeId;
        var held = new DeletedEntry(recordId, IdStartingWith(0x99, 7), Earlier);
        var heldTombstoned = new DeletedEntry(tombstoned, IdStartingWith(0x99, 8), Earlier);
        var options = new SaveOptions { LastValidShard = _ => new HeldShardVersion(IdStartingWith(0x77, 1), [held, heldTombstoned], 1, OtherDevice, Earlier) };

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.Equal(new[] { recordId }, report.LiveObjectsInSalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Equal(ObjectKind.Record, reopened.Find(recordId)!.Kind);
        Assert.Equal(recordChange, reopened.Find(recordId)!.ChangeId);
        Assert.Equal(new[] { held, heldTombstoned }, Entries(reopened, shardId));
    }

    [Fact]
    public void Save_SalvagedEntryNamesDerivedIdObject_Ignored()
    {
        using var tv = TestVaults.Build();
        var recipientsId = tv.RecipientsId;
        var shard = recipientsId.ToArray()[0];
        var shardId = DerivedIds.DeletedShard(tv.Keys, shard);
        var salvaged = new DeletedEntry(recipientsId, IdStartingWith(0x99, 1), Earlier);
        PlantAeadFailedShard(tv, shardId, IdStartingWith(shard, 1));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var options = new SaveOptions { LastValidShard = s => s == shard ? new HeldShardVersion(IdStartingWith(0x77, 1), [salvaged], 1, OtherDevice, Earlier) : null };

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.Empty(report.LiveObjectsInSalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Equal(ObjectKind.EpochRecipients, reopened.Find(recipientsId)!.Kind);
        Assert.Equal(new[] { salvaged }, Entries(reopened, shardId));
    }

    [Fact]
    public void Save_RepairedOrExtendedShard_NotInIntroduced()
    {
        using var tv = TestVaults.Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(0x43, 1);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var extendedId = DerivedIds.DeletedShard(tv.Keys, 0x43);
        tv.Put(tv.Seal(extendedId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(IdStartingWith(0x43, 9), IdStartingWith(0x99, 1), Earlier)])));
        var repairedId = DerivedIds.DeletedShard(tv.Keys, Shard);
        PlantAeadFailedShard(tv, repairedId, IdStartingWith(Shard, 1));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        var (bytes, report) = SaveWithReport(vault, changes);

        Assert.Contains(report.Written, w => w.ObjectId == extendedId);
        Assert.Contains(report.Written, w => w.ObjectId == repairedId);
        using var reopened = Open(bytes);
        var state = reopened.DeviceStates.Single(static s => s.DeviceId == TestVaults.DeviceId).State;
        Assert.DoesNotContain(state.Introduced, p => p.Object == extendedId);
        Assert.DoesNotContain(state.Introduced, p => p.Object == repairedId);
        Assert.Contains(state.Introduced, p => p.Object == attachment);
    }

    [Fact]
    public void Save_OwnStateQuarantined_Repaired_CounterFromTrustStore_AncestorsDamagedThenLastKnown()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        var damaged = PlantAeadFailed(tv, stateId, tv.Info(ObjectKind.DeviceState, lamport: 900), StateBody(500));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(stateId, Assert.Single(vault.Quarantined).ObjectId);
        var lastKnown = IdStartingWith(0x77, 2);
        var options = new SaveOptions(HighestSeenLamport: id => id == stateId ? 4 : null) { OwnLastCounter = 7, OwnLastStateChangeId = lastKnown };

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.Equal(new[] { new RepairNotice(stateId, RepairTarget.OwnDeviceState, RepairCause.Quarantined) }, report.Repairs);
        Assert.Contains(report.Written, w => w.ObjectId == stateId);
        Assert.Empty(vault.Quarantined);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var state = reopened.Find(stateId)!;
        Assert.Equal(ObjectKind.DeviceState, state.Kind);
        Assert.Equal(8, Assert.IsType<DeviceStateBody>(state.Body).Counter);
        Assert.Equal(new[] { damaged, lastKnown }, state.Info.Ancestors);
        Assert.Equal(5, state.Info.Lamport);
        Assert.Equal(TestVaults.DeviceId, state.Info.DeviceId);
        Assert.Equal(Now, state.Info.ChangedAt);
    }

    [Fact]
    public void Save_OwnStateQuarantinedWithHugeCounter_DamagedCounterNeverUsed()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        var damaged = tv.NewChangeId();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState, lamport: 1_000, deviceId: OtherDevice), StateBody(1L << 40), changeId: damaged));
        using var vault = Open(tv.ToBytes());
        var quarantined = Assert.Single(vault.Quarantined);
        Assert.Equal(stateId, quarantined.ObjectId);
        Assert.True(quarantined.AuthenticationPassed);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: new SaveOptions { OwnLastCounter = 5, OwnLastStateChangeId = damaged });

        Assert.Equal(new[] { new RepairNotice(stateId, RepairTarget.OwnDeviceState, RepairCause.Quarantined) }, report.Repairs);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var state = reopened.Find(stateId)!;
        Assert.Equal(6, Assert.IsType<DeviceStateBody>(state.Body).Counter);
        Assert.Equal(1, state.Info.Lamport);
        Assert.Equal(new[] { damaged }, state.Info.Ancestors);
    }

    [Theory]
    [InlineData(5L, 9L, 10L)]
    [InlineData(12L, 9L, 13L)]
    public void Save_OwnStateOver64KiBUnknown_CounterIsMaxOfTrustStoreAndValidVersionPlusOne(long trustStore, long decoded, long expected)
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), StateBody(decoded) with { UnknownElements = [TlvElement.OfBytes(0x8100, new byte[70_000])] }));
        using var vault = Open(tv.ToBytes());
        Assert.True(vault.Find(stateId)!.UnknownBytes > FormatLimits.MaxUnknownBytesPerObject);

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), options: new SaveOptions { OwnLastCounter = trustStore }));

        Assert.Equal(expected, Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Counter);
    }

    [Fact]
    public void Save_OwnStateSquattedByRecord_RepairedReported_ReopensClean()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        var folder = tv.Add(tv.Info(ObjectKind.Folder), Folder("f"));
        tv.RefreshDeviceState();
        var squatter = tv.NewChangeId();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.Record, parent: folder, lamport: 6, deviceId: OtherDevice), NewRecord("planted"), changeId: squatter));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(ObjectKind.Record, vault.Find(stateId)!.Kind);
        Assert.Empty(vault.Quarantined);

        // Deleting the folder must not reach the squatter, whose Parent names it.
        var changes = vault.BeginChanges();
        changes.Delete(folder);
        var (bytes, report) = SaveWithReport(vault, changes, options: new SaveOptions { OwnLastCounter = 3 });

        Assert.Equal(new[] { new RepairNotice(stateId, RepairTarget.OwnDeviceState, RepairCause.OtherKind) }, report.Repairs);
        Assert.Equal(ObjectKind.DeviceState, vault.Find(stateId)!.Kind);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var state = reopened.Find(stateId)!;
        Assert.Equal(ObjectKind.DeviceState, state.Kind);
        Assert.Equal(4, Assert.IsType<DeviceStateBody>(state.Body).Counter);
        Assert.Equal(new[] { squatter }, state.Info.Ancestors);
        Assert.Equal(7, state.Info.Lamport);
        Assert.Null(state.Info.Parent);
        Assert.Equal(ObjectKind.Tombstone, reopened.Find(folder)!.Kind);
        Assert.Equal(TestVaults.DeviceId, Assert.Single(reopened.DeviceStates).DeviceId);

        var (_, again) = SaveWithReport(reopened, reopened.BeginChanges());
        Assert.Empty(again.Repairs);
        Assert.Equal(5, Assert.Single(reopened.DeviceStates).State.Counter);
    }

    [Fact]
    public void Save_OwnStateSquattedByQuarantinedRecord_RepairedCauseOtherKind()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        var squatter = tv.NewChangeId();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.Record, lamport: 50), NewRecord("planted"), changeId: squatter));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(stateId, Assert.Single(vault.Quarantined).ObjectId);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        Assert.Equal(new[] { new RepairNotice(stateId, RepairTarget.OwnDeviceState, RepairCause.OtherKind) }, report.Repairs);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var state = reopened.Find(stateId)!;
        Assert.Equal(1, Assert.IsType<DeviceStateBody>(state.Body).Counter);
        Assert.Equal(1, state.Info.Lamport);
        Assert.Equal(new[] { squatter }, state.Info.Ancestors);
    }

    [Fact]
    public void Save_OwnStateOver64KiBUnknown_RegeneratedWithoutUnknowns_Reported()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        var body = StateBody(9) with
        {
            Merged = [new MergedEntry(OtherDevice, 2) { UnknownElements = [TlvElement.OfBytes(0x8101, new byte[] { 1 })] }],
            UnknownElements = [TlvElement.OfBytes(0x8100, new byte[70_000])],
        };
        var info = tv.Info(ObjectKind.DeviceState, lamport: 4) with { UnknownElements = [TlvElement.OfBytes(0x8102, new byte[] { 2 })] };
        var stored = tv.NewChangeId();
        tv.Put(tv.Seal(stateId, info, body, [TlvElement.OfBytes(0x8200, new byte[] { 3 })], changeId: stored));
        using var vault = Open(tv.ToBytes());

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: new SaveOptions { DeviceStateGoneSince = _ => TestVaults.Now });

        Assert.Equal(new[] { new RepairNotice(stateId, RepairTarget.OwnDeviceState, RepairCause.UnknownDataTooLarge) }, report.Repairs);
        using var reopened = Open(bytes);
        var state = reopened.Find(stateId)!;
        Assert.Equal(0, state.UnknownBytes);
        Assert.Empty(state.UnknownRootElements);
        Assert.Empty(state.Info.UnknownElements);
        var regenerated = Assert.IsType<DeviceStateBody>(state.Body);
        Assert.Empty(regenerated.UnknownElements);
        var merged = Assert.Single(regenerated.Merged);
        Assert.Equal((OtherDevice, 2L), (merged.DeviceId, merged.Counter));
        Assert.Empty(merged.UnknownElements);
        Assert.Equal(10, regenerated.Counter);
        Assert.Equal(5, state.Info.Lamport);
        Assert.Equal(new[] { stored }, state.Info.Ancestors);
    }

    [Fact]
    public void Save_OwnState_UnknownElementsNotPreservedOnOrdinarySave()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        var body = StateBody(4) with
        {
            Merged = [new MergedEntry(OtherDevice, 2) { UnknownElements = [TlvElement.OfBytes(0x8101, new byte[] { 1 })] }],
            Introduced = [new IntroducedPair(IdStartingWith(0x10, 1), IdStartingWith(0x99, 1)) { UnknownElements = [TlvElement.OfBytes(0x8103, new byte[] { 4 })] }],
            UnknownElements = [TlvElement.OfBytes(0x8100, new byte[] { 5, 5 })],
        };
        var info = tv.Info(ObjectKind.DeviceState, lamport: 4) with { UnknownElements = [TlvElement.OfBytes(0x8102, new byte[] { 2 })] };
        tv.Put(tv.Seal(stateId, info, body, [TlvElement.OfBytes(0x8200, new byte[] { 3 })]));
        using var vault = Open(tv.ToBytes());
        var before = vault.Find(stateId)!;
        Assert.True(before.UnknownBytes is > 0 and <= FormatLimits.MaxUnknownBytesPerObject);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: new SaveOptions { DeviceStateGoneSince = _ => TestVaults.Now });

        Assert.Empty(report.Repairs);
        using var reopened = Open(bytes);
        var state = reopened.Find(stateId)!;
        Assert.Equal(0, state.UnknownBytes);
        Assert.Empty(state.UnknownRootElements);
        Assert.Empty(state.Info.UnknownElements);
        var next = Assert.IsType<DeviceStateBody>(state.Body);
        Assert.Empty(next.UnknownElements);
        Assert.Equal(5, next.Counter);
        Assert.Equal((OtherDevice, 2L), (Assert.Single(next.Merged).DeviceId, next.Merged[0].Counter));
        Assert.Empty(next.Merged[0].UnknownElements);
        Assert.Empty(next.Introduced);
        Assert.Equal(new[] { before.ChangeId }, state.Info.Ancestors);
        Assert.Equal(5, state.Info.Lamport);
    }

    [Fact]
    public void Save_OwnStateAtMaxLamport_SavedWithoutRefusal()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState, lamport: FormatLimits.MaxLamport), StateBody(3)));
        using var vault = Open(tv.ToBytes());

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        Assert.Empty(report.Repairs);
        using var reopened = Open(bytes);
        var state = reopened.Find(stateId)!;
        Assert.Equal(FormatLimits.MaxLamport, state.Info.Lamport);
        Assert.Equal(4, Assert.IsType<DeviceStateBody>(state.Body).Counter);
    }

    [Fact]
    public void Save_RepairedOwnState_NotInIntroduced()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        PlantAeadFailed(tv, stateId, tv.Info(ObjectKind.DeviceState), StateBody(2));
        using var vault = Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        var record = changes.AddRecord(NewRecord("new"), null);
        var (bytes, report) = SaveWithReport(vault, changes);

        Assert.Single(report.Repairs);
        using var reopened = Open(bytes);
        var introduced = Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Introduced;
        Assert.Equal(new[] { record }, introduced.Select(static p => p.Object).ToArray());
    }

    [Theory]
    [InlineData(9223372036854775807L)]
    [InlineData(4611686018427387905L)]
    [InlineData(-1L)]
    public void Open_DeviceStateCounterOutOfRange_Quarantined(long counter)
    {
        using var tv = TestVaults.Build();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(counter)));
        tv.RefreshDeviceState();

        using var vault = Open(tv.ToBytes());

        var quarantined = Assert.Single(vault.Quarantined);
        Assert.Equal(otherStateId, quarantined.ObjectId);
        Assert.Equal(QuarantineReason.InvalidCounter, quarantined.Reason);
        Assert.Null(vault.Find(otherStateId));
    }

    [Fact]
    public void Save_OwnStateCounterMaxInt64_QuarantinedAndRepaired_SaveSucceeds()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), StateBody(long.MaxValue)));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(QuarantineReason.InvalidCounter, Assert.Single(vault.Quarantined).Reason);

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: new SaveOptions { OwnLastCounter = 12 });

        Assert.Equal(new[] { new RepairNotice(stateId, RepairTarget.OwnDeviceState, RepairCause.Quarantined) }, report.Repairs);
        Assert.False(report.OwnCounterAtCap);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.Equal(13, Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Counter);
    }

    [Theory]
    [InlineData(1048676L, false)]
    [InlineData(1048677L, true)]
    public void Open_DeviceStateCounterJumpOverRecorded_QuarantinedAbove2Pow20(long counter, bool quarantined)
    {
        using var tv = TestVaults.Build();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(counter)));
        tv.RefreshDeviceState();
        var file = tv.ToBytes();

        using var vault = Open(file, device => device == OtherDevice ? 100 : null);

        Assert.Equal(quarantined, vault.Quarantined.Any(q => q.ObjectId == otherStateId && q.Reason == QuarantineReason.InvalidCounter));
        Assert.Equal(!quarantined, vault.Find(otherStateId) is not null);
        using var unrecorded = Open(file);
        Assert.Empty(unrecorded.Quarantined);
    }

    [Fact]
    public void Open_NoRecordedCounter_OnlyRangeChecked()
    {
        using var tv = TestVaults.Build();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(FormatLimits.MaxLamport)));
        tv.RefreshDeviceState();

        using var vault = Open(tv.ToBytes(), static _ => null);

        Assert.Empty(vault.Quarantined);
        Assert.Equal(FormatLimits.MaxLamport, vault.DeviceStates.Single(static s => s.DeviceId == OtherDevice).State.Counter);
    }

    [Fact]
    public void Open_OwnStateJumpOverRecordedOwnCounter_QuarantinedThenRepaired()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), StateBody(5 + (1L << 20) + 1)));
        using var vault = Open(tv.ToBytes(), static device => device == TestVaults.DeviceId ? 5 : null);
        Assert.Equal(QuarantineReason.InvalidCounter, Assert.Single(vault.Quarantined).Reason);

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), options: new SaveOptions { OwnLastCounter = 5 }));

        Assert.Equal(6, Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Counter);
    }

    [Theory]
    [InlineData("stored")]
    [InlineData("trustStore")]
    public void Save_OwnCounterAtCap_StaysAtCapWithAlert(string source)
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), StateBody(source == "stored" ? FormatLimits.MaxLamport : 3)));
        using var vault = Open(tv.ToBytes());
        var options = new SaveOptions { OwnLastCounter = source == "stored" ? null : FormatLimits.MaxLamport };

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: options);

        Assert.True(report.OwnCounterAtCap);
        Assert.Empty(report.Repairs);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.Equal(FormatLimits.MaxLamport, Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Counter);
    }

    [Fact]
    public void Save_OwnCounterBelowCap_NoAlert()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), StateBody(FormatLimits.MaxLamport - 1)));
        using var vault = Open(tv.ToBytes());

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges());

        Assert.False(report.OwnCounterAtCap);
        using var reopened = Open(bytes);
        Assert.Equal(FormatLimits.MaxLamport, Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Counter);
    }

    [Fact]
    public void Save_OwnStateMissing_ContinuesFromOwnLastCounter_AncestorsLastKnown()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.Remove(stateId);
        var file = tv.ToBytes();
        var lastKnown = IdStartingWith(0x77, 3);
        var options = new SaveOptions(HighestSeenLamport: id => id == stateId ? 4 : null) { OwnLastCounter = 7, OwnLastStateChangeId = lastKnown };

        using var vault = Open(file);
        Assert.Null(vault.Find(stateId));
        using var reopened = Open(SaveBytes(vault, vault.BeginChanges(), options: options));
        var state = reopened.Find(stateId)!;
        Assert.Equal(8, Assert.IsType<DeviceStateBody>(state.Body).Counter);
        Assert.Equal(new[] { lastKnown }, state.Info.Ancestors);
        Assert.Equal(5, state.Info.Lamport);

        using var fresh = Open(file);
        using var first = Open(SaveBytes(fresh, fresh.BeginChanges()));
        var firstState = first.Find(stateId)!;
        Assert.Equal(1, Assert.IsType<DeviceStateBody>(firstState.Body).Counter);
        Assert.Empty(firstState.Info.Ancestors);
        Assert.Equal(1, firstState.Info.Lamport);
    }

    [Fact]
    public void Save_OwnStateRolledBack_CounterNotLowered()
    {
        using var tv = TestVaults.Build();
        var stateId = tv.DeviceStateId;
        tv.RefreshDeviceState();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState), StateBody(5)));
        using var vault = Open(tv.ToBytes());

        var (bytes, report) = SaveWithReport(vault, vault.BeginChanges(), options: new SaveOptions { OwnLastCounter = 10 });

        Assert.Empty(report.Repairs);
        using var reopened = Open(bytes);
        Assert.Equal(11, Assert.IsType<DeviceStateBody>(reopened.Find(stateId)!.Body).Counter);
    }

    [Fact]
    public void DeletedSetContains_EntryForDerivedId_IgnoredButKeptInShard()
    {
        using var tv = TestVaults.Build();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(2)));
        var shard = otherStateId.ToArray()[0];
        var plain = IdStartingWith(shard, 5);
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var chunk = IdStartingWith(shard, 9);
        var (attachment, _) = AddAttachment(tv, record, chunk);
        var shardId = DerivedIds.DeletedShard(tv.Keys, shard);
        var planted = new DeletedEntry(otherStateId, IdStartingWith(0x99, 1), Earlier);
        var ordinary = new DeletedEntry(plain, IdStartingWith(0x99, 2), Earlier);
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody(new[] { planted, ordinary }.OrderBy(static e => e.ObjectId).ToArray())));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        Assert.False(vault.DeletedSetContains(otherStateId, TestVaults.DeviceId));
        Assert.True(vault.DeletedSetContains(plain, TestVaults.DeviceId));
        Assert.False(vault.DeletedSetContains(chunk, TestVaults.DeviceId));
        Assert.NotNull(vault.Find(otherStateId));

        var changes = vault.BeginChanges();
        changes.Delete(attachment);
        using var reopened = Open(SaveBytes(vault, changes));

        Assert.Contains(planted, Entries(reopened, shardId));
        Assert.Contains(ordinary, Entries(reopened, shardId));
        Assert.True(reopened.DeletedSetContains(chunk, TestVaults.DeviceId));
        Assert.False(reopened.DeletedSetContains(otherStateId, TestVaults.DeviceId));
    }

    [Fact]
    public void Save_MergedNotAdvancedByDeletedSetEntryForDerivedId()
    {
        using var tv = TestVaults.Build();
        var derived = tv.ReIdHistoryId;
        var plain = IdStartingWith(derived.ToArray()[0], 0x33);
        var derivedChange = IdStartingWith(0x99, 1);
        var plainChange = IdStartingWith(0x99, 2);
        var shardId = DerivedIds.DeletedShard(tv.Keys, derived.ToArray()[0]);
        var entries = new[] { new DeletedEntry(derived, derivedChange, Earlier), new DeletedEntry(plain, plainChange, Earlier) };
        tv.Put(tv.Seal(shardId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody(entries.OrderBy(static e => e.ObjectId).ToArray())));
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        tv.Put(tv.Seal(otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(3) with { Introduced = [new IntroducedPair(derived, derivedChange)] }));
        var thirdDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000003");
        var thirdStateId = DerivedIds.DeviceState(tv.Keys, thirdDevice);
        tv.Put(tv.Seal(thirdStateId, tv.Info(ObjectKind.DeviceState, deviceId: thirdDevice), StateBody(2) with { Introduced = [new IntroducedPair(plain, plainChange)] }));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Null(vault.Find(derived));

        using var reopened = Open(SaveBytes(vault, vault.BeginChanges()));

        var merged = reopened.DeviceStates.Single(static s => s.DeviceId == TestVaults.DeviceId).State.Merged;
        Assert.Equal(new[] { (thirdDevice, 2L) }, merged.Select(static m => (m.DeviceId, m.Counter)).ToArray());
    }

    private static Id16 PlantAeadFailed(TestVault tv, Id16 objectId, ObjectInfo info, IObjectBody body)
    {
        var changeId = tv.NewChangeId();
        var bytes = tv.Seal(objectId, info, body, changeId: changeId).Bytes.ToArray();
        bytes[SealedObject.PrefixLength + 3] ^= 0x01;
        tv.Put(SealedObject.Parse(bytes));
        return changeId;
    }

    private static DeviceStateBody StateBody(long counter) => new(counter, 1, new byte[32], 0, Now, [], [], false, null);

    private static Id16 PlantAeadFailedShard(TestVault tv, Id16 shardId, Id16 entryId)
    {
        var changeId = tv.NewChangeId();
        var sealedShard = tv.Seal(
            shardId,
            tv.Info(ObjectKind.DeletedSetShard, lamport: 3, deviceId: OtherDevice),
            new DeletedSetShardBody([new DeletedEntry(entryId, IdStartingWith(0x99, 0), Earlier)]),
            changeId: changeId);
        var bytes = sealedShard.Bytes.ToArray();
        bytes[SealedObject.PrefixLength + 3] ^= 0x01;
        tv.Put(SealedObject.Parse(bytes));
        return changeId;
    }

    private static TlvElement EntryElement(DeletedEntry entry)
        => TlvElement.OfContainer(
            0x0001,
            [
                TlvElement.OfId(0x0001, TlvType.ObjectRef, entry.ObjectId),
                TlvElement.OfId(0x0002, TlvType.ChangeRef, entry.FinalChangeId),
                TlvElement.OfTimestamp(0x0003, entry.DeletedAt),
            ]);

    /// <summary>An entry whose ObjectId is encoded as Bytes with a marker; <see cref="ShardPlaintext"/> retypes it to a 15-byte ObjectRef.</summary>
    private static TlvElement ShortObjectIdEntry()
        => TlvElement.OfContainer(
            0x0001,
            [
                TlvElement.OfBytes(0x0001, ShortIdMarker()),
                TlvElement.OfId(0x0002, TlvType.ChangeRef, IdStartingWith(0x99, 4)),
                TlvElement.OfTimestamp(0x0003, Earlier),
            ]);

    private static byte[] ShortIdMarker() => [Shard, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0x5A];

    /// <summary>A shard plaintext with the given entries in the given order; a short-ID entry gets the ObjectRef type.</summary>
    private static byte[] ShardPlaintext(ObjectInfo info, IReadOnlyList<TlvElement> entries)
    {
        var plaintext = ObjectPlaintextCodec.Encode(info, TlvElement.OfContainer(0x0002, entries));
        var marker = ShortIdMarker();
        var at = plaintext.AsSpan().IndexOf(marker);
        if (at >= 0)
        {
            Assert.Equal((byte)TlvType.Bytes, plaintext[at - 5]);
            plaintext[at - 5] = (byte)TlvType.ObjectRef;
        }

        return plaintext;
    }

    private static (Id16 Attachment, Id16 Chunk) AddAttachment(TestVault tv, Id16 record, Id16 chunkId)
    {
        var content = new byte[10];
        tv.Context.Random.Fill(content);
        var attachmentId = tv.NewObjectId();
        tv.Put(tv.Seal(chunkId, tv.Info(ObjectKind.AttachmentChunk, parent: attachmentId) with { WriterVersion = null }, new ChunkBody(0, content)));
        tv.Put(tv.Seal(
            attachmentId,
            tv.Info(ObjectKind.Attachment, parent: record),
            new AttachmentBody("file.bin", content.Length, SHA256.HashData(content), [chunkId], null, Now)));
        return (attachmentId, chunkId);
    }

    private static Id16 AddAttachmentWithChunks(TestVault tv, Id16 record, Id16 chunk1, Id16 chunk2)
    {
        var first = new byte[FormatLimits.ChunkSize];
        var second = new byte[10];
        tv.Context.Random.Fill(first);
        tv.Context.Random.Fill(second);
        var attachmentId = tv.NewObjectId();
        tv.Put(tv.Seal(chunk1, tv.Info(ObjectKind.AttachmentChunk, parent: attachmentId) with { WriterVersion = null }, new ChunkBody(0, first)));
        tv.Put(tv.Seal(chunk2, tv.Info(ObjectKind.AttachmentChunk, parent: attachmentId) with { WriterVersion = null }, new ChunkBody(1, second)));
        tv.Put(tv.Seal(
            attachmentId,
            tv.Info(ObjectKind.Attachment, parent: record),
            new AttachmentBody("file.bin", first.Length + second.Length, SHA256.HashData([.. first, .. second]), [chunk1, chunk2], null, Now)));
        return attachmentId;
    }

    private static UnlockedVault Open(byte[] file, Func<Id16, long?>? recordedCounter = null)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("repair tests"));
        locked.RecordedDeviceCounter = recordedCounter;
        return locked.UnlockWithPassphrase(locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId, TestVaults.Passphrase, CachedKdf);
    }

    private static (byte[] Bytes, SaveReport Report) SaveWithReport(UnlockedVault vault, VaultChangeSet changes, WriterIdentity? writer = null, SaveOptions? options = null)
    {
        using var destination = new MemoryStream();
        var report = vault.Save(changes, writer ?? TestVaults.Writer(), destination, options);
        return (destination.ToArray(), report);
    }

    private static byte[] SaveBytes(UnlockedVault vault, VaultChangeSet changes, WriterIdentity? writer = null, SaveOptions? options = null)
        => SaveWithReport(vault, changes, writer, options).Bytes;

    private static byte[] SealedBytes(UnlockedVault vault, Id16 objectId)
        => vault.SealedInOrder.Single(s => s.ObjectId == objectId).Bytes.ToArray();

    private static IReadOnlyList<DeletedEntry> Entries(UnlockedVault vault, Id16 shardId)
        => Assert.IsType<DeletedSetShardBody>(vault.Find(shardId)!.Body).Entries;

    private static FolderBody Folder(string title) => new(title, Now, Now, null);

    private static RecordBody NewRecord(string title) => new(title, Now, Now, null, "login", null, [], [], null, null, []);

    private static Id16 IdStartingWith(byte first, byte last)
    {
        var bytes = new byte[16];
        bytes[0] = first;
        bytes[15] = last;
        return Id16.WithUuidV4Bits(bytes);
    }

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
}
