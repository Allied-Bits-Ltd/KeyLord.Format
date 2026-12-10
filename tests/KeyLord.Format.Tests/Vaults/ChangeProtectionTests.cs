// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Collections.Concurrent;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.IO;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public partial class ChangeProtectionTests
{
    private const string Second = "second passphrase here";
    private const byte Shard = 0x42;

    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    private static readonly VaultTimestamp Earlier = new(1_700_000_000_000);

    private static readonly Id16 OtherDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000002");

    [Fact]
    public void ChangeProtection_AddPassphrase_NewEpoch_BothPassphrasesOpen_LineageValid()
    {
        using var tv = Build();
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, KeepFirst(tv) with { Add = [Spec(Second)] });

        using (result.Vault)
        {
            Assert.Equal(2u, result.Vault.KeyBlock.Core.Epoch);
            Assert.Equal(2, result.Vault.KeyBlock.Core.Slots.Count);
        }

        foreach (var passphrase in new[] { TestVaults.Passphrase, Second })
        {
            using var reopened = Open(bytes, passphrase);
            Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
            Assert.Equal(LineageVerification.Full, reopened.KeyBlockSummary.LineageVerification);
            Assert.Equal(2, reopened.KeyBlock.Lineage.Count);
            Assert.Equal(tv.KeyBlock.Lineage[0].Identity, reopened.KeyBlock.Lineage[0].Identity);
            reopened.VerifyLineage();
        }
    }

    [Fact]
    public void ChangeProtection_ChangeHint_SameSlotIdAndSalt_NoReId_IdsKept()
    {
        using var tv = Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var slot = (PassphraseSlot)tv.KeyBlock.Core.Slots[0];
        var recordChange = vault.Find(record)!.ChangeId;

        var (bytes, result) = Change(vault, new ProtectionChange { Keep = [Kept(slot.SlotId) with { NewHint = "first pet" }] });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var newSlot = Assert.IsType<PassphraseSlot>(Assert.Single(reopened.KeyBlock.Core.Slots));
        Assert.Equal(slot.SlotId, newSlot.SlotId);
        Assert.Equal(slot.KdfSalt.ToArray(), newSlot.KdfSalt.ToArray());
        Assert.Equal("first pet", newSlot.Hint);
        Assert.False(result.Report.ReId);
        Assert.False(reopened.KeyBlock.Core.ReId);
        Assert.Equal(recordChange, reopened.Find(record)!.ChangeId);
        Assert.Empty(result.Report.ObjectIdMap);
        Assert.Empty(result.Report.ChangeIdMap);
    }

    [Fact]
    public void ChangeProtection_ContentResealedUnderNewKeyBlock_PlaintextsByteIdentical()
    {
        using var tv = Build();
        var folder = tv.Add(tv.Info(ObjectKind.Folder), new FolderBody("f", Now, Now, null));
        var record = tv.Add(tv.Info(ObjectKind.Record, parent: folder), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = new[] { folder, record }.ToDictionary(id => id, id => (Plaintext(vault, id), vault.Find(id)!.ChangeId));
        var oldKeyBlockId = vault.KeyBlock.KeyBlockId;

        var (bytes, result) = Change(vault, KeepFirst(tv) with { Add = [Spec(Second)] });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.NotEqual(oldKeyBlockId, reopened.KeyBlock.KeyBlockId);
        foreach (var (id, (plaintext, changeId)) in before)
        {
            var sealedObject = reopened.SealedInOrder.Single(s => s.ObjectId == id);
            Assert.Equal(changeId, sealedObject.ChangeId);
            Assert.Equal(reopened.KeyBlock.KeyBlockId, sealedObject.KeyBlockId);
            Assert.Equal(2u, sealedObject.Epoch);
            Assert.Equal(plaintext, Plaintext(reopened, id));
        }

        Assert.Equal(folder, reopened.Find(record)!.Info.Parent);
    }

    [Fact]
    public void ChangeProtection_DerivedIdObjectsMoveToNewEpochIds_OldIdsAbsent()
    {
        using var tv = Build();
        var oldShardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        tv.Put(tv.Seal(oldShardId, tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier)])));
        var oldOtherState = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        tv.Put(tv.Seal(oldOtherState, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(7)));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var oldIds = new[] { oldShardId, oldOtherState, tv.RecipientsId, tv.DeviceStateId };
        var shardBefore = (Bytes: Plaintext(vault, oldShardId), vault.Find(oldShardId)!.ChangeId);
        var stateBefore = (Bytes: Plaintext(vault, oldOtherState), vault.Find(oldOtherState)!.ChangeId);

        var (bytes, result) = Change(vault, KeepFirst(tv) with { Add = [Spec(Second)] });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var held = reopened.SealedInOrder.Select(static s => s.ObjectId).ToHashSet();
        foreach (var old in oldIds)
        {
            Assert.DoesNotContain(old, held);
        }

        var newShardId = DerivedIds.DeletedShard(reopened.Keys, Shard);
        var newOtherState = DerivedIds.DeviceState(reopened.Keys, OtherDevice);
        Assert.Equal(shardBefore.Bytes, Plaintext(reopened, newShardId));
        Assert.Equal(shardBefore.ChangeId, reopened.Find(newShardId)!.ChangeId);
        Assert.Equal(stateBefore.Bytes, Plaintext(reopened, newOtherState));
        Assert.Equal(stateBefore.ChangeId, reopened.Find(newOtherState)!.ChangeId);
        Assert.Equal(ObjectKind.EpochRecipients, reopened.Find(DerivedIds.EpochRecipients(reopened.Keys))!.Kind);
        Assert.Equal(ObjectKind.DeviceState, reopened.Find(DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId))!.Kind);
        Assert.Empty(reopened.Quarantined);
    }

    [Fact]
    public void ChangeProtection_Kind8ListsNewSlotsWithLabels_CoreDigestMatches()
    {
        using var tv = Build();
        using var vault = Open(tv.ToBytes());
        var keptSlot = tv.KeyBlock.Core.Slots[0].SlotId;
        var oldKind8Change = vault.Find(tv.RecipientsId)!.ChangeId;

        var (bytes, result) = Change(vault, new ProtectionChange
        {
            Keep = [Kept(keptSlot) with { Label = "laptop" }],
            Add = [Spec(Second, label: "phone")],
        });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var kind8 = reopened.Find(DerivedIds.EpochRecipients(reopened.Keys))!;
        var body = Assert.IsType<EpochRecipientsBody>(kind8.Body);
        Assert.Equal(reopened.KeyBlock.CoreDigest, body.CoreDigest.ToArray());
        Assert.Equal(1, kind8.Info.Lamport);
        Assert.Empty(kind8.Info.Ancestors);
        Assert.Equal(TestVaults.DeviceId, kind8.Info.DeviceId);
        Assert.NotEqual(oldKind8Change, kind8.ChangeId);
        var addedSlot = Assert.Single(result.Report.AddedSlots);
        var expected = new[] { (keptSlot, (string?)"laptop"), (addedSlot, (string?)"phone") }.OrderBy(static r => r.Item1).ToArray();
        Assert.Equal(expected, body.Recipients.Select(static r => (r.SlotId, r.Label)).ToArray());
        Assert.Equal(expected.Select(static r => r.Item1), reopened.KeyBlock.Core.Slots.Select(static s => s.SlotId));
    }

    [Fact]
    public void ChangeProtection_Kind9ResealedWhenLineageHasReIdEpoch()
    {
        using var tv = Build(new TestVaultOptions { ReIdSecondEpoch = true });
        using var vault = Open(tv.ToBytes());
        var before = (Bytes: Plaintext(vault, tv.ReIdHistoryId), vault.Find(tv.ReIdHistoryId)!.ChangeId);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.Equal(3u, reopened.KeyBlock.Core.Epoch);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == tv.ReIdHistoryId);
        var newId = DerivedIds.ReIdKeyHistory(reopened.Keys);
        Assert.Equal(before.Bytes, Plaintext(reopened, newId));
        Assert.Equal(before.ChangeId, reopened.Find(newId)!.ChangeId);
    }

    [Fact]
    public void ChangeProtection_IntroducedListsNoDerivedIdObjects()
    {
        using var tv = Build(new TestVaultOptions { ReIdSecondEpoch = true });
        tv.Put(tv.Seal(DerivedIds.DeletedShard(tv.Keys, Shard), tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier)])));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, KeepFirst(tv) with { Add = [Spec(Second)] });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var own = (DeviceStateBody)reopened.Find(DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId))!.Body;
        Assert.Empty(own.Introduced);
        Assert.False(own.IntroducedTruncated);
    }

    [Fact]
    public void ChangeProtection_QuarantinedAeadPassed_ResealedStillQuarantined()
    {
        using var tv = Build();
        var id = tv.NewObjectId();
        var change = tv.NewChangeId();
        tv.Put(tv.SealPlaintext(id, [1, 2, 3, 4, 5], change));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var quarantined = Assert.Single(vault.Quarantined);
        Assert.True(quarantined.AuthenticationPassed);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var after = Assert.Single(reopened.Quarantined);
        Assert.Equal((id, change, QuarantineReason.MalformedPlaintext, true), (after.ObjectId, after.ChangeId, after.Reason, after.AuthenticationPassed));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, Plaintext(reopened, id));
        Assert.Empty(result.Report.DroppedDerivedIdQuarantined);
    }

    [Fact]
    public void ChangeProtection_QuarantinedAeadFailed_RefusedUnreadableQuarantined_NothingWritten()
    {
        using var tv = Build();
        var id = tv.NewObjectId();
        PlantAeadFailed(tv, id, tv.Info(ObjectKind.Record), NewRecord("broken"));
        tv.RefreshDeviceState();
        var file = tv.ToBytes();
        using var vault = Open(file);
        using var destination = new MemoryStream();

        var ex = Assert.Throws<ProtectionChangeException>(
            () => vault.ChangeProtection(KeepFirst(tv), TestVaults.Writer(), destination, null, CachedKdf, FormatLimits.MaxKeyBlockLength));

        Assert.Equal(ProtectionRefusal.UnreadableQuarantined, ex.Reason);
        Assert.Equal([id], ex.ObjectIds);
        Assert.Equal(0, destination.Length);
        AssertUsable(vault);
    }

    [Fact]
    public void ChangeProtection_QuarantinedAeadFailed_DeleteOptIn_DroppedAndInDeletedSet()
    {
        using var tv = Build();
        var id = IdStartingWith(Shard, 7);
        var change = PlantAeadFailed(tv, id, tv.Info(ObjectKind.Record), NewRecord("broken"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, KeepFirst(tv) with { DeleteUnreadableQuarantined = true });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == id);
        Assert.Empty(reopened.Quarantined);
        Assert.True(reopened.DeletedSetContains(id, TestVaults.DeviceId));
        var shard = Assert.IsType<DeletedSetShardBody>(reopened.Find(DerivedIds.DeletedShard(reopened.Keys, Shard))!.Body);
        Assert.Equal(new[] { new DeletedEntry(id, change, Now) }, shard.Entries);
        Assert.Empty(result.Report.DroppedDerivedIdQuarantined);
    }

    [Fact]
    public void ChangeProtection_QuarantinedAtOldKind9Id_DroppedNotInDeletedSet_ReportedWithIdAndChange()
    {
        using var tv = Build();
        var historyId = tv.ReIdHistoryId;
        var change = tv.NewChangeId();
        tv.Put(tv.SealPlaintext(historyId, [9, 9, 9], change));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(historyId, Assert.Single(vault.Quarantined).ObjectId);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        Assert.Equal(new[] { new DroppedQuarantined(historyId, change, true) }, result.Report.DroppedDerivedIdQuarantined);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == historyId);
        Assert.False(reopened.DeletedSetContains(historyId, TestVaults.DeviceId));
        Assert.DoesNotContain(reopened.Objects, static o => o.Kind == ObjectKind.DeletedSetShard);
    }

    [Fact]
    public void ChangeProtection_AeadFailedObjectAtDerivedId_DroppedWithoutDeleteOptIn()
    {
        using var tv = Build();
        var otherStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        var change = PlantAeadFailed(tv, otherStateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(3));

        // The other device is known through a Merged entry of this device's state.
        tv.RefreshDeviceState();
        var own = tv.DeviceStateId;
        Assert.True(tv.Get(own).TryUnseal(tv.Keys, out var plaintext));
        var state = (DeviceStateBody)BodyCodec.Decode(ObjectKind.DeviceState, ObjectPlaintextCodec.Decode(plaintext).Body);
        tv.Put(tv.Seal(own, tv.Info(ObjectKind.DeviceState), state with { Merged = [new MergedEntry(OtherDevice, 3)] }));
        using var vault = Open(tv.ToBytes());
        Assert.False(Assert.Single(vault.Quarantined).AuthenticationPassed);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        Assert.Equal(new[] { new DroppedQuarantined(otherStateId, change, false) }, result.Report.DroppedDerivedIdQuarantined);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == otherStateId);
        Assert.DoesNotContain(reopened.Objects, static o => o.Kind == ObjectKind.DeletedSetShard);
    }

    [Fact]
    public void ChangeProtection_StateWithBadCounterAtItsOwnStateId_Dropped()
    {
        using var tv = Build();
        var stateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        var change = tv.NewChangeId();
        tv.Put(tv.Seal(stateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(5_000_000), changeId: change));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes(), recordedCounter: _ => 1);
        Assert.Equal(QuarantineReason.InvalidCounter, Assert.Single(vault.Quarantined).Reason);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        Assert.Equal(new[] { new DroppedQuarantined(stateId, change, true) }, result.Report.DroppedDerivedIdQuarantined);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == stateId);
        Assert.DoesNotContain(reopened.Objects, static o => o.Kind == ObjectKind.DeletedSetShard);
    }

    [Theory]
    [InlineData("wrong_key")]
    [InlineData("missing")]
    public void ChangeProtectionToFile_SealingFault_FailsClosed_TargetAndBackupUnchanged(string fault)
    {
        using var tv = Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        var file = tv.ToBytes();
        var directory = Directory.CreateTempSubdirectory("klv-protect-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            var backup = Path.Combine(directory.FullName, "v.klv.bak");
            File.WriteAllBytes(target, file);
            File.WriteAllBytes(backup, file);
            using var vault = Open(file);
            var objectsBefore = vault.Objects;

            SealedObject[] Fault(SealedObject[] sealedObjects)
            {
                var index = Array.FindIndex(sealedObjects, s => s.ObjectId == record);
                if (fault == "missing")
                {
                    return sealedObjects.Where((_, i) => i != index).ToArray();
                }

                // Sealed with the right header but under another data key: it fails AEAD on read-back.
                var original = sealedObjects[index];
                using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(0x33, 32));
                using var otherKeys = VaultKeys.FromVdk(SecretBuffer.CopyOf(vdk.Span), tv.Header.VaultId, original.Epoch);
                var copy = (SealedObject[])sealedObjects.Clone();
                copy[index] = SealedObject.Seal(otherKeys, original.KeyBlockId, original.ObjectId, original.ChangeId, new byte[] { 1, 2, 3 }, tv.Context.Random);
                return copy;
            }

            Assert.Throws<InvalidOperationException>(() => vault.ChangeProtectionToFile(
                KeepFirst(tv),
                TestVaults.Writer(),
                target,
                new AtomicWriteOptions(backup),
                null,
                CachedKdf,
                alterSealed: Fault));

            Assert.Equal(file, File.ReadAllBytes(target));
            Assert.Equal(file, File.ReadAllBytes(backup));
            Assert.Same(objectsBefore, vault.Objects);
            AssertUsable(vault);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangeProtection_QuarantinedShard_RepairedThenMoved_NoEntryLost()
    {
        using var tv = Build();
        var oldShardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var a = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        var b = new DeletedEntry(IdStartingWith(Shard, 2), IdStartingWith(0x99, 2), Earlier);
        var c = new DeletedEntry(IdStartingWith(Shard, 3), IdStartingWith(0x99, 3), Earlier);
        var damagedChange = tv.NewChangeId();

        // Entries out of order: the shard is quarantined, but each entry parses on its own.
        var plaintext = ObjectPlaintextCodec.Encode(tv.Info(ObjectKind.DeletedSetShard, lamport: 4, deviceId: OtherDevice), TlvElement.OfContainer(0x0002, [EntryElement(b), EntryElement(a)]));
        Assert.True(plaintext.AsSpan().IndexOf(IdBytes(b.ObjectId)) < plaintext.AsSpan().IndexOf(IdBytes(a.ObjectId)));
        tv.Put(tv.SealPlaintext(oldShardId, plaintext, damagedChange));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal(oldShardId, Assert.Single(vault.Quarantined).ObjectId);
        var heldChange = IdStartingWith(0x77, 1);
        var options = new SaveOptions { LastValidShard = s => s == Shard ? new HeldShardVersion(heldChange, [c], 3, OtherDevice, Earlier) : null };

        var (bytes, result) = Change(vault, KeepFirst(tv), options);
        result.Vault.Dispose();

        var repair = Assert.Single(result.Report.Save.Repairs);
        Assert.Equal((oldShardId, RepairTarget.DeletedSetShard, RepairCause.Quarantined, 2), (repair.ObjectId, repair.Target, repair.Cause, repair.SalvagedEntries));
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == oldShardId);
        var shard = reopened.Find(DerivedIds.DeletedShard(reopened.Keys, Shard))!;
        Assert.Equal(new[] { a, b, c }, Assert.IsType<DeletedSetShardBody>(shard.Body).Entries);
        Assert.Equal(new[] { damagedChange, heldChange }, shard.Info.Ancestors);
        Assert.Equal(4, shard.Info.Lamport);
        Assert.Equal(TestVaults.DeviceId, shard.Info.DeviceId);
        Assert.Equal(Now, shard.Info.ChangedAt);
        Assert.NotEqual(damagedChange, shard.ChangeId);
        Assert.NotEqual(heldChange, shard.ChangeId);
    }

    [Fact]
    public void ChangeProtection_SalvagedEntryNamesLiveRecord_CarriedAndRecordStaysLive_Reported()
    {
        using var tv = Build();
        var record = IdStartingWith(Shard, 5);
        tv.Put(tv.Seal(record, tv.Info(ObjectKind.Record), NewRecord("still here")));
        var oldShardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var entry = new DeletedEntry(record, IdStartingWith(0x99, 5), Earlier);
        var other = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        var plaintext = ObjectPlaintextCodec.Encode(tv.Info(ObjectKind.DeletedSetShard, deviceId: OtherDevice), TlvElement.OfContainer(0x0002, [EntryElement(entry), EntryElement(other)]));
        tv.Put(tv.SealPlaintext(oldShardId, plaintext));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Single(vault.Quarantined);
        var recordChange = vault.Find(record)!.ChangeId;

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        Assert.Equal([record], result.Report.Save.LiveObjectsInSalvagedEntries);
        using var reopened = Open(bytes);
        Assert.Equal(recordChange, reopened.Find(record)!.ChangeId);
        Assert.Equal(ObjectKind.Record, reopened.Find(record)!.Kind);
        var shard = Assert.IsType<DeletedSetShardBody>(reopened.Find(DerivedIds.DeletedShard(reopened.Keys, Shard))!.Body);
        Assert.Equal(new[] { other, entry }, shard.Entries);
    }

    [Fact]
    public void ChangeProtection_KeyBlockUnknownsWithinCap_Carried()
    {
        TlvElement[] root = [TlvElement.OfBytes(0x8001, new byte[] { 1, 2, 3 })];
        TlvElement[] lineage = [TlvElement.OfBytes(0x8002, new byte[] { 4, 5 })];
        TlvElement[] link = [TlvElement.OfString(0x8003, "link note")];
        using var tv = Build(new TestVaultOptions { KeyBlockRootUnknown = root, LineageUnknown = lineage, LinkUnknown = link });
        using var vault = Open(tv.ToBytes());
        Assert.Equal(3, vault.KeyBlock.UnsignedUnknownElements.Count);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        Assert.Equal(KeyBlockUnknownsOutcome.Carried, result.Report.KeyBlockUnknowns);
        using var reopened = Open(bytes);
        Assert.Equal(TlvEncoder.Encode(root), TlvEncoder.Encode(reopened.KeyBlock.UnknownElements));
        Assert.Equal(TlvEncoder.Encode(lineage), TlvEncoder.Encode(reopened.KeyBlock.LineageUnknownElements));
        Assert.Equal(TlvEncoder.Encode(link), TlvEncoder.Encode(reopened.KeyBlock.Lineage[0].UnknownElements));
        Assert.Empty(reopened.KeyBlock.Lineage[1].UnknownElements);
        Assert.Equal(3, reopened.KeyBlock.UnsignedUnknownElements.Count);
    }

    [Fact]
    public void ChangeProtection_KeyBlockUnknownsWouldOverflow8MiB_DroppedAndReported_Succeeds()
    {
        // 64 KiB of unknown data in total, headers included: the most a key block that opened can hold.
        TlvElement[] root = [TlvElement.OfBytes(0x8001, new byte[FormatLimits.MaxKeyBlockIgnorableBytes - 7 - 20])];
        TlvElement[] link = [TlvElement.OfBytes(0x8003, new byte[13])];
        using var tv = Build(new TestVaultOptions { KeyBlockRootUnknown = root, LinkUnknown = link });
        var file = tv.ToBytes();

        // The same change with the real limit gives the length of the new key block with the unknown data.
        int lengthWith;
        {
            using var first = Open(file);
            var (_, carried) = Change(first, KeepFirst(tv));
            using (carried.Vault)
            {
                Assert.Equal(KeyBlockUnknownsOutcome.Carried, carried.Report.KeyBlockUnknowns);
                lengthWith = carried.Vault.KeyBlockBytes.Length;
            }
        }

        using var vault = Open(file);
        var (bytes, result) = Change(vault, KeepFirst(tv), maxKeyBlockLength: lengthWith - 1);
        result.Vault.Dispose();

        Assert.Equal(KeyBlockUnknownsOutcome.DroppedOverLimit, result.Report.KeyBlockUnknowns);
        using var reopened = Open(bytes);
        Assert.Equal(lengthWith - FormatLimits.MaxKeyBlockIgnorableBytes, reopened.KeyBlockBytes.Length);
        Assert.Empty(reopened.KeyBlock.UnsignedUnknownElements);
        Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
    }

    [Fact]
    public void ChangeProtection_PurgeKeyBlockUnknowns_NoneCarried()
    {
        using var tv = Build(new TestVaultOptions
        {
            KeyBlockRootUnknown = [TlvElement.OfBytes(0x8001, new byte[] { 1 })],
            LineageUnknown = [TlvElement.OfBytes(0x8002, new byte[] { 2 })],
            LinkUnknown = [TlvElement.OfBytes(0x8003, new byte[] { 3 })],
        });
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, KeepFirst(tv) with { PurgeKeyBlockUnknowns = true });
        result.Vault.Dispose();

        Assert.Equal(KeyBlockUnknownsOutcome.Purged, result.Report.KeyBlockUnknowns);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.KeyBlock.UnsignedUnknownElements);
    }

    [Fact]
    public void ChangeProtection_NoKeyBlockUnknowns_OutcomeNone()
    {
        using var tv = Build();
        using var vault = Open(tv.ToBytes());
        var (_, result) = Change(vault, KeepFirst(tv) with { PurgeKeyBlockUnknowns = true });
        result.Vault.Dispose();

        Assert.Equal(KeyBlockUnknownsOutcome.None, result.Report.KeyBlockUnknowns);
    }

    [Fact]
    public void ChangeProtection_OwnStateEpochIsNewEpoch_CounterPlusOne()
    {
        using var tv = Build();
        tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = vault.Find(tv.DeviceStateId)!;
        var counterBefore = ((DeviceStateBody)before.Body).Counter;

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var ownId = DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId);
        var own = reopened.Find(ownId)!;
        var state = Assert.IsType<DeviceStateBody>(own.Body);
        Assert.Equal(2, state.Epoch);
        Assert.Equal(counterBefore + 1, state.Counter);
        Assert.Equal(new[] { before.ChangeId }, own.Info.Ancestors);
        Assert.Equal(before.Info.Lamport + 1, own.Info.Lamport);
        var heads = reopened.SealedInOrder
            .Where(s => s.ObjectId != ownId)
            .Select(s => (s.ObjectId, s.ChangeId, reopened.Find(s.ObjectId)?.Kind ?? default))
            .ToArray();
        Assert.Equal(HeadsDigest.Compute(heads), state.HeadsDigest.ToArray());
        Assert.Equal(heads.Length, state.ObjectCount);
        Assert.Contains(result.Report.Save.Written, w => w.ObjectId == ownId && w.ChangeId == own.ChangeId);
    }

    [Fact]
    public void ChangeProtection_QuarantinedOwnState_RepairedAtNewId_Reported()
    {
        using var tv = Build();
        var damagedChange = tv.NewChangeId();
        tv.Put(tv.SealPlaintext(tv.DeviceStateId, [7, 7], damagedChange));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(tv.DeviceStateId, Assert.Single(vault.Quarantined).ObjectId);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        Assert.Equal(new RepairNotice(tv.DeviceStateId, RepairTarget.OwnDeviceState, RepairCause.Quarantined), Assert.Single(result.Report.Save.Repairs));
        Assert.Empty(result.Report.DroppedDerivedIdQuarantined);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        var own = reopened.Find(DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId))!;
        Assert.Equal(new[] { damagedChange }, own.Info.Ancestors);
        Assert.Equal(2, ((DeviceStateBody)own.Body).Epoch);
    }

    [Fact]
    public void ChangeProtection_NewerWriterContent_PreservedByteIdentical()
    {
        using var tv = Build();
        var unknownKind = tv.NewObjectId();
        var info = new ObjectInfo((ObjectKind)42, 3, OtherDevice, Now, [], null, null, null) { UnknownElements = [TlvElement.OfString(0x8010, "info extra")] };
        var unknownPlaintext = ObjectPlaintextCodec.Encode(
            info,
            TlvElement.OfContainer(0x0002, [TlvElement.OfBytes(0x0001, new byte[] { 1, 2 }), TlvElement.OfString(0x8001, "newer")]),
            [TlvElement.OfBytes(0x8003, new byte[] { 3 })]);
        tv.Put(tv.SealPlaintext(unknownKind, unknownPlaintext));
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"), [TlvElement.OfBytes(0x8004, new byte[] { 4, 4 })]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Equal((ObjectKind)42, vault.Find(unknownKind)!.Kind);
        var recordPlaintext = Plaintext(vault, record);

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.Equal(unknownPlaintext, Plaintext(reopened, unknownKind));
        Assert.Equal(recordPlaintext, Plaintext(reopened, record));
    }

    [Fact]
    public void ChangeProtection_OldVaultDisposed_NewVaultSaves()
    {
        using var tv = Build();
        using var vault = Open(tv.ToBytes());

        var (_, result) = Change(vault, KeepFirst(tv));

        Assert.Throws<ObjectDisposedException>(() => vault.Objects);
        Assert.Throws<ObjectDisposedException>(() => vault.Keys);
        using var current = result.Vault;
        Assert.True(current.IsLineageFullyVerified);
        var changes = current.BeginChanges();
        var folder = changes.AddFolder(new FolderBody("after", Now, Now, null), null);
        using var destination = new MemoryStream();
        current.Save(changes, TestVaults.Writer(), destination);
        using var reopened = Open(destination.ToArray());
        Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
        Assert.NotNull(reopened.Find(folder));
    }

    [Fact]
    public void ChangeProtection_WrongCurrentPassphrase_NothingWritten_VaultUsable()
    {
        using var tv = Build();
        using var vault = Open(tv.ToBytes());
        using var destination = new MemoryStream();
        var change = new ProtectionChange { Keep = [new KeptPassphraseSlot(tv.KeyBlock.Core.Slots[0].SlotId, "not the passphrase".ToCharArray())] };

        var ex = Assert.Throws<ProtectionChangeException>(
            () => vault.ChangeProtection(change, TestVaults.Writer(), destination, null, CachedKdf, FormatLimits.MaxKeyBlockLength));

        Assert.Equal(ProtectionRefusal.WrongPassphrase, ex.Reason);
        Assert.Equal(0, destination.Length);
        AssertUsable(vault);
    }

    [Fact]
    public void ChangeProtection_DestinationThrows_OldVaultUsable()
    {
        using var tv = Build();
        using var vault = Open(tv.ToBytes());
        using var destination = new FailingStream();

        Assert.Throws<IOException>(
            () => vault.ChangeProtection(KeepFirst(tv), TestVaults.Writer(), destination, null, CachedKdf, FormatLimits.MaxKeyBlockLength));

        Assert.Equal(1u, vault.KeyBlock.Core.Epoch);
        AssertUsable(vault);
    }

    [Fact]
    public void ChangeProtectionToFile_ReplaceFails_OldVaultUsable_TargetAndBackupUnchanged()
    {
        using var tv = Build();
        var file = tv.ToBytes();
        var directory = Directory.CreateTempSubdirectory("klv-protect-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            var backup = Path.Combine(directory.FullName, "v.klv.bak");
            File.WriteAllBytes(target, file);
            byte[] oldBackup = [0x0B, 0xAC, 0x0B];
            File.WriteAllBytes(backup, oldBackup);
            using var vault = Open(file);

            Assert.Throws<IOException>(() => vault.ChangeProtectionToFile(
                KeepFirst(tv),
                TestVaults.Writer(),
                target,
                new AtomicWriteOptions(backup),
                null,
                CachedKdf,
                FormatLimits.MaxKeyBlockLength,
                FormatLimits.MaxObjects,
                static (_, _) => throw new IOException("The target is locked.")));

            Assert.Equal(file, File.ReadAllBytes(target));
            Assert.Equal(oldBackup, File.ReadAllBytes(backup));
            Assert.Equal(1u, vault.KeyBlock.Core.Epoch);
            AssertUsable(vault);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangeProtectionToFile_BackupStepThrowsOtherException_ResultReturnedOldVaultDisposed()
    {
        using var tv = Build();
        var file = tv.ToBytes();
        var directory = Directory.CreateTempSubdirectory("klv-protect-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            File.WriteAllBytes(target, file);
            using var vault = Open(file);

            var result = vault.ChangeProtectionToFile(
                KeepFirst(tv),
                TestVaults.Writer(),
                target,
                new AtomicWriteOptions(Path.Combine(directory.FullName, "v.klv.bak")),
                null,
                CachedKdf,
                replaceBackup: static (_, _) => throw new InvalidOperationException("The backup step failed."));
            result.Vault.Dispose();

            Assert.False(result.Report.BackupReplaced);
            Assert.Throws<ObjectDisposedException>(() => vault.Objects);
            using var reopened = Open(File.ReadAllBytes(target));
            Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChangeProtection_ReportSave_OwnCounterAndStateChangeId_MatchWrittenState(bool reId)
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second], ReIdSecondEpoch = true });
        using var vault = Open(tv.ToBytes());
        var change = reId ? RemoveSecond(tv) : new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase)), Kept(SlotOf(tv, Second), Second)] };

        var (bytes, result) = Change(vault, change);
        result.Vault.Dispose();

        Assert.Equal(reId, result.Report.ReId);
        using var reopened = Open(bytes);
        var state = reopened.Objects.Single(o => o.Body is DeviceStateBody && o.Info.DeviceId == TestVaults.DeviceId);
        Assert.Equal(((DeviceStateBody)state.Body).Counter, result.Report.Save.OwnCounter);
        Assert.Equal(state.ChangeId, result.Report.Save.OwnStateChangeId);
    }

    [Fact]
    public void ChangeProtectionToFile_BackupReplacedWithNewFile()
    {
        using var tv = Build();
        var file = tv.ToBytes();
        var directory = Directory.CreateTempSubdirectory("klv-protect-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            var backup = Path.Combine(directory.FullName, "backups", "v.klv.bak");
            File.WriteAllBytes(target, file);
            using var vault = Open(file);

            var result = vault.ChangeProtectionToFile(KeepFirst(tv), TestVaults.Writer(), target, new AtomicWriteOptions(backup), null, CachedKdf);
            result.Vault.Dispose();

            Assert.True(result.Report.BackupReplaced);
            var written = File.ReadAllBytes(target);
            Assert.NotEqual(file, written);
            Assert.Equal(written, File.ReadAllBytes(backup));
            using var reopened = Open(written);
            Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangeProtectionToFile_NoBackupPath_BackupNotReplaced()
    {
        using var tv = Build();
        var directory = Directory.CreateTempSubdirectory("klv-protect-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            File.WriteAllBytes(target, tv.ToBytes());
            using var vault = Open(File.ReadAllBytes(target));

            var result = vault.ChangeProtectionToFile(KeepFirst(tv), TestVaults.Writer(), target, null, null, CachedKdf);
            result.Vault.Dispose();

            Assert.False(result.Report.BackupReplaced);
            Assert.Equal("v.klv", Path.GetFileName(Assert.Single(Directory.GetFiles(directory.FullName))));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangeProtection_ReportListsSlotsHeadAndNearCap()
    {
        // A multi-link lineage: the head written is the last link of the new key block.
        using var tv = Build(new TestVaultOptions { ReIdSecondEpoch = true });
        using var vault = Open(tv.ToBytes());
        var keptSlot = tv.KeyBlock.Core.Slots[0].SlotId;

        var (bytes, result) = Change(vault, new ProtectionChange
        {
            Keep = [Kept(keptSlot) with { NewHint = "first pet" }],
            Add = [Spec(Second)],
        });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var report = result.Report;
        Assert.Equal(3u, report.Epoch);
        Assert.False(report.ReId);
        Assert.False(report.NearEpochCap);
        Assert.Equal(ProtectionRules.IsNearEpochCap(3), report.NearEpochCap);
        var added = Assert.Single(report.AddedSlots);
        Assert.Contains(reopened.KeyBlock.Core.Slots, s => s.SlotId == added);
        Assert.NotEqual(keptSlot, added);
        Assert.Empty(report.RemovedSlots);
        Assert.Equal([keptSlot], report.ChangedSlots);
        Assert.Equal(3, reopened.KeyBlock.Lineage.Count);
        Assert.Equal(reopened.KeyBlock.Lineage[^1].Identity, report.Save.Head);
        Assert.Equal(3u, report.Save.Head.Epoch);
        Assert.Equal(reopened.KeyBlock.KeyBlockId, report.Save.KeyBlockId);
        Assert.Equal(Now, report.Save.SavedAt);
        Assert.Equal(reopened.SealedInOrder.Select(static s => new ObjectChange(s.ObjectId, s.ChangeId)), report.Save.Seen);
        var kind8 = DerivedIds.EpochRecipients(reopened.Keys);
        Assert.Contains(report.Save.Written, w => w.ObjectId == kind8);
        Assert.Equal(2, reopened.Manifest.Revision);
        Assert.Equal(TestVaults.WriterName, reopened.Manifest.Writer);
        Assert.False(report.BackupReplaced);
    }

    [Fact]
    public void ChangeProtection_HeaderKeepsFormatMinor()
    {
        using var tv = Build(new TestVaultOptions { FormatMinor = 3 });
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, KeepFirst(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.Equal(tv.Header.FormatMinor, reopened.Header.FormatMinor);
        Assert.Equal(tv.Header.Flags, reopened.Header.Flags);
        Assert.Equal(tv.Header.VaultId, reopened.Header.VaultId);
    }

    [Fact]
    public void ChangeProtection_ManifestRevisionAtInt64Max_Succeeds()
    {
        using var tv = Build();
        tv.ManifestInfo = new ManifestInfo(long.MaxValue, Now, TestVaults.WriterName, OtherDevice, tv.Options.VaultName);
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, KeepFirst(tv));

        using var current = result.Vault;
        Assert.Equal(long.MaxValue, current.Manifest.Revision);
        using var reopened = Open(bytes);
        Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
        Assert.Equal(long.MaxValue, reopened.Manifest.Revision);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChangeProtection_ManifestUnknownElements_NotCarried(bool reId)
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        tv.ManifestInfo = new ManifestInfo(1, Now, TestVaults.WriterName, TestVaults.DeviceId, tv.Options.VaultName)
        {
            UnknownElements = [TlvElement.OfBytes(0x8410, new byte[] { 5, 5 })],
        };
        tv.ManifestUnknownElements = [TlvElement.OfBytes(0x8400, new byte[] { 4, 4 })];
        using var vault = Open(tv.ToBytes());
        Assert.Single(vault.FullManifest.UnknownElements);
        Assert.Single(vault.Manifest.UnknownElements);
        var change = reId
            ? KeepSlot(tv, TestVaults.Passphrase)
            : new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase)), Kept(SlotOf(tv, Second), Second)] };

        var (bytes, result) = Change(vault, change);

        using var current = result.Vault;
        Assert.Equal(reId, result.Report.ReId);
        Assert.Empty(current.FullManifest.UnknownElements);
        Assert.Empty(current.Manifest.UnknownElements);
        using var reopened = Open(bytes);
        Assert.Empty(reopened.FullManifest.UnknownElements);
        Assert.Empty(reopened.Manifest.UnknownElements);
    }

    [Fact]
    public void ChangeProtection_QuarantinedAeadFailed_RefusedBeforeAnyKeyDerivation()
    {
        using var tv = Build();
        var id = tv.NewObjectId();
        PlantAeadFailed(tv, id, tv.Info(ObjectKind.Record), NewRecord("broken"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        using var destination = new MemoryStream();
        var runs = 0;
        SecretBuffer Counting(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
        {
            Interlocked.Increment(ref runs);
            return CachedKdf(password, salt, p, tagLength);
        }

        var ex = Assert.Throws<ProtectionChangeException>(
            () => vault.ChangeProtection(KeepFirst(tv), TestVaults.Writer(), destination, null, Counting, FormatLimits.MaxKeyBlockLength));

        Assert.Equal(ProtectionRefusal.UnreadableQuarantined, ex.Reason);
        Assert.Equal(0, Volatile.Read(ref runs));
        Assert.Equal(0, destination.Length);
    }

    [Fact]
    public void ChangeProtection_LineageNotVerifiedAndUnreadableQuarantined_LineageRefusalFirst()
    {
        using var tv = Build(new TestVaultOptions { ReIdThirdEpoch = true });
        var id = tv.NewObjectId();
        PlantAeadFailed(tv, id, tv.Info(ObjectKind.Record), NewRecord("broken"));
        tv.RefreshDeviceState();
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var pin = new LineagePin(2, LineageDigest.Compute(tv.Header.VaultId, links, 2));
        var locked = VaultFile.ReadLocked(new MemoryStream(tv.ToBytes()), pin);
        using var vault = locked.UnlockWithPassphrase(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase, CachedKdf);
        Assert.False(vault.IsLineageFullyVerified);
        Assert.Contains(vault.Quarantined, q => q.ObjectId == id);
        using var destination = new MemoryStream();

        var ex = Assert.Throws<ProtectionChangeException>(
            () => vault.ChangeProtection(KeepSlot(tv, TestVaults.Passphrase), TestVaults.Writer(), destination, null, CachedKdf, FormatLimits.MaxKeyBlockLength));

        Assert.Equal(ProtectionRefusal.LineageNotVerified, ex.Reason);
        Assert.Equal(0, destination.Length);
    }

    private static TestVault Build(TestVaultOptions? options = null)
        => TestVaults.Build((options ?? new TestVaultOptions()) with { PassphraseKdf = KdfParameters.WriterMinimum });

    private static ProtectionChange KeepFirst(TestVault tv) => new() { Keep = [Kept(tv.KeyBlock.Core.Slots[0].SlotId)] };

    private static ProtectionChange KeepSlot(TestVault tv, string passphrase) => new() { Keep = [Kept(SlotOf(tv, passphrase), passphrase)] };

    private static KeptPassphraseSlot Kept(Id16 slotId, string passphrase = TestVaults.Passphrase) => new(slotId, passphrase.ToCharArray());

    private static PassphraseSlotSpec Spec(string passphrase, string? label = null) => new(passphrase.ToCharArray(), Label: label, Kdf: KdfParameters.WriterMinimum);

    private static (byte[] Bytes, ProtectionChangeResult Result) Change(
        UnlockedVault vault,
        ProtectionChange change,
        SaveOptions? options = null,
        int maxKeyBlockLength = FormatLimits.MaxKeyBlockLength)
    {
        using var destination = new MemoryStream();
        var result = vault.ChangeProtection(change, TestVaults.Writer(), destination, options, CachedKdf, maxKeyBlockLength);
        return (destination.ToArray(), result);
    }

    /// <summary>Checks that a vault still works after a refused or failed change: its keys unseal and it saves.</summary>
    private static void AssertUsable(UnlockedVault vault)
    {
        Assert.NotEmpty(vault.Objects);
        Assert.True(vault.Objects[0].Sealed.TryUnseal(vault.Keys, out var plaintext));
        CryptographicOperations.ZeroMemory(plaintext);
        var changes = vault.BeginChanges();
        changes.AddFolder(new FolderBody("still usable", Now, Now, null), null);
        using var destination = new MemoryStream();
        vault.Save(changes, TestVaults.Writer(), destination);
        using var reopened = Open(destination.ToArray());
        Assert.Equal(vault.KeyBlock.Core.Epoch, reopened.KeyBlock.Core.Epoch);
    }

    [Fact]
    public void ChangeProtection_NewFileOverObjectCap_RefusedTooManyObjects()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var change = new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase))] };
        using var destination = new MemoryStream();

        var ex = Assert.Throws<ProtectionChangeException>(
            () => vault.ChangeProtection(change, TestVaults.Writer(), destination, null, CachedKdf, maxObjects: vault.Objects.Count - 1));

        Assert.Equal(ProtectionRefusal.TooManyObjects, ex.Reason);
        Assert.Equal(0, destination.Length);
        AssertUsable(vault);
    }

    [Fact]
    public void ChangeProtection_NewFileAtObjectCap_Succeeds()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var change = new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase))] };
        using var destination = new MemoryStream();

        // The new file adds the epoch-recipients object of the new epoch.
        var cap = vault.Objects.Count + 1;
        using (var refused = new MemoryStream())
        {
            Assert.Throws<ProtectionChangeException>(() => vault.ChangeProtection(change, TestVaults.Writer(), refused, null, CachedKdf, maxObjects: cap - 1));
        }

        var result = vault.ChangeProtection(change, TestVaults.Writer(), destination, null, CachedKdf, maxObjects: cap);
        result.Vault.Dispose();

        // The new file holds exactly the cap.
        using var reopened = Open(destination.ToArray());
        Assert.Equal(cap, reopened.Objects.Count);
    }

    [Fact]
    public void ChangeProtectionToFile_BackupStepThrows_ResultReturnedOldVaultDisposed()
    {
        using var tv = Build();
        var file = tv.ToBytes();
        var directory = Directory.CreateTempSubdirectory("klv-protect-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            var backup = Path.Combine(directory.FullName, "v.klv.bak");
            File.WriteAllBytes(target, file);
            Directory.CreateDirectory(backup);
            using var vault = Open(file);

            var result = vault.ChangeProtectionToFile(KeepFirst(tv), TestVaults.Writer(), target, new AtomicWriteOptions(backup), null, CachedKdf);
            result.Vault.Dispose();

            Assert.False(result.Report.BackupReplaced);
            Assert.Throws<ObjectDisposedException>(() => vault.Objects);
            using var reopened = Open(File.ReadAllBytes(target));
            Assert.Equal(2u, reopened.KeyBlock.Core.Epoch);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static UnlockedVault Open(byte[] file, string passphrase = TestVaults.Passphrase, Func<Id16, long?>? recordedCounter = null)
    {
        foreach (var slot in VaultFile.ReadLocked(new MemoryStream(file)).KeyBlock.Slots.Where(static s => s.IsUsable))
        {
            var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("change protection tests"));
            locked.RecordedDeviceCounter = recordedCounter;
            try
            {
                return locked.UnlockWithPassphrase(slot.SlotId, passphrase, CachedKdf);
            }
            catch (VaultFormatException ex) when (ex.Category == FormatError.WrongCredentials)
            {
            }
        }

        throw new InvalidOperationException("No slot opens with the passphrase.");
    }

    private static Id16 SlotOf(TestVault tv, string passphrase)
    {
        var core = tv.KeyBlock.Core;
        foreach (var slot in core.Slots.OfType<PassphraseSlot>())
        {
            using var vdk = slot.TryUnwrapVdk(passphrase, tv.Header.VaultId, core.Epoch, core.EpochVerifyKey.Span, CachedKdf);
            if (vdk is not null)
            {
                return slot.SlotId;
            }
        }

        throw new InvalidOperationException("No slot opens with the passphrase.");
    }

    private static byte[] Plaintext(UnlockedVault vault, Id16 objectId)
    {
        Assert.True(vault.SealedInOrder.Single(s => s.ObjectId == objectId).TryUnseal(vault.Keys, out var plaintext));
        return plaintext;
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

    private static TlvElement EntryElement(DeletedEntry entry)
        => TlvElement.OfContainer(
            0x0001,
            [
                TlvElement.OfId(0x0001, TlvType.ObjectRef, entry.ObjectId),
                TlvElement.OfId(0x0002, TlvType.ChangeRef, entry.FinalChangeId),
                TlvElement.OfTimestamp(0x0003, entry.DeletedAt),
            ]);

    private static byte[] IdBytes(Id16 id)
    {
        var bytes = new byte[16];
        id.WriteTo(bytes);
        return bytes;
    }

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

    /// <summary>A destination whose writes fail, like a full disk.</summary>
    private sealed class FailingStream : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count) => throw new IOException("The disk is full.");

        public override void Write(ReadOnlySpan<byte> buffer) => throw new IOException("The disk is full.");
    }
}
