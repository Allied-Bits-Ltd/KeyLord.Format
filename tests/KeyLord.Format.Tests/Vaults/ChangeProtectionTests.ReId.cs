// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Attachments;
using KeyLord.Format.Catalog;
using KeyLord.Format.Crypto;
using KeyLord.Format.IO;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.ReId;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

/// <content>ChangeProtections that remove a recipient and therefore re-ID the vault.</content>
public partial class ChangeProtectionTests
{
    private static readonly Id16 ThirdDevice = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000003");

    [Fact]
    public void ChangeProtection_RemoveSlot_ReIdCoreAndLink_IdKeyCommit_Kind9AppendsEpoch()
    {
        // A multi-link lineage whose second epoch re-IDed: the head written is the last link of the new key block.
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second], ReIdSecondEpoch = true });
        using var vault = Open(tv.ToBytes());
        var oldHistory = vault.Find(tv.ReIdHistoryId)!;
        var oldEntry = Assert.Single(((ReIdKeyHistoryBody)oldHistory.Body).Entries);
        var oldEntryKey = oldEntry.IdKey.ToArray();
        var removed = SlotOf(tv, Second);

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.Equal(3u, reopened.KeyBlock.Core.Epoch);
        Assert.True(reopened.KeyBlock.Core.ReId);
        using var idKey = reopened.Keys.IdKey();
        var commit = KeyDerivation.IdKeyCommit(idKey.Span);
        Assert.Equal(commit, reopened.KeyBlock.Core.IdKeyCommit!.Value.ToArray());
        var link = reopened.KeyBlock.Lineage[^1];
        Assert.True(link.ReId);
        Assert.Equal(commit, link.IdKeyCommit);
        Assert.Equal(3, reopened.KeyBlock.Lineage.Count);
        Assert.Equal(link.Identity, result.Report.Save.Head);
        Assert.Equal(3u, result.Report.Save.Head.Epoch);
        Assert.True(result.Report.ReId);
        Assert.Equal([removed], result.Report.RemovedSlots);

        var historyId = DerivedIds.ReIdKeyHistory(reopened.Keys);
        var history = reopened.Find(historyId)!;
        var entries = ((ReIdKeyHistoryBody)history.Body).Entries;
        Assert.Equal([2u, 3u], entries.Select(static e => e.Epoch));
        Assert.Equal(oldEntryKey, entries[0].IdKey.ToArray());
        Assert.Equal(idKey.Span.ToArray(), entries[1].IdKey.ToArray());
        using var map = reopened.ReIdMapFor(3);
        Assert.Equal(oldHistory.Info.Lamport + 1, history.Info.Lamport);
        Assert.Equal([map.MapChange(oldHistory.ChangeId)], history.Info.Ancestors);
        Assert.NotEqual(oldHistory.ChangeId, history.ChangeId);
        Assert.NotEqual(map.MapChange(oldHistory.ChangeId), history.ChangeId);
        Assert.Contains(result.Report.Save.Written, w => w.ObjectId == historyId && w.ChangeId == history.ChangeId);
    }

    [Fact]
    public void ChangeProtection_ReId_FirstReId_Kind9CreatedWithLamport1()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        using var vault = Open(tv.ToBytes());
        Assert.Null(vault.Find(tv.ReIdHistoryId));

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        var history = reopened.Find(DerivedIds.ReIdKeyHistory(reopened.Keys))!;
        Assert.Equal(1, history.Info.Lamport);
        Assert.Empty(history.Info.Ancestors);
        Assert.Equal(2u, Assert.Single(((ReIdKeyHistoryBody)history.Body).Entries).Epoch);
    }

    [Fact]
    public void ChangeProtection_RemoveSlot_NoOldObjectOrChangeIdSurvives()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second], ReIdSecondEpoch = true });
        var folder = tv.Add(tv.Info(ObjectKind.Folder), new FolderBody("f", Now, Now, null));
        var record = tv.NewObjectId();
        var recordChange = tv.NewChangeId();
        tv.Put(tv.Seal(record, tv.Info(ObjectKind.Record, parent: folder) with { Ancestors = [tv.NewChangeId(), tv.NewChangeId()] }, NewRecord("r"), changeId: recordChange));
        var tombstone = tv.Add(tv.Info(ObjectKind.Tombstone) with { Ancestors = [tv.NewChangeId()] }, new TombstoneBody(Earlier, ObjectKind.Record));
        tv.Put(tv.Seal(DerivedIds.DeletedShard(tv.Keys, Shard), tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier)])));
        var otherState = StateBody(4) with { Introduced = [new IntroducedPair(record, recordChange), new IntroducedPair(tombstone, tv.NewChangeId())] };
        tv.Put(tv.Seal(DerivedIds.DeviceState(tv.Keys, OtherDevice), tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice) with { Ancestors = [tv.NewChangeId()] }, otherState));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var old = new HashSet<Id16>();
        foreach (var sealedObject in vault.SealedInOrder)
        {
            old.Add(sealedObject.ObjectId);
            old.Add(sealedObject.ChangeId);
        }

        foreach (var vaultObject in vault.Objects)
        {
            old.UnionWith(vaultObject.Info.Ancestors);
            if (vaultObject.Body is DeviceStateBody state)
            {
                old.UnionWith(state.Introduced.SelectMany(static p => new[] { p.Object, p.Change }));
            }

            if (vaultObject.Body is DeletedSetShardBody shard)
            {
                old.UnionWith(shard.Entries.SelectMany(static e => new[] { e.ObjectId, e.FinalChangeId }));
            }
        }

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        Assert.Empty(reopened.Quarantined);
        foreach (var sealedObject in reopened.SealedInOrder)
        {
            Assert.DoesNotContain(sealedObject.ObjectId, old);
            Assert.DoesNotContain(sealedObject.ChangeId, old);
            var plaintext = Plaintext(reopened, sealedObject.ObjectId);
            foreach (var id in old)
            {
                Assert.False(ContainsId(plaintext, id), $"An old identifier survives in the plaintext of {sealedObject.ObjectId}.");
            }
        }
    }

    [Fact]
    public void ChangeProtection_RemoveSlot_RemovedPassphraseWrongCredentials_KeptOpens()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        var slot = Assert.Single(VaultFile.ReadLocked(new MemoryStream(bytes)).KeyBlock.Slots);
        var locked = VaultFile.ReadLocked(new MemoryStream(bytes), TestVaults.Context("change protection tests"));
        var failure = Assert.Throws<VaultFormatException>(() => locked.UnlockWithPassphrase(slot.SlotId, Second, CachedKdf));
        Assert.Equal(FormatError.WrongCredentials, failure.Category);
        using var reopened = Open(bytes);
        Assert.True(reopened.KeyBlock.Core.ReId);
    }

    [Fact]
    public void ChangeProtection_ReId_TreeAndAttachmentsConsistent()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var content = new byte[(2 * FormatLimits.ChunkSize) + 1234];
        for (var i = 0; i < content.Length; i++)
        {
            content[i] = (byte)(i * 7);
        }

        Id16 folder, record, attachment;
        byte[] saved;
        using (var start = Open(tv.ToBytes()))
        {
            var changes = start.BeginChanges();
            folder = changes.AddFolder(new FolderBody("f", Now, Now, null), null);
            record = changes.AddRecord(NewRecord("r"), folder);
            attachment = changes.AddAttachment(record, "a.bin", new MemoryStream(content), null);
            using var first = new MemoryStream();
            start.Save(changes, TestVaults.Writer(), first);
            var edit = start.BeginChanges();
            edit.Update(record, (RecordBody)start.Find(record)!.Body with { Title = "r2" });
            using var second = new MemoryStream();
            start.Save(edit, TestVaults.Writer(), second);
            saved = second.ToArray();
        }

        using var vault = Open(saved);
        var oldRecord = vault.Find(record)!;
        Assert.NotEmpty(oldRecord.Info.Ancestors);
        var oldChunks = ((AttachmentBody)vault.Find(attachment)!.Body).Chunks;
        Assert.Equal(3, oldChunks.Count);

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        var newRecord = reopened.Find(map.MapId(record))!;
        Assert.Equal(map.MapId(folder), newRecord.Info.Parent);
        Assert.Equal(oldRecord.Info.Ancestors.Select(map.MapChange), newRecord.Info.Ancestors);
        Assert.Equal(map.MapChange(oldRecord.ChangeId), newRecord.ChangeId);
        var newAttachment = reopened.Find(map.MapId(attachment))!;
        Assert.Equal(map.MapId(record), newAttachment.Info.Parent);
        Assert.Equal(oldChunks.Select(map.MapId), ((AttachmentBody)newAttachment.Body).Chunks);
        foreach (var chunk in oldChunks)
        {
            Assert.Equal(map.MapId(attachment), reopened.Find(map.MapId(chunk))!.Info.Parent);
        }

        Assert.Equal(map.MapId(folder), reopened.Tree.EffectiveParent(map.MapId(record)));
        Assert.Equal(map.MapId(record), reopened.Tree.EffectiveParent(map.MapId(attachment)));
        var directory = Directory.CreateTempSubdirectory("klv-reid-");
        try
        {
            var path = Path.Combine(directory.FullName, "a.bin");
            Assert.Equal(AttachmentExtractStatus.Ok, reopened.ExtractAttachment(map.MapId(attachment), path));
            Assert.Equal(content, File.ReadAllBytes(path));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangeProtection_ReId_ShardsRebuiltPerKlresh4()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var inputs = new List<(Id16 ChangeId, long Lamport, Id16 DeviceId, VaultTimestamp ChangedAt, DeletedEntry[] Entries)>();
        var shardSpecs = new (byte Shard, long Lamport, Id16 Device, VaultTimestamp At)[]
        {
            (0x10, 3, OtherDevice, Earlier),
            (0x20, 5, TestVaults.DeviceId, new VaultTimestamp(Earlier.UnixMilliseconds + 1000)),
            (0x30, 5, OtherDevice, new VaultTimestamp(Earlier.UnixMilliseconds + 500)),
        };
        foreach (var (shard, lamport, device, at) in shardSpecs)
        {
            var entries = Enumerable.Range(1, 60)
                .Select(k => new DeletedEntry(IdStartingWith(shard, (byte)k), IdStartingWith(0x99, (byte)k), new VaultTimestamp(at.UnixMilliseconds - k)))
                .ToArray();
            var change = tv.NewChangeId();
            var info = new ObjectInfo(ObjectKind.DeletedSetShard, lamport, device, at, [tv.NewChangeId()], null, TestVaults.WriterVersion, null);
            tv.Put(tv.Seal(DerivedIds.DeletedShard(tv.Keys, shard), info, new DeletedSetShardBody(entries), changeId: change));
            inputs.Add((change, lamport, device, at, entries));
        }

        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        using var idKey = reopened.Keys.IdKey();
        var expected = new SortedDictionary<byte, List<DeletedEntry>>();
        var contributors = new Dictionary<byte, HashSet<int>>();
        for (var i = 0; i < inputs.Count; i++)
        {
            foreach (var entry in inputs[i].Entries)
            {
                var mapped = new DeletedEntry(map.MapId(entry.ObjectId), map.MapChange(entry.FinalChangeId), entry.DeletedAt);
                var shard = IdBytes(mapped.ObjectId)[0];
                if (!expected.TryGetValue(shard, out var list))
                {
                    expected[shard] = list = [];
                    contributors[shard] = [];
                }

                list.Add(mapped);
                contributors[shard].Add(i);
            }
        }

        var shards = reopened.Objects.Where(static o => o.Kind == ObjectKind.DeletedSetShard).ToArray();
        Assert.Equal(expected.Count, shards.Length);
        Assert.Contains(contributors.Values, static c => c.Count > 1);
        foreach (var (shard, entries) in expected)
        {
            var id = DerivedIds.DeletedShard(reopened.Keys, shard);
            var rebuilt = reopened.Find(id)!;
            var body = Assert.IsType<DeletedSetShardBody>(rebuilt.Body);
            Assert.Equal(entries.OrderBy(static e => e.ObjectId), body.Entries);
            var from = contributors[shard].Select(i => inputs[i]).ToArray();
            Assert.Equal(from.Max(static f => f.Lamport) + 1, rebuilt.Info.Lamport);
            Assert.Equal(Id16.Nil, rebuilt.Info.DeviceId);
            Assert.Equal(from.Max(static f => f.ChangedAt.UnixMilliseconds), rebuilt.Info.ChangedAt.UnixMilliseconds);
            Assert.Null(rebuilt.Info.WriterVersion);
            var ancestors = from
                .Select(f => (f.Lamport, f.DeviceId, Change: map.MapChange(f.ChangeId)))
                .OrderByDescending(static a => a.Lamport)
                .ThenByDescending(static a => a.DeviceId)
                .ThenByDescending(static a => a.Change)
                .Select(static a => a.Change)
                .ToArray();
            Assert.Equal(ancestors, rebuilt.Info.Ancestors);

            // KLRESH4 || u8(s) || sorted mapped input change IDs || SHA-256(ObjectInfo element) || SHA-256(Body element).
            var message = new List<byte>(Encoding.ASCII.GetBytes("KLRESH4")) { shard };
            foreach (var change in ancestors.Order())
            {
                message.AddRange(IdBytes(change));
            }

            message.AddRange(SHA256.HashData(TlvEncoder.Encode([ObjectPlaintextCodec.InfoElement(rebuilt.Info)])));
            message.AddRange(SHA256.HashData(TlvEncoder.Encode([BodyCodec.Encode(body)])));
            var mac = HMACSHA256.HashData(idKey.Span, message.ToArray());
            Assert.Equal(Id16.FromBytes(mac.AsSpan(0, 16)), rebuilt.ChangeId);
            Assert.DoesNotContain(rebuilt.ObjectId, result.Report.Save.Repairs.Select(static r => r.ObjectId));
            Assert.Contains(result.Report.Save.Written, w => w.ObjectId == id && w.ChangeId == rebuilt.ChangeId);
        }
    }

    [Fact]
    public void ChangeProtection_ReId_DamagedShard_OneInput_DamagedChangeAndHeldClock_Reported()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var record = IdStartingWith(Shard, 5);
        tv.Put(tv.Seal(record, tv.Info(ObjectKind.Record), NewRecord("still here")));
        var oldShardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var a = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        var b = new DeletedEntry(record, IdStartingWith(0x99, 2), Earlier);
        var c = new DeletedEntry(IdStartingWith(Shard, 3), IdStartingWith(0x99, 3), Earlier);
        var damagedChange = tv.NewChangeId();

        // Entries out of order: the shard is quarantined, but each entry parses on its own.
        var plaintext = ObjectPlaintextCodec.Encode(tv.Info(ObjectKind.DeletedSetShard, lamport: 40, deviceId: OtherDevice), TlvElement.OfContainer(0x0002, [EntryElement(b), EntryElement(a)]));
        tv.Put(tv.SealPlaintext(oldShardId, plaintext, damagedChange));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var heldChange = IdStartingWith(0x77, 1);
        var heldAt = new VaultTimestamp(Earlier.UnixMilliseconds + 77);
        var held = new HeldShardVersion(heldChange, [c]) { Lamport = 6, DeviceId = OtherDevice, ChangedAt = heldAt };
        var options = new SaveOptions { LastValidShard = s => s == Shard ? held : null };

        var (bytes, result) = Change(vault, RemoveSecond(tv), options);
        result.Vault.Dispose();

        var repair = Assert.Single(result.Report.Save.Repairs);
        Assert.Equal((oldShardId, RepairTarget.DeletedSetShard, RepairCause.Quarantined, 2), (repair.ObjectId, repair.Target, repair.Cause, repair.SalvagedEntries));
        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        Assert.Equal([map.MapId(record)], result.Report.Save.LiveObjectsInSalvagedEntries);
        Assert.Equal(ObjectKind.Record, reopened.Find(map.MapId(record))!.Kind);
        Assert.Empty(reopened.Quarantined);
        var mappedDamaged = map.MapChange(damagedChange);
        var seen = new List<DeletedEntry>();
        foreach (var shard in reopened.Objects.Where(static o => o.Kind == ObjectKind.DeletedSetShard))
        {
            // One input: the damaged change, with the held version's clock; the held version is not a separate input.
            Assert.Equal([mappedDamaged], shard.Info.Ancestors);
            Assert.Equal(7, shard.Info.Lamport);
            Assert.Equal(heldAt, shard.Info.ChangedAt);
            seen.AddRange(((DeletedSetShardBody)shard.Body).Entries);
        }

        var expected = new[] { a, b, c }.Select(e => new DeletedEntry(map.MapId(e.ObjectId), map.MapChange(e.FinalChangeId), e.DeletedAt)).OrderBy(static e => e.ObjectId);
        Assert.Equal(expected, seen.OrderBy(static e => e.ObjectId));
    }

    [Fact]
    public void ChangeProtection_ReId_DamagedShardAddingNothing_HeldVersionIsTheInput()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var oldShardId = DerivedIds.DeletedShard(tv.Keys, Shard);
        var a = new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier);
        tv.Put(tv.SealPlaintext(oldShardId, [5, 5, 5]));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var heldChange = IdStartingWith(0x77, 1);
        var heldAt = new VaultTimestamp(Earlier.UnixMilliseconds + 9);
        var options = new SaveOptions
        {
            LastValidShard = s => s == Shard ? new HeldShardVersion(heldChange, [a]) { Lamport = 4, DeviceId = OtherDevice, ChangedAt = heldAt } : null,
        };

        var (bytes, result) = Change(vault, RemoveSecond(tv), options);
        result.Vault.Dispose();

        Assert.Equal(RepairTarget.DeletedSetShard, Assert.Single(result.Report.Save.Repairs).Target);
        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        var shard = Assert.Single(reopened.Objects, static o => o.Kind == ObjectKind.DeletedSetShard);
        Assert.Equal([map.MapChange(heldChange)], shard.Info.Ancestors);
        Assert.Equal(5, shard.Info.Lamport);
        Assert.Equal(heldAt, shard.Info.ChangedAt);
        Assert.Equal([new DeletedEntry(map.MapId(a.ObjectId), map.MapChange(a.FinalChangeId), Earlier)], ((DeletedSetShardBody)shard.Body).Entries);
    }

    [Fact]
    public void ChangeProtection_ReId_All256Shards_AncestorsAtMost32_SameResultOnTwoCopies()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        for (var shard = 0; shard <= byte.MaxValue; shard++)
        {
            var entries = Enumerable.Range(1, 40)
                .Select(k => new DeletedEntry(IdStartingWith((byte)shard, (byte)k), IdStartingWith(0x99, (byte)k), new VaultTimestamp(Earlier.UnixMilliseconds + shard)))
                .ToArray();
            var info = new ObjectInfo(ObjectKind.DeletedSetShard, 1 + (shard % 7), shard % 2 == 0 ? OtherDevice : TestVaults.DeviceId, new VaultTimestamp(Earlier.UnixMilliseconds + shard), [], null, null, null);
            tv.Put(tv.Seal(DerivedIds.DeletedShard(tv.Keys, (byte)shard), info, new DeletedSetShardBody(entries)));
        }

        tv.RefreshDeviceState();
        var file = tv.ToBytes();

        // Two devices holding the same file. The deterministic test randomness gives both the same new data key, as two
        // devices applying one re-ID epoch share its ID key; they differ in the writing device.
        byte[] first, second;
        using (var vault = Open(file))
        {
            (first, var result) = Change(vault, RemoveSecond(tv));
            result.Vault.Dispose();
        }

        using (var vault = Open(file))
        {
            using var destination = new MemoryStream();
            var result = vault.ChangeProtection(RemoveSecond(tv), TestVaults.Writer(deviceId: ThirdDevice), destination, null, CachedKdf, FormatLimits.MaxKeyBlockLength);
            result.Vault.Dispose();
            second = destination.ToArray();
        }

        using var a = Open(first);
        using var b = Open(second);
        var shardsA = a.Objects.Where(static o => o.Kind == ObjectKind.DeletedSetShard).ToArray();
        var shardsB = b.Objects.Where(static o => o.Kind == ObjectKind.DeletedSetShard).ToArray();
        Assert.Equal(256, shardsA.Length);
        Assert.Equal(shardsA.Select(static s => (s.ObjectId, s.ChangeId)), shardsB.Select(static s => (s.ObjectId, s.ChangeId)));
        Assert.Contains(shardsA, static s => s.Info.Ancestors.Count == 32);
        foreach (var shard in shardsA)
        {
            Assert.InRange(shard.Info.Ancestors.Count, 1, 32);
            Assert.Equal(Plaintext(a, shard.ObjectId), Plaintext(b, shard.ObjectId));
        }

        // The writers' states differ: the runs were independent.
        Assert.NotNull(b.Find(DerivedIds.DeviceState(b.Keys, ThirdDevice)));
        Assert.Null(a.Find(DerivedIds.DeviceState(a.Keys, ThirdDevice)));
        Assert.Equal(256 * 40, shardsA.Sum(static s => ((DeletedSetShardBody)s.Body).Entries.Count));
    }

    [Fact]
    public void ChangeProtection_ReId_OtherDeviceStateMappedInPlace()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        var oldStateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        var stateChange = tv.NewChangeId();
        var recordChange = tv.Get(record).ChangeId;
        var body = StateBody(9) with { Introduced = [new IntroducedPair(record, recordChange)], Merged = [new MergedEntry(TestVaults.DeviceId, 1)] };
        tv.Put(tv.Seal(oldStateId, tv.Info(ObjectKind.DeviceState, lamport: 9, deviceId: OtherDevice) with { Ancestors = [tv.NewChangeId()] }, body, changeId: stateChange));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = Plaintext(vault, oldStateId);
        var ownOld = vault.Find(tv.DeviceStateId)!.ChangeId;

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        var newStateId = DerivedIds.DeviceState(reopened.Keys, OtherDevice);
        var state = reopened.Find(newStateId)!;
        Assert.Equal(map.MapChange(stateChange), state.ChangeId);
        ReIdRewriter.MapInPlace(before, map);
        Assert.Equal(before, Plaintext(reopened, newStateId));
        Assert.Equal([new IntroducedPair(map.MapId(record), map.MapChange(recordChange))], ((DeviceStateBody)state.Body).Introduced);
        Assert.Equal(map.MapChange(recordChange), reopened.Find(map.MapId(record))!.ChangeId);

        // The writer's own state is regenerated; it descends from its mapped previous version and introduces nothing derived.
        var own = reopened.Find(DerivedIds.DeviceState(reopened.Keys, TestVaults.DeviceId))!;
        Assert.Equal([map.MapChange(ownOld)], own.Info.Ancestors);
        Assert.Empty(((DeviceStateBody)own.Body).Introduced);
        Assert.Equal(2, ((DeviceStateBody)own.Body).Epoch);
    }

    [Fact]
    public void ChangeProtection_ReId_QuarantinedAeadPassed_OnlyHeaderIdsMapped()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var id = tv.NewObjectId();
        var change = tv.NewChangeId();

        // Well-formed TLV with a reference, but not an object plaintext: quarantined, and its contents are never mapped.
        var plaintext = TlvEncoder.Encode([TlvElement.OfContainer(0x0005, [TlvElement.OfId(0x0001, TlvType.ChangeRef, change)])]);
        tv.Put(tv.SealPlaintext(id, plaintext, change));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.True(Assert.Single(vault.Quarantined).AuthenticationPassed);

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        var after = Assert.Single(reopened.Quarantined);
        Assert.Equal((map.MapId(id), map.MapChange(change), true), (after.ObjectId, after.ChangeId, after.AuthenticationPassed));
        Assert.Equal(plaintext, Plaintext(reopened, map.MapId(id)));
        Assert.Equal(map.MapId(id), result.Report.ObjectIdMap[id]);
        Assert.Empty(result.Report.DroppedDerivedIdQuarantined);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ChangeProtection_PlantedBadObjectAtDerivedId_DoesNotBlockRemovalOfItsAuthor(bool aeadPasses)
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var stateId = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        Id16 change;
        if (aeadPasses)
        {
            change = tv.NewChangeId();
            tv.Put(tv.SealPlaintext(stateId, [6, 6, 6], change));
        }
        else
        {
            change = PlantAeadFailed(tv, stateId, tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(3));
        }

        // The planting member's device is known through a Merged entry of this device's state.
        tv.RefreshDeviceState();
        var own = tv.DeviceStateId;
        Assert.True(tv.Get(own).TryUnseal(tv.Keys, out var ownPlaintext));
        var ownState = (DeviceStateBody)BodyCodec.Decode(ObjectKind.DeviceState, ObjectPlaintextCodec.Decode(ownPlaintext).Body);
        tv.Put(tv.Seal(own, tv.Info(ObjectKind.DeviceState), ownState with { Merged = [new MergedEntry(OtherDevice, 3)] }));
        using var vault = Open(tv.ToBytes());
        Assert.Equal(aeadPasses, Assert.Single(vault.Quarantined).AuthenticationPassed);

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        Assert.True(result.Report.ReId);
        Assert.Equal(new[] { new DroppedQuarantined(stateId, change, aeadPasses) }, result.Report.DroppedDerivedIdQuarantined);
        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        Assert.Empty(reopened.Quarantined);
        Assert.DoesNotContain(reopened.SealedInOrder, s => s.ObjectId == stateId || s.ObjectId == map.MapId(stateId));
        Assert.Null(reopened.Find(DerivedIds.DeviceState(reopened.Keys, OtherDevice)));
        Assert.DoesNotContain(reopened.Objects, static o => o.Kind == ObjectKind.DeletedSetShard);
        Assert.False(result.Report.ObjectIdMap.ContainsKey(stateId));
    }

    [Fact]
    public void ChangeProtection_ReId_UnknownIgnorableRefsMapped()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var restoredFrom = tv.NewChangeId();
        var named = tv.NewObjectId();
        var raw = tv.NewObjectId();
        var info = tv.Info(ObjectKind.Record) with { UnknownElements = [TlvElement.OfId(0x8009, TlvType.ChangeRef, restoredFrom)] };
        var root = TlvElement.OfContainer(
            0x8030,
            [
                TlvElement.OfId(0x0001, TlvType.ObjectRef, named),
                TlvElement.OfBytes(0x0002, IdBytes(raw)),
                TlvElement.OfContainer(0x0003, [TlvElement.OfId(0x0001, TlvType.ChangeRef, restoredFrom)]),
            ]);
        var record = tv.Add(info, NewRecord("restored"), [root]);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var before = Plaintext(vault, record);
        Assert.True(ContainsId(before, named));

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        var after = Plaintext(reopened, map.MapId(record));
        Assert.False(ContainsId(after, restoredFrom));
        Assert.False(ContainsId(after, named));
        Assert.True(ContainsId(after, map.MapChange(restoredFrom)));
        Assert.True(ContainsId(after, map.MapId(named)));
        Assert.True(ContainsId(after, raw));
        ReIdRewriter.MapInPlace(before, map);
        Assert.Equal(before, after);
    }

    [Fact]
    public void ChangeProtection_PassphraseChangeTreatedAsRemoval_ReIds()
    {
        using var tv = Build();
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var slotId = tv.KeyBlock.Core.Slots[0].SlotId;
        var change = new ProtectionChange
        {
            Keep = [Kept(slotId) with { NewPassphrase = Second.ToCharArray(), NewKdf = KdfParameters.WriterMinimum }],
            TreatPassphraseChangeAsRemoval = true,
        };

        var (bytes, result) = Change(vault, change);
        result.Vault.Dispose();

        Assert.True(result.Report.ReId);
        Assert.Empty(result.Report.RemovedSlots);
        using var reopened = Open(bytes, Second);
        Assert.True(reopened.KeyBlock.Core.ReId);
        Assert.Equal(slotId, Assert.Single(reopened.KeyBlock.Core.Slots).SlotId);
        using var map = reopened.ReIdMapFor(2);
        Assert.Equal(ObjectKind.Record, reopened.Find(map.MapId(record))!.Kind);
        Assert.Null(reopened.Find(record));
    }

    [Fact]
    public void ChangeProtection_ReportMapsMatchFile()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second], ReIdSecondEpoch = true });
        var folder = tv.Add(tv.Info(ObjectKind.Folder), new FolderBody("f", Now, Now, null));
        var record = tv.Add(tv.Info(ObjectKind.Record, parent: folder), NewRecord("r"));
        var quarantined = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(quarantined, [1, 2, 3]));
        tv.Put(tv.Seal(DerivedIds.DeviceState(tv.Keys, OtherDevice), tv.Info(ObjectKind.DeviceState, deviceId: OtherDevice), StateBody(2)));
        tv.Put(tv.Seal(DerivedIds.DeletedShard(tv.Keys, Shard), tv.Info(ObjectKind.DeletedSetShard), new DeletedSetShardBody([new DeletedEntry(IdStartingWith(Shard, 1), IdStartingWith(0x99, 1), Earlier)])));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var oldHeads = vault.SealedInOrder.ToDictionary(static s => s.ObjectId, static s => s.ChangeId);

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(3);
        var newHeads = reopened.SealedInOrder.ToDictionary(static s => s.ObjectId, static s => s.ChangeId);
        var otherOld = DerivedIds.DeviceState(tv.Keys, OtherDevice);
        var expectedIds = new Dictionary<Id16, Id16>
        {
            [folder] = map.MapId(folder),
            [record] = map.MapId(record),
            [quarantined] = map.MapId(quarantined),
            [otherOld] = DerivedIds.DeviceState(reopened.Keys, OtherDevice),
        };
        Assert.Equal(expectedIds.OrderBy(static p => p.Key), result.Report.ObjectIdMap.OrderBy(static p => p.Key));
        Assert.Equal(expectedIds.Count, result.Report.ChangeIdMap.Count);
        foreach (var (oldId, newId) in result.Report.ObjectIdMap)
        {
            var oldChange = oldHeads[oldId];
            Assert.Equal(map.MapChange(oldChange), result.Report.ChangeIdMap[oldChange]);
            Assert.Equal(result.Report.ChangeIdMap[oldChange], newHeads[newId]);
        }

        Assert.Equal(reopened.SealedInOrder.Select(static s => new ObjectChange(s.ObjectId, s.ChangeId)), result.Report.Save.Seen);
    }

    [Fact]
    public void ChangeProtection_SecondReIdLater_Kind9TwoEntries_Opens()
    {
        const string Third = "third passphrase here";
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second, Third] });
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var (once, first) = Change(vault, new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase)), Kept(SlotOf(tv, Third), Third)] });
        first.Vault.Dispose();
        using var middle = Open(once);
        var thirdSlot = middle.KeyBlock.Core.Slots.Single(s => s.SlotId != SlotOf(tv, TestVaults.Passphrase)).SlotId;
        var middleHistory = middle.Find(DerivedIds.ReIdKeyHistory(middle.Keys))!;
        var (twice, second) = Change(middle, new ProtectionChange { Keep = [Kept(thirdSlot, Third)] });
        second.Vault.Dispose();

        using var reopened = Open(twice, Third);
        Assert.Equal(3u, reopened.KeyBlock.Core.Epoch);
        Assert.Equal(LineageVerification.Full, reopened.KeyBlockSummary.LineageVerification);
        var history = reopened.Find(DerivedIds.ReIdKeyHistory(reopened.Keys))!;
        Assert.Equal([2u, 3u], ((ReIdKeyHistoryBody)history.Body).Entries.Select(static e => e.Epoch));
        Assert.Equal(2, history.Info.Lamport);
        using var map2 = reopened.ReIdMapFor(2);
        using var map3 = reopened.ReIdMapFor(3);
        Assert.Equal([map3.MapChange(middleHistory.ChangeId)], history.Info.Ancestors);
        Assert.Equal(ObjectKind.Record, reopened.Find(map3.MapId(map2.MapId(record)))!.Kind);
    }

    [Fact]
    public void ReIdMapFor_MatchesMappingUsedByChangeProtection()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var record = tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var change = vault.Find(record)!.ChangeId;

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        using (result.Vault)
        {
            using var fromResult = result.Vault.ReIdMapFor(2);
            Assert.Equal(result.Report.ObjectIdMap[record], fromResult.MapId(record));
            Assert.Equal(result.Report.ChangeIdMap[change], fromResult.MapChange(change));
        }

        using var reopened = Open(bytes);
        using var idKey = reopened.Keys.IdKey();
        using var map = reopened.ReIdMapFor(2);
        Assert.Equal(KeyDerivation.DerivedId(idKey.Span, DerivedIdLabels.ReIdObject(record)), map.MapId(record));
        Assert.Equal(map.MapChange(change), reopened.Find(map.MapId(record))!.ChangeId);
    }

    [Fact]
    public void ChangeProtection_ReId_UnreadableDeletedOnRequest_InDeletedSetUnderMappedIds()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var id = IdStartingWith(Shard, 7);
        var change = PlantAeadFailed(tv, id, tv.Info(ObjectKind.Record), NewRecord("broken"));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());

        var (bytes, result) = Change(vault, RemoveSecond(tv) with { DeleteUnreadableQuarantined = true });
        result.Vault.Dispose();

        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        Assert.Empty(reopened.Quarantined);
        Assert.True(reopened.DeletedSetContains(map.MapId(id), TestVaults.DeviceId));
        var shard = Assert.Single(reopened.Objects, static o => o.Kind == ObjectKind.DeletedSetShard);
        Assert.Equal([new DeletedEntry(map.MapId(id), map.MapChange(change), Now)], ((DeletedSetShardBody)shard.Body).Entries);

        // An entry added at this ChangeProtection contributes no input.
        Assert.Equal(1, shard.Info.Lamport);
        Assert.Empty(shard.Info.Ancestors);
        Assert.Equal(Now, shard.Info.ChangedAt);
    }

    [Fact]
    public void ChangeProtectionToFile_ReId_ReadBackFault_FailsClosed_TargetAndBackupUnchanged()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        tv.Add(tv.Info(ObjectKind.Record), NewRecord("r"));
        tv.RefreshDeviceState();
        var file = tv.ToBytes();
        var directory = Directory.CreateTempSubdirectory("klv-reid-");
        try
        {
            var target = Path.Combine(directory.FullName, "v.klv");
            var backup = Path.Combine(directory.FullName, "v.klv.bak");
            File.WriteAllBytes(target, file);
            File.WriteAllBytes(backup, file);
            using var vault = Open(file);

            // An object of the new epoch sealed under another data key: it would read back quarantined.
            SealedObject[] Fault(SealedObject[] sealedObjects)
            {
                var original = sealedObjects[0];
                using var otherKeys = VaultKeys.FromVdk(SecretBuffer.CopyOf(TestBytes.Seq(0x33, 32)), tv.Header.VaultId, original.Epoch);
                var copy = (SealedObject[])sealedObjects.Clone();
                copy[0] = SealedObject.Seal(otherKeys, original.KeyBlockId, original.ObjectId, original.ChangeId, new byte[] { 1, 2, 3 }, tv.Context.Random);
                return copy;
            }

            Assert.Throws<InvalidOperationException>(() => vault.ChangeProtectionToFile(
                RemoveSecond(tv),
                TestVaults.Writer(),
                target,
                new AtomicWriteOptions(backup),
                null,
                CachedKdf,
                alterSealed: Fault));

            Assert.Equal(file, File.ReadAllBytes(target));
            Assert.Equal(file, File.ReadAllBytes(backup));
            Assert.Equal(1u, vault.KeyBlock.Core.Epoch);
            AssertUsable(vault);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangeProtection_ReId_ChangedKeyAudit_HeldEntriesStillPrefixOfNewerLog()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [TestVaults.Passphrase, Second] });
        var held = new RecordBody("server", Now, Now, null, "kl.server", null, [new RecordField("ssh_key", PublicKey(1))], [], null, null, [])
        {
            KeyChanges = [new KeyChange(Earlier, "ssh_key", "public_key", null, Fingerprint(1))],
        };
        var record = tv.Add(tv.Info(ObjectKind.Record), held);
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var heldBody = (RecordBody)vault.Find(record)!.Body;
        var heldPlaintext = Plaintext(vault, record);

        var (bytes, result) = Change(vault, RemoveSecond(tv));
        result.Vault.Dispose();

        // Key-change entries hold fingerprints, never references: the re-ID leaves the record's bytes as they were.
        using var reopened = Open(bytes);
        using var map = reopened.ReIdMapFor(2);
        var mapped = map.MapId(record);
        ReIdRewriter.MapInPlace(heldPlaintext, map);
        Assert.Equal(heldPlaintext, Plaintext(reopened, mapped));
        var changes = reopened.BeginChanges();
        changes.Update(mapped, (RecordBody)reopened.Find(mapped)!.Body with { Fields = [new RecordField("ssh_key", PublicKey(2))] });
        using var destination = new MemoryStream();
        reopened.Save(changes, TestVaults.Writer(), destination);
        using var after = Open(destination.ToArray());
        var newer = (RecordBody)after.Find(mapped)!.Body;
        Assert.Equal(2, newer.KeyChanges.Count);

        var verdict = KeyChangeAudit.Compare(heldBody, newer, CardCatalog.Default, newerDescendsFromHeld: true);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    private static ProtectionChange RemoveSecond(TestVault tv) => KeepSlot(tv, TestVaults.Passphrase);

    private static bool ContainsId(ReadOnlySpan<byte> haystack, Id16 id) => haystack.IndexOf(IdBytes(id)) >= 0;

    private static GroupValue PublicKey(int seed) => new([new GroupPart("public_key", new TextValue(TestKeyMaterial.Ed25519Line(seed, "c")))]);

    private static byte[] Fingerprint(int seed) => SHA256.HashData(TestKeyMaterial.Ed25519Blob(seed));
}
