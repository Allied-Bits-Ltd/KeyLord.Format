// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class UnlockedVaultTests
{
    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    [Fact]
    public void Dispose_EveryPublicMemberThrows()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord([], []));
        tv.RefreshDeviceState();
        var vault = Open(tv.ToBytes());
        var changes = vault.BeginChanges();

        vault.Dispose();
        vault.Dispose();

        Assert.Throws<ObjectDisposedException>(() => vault.Header);
        Assert.Throws<ObjectDisposedException>(() => vault.KeyBlock);
        Assert.Throws<ObjectDisposedException>(() => vault.Manifest);
        Assert.Throws<ObjectDisposedException>(() => vault.Objects);
        Assert.Throws<ObjectDisposedException>(() => vault.Quarantined);
        Assert.Throws<ObjectDisposedException>(() => vault.KeyBlockSummary);
        Assert.Throws<ObjectDisposedException>(() => vault.Recipients);
        Assert.Throws<ObjectDisposedException>(() => vault.DeviceStates);
        Assert.Throws<ObjectDisposedException>(() => vault.Tree);
        Assert.Throws<ObjectDisposedException>(() => vault.Find(recordId));
        Assert.Throws<ObjectDisposedException>(() => vault.BeginChanges());
        Assert.Throws<ObjectDisposedException>(() => vault.ExtractAttachment(recordId, "unused"));
        Assert.Throws<ObjectDisposedException>(() => vault.ExtractAttachment(recordId, new MemoryStream()));
        Assert.Throws<ObjectDisposedException>(() => vault.Save(changes, TestVaults.Writer(), new MemoryStream()));
        Assert.Throws<ObjectDisposedException>(() => vault.SaveToFile(changes, TestVaults.Writer(), "unused"));
    }

    [Fact]
    public void Dispose_DropsDecodedState_KeepsSealedObjects()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), NewRecord([], []));
        tv.RefreshDeviceState();
        var vault = Open(tv.ToBytes());
        var sealedCount = vault.SealedInOrder.Count;
        var record = WeakBody(vault, recordId);
        var state = WeakState(vault);

        vault.Dispose();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        Assert.False(record.IsAlive);
        Assert.False(state.IsAlive);
        Assert.Equal(sealedCount, vault.SealedInOrder.Count);
    }

    [Fact]
    public void Dispose_WipesOwnedSecretBytes()
    {
        using var tv = TestVaults.Build(new TestVaultOptions { ReIdSecondEpoch = true });
        var record = NewRecord(
            [new RecordField("key", new BinaryValue(new byte[] { 1, 2, 3 })) { UnknownElements = [TlvElement.OfBytes(0x8301, new byte[] { 4, 5 })] }],
            [new CustomField("Blob", true, new BinaryValue(new byte[] { 6, 7, 8 }))]) with
        {
            History = [new HistoryItem(Now, [new RecordField("key", new BinaryValue(new byte[] { 9, 10 }))])],
            UnknownElements = [TlvElement.OfBytes(0x8302, new byte[] { 11, 12 })],
        };
        var recordId = tv.Add(tv.Info(ObjectKind.Record), record, [TlvElement.OfBytes(0x8200, new byte[] { 13, 14 })]);
        tv.RefreshDeviceState();
        var vault = Open(tv.ToBytes());

        var stored = vault.Find(recordId)!;
        var body = Assert.IsType<RecordBody>(stored.Body);
        var field = Assert.IsType<BinaryValue>(body.Fields[0].Value).Bytes;
        var fieldUnknown = body.Fields[0].UnknownElements[0].Value;
        var custom = Assert.IsType<BinaryValue>(body.CustomFields[0].Value).Bytes;
        var history = Assert.IsType<BinaryValue>(body.History[0].Fields[0].Value).Bytes;
        var bodyUnknown = body.UnknownElements[0].Value;
        var rootUnknown = stored.UnknownRootElements[0].Value;
        var idKey = Assert.IsType<ReIdKeyHistoryBody>(vault.Find(tv.ReIdHistoryId)!.Body).Entries[0].IdKey;
        Assert.Equal(new byte[] { 1, 2, 3 }, field.ToArray());
        Assert.Contains(idKey.ToArray(), static b => b != 0);

        vault.Dispose();

        Assert.All(new[] { field, fieldUnknown, custom, history, bodyUnknown, rootUnknown, idKey }, static m => Assert.All(m.ToArray(), static b => Assert.Equal(0, b)));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference WeakBody(UnlockedVault vault, Id16 id) => new(vault.Find(id)!.Body);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference WeakState(UnlockedVault vault) => new(vault.DeviceStates[0].State);

    private static RecordBody NewRecord(IReadOnlyList<RecordField> fields, IReadOnlyList<CustomField> custom)
        => new("title", Now, Now, null, "login", null, fields, custom, null, null, []);

    private static UnlockedVault Open(byte[] file)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("unlocked vault tests"));
        return locked.UnlockWithPassphrase(locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId, TestVaults.Passphrase, CachedKdf);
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
