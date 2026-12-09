// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Collections.Concurrent;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class KeyChangesTests
{
    private const ushort KeyChangesTag = 0x0029;
    private const ushort KeyChangeTag = 0x0001;

    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);

    [Fact]
    public void KeyChanges_RoundTrip_OrderKeptNotSortedByChangedAt()
    {
        var later = new VaultTimestamp(1_800_000_000_000L);
        var record = NewRecord() with
        {
            KeyChanges =
            [
                new KeyChange(later, "ssh_key", "private_key", Fp(1), Fp(2)),
                new KeyChange(Stamp, "ssh_key", "public_key", null, Fp(3)),
                new KeyChange(later, "tls", "cert", Fp(4), null),
            ],
        };

        var back = RoundTrip(record);

        Assert.Equal(3, back.KeyChanges.Count);
        Assert.Equal(later, back.KeyChanges[0].ChangedAt);
        Assert.Equal("ssh_key", back.KeyChanges[0].FieldId);
        Assert.Equal("private_key", back.KeyChanges[0].PartId);
        Assert.Equal(Fp(1), back.KeyChanges[0].OldFingerprint!.Value.ToArray());
        Assert.Equal(Fp(2), back.KeyChanges[0].NewFingerprint!.Value.ToArray());
        Assert.Equal(Stamp, back.KeyChanges[1].ChangedAt);
        Assert.Equal("public_key", back.KeyChanges[1].PartId);
        Assert.Equal("cert", back.KeyChanges[2].PartId);
    }

    [Fact]
    public void KeyChanges_AbsentByDefault_NothingWritten()
    {
        var encoded = BodyCodec.Encode(NewRecord());

        Assert.DoesNotContain(encoded.Children, static c => c.Tag == KeyChangesTag);
        Assert.Empty(RoundTrip(NewRecord()).KeyChanges);
    }

    [Theory]
    [InlineData("missing_field_id")]
    [InlineData("missing_part_id")]
    [InlineData("missing_changed_at")]
    [InlineData("fingerprint_31_bytes")]
    [InlineData("bad_field_id")]
    [InlineData("bad_part_id")]
    [InlineData("no_fingerprint")]
    [InlineData("65_entries")]
    public void KeyChanges_Malformed_RecordQuarantined(string kind)
    {
        var container = TlvElement.OfContainer(KeyChangesTag, kind == "65_entries" ? Enumerable.Range(0, 65).Select(static _ => Entry()).ToArray() : [Malformed(kind)]);

        var ex = Assert.Throws<VaultFormatException>(() => BodyCodec.Decode(ObjectKind.Record, Body(container)));
        Assert.Equal(FormatError.Corrupt, ex.Category);

        using var tv = TestVaults.Build();
        var id = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(id, ObjectPlaintextCodec.Encode(new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null), Body(container))));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Single(vault.Quarantined);
    }

    [Fact]
    public void KeyChanges_64Entries_Valid()
    {
        var record = NewRecord() with { KeyChanges = Enumerable.Range(0, 64).Select(static i => new KeyChange(Stamp, "k", "p" + i, null, Fp(1))).ToArray() };

        Assert.Equal(64, RoundTrip(record).KeyChanges.Count);
    }

    [Fact]
    public void KeyChanges_Encode_InvalidEntries_Throw()
    {
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord() with { KeyChanges = [new KeyChange(Stamp, "Bad", "p", null, Fp(1))] }));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord() with { KeyChanges = [new KeyChange(Stamp, "k", "1p", null, Fp(1))] }));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord() with { KeyChanges = [new KeyChange(Stamp, "k", "p", null, null)] }));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord() with { KeyChanges = [new KeyChange(Stamp, "k", "p", new byte[31], null)] }));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord() with { KeyChanges = [new KeyChange(Stamp, "k", "p", null, new byte[33])] }));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord() with { KeyChanges = Enumerable.Range(0, 65).Select(static _ => new KeyChange(Stamp, "k", "p", null, Fp(1))).ToArray() }));
    }

    [Fact]
    public void KeyChanges_OnlyOldOrOnlyNewFingerprint_Valid()
    {
        var record = NewRecord() with
        {
            KeyChanges = [new KeyChange(Stamp, "k", "p", Fp(1), null), new KeyChange(Stamp, "k", "q", null, Fp(2))],
        };

        var back = RoundTrip(record);

        Assert.Null(back.KeyChanges[0].NewFingerprint);
        Assert.NotNull(back.KeyChanges[0].OldFingerprint);
        Assert.Null(back.KeyChanges[1].OldFingerprint);
        Assert.NotNull(back.KeyChanges[1].NewFingerprint);
    }

    [Fact]
    public void KeyChanges_UnknownIgnorableElements_Preserved()
    {
        var entryUnknown = TlvElement.OfBytes(0x8301, new byte[] { 1, 2, 3 });
        var listUnknown = TlvElement.OfBytes(0x8302, new byte[] { 4, 5 });
        var record = NewRecord() with
        {
            KeyChanges = [new KeyChange(Stamp, "k", "p", null, Fp(1)) { UnknownElements = [entryUnknown] }],
            KeyChangesUnknownElements = [listUnknown],
        };

        var back = RoundTrip(record);

        Assert.Equal(TlvEncoder.Encode([entryUnknown]), TlvEncoder.Encode(back.KeyChanges[0].UnknownElements));
        Assert.Equal(TlvEncoder.Encode([listUnknown]), TlvEncoder.Encode(back.KeyChangesUnknownElements));
    }

    [Fact]
    public void KeyChanges_UnknownCriticalElementInEntry_RecordQuarantined()
    {
        var entry = TlvElement.OfContainer(KeyChangeTag, ValidEntryChildren().Append(TlvElement.OfBytes(0x0301, new byte[] { 1 })));

        Assert.Throws<VaultFormatException>(() => BodyCodec.Decode(ObjectKind.Record, Body(TlvElement.OfContainer(KeyChangesTag, [entry]))));
    }

    [Fact]
    public void Record_WithKeyChanges_OpensAtFormatMinor0()
    {
        using var tv = TestVaults.Build();
        var record = NewRecord() with { KeyChanges = [new KeyChange(Stamp, "k", "p", Fp(1), Fp(2))] };
        var id = tv.Add(tv.Info(ObjectKind.Record), record);
        tv.RefreshDeviceState();

        using var vault = Open(tv.ToBytes());

        Assert.Equal(0, vault.Header.FormatMinor);
        Assert.Empty(vault.Quarantined);
        var stored = Assert.IsType<RecordBody>(vault.Find(id)!.Body);
        Assert.Single(stored.KeyChanges);
    }

    private static byte[] Fp(byte seed) => Enumerable.Repeat(seed, 32).ToArray();

    private static TlvElement Str(ushort tag, string value) => TlvElement.OfString(tag, value);

    private static TlvElement Body(TlvElement keyChanges) =>
        TlvElement.OfContainer(
            0x0002,
            [Str(0x0003, "Title"), TlvElement.OfTimestamp(0x0004, Stamp), TlvElement.OfTimestamp(0x0005, Stamp), Str(0x0020, "login"), keyChanges]);

    private static List<TlvElement> ValidEntryChildren() =>
    [
        TlvElement.OfTimestamp(0x0001, Stamp),
        Str(0x0002, "key"),
        Str(0x0005, "part"),
        TlvElement.OfBytes(0x0004, Fp(9)),
    ];

    private static TlvElement Entry() => TlvElement.OfContainer(KeyChangeTag, ValidEntryChildren());

    private static TlvElement Malformed(string kind)
    {
        var children = ValidEntryChildren();
        switch (kind)
        {
            case "missing_field_id":
                children.RemoveAt(1);
                break;
            case "missing_part_id":
                children.RemoveAt(2);
                break;
            case "missing_changed_at":
                children.RemoveAt(0);
                break;
            case "fingerprint_31_bytes":
                children[3] = TlvElement.OfBytes(0x0004, new byte[31]);
                break;
            case "bad_field_id":
                children[1] = Str(0x0002, "Bad-Id");
                break;
            case "bad_part_id":
                children[2] = Str(0x0005, "9part");
                break;
            case "no_fingerprint":
                children.RemoveAt(3);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }

        return TlvElement.OfContainer(KeyChangeTag, children);
    }

    private static RecordBody NewRecord() =>
        new("Title", Stamp, Stamp, null, "login", null, [new RecordField("key", new TextValue("a"))], [], null, null, []);

    private static RecordBody RoundTrip(RecordBody body)
    {
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body)));
        return Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, plaintext.Body));
    }

    private static UnlockedVault Open(byte[] file)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("key changes tests"));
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
