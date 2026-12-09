// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using Xunit;

public class DerivedObjectTests
{
    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);

    private static Id16 Id(byte first, byte last = 0)
    {
        var bytes = new byte[16];
        bytes[0] = first;
        bytes[15] = last;
        return Id16.WithUuidV4Bits(bytes);
    }

    private static TlvElement Body(IEnumerable<TlvElement> children) => TlvElement.OfContainer(0x0002, children);

    private static T RoundTrip<T>(ObjectKind kind, T body)
        where T : IObjectBody
    {
        var info = new ObjectInfo(kind, 1, Device, Stamp, [], null, null, null);
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body)));
        return Assert.IsType<T>(BodyCodec.Decode(kind, plaintext.Body));
    }

    private static void AssertCorrupt(Func<object?> act)
    {
        var ex = Assert.Throws<VaultFormatException>(act);
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    private static TlvElement ShardEntry(Id16 objectId) => TlvElement.OfContainer(
        0x0001,
        [
            TlvElement.OfId(0x0001, TlvType.ObjectRef, objectId),
            TlvElement.OfId(0x0002, TlvType.ChangeRef, Id(0x99)),
            TlvElement.OfTimestamp(0x0003, Stamp),
        ]);

    private static EpochRecipientsBody Recipients(params Id16[] slotIds) =>
        new(TestBytes.Seq(0, 32), slotIds.Select(static id => new RecipientEntry(id)).ToArray());

    private static byte[] Concat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    [Fact]
    public void Shard_EncodeSortsByRawObjectId()
    {
        var high = Id(0xF0);
        var low = Id(0x10);
        var body = new DeletedSetShardBody(
            [new DeletedEntry(high, Id(1), Stamp), new DeletedEntry(low, Id(2), Stamp)]);

        var encoded = BodyCodec.Encode(body);
        Assert.Equal(low, encoded.Children[0].Children[0].AsId());

        var decoded = RoundTrip(ObjectKind.DeletedSetShard, body);
        Assert.Equal([low, high], decoded.Entries.Select(static e => e.ObjectId).ToArray());
        Assert.Equal(Id(2), decoded.Entries[0].FinalChangeId);
        Assert.Equal(Stamp, decoded.Entries[0].DeletedAt);
    }

    [Fact]
    public void Shard_DecodeRejectsUnsortedAndDuplicateEntries()
    {
        var high = Id(0xF0);
        var low = Id(0x10);
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.DeletedSetShard, Body([ShardEntry(high), ShardEntry(low)])));
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.DeletedSetShard, Body([ShardEntry(low), ShardEntry(low)])));
    }

    [Fact]
    public void Shard_UnknownElementsSurvive()
    {
        var unknown = TlvElement.OfInt64(0x8FF0, 5);
        var decoded = Assert.IsType<DeletedSetShardBody>(
            BodyCodec.Decode(ObjectKind.DeletedSetShard, Body([ShardEntry(Id(1)), unknown])));
        var again = RoundTrip(ObjectKind.DeletedSetShard, decoded);
        Assert.Single(again.UnknownElements);
        Assert.Equal(0x8FF0, again.UnknownElements[0].Tag);
    }

    [Fact]
    public void DeviceState_RoundTrip()
    {
        var other1 = Id(0x20);
        var other2 = Id(0x80);
        var p1 = new IntroducedPair(Id(0x70), Id(0x71));
        var p2 = new IntroducedPair(Id(0x10), Id(0x11));
        var body = new DeviceStateBody(
            7,
            3,
            TestBytes.Seq(0, 32),
            42,
            Stamp,
            [new MergedEntry(other2, 9), new MergedEntry(other1, 4)],
            [p1, p2],
            true,
            "Laptop");

        var decoded = RoundTrip(ObjectKind.DeviceState, body);

        Assert.Equal(7, decoded.Counter);
        Assert.Equal(3, decoded.Epoch);
        Assert.True(decoded.HeadsDigest.Span.SequenceEqual(TestBytes.Seq(0, 32)));
        Assert.Equal(42, decoded.ObjectCount);
        Assert.Equal(Stamp, decoded.SavedAt);
        Assert.Equal([other1, other2], decoded.Merged.Select(static m => m.DeviceId).ToArray());
        Assert.Equal([4L, 9L], decoded.Merged.Select(static m => m.Counter).ToArray());
        Assert.Equal([p1, p2], decoded.Introduced.ToArray());
        Assert.True(decoded.IntroducedTruncated);
        Assert.Equal("Laptop", decoded.DeviceLabel);
    }

    [Fact]
    public void DeviceState_MinimalBody_Defaults()
    {
        var body = new DeviceStateBody(1, 1, TestBytes.Seq(0, 32), 0, Stamp, [], [], false, null);
        var decoded = RoundTrip(ObjectKind.DeviceState, body);
        Assert.Empty(decoded.Merged);
        Assert.Empty(decoded.Introduced);
        Assert.False(decoded.IntroducedTruncated);
        Assert.Null(decoded.DeviceLabel);
    }

    [Fact]
    public void DeviceState_2049Introduced_IsCorrupt()
    {
        static List<TlvElement> Pairs(int count) => Enumerable.Range(0, count)
            .Select(static i => TlvElement.OfContainer(
                0x0001,
                [
                    TlvElement.OfId(0x0001, TlvType.ObjectRef, Id((byte)i, (byte)(i >> 8))),
                    TlvElement.OfId(0x0002, TlvType.ChangeRef, Id(0x99)),
                ]))
            .ToList();

        static TlvElement Build(int count) => Body(
        [
            TlvElement.OfInt64(0x0001, 1),
            TlvElement.OfInt64(0x0002, 1),
            TlvElement.OfBytes(0x0003, TestBytes.Seq(0, 32)),
            TlvElement.OfInt64(0x0004, 0),
            TlvElement.OfTimestamp(0x0005, Stamp),
            TlvElement.OfContainer(0x0008, Pairs(count)),
        ]);

        var ok = Assert.IsType<DeviceStateBody>(BodyCodec.Decode(ObjectKind.DeviceState, Build(2048)));
        Assert.Equal(2048, ok.Introduced.Count);
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.DeviceState, Build(2049)));
    }

    [Fact]
    public void DeviceState_HeadsDigestWrongLength_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(
            ObjectKind.DeviceState,
            Body(
            [
                TlvElement.OfInt64(0x0001, 1),
                TlvElement.OfInt64(0x0002, 1),
                TlvElement.OfBytes(0x0003, TestBytes.Seq(0, 31)),
                TlvElement.OfInt64(0x0004, 0),
                TlvElement.OfTimestamp(0x0005, Stamp),
            ])));
    }

    [Fact]
    public void Recipient_CertificateAndPublicKey_IsCorrupt()
    {
        var recipient = TlvElement.OfContainer(
            0x0002,
            [
                TlvElement.OfId(0x0001, TlvType.Uuid, Id(1)),
                TlvElement.OfBytes(0x0003, new byte[] { 1 }),
                TlvElement.OfBytes(0x0004, new byte[] { 2 }),
            ]);
        AssertCorrupt(() => BodyCodec.Decode(
            ObjectKind.EpochRecipients,
            Body([TlvElement.OfBytes(0x0001, TestBytes.Seq(0, 32)), recipient])));

        var entry = new RecipientEntry(Id(1), Certificate: new byte[] { 1 }, PublicKey: new byte[] { 2 });
        Assert.Throws<ArgumentException>(
            () => BodyCodec.Encode(new EpochRecipientsBody(TestBytes.Seq(0, 32), [entry])));
    }

    [Theory]
    [InlineData("None", 1L)]
    [InlineData("Certificate", 2L)]
    [InlineData("PublicKey", 3L)]
    [InlineData("PgpPublicKey", 4L)]
    public void Recipient_ImpliedSlotType(string present, long expected)
    {
        var bytes = new byte[] { 1, 2, 3 };
        var entry = present switch
        {
            "Certificate" => new RecipientEntry(Id(1), Certificate: bytes),
            "PublicKey" => new RecipientEntry(Id(1), PublicKey: bytes),
            "PgpPublicKey" => new RecipientEntry(Id(1), PgpPublicKey: bytes),
            _ => new RecipientEntry(Id(1)),
        };
        Assert.Equal(expected, entry.ImpliedSlotType);

        var decoded = RoundTrip(ObjectKind.EpochRecipients, new EpochRecipientsBody(TestBytes.Seq(0, 32), [entry]));
        Assert.Equal(expected, decoded.Recipients[0].ImpliedSlotType);
    }

    [Fact]
    public void Recipient_AllFieldsRoundTrip()
    {
        var entry = new RecipientEntry(Id(1), "Phone", PublicKey: new byte[] { 9, 8 }, DeviceCreated: Stamp);
        var decoded = RoundTrip(ObjectKind.EpochRecipients, new EpochRecipientsBody(TestBytes.Seq(0, 32), [entry]));
        var back = decoded.Recipients[0];
        Assert.Equal("Phone", back.Label);
        Assert.True(back.PublicKey!.Value.Span.SequenceEqual(new byte[] { 9, 8 }));
        Assert.Equal(Stamp, back.DeviceCreated);
        Assert.Null(back.Certificate);
        Assert.True(decoded.CoreDigest.Span.SequenceEqual(TestBytes.Seq(0, 32)));
    }

    [Fact]
    public void Recipients_EncodeSortsByRawSlotId_DecodeRejectsAnyOtherOrder()
    {
        var high = Id(0xF0);
        var low = Id(0x10);
        var decoded = RoundTrip(ObjectKind.EpochRecipients, Recipients(high, low));
        Assert.Equal([low, high], decoded.Recipients.Select(static r => r.SlotId).ToArray());

        static TlvElement Rec(Id16 id) => TlvElement.OfContainer(0x0002, [TlvElement.OfId(0x0001, TlvType.Uuid, id)]);
        AssertCorrupt(() => BodyCodec.Decode(
            ObjectKind.EpochRecipients,
            Body([TlvElement.OfBytes(0x0001, TestBytes.Seq(0, 32)), Rec(high), Rec(low)])));
        AssertCorrupt(() => BodyCodec.Decode(
            ObjectKind.EpochRecipients,
            Body([TlvElement.OfBytes(0x0001, TestBytes.Seq(0, 32)), Rec(low), Rec(low)])));
    }

    [Fact]
    public void Recipients_CoreDigestWrongLength_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(
            ObjectKind.EpochRecipients,
            Body([TlvElement.OfBytes(0x0001, TestBytes.Seq(0, 31))])));
    }

    [Fact]
    public void ReIdHistory_RoundTrip()
    {
        var body = new ReIdKeyHistoryBody(
            [new ReIdKeyEntry(2, TestBytes.Seq(0, 32)), new ReIdKeyEntry(5, TestBytes.Seq(32, 32))]);
        var decoded = RoundTrip(ObjectKind.ReIdKeyHistory, body);
        Assert.Equal([2u, 5u], decoded.Entries.Select(static e => e.Epoch).ToArray());
        Assert.True(decoded.Entries[1].IdKey.Span.SequenceEqual(TestBytes.Seq(32, 32)));
    }

    [Fact]
    public void ReIdHistory_IdKey31Bytes_IsCorrupt()
    {
        var entry = TlvElement.OfContainer(
            0x0001,
            [TlvElement.OfInt64(0x0001, 2), TlvElement.OfBytes(0x0002, TestBytes.Seq(0, 31))]);
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.ReIdKeyHistory, Body([entry])));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(4_294_967_296L)]
    public void ReIdHistory_EpochOutOfRange_IsCorrupt(long epoch)
    {
        var entry = TlvElement.OfContainer(
            0x0001,
            [TlvElement.OfInt64(0x0001, epoch), TlvElement.OfBytes(0x0002, TestBytes.Seq(0, 32))]);
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.ReIdKeyHistory, Body([entry])));
    }

    [Fact]
    public void ReIdHistory_EncodeAscending_DecodeKeepsStoredOrder()
    {
        var body = new ReIdKeyHistoryBody(
            [new ReIdKeyEntry(9, TestBytes.Seq(0, 32)), new ReIdKeyEntry(3, TestBytes.Seq(32, 32))]);
        var encoded = BodyCodec.Encode(body);
        Assert.Equal(3, encoded.Children[0].Children[0].AsInt64());

        static TlvElement Entry(long epoch) => TlvElement.OfContainer(
            0x0001,
            [TlvElement.OfInt64(0x0001, epoch), TlvElement.OfBytes(0x0002, TestBytes.Seq(0, 32))]);
        var stored = Assert.IsType<ReIdKeyHistoryBody>(
            BodyCodec.Decode(ObjectKind.ReIdKeyHistory, Body([Entry(9), Entry(3)])));
        Assert.Equal([9u, 3u], stored.Entries.Select(static e => e.Epoch).ToArray());
    }

    [Fact]
    public void HeadsDigest_ExcludesDeviceStates_SortsRawIds()
    {
        var o1 = Id(0x10);
        var o2 = Id(0xF0);
        var c1 = Id(0x01);
        var c2 = Id(0x02);

        var digest = HeadsDigest.Compute(
        [
            (o2, c2, ObjectKind.Record),
            (Id(0x05), Id(0x06), ObjectKind.DeviceState),
            (o1, c1, ObjectKind.Folder),
        ]);

        var expected = SHA256.HashData(Concat(o1.ToArray(), c1.ToArray(), o2.ToArray(), c2.ToArray()));
        Assert.Equal(expected, digest);
    }

    [Fact]
    public void HeadsDigest_DuplicateObjectId_Throws()
    {
        Assert.Throws<ArgumentException>(() => HeadsDigest.Compute(
        [
            (Id(0x10), Id(0x01), ObjectKind.Record),
            (Id(0x10), Id(0x02), ObjectKind.Record),
        ]));
    }

    [Fact]
    public void HeadsDigest_Empty_IsHashOfNothing()
    {
        Assert.Equal(SHA256.HashData([]), HeadsDigest.Compute([]));
    }

    [Fact]
    public void DerivedIds_UseSpecLabels()
    {
        using var keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(TestBytes.Seq(1, 32)), Device, 2);
        using var idKey = keys.IdKey();

        var shardLabel = Concat("KLDEL4"u8.ToArray(), [0x7F]);
        Assert.Equal(KeyDerivation.DerivedId(idKey.Span, shardLabel), DerivedIds.DeletedShard(keys, 0x7F));

        var deviceLabel = Concat("KLDEV4"u8.ToArray(), Id(3).ToArray());
        Assert.Equal(KeyDerivation.DerivedId(idKey.Span, deviceLabel), DerivedIds.DeviceState(keys, Id(3)));

        Assert.Equal(KeyDerivation.DerivedId(idKey.Span, "KLRCP4"u8), DerivedIds.EpochRecipients(keys));
        Assert.Equal(KeyDerivation.DerivedId(idKey.Span, "KLRIH4"u8), DerivedIds.ReIdKeyHistory(keys));
        Assert.NotEqual(DerivedIds.DeletedShard(keys, 0), DerivedIds.DeletedShard(keys, 1));
    }
}
