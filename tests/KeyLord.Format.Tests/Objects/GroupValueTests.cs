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

public class GroupValueTests
{
    private const ushort GroupTag = 0x0015;

    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);
    private static readonly string[] SortedIds = ["a_b", "ab", "comment", "private_key", "public_key"];
    private static readonly string[] HistoryIds = ["a", "b"];
    private static readonly string[] KeptFieldIds = ["mixed", "tail"];
    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    public static TheoryData<string, MalformedGroupReason> MalformedGroups => new()
    {
        { "no_parts", MalformedGroupReason.NoParts },
        { "17_parts", MalformedGroupReason.TooManyParts },
        { "262145_bytes", MalformedGroupReason.TooLarge },
        { "duplicate", MalformedGroupReason.DuplicatePartId },
        { "out_of_order", MalformedGroupReason.PartsOutOfOrder },
        { "bad_part_id", MalformedGroupReason.InvalidPartId },
        { "two_values", MalformedGroupReason.PartValueCount },
        { "no_value", MalformedGroupReason.PartValueCount },
        { "nested", MalformedGroupReason.NestedGroup },
        { "text_65537_bytes", MalformedGroupReason.PartValueTooLarge },
    };

    [Fact]
    public void Group_RoundTrip_PartsSortedByRawPartId()
    {
        var group = new GroupValue(
        [
            new GroupPart("public_key", new TextValue("ssh-ed25519 AAAA")),
            new GroupPart("ab", new IntegerValue(3)),
            new GroupPart("comment", new TextValue("laptop")),
            new GroupPart("a_b", new FlagValue(true)),
            new GroupPart("private_key", new BinaryValue(new byte[] { 1, 2, 3 })),
        ]);
        var record = NewRecord([new RecordField("key", group)]);

        var back = RoundTrip(record);

        var decoded = Assert.IsType<GroupValue>(back.Fields[0].Value);
        Assert.Equal(StorageKind.Group, decoded.Kind);
        Assert.Equal(SortedIds, decoded.Parts.Select(static p => p.PartId).ToArray());
        Assert.Equal(new FlagValue(true), decoded.Parts[0].Value);
        Assert.Equal(new IntegerValue(3), decoded.Parts[1].Value);
        Assert.Equal(new TextValue("laptop"), decoded.Parts[2].Value);
        Assert.Equal(new byte[] { 1, 2, 3 }, Assert.IsType<BinaryValue>(decoded.Parts[3].Value).Bytes.ToArray());
        Assert.Equal(new TextValue("ssh-ed25519 AAAA"), decoded.Parts[4].Value);
    }

    [Fact]
    public void Group_UnknownElementsOfGroupAndPart_RoundTrip()
    {
        var partUnknown = TlvElement.OfBytes(0x8F01, new byte[] { 7 });
        var groupUnknown = TlvElement.OfInt64(0x8F02, 9);
        var group = new GroupValue([new GroupPart("a", new TextValue("x")) { UnknownElements = [partUnknown] }])
        {
            UnknownElements = [groupUnknown],
        };

        var back = RoundTrip(NewRecord([new RecordField("key", group)]));

        var decoded = Assert.IsType<GroupValue>(back.Fields[0].Value);
        Assert.Equal(0x8F01, decoded.Parts[0].UnknownElements.Single().Tag);
        Assert.Equal(0x8F02, decoded.UnknownElements.Single().Tag);
    }

    [Theory]
    [MemberData(nameof(MalformedGroups))]
    public void Group_Malformed_FieldUnknown_RecordValid(string name, MalformedGroupReason reason)
    {
        var groupElement = MalformedGroup(name);
        var record = DecodeRecord([TextField("before", "b"), Field("key", groupElement), TextField("after", "a")]);

        Assert.Equal("Title", record.Title);
        Assert.Equal(3, record.Fields.Count);
        Assert.Equal(new TextValue("b"), record.Fields[0].Value);
        Assert.Equal(new TextValue("a"), record.Fields[2].Value);
        var malformed = Assert.IsType<MalformedGroupValue>(record.Fields[1].Value);
        Assert.Equal(reason, malformed.Reason);
        Assert.Equal(StorageKind.Group, malformed.Kind);
        Assert.Equal(TlvEncoder.Encode([groupElement]), malformed.EncodedElement.ToArray());
        Assert.Empty(record.Fields[1].UnknownElements);
    }

    [Fact]
    public void CustomField_WithGroup_MalformedInCustomField()
    {
        var groupElement = Group(Part("a", Str(0x0010, "x")));
        var custom = TlvElement.OfContainer(0x0023, [TlvElement.OfBool(0x0002, true), groupElement]);

        var record = DecodeRecord([custom]);

        var field = Assert.Single(record.CustomFields);
        Assert.True(field.Secret);
        var malformed = Assert.IsType<MalformedGroupValue>(field.Value);
        Assert.Equal(MalformedGroupReason.InCustomField, malformed.Reason);
        Assert.Equal(TlvEncoder.Encode([groupElement]), malformed.EncodedElement.ToArray());
        var back = RoundTrip(record);
        Assert.Equal(TlvEncoder.Encode([groupElement]), Assert.IsType<MalformedGroupValue>(back.CustomFields[0].Value).EncodedElement.ToArray());
    }

    [Fact]
    public void CustomField_EncodeWellFormedGroup_Throws()
    {
        var record = NewRecord([], [new CustomField("c", false, new GroupValue([new GroupPart("a", new TextValue("x"))]))]);

        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(record));
    }

    [Fact]
    public void Group_InHistoryItem_RoundTrips()
    {
        var group = new GroupValue([new GroupPart("a", new TextValue("old")), new GroupPart("b", new BinaryValue(new byte[] { 5 }))]);
        var record = NewRecord([new RecordField("key", new TextValue("now"))]) with
        {
            History = [new HistoryItem(Stamp, [new RecordField("key", group)])],
        };

        var back = RoundTrip(record);

        var decoded = Assert.IsType<GroupValue>(back.History[0].Fields[0].Value);
        Assert.Equal(HistoryIds, decoded.Parts.Select(static p => p.PartId).ToArray());
        Assert.Equal(new TextValue("old"), decoded.Parts[0].Value);
    }

    [Fact]
    public void Group_MalformedInHistoryItem_FieldUnknown()
    {
        var history = TlvElement.OfContainer(
            0x0028,
            [TlvElement.OfContainer(0x0001, [TlvElement.OfContainer(0x0002, [Str(0x0001, "key"), MalformedGroup("duplicate")])])]);

        var record = DecodeRecord([history]);

        Assert.Equal(MalformedGroupReason.DuplicatePartId, Assert.IsType<MalformedGroupValue>(record.History[0].Fields[0].Value).Reason);
    }

    [Fact]
    public void Field_TextAndGroup_RecordQuarantined()
    {
        var field = TlvElement.OfContainer(0x0022, [Str(0x0001, "key"), Str(0x0010, "x"), Group(Part("a", Str(0x0010, "y")))]);

        var ex = Assert.Throws<VaultFormatException>(() => BodyCodec.Decode(ObjectKind.Record, Body([field])));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Group_MalformedBytes_NotCountedAsUnknownData()
    {
        var big = new byte[65_536];
        var group = Group(Part("a", TlvElement.OfBytes(0x0014, big)), Part("a", TlvElement.OfBytes(0x0014, big)));
        var body = Body(Common().Append(Field("key", group)));
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);

        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, body));

        Assert.True(group.EncodedLength > FormatLimits.MaxUnknownBytesPerObject);
        Assert.Equal(0, plaintext.UnknownBytes);
        Assert.IsType<MalformedGroupValue>(((RecordBody)BodyCodec.Decode(ObjectKind.Record, plaintext.Body)).Fields[0].Value);
    }

    [Theory]
    [InlineData("nested")]
    [InlineData("duplicate")]
    [InlineData("bad_part_id")]
    [InlineData("17_parts")]
    public void Group_Encode_InvalidGroup_Throws(string kind)
    {
        var parts = kind switch
        {
            "nested" => new[] { new GroupPart("a", new GroupValue([new GroupPart("b", new TextValue("x"))])) },
            "duplicate" => new[] { new GroupPart("a", new TextValue("x")), new GroupPart("a", new TextValue("y")) },
            "bad_part_id" => new[] { new GroupPart("Bad", new TextValue("x")) },
            _ => Enumerable.Range(0, 17).Select(static i => new GroupPart("p" + i.ToString("D2", System.Globalization.CultureInfo.InvariantCulture), new TextValue("x"))).ToArray(),
        };

        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord([new RecordField("key", new GroupValue(parts))])));
    }

    [Fact]
    public void Group_Encode_TooLarge_Throws()
    {
        var parts = Enumerable.Range(0, 5).Select(static i => new GroupPart("p" + i, new BinaryValue(new byte[65_536]))).ToArray();

        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord([new RecordField("key", new GroupValue(parts))])));
    }

    [Fact]
    public void Group_Encode_PartValueOverFieldLimit_Throws()
    {
        var parts = new[] { new GroupPart("a", new TextValue(new string('x', 65_537))) };

        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(NewRecord([new RecordField("key", new GroupValue(parts))])));
    }

    [Fact]
    public void Group_EmptyParts_Omitted_EmptyGroupFieldOmitted()
    {
        var mixed = new GroupValue([new GroupPart("a", new TextValue(string.Empty)), new GroupPart("b", new BinaryValue(Array.Empty<byte>())), new GroupPart("c", new TextValue("kept"))]);
        var empty = new GroupValue([new GroupPart("a", new TextValue(string.Empty)), new GroupPart("b", new BinaryValue(Array.Empty<byte>()))]);
        var record = NewRecord([new RecordField("mixed", mixed), new RecordField("empty", empty), new RecordField("tail", new TextValue("t"))]);

        var back = RoundTrip(record);

        Assert.Equal(KeptFieldIds, back.Fields.Select(static f => f.FieldId).ToArray());
        var decoded = Assert.IsType<GroupValue>(back.Fields[0].Value);
        Assert.Equal("c", Assert.Single(decoded.Parts).PartId);
    }

    [Fact]
    public void Group_MalformedOutOfOrder_ReEncodedByteIdentical_NotSorted()
    {
        var group = MalformedGroup("out_of_order");
        var body = Body(Common().Append(Field("key", group)));
        var record = Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, body));

        var encoded = BodyCodec.Encode(record);

        Assert.Equal(TlvEncoder.Encode([body]), TlvEncoder.Encode([encoded]));
        var field = encoded.Children.Single(static c => c.Tag == 0x0022);
        Assert.Equal(TlvEncoder.Encode([group]), TlvEncoder.Encode(field.Children.Where(static c => c.Tag == GroupTag)));
    }

    [Fact]
    public void Save_EditTitleOfRecordWithMalformedGroup_GroupBytesPreserved()
    {
        using var tv = TestVaults.Build();
        var group = MalformedGroup("duplicate");
        var body = Body(Common().Append(Field("key", group)));
        var recordId = tv.Add(tv.Info(ObjectKind.Record, lamport: 3), new UnknownBody(ObjectKind.Record, body));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        var stored = Assert.IsType<RecordBody>(vault.Find(recordId)!.Body);
        Assert.IsType<MalformedGroupValue>(stored.Fields[0].Value);

        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Title = "renamed" });
        using var stream = new MemoryStream();
        vault.Save(changes, TestVaults.Writer(), stream);
        using var reopened = Open(stream.ToArray());

        var edited = Assert.IsType<RecordBody>(reopened.Find(recordId)!.Body);
        Assert.Equal("renamed", edited.Title);
        var malformed = Assert.IsType<MalformedGroupValue>(edited.Fields[0].Value);
        Assert.Equal(MalformedGroupReason.DuplicatePartId, malformed.Reason);
        Assert.Equal(TlvEncoder.Encode([group]), malformed.EncodedElement.ToArray());
        Assert.Empty(reopened.Quarantined);
    }

    [Fact]
    public void Dispose_WipesGroupBinaryPartsAndMalformedBytes()
    {
        using var tv = TestVaults.Build();
        var record = NewRecord(
            [
                new RecordField("key", new GroupValue([new GroupPart("a", new BinaryValue(new byte[] { 1, 2, 3 })) { UnknownElements = [TlvElement.OfBytes(0x8301, new byte[] { 4, 5 })] }])),
            ]) with
        {
            History = [new HistoryItem(Stamp, [new RecordField("key", new GroupValue([new GroupPart("a", new BinaryValue(new byte[] { 6, 7 }))]))])],
        };
        var first = tv.Add(tv.Info(ObjectKind.Record), record);
        var second = tv.Add(
            tv.Info(ObjectKind.Record),
            new UnknownBody(ObjectKind.Record, Body(Common().Append(Field("key", MalformedGroup("duplicate"))))));
        tv.RefreshDeviceState();
        var vault = Open(tv.ToBytes());

        var body = Assert.IsType<RecordBody>(vault.Find(first)!.Body);
        var group = Assert.IsType<GroupValue>(body.Fields[0].Value);
        var part = Assert.IsType<BinaryValue>(group.Parts[0].Value).Bytes;
        var partUnknown = group.Parts[0].UnknownElements[0].Value;
        var history = Assert.IsType<BinaryValue>(Assert.IsType<GroupValue>(body.History[0].Fields[0].Value).Parts[0].Value).Bytes;
        var malformed = Assert.IsType<MalformedGroupValue>(Assert.IsType<RecordBody>(vault.Find(second)!.Body).Fields[0].Value).EncodedElement;
        Assert.Equal(new byte[] { 1, 2, 3 }, part.ToArray());
        Assert.Contains(malformed.ToArray(), static b => b != 0);

        vault.Dispose();

        Assert.All(new[] { part, partUnknown, history, malformed }, static m => Assert.All(m.ToArray(), static b => Assert.Equal(0, b)));
    }

    [Theory]
    [MemberData(nameof(FaultClasses))]
    public void Group_FaultInside_FieldUnknown_RecordValid(string name, MalformedGroupReason reason)
    {
        var (children, groupBytes) = FaultRecord(name);
        var plaintext = EncodePlaintext(children);

        var decoded = ObjectPlaintextCodec.Decode(plaintext);
        var record = Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, decoded.Body));

        Assert.Equal(0, decoded.UnknownBytes);
        Assert.Equal("Title", record.Title);
        var malformed = Assert.IsType<MalformedGroupValue>(name == "custom_field_group" ? record.CustomFields[0].Value : record.Fields[1].Value);
        Assert.Equal(reason, malformed.Reason);
        Assert.Equal(groupBytes, malformed.EncodedElement.ToArray());
        if (name != "custom_field_group")
        {
            Assert.Equal(new TextValue("b"), record.Fields[0].Value);
            Assert.Equal(new TextValue("a"), record.Fields[2].Value);
        }
    }

    [Theory]
    [MemberData(nameof(FaultClasses))]
    public void Save_RecordWithFaultInsideGroup_BytesReEmittedIdentical(string name, MalformedGroupReason reason)
    {
        var (children, groupBytes) = FaultRecord(name);
        using var tv = TestVaults.Build();
        var recordId = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(recordId, EncodePlaintext(children)));
        tv.RefreshDeviceState();
        using var vault = Open(tv.ToBytes());
        Assert.Empty(vault.Quarantined);
        var stored = Assert.IsType<RecordBody>(vault.Find(recordId)!.Body);

        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Title = "renamed" });
        using var stream = new MemoryStream();
        vault.Save(changes, TestVaults.Writer(), stream);
        using var reopened = Open(stream.ToArray());

        Assert.Empty(reopened.Quarantined);
        var edited = Assert.IsType<RecordBody>(reopened.Find(recordId)!.Body);
        Assert.Equal("renamed", edited.Title);
        var malformed = Assert.IsType<MalformedGroupValue>(name == "custom_field_group" ? edited.CustomFields[0].Value : edited.Fields[1].Value);
        Assert.Equal(reason, malformed.Reason);
        Assert.Equal(groupBytes, malformed.EncodedElement.ToArray());
    }

    [Fact]
    public void Group_HeaderNotAContainer_IsCorrupt()
    {
        var field = TlvElement.OfContainer(0x0022, [Str(0x0001, "key"), Str(GroupTag, "text")]);

        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(EncodePlaintext(Common().Append(field).ToList())));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Theory]
    [InlineData("not_a_container")]
    [InlineData("length_exceeds_container")]
    public void Open_GroupHeaderFault_RecordQuarantined_ContentFaultStaysReadable(string headerFault)
    {
        TlvElement group;
        if (headerFault == "not_a_container")
        {
            group = Str(GroupTag, "text");
        }
        else
        {
            var content = Raw(0x0001, TlvType.Container, Raw(0x0001, TlvType.String, "a"u8.ToArray()));
            var lying = Raw(GroupTag, TlvType.Container, content);
            lying[3] = 0xFF;
            group = TlvElement.Decoded(GroupTag, TlvType.Container, content, [], lying);
        }

        var field = TlvElement.OfContainer(0x0022, [Str(0x0001, "key"), group]);
        using var tv = TestVaults.Build();
        var recordId = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(recordId, EncodePlaintext(Common().Append(field).ToList())));

        // A fault inside a group's content makes only that field unknown; the record stays readable.
        var (contentFaultChildren, _) = FaultRecord("critical_tag");
        var goodId = tv.NewObjectId();
        tv.Put(tv.SealPlaintext(goodId, EncodePlaintext(contentFaultChildren)));
        tv.RefreshDeviceState();

        using var vault = Open(tv.ToBytes());

        var quarantined = Assert.Single(vault.Quarantined);
        Assert.Equal(recordId, quarantined.ObjectId);
        Assert.Equal(QuarantineReason.MalformedPlaintext, quarantined.Reason);
        Assert.Null(vault.Find(recordId));
        Assert.IsType<RecordBody>(vault.Find(goodId)!.Body);
    }

    [Fact]
    public void Group_HeaderLengthExceedsItsContainer_IsCorrupt()
    {
        var content = Raw(0x0001, TlvType.Container, Raw(0x0001, TlvType.String, "a"u8.ToArray()));
        var lying = Raw(GroupTag, TlvType.Container, content);
        lying[3] = 0xFF;
        var element = TlvElement.Decoded(GroupTag, TlvType.Container, content, [], lying);
        var field = TlvElement.OfContainer(0x0022, [Str(0x0001, "key"), element]);

        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(EncodePlaintext(Common().Append(field).ToList())));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Group_WellFormed_UnknownElementsCountTowardUnknownData()
    {
        var partUnknown = TlvElement.OfBytes(0x8F01, new byte[40_000]);
        var groupUnknown = TlvElement.OfBytes(0x8F02, new byte[30_000]);
        var group = new GroupValue([new GroupPart("a", new TextValue("x")) { UnknownElements = [partUnknown] }]) { UnknownElements = [groupUnknown] };
        var record = NewRecord([new RecordField("key", group)]) with
        {
            History = [new HistoryItem(Stamp, [new RecordField("key", group)])],
        };
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);

        var decoded = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(record)));

        Assert.Equal(2L * (partUnknown.EncodedLength + groupUnknown.EncodedLength), decoded.UnknownBytes);
        Assert.True(decoded.UnknownBytes > FormatLimits.MaxUnknownBytesPerObject);
        Assert.False(decoded.IsEditable);
    }

    [Fact]
    public void Group_Malformed_UnknownElementsDoNotCount_WellFormedFewAreEditable()
    {
        var big = TlvElement.OfBytes(0x8F01, new byte[70_000]);
        var malformed = Group(
            Part("a", Str(0x0010, "x"), big),
            Part("a", Str(0x0010, "y")));
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);

        var decoded = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, Body(Common().Append(Field("key", malformed)))));

        Assert.Equal(0, decoded.UnknownBytes);
        Assert.True(decoded.IsEditable);
        var small = new GroupValue([new GroupPart("a", new TextValue("x")) { UnknownElements = [TlvElement.OfBytes(0x8F01, new byte[10])] }]);
        var ok = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(NewRecord([new RecordField("key", small)]))));
        Assert.Equal(17, ok.UnknownBytes);
        Assert.True(ok.IsEditable);
    }

    [Fact]
    public void Group_CountingUnknownBytes_DoesNotCopyPartValues()
    {
        var group = new GroupValue(
        [
            new GroupPart("a", new BinaryValue(new byte[60_000])),
            new GroupPart("b", new BinaryValue(new byte[60_000])),
        ]);
        var record = NewRecord([new RecordField("key", group)]);
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(record)));
        var children = plaintext.Body.Children;
        Assert.Equal(0, BodyCodec.GroupUnknownBytes(ObjectKind.Record, children));

        var before = GC.GetAllocatedBytesForCurrentThread();
        var counted = BodyCodec.GroupUnknownBytes(ObjectKind.Record, children);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(0, counted);
        Assert.True(allocated < 20_000, "Counting allocated " + allocated + " bytes.");
    }

    public static TheoryData<string, MalformedGroupReason> FaultClasses => new()
    {
        { "critical_tag", MalformedGroupReason.InvalidContent },
        { "wrong_type", MalformedGroupReason.InvalidContent },
        { "invalid_utf8", MalformedGroupReason.InvalidContent },
        { "bad_bool", MalformedGroupReason.InvalidContent },
        { "wrong_fixed_length", MalformedGroupReason.InvalidContent },
        { "stray_value_tag", MalformedGroupReason.InvalidContent },
        { "truncated_content", MalformedGroupReason.InvalidContent },
        { "bad_unknown_content", MalformedGroupReason.InvalidContent },
        { "custom_field_group", MalformedGroupReason.InCustomField },
    };

    private static byte[] Raw(ushort tag, TlvType type, byte[] value)
    {
        var bytes = new byte[TlvHeader.Size + value.Length];
        bytes[0] = (byte)(tag & 0xFF);
        bytes[1] = (byte)(tag >> 8);
        bytes[2] = (byte)type;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(3), (uint)value.Length);
        value.CopyTo(bytes, TlvHeader.Size);
        return bytes;
    }

    private static byte[] Cat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    private static byte[] RawPart(params byte[][] elements) => Raw(0x0001, TlvType.Container, Cat(elements));

    private static byte[] RawId(string id) => Raw(0x0001, TlvType.String, System.Text.Encoding.ASCII.GetBytes(id));

    /// <summary>Builds record children holding a group with the given fault, and the exact bytes of that group.</summary>
    private static (List<TlvElement> Children, byte[] GroupBytes) FaultRecord(string name)
    {
        var content = name switch
        {
            "critical_tag" => RawPart(RawId("a"), Raw(0x0010, TlvType.String, "x"u8.ToArray()), Raw(0x0099, TlvType.Bytes, [1])),
            "wrong_type" => RawPart(Raw(0x0001, TlvType.Bytes, "a"u8.ToArray()), Raw(0x0010, TlvType.String, "x"u8.ToArray())),
            "invalid_utf8" or "custom_field_group" => RawPart(RawId("a"), Raw(0x0010, TlvType.String, [0xFF, 0xFE])),
            "bad_bool" => RawPart(RawId("a"), Raw(0x0012, TlvType.Bool, [2])),
            "wrong_fixed_length" => RawPart(RawId("a"), Raw(0x0011, TlvType.Int64, new byte[7])),
            "stray_value_tag" => Cat(RawPart(RawId("a"), Raw(0x0010, TlvType.String, "x"u8.ToArray())), Raw(0x0010, TlvType.String, "x"u8.ToArray())),
            "truncated_content" => Cat(RawPart(RawId("a"), Raw(0x0010, TlvType.String, "x"u8.ToArray())), [0x01, 0x00, 0x03]),
            _ => RawPart(RawId("a"), Raw(0x0010, TlvType.String, "x"u8.ToArray()), Raw(0x8F01, TlvType.String, [0xC3, 0x28])),
        };
        var groupBytes = Raw(GroupTag, TlvType.Container, content);
        var group = TlvElement.Decoded(GroupTag, TlvType.Container, content, [], groupBytes);
        var children = Common();
        if (name == "custom_field_group")
        {
            children.Add(TlvElement.OfContainer(0x0023, [TlvElement.OfBool(0x0002, false), group]));
        }
        else
        {
            children.Add(TextField("before", "b"));
            children.Add(Field("key", group));
            children.Add(TextField("after", "a"));
        }

        return (children, groupBytes);
    }

    private static byte[] EncodePlaintext(List<TlvElement> bodyChildren)
    {
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);
        return ObjectPlaintextCodec.Encode(info, Body(bodyChildren));
    }

    private static TlvElement Str(ushort tag, string value) => TlvElement.OfString(tag, value);

    private static TlvElement Part(string id, params TlvElement[] values) => TlvElement.OfContainer(0x0001, values.Prepend(Str(0x0001, id)));

    private static TlvElement Group(params TlvElement[] parts) => TlvElement.OfContainer(GroupTag, parts);

    private static TlvElement Field(string id, TlvElement value) => TlvElement.OfContainer(0x0022, [Str(0x0001, id), value]);

    private static TlvElement TextField(string id, string text) => Field(id, Str(0x0010, text));

    private static TlvElement Body(IEnumerable<TlvElement> children) => TlvElement.OfContainer(0x0002, children);

    private static List<TlvElement> Common() =>
    [
        Str(0x0003, "Title"),
        TlvElement.OfTimestamp(0x0004, Stamp),
        TlvElement.OfTimestamp(0x0005, Stamp),
        Str(0x0020, "login"),
    ];

    private static RecordBody DecodeRecord(IEnumerable<TlvElement> children) =>
        Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, Body(Common().Concat(children))));

    private static RecordBody NewRecord(IReadOnlyList<RecordField> fields, IReadOnlyList<CustomField>? custom = null) =>
        new("Title", Stamp, Stamp, null, "login", null, fields, custom ?? [], null, null, []);

    private static RecordBody RoundTrip(RecordBody body)
    {
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body)));
        return Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, plaintext.Body));
    }

    private static TlvElement MalformedGroup(string name)
    {
        switch (name)
        {
            case "no_parts":
                return Group();
            case "17_parts":
                return Group(Enumerable.Range(0, 17).Select(static i => Part("p" + i.ToString("D2", System.Globalization.CultureInfo.InvariantCulture), Str(0x0010, "x"))).ToArray());
            case "262145_bytes":
                return Group(
                    Part("a", TlvElement.OfBytes(0x0014, new byte[65_536])),
                    Part("b", TlvElement.OfBytes(0x0014, new byte[65_536])),
                    Part("c", TlvElement.OfBytes(0x0014, new byte[65_536])),
                    Part("d", TlvElement.OfBytes(0x0014, new byte[65_449])));
            case "duplicate":
                return Group(Part("a", Str(0x0010, "x")), Part("a", Str(0x0010, "y")));
            case "out_of_order":
                return Group(Part("b", Str(0x0010, "x")), Part("a", Str(0x0010, "y")));
            case "bad_part_id":
                return Group(Part("Bad", Str(0x0010, "x")));
            case "two_values":
                return Group(Part("a", Str(0x0010, "x"), TlvElement.OfInt64(0x0011, 1)));
            case "no_value":
                return Group(Part("a"));
            case "nested":
                return Group(Part("a", Group(Part("b", Str(0x0010, "x")))));
            case "text_65537_bytes":
                return Group(Part("a", Str(0x0010, new string('x', 65_537))));
            default:
                throw new ArgumentOutOfRangeException(nameof(name));
        }
    }

    private static UnlockedVault Open(byte[] file)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("group value tests"));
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
