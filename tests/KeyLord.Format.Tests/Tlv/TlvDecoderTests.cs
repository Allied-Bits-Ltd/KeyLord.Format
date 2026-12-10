// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Tlv;

using System.Buffers.Binary;
using KeyLord.Format.Tlv;
using Xunit;

public class TlvDecoderTests
{
    private static byte[] Element(ushort tag, TlvType type, byte[] value)
    {
        var bytes = new byte[TlvHeader.Size + value.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, tag);
        bytes[2] = (byte)type;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(3), (uint)value.Length);
        value.CopyTo(bytes, TlvHeader.Size);
        return bytes;
    }

    private static byte[] Int(ushort tag, long value)
    {
        var body = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(body, value);
        return Element(tag, TlvType.Int64, body);
    }

    private static byte[] Bool(ushort tag, bool value) => Element(tag, TlvType.Bool, new[] { value ? (byte)1 : (byte)0 });

    private static byte[] Bytes(ushort tag, int length) => Element(tag, TlvType.Bytes, new byte[length]);

    private static byte[] Container(ushort tag, params byte[][] children) => Element(tag, TlvType.Container, Concat(children));

    private static byte[] Concat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    private static byte[] Nested(int levels, byte[] innermost)
    {
        var current = innermost;
        for (var i = 0; i < levels; i++)
        {
            current = Container(0x8100, current);
        }

        return current;
    }

    private static void AssertCategory(FormatError expected, Action action)
        => Assert.Equal(expected, Assert.Throws<VaultFormatException>(action).Category);

    private static IReadOnlyList<TlvElement> Decode(byte[] bytes, TlvSchema schema, byte formatMinor = 0)
        => TlvDecoder.Decode(bytes, schema, out _, formatMinor);

    [Fact]
    public void Decode_TagWithWrongType_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        AssertCategory(FormatError.Corrupt, () => Decode(Bool(0x0001, true), schema));
    }

    [Fact]
    public void Decode_NonRepeatableTagTwice_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        AssertCategory(FormatError.Corrupt, () => Decode(Concat(Int(0x0001, 1), Int(0x0001, 2)), schema));
    }

    [Fact]
    public void Decode_UnknownCriticalTag0x0042_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        AssertCategory(FormatError.Corrupt, () => Decode(Int(0x0042, 1), schema));
    }

    [Fact]
    public void Decode_UnknownCriticalTag0x0042_FormatMinor1_IsUnsupportedVersion()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        AssertCategory(FormatError.UnsupportedVersion, () => Decode(Int(0x0042, 1), schema, formatMinor: 1));
    }

    [Fact]
    public void Decode_UnknownIgnorableTag0x8042_IsKeptWithRawBytes()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        var unknown = Bytes(0x8042, 3);
        var input = Concat(Int(0x0001, 5), unknown);

        var elements = Decode(input, schema);

        Assert.Equal(2, elements.Count);
        Assert.True(elements[0].IsKnown);
        Assert.False(elements[1].IsKnown);
        Assert.True(elements[1].IsIgnorable);
        Assert.Equal(unknown, elements[1].Raw!.Value.ToArray());
    }

    [Fact]
    public void Decode_Depth8_Accepted_Depth9_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        var leaf = Bool(0x8001, true);

        var accepted = Decode(Nested(8, leaf), schema);
        Assert.Single(accepted);

        AssertCategory(FormatError.Corrupt, () => Decode(Nested(9, leaf), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Nested(9, leaf), TlvSchema.Open));
    }

    [Fact]
    public void Decode_MissingRequiredTag_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64, MinCount: 1));
        AssertCategory(FormatError.Corrupt, () => Decode(Bool(0x8002, true), schema));
    }

    [Fact]
    public void Decode_MinCount2_OneOccurrence_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64, Repeatable: true, MinCount: 2));
        AssertCategory(FormatError.Corrupt, () => Decode(Int(0x0001, 1), schema));
        Assert.Equal(2, Decode(Concat(Int(0x0001, 1), Int(0x0001, 2)), schema).Count);
    }

    [Fact]
    public void Decode_MaxCountExceeded_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64, Repeatable: true, MaxCount: 2));
        Assert.Equal(2, Decode(Concat(Int(0x0001, 1), Int(0x0001, 2)), schema).Count);
        AssertCategory(FormatError.Corrupt, () => Decode(Concat(Int(0x0001, 1), Int(0x0001, 2), Int(0x0001, 3)), schema));
    }

    [Fact]
    public void Decode_ExactLength32_Given31_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0003, TlvType.Bytes) { ExactLength = 32 });
        Assert.Single(Decode(Bytes(0x0003, 32), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Bytes(0x0003, 31), schema));
    }

    [Fact]
    public void Decode_MaxLength16_Given17_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0003, TlvType.Bytes, MaxLength: 16));
        Assert.Single(Decode(Bytes(0x0003, 16), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Bytes(0x0003, 17), schema));
    }

    [Fact]
    public void Decode_Padding_IsExemptFromLengthLimit()
    {
        var schema = TlvSchema.Of(
            new TlvTagRule(0x0003, TlvType.Bytes, MaxLength: 16),
            new TlvTagRule(0xFFFF, TlvType.Bytes, MaxLength: 16));

        var elements = Decode(Concat(Bytes(0x0003, 4), Bytes(0xFFFF, 5000)), schema);

        Assert.Equal(2, elements.Count);
        Assert.Equal(5000, elements[1].Value.Length);
    }

    [Fact]
    public void Decode_LenientChildren_UnknownCriticalChild_Decodes_TryApplyReturnsFalse()
    {
        var childSchema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container, Children: childSchema) { LenientChildren = true });
        var input = Container(0x0010, Int(0x0001, 1), Int(0x0042, 2));

        var elements = Decode(input, schema);

        Assert.Equal(2, elements[0].Children.Count);
        Assert.False(TlvDecoder.TryApply(elements[0].Children, childSchema, out _, out _));
    }

    [Fact]
    public void Decode_LenientChildren_TruncatedChild_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container) { LenientChildren = true });
        var truncated = Container(0x0010, Int(0x0001, 1)[..10]);
        AssertCategory(FormatError.Corrupt, () => Decode(truncated, schema));
    }

    [Fact]
    public void TryApply_ValidChildren_ReturnsTrueWithKnownElements()
    {
        var childSchema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64), new TlvTagRule(0x0002, TlvType.Bool));
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container) { LenientChildren = true });
        var elements = Decode(Container(0x0010, Int(0x0001, 7), Bool(0x0002, true)), schema);

        var ok = TlvDecoder.TryApply(elements[0].Children, childSchema, out var validated, out _);

        Assert.True(ok);
        Assert.Equal(2, validated.Count);
        Assert.All(validated, static e => Assert.True(e.IsKnown));
        Assert.Equal(7, validated[0].AsInt64());
        Assert.True(validated[1].AsBool());
    }

    [Fact]
    public void Decode_AnyOrderAccepted()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64), new TlvTagRule(0x0002, TlvType.Bool));

        var elements = Decode(Concat(Bool(0x0002, true), Int(0x0001, 9)), schema);

        Assert.Equal(2, elements.Count);
        Assert.Equal(0x0002, elements[0].Tag);
        Assert.Equal(0x0001, elements[1].Tag);
    }

    [Fact]
    public void Decode_UnknownBytes_CountsOutermostUnknownElements()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        var input = Concat(Int(0x0001, 1), Bytes(0x8042, 10), Container(0x8050, Bool(0x8001, true)));
        var knownContainerSchema = TlvSchema.Of(
            new TlvTagRule(0x0001, TlvType.Int64),
            new TlvTagRule(0x0020, TlvType.Container, Children: TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64))));
        var nestedInput = Concat(Int(0x0001, 1), Bytes(0x8042, 10), Container(0x0020, Int(0x0001, 1), Bool(0x8001, true)));

        TlvDecoder.Decode(nestedInput, knownContainerSchema, out var unknownBytes);
        Assert.Equal(25, unknownBytes);

        TlvDecoder.Decode(input, schema, out var withUnknownContainer);
        Assert.Equal(17 + (7 + 8), withUnknownContainer);
    }

    [Fact]
    public void Factories_BuildElementsWithAccessorsAndLengths()
    {
        var id = Id16.Parse("00112233-4455-6677-8899-aabbccddeeff");
        var container = TlvElement.OfContainer(
            0x0010,
            [
                TlvElement.OfInt64(0x0001, -5),
                TlvElement.OfBool(0x0002, true),
                TlvElement.OfString(0x0003, "h\u00e9llo"),
                TlvElement.OfId(0x0004, TlvType.ObjectRef, id),
                TlvElement.OfTimestamp(0x0005, new VaultTimestamp(42)),
                TlvElement.OfBytes(0x0006, new byte[] { 1, 2, 3 }),
            ]);

        Assert.Null(container.Raw);
        Assert.Equal(-5, container.Single(0x0001)!.AsInt64());
        Assert.True(container.Single(0x0002)!.AsBool());
        Assert.Equal("h\u00e9llo", container.Single(0x0003)!.AsString());
        Assert.Equal(id, container.Single(0x0004)!.AsId());
        Assert.Equal(42, container.Single(0x0005)!.AsTimestamp().UnixMilliseconds);
        Assert.Equal(new byte[] { 1, 2, 3 }, container.Single(0x0006)!.AsBytes().ToArray());
        Assert.Equal(7 + 15 + 8 + 13 + 23 + 15 + 10, container.EncodedLength);
        Assert.Null(container.Single(0x0099));
        Assert.Empty(container.All(0x0099));
    }

    [Fact]
    public void StripRaw_ProducesBuiltCopyRecursively()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container, Children: TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64))));
        var input = Container(0x0010, Int(0x0001, 3));

        var decoded = Decode(input, schema)[0];
        var stripped = decoded.StripRaw();

        Assert.NotNull(decoded.Raw);
        Assert.Null(stripped.Raw);
        Assert.Null(stripped.Children[0].Raw);
        Assert.Equal(decoded.EncodedLength, stripped.EncodedLength);
        Assert.Equal(3, stripped.Children[0].AsInt64());
    }

    private static readonly byte[] InvalidUtf8 = [0xC3, 0x28];
    private static readonly byte[] BomText = [0xEF, 0xBB, 0xBF, 0x41];

    private static byte[] Text(ushort tag, params byte[] body) => Element(tag, TlvType.String, body);

    [Fact]
    public void Decode_KnownStringInvalidUtf8OrBom_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.String));
        AssertCategory(FormatError.Corrupt, () => Decode(Text(0x0001, InvalidUtf8), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Text(0x0001, BomText), schema));
        Assert.Single(Decode(Text(0x0001, 0x41), schema));
    }

    [Fact]
    public void Decode_UnknownIgnorableStringInvalidUtf8OrBom_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        AssertCategory(FormatError.Corrupt, () => Decode(Text(0x8002, InvalidUtf8), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Text(0x8002, BomText), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Text(0x8002, BomText), TlvSchema.Open));
        AssertCategory(FormatError.Corrupt, () => Decode(Container(0x8003, Text(0x0005, InvalidUtf8)), schema));
    }

    [Fact]
    public void Decode_LenientSlotWithInvalidString_DecodesAndTryApplyReturnsFalse()
    {
        var childSchema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.String));
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container) { LenientChildren = true });

        foreach (var bad in new[] { InvalidUtf8, BomText })
        {
            var elements = Decode(Container(0x0010, Text(0x0001, bad)), schema);
            Assert.False(TlvDecoder.TryApply(elements[0].Children, childSchema, out _, out _));
        }

        var unknownBad = Decode(Container(0x0010, Text(0x8009, InvalidUtf8)), schema);
        Assert.False(TlvDecoder.TryApply(unknownBad[0].Children, childSchema, out _, out _));
    }

    [Fact]
    public void Decode_LenientSlotWithBadFixedValues_DecodesAndTryApplyReturnsFalse()
    {
        var childSchema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64), new TlvTagRule(0x0002, TlvType.Bool));
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container) { LenientChildren = true });
        var cases = new[]
        {
            Element(0x0001, TlvType.Int64, new byte[4]),
            Element(0x0002, TlvType.Bool, new byte[] { 0x02 }),
            Element(0x0002, TlvType.Bool, new byte[2]),
            Element(0x8003, TlvType.Uuid, new byte[15]),
            Element(0x8004, TlvType.Timestamp, new byte[9]),
            Container(0x8005, Element(0x0001, TlvType.ObjectRef, new byte[17])),
        };

        foreach (var bad in cases)
        {
            var elements = Decode(Container(0x0010, bad), schema);
            Assert.False(TlvDecoder.TryApply(elements[0].Children, childSchema, out _, out _));
            Assert.False(TlvDecoder.TryApply(elements[0].Children, TlvSchema.Open, out _, out _));
        }
    }

    [Fact]
    public void Decode_BadFixedValueOutsideLenientContainer_IsCorrupt()
    {
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container));
        AssertCategory(FormatError.Corrupt, () => Decode(Container(0x0010, Element(0x8001, TlvType.Int64, new byte[4])), schema));
        AssertCategory(FormatError.Corrupt, () => Decode(Container(0x0010, Element(0x8001, TlvType.Bool, new byte[] { 2 })), schema));
    }

    [Fact]
    public void TryApply_ReportsUnknownBytesInsideLenientContainer()
    {
        var childSchema = TlvSchema.Of(new TlvTagRule(0x0001, TlvType.Int64));
        var schema = TlvSchema.Of(new TlvTagRule(0x0010, TlvType.Container) { LenientChildren = true });
        var elements = Decode(Container(0x0010, Int(0x0001, 1), Bytes(0x8042, 10), Bool(0x8001, true)), schema);

        var ok = TlvDecoder.TryApply(elements[0].Children, childSchema, out _, out var unknownBytes);

        Assert.True(ok);
        Assert.Equal(17 + 8, unknownBytes);
    }

    [Fact]
    public void OfString_LeadingByteOrderMark_IsRejected()
    {
        Assert.Throws<ArgumentException>(() => TlvElement.OfString(0x0001, "\uFEFFabc"));
        Assert.Equal("a\uFEFF", TlvElement.OfString(0x0001, "a\uFEFF").AsString());
    }

    [Fact]
    public void OfContainer_SizeOverflow_ThrowsArgumentException()
    {
        var big = TlvElement.OfBytes(0x0001, new byte[64 * 1024 * 1024]);
        var children = Enumerable.Repeat(big, 33);
        Assert.Throws<ArgumentException>(() => TlvElement.OfContainer(0x0010, children));
    }

    [Fact]
    public void Decode_OpenSchema_KeepsCriticalTagsAsUnknown()
    {
        var input = Concat(Int(0x0042, 1), Container(0x0043, Bool(0x0044, true)));

        var elements = TlvDecoder.Decode(input, TlvSchema.Open, out var unknownBytes);

        Assert.Equal(2, elements.Count);
        Assert.All(elements, static e => Assert.False(e.IsKnown));
        Assert.Single(elements[1].Children);
        Assert.Equal(input.Length, unknownBytes);
    }
}
