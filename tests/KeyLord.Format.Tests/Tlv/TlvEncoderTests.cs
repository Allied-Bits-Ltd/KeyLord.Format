// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Tlv;

using System.Buffers.Binary;
using KeyLord.Format.Tlv;
using Xunit;

public class TlvEncoderTests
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

    private static byte[] Container(ushort tag, params byte[][] children) => Element(tag, TlvType.Container, Concat(children));

    private static byte[] Concat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    private static ushort[] Tags(byte[] sequence)
    {
        var tags = new List<ushort>();
        var offset = 0;
        while (offset < sequence.Length)
        {
            tags.Add(BinaryPrimitives.ReadUInt16LittleEndian(sequence.AsSpan(offset)));
            offset += TlvHeader.Size + (int)BinaryPrimitives.ReadUInt32LittleEndian(sequence.AsSpan(offset + 3));
        }

        return tags.ToArray();
    }

    private static IReadOnlyList<TlvElement> StrippedOpen(byte[] encoded)
    {
        var decoded = TlvDecoder.Decode(encoded, TlvSchema.Open, out _);
        return decoded.Select(static e => e.StripRaw()).ToArray();
    }

    [Fact]
    public void Encode_SortsByTag_UnknownIncluded_PaddingLast()
    {
        var input = new[]
        {
            TlvElement.OfInt64(0x8007, 1),
            TlvElement.OfInt64(0x0002, 2),
            TlvElement.OfBytes(0xFFFF, new byte[3]),
            TlvElement.OfInt64(0x0001, 3),
        };

        var encoded = TlvEncoder.Encode(input);

        Assert.Equal(new ushort[] { 0x0001, 0x0002, 0x8007, 0xFFFF }, Tags(encoded));
        Assert.Equal(encoded.Length, TlvEncoder.EncodedLength(input));
    }

    [Fact]
    public void Encode_RepeatedTag_KeepsGivenOrder()
    {
        var encoded = TlvEncoder.Encode(new[]
        {
            TlvElement.OfInt64(5, 10),
            TlvElement.OfInt64(1, 99),
            TlvElement.OfInt64(5, 20),
            TlvElement.OfInt64(5, 30),
        });

        var expected = Concat(Int(1, 99), Int(5, 10), Int(5, 20), Int(5, 30));
        Assert.Equal(expected, encoded);
    }

    [Fact]
    public void Encode_PreservedUnknownElement_IsByteIdentical()
    {
        var unknownBytes = Container(0x8007, Int(9, 1), Int(3, 2));
        var input = Concat(Int(1, 1), unknownBytes);
        var decoded = TlvDecoder.Decode(input, TlvSchema.Open, out _);
        var preserved = decoded.Single(static e => e.Tag == 0x8007);
        Assert.NotNull(preserved.Raw);

        var encoded = TlvEncoder.Encode(new[] { preserved });

        Assert.Equal(unknownBytes, encoded);
    }

    [Fact]
    public void EncodeStripped_CanonicalInput_IsByteIdentical()
    {
        var input = Concat(Int(1, 1), Container(2, Int(1, 5), Int(2, 6)), Int(0x8003, 7));

        var encoded = TlvEncoder.Encode(StrippedOpen(input));

        Assert.Equal(input, encoded);
    }

    [Fact]
    public void EncodeStripped_NonCanonicalInput_IsSortedNotIdentical()
    {
        var input = Concat(Int(2, 1), Int(1, 2), Container(3, Int(6, 1), Int(5, 2)));

        var encoded = TlvEncoder.Encode(StrippedOpen(input));

        var expected = Concat(Int(1, 2), Int(2, 1), Container(3, Int(5, 2), Int(6, 1)));
        Assert.NotEqual(input, encoded);
        Assert.Equal(expected, encoded);
    }

    [Fact]
    public void Encode_BuiltNestedContainer_ChildrenSorted()
    {
        var built = TlvElement.OfContainer(1, new[] { TlvElement.OfInt64(3, 30), TlvElement.OfInt64(2, 20) });

        var encoded = TlvEncoder.Encode(new[] { built });

        Assert.Equal(Container(1, Int(2, 20), Int(3, 30)), encoded);
        Assert.Equal(encoded.Length, built.EncodedLength);
    }

    [Fact]
    public void Encode_Empty_IsEmpty()
    {
        Assert.Empty(TlvEncoder.Encode(Array.Empty<TlvElement>()));
        Assert.Equal(0, TlvEncoder.EncodedLength(Array.Empty<TlvElement>()));
    }
}
