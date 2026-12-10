// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Tlv;

using KeyLord.Format.Tlv;
using Xunit;

public class TlvReaderTests
{
    private static byte[] Element(ushort tag, byte type, byte[] value)
    {
        var bytes = new byte[TlvHeader.Size + value.Length];
        bytes[0] = (byte)tag;
        bytes[1] = (byte)(tag >> 8);
        bytes[2] = type;
        BitConverter.TryWriteBytes(bytes.AsSpan(3), (uint)value.Length);
        value.CopyTo(bytes, TlvHeader.Size);
        return bytes;
    }

    private static void AssertCorrupt(Action action)
        => Assert.Equal(FormatError.Corrupt, Assert.Throws<VaultFormatException>(action).Category);

    private static void ReadOne(byte[] bytes)
    {
        var reader = new TlvReader(bytes);
        reader.TryRead(out _, out _, out _);
    }

    [Fact]
    public void Read_HeaderIsTagU16TypeU8LengthU32LittleEndian()
    {
        var bytes = Convert.FromHexString("01000408000000" + "0102030405060708");
        var reader = new TlvReader(bytes);

        Assert.False(reader.End);
        Assert.True(reader.TryRead(out var header, out var value, out var offset));
        Assert.Equal(new TlvHeader(0x0001, TlvType.Int64, 8), header);
        Assert.Equal(0, offset);
        Assert.Equal(8, value.Length);
        Assert.True(reader.End);
        Assert.False(reader.TryRead(out _, out _, out _));
    }

    [Fact]
    public void Read_ReportsElementOffsetAndIgnorableTags()
    {
        var first = Element(0x0001, 0x02, [1, 2, 3]);
        var second = Element(0x8005, 0x02, []);
        var bytes = first.Concat(second).ToArray();
        var reader = new TlvReader(bytes);

        Assert.True(reader.TryRead(out var h1, out _, out var o1));
        Assert.True(reader.TryRead(out var h2, out _, out var o2));
        Assert.Equal(0, o1);
        Assert.Equal(first.Length, o2);
        Assert.False(h1.IsIgnorable);
        Assert.True(h2.IsIgnorable);
        Assert.True(reader.End);
    }

    [Fact]
    public void Read_TruncatedHeader_IsCorrupt()
        => AssertCorrupt(() => ReadOne(new byte[6]));

    [Fact]
    public void Read_LengthBeyondContainer_IsCorrupt()
    {
        var bytes = Element(1, 0x02, [1, 2, 3]);
        AssertCorrupt(() => ReadOne(bytes.AsSpan(0, bytes.Length - 1).ToArray()));
    }

    [Theory]
    [InlineData(0x00)]
    [InlineData(0x0A)]
    [InlineData(0xFF)]
    public void Read_UnknownTypeByte_IsCorrupt(byte type)
        => AssertCorrupt(() => ReadOne(Element(1, type, [])));

    [Theory]
    [InlineData(TlvType.Int64, 7)]
    [InlineData(TlvType.Bool, 2)]
    [InlineData(TlvType.Uuid, 15)]
    [InlineData(TlvType.Timestamp, 9)]
    [InlineData(TlvType.ObjectRef, 17)]
    [InlineData(TlvType.ChangeRef, 15)]
    public void Read_FixedTypeWithWrongLength_IsCorrupt(TlvType type, int length)
        => AssertCorrupt(() => ReadOne(Element(1, (byte)type, new byte[length])));

    [Fact]
    public void Read_BoolValue2_IsCorrupt()
        => AssertCorrupt(() => ReadOne(Element(1, (byte)TlvType.Bool, [2])));

    [Fact]
    public void Read_ValidFixedTypes_AreAccepted()
    {
        var bytes = Element(1, (byte)TlvType.Bool, [1])
            .Concat(Element(2, (byte)TlvType.Uuid, new byte[16]))
            .Concat(Element(3, (byte)TlvType.Container, []))
            .ToArray();
        var reader = new TlvReader(bytes);
        while (!reader.End)
        {
            Assert.True(reader.TryRead(out _, out _, out _));
        }
    }

    [Theory]
    [InlineData("C0AF")]
    [InlineData("EDA080")]
    [InlineData("FF")]
    [InlineData("EFBBBF41")]
    public void ReadString_InvalidOrBom_IsCorrupt(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        AssertCorrupt(() => TlvValues.ReadString(bytes));
    }

    [Fact]
    public void ReadString_C3A9_IsEAcute()
        => Assert.Equal("\u00e9", TlvValues.ReadString(Convert.FromHexString("C3A9")));

    [Fact]
    public void ReadScalars_DecodeLittleEndian()
    {
        Assert.Equal(-2L, TlvValues.ReadInt64(BitConverter.GetBytes(-2L)));
        Assert.True(TlvValues.ReadBool([1]));
        Assert.False(TlvValues.ReadBool([0]));
        Assert.Equal(new VaultTimestamp(1234567890123), TlvValues.ReadTimestamp(BitConverter.GetBytes(1234567890123L)));
        var id = Id16.Parse("00010203-0405-4607-8809-0a0b0c0d0e0f");
        Assert.Equal(id, TlvValues.ReadId(id.ToArray()));
    }
}
