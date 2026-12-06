// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using System.Buffers.Binary;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class HeaderTests
{
    private static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");

    private static byte[] Valid()
    {
        var bytes = TestBytes.Hex("4B 4C 52 44 04 00 20 00 00 00 00 00");
        var result = new byte[VaultHeader.Length];
        bytes.CopyTo(result, 0);
        VaultId.WriteTo(result.AsSpan(12));
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(28), 1234);
        return result;
    }

    private static void AssertCategory(FormatError expected, byte[] header)
        => Assert.Equal(expected, Assert.Throws<VaultFormatException>(() => VaultHeader.Parse(header)).Category);

    [Fact]
    public void Header_Parse_ReadsFields()
    {
        var header = VaultHeader.Parse(Valid());
        Assert.Equal(0, header.FormatMinor);
        Assert.Equal(0, header.Flags);
        Assert.Equal(VaultId, header.VaultId);
        Assert.Equal(1234u, header.KeyBlockLength);
        Assert.False(header.HasAttribution);
    }

    [Fact]
    public void Header_WriteTo_ReproducesBytes()
    {
        var bytes = Valid();
        var written = new byte[VaultHeader.Length];
        VaultHeader.Parse(bytes).WriteTo(written);
        Assert.Equal(bytes, written);
    }

    [Fact]
    public void Header_Major5_IsUnsupportedVersion()
    {
        var bytes = Valid();
        bytes[4] = 5;
        AssertCategory(FormatError.UnsupportedVersion, bytes);
    }

    [Fact]
    public void Header_FlagBit8_IsUnsupportedVersion()
    {
        var bytes = Valid();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), 0x0100);
        AssertCategory(FormatError.UnsupportedVersion, bytes);
    }

    [Fact]
    public void Header_FlagBit1_IsIgnored()
    {
        var bytes = Valid();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), 0x0002);
        var header = VaultHeader.Parse(bytes);
        Assert.Equal(2, header.Flags);
        Assert.False(header.HasAttribution);
    }

    [Fact]
    public void Header_FlagBit0_MeansAttribution()
    {
        var bytes = Valid();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), 0x0001);
        Assert.True(VaultHeader.Parse(bytes).HasAttribution);
    }

    [Fact]
    public void Header_FlagBit15_IsUnsupportedVersion()
    {
        var bytes = Valid();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), 0x8000);
        AssertCategory(FormatError.UnsupportedVersion, bytes);
    }

    [Theory]
    [InlineData((ushort)0x0100, 1u)]
    [InlineData((ushort)0x8000, 1u)]
    [InlineData((ushort)0, 0u)]
    [InlineData((ushort)0, 2_097_153u)]
    public void Header_WriteTo_InvalidValues_Throw(ushort flags, uint keyBlockLength)
    {
        var header = new VaultHeader(0, flags, VaultId, keyBlockLength);
        Assert.Throws<ArgumentException>(() => header.WriteTo(new byte[VaultHeader.Length]));
    }

    [Fact]
    public void Header_Minor7_Accepted()
    {
        var bytes = Valid();
        bytes[5] = 7;
        Assert.Equal(7, VaultHeader.Parse(bytes).FormatMinor);
    }

    [Theory]
    [InlineData("HeaderLength31")]
    [InlineData("Reserved1")]
    [InlineData("KeyBlockLength0")]
    [InlineData("KeyBlockLength2097153")]
    [InlineData("MagicKLRX")]
    public void Header_Invalid_IsCorrupt(string mutation)
    {
        var bytes = Valid();
        switch (mutation)
        {
            case "HeaderLength31":
                BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), 31);
                break;
            case "Reserved1":
                BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(10), 1);
                break;
            case "KeyBlockLength0":
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(28), 0);
                break;
            case "KeyBlockLength2097153":
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(28), 2_097_153);
                break;
            case "MagicKLRX":
                bytes[3] = (byte)'X';
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation));
        }

        AssertCategory(FormatError.Corrupt, bytes);
    }

    [Fact]
    public void Header_KeyBlockLength2097152_Accepted()
    {
        var bytes = Valid();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(28), 2_097_152);
        Assert.Equal(2_097_152u, VaultHeader.Parse(bytes).KeyBlockLength);
    }

    [Fact]
    public void Header_Truncated_IsCorrupt() => AssertCategory(FormatError.Corrupt, Valid()[..31]);
}
