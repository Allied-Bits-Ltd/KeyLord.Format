// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Tlv;

using KeyLord.Format;
using KeyLord.Format.Tlv;
using Xunit;

public class PaddingTests
{
    private const int Max = 4_194_304;

    [Theory]
    [InlineData(0, 256)]
    [InlineData(249, 256)]
    [InlineData(250, 512)]
    [InlineData(4089, 4096)]
    [InlineData(4090, 8192)]
    [InlineData(1_048_400, 1_048_576)]
    [InlineData(4_194_297, 4_194_304)]
    public void TargetLength_Buckets(int unpadded, int expected)
    {
        Assert.Equal(expected, Padding.TargetLength(unpadded, Max));
    }

    [Fact]
    public void TargetLength_TooLarge_Throws()
    {
        Assert.Throws<ArgumentException>(() => Padding.TargetLength(4_194_298, Max));
    }

    [Fact]
    public void Create_FillsToTarget()
    {
        var padding = Padding.Create(100, Max);
        Assert.Equal(Padding.Tag, padding.Tag);
        Assert.Equal(TlvType.Bytes, padding.Type);
        Assert.Equal(256 - 100 - 7, padding.Value.Length);
        Assert.Equal(256 - 100, padding.EncodedLength);
        Assert.All(padding.Value.ToArray(), static b => Assert.Equal(0, b));
    }

    [Fact]
    public void Verify_ZeroPadding_Passes()
    {
        Padding.Verify(Padding.Create(10, Max));
    }

    [Fact]
    public void Verify_NonZeroPadding_IsCorrupt()
    {
        var bytes = new byte[20];
        bytes[7] = 1;
        var ex = Assert.Throws<VaultFormatException>(() => Padding.Verify(TlvElement.OfBytes(Padding.Tag, bytes)));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Verify_PaddingNotBytes_IsCorrupt()
    {
        var ex = Assert.Throws<VaultFormatException>(() => Padding.Verify(TlvElement.OfInt64(Padding.Tag, 0)));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }
}
