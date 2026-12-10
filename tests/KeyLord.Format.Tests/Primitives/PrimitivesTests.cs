// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Primitives;

using System.Text;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class PrimitivesTests
{
    [Fact]
    public void Id16_CompareTo_IsUnsignedLexicographicOnRawBytes()
        => Assert.True(Id16.Parse("80000000-0000-4000-8000-000000000000").CompareTo(Id16.Parse("7fffffff-ffff-4fff-bfff-ffffffffffff")) > 0);

    [Fact]
    public void Id16_GuidRoundTrip_KeepsRfcByteOrder()
    {
        var id = Id16.FromBytes(TestBytes.Seq(0, 16));
        Assert.Equal("00010203-0405-0607-0809-0a0b0c0d0e0f", id.ToGuid().ToString());
        Assert.Equal(id, Id16.FromGuid(id.ToGuid()));
        Assert.Equal("00010203-0405-0607-0809-0a0b0c0d0e0f", id.ToString());
    }

    [Fact]
    public void NewUuidV4_SetsVersionAndVariantBits()
    {
        var random = new DeterministicRandom("uuid-bits");
        for (var i = 0; i < 1000; i++)
        {
            Assert.True(Id16.NewUuidV4(random).IsUuidV4);
        }
    }

    [Fact]
    public void IsUuidV4_FalseForNilAndAllFf()
    {
        Assert.False(Id16.Nil.IsUuidV4);
        Assert.False(Id16.FromBytes(TestBytes.Hex("ffffffffffffffffffffffffffffffff")).IsUuidV4);
    }

    [Fact]
    public void VaultTimestamp_PreUnixEpoch_RoundTrips()
    {
        var ts = VaultTimestamp.FromDateTimeOffset(new DateTimeOffset(1950, 1, 1, 0, 0, 0, TimeSpan.Zero));
        Assert.Equal(-631_152_000_000L, ts.UnixMilliseconds);
        Assert.True(ts.TryToDateTimeOffset(out var back));
        Assert.Equal(new DateTimeOffset(1950, 1, 1, 0, 0, 0, TimeSpan.Zero), back);
    }

    [Fact]
    public void ByteBuilder_LpOfEmpty_IsFourZeroBytes()
    {
        using var builder = new ByteBuilder();
        builder.AppendLp(ReadOnlySpan<byte>.Empty);
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, builder.ToArray());
    }

    [Fact]
    public void ByteBuilder_U32_IsLittleEndian()
    {
        using var builder = new ByteBuilder();
        builder.AppendU32(1);
        Assert.Equal(new byte[] { 1, 0, 0, 0 }, builder.ToArray());
    }

    [Fact]
    public void SecretBuffer_Dispose_ZeroesAndBlocksAccess()
    {
        var arr = GC.AllocateArray<byte>(32, pinned: true);
        Array.Fill(arr, (byte)0xAA);
        var buffer = SecretBuffer.Wrap(arr);
        buffer.Dispose();
        Assert.All(arr, b => Assert.Equal(0, b));
        Assert.Throws<ObjectDisposedException>(() => buffer.Span.Length);
    }

    [Fact]
    public void VaultFormatException_MessageNeverContainsDetail()
    {
        foreach (var category in Enum.GetValues<FormatError>())
        {
            var ex = new VaultFormatException(category, "secret-detail-text");
            Assert.DoesNotContain("secret-detail-text", ex.Message, StringComparison.Ordinal);
            Assert.False(string.IsNullOrEmpty(ex.Message));
            Assert.Equal(category, ex.Category);
            Assert.Equal("secret-detail-text", ex.Detail);
        }
    }

    [Fact]
    public void DeterministicRandom_SameSeed_SameBytes()
    {
        var a = new byte[100];
        var b = new byte[100];
        new DeterministicRandom("seed").Fill(a);
        new DeterministicRandom("seed").Fill(b);
        Assert.Equal(a, b);
        var c = new byte[100];
        new DeterministicRandom("other").Fill(c);
        Assert.NotEqual(a, c);
    }

    [Fact]
    public void VaultTimestamp_OutOfRange_ReturnsFalse()
    {
        Assert.False(new VaultTimestamp(long.MaxValue).TryToDateTimeOffset(out _));
        Assert.False(new VaultTimestamp(long.MinValue).TryToDateTimeOffset(out _));
        Assert.False(new VaultTimestamp(DateTimeOffset.MinValue.ToUnixTimeMilliseconds() - 1).TryToDateTimeOffset(out _));
        Assert.True(new VaultTimestamp(DateTimeOffset.MinValue.ToUnixTimeMilliseconds()).TryToDateTimeOffset(out _));
    }

    [Fact]
    public void ByteBuilder_Growth_WipesTheOldBuffer()
    {
        using var builder = new ByteBuilder(16);
        builder.Append(Enumerable.Repeat((byte)0xAA, 16).ToArray());
        var old = builder.BackingArray;
        builder.AppendU8(1);
        Assert.NotSame(old, builder.BackingArray);
        Assert.All(old, b => Assert.Equal(0, b));
        Assert.Equal(17, builder.ToArray().Length);
        Assert.Equal(0xAA, builder.ToArray()[15]);
    }

    [Fact]
    public void ByteBuilder_Dispose_ZeroesTheBuffer()
    {
        using var builder = new ByteBuilder();
        builder.Append(Enumerable.Repeat((byte)0xBB, 32).ToArray());
        var array = builder.BackingArray;
        builder.Dispose();
        Assert.All(array, b => Assert.Equal(0, b));
        Assert.Equal(0, builder.Length);
    }

    [Fact]
    public void ByteBuilder_AppendAscii_ThrowsOnNonAscii()
    {
        using var builder = new ByteBuilder();
        builder.AppendAscii("KLCORE4");
        Assert.Equal(7, builder.Length);
        Assert.Throws<EncoderFallbackException>(() => builder.AppendAscii("caf\u00e9"));
    }
}
