// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public sealed class KindRuleTests
{
    [Theory]
    [InlineData(0L, false)]
    [InlineData(-1L, false)]
    [InlineData(1L, true)]
    [InlineData(2L, true)]
    [InlineData(3L, true)]
    [InlineData(4L, false)]
    [InlineData(5L, false)]
    [InlineData(6L, false)]
    [InlineData(7L, false)]
    [InlineData(8L, false)]
    [InlineData(9L, false)]
    [InlineData(10L, true)]
    [InlineData(42L, true)]
    public void IsValidTombstonePreviousKind(long kind, bool expected)
    {
        Assert.Equal(expected, ObjectKindRules.IsValidTombstonePreviousKind(kind));
    }

    [Theory]
    [InlineData(2, 4, 2, true)]
    [InlineData(2, 4, 1, false)]
    [InlineData(1, 2, null, false)]
    [InlineData(4, 2, null, false)]
    [InlineData(42, 4, 42, true)]
    [InlineData(7, 4, 7, false)]
    [InlineData(6, 4, 6, false)]
    [InlineData(2, 2, null, true)]
    public void IsAllowedSuccessor_WithPreviousKind(int first, int next, int? previousKind, bool expected)
    {
        ObjectKind? previous = previousKind is { } value ? (ObjectKind)value : null;
        Assert.Equal(expected, ObjectKindRules.IsAllowedSuccessor((ObjectKind)first, (ObjectKind)next, previous));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(4L)]
    [InlineData(9L)]
    [InlineData(-3L)]
    public void Decode_TombstoneWithInvalidPreviousKind_IsCorrupt(long previousKind)
    {
        var body = TlvElement.OfContainer(0x0002, [TlvElement.OfTimestamp(0x0001, new VaultTimestamp(1)), TlvElement.OfInt64(0x0002, previousKind)]);
        var ex = Assert.Throws<VaultFormatException>(() => BodyCodec.Decode(ObjectKind.Tombstone, body));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Encode_TombstoneWithPreviousKind4_Throws()
    {
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(new TombstoneBody(new VaultTimestamp(1), ObjectKind.AttachmentChunk)));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-3L)]
    [InlineData(9L)]
    public void Encode_TombstoneWithInvalidPreviousKind_Throws(long previousKind)
    {
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(new TombstoneBody(new VaultTimestamp(1), (ObjectKind)previousKind)));
    }
}
