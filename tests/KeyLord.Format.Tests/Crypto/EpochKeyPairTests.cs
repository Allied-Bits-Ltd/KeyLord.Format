// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using KeyLord.Format.Crypto;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class EpochKeyPairTests
{
    [Fact]
    public void EpochKey_MatchesRfc8032Test1()
    {
        using var pair = EpochKeyPair.FromSeed(TestBytes.Hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        Assert.Equal(TestBytes.Hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), pair.PublicKey);
        var signature = pair.Sign(ReadOnlySpan<byte>.Empty);
        Assert.Equal(
            TestBytes.Hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            signature);
        Assert.True(EpochKeyPair.Verify(pair.PublicKey, ReadOnlySpan<byte>.Empty, signature));
    }

    [Fact]
    public void Derive_UsesEpochSeed()
    {
        var vdk = TestBytes.Seq(1, 32);
        var vaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");
        using var seed = KeyDerivation.EpochSeed(vdk, vaultId, 3);
        using var expected = EpochKeyPair.FromSeed(seed.Span);
        using var derived = EpochKeyPair.Derive(vdk, vaultId, 3);
        using var otherEpoch = EpochKeyPair.Derive(vdk, vaultId, 4);
        Assert.Equal(expected.PublicKey, derived.PublicKey);
        Assert.NotEqual(expected.PublicKey, otherEpoch.PublicKey);
    }

    [Fact]
    public void Verify_WrongKeyOrMalformedLengths_ReturnsFalseWithoutThrowing()
    {
        using var pair = EpochKeyPair.FromSeed(TestBytes.Seq(0, 32));
        using var other = EpochKeyPair.FromSeed(TestBytes.Seq(1, 32));
        var message = "message"u8.ToArray();
        var signature = pair.Sign(message);
        Assert.True(EpochKeyPair.Verify(pair.PublicKey, message, signature));
        Assert.False(EpochKeyPair.Verify(other.PublicKey, message, signature));
        Assert.False(EpochKeyPair.Verify(pair.PublicKey, "other"u8, signature));
        Assert.False(EpochKeyPair.Verify(new byte[31], message, signature));
        Assert.False(EpochKeyPair.Verify(pair.PublicKey, message, new byte[63]));
        Assert.False(EpochKeyPair.Verify([], [], []));
        Assert.False(EpochKeyPair.Verify(pair.PublicKey, message, new byte[64]));
        Assert.False(EpochKeyPair.Verify(Enumerable.Repeat((byte)0xFF, 32).ToArray(), message, signature));
    }

    [Fact]
    public void WithPrivateKeyCopy_HandsOutPinnedCopy_WipesItAfterwards()
    {
        var seed = TestBytes.Seq(1, 32);
        byte[]? seen = null;
        var length = EpochKeyPair.WithPrivateKeyCopy(seed, copy =>
        {
            seen = copy;
            Assert.Equal(seed, copy);
            return copy.Length;
        });

        Assert.Equal(32, length);
        Assert.NotNull(seen);
        Assert.NotSame(seed, seen);
        Assert.All(seen, static b => Assert.Equal(0, b));
        Assert.Equal(TestBytes.Seq(1, 32), seed);
    }

    [Fact]
    public void WithPrivateKeyCopy_WipesTheCopyWhenTheActionThrows()
    {
        byte[]? seen = null;
        Assert.Throws<InvalidOperationException>(() => EpochKeyPair.WithPrivateKeyCopy<int>(TestBytes.Seq(1, 32), copy =>
        {
            seen = copy;
            throw new InvalidOperationException();
        }));
        Assert.All(seen!, static b => Assert.Equal(0, b));
    }

    [Fact]
    public void FromSeed_RejectsWrongSeedLength()
        => Assert.Throws<ArgumentException>(() => EpochKeyPair.FromSeed(new byte[31]));

    [Fact]
    public void Dispose_PreventsSigning()
    {
        var pair = EpochKeyPair.FromSeed(TestBytes.Seq(0, 32));
        pair.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pair.Sign("x"u8.ToArray()));
    }
}
