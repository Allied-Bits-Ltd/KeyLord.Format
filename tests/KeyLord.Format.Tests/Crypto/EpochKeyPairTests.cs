// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using System.Text;
using KeyLord.Format.Crypto;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class EpochKeyPairTests
{
    private static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly byte[] Vdk = TestBytes.Seq(1, 32);
    private static readonly byte[] Message = Encoding.ASCII.GetBytes("epoch key pair test message");

    [Fact]
    public void Derive_PublicKeyIsMlDsaKeyThenP384Point_2049Bytes()
    {
        using var mlDsaSeed = KeyDerivation.EpochSeed(Vdk, VaultId, 3);
        using var ecSeed = KeyDerivation.EpochEcSeed(Vdk, VaultId, 3);
        var expectedMlDsa = MlDsa65.FromSeed(mlDsaSeed.Span).GetPublicKeyEncoded();
        var expectedPoint = EcdsaP384.PublicPoint(EcdsaP384.ScalarFromSeed(ecSeed.Span));

        using var derived = EpochKeyPair.Derive(Vdk, VaultId, 3);
        var publicKey = derived.PublicKey;
        Assert.Equal(2049, publicKey.Length);
        Assert.Equal(FormatLimits.EpochVerifyKeyLength, publicKey.Length);
        Assert.Equal(expectedMlDsa, publicKey[..1952]);
        Assert.Equal(expectedPoint, publicKey[1952..]);

        using var fromSeeds = EpochKeyPair.FromSeeds(mlDsaSeed.Span, ecSeed.Span);
        Assert.Equal(publicKey, fromSeeds.PublicKey);

        using var otherEpoch = EpochKeyPair.Derive(Vdk, VaultId, 4);
        Assert.NotEqual(publicKey[..1952], otherEpoch.PublicKey[..1952]);
        Assert.NotEqual(publicKey[1952..], otherEpoch.PublicKey[1952..]);
    }

    [Fact]
    public void PublicKey_IsACopy()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var first = pair.PublicKey;
        first[0] ^= 0xFF;
        Assert.NotEqual(first, pair.PublicKey);
    }

    [Fact]
    public void Sign_Is3405Bytes_EachHalfVerifiesAlone()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var publicKey = pair.PublicKey;
        var signature = pair.Sign(Message, new DeterministicRandom("sign"));

        Assert.Equal(3405, signature.Length);
        Assert.Equal(FormatLimits.EpochSignatureLength, signature.Length);
        Assert.True(MlDsa65.Verify(publicKey.AsSpan(0, 1952), Message, signature.AsSpan(0, 3309)));
        Assert.True(EcdsaP384.Verify(publicKey.AsSpan(1952), Message, signature.AsSpan(3309)));
        Assert.True(EpochKeyPair.Verify(publicKey, Message, signature));
        Assert.False(EpochKeyPair.Verify(publicKey, Encoding.ASCII.GetBytes("another message"), signature));
    }

    [Fact]
    public void Verify_MlDsaHalfFlipped_False()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var signature = pair.Sign(Message, new DeterministicRandom("flip"));
        signature[100] ^= 0x01;
        Assert.True(EcdsaP384.Verify(pair.PublicKey.AsSpan(1952), Message, signature.AsSpan(3309)));
        Assert.False(EpochKeyPair.Verify(pair.PublicKey, Message, signature));
    }

    [Fact]
    public void Verify_EcdsaHalfFlipped_False()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var signature = pair.Sign(Message, new DeterministicRandom("flip"));
        signature[3309] ^= 0x01;
        Assert.True(MlDsa65.Verify(pair.PublicKey.AsSpan(0, 1952), Message, signature.AsSpan(0, 3309)));
        Assert.False(EpochKeyPair.Verify(pair.PublicKey, Message, signature));
    }

    [Fact]
    public void Verify_PointHalfOffCurve_False()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var signature = pair.Sign(Message, new DeterministicRandom("off curve"));
        var publicKey = pair.PublicKey;
        publicKey[^1] ^= 0x01;
        Assert.Equal(0x04, publicKey[1952]);
        Assert.False(EpochKeyPair.Verify(publicKey, Message, signature));
    }

    [Theory]
    [InlineData(2048, 3405)]
    [InlineData(2049, 3404)]
    [InlineData(32, 64)]
    public void Verify_WrongLengths_FalseWithoutThrowing(int keyLength, int signatureLength)
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var publicKey = pair.PublicKey;
        var signature = pair.Sign(Message, new DeterministicRandom("lengths"));
        var key = new byte[keyLength];
        publicKey.AsSpan(0, Math.Min(keyLength, publicKey.Length)).CopyTo(key);
        var sig = new byte[signatureLength];
        signature.AsSpan(0, Math.Min(signatureLength, signature.Length)).CopyTo(sig);
        Assert.False(EpochKeyPair.Verify(key, Message, sig));
    }

    [Fact]
    public void Verify_MalformedInput_FalseWithoutThrowing()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        using var other = EpochKeyPair.Derive(Vdk, VaultId, 2);
        var signature = pair.Sign(Message, new DeterministicRandom("malformed"));
        Assert.False(EpochKeyPair.Verify(other.PublicKey, Message, signature));
        Assert.False(EpochKeyPair.Verify([], [], []));
        Assert.False(EpochKeyPair.Verify(new byte[2049], Message, signature));
        Assert.False(EpochKeyPair.Verify(pair.PublicKey, Message, new byte[3405]));
        Assert.False(EpochKeyPair.Verify(Enumerable.Repeat((byte)0xFF, 2049).ToArray(), Message, signature));
    }

    [Fact]
    public void Verify_HalvesFromDifferentKeys_False()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        using var other = EpochKeyPair.Derive(Vdk, VaultId, 2);
        var signature = pair.Sign(Message, new DeterministicRandom("mixed"));
        var otherSignature = other.Sign(Message, new DeterministicRandom("mixed"));
        var mixedKey = pair.PublicKey[..1952].Concat(other.PublicKey[1952..]).ToArray();
        var mixedSignature = signature[..3309].Concat(otherSignature[3309..]).ToArray();
        Assert.True(EpochKeyPair.Verify(mixedKey, Message, mixedSignature));
        Assert.False(EpochKeyPair.Verify(mixedKey, Message, signature));
        Assert.False(EpochKeyPair.Verify(mixedKey, Message, otherSignature));
    }

    [Fact]
    public void Sign_SameDeterministicRandom_SameBytes()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var first = pair.Sign(Message, new DeterministicRandom("same"));
        var second = pair.Sign(Message, new DeterministicRandom("same"));
        var other = pair.Sign(Message, new DeterministicRandom("other"));
        Assert.Equal(first, second);
        Assert.NotEqual(first[..3309], other[..3309]);
        Assert.True(EpochKeyPair.Verify(pair.PublicKey, Message, other));
    }

    [Fact]
    public void Sign_EcdsaHalfIndependentOfRandom()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var first = pair.Sign(Message, new DeterministicRandom("one"));
        var second = pair.Sign(Message, new DeterministicRandom("two"));
        var deterministic = pair.SignDeterministic(Message);
        Assert.Equal(first[3309..], second[3309..]);
        Assert.Equal(first[3309..], deterministic[3309..]);
    }

    [Fact]
    public void SignDeterministic_SameBytesEachTime_Verifies_DiffersFromHedged()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        var first = pair.SignDeterministic(Message);
        var second = pair.SignDeterministic(Message);
        Assert.Equal(3405, first.Length);
        Assert.Equal(first, second);
        Assert.True(EpochKeyPair.Verify(pair.PublicKey, Message, first));
        Assert.NotEqual(first[..3309], pair.Sign(Message, new DeterministicRandom("hedged"))[..3309]);
    }

    [Fact]
    public void Sign_NullRandom_Throws()
    {
        using var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        Assert.Throws<ArgumentNullException>(() => pair.Sign(Message, null!));
    }

    [Fact]
    public void FromSeeds_RejectsWrongSeedLengths()
    {
        Assert.Throws<ArgumentException>(() => EpochKeyPair.FromSeeds(new byte[31], new byte[64]));
        Assert.Throws<ArgumentException>(() => EpochKeyPair.FromSeeds(new byte[32], new byte[63]));
        Assert.Throws<ArgumentException>(() => EpochKeyPair.FromSeeds(new byte[32], new byte[32]));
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
    public void Dispose_PreventsSigning()
    {
        var pair = EpochKeyPair.Derive(Vdk, VaultId, 1);
        pair.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pair.Sign(Message, new DeterministicRandom("disposed")));
        Assert.Throws<ObjectDisposedException>(() => pair.SignDeterministic(Message));
    }
}
