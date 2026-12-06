// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using KeyLord.Format.Crypto;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class AeadTests
{
    private static readonly byte[] ZeroKey = new byte[32];
    private static readonly byte[] ZeroNonce = new byte[12];

    [Fact]
    public void Aead_MatchesGcmSpecTestCase13()
    {
        var output = new byte[16];
        Aead.Seal(ZeroKey, ZeroNonce, [], [], output);
        Assert.Equal(TestBytes.Hex("530f8afbc74536b9a963b4f1c4cb738b"), output);
        Assert.True(Aead.TryOpen(ZeroKey, ZeroNonce, output, [], []));
    }

    [Fact]
    public void Aead_MatchesGcmSpecTestCase14()
    {
        var output = new byte[32];
        Aead.Seal(ZeroKey, ZeroNonce, new byte[16], [], output);
        Assert.Equal(TestBytes.Hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"), output);
        var plaintext = new byte[16];
        Array.Fill(plaintext, (byte)0xAA);
        Assert.True(Aead.TryOpen(ZeroKey, ZeroNonce, output, [], plaintext));
        Assert.Equal(new byte[16], plaintext);
    }

    [Fact]
    public void Aead_FlippedTagBit_ReturnsFalse()
    {
        var output = new byte[32];
        Aead.Seal(ZeroKey, ZeroNonce, new byte[16], "aad"u8, output);
        var plaintext = new byte[16];
        Assert.True(Aead.TryOpen(ZeroKey, ZeroNonce, output, "aad"u8, plaintext));
        output[^1] ^= 1;
        Array.Fill(plaintext, (byte)0xAA);
        Assert.False(Aead.TryOpen(ZeroKey, ZeroNonce, output, "aad"u8, plaintext));
        Assert.Equal(new byte[16], plaintext);
    }

    [Fact]
    public void Aead_WrongAadOrTooShort_ReturnsFalse()
    {
        var output = new byte[20];
        Aead.Seal(ZeroKey, ZeroNonce, "abcd"u8, "aad"u8, output);
        Assert.False(Aead.TryOpen(ZeroKey, ZeroNonce, output, "other"u8, new byte[4]));
        Assert.False(Aead.TryOpen(ZeroKey, ZeroNonce, new byte[15], [], []));
    }
}
