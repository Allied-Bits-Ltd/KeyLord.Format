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
    public void Aead_MatchesGcmSpecTestCase16()
    {
        // Key, nonce, associated data and plaintext of the GCM specification's test case 16 (AES-256, 96-bit nonce, with AAD).
        var key = TestBytes.Hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        var nonce = TestBytes.Hex("cafebabefacedbaddecaf888");
        var aad = TestBytes.Hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        var plaintext = TestBytes.Hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        var expected = TestBytes.Hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            + "76fc6ece0f4e1768cddf8853bb2d551b");
        var output = new byte[plaintext.Length + 16];
        Aead.Seal(key, nonce, plaintext, aad, output);
        Assert.Equal(expected, output);
        var opened = new byte[plaintext.Length];
        Assert.True(Aead.TryOpen(key, nonce, output, aad, opened));
        Assert.Equal(plaintext, opened);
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
