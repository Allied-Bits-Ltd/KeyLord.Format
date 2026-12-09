// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using Xunit;
using static KeyLord.Format.Tests.KeyBlocks.KeyBlockFixture;

public class FingerprintTests
{
    private static readonly string[] ExpectedGroups = { "00001", "27775", "00009", "00000", "00000", "00000" };

    [Fact]
    public void Fingerprint_Groups()
    {
        var bytes = new byte[30];
        bytes[4] = 0x01;
        Array.Fill(bytes, (byte)0xFF, 5, 5);
        bytes[14] = 0x09;
        var fp = VaultFingerprint.FromBytes(bytes);
        Assert.Equal(ExpectedGroups, fp.Groups);
        Assert.Equal("000012777500009000000000000000", fp.ToDigits());
        Assert.Equal(bytes, fp.Bytes.ToArray());
    }

    [Fact]
    public void Fingerprint_FromBytes_WrongLength_Throws()
        => Assert.Throws<ArgumentException>(() => VaultFingerprint.FromBytes(new byte[29]));

    [Fact]
    public void Fingerprint_UsesSpecArgon2Inputs()
    {
        var evk = TestBytes.Seq(0x20, 2049);
        var fp = VaultFingerprint.Compute(VaultId, evk);

        var password = Concat("KLFP4"u8.ToArray(), VaultId.ToArray(), evk);
        using var expected = Argon2id.Derive(password, "KeyLord-v4-fp-01"u8, new KdfParameters(65_536, 3, 1), 30);
        Assert.Equal(30, fp.Bytes.Length);
        Assert.Equal(expected.Span.ToArray(), fp.Bytes.ToArray());
        Assert.Equal(30, fp.ToDigits().Length);
        Assert.Equal(6, fp.Groups.Count);
    }

    [Fact]
    public void Compute_RequiresEvkOf2049Bytes()
    {
        Assert.Throws<ArgumentException>(() => VaultFingerprint.Compute(VaultId, new byte[32]));
        Assert.Throws<ArgumentException>(() => VaultFingerprint.Compute(VaultId, new byte[2048]));
        Assert.Throws<ArgumentException>(() => VaultFingerprint.Compute(VaultId, new byte[2050]));
    }
}
