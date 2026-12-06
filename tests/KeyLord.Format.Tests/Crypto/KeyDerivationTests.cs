// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class KeyDerivationTests
{
    private static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly Id16 ObjectId = Id16.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    private static readonly Id16 ChangeId = Id16.Parse("01234567-89ab-4def-8123-456789abcdef");
    private static readonly byte[] Vdk = TestBytes.Seq(100, 32);

    [Fact]
    public void Hkdf_MatchesRfc5869TestCase1()
    {
        var ikm = new byte[22];
        Array.Fill(ikm, (byte)0x0b);
        using var okm = KeyDerivation.Hkdf(ikm, TestBytes.Hex("000102030405060708090a0b0c"), TestBytes.Hex("f0f1f2f3f4f5f6f7f8f9"), 42);
        Assert.Equal(
            TestBytes.Hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            okm.Span.ToArray());
    }

    [Fact]
    public void ObjectKey_UsesSpecInfo()
    {
        var info = Info("KeyLord v4 object", 7u, ObjectId.ToArray(), ChangeId.ToArray());
        using var key = KeyDerivation.ObjectKey(Vdk, VaultId, 7, ObjectId, ChangeId);
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, Vdk, 32, VaultId.ToArray(), info), key.Span.ToArray());
    }

    [Fact]
    public void EpochSeed_UsesSpecInfo()
    {
        using var key = KeyDerivation.EpochSeed(Vdk, VaultId, 7);
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, Vdk, 32, VaultId.ToArray(), Info("KeyLord v4 epoch key", 7u)), key.Span.ToArray());
    }

    [Fact]
    public void ConflictKey_UsesSpecInfo()
    {
        using var key = KeyDerivation.ConflictKey(Vdk, VaultId, 7);
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, Vdk, 32, VaultId.ToArray(), Info("KeyLord v4 conflict", 7u)), key.Span.ToArray());
    }

    [Fact]
    public void IdKey_UsesSpecInfo()
    {
        using var key = KeyDerivation.IdKey(Vdk, VaultId, 7);
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, Vdk, 32, VaultId.ToArray(), Info("KeyLord v4 ids", 7u)), key.Span.ToArray());
    }

    [Fact]
    public void Kek_UsesSpecInfo()
    {
        var context = TestBytes.Seq(1, 32);
        using var key = KeyDerivation.Kek(Vdk, VaultId, context);
        Assert.Equal(
            HKDF.DeriveKey(HashAlgorithmName.SHA256, Vdk, 32, VaultId.ToArray(), Encoding.ASCII.GetBytes("KeyLord v4 slot").Concat(context).ToArray()),
            key.Span.ToArray());
    }

    [Fact]
    public void DerivedId_HasV4Bits_AndChangesWithEpoch()
    {
        var label = "KLDEL4"u8.ToArray();
        using var idKey7 = KeyDerivation.IdKey(Vdk, VaultId, 7);
        using var idKey8 = KeyDerivation.IdKey(Vdk, VaultId, 8);
        var id7 = KeyDerivation.DerivedId(idKey7.Span, label);
        var id8 = KeyDerivation.DerivedId(idKey8.Span, label);
        Assert.True(id7.IsUuidV4);
        Assert.True(id8.IsUuidV4);
        Assert.NotEqual(id7, id8);
        Assert.Equal(id7, KeyDerivation.DerivedId(idKey7.Span, label));

        var mac = HMACSHA256.HashData(idKey7.Span, label).AsSpan(0, 16).ToArray();
        mac[6] = (byte)((mac[6] & 0x0F) | 0x40);
        mac[8] = (byte)((mac[8] & 0x3F) | 0x80);
        Assert.Equal(Id16.FromBytes(mac), id7);
    }

    [Fact]
    public void DerivedIdLabels_Bytes()
    {
        Assert.Equal(new byte[] { 0x4B, 0x4C, 0x44, 0x45, 0x4C, 0x34, 0x7F }, DerivedIdLabels.DeletedShard(0x7F));
        Assert.Equal("KLDEV4"u8.ToArray().Concat(ObjectId.ToArray()).ToArray(), DerivedIdLabels.DeviceState(ObjectId));
        Assert.Equal("KLRCP4"u8.ToArray(), DerivedIdLabels.EpochRecipients);
        Assert.Equal("KLRIH4"u8.ToArray(), DerivedIdLabels.ReIdKeyHistory);
        Assert.NotSame(DerivedIdLabels.EpochRecipients, DerivedIdLabels.EpochRecipients);
        Assert.NotSame(DerivedIdLabels.ReIdKeyHistory, DerivedIdLabels.ReIdKeyHistory);
    }

    [Fact]
    public void KeyBlockId_IsFirst16OfSha256()
    {
        var digest = TestBytes.Seq(0, 32);
        var expected = SHA256.HashData("KLKBID4"u8.ToArray().Concat(digest).ToArray()).AsSpan(0, 16).ToArray();
        Assert.Equal(expected, KeyDerivation.KeyBlockId(digest).ToArray());
    }

    [Fact]
    public void IdKeyCommit_IsSha256OfPrefixAndKey()
    {
        var idKey = TestBytes.Seq(9, 32);
        Assert.Equal(SHA256.HashData("KLIDC4"u8.ToArray().Concat(idKey).ToArray()), KeyDerivation.IdKeyCommit(idKey));
    }

    private static byte[] Info(string prefix, uint epoch, params byte[][] tail)
    {
        var result = Encoding.ASCII.GetBytes(prefix).Concat(BitConverter.GetBytes(epoch)).ToArray();
        foreach (var part in tail)
        {
            result = result.Concat(part).ToArray();
        }

        return result;
    }
}
