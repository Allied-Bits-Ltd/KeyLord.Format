// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Buffers.Binary;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.Objects;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class SealedObjectTests
{
    private static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly Id16 ObjectId = Id16.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    private static readonly Id16 ChangeId = Id16.Parse("01234567-89ab-4def-8123-456789abcdef");
    private static readonly Id16 KeyBlockId = Id16.Parse("99999999-8888-4777-8666-555555555555");
    private static readonly byte[] VdkBytes = TestBytes.Seq(50, 32);

    private static VaultKeys NewKeys(uint epoch = 3) => VaultKeys.FromVdk(SecretBuffer.CopyOf(VdkBytes), VaultId, epoch);

    private static SealedObject Seal(VaultKeys keys, byte[] plaintext) =>
        SealedObject.Seal(keys, KeyBlockId, ObjectId, ChangeId, plaintext, new DeterministicRandom("seal"));

    private static byte[] HeaderWithSealedLength(uint sealedLength)
    {
        var header = new byte[56];
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(52), sealedLength);
        return header;
    }

    [Fact]
    public void Seal_Layout()
    {
        using var keys = NewKeys();
        var plaintext = TestBytes.Seq(1, 40);
        var sealedObject = Seal(keys, plaintext);
        var b = sealedObject.Bytes.ToArray();

        Assert.Equal(68 + 40 + 16, b.Length);
        Assert.Equal(ObjectId, Id16.FromBytes(b.AsSpan(0, 16)));
        Assert.Equal(ChangeId, Id16.FromBytes(b.AsSpan(16, 16)));
        Assert.Equal(KeyBlockId, Id16.FromBytes(b.AsSpan(32, 16)));
        Assert.Equal(3u, BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(48, 4)));
        Assert.Equal(12 + 40 + 16, (int)BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(52, 4)));
        Assert.Equal(12 + 40 + 16, sealedObject.SealedLength);
        Assert.Equal(ObjectId, sealedObject.ObjectId);
        Assert.Equal(ChangeId, sealedObject.ChangeId);
        Assert.Equal(KeyBlockId, sealedObject.KeyBlockId);
        Assert.Equal(3u, sealedObject.Epoch);
        Assert.False(sealedObject.IsManifest);
        Assert.Equal(SHA256.HashData(b), sealedObject.ComputeSealedDigest());
    }

    [Fact]
    public void SealUnseal_RoundTrip()
    {
        using var keys = NewKeys();
        var plaintext = TestBytes.Seq(7, 100);
        var parsed = SealedObject.Parse(Seal(keys, plaintext).Bytes);
        Assert.True(parsed.TryUnseal(keys, out var opened));
        Assert.Equal(plaintext, opened);

        var manifest = SealedObject.Seal(keys, KeyBlockId, Id16.Nil, ChangeId, plaintext, new DeterministicRandom("m"));
        Assert.True(manifest.IsManifest);
        Assert.True(manifest.TryUnseal(keys, out var opened2));
        Assert.Equal(plaintext, opened2);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(48)]
    [InlineData(56)]
    [InlineData(68)]
    [InlineData(-1)]
    public void Unseal_FlippedBit_Fails(int offset)
    {
        using var keys = NewKeys();
        var bytes = Seal(keys, TestBytes.Seq(7, 100)).Bytes.ToArray();
        bytes[offset < 0 ? bytes.Length - 1 : offset] ^= 0x01;
        var parsed = SealedObject.Parse(bytes);
        Assert.False(parsed.TryUnseal(keys, out var opened));
        Assert.All(opened, x => Assert.Equal(0, x));
    }

    [Fact]
    public void ReadFrom_SealedLengthBeyondRemaining_IsCorrupt_BeforeReadingBody()
    {
        using var stream = new OverReadGuardStream(HeaderWithSealedLength(0x7FFFFFFF), 56);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, 100, manifest: false));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_ManifestTotalAboveLimit_IsCorrupt_BeforeReadingBody()
    {
        using var stream = new OverReadGuardStream(HeaderWithSealedLength(67_108_949 - 56), 56);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, 1L << 32, manifest: true));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_ManifestAtLimit_PassesLengthChecks()
    {
        using var stream = new OverReadGuardStream(HeaderWithSealedLength(67_108_948 - 56), 56);

        // The length checks pass, so reading the body reaches the guard.
        Assert.Throws<InvalidOperationException>(() => SealedObject.ReadFrom(stream, 1L << 32, manifest: true));
    }

    [Fact]
    public void Unseal_HeaderEpochDiffersFromKeys_ReturnsFalse()
    {
        using var keys3 = NewKeys(3);
        using var keys4 = NewKeys(4);
        var parsed = SealedObject.Parse(Seal(keys3, TestBytes.Seq(7, 20)).Bytes);
        Assert.False(parsed.TryUnseal(keys4, out _));
    }

    [Fact]
    public void ReadFrom_NonManifestTotal4194389_IsCorrupt()
    {
        using var stream = new OverReadGuardStream(HeaderWithSealedLength(4_194_389 - 56), 56);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, 1L << 32, manifest: false));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_SealedLength27_IsCorrupt()
    {
        using var stream = new OverReadGuardStream(HeaderWithSealedLength(27), 56);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, 1000, manifest: false));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_FewerThan56BytesRemaining_IsCorrupt()
    {
        using var stream = new OverReadGuardStream(new byte[100], 0);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, 55, manifest: false));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_TruncatedStream_IsCorrupt()
    {
        using var keys = NewKeys();
        var bytes = Seal(keys, TestBytes.Seq(7, 60)).Bytes.ToArray();
        using var stream = new MemoryStream(bytes, 0, bytes.Length - 5);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, bytes.Length, manifest: false));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_ValidObject_RoundTripsAndConsumesExactly()
    {
        using var keys = NewKeys();
        var bytes = Seal(keys, TestBytes.Seq(7, 60)).Bytes.ToArray();
        var withTrailer = bytes.Concat(new byte[] { 9, 9, 9 }).ToArray();
        using var stream = new MemoryStream(withTrailer);
        var read = SealedObject.ReadFrom(stream, withTrailer.Length, manifest: false);
        Assert.Equal(bytes, read.Bytes.ToArray());
        Assert.Equal(bytes.Length, stream.Position);
    }

    [Fact]
    public void Parse_LengthMismatch_IsCorrupt()
    {
        using var keys = NewKeys();
        var bytes = Seal(keys, TestBytes.Seq(7, 60)).Bytes.ToArray();
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.Parse(bytes.AsMemory(0, bytes.Length - 1)));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void ReadFrom_SealedLengthWithinLimitButBeyondRemaining_IsCorrupt_BeforeReadingBody()
    {
        using var stream = new OverReadGuardStream(HeaderWithSealedLength(1000), 56);
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.ReadFrom(stream, 100, manifest: false));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Parse_FlippedSealedLengthBit_IsCorrupt()
    {
        using var keys = NewKeys();
        var bytes = Seal(keys, TestBytes.Seq(7, 100)).Bytes.ToArray();
        bytes[52] ^= 0x01;
        var ex = Assert.Throws<VaultFormatException>(() => SealedObject.Parse(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Seal_PlaintextAtObjectLimit_IsAcceptedAndAtLimitParses()
    {
        using var keys = NewKeys();
        var plaintext = new byte[FormatLimits.MaxObjectPlaintextLength];
        var sealedObject = Seal(keys, plaintext);
        Assert.Equal(FormatLimits.MaxSealedObjectLength, sealedObject.Bytes.Length);

        var parsed = SealedObject.Parse(sealedObject.Bytes);
        Assert.True(parsed.TryUnseal(keys, out var opened));
        Assert.Equal(plaintext.Length, opened.Length);

        using var stream = new MemoryStream(sealedObject.Bytes.ToArray());
        var read = SealedObject.ReadFrom(stream, stream.Length, manifest: false);
        Assert.Equal(FormatLimits.MaxSealedObjectLength, read.Bytes.Length);
    }

    [Fact]
    public void Seal_PlaintextAboveObjectLimit_Throws()
    {
        using var keys = NewKeys();
        var plaintext = new byte[FormatLimits.MaxObjectPlaintextLength + 1];
        Assert.Throws<ArgumentOutOfRangeException>(() => Seal(keys, plaintext));
    }

    [Fact]
    public void Seal_ManifestPlaintextAboveLimit_Throws()
    {
        using var keys = NewKeys();
        var plaintext = new byte[FormatLimits.MaxManifestPlaintextLength + 1];
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            SealedObject.Seal(keys, KeyBlockId, Id16.Nil, ChangeId, plaintext, new DeterministicRandom("m")));
    }

    [Fact]
    public void Aad_BindsEpoch_AndHeaderEpochPatchDoesNotOpen()
    {
        Assert.NotEqual(
            ObjectAad.Build(VaultId, ObjectId, ChangeId, KeyBlockId, 3),
            ObjectAad.Build(VaultId, ObjectId, ChangeId, KeyBlockId, 4));

        using var keys3 = NewKeys(3);
        using var keys4 = NewKeys(4);
        var bytes = Seal(keys3, TestBytes.Seq(7, 20)).Bytes.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(48, 4), 4);
        Assert.False(SealedObject.Parse(bytes).TryUnseal(keys4, out _));
    }

    [Fact]
    public void Aad_Is73Bytes_WithSpecLayout()
    {
        var aad = ObjectAad.Build(VaultId, ObjectId, ChangeId, KeyBlockId, 0x01020304);
        Assert.Equal(73, aad.Length);
        Assert.Equal("KLO4"u8.ToArray(), aad[..4]);
        Assert.Equal(4, aad[4]);
        Assert.Equal(VaultId.ToArray(), aad[5..21]);
        Assert.Equal(ObjectId.ToArray(), aad[21..37]);
        Assert.Equal(ChangeId.ToArray(), aad[37..53]);
        Assert.Equal(KeyBlockId.ToArray(), aad[53..69]);
        Assert.Equal(new byte[] { 4, 3, 2, 1 }, aad[69..73]);
    }
}
