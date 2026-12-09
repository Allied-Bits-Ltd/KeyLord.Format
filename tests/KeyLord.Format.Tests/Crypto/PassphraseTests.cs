// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class PassphraseTests
{
    private static readonly KdfParameters TestKdf = new(19_456, 2, 1);
    private static readonly Id16 VaultId = Id16.FromBytes(TestBytes.Seq(0x10, 16));
    private static readonly Id16 SlotId = Id16.FromBytes(TestBytes.Seq(0x20, 16));
    private static readonly byte[] EvkA = TestBytes.Seq(0x40, 2049);
    private static readonly byte[] EvkB = TestBytes.Seq(0x60, 2049);

    public static TheoryData<string> RejectedInputs => new()
    {
        "\u0378",
        "\uD800",
        string.Empty,
    };

    [Fact]
    public void Normalization_IsAvailable()
    {
        Assert.Equal("\u00E9", "e\u0301".Normalize());
        PassphraseText.EnsureNormalizationAvailable();
    }

    [Fact]
    public void ToKeyMaterial_NfcAndNfd_SameBytes()
    {
        using var nfc = PassphraseText.ToKeyMaterial("P\u00E4ss");
        using var nfd = PassphraseText.ToKeyMaterial("Pa\u0308ss");
        Assert.Equal(TestBytes.Hex("50 C3 A4 73 73"), nfc.Span.ToArray());
        Assert.Equal(nfc.Span.ToArray(), nfd.Span.ToArray());
    }

    [Fact]
    public void ToKeyMaterial_DoesNotTrim()
    {
        using var material = PassphraseText.ToKeyMaterial(" a");
        Assert.Equal(TestBytes.Hex("20 61"), material.Span.ToArray());
    }

    [Fact]
    public void ToKeyMaterial_WhitespaceOnly_IsAccepted()
    {
        using var material = PassphraseText.ToKeyMaterial("   ");
        Assert.Equal(TestBytes.Hex("20 20 20"), material.Span.ToArray());
    }

    [Theory(DisableDiscoveryEnumeration = true)]
    [MemberData(nameof(RejectedInputs))]
    public void ToKeyMaterial_Rejects(string input)
    {
        Assert.Throws<ArgumentException>(() => PassphraseText.ToKeyMaterial(input));
    }

    [Fact]
    public void Argon2id_MatchesReferenceImplementationVector()
    {
        using var tag = Argon2id.Derive("password"u8, "somesalt"u8, new KdfParameters(65_536, 2, 1), 32);
        Assert.Equal(TestBytes.Hex("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"), tag.Span.ToArray());
    }

    [Fact]
    public void CreateThenUnwrap_RoundTripsVdk()
    {
        var vdk = TestBytes.Seq(1, 32);
        var slot = CreateSlot("correct horse", vdk, 5, EvkA);
        Assert.True(slot.CanUnlock);
        using var opened = slot.TryUnwrapVdk("correct horse", VaultId, 5, EvkA);
        Assert.NotNull(opened);
        Assert.Equal(vdk, opened.Span.ToArray());
    }

    [Fact]
    public void Create_SaltIs32_NonceIs12_WrappedIs48()
    {
        var slot = CreateSlot("correct horse", TestBytes.Seq(1, 32), 5, EvkA);
        Assert.Equal(32, slot.KdfSalt.Length);
        Assert.Equal(12, slot.WrapNonce.Length);
        Assert.Equal(48, slot.WrappedVdk.Length);
        Assert.Equal(KdfIds.Argon2id, slot.KdfId);
    }

    [Fact]
    public void Create_KeepSalt_UsesGivenSalt()
    {
        var salt = TestBytes.Seq(0x90, 20);
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        var slot = PassphraseSlot.Create(SlotId, "pw", null, TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), salt, WriterCheckBypass.KdfMinimum);
        Assert.Equal(salt, slot.KdfSalt.ToArray());
    }

    [Fact]
    public void Unwrap_NfdPassphrase_OpensNfcSlot()
    {
        var vdk = TestBytes.Seq(1, 32);
        var slot = CreateSlot("P\u00E4ss", vdk, 5, EvkA);
        using var opened = slot.TryUnwrapVdk("Pa\u0308ss", VaultId, 5, EvkA);
        Assert.NotNull(opened);
        Assert.Equal(vdk, opened.Span.ToArray());
    }

    [Fact]
    public void Unwrap_WrongPassphrase_ReturnsNull()
    {
        var slot = CreateSlot("correct horse", TestBytes.Seq(1, 32), 5, EvkA);
        Assert.Null(slot.TryUnwrapVdk("wrong horse", VaultId, 5, EvkA));
        Assert.Null(slot.TryUnwrapVdk(string.Empty, VaultId, 5, EvkA));
    }

    [Theory]
    [InlineData(2L, 19_455L, 3L, 1L)]
    [InlineData(2L, 2_097_153L, 3L, 1L)]
    [InlineData(2L, 65_536L, 1L, 1L)]
    [InlineData(2L, 65_536L, 11L, 1L)]
    [InlineData(2L, 65_536L, 3L, 0L)]
    [InlineData(2L, 65_536L, 3L, 5L)]
    [InlineData(2L, 1L << 40, 3L, 1L)]
    [InlineData(1L, 65_536L, 3L, 1L)]
    public void Unwrap_OutsideReaderBoundsOrPbkdf2_ReturnsNull_WithoutRunningKdf(long kdfId, long m, long t, long p)
    {
        var slot = new PassphraseSlot(
            SlotId,
            kdfId,
            TestBytes.Seq(0, 32),
            new KdfParameters(m, t, p),
            null,
            new byte[12],
            new byte[48],
            []);
        var calls = 0;
        KdfFunction counting = (ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters parameters, int tagLength) =>
        {
            calls++;
            return SecretBuffer.Allocate(tagLength);
        };

        Assert.Null(slot.TryUnwrapVdk("pw", VaultId, 1, EvkA, counting));
        Assert.Equal(0, calls);
    }

    [Fact]
    public void Unwrap_Draft_ReturnsNull_WithoutRunningKdf()
    {
        var draft = PassphraseSlot.Draft(SlotId, TestBytes.Seq(0, 32), TestKdf, null);
        var calls = 0;
        KdfFunction counting = (ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters parameters, int tagLength) =>
        {
            calls++;
            return SecretBuffer.Allocate(tagLength);
        };

        Assert.Null(draft.TryUnwrapVdk("pw", VaultId, 1, EvkA, counting));
        Assert.Equal(0, calls);
    }

    [Fact]
    public void Unwrap_SlotCopiedIntoForkCore_Fails()
    {
        var vdk = TestBytes.Seq(1, 32);
        var slot = CreateSlot("correct horse", vdk, 5, EvkA);
        using var control = slot.TryUnwrapVdk("correct horse", VaultId, 5, EvkA);
        Assert.NotNull(control);
        Assert.Null(slot.TryUnwrapVdk("correct horse", VaultId, 6, EvkB));
    }

    [Fact]
    public void Unwrap_PassesSlotParametersAndNormalizedPassphraseToKdf()
    {
        var slot = CreateSlot("P\u00E4ss", TestBytes.Seq(1, 32), 1, EvkA);
        KdfParameters? seen = null;
        var seenSalt = Array.Empty<byte>();
        var seenPassword = Array.Empty<byte>();
        KdfFunction capture = (ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters parameters, int tagLength) =>
        {
            seen = parameters;
            seenSalt = salt.ToArray();
            seenPassword = password.ToArray();
            Assert.Equal(32, tagLength);
            return Argon2id.Derive(password, salt, parameters, tagLength);
        };

        using var opened = slot.TryUnwrapVdk("Pa\u0308ss", VaultId, 1, EvkA, capture);
        Assert.NotNull(opened);
        Assert.Equal(TestKdf, seen);
        Assert.Equal(slot.KdfSalt.ToArray(), seenSalt);
        Assert.Equal(TestBytes.Hex("50 C3 A4 73 73"), seenPassword);
    }

    [Theory]
    [InlineData(65_535L, 3L, 1L)]
    [InlineData(65_536L, 2L, 1L)]
    public void Create_BelowWriterMinimum_Throws(long m, long t, long p)
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            PassphraseSlot.Create(SlotId, "correct horse", null, new KdfParameters(m, t, p), vdk, VaultId, 1, EvkA, new DeterministicRandom("s")));
    }

    [Fact]
    public void Create_EvkNot2049Bytes_Throws()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentException>(() =>
            PassphraseSlot.Create(SlotId, "pw", null, TestKdf, vdk, VaultId, 1, TestBytes.Seq(0x40, 32), new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum));
        Assert.Throws<ArgumentException>(() =>
            PassphraseSlot.Create(SlotId, "pw", null, TestKdf, vdk, VaultId, 1, TestBytes.Seq(0x40, 2048), new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum));
    }

    [Fact]
    public void Create_OutsideReaderBounds_ThrowsEvenWithBypass()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            PassphraseSlot.Create(SlotId, "pw", null, new KdfParameters(19_455, 2, 1), vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum));
    }

    [Fact]
    public void Create_EmptyPassphrase_Throws()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentException>(() =>
            PassphraseSlot.Create(SlotId, string.Empty, null, TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum));
    }

    [Fact]
    public void Create_HintTooSimilar_Throws()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentException>(() =>
            PassphraseSlot.Create(SlotId, "correct horse", "my HORSE", TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum));
    }

    [Fact]
    public void Create_HintRulesBypass_KeepsRawHint()
    {
        const string hint = "a\u202E\u0007b";
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentException>(() =>
            PassphraseSlot.Create(SlotId, "correct horse", hint, TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum));
        var slot = PassphraseSlot.Create(SlotId, "correct horse", hint, TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum | WriterCheckBypass.HintRules);
        Assert.Equal(hint, slot.Hint);
    }

    [Fact]
    public void Create_EmptyHint_IsWrittenAsAbsent()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        var slot = PassphraseSlot.Create(SlotId, "correct horse", string.Empty, TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum);
        Assert.Null(slot.Hint);
    }

    [Fact]
    public void Create_LeavesVdkIntact()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(1, 32));
        _ = PassphraseSlot.Create(SlotId, "pw", null, TestKdf, vdk, VaultId, 1, EvkA, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum);
        Assert.Equal(TestBytes.Seq(1, 32), vdk.Span.ToArray());
    }

    [Fact]
    public void Create_WrapUsesSlotContextAsAad()
    {
        var vdk = TestBytes.Seq(1, 32);
        var slot = CreateSlot("pw", vdk, 7, EvkA);
        var context = SlotContext.Compute(VaultId, 7, EvkA, slot);
        using var s = Argon2id.Derive("pw"u8, slot.KdfSalt.Span, TestKdf, 32);
        using var kek = KeyDerivation.Kek(s.Span, VaultId, context);
        var plain = new byte[32];
        Assert.True(Aead.TryOpen(kek.Span, slot.WrapNonce.Span, slot.WrappedVdk.Span, context, plain));
        Assert.Equal(vdk, plain);
        CryptographicOperations.ZeroMemory(plain);
    }

    private static PassphraseSlot CreateSlot(string passphrase, byte[] vdkBytes, uint epoch, byte[] evk)
    {
        using var vdk = SecretBuffer.CopyOf(vdkBytes);
        return PassphraseSlot.Create(SlotId, passphrase, null, TestKdf, vdk, VaultId, epoch, evk, new DeterministicRandom("slot"), null, WriterCheckBypass.KdfMinimum);
    }
}
