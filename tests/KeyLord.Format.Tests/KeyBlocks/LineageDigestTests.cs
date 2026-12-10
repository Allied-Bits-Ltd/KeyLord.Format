// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using System.Buffers.Binary;
using System.Security.Cryptography;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class LineageDigestTests
{
    [Fact]
    public void LineageDigest_MatchesHandBuiltLayout()
    {
        using var tv = ThreeEpochs();
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var expected = HandBuilt(tv.Header.VaultId, links, 3);
        Assert.Equal(expected, LineageDigest.Compute(tv.Header.VaultId, links, 3));
        Assert.Equal(32, expected.Length);
    }

    [Fact]
    public void LineageDigest_IgnoresSignatureBytes()
    {
        using var tv = ThreeEpochs();
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var resigned = links.Select(static l => l with { LinkSignature = Enumerable.Repeat((byte)0x5A, 3405).ToArray() }).ToArray();
        Assert.Equal(LineageDigest.Compute(tv.Header.VaultId, links, 3), LineageDigest.Compute(tv.Header.VaultId, resigned, 3));
    }

    [Fact]
    public void LineageDigest_CoversReIdAndIdKeyCommit()
    {
        using var tv = ThreeEpochs();
        var vaultId = tv.Header.VaultId;
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var baseline = LineageDigest.Compute(vaultId, links, 3);

        var noReId = links.ToArray();
        noReId[1] = links[1] with { ReId = false, IdKeyCommit = null };
        Assert.NotEqual(baseline, LineageDigest.Compute(vaultId, noReId, 3));

        var otherCommit = links.ToArray();
        var commit = (byte[])links[1].IdKeyCommit!.Clone();
        commit[0] ^= 0x01;
        otherCommit[1] = links[1] with { IdKeyCommit = commit };
        Assert.NotEqual(baseline, LineageDigest.Compute(vaultId, otherCommit, 3));
    }

    [Fact]
    public void LineageDigest_HeadEpochSelectsPrefix()
    {
        using var tv = ThreeEpochs();
        var vaultId = tv.Header.VaultId;
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        Assert.Equal(LineageDigest.Compute(vaultId, links.Take(2).ToArray(), 2), LineageDigest.Compute(vaultId, links, 2));
        Assert.Equal(HandBuilt(vaultId, links, 2), LineageDigest.Compute(vaultId, links, 2));
    }

    [Fact]
    public void LineageDigest_LinksNotRunningFromOne_Throws()
    {
        using var tv = ThreeEpochs();
        var vaultId = tv.Header.VaultId;
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        Assert.Throws<ArgumentException>(() => LineageDigest.Compute(vaultId, links.Skip(1).ToArray(), 2));
        Assert.Throws<ArgumentException>(() => LineageDigest.Compute(vaultId, links.Take(2).ToArray(), 3));
        Assert.Throws<ArgumentException>(() => LineageDigest.Compute(vaultId, links, 0));
        Assert.Throws<ArgumentException>(() => LineageDigest.Compute(vaultId, new[] { links[1], links[0], links[2] }, 3));
    }

    [Fact]
    public void LinkIdentity_ComparesReIdAndIdKeyCommit_NotSignature()
    {
        using var tv = ThreeEpochs();
        var link = tv.KeyBlock.Lineage.Single(static l => l.Epoch == 2);
        Assert.True(link.ReId);
        var resigned = link with { LinkSignature = Enumerable.Repeat((byte)0xAB, 3405).ToArray() };
        var otherReId = link with { ReId = false, IdKeyCommit = null };
        var commit = (byte[])link.IdKeyCommit!.Clone();
        commit[31] ^= 0x80;
        var otherCommit = link with { IdKeyCommit = commit };
        Assert.Equal(link.Identity, resigned.Identity);
        Assert.NotEqual(link.Identity, otherReId.Identity);
        Assert.NotEqual(link.Identity, otherCommit.Identity);
    }

    [Fact]
    public void LinkIdentity_Accessors_RoundTripThroughPublicConstructor()
    {
        using var tv = ThreeEpochs();
        foreach (var link in tv.KeyBlock.Lineage)
        {
            var identity = link.Identity;

            var rebuilt = new LinkIdentity(
                identity.Epoch,
                identity.CoreDigest.ToArray(),
                identity.EpochVerifyKey.ToArray(),
                identity.PrevCoreDigest.ToArray(),
                identity.ReId,
                identity.IdKeyCommit?.ToArray());

            Assert.Equal(identity, rebuilt);
            Assert.Equal(link.CoreDigest, identity.CoreDigest.ToArray());
            Assert.Equal(link.EpochVerifyKey, identity.EpochVerifyKey.ToArray());
            Assert.Equal(link.PrevCoreDigest, identity.PrevCoreDigest.ToArray());
            Assert.Equal(link.ReId ? link.IdKeyCommit : null, identity.IdKeyCommit?.ToArray());
        }

        // IdKeyCommit counts only with ReId: a commitment passed without it is not exposed.
        var first = tv.KeyBlock.Lineage[0];
        Assert.Null(new LinkIdentity(1, first.CoreDigest, first.EpochVerifyKey, first.PrevCoreDigest, false, new byte[32]).IdKeyCommit);
    }

    [Fact]
    public void LinkIdentity_PublicConstructor_CopiesArrays()
    {
        using var tv = ThreeEpochs();
        var link = tv.KeyBlock.Lineage.Single(static l => l.Epoch == 2);
        var core = link.CoreDigest.ToArray();
        var key = link.EpochVerifyKey.ToArray();
        var prev = link.PrevCoreDigest.ToArray();
        var commit = new byte[32];
        var identity = new LinkIdentity(2, core, key, prev, true, commit);
        var expected = new LinkIdentity(2, link.CoreDigest.ToArray(), link.EpochVerifyKey.ToArray(), link.PrevCoreDigest.ToArray(), true, new byte[32]);

        core[0] ^= 0xFF;
        key[0] ^= 0xFF;
        prev[0] ^= 0xFF;
        commit[0] ^= 0xFF;

        Assert.Equal(expected, identity);
        Assert.Equal(link.CoreDigest, identity.CoreDigest.ToArray());
        Assert.Equal(link.EpochVerifyKey, identity.EpochVerifyKey.ToArray());
        Assert.Equal(link.PrevCoreDigest, identity.PrevCoreDigest.ToArray());
        Assert.Equal(new byte[32], identity.IdKeyCommit!.Value.ToArray());
    }

    [Fact]
    public void Validate_PinMatches_OldSignaturesNotChecked_AfterPin()
    {
        using var tv = ThreeEpochs();
        var pin = PinAt(tv, 2);
        var block = Flipped(tv, 1, 2);
        Assert.Equal(LineageVerification.AfterPin, LineageValidator.Validate(tv.Header.VaultId, block, pin));
    }

    [Fact]
    public void Validate_PinMatches_SignatureAfterPinFlipped_Tampered()
    {
        using var tv = ThreeEpochs();
        var pin = PinAt(tv, 2);
        var block = Flipped(tv, 3);
        AssertTampered(() => LineageValidator.Validate(tv.Header.VaultId, block, pin));
    }

    [Fact]
    public void Validate_PinMatchesAtEveryEpoch_ValidChain_AfterPin()
    {
        using var tv = ThreeEpochs();
        foreach (var epoch in new uint[] { 1, 2, 3 })
        {
            Assert.Equal(LineageVerification.AfterPin, LineageValidator.Validate(tv.Header.VaultId, tv.KeyBlock, PinAt(tv, epoch)));
        }
    }

    [Fact]
    public void Validate_PinDigestMismatch_VerifiesFully_Full()
    {
        using var tv = ThreeEpochs();
        var wrong = new LineagePin(2, new byte[32]);
        Assert.Equal(LineageVerification.Full, LineageValidator.Validate(tv.Header.VaultId, tv.KeyBlock, wrong));
        Assert.Equal(LineageVerification.Full, LineageValidator.Validate(tv.Header.VaultId, tv.KeyBlock, null));
        Assert.Equal(LineageVerification.Full, LineageValidator.Validate(tv.Header.VaultId, tv.KeyBlock, new LineagePin(0, new byte[32])));
        AssertTampered(() => LineageValidator.Validate(tv.Header.VaultId, Flipped(tv, 1), wrong));
    }

    [Fact]
    public void Validate_PinBeyondHead_VerifiesFully()
    {
        using var tv = ThreeEpochs();
        var beyond = new LineagePin(4, LineageDigest.Compute(tv.Header.VaultId, tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray(), 3));
        Assert.Equal(LineageVerification.Full, LineageValidator.Validate(tv.Header.VaultId, tv.KeyBlock, beyond));
        AssertTampered(() => LineageValidator.Validate(tv.Header.VaultId, Flipped(tv, 2), beyond));
    }

    [Fact]
    public void Validate_PinAtHead_StructureStillChecked()
    {
        using var tv = ThreeEpochs();
        var pin = PinAt(tv, 3);
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var bytes = (byte[])tv.KeyBlockBytes.Clone();
        var at = bytes.AsSpan().IndexOf(links[2].CoreDigest);
        Assert.True(at > 0);
        bytes[at] ^= 0x01;
        var block = KeyBlockCodec.Parse(bytes, tv.Header);
        AssertTampered(() => LineageValidator.Validate(tv.Header.VaultId, block, pin));
    }

    private static TestVault ThreeEpochs() => TestVaults.Build(new TestVaultOptions { ReIdThirdEpoch = true });

    private static LineagePin PinAt(TestVault tv, uint epoch)
        => new(epoch, LineageDigest.Compute(tv.Header.VaultId, tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray(), epoch));

    private static KeyBlock Flipped(TestVault tv, params uint[] epochs)
    {
        var bytes = (byte[])tv.KeyBlockBytes.Clone();
        foreach (var epoch in epochs)
        {
            var signature = tv.KeyBlock.Lineage.Single(l => l.Epoch == epoch).LinkSignature;
            var at = bytes.AsSpan().IndexOf(signature);
            Assert.True(at > 0);
            bytes[at + 5] ^= 0x01;
        }

        return KeyBlockCodec.Parse(bytes, tv.Header);
    }

    private static byte[] HandBuilt(Id16 vaultId, IReadOnlyList<LineageLink> links, int headEpoch)
    {
        var message = new List<byte>();
        message.AddRange("KLLDG4"u8.ToArray());
        message.Add(4);
        message.AddRange(vaultId.ToArray());
        for (var i = 0; i < headEpoch; i++)
        {
            var link = links[i];
            var epoch = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(epoch, link.Epoch);
            message.AddRange(epoch);
            message.AddRange(link.CoreDigest);
            message.AddRange(link.EpochVerifyKey);
            message.AddRange(link.PrevCoreDigest);
            message.Add(link.ReId ? (byte)1 : (byte)0);
            if (link.ReId)
            {
                message.AddRange(link.IdKeyCommit!);
            }
        }

        return SHA256.HashData(message.ToArray());
    }

    private static void AssertTampered(Action action)
    {
        var ex = Assert.Throws<VaultFormatException>(action);
        Assert.Equal(FormatError.Tampered, ex.Category);
    }
}
