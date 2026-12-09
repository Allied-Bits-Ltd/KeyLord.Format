// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using Xunit;
using static KeyLord.Format.Tests.KeyBlocks.KeyBlockFixture;

public class LineageTests
{
    private static readonly byte[] ZeroDigest = new byte[32];

    [Fact]
    public void Validate_SelfSignedGenesis_Valid()
    {
        var (core, links) = ValidChain(1);
        LineageValidator.Validate(VaultId, Assemble(core, links));
    }

    [Fact]
    public void Validate_ThreeEpochs_Valid()
    {
        var (core, links) = ValidChain(3);
        LineageValidator.Validate(VaultId, Assemble(core, links));
    }

    [Fact]
    public void Validate_ThreeEpochs_OtherVaultId_Tampered()
    {
        var (core, links) = ValidChain(3);
        var block = Assemble(core, links);
        AssertTampered(() => LineageValidator.Validate(SlotId(7), block));
    }

    [Fact]
    public void Validate_GapInEpochs_Tampered()
    {
        var (_, links) = ValidChain(2);
        var core3 = CoreFor(3);
        var core4 = CoreFor(4);
        var link4 = MakeLink(4, Digest(core4), links[1].CoreDigest, signerOf: 2);
        var block = KeyBlockFixture.Parse(Concat(core3, Lineage(RawLink(links[0]), RawLink(links[1]), RawLink(link4))));
        AssertTampered(() => LineageValidator.Validate(VaultId, block), "The lineage epochs are not consecutive from 1.");
    }

    [Fact]
    public void Validate_LinksOutOfFileOrder_Tampered()
    {
        var (core, links) = ValidChain(3);
        var bytes = Concat(core, Lineage(RawLink(links[1]), RawLink(links[0]), RawLink(links[2])));
        var block = KeyBlockFixture.Parse(bytes);
        Assert.Equal(new uint[] { 2, 1, 3 }, block.Lineage.Select(static l => l.Epoch).ToArray());
        Assert.Equal(bytes, block.Encoded.ToArray());
        AssertTampered(() => LineageValidator.Validate(VaultId, block));
    }

    [Fact]
    public void Validate_DuplicateEpoch_Tampered()
    {
        var (core, links) = ValidChain(3);
        var otherCore2 = CoreFor(2, created: 42);
        var duplicate = MakeLink(2, Digest(otherCore2), links[0].CoreDigest, signerOf: 1);
        var bytes = Concat(core, Lineage(RawLink(links[1]), RawLink(links[0]), RawLink(duplicate)));
        var block = KeyBlockFixture.Parse(bytes);
        Assert.Equal(new uint[] { 2, 1, 2 }, block.Lineage.Select(static l => l.Epoch).ToArray());
        AssertTampered(() => LineageValidator.Validate(VaultId, block), "The lineage epochs are not consecutive from 1.");
    }

    [Fact]
    public void Validate_CoreDigestUnderOtherVaultId_Tampered()
    {
        var otherVault = SlotId(7);
        var core1 = CoreFor(1);
        var core2 = CoreFor(2);
        var digest1 = CoreDigest.Compute(otherVault, core1);
        var link1 = MakeLink(1, digest1, ZeroDigest, signerOf: 1);
        var link2 = MakeLink(2, CoreDigest.Compute(otherVault, core2), digest1, signerOf: 1);
        var block = Assemble(core2, new[] { link1, link2 });
        AssertTampered(() => LineageValidator.Validate(VaultId, block), "The last link does not match the core.");
    }

    [Fact]
    public void Validate_LastEpochNotCoreEpoch_Tampered()
    {
        var (_, links) = ValidChain(2);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(CoreFor(3), links)));
    }

    [Fact]
    public void Validate_GenesisPrevNotZero_Tampered()
    {
        var core = CoreFor(1);
        var link = MakeLink(1, Digest(core), Enumerable.Repeat((byte)1, 32).ToArray(), signerOf: 1);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core, new[] { link })));
    }

    [Fact]
    public void Validate_PrevDigestMismatch_Tampered()
    {
        var core1 = CoreFor(1);
        var core2 = CoreFor(2);
        var link1 = MakeLink(1, Digest(core1), ZeroDigest, signerOf: 1);
        var wrongPrev = Digest(core1);
        wrongPrev[0] ^= 0x01;
        var link2 = MakeLink(2, Digest(core2), wrongPrev, signerOf: 1);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core2, new[] { link1, link2 })));
    }

    [Fact]
    public void Validate_Epoch2SignedWithOwnKey_Tampered()
    {
        var core1 = CoreFor(1);
        var core2 = CoreFor(2);
        var link1 = MakeLink(1, Digest(core1), ZeroDigest, signerOf: 1);
        var link2 = MakeLink(2, Digest(core2), Digest(core1), signerOf: 2);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core2, new[] { link1, link2 })));
    }

    [Fact]
    public void Validate_FlippedSignatureBit_Tampered()
    {
        var (core, links) = ValidChain(3);
        var signature = links[1].LinkSignature.ToArray();
        signature[10] ^= 0x04;
        links[1] = links[1] with { LinkSignature = signature };
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core, links)));
    }

    [Fact]
    public void Validate_LastLinkCoreDigestMismatch_Tampered()
    {
        var (_, links) = ValidChain(2);
        var otherCore = CoreFor(2, created: 42);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(otherCore, links)));
    }

    [Fact]
    public void Validate_LastLinkVerifyKeyMismatch_Tampered()
    {
        var core1 = CoreFor(1);
        var core2 = CoreFor(2);
        var link1 = MakeLink(1, Digest(core1), ZeroDigest, signerOf: 1);
        var link2 = MakeLink(2, Digest(core2), Digest(core1), signerOf: 1, evkOf: 5);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core2, new[] { link1, link2 })));
    }

    [Fact]
    public void Validate_ReIdEpoch_Valid()
    {
        var commit = TestBytes.Seq(0x40, 32);
        var core1 = CoreFor(1);
        var core2 = CoreFor(2, reId: true, commit: commit);
        var link1 = MakeLink(1, Digest(core1), ZeroDigest, signerOf: 1);
        var link2 = MakeLink(2, Digest(core2), Digest(core1), signerOf: 1, reId: true, commit: commit);
        LineageValidator.Validate(VaultId, Assemble(core2, new[] { link1, link2 }));
    }

    [Fact]
    public void Validate_LinkReIdDiffersFromCore_Tampered()
    {
        var core1 = CoreFor(1);
        var core2 = CoreFor(2, reId: true, commit: TestBytes.Seq(0x40, 32));
        var link1 = MakeLink(1, Digest(core1), ZeroDigest, signerOf: 1);
        var link2 = MakeLink(2, Digest(core2), Digest(core1), signerOf: 1);
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core2, new[] { link1, link2 })));
    }

    [Fact]
    public void Validate_LinkIdKeyCommitDiffersFromCore_Tampered()
    {
        var core1 = CoreFor(1);
        var core2 = CoreFor(2, reId: true, commit: TestBytes.Seq(0x40, 32));
        var link1 = MakeLink(1, Digest(core1), ZeroDigest, signerOf: 1);
        var link2 = MakeLink(2, Digest(core2), Digest(core1), signerOf: 1, reId: true, commit: TestBytes.Seq(0x41, 32));
        AssertTampered(() => LineageValidator.Validate(VaultId, Assemble(core2, new[] { link1, link2 })));
    }

    [Fact]
    public void LinkIdentity_IgnoresSignatureBytes()
    {
        var core = CoreFor(1);
        var link = MakeLink(1, Digest(core), ZeroDigest, signerOf: 1);
        var resigned = link with { LinkSignature = Enumerable.Repeat((byte)0xAB, 3405).ToArray() };
        var otherDigest = link with { CoreDigest = Enumerable.Repeat((byte)0xCD, 32).ToArray() };
        Assert.Equal(link.Identity, resigned.Identity);
        Assert.NotEqual(link.Identity, otherDigest.Identity);
    }

    [Fact]
    public void LinkMessage_Length2142WithoutCommit_2174WithCommit()
    {
        var digest = TestBytes.Seq(1, 32);
        var evk = TestBytes.Seq(2, 2049);
        var prev = TestBytes.Seq(3, 32);
        var commit = TestBytes.Seq(4, 32);
        var plain = LinkMessage.Build(VaultId, 7, digest, evk, prev, false, ReadOnlySpan<byte>.Empty);
        var withCommit = LinkMessage.Build(VaultId, 7, digest, evk, prev, true, commit);
        Assert.Equal(2142, plain.Length);
        Assert.Equal(2174, withCommit.Length);

        var expected = Concat(
            "KLLINK4"u8.ToArray(),
            new byte[] { 4 },
            VaultId.ToArray(),
            new byte[] { 7, 0, 0, 0 },
            digest,
            evk,
            prev,
            new byte[] { 1 },
            commit);
        Assert.Equal(expected, withCommit);
        Assert.Equal(0, plain[2141]);
    }

    [Fact]
    public void LinkMessage_CommitPresenceMustMatchReId_Throws()
    {
        var b32 = new byte[32];
        var evk = new byte[2049];
        Assert.Equal(2142, LinkMessage.Build(VaultId, 1, b32, evk, b32, false, ReadOnlySpan<byte>.Empty).Length);
        Assert.Throws<ArgumentException>(() => LinkMessage.Build(VaultId, 1, b32, evk, b32, false, b32));
        Assert.Throws<ArgumentException>(() => LinkMessage.Build(VaultId, 1, b32, evk, b32, true, ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void LinkMessage_EvkNot2049Bytes_Throws()
    {
        var b32 = new byte[32];
        Assert.Throws<ArgumentException>(() => LinkMessage.Build(VaultId, 1, b32, b32, b32, false, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => LinkMessage.Build(VaultId, 1, b32, new byte[2048], b32, false, ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void LineageLink_Create_SignatureVerifiesOverLinkMessage()
    {
        var core = CoreFor(1);
        var link = MakeLink(1, Digest(core), ZeroDigest, signerOf: 1);
        var message = LinkMessage.Build(VaultId, 1, link.CoreDigest, link.EpochVerifyKey, link.PrevCoreDigest, false, ReadOnlySpan<byte>.Empty);
        Assert.True(EpochKeyPair.Verify(Evk(1), message, link.LinkSignature));
    }

    private static void AssertTampered(Action action, string? detail = null)
    {
        var ex = Assert.Throws<VaultFormatException>(action);
        Assert.Equal(FormatError.Tampered, ex.Category);
        if (detail is not null)
        {
            Assert.Equal(detail, ex.Detail);
        }
    }

    private static byte[] RawLink(LineageLink link) => Container(
        0x0001,
        Int(0x0001, link.Epoch),
        Bytes(0x0002, link.CoreDigest),
        Bytes(0x0003, link.EpochVerifyKey),
        Bytes(0x0004, link.PrevCoreDigest),
        Bytes(0x0005, link.LinkSignature));

    private static EpochKeyPair Key(uint epoch) => EpochKeyPair.FromSeeds(TestBytes.Seq((int)epoch * 32, 32), TestBytes.Seq((int)epoch * 64, 64));

    private static byte[] Evk(uint epoch)
    {
        using var key = Key(epoch);
        return key.PublicKey;
    }

    private static Slot DummySlot()
        => PassphraseSlot.Draft(SlotId(1), new byte[32], new KdfParameters(19_456, 2, 1), null).WithWrap(new byte[12], new byte[48]);

    private static byte[] CoreFor(uint epoch, long created = 1_700_000_000_000, bool reId = false, byte[]? commit = null)
        => KeyBlockCodec.EncodeCoreElement(epoch, new VaultTimestamp(created), Evk(epoch), new[] { DummySlot() }, reId, commit ?? Array.Empty<byte>());

    private static byte[] Digest(byte[] coreElement) => CoreDigest.Compute(VaultId, coreElement);

    private static LineageLink MakeLink(uint epoch, byte[] coreDigest, byte[] prev, uint signerOf, uint? evkOf = null, bool reId = false, byte[]? commit = null)
    {
        using var signer = Key(signerOf);
        return LineageLink.Create(VaultId, epoch, coreDigest, Evk(evkOf ?? epoch), prev, reId, commit, signer, new DeterministicRandom("link " + epoch));
    }

    private static (byte[] Core, LineageLink[] Links) ValidChain(uint n)
    {
        var links = new List<LineageLink>();
        var prev = ZeroDigest;
        var core = Array.Empty<byte>();
        for (var epoch = 1u; epoch <= n; epoch++)
        {
            core = CoreFor(epoch);
            var digest = Digest(core);
            links.Add(MakeLink(epoch, digest, prev, signerOf: epoch == 1 ? 1 : epoch - 1));
            prev = digest;
        }

        return (core, links.ToArray());
    }

    private static KeyBlock Assemble(byte[] coreElement, IReadOnlyList<LineageLink> links)
    {
        var bytes = KeyBlockCodec.Encode(coreElement, links, null);
        return KeyBlockCodec.Parse(bytes, new VaultHeader(0, 0, VaultId, (uint)bytes.Length));
    }
}
