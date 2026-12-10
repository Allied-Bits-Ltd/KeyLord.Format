// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using Xunit;
using static KeyLord.Format.Tests.KeyBlocks.KeyBlockFixture;

public class KeyBlockBuilderTests
{
    private static readonly VaultTimestamp Created = new(1_700_000_000_000);
    private static readonly KdfParameters TestKdf = new(19_456, 2, 1);

    [Fact]
    public void Builder_Genesis_SelfSignedLink_ParsesAndValidates()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var built = BuildGenesis(vdk);

        var parsed = KeyBlockCodec.Parse(built.KeyBlockBytes, built.Header);
        LineageValidator.Validate(VaultId, parsed);
        Assert.Equal(1u, built.Keys.Epoch);
        Assert.Equal(VaultId, built.Header.VaultId);
        Assert.Equal((uint)built.KeyBlockBytes.Length, built.Header.KeyBlockLength);
        Assert.Equal(built.KeyBlockBytes, parsed.Encoded.ToArray());
        Assert.Equal(1u, parsed.Core.Epoch);
        Assert.Equal(Created, parsed.Core.Created);
        Assert.False(parsed.Core.ReId);

        var link = Assert.Single(parsed.Lineage);
        Assert.Equal(new byte[32], link.PrevCoreDigest);
        Assert.Equal(parsed.CoreDigest, link.CoreDigest);
        Assert.Equal(built.Keys.EpochKey.PublicKey, link.EpochVerifyKey);
        var message = LinkMessage.Build(VaultId, 1, link.CoreDigest, link.EpochVerifyKey, link.PrevCoreDigest, false, ReadOnlySpan<byte>.Empty);
        Assert.True(EpochKeyPair.Verify(link.EpochVerifyKey, message, link.LinkSignature));
    }

    [Fact]
    public void Builder_Epoch2_SignedByPreviousEpochKey_Validates()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk2 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        using var next = KeyBlockBuilder.Build(VaultId, 2, Created, vdk2, DummySlots, genesis.KeyBlock.Lineage, genesis.Keys.EpochKey, reId: false, Random());

        LineageValidator.Validate(VaultId, KeyBlockCodec.Parse(next.KeyBlockBytes, next.Header));
        Assert.Equal(2u, next.Keys.Epoch);
        Assert.Equal(2, next.KeyBlock.Lineage.Count);
        Assert.Equal(genesis.KeyBlock.Lineage[0].Identity, next.KeyBlock.Lineage[0].Identity);

        var link2 = next.KeyBlock.Lineage[1];
        Assert.Equal(genesis.KeyBlock.CoreDigest, link2.PrevCoreDigest);
        var message = LinkMessage.Build(VaultId, 2, link2.CoreDigest, link2.EpochVerifyKey, link2.PrevCoreDigest, false, ReadOnlySpan<byte>.Empty);
        Assert.True(EpochKeyPair.Verify(genesis.Keys.EpochKey.PublicKey, message, link2.LinkSignature));
        Assert.False(EpochKeyPair.Verify(next.Keys.EpochKey.PublicKey, message, link2.LinkSignature));
    }

    [Fact]
    public void Builder_CarriedUnknownsWithin64KiB_Written()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk2 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        var links = genesis.KeyBlock.Lineage.Select(static l => l with { UnknownElements = [TlvElement.OfBytes(0x8003, new byte[] { 3 })] }).ToArray();
        TlvElement[] root = [TlvElement.OfBytes(0x8001, new byte[] { 1 })];
        TlvElement[] lineage = [TlvElement.OfBytes(0x8002, new byte[] { 2 })];

        using var next = KeyBlockBuilder.Build(VaultId, 2, Created, vdk2, DummySlots, links, genesis.Keys.EpochKey, reId: false, Random(), rootUnknownElements: root, lineageUnknownElements: lineage);

        Assert.False(next.UnknownsDropped);
        Assert.Equal(TlvEncoder.Encode(root), TlvEncoder.Encode(next.KeyBlock.UnknownElements));
        Assert.Equal(TlvEncoder.Encode(lineage), TlvEncoder.Encode(next.KeyBlock.LineageUnknownElements));
        Assert.Single(next.KeyBlock.Lineage[0].UnknownElements);
        Assert.Empty(next.KeyBlock.Lineage[1].UnknownElements);
        Assert.Equal(3, next.KeyBlock.UnsignedUnknownElements.Count);
    }

    [Fact]
    public void Builder_CarriedUnknownsOver64KiB_AllDropped()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk2 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        var links = genesis.KeyBlock.Lineage.Select(static l => l with { UnknownElements = [TlvElement.OfBytes(0x8003, new byte[1])] }).ToArray();
        TlvElement[] root = [TlvElement.OfBytes(0x8001, new byte[FormatLimits.MaxKeyBlockIgnorableBytes - 7 - 8 + 1])];

        using var next = KeyBlockBuilder.Build(VaultId, 2, Created, vdk2, DummySlots, links, genesis.Keys.EpochKey, reId: false, Random(), rootUnknownElements: root);

        Assert.True(next.UnknownsDropped);
        Assert.Empty(next.KeyBlock.UnsignedUnknownElements);
        LineageValidator.Validate(VaultId, next.KeyBlock);
    }

    [Fact]
    public void Builder_CriticalExtraRootElement_Throws()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        Assert.Throws<ArgumentException>(
            () => KeyBlockBuilder.Build(VaultId, 1, Created, vdk, DummySlots, [], null, reId: false, Random(), rootUnknownElements: [TlvElement.OfBytes(0x0009, new byte[] { 1 })]));
    }

    [Fact]
    public void Builder_ReId_SetsCoreAndLinkIdKeyCommitFromNewEpochIdKey()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk2 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        using var next = KeyBlockBuilder.Build(VaultId, 2, Created, vdk2, DummySlots, genesis.KeyBlock.Lineage, genesis.Keys.EpochKey, reId: true, Random());

        using var idKey = KeyDerivation.IdKey(vdk2.Span, VaultId, 2);
        var expected = KeyDerivation.IdKeyCommit(idKey.Span);
        Assert.True(next.KeyBlock.Core.ReId);
        Assert.Equal(expected, next.KeyBlock.Core.IdKeyCommit!.Value.ToArray());
        var link2 = next.KeyBlock.Lineage[1];
        Assert.True(link2.ReId);
        Assert.Equal(expected, link2.IdKeyCommit);
        Assert.False(next.KeyBlock.Lineage[0].ReId);
        LineageValidator.Validate(VaultId, next.KeyBlock);
    }

    [Fact]
    public void Builder_SlotContextReceivesEvkAndBorrowedVdk()
    {
        var vdkBytes = TestBytes.Seq(0x10, 32);
        using var vdk = SecretBuffer.CopyOf(vdkBytes);
        SlotBuildContext? seen = null;
        using var built = KeyBlockBuilder.Build(
            VaultId,
            1,
            Created,
            vdk,
            ctx =>
            {
                seen = ctx;
                return new Slot[]
                {
                    PassphraseSlot.Create(SlotId(1), "pw", null, TestKdf, ctx.Vdk, ctx.VaultId, ctx.Epoch, ctx.EpochVerifyKey.Span, new DeterministicRandom("s"), null, WriterCheckBypass.KdfMinimum),
                };
            },
            Array.Empty<LineageLink>(),
            previousEpochKey: null,
            reId: false,
            Random());

        Assert.NotNull(seen);
        Assert.Equal(VaultId, seen.VaultId);
        Assert.Equal(1u, seen.Epoch);
        Assert.Equal(built.Keys.EpochKey.PublicKey, seen.EpochVerifyKey.ToArray());
        Assert.Same(vdk, seen.Vdk);
        Assert.NotSame(vdk, built.Keys.Vdk);
        Assert.Equal(vdkBytes, vdk.Span.ToArray());
        Assert.Equal(vdkBytes, built.Keys.Vdk.Span.ToArray());

        var slot = Assert.IsType<PassphraseSlot>(Assert.Single(built.KeyBlock.Core.Slots));
        using var unwrapped = slot.TryUnwrapVdk("pw", VaultId, 1, built.KeyBlock.Core.EpochVerifyKey.Span, Argon2id.Derive);
        Assert.NotNull(unwrapped);
        Assert.Equal(vdkBytes, unwrapped.Span.ToArray());
    }

    [Fact]
    public void Builder_LinkSignatureIsHedgedWithSuppliedRandom()
    {
        using var vdk = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var first = BuildGenesis(vdk);
        using var same = BuildGenesis(vdk);
        using var other = KeyBlockBuilder.Build(
            VaultId, 1, Created, vdk, DummySlots, Array.Empty<LineageLink>(), previousEpochKey: null, reId: false, new DeterministicRandom("other"));

        Assert.Equal(first.KeyBlockBytes, same.KeyBlockBytes);
        var signature = first.KeyBlock.Lineage[0].LinkSignature;
        var otherSignature = other.KeyBlock.Lineage[0].LinkSignature;
        Assert.Equal(3405, signature.Length);
        Assert.Equal(first.KeyBlock.Lineage[0].Identity, other.KeyBlock.Lineage[0].Identity);
        Assert.NotEqual(signature[..3309], otherSignature[..3309]);
        Assert.Equal(signature[3309..], otherSignature[3309..]);
    }

    [Fact]
    public void Builder_Epoch2WithoutPreviousKey_Throws()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk2 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        Assert.Throws<ArgumentNullException>(
            () => KeyBlockBuilder.Build(VaultId, 2, Created, vdk2, DummySlots, genesis.KeyBlock.Lineage, null, reId: false, Random()));
    }

    [Fact]
    public void Builder_PreviousKeyNotPreviousEpoch_Throws()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk2 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        using var stranger = EpochKeyPair.FromSeeds(TestBytes.Seq(0x90, 32), TestBytes.Seq(0x90, 64));
        Assert.Throws<ArgumentException>(
            () => KeyBlockBuilder.Build(VaultId, 2, Created, vdk2, DummySlots, genesis.KeyBlock.Lineage, stranger, reId: false, Random()));
    }

    [Fact]
    public void Builder_LinksDoNotEndAtPreviousEpoch_Throws()
    {
        using var vdk1 = SecretBuffer.CopyOf(TestBytes.Seq(0x10, 32));
        using var vdk3 = SecretBuffer.CopyOf(TestBytes.Seq(0x60, 32));
        using var genesis = BuildGenesis(vdk1);
        Assert.Throws<ArgumentException>(
            () => KeyBlockBuilder.Build(VaultId, 3, Created, vdk3, DummySlots, genesis.KeyBlock.Lineage, genesis.Keys.EpochKey, reId: false, Random()));
    }

    private static IReadOnlyList<Slot> DummySlots(SlotBuildContext context)
        => new Slot[] { PassphraseSlot.Draft(SlotId(1), new byte[32], TestKdf, null).WithWrap(new byte[12], new byte[48]) };

    private static BuiltKeyBlock BuildGenesis(SecretBuffer vdk)
        => KeyBlockBuilder.Build(VaultId, 1, Created, vdk, DummySlots, Array.Empty<LineageLink>(), previousEpochKey: null, reId: false, Random());

    private static DeterministicRandom Random() => new("key block builder");
}
