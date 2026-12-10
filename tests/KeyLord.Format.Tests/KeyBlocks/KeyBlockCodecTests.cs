// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using Xunit;
using static KeyLord.Format.Tests.KeyBlocks.KeyBlockFixture;

public class KeyBlockCodecTests
{
    private static void AssertCategory(FormatError expected, Action action)
        => Assert.Equal(expected, Assert.Throws<VaultFormatException>(action).Category);

    private static void AssertCorrupt(byte[] keyBlock, ushort flags = 0)
        => AssertCategory(FormatError.Corrupt, () => Parse(keyBlock, flags: flags));

    private static Slot SlotById(KeyBlock block, Id16 id) => block.Core.Slots.Single(s => s.SlotId == id);

    [Fact]
    public void KeyBlock_Simple_ParsesFields()
    {
        var block = Parse(SimpleKeyBlock());
        Assert.Equal(1u, block.Core.Epoch);
        Assert.Equal(1_700_000_000_000, block.Core.Created.UnixMilliseconds);
        Assert.Equal(Enumerable.Repeat((byte)0x77, 2049).ToArray(), block.Core.EpochVerifyKey.ToArray());
        Assert.False(block.Core.ReId);
        Assert.Null(block.Core.IdKeyCommit);
        var slot = Assert.IsType<PassphraseSlot>(Assert.Single(block.Core.Slots));
        Assert.Equal(SlotId(1), slot.SlotId);
        Assert.Equal(SlotTypes.Passphrase, slot.SlotType);
        Assert.Equal(KdfIds.Argon2id, slot.KdfId);
        Assert.Equal(KdfParameters.Default, slot.Kdf);
        Assert.Null(slot.Hint);
        Assert.True(slot.IsUsable);
        Assert.True(slot.CanUnlock);
        Assert.False(slot.IsDraft);
        Assert.Equal(12, slot.WrapNonce.Length);
        Assert.Equal(48, slot.WrappedVdk.Length);
        var link = Assert.Single(block.Lineage);
        Assert.Equal(1u, link.Epoch);
        Assert.Equal(3405, link.LinkSignature.Length);
        Assert.Null(block.Attribution);
        Assert.Empty(block.UnknownElements);
        Assert.Equal(KeyDerivation.KeyBlockId(block.CoreDigest), block.KeyBlockId);
    }

    [Fact]
    public void KeyBlock_Epoch2Pow32_IsCorrupt()
        => AssertCorrupt(Concat(Core(4_294_967_296, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1))));

    [Fact]
    public void KeyBlock_Epoch0_IsCorrupt()
        => AssertCorrupt(Concat(Core(0, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1))));

    [Fact]
    public void KeyBlock_33Slots_IsCorrupt()
    {
        var slots = Enumerable.Range(1, 33).Select(i => PassphraseSlotBytes(SlotId(i))).ToArray();
        AssertCorrupt(Concat(Core(1, slots), Lineage(Link(1))));
    }

    [Fact]
    public void KeyBlock_32Slots_Accepted()
    {
        var slots = Enumerable.Range(1, 32).Select(i => PassphraseSlotBytes(SlotId(i))).ToArray();
        Assert.Equal(32, Parse(Concat(Core(1, slots), Lineage(Link(1)))).Core.Slots.Count);
    }

    [Fact]
    public void KeyBlock_ZeroSlots_IsCorrupt() => AssertCorrupt(Concat(Core(1), Lineage(Link(1))));

    [Fact]
    public void KeyBlock_DuplicateSlotId_IsCorrupt()
        => AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1)), PassphraseSlotBytes(SlotId(1))), Lineage(Link(1))));

    [Fact]
    public void KeyBlock_SlotWithoutWrappedVdk_IsCorrupt()
    {
        var slot = SlotBytes(
            Uuid(0x0001, SlotId(1)),
            Int(0x0002, 1),
            Bytes(0x0003, 12),
            Int(0x0010, 2),
            Bytes(0x0011, 32),
            Int(0x0012, 262_144),
            Int(0x0013, 3),
            Int(0x0014, 1));
        AssertCorrupt(Concat(Core(1, slot), Lineage(Link(1))));
    }

    [Fact]
    public void KeyBlock_WrapNonce11Bytes_IsCorrupt()
    {
        var slot = SlotBytes(Uuid(0x0001, SlotId(1)), Int(0x0002, 7), Bytes(0x0003, 11), Bytes(0x0004, 48));
        AssertCorrupt(Concat(Core(1, slot), Lineage(Link(1))));
    }

    [Fact]
    public void KeyBlock_ReIdWithoutCommit_IsCorrupt()
        => AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1)), Bool(0x0005, true)), Lineage(Link(1))));

    [Fact]
    public void KeyBlock_CommitWithoutReId_IsCorrupt()
    {
        AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1)), Bytes(0x0006, 32)), Lineage(Link(1))));
        AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1)), Bool(0x0005, false), Bytes(0x0006, 32)), Lineage(Link(1))));
    }

    [Fact]
    public void KeyBlock_ReIdWithCommit_Accepted()
    {
        var block = Parse(Concat(
            Core(1, PassphraseSlotBytes(SlotId(1)), Bool(0x0005, true), Bytes(0x0006, 32, 0x66)),
            Lineage(Link(1, Bool(0x0006, true), Bytes(0x0007, 32, 0x66)))));
        Assert.True(block.Core.ReId);
        Assert.Equal(Enumerable.Repeat((byte)0x66, 32).ToArray(), block.Core.IdKeyCommit!.Value.ToArray());
        var link = Assert.Single(block.Lineage);
        Assert.True(link.ReId);
        Assert.Equal(Enumerable.Repeat((byte)0x66, 32).ToArray(), link.IdKeyCommit);
    }

    [Fact]
    public void KeyBlock_LinkCommitWithoutLinkReId_IsCorrupt()
        => AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1, Bytes(0x0007, 32)))));

    [Fact]
    public void KeyBlock_CoreMissing_IsCorrupt() => AssertCorrupt(Lineage(Link(1)));

    [Fact]
    public void KeyBlock_LineageMissing_IsCorrupt() => AssertCorrupt(Core(1, PassphraseSlotBytes(SlotId(1))));

    [Fact]
    public void Parse_1024Links_Accepted_1025Corrupt()
    {
        var core = Core(1, PassphraseSlotBytes(SlotId(1)));
        var links = Enumerable.Range(1, 1025).Select(i => Link(i)).ToArray();
        var accepted = Concat(core, Lineage(links[..1024]));
        Assert.True(accepted.Length <= 8_388_608);
        Assert.Equal(1024, Parse(accepted).Lineage.Count);
        AssertCorrupt(Concat(core, Lineage(links)));
    }

    [Fact]
    public void Parse_EvkOf2048Bytes_Corrupt()
    {
        var core = Container(
            0x0001,
            Int(0x0001, 1),
            Timestamp(0x0002, 1_700_000_000_000),
            Bytes(0x0003, 2048, 0x77),
            PassphraseSlotBytes(SlotId(1)));
        AssertCorrupt(Concat(core, Lineage(Link(1))));
    }

    [Fact]
    public void Parse_LinkSignatureOf64Bytes_Corrupt()
    {
        var link = Container(
            0x0001,
            Int(0x0001, 1),
            Bytes(0x0002, 32, 0x02),
            Bytes(0x0003, EvkLength, 0x03),
            Bytes(0x0004, 32, 0x00),
            Bytes(0x0005, 64, 0x05));
        AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(link)));
    }

    [Fact]
    public void Parse_LinkEvkOf32Bytes_Corrupt()
    {
        var link = Container(
            0x0001,
            Int(0x0001, 1),
            Bytes(0x0002, 32, 0x02),
            Bytes(0x0003, 32, 0x03),
            Bytes(0x0004, 32, 0x00),
            Bytes(0x0005, SignatureLength, 0x05));
        AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(link)));
    }

    [Fact]
    public void Encode_1024Links_Within8MiB_1025Throws()
    {
        var core = Core(1, PassphraseSlotBytes(SlotId(1)));
        var links = Enumerable.Range(1, 1025).Select(i => SampleLink((uint)i)).ToArray();
        var encoded = KeyBlockCodec.Encode(core, links[..1024], null);
        Assert.True(encoded.Length <= 8_388_608);
        Assert.Equal(1024, Parse(encoded).Lineage.Count);
        var ex = Assert.Throws<ArgumentException>(() => KeyBlockCodec.Encode(core, links, null));
        Assert.Contains("1,024 links", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Encode_Over8MiB_Throws()
    {
        var core = Core(1, PassphraseSlotBytes(SlotId(1)), Bytes(0x8001, 8_388_608 - 10_000));
        var fits = KeyBlockCodec.Encode(core, new[] { SampleLink(1) }, null);
        Assert.True(fits.Length <= 8_388_608);
        var oversized = Core(1, PassphraseSlotBytes(SlotId(1)), Bytes(0x8001, 8_388_608));
        var ex = Assert.Throws<InvalidOperationException>(() => KeyBlockCodec.Encode(oversized, new[] { SampleLink(1) }, null));
        Assert.Contains("8 MiB", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_SlotsOutOfOrder_Corrupt()
        => AssertCorrupt(Concat(Core(1, PassphraseSlotBytes(SlotId(2)), PassphraseSlotBytes(SlotId(1))), Lineage(Link(1))));

    [Theory]
    [InlineData("duplicate")]
    [InlineData("gap")]
    public void Encode_BadLinkEpochs_Throws(string kind)
    {
        var core = Core(1, PassphraseSlotBytes(SlotId(1)));
        var links = kind == "duplicate"
            ? new[] { SampleLink(1), SampleLink(2), SampleLink(2) }
            : new[] { SampleLink(1), SampleLink(3) };
        Assert.Throws<ArgumentException>(() => KeyBlockCodec.Encode(core, links, null));
    }

    [Fact]
    public void Parse_KeyBlockUnknownBytes_65536Accepted_65537Corrupt()
    {
        // Complete encodings count: each element is its payload plus the 7-byte header.
        byte[] Build(int lastPayload) => Concat(
            Core(1, PassphraseSlotBytes(SlotId(1))),
            Lineage(Link(1, Bytes(0x8002, 20_000)), Link(2, Bytes(0x8003, lastPayload))),
            Bytes(0x8001, 30_000));

        var accepted = Parse(Build(15_515));
        Assert.Equal(65_536, accepted.UnsignedUnknownBytes);
        AssertCorrupt(Build(15_516));
    }

    [Fact]
    public void Parse_KeyBlockUnknownBytesOverCap_NewerMinor_UnsupportedVersion()
    {
        var bytes = Concat(SimpleKeyBlock(), Bytes(0x8001, 65_537));
        AssertCategory(FormatError.UnsupportedVersion, () => Parse(bytes, formatMinor: 3));
        AssertCategory(FormatError.Corrupt, () => Parse(bytes, formatMinor: 0));
    }

    [Fact]
    public void Parse_CoreUnknownElements_CountTowardTheCap()
    {
        var block = Parse(Concat(
            Core(1, PassphraseSlotBytes(SlotId(1)), Bytes(0x8042, 30_000)),
            Lineage(Link(1))));
        Assert.Equal(30_007, block.UnsignedUnknownBytes);
        Assert.Equal(KeyBlockUnknownLocation.Core, Assert.Single(block.UnsignedUnknownElements).Location);
    }

    [Fact]
    public void KeyBlockSummary_ListsUnsignedUnknownElementsWithLinkEpoch()
    {
        var bytes = Concat(
            Core(1, PassphraseSlotBytes(SlotId(1))),
            Lineage(Link(1, Bytes(0x8002, 10)), Link(2, Bytes(0x8003, 20))),
            Bytes(0x8001, 5));
        var block = Parse(bytes);
        var header = new VaultHeader(0, 0, VaultId, (uint)bytes.Length);
        var summary = new KeyLord.Format.Vaults.KeyBlockSummary(header, new byte[32], bytes, block, LineageVerification.Full);
        Assert.Equal(17 + 27 + 12, summary.UnsignedUnknownBytes);
        Assert.Equal(
            new KeyBlockUnknownElement[]
            {
                new(null, 0x8001, 12),
                new(1, 0x8002, 17, KeyBlockUnknownLocation.Link),
                new(2, 0x8003, 27, KeyBlockUnknownLocation.Link),
            },
            summary.UnsignedUnknownElements.ToArray());
    }

    [Theory]
    [InlineData(949u, false)]
    [InlineData(950u, true)]
    [InlineData(1_024u, true)]
    public void KeyBlockSummary_IsNearEpochCap_ComparesTheCurrentEpoch(uint epoch, bool near)
    {
        var bytes = Concat(Core(epoch, PassphraseSlotBytes(SlotId(1))), Lineage(Link(epoch)));
        var header = new VaultHeader(0, 0, VaultId, (uint)bytes.Length);
        var summary = new KeyLord.Format.Vaults.KeyBlockSummary(header, new byte[32], bytes, Parse(bytes), LineageVerification.Full);
        Assert.Equal(epoch, summary.Epoch);
        Assert.Equal(near, summary.IsNearEpochCap);
    }

    [Theory]
    [InlineData("root")]
    [InlineData("core")]
    [InlineData("slot")]
    [InlineData("lineage")]
    [InlineData("link")]
    [InlineData("attribution")]
    public void Parse_PaddingAnywhere_CountsTowardTheOneCap(string place)
    {
        // The element is 7 header bytes plus the payload, so 65,529 payload bytes fill the cap exactly.
        var flags = place == "attribution" ? (ushort)1 : (ushort)0;
        var accepted = Parse(PaddedKeyBlock(place, 65_529), flags: flags);
        Assert.Equal(65_536, accepted.UnsignedUnknownBytes);
        Assert.Single(accepted.UnsignedUnknownElements);

        var over = PaddedKeyBlock(place, 65_530);
        AssertCategory(FormatError.Corrupt, () => Parse(over, formatMinor: 0, flags: flags));
        AssertCategory(FormatError.UnsupportedVersion, () => Parse(over, formatMinor: 3, flags: flags));
    }

    [Fact]
    public void Parse_PaddingInSeveralPlaces_SharesOneCap()
    {
        var bytes = Concat(
            Core(1, PassphraseSlotBytes(SlotId(1), Bytes(0x8016, 20_000)), Bytes(0x8042, 20_000)),
            Lineage(Link(1, Bytes(0x8002, 20_000)), Bytes(0x8003, 3_000)),
            Container(0x0003, Uuid(0x0001, SlotId(9)), Int(0x0002, 2), Bytes(0x0003, 64), Bytes(0x8005, 3_000)));
        AssertCorrupt(bytes, flags: 1);
        var shared = Parse(
            Concat(
                Core(1, PassphraseSlotBytes(SlotId(1), Bytes(0x8016, 20_000)), Bytes(0x8042, 20_000)),
                Lineage(Link(1, Bytes(0x8002, 20_000)), Bytes(0x8003, 1_000)),
                Container(0x0003, Uuid(0x0001, SlotId(9)), Int(0x0002, 2), Bytes(0x0003, 64), Bytes(0x8005, 1_000))),
            flags: 1);
        Assert.Equal(
            new[]
            {
                KeyBlockUnknownLocation.Core,
                KeyBlockUnknownLocation.Slot,
                KeyBlockUnknownLocation.Lineage,
                KeyBlockUnknownLocation.Link,
                KeyBlockUnknownLocation.Attribution,
            }.OrderBy(static l => l).ToArray(),
            shared.UnsignedUnknownElements.Select(static e => e.Location).OrderBy(static l => l).ToArray());
        Assert.Equal(SlotId(1), shared.UnsignedUnknownElements.Single(static e => e.Location == KeyBlockUnknownLocation.Slot).SlotId);
        Assert.Equal(1u, shared.UnsignedUnknownElements.Single(static e => e.Location == KeyBlockUnknownLocation.Link).LinkEpoch);
    }

    [Fact]
    public void Parse_UnknownSlotTypeIgnorableElements_CountTowardTheCap()
    {
        byte[] Build(int payload) => Concat(
            Core(1, SlotBytes(CommonSlot(SlotId(1), 7), Bytes(0x8072, payload)), PassphraseSlotBytes(SlotId(2))),
            Lineage(Link(1)));

        var accepted = Parse(Build(65_529));
        var listed = Assert.Single(accepted.UnsignedUnknownElements);
        Assert.Equal(KeyBlockUnknownLocation.Slot, listed.Location);
        Assert.Equal(SlotId(1), listed.SlotId);
        Assert.Equal(65_536, accepted.UnsignedUnknownBytes);
        AssertCategory(FormatError.Corrupt, () => Parse(Build(65_530), formatMinor: 0));
        AssertCategory(FormatError.UnsupportedVersion, () => Parse(Build(65_530), formatMinor: 3));
    }

    [Fact]
    public void Parse_UnknownSlotTypeNonIgnorablePayload_DoesNotCount()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 7), Bytes(0x0071, 70_000), Container(0x0072, Bytes(0x8073, 1_000)));
        var block = Parse(Concat(Core(1, slot, PassphraseSlotBytes(SlotId(2))), Lineage(Link(1))));
        Assert.Equal(0, block.UnsignedUnknownBytes);
        Assert.Empty(block.UnsignedUnknownElements);
    }

    [Fact]
    public void Parse_NestedIgnorableElement_CountsOnceWithTheOutermost()
    {
        var nested = Container(0x8001, Bytes(0x8002, 1_000), Bytes(0x8003, 500));
        var block = Parse(Concat(
            Core(1, PassphraseSlotBytes(SlotId(1)), Container(0x8042, Bytes(0x8043, 100))),
            Lineage(Link(1)),
            nested));
        Assert.Equal(2, block.UnsignedUnknownElements.Count);
        Assert.Equal(nested.Length, block.UnsignedUnknownElements.Single(static e => e.Location == KeyBlockUnknownLocation.Root).EncodedLength);
        Assert.Equal(nested.Length + 114, block.UnsignedUnknownBytes);
    }

    private static byte[] PaddedKeyBlock(string place, int payload)
    {
        var padding = Bytes(0x8001, payload);
        return place switch
        {
            "root" => Concat(SimpleKeyBlock(), padding),
            "core" => Concat(Core(1, PassphraseSlotBytes(SlotId(1)), padding), Lineage(Link(1))),
            "slot" => Concat(Core(1, PassphraseSlotBytes(SlotId(1), padding)), Lineage(Link(1))),
            "lineage" => Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1), padding)),
            "link" => Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1, padding))),
            _ => Concat(SimpleKeyBlock(), Container(0x0003, Uuid(0x0001, SlotId(9)), Int(0x0002, 2), Bytes(0x0003, 64), padding)),
        };
    }

    [Fact]
    public void KeyBlock_TrailingBytes_IsCorrupt() => AssertCorrupt(Concat(SimpleKeyBlock(), new byte[] { 0x01, 0x00, 0x01 }));

    [Fact]
    public void KeyBlock_LengthDiffersFromHeader_IsCorrupt()
    {
        var bytes = SimpleKeyBlock();
        AssertCategory(
            FormatError.Corrupt,
            () => KeyBlockCodec.Parse(bytes, new VaultHeader(0, 0, VaultId, (uint)bytes.Length + 1)));
    }

    [Fact]
    public void KeyBlock_RootInReverseOrder_Accepted()
    {
        var block = Parse(Concat(Lineage(Link(1)), Core(1, PassphraseSlotBytes(SlotId(1)))));
        Assert.Equal(1u, block.Core.Epoch);
        Assert.Single(block.Lineage);
    }

    [Fact]
    public void KeyBlock_UnknownCriticalTag_Minor0_IsCorrupt_Minor3_IsUnsupportedVersion()
    {
        var atRoot = Concat(SimpleKeyBlock(), Int(0x0042, 1));
        AssertCategory(FormatError.Corrupt, () => Parse(atRoot, formatMinor: 0));
        AssertCategory(FormatError.UnsupportedVersion, () => Parse(atRoot, formatMinor: 3));

        var inCore = Concat(Core(1, PassphraseSlotBytes(SlotId(1)), Int(0x0042, 1)), Lineage(Link(1)));
        AssertCategory(FormatError.Corrupt, () => Parse(inCore, formatMinor: 0));
        AssertCategory(FormatError.UnsupportedVersion, () => Parse(inCore, formatMinor: 3));
    }

    [Fact]
    public void KeyBlock_UnknownIgnorableTags_ArePreserved()
    {
        var block = Parse(Concat(
            Core(1, PassphraseSlotBytes(SlotId(1), Int(0x8016, 5)), Int(0x8042, 1)),
            Lineage(Link(1, Int(0x8008, 2))),
            Int(0x8001, 3)));
        Assert.Equal((ushort)0x8001, Assert.Single(block.UnknownElements).Tag);
        Assert.Equal((ushort)0x8042, Assert.Single(block.Core.UnknownElements).Tag);
        var slot = Assert.IsType<PassphraseSlot>(Assert.Single(block.Core.Slots));
        Assert.Equal((ushort)0x8016, Assert.Single(slot.UnknownElements).Tag);
        Assert.Equal((ushort)0x8008, Assert.Single(Assert.Single(block.Lineage).UnknownElements).Tag);
    }

    [Fact]
    public void KeyBlock_PassphraseSlotWithUnknownCriticalTag_SlotMalformed_FileReadable()
    {
        var block = Parse(Concat(
            Core(1, PassphraseSlotBytes(SlotId(1), Int(0x0016, 1)), PassphraseSlotBytes(SlotId(2))),
            Lineage(Link(1))));
        var bad = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(1)));
        Assert.True(bad.IsMalformed);
        Assert.True(bad.IsKnownType);
        Assert.Equal(SlotTypes.Passphrase, bad.SlotType);
        Assert.False(bad.CanUnlock);
        Assert.Null(bad.PublicSlotData());
        Assert.IsType<PassphraseSlot>(SlotById(block, SlotId(2)));
    }

    [Fact]
    public void KeyBlock_PassphraseSlotMissingKdfSalt_SlotMalformed_FileReadable()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 1), Int(0x0010, 2), Int(0x0012, 262_144), Int(0x0013, 3), Int(0x0014, 1));
        var block = Parse(Concat(Core(1, slot, PassphraseSlotBytes(SlotId(2))), Lineage(Link(1))));
        Assert.True(Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(1))).IsMalformed);
        Assert.IsType<PassphraseSlot>(SlotById(block, SlotId(2)));
    }

    [Fact]
    public void KeyBlock_KdfSalt15Bytes_SlotMalformed_FileReadable()
    {
        var slot = SlotBytes(
            CommonSlot(SlotId(1), 1),
            Int(0x0010, 2),
            Bytes(0x0011, 15),
            Int(0x0012, 262_144),
            Int(0x0013, 3),
            Int(0x0014, 1));
        var block = Parse(Concat(Core(1, slot), Lineage(Link(1))));
        var opaque = Assert.IsType<OpaqueSlot>(Assert.Single(block.Core.Slots));
        Assert.True(opaque.IsMalformed);
        Assert.False(opaque.CanUnlock);
    }

    [Fact]
    public void KeyBlock_PassphraseHintInvalidUtf8_SlotMalformed_FileReadable()
    {
        var slot = SlotBytes(
            CommonSlot(SlotId(1), 1),
            Int(0x0010, 2),
            Bytes(0x0011, 32),
            Int(0x0012, 262_144),
            Int(0x0013, 3),
            Int(0x0014, 1),
            Element(0x0015, TlvType.String, new byte[] { 0xC0, 0x80 }));
        var block = Parse(Concat(Core(1, slot), Lineage(Link(1))));
        Assert.True(Assert.IsType<OpaqueSlot>(Assert.Single(block.Core.Slots)).IsMalformed);
    }

    [Fact]
    public void KeyBlock_PassphraseOutsideReaderBounds_WellFormedButUnusable()
    {
        var slot = SlotBytes(
            CommonSlot(SlotId(1), 1),
            Int(0x0010, 2),
            Bytes(0x0011, 16),
            Int(0x0012, 262_144),
            Int(0x0013, 11),
            Int(0x0014, 1),
            Str(0x0015, "hint"));
        var block = Parse(Concat(Core(1, slot), Lineage(Link(1))));
        var passphrase = Assert.IsType<PassphraseSlot>(Assert.Single(block.Core.Slots));
        Assert.False(passphrase.IsUsable);
        Assert.False(passphrase.CanUnlock);
        Assert.Equal("hint", passphrase.Hint);
        Assert.Equal(16, passphrase.KdfSalt.Length);
    }

    [Fact]
    public void KeyBlock_X509CertHash31Bytes_SlotMalformed_FileReadable()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 2), Bytes(0x0020, 31), Int(0x0021, 2), Bytes(0x0023, 65));
        var block = Parse(Concat(Core(1, slot, PassphraseSlotBytes(SlotId(2))), Lineage(Link(1))));
        var opaque = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(1)));
        Assert.True(opaque.IsMalformed);
        Assert.Null(opaque.CertSha256);
        Assert.Null(opaque.PublicSlotData());
        Assert.IsType<PassphraseSlot>(SlotById(block, SlotId(2)));
    }

    [Fact]
    public void KeyBlock_X509WrapAlgMismatch_SlotMalformed_FileReadable()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 2), Bytes(0x0020, 32), Int(0x0021, 1), Bytes(0x0023, 65));
        var block = Parse(Concat(Core(1, slot), Lineage(Link(1))));
        Assert.True(Assert.IsType<OpaqueSlot>(Assert.Single(block.Core.Slots)).IsMalformed);
    }

    [Fact]
    public void KeyBlock_WellFormedKnownTypes_HavePublicSlotData()
    {
        var x509 = SlotBytes(CommonSlot(SlotId(1), 2), Bytes(0x0020, 32, 0xA1), Int(0x0021, 1), Bytes(0x0022, 384, 0xA2));
        var device = SlotBytes(CommonSlot(SlotId(2), 3), Bytes(0x0030, 32, 0xB1), Int(0x0021, 2), Bytes(0x0023, 65, 0xB2));
        var pgp = SlotBytes(CommonSlot(SlotId(3), 4), Bytes(0x0040, 20, 0xC1), Bytes(0x0041, 100, 0xC2));
        var block = Parse(Concat(Core(1, x509, device, pgp), Lineage(Link(1))));

        var a = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(1)));
        Assert.False(a.IsMalformed);
        Assert.Equal(Enumerable.Repeat((byte)0xA1, 32).ToArray(), a.CertSha256!.Value.ToArray());
        Assert.Equal(
            Concat(Lp(Fill(0xA1, 32)), U64(1), Lp(Fill(0xA2, 384))),
            a.PublicSlotData());

        var b = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(2)));
        Assert.Equal(Enumerable.Repeat((byte)0xB1, 32).ToArray(), b.SpkiSha256!.Value.ToArray());
        Assert.Equal(
            Concat(Lp(Fill(0xB1, 32)), U64(2), Lp(Fill(0xB2, 65))),
            b.PublicSlotData());

        var c = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(3)));
        Assert.Equal(Concat(Lp(Fill(0xC1, 20)), Lp(Fill(0xC2, 100))), c.PublicSlotData());
        Assert.False(c.CanUnlock);
    }

    [Fact]
    public void KeyBlock_PgpMessageOverLimit_SlotMalformed()
    {
        var pgp = SlotBytes(CommonSlot(SlotId(1), 4), Bytes(0x0040, 20), Bytes(0x0041, 16_385));
        var block = Parse(Concat(Core(1, pgp), Lineage(Link(1))));
        Assert.True(Assert.IsType<OpaqueSlot>(Assert.Single(block.Core.Slots)).IsMalformed);
    }

    [Fact]
    public void KeyBlock_UnknownSlotType7_KeepsCriticalElements_CannotUnlock()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 7), Int(0x0070, 5), Bytes(0x0071, 3, 0x99));
        var block = Parse(Concat(Core(1, slot), Lineage(Link(1))));
        var opaque = Assert.IsType<OpaqueSlot>(Assert.Single(block.Core.Slots));
        Assert.Equal(7, opaque.SlotType);
        Assert.False(opaque.IsKnownType);
        Assert.False(opaque.IsMalformed);
        Assert.False(opaque.CanUnlock);
        Assert.Null(opaque.PublicSlotData());
        Assert.Equal(new ushort[] { 0x0070, 0x0071 }, opaque.UnknownElements.Select(e => e.Tag).ToArray());

        var reencoded = KeyBlockCodec.EncodeCoreElement(
            block.Core.Epoch, block.Core.Created, block.Core.EpochVerifyKey.Span, block.Core.Slots, false, default);
        Assert.Equal(block.Core.EncodedElement.ToArray(), reencoded);
    }

    [Fact]
    public void KeyBlock_UnknownSlotTypeInvalidString_SlotUnusable_FileReadable()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 7), Element(0x0070, TlvType.String, new byte[] { 0xFF }));
        AssertUnusableSlotKeptExactly(slot, 7);
    }

    [Fact]
    public void KeyBlock_KdfIdAs4ByteInt64_SlotUnusable_FileReadable()
    {
        var slot = SlotBytes(
            CommonSlot(SlotId(1), 1),
            Element(0x0010, TlvType.Int64, new byte[] { 2, 0, 0, 0 }),
            Bytes(0x0011, 32),
            Int(0x0012, 262_144),
            Int(0x0013, 3),
            Int(0x0014, 1));
        AssertUnusableSlotKeptExactly(slot, 1);
    }

    [Fact]
    public void KeyBlock_BoolValue2InKnownTypeSlot_SlotUnusable_FileReadable()
    {
        var slot = SlotBytes(
            CommonSlot(SlotId(1), 4),
            Bytes(0x0040, 20),
            Bytes(0x0041, 10),
            Element(0x8042, TlvType.Bool, new byte[] { 0x02 }));
        AssertUnusableSlotKeptExactly(slot, 4);
    }

    [Fact]
    public void KeyBlock_BoolValue2InUnknownTypeSlot_SlotUnusable_FileReadable()
    {
        var slot = SlotBytes(CommonSlot(SlotId(1), 7), Element(0x0070, TlvType.Bool, new byte[] { 0x02 }));
        AssertUnusableSlotKeptExactly(slot, 7);
    }

    [Fact]
    public void KeyBlock_CommonSlotId15Bytes_IsCorrupt()
    {
        var slot = SlotBytes(
            Element(0x0001, TlvType.Uuid, new byte[15]),
            Int(0x0002, 1),
            Bytes(0x0003, 12),
            Bytes(0x0004, 48));
        AssertCorrupt(Concat(Core(1, slot, PassphraseSlotBytes(SlotId(2))), Lineage(Link(1))));
    }

    [Fact]
    public void KeyBlock_CommonSlotTypeBadLength_IsCorrupt()
    {
        var slot = SlotBytes(
            Uuid(0x0001, SlotId(1)),
            Element(0x0002, TlvType.Int64, new byte[] { 7 }),
            Bytes(0x0003, 12),
            Bytes(0x0004, 48));
        AssertCorrupt(Concat(Core(1, slot), Lineage(Link(1))));
    }

    [Fact]
    public void KeyBlock_UnknownCriticalTagInLinkLineageOrAttribution_DependsOnMinor()
    {
        var inLink = Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1, Int(0x0042, 1))));
        var inLineage = Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1), Int(0x0042, 1)));
        var inAttribution = Concat(
            SimpleKeyBlock(),
            Container(0x0003, Uuid(0x0001, SlotId(9)), Int(0x0002, 2), Bytes(0x0003, 64), Int(0x0042, 1)));
        foreach (var bytes in new[] { inLink, inLineage, inAttribution })
        {
            AssertCategory(FormatError.Corrupt, () => Parse(bytes, formatMinor: 0, flags: bytes == inAttribution ? (ushort)1 : (ushort)0));
            AssertCategory(FormatError.UnsupportedVersion, () => Parse(bytes, formatMinor: 3, flags: bytes == inAttribution ? (ushort)1 : (ushort)0));
        }
    }

    [Fact]
    public void KeyBlock_AttributionMissingChild_IsCorrupt()
    {
        AssertCorrupt(Concat(SimpleKeyBlock(), Container(0x0003, Uuid(0x0001, SlotId(9)), Int(0x0002, 2))), flags: 1);
        AssertCorrupt(Concat(SimpleKeyBlock(), Container(0x0003, Uuid(0x0001, SlotId(9)), Bytes(0x0003, 64))), flags: 1);
        AssertCorrupt(Concat(SimpleKeyBlock(), Container(0x0003, Int(0x0002, 2), Bytes(0x0003, 64))), flags: 1);
    }

    private static void AssertUnusableSlotKeptExactly(byte[] badSlot, long slotType)
    {
        var block = Parse(Concat(Core(1, badSlot, PassphraseSlotBytes(SlotId(2))), Lineage(Link(1))));
        var opaque = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(1)));
        Assert.Equal(slotType, opaque.SlotType);
        Assert.True(opaque.IsMalformed);
        Assert.False(opaque.CanUnlock);
        Assert.Null(opaque.PublicSlotData());
        Assert.IsType<PassphraseSlot>(SlotById(block, SlotId(2)));

        var reencoded = KeyBlockCodec.EncodeCoreElement(
            block.Core.Epoch, block.Core.Created, block.Core.EpochVerifyKey.Span, block.Core.Slots, false, default);
        Assert.Equal(block.Core.EncodedElement.ToArray(), reencoded);
    }

    [Fact]
    public void KeyBlock_AttributionFlagMismatch_IsCorrupt()
    {
        AssertCorrupt(SimpleKeyBlock(), flags: 1);
        AssertCorrupt(Concat(SimpleKeyBlock(), Attribution()), flags: 0);
        var block = Parse(Concat(SimpleKeyBlock(), Attribution()), flags: 1);
        Assert.Equal((ushort)0x0003, block.Attribution!.Tag);
    }

    [Fact]
    public void CoreDigest_IsOverRawCoreBytes_NotReencoding()
    {
        // Created before Epoch: valid for readers, but not the canonical order.
        var core = Container(
            0x0001,
            Timestamp(0x0002, 1_700_000_000_000),
            Int(0x0001, 1),
            Bytes(0x0003, EvkLength, 0x77),
            PassphraseSlotBytes(SlotId(1)));
        var block = Parse(Concat(core, Lineage(Link(1))));

        var expected = SHA256.HashData(Concat(Encoding.ASCII.GetBytes("KLCORE4"), new byte[] { 4 }, VaultId.ToArray(), core));
        Assert.Equal(expected, block.CoreDigest);
        Assert.Equal(expected, CoreDigest.Compute(VaultId, core));
        Assert.Equal(core, block.Core.EncodedElement.ToArray());

        var canonical = KeyBlockCodec.EncodeCoreElement(
            block.Core.Epoch, block.Core.Created, block.Core.EpochVerifyKey.Span, block.Core.Slots, false, default);
        Assert.NotEqual(core, canonical);
        Assert.NotEqual(expected, CoreDigest.Compute(VaultId, canonical));
    }

    [Fact]
    public void EncodeCoreElement_IsCanonical_AndSortsSlotsByRawId()
    {
        var low = Id16.Parse("01000000-0000-4000-8000-000000000000");
        var high = Id16.Parse("ff000000-0000-4000-8000-000000000000");
        var slots = new Slot[] { Draft(high).WithWrap(Fill(1, 12), Fill(2, 48)), Draft(low).WithWrap(Fill(3, 12), Fill(4, 48)) };
        var evk = Fill(0x77, EvkLength);
        var created = new VaultTimestamp(1_700_000_000_000);
        var core = KeyBlockCodec.EncodeCoreElement(5, created, evk, slots, false, default);
        var block = Parse(KeyBlockCodec.Encode(core, new[] { SampleLink(1) }, null));
        Assert.Equal(new[] { low, high }, block.Core.Slots.Select(s => s.SlotId).ToArray());
        Assert.Equal(core, KeyBlockCodec.EncodeCoreElement(5, created, evk, block.Core.Slots, false, default));
        Assert.Equal(KeyBlockCodec.Encode(core, new[] { SampleLink(1) }, null), block.Encoded.ToArray());
    }

    [Fact]
    public void Encode_KeyBlock_RoundTripsLineageAndAttribution()
    {
        var slot = Draft(SlotId(1)).WithWrap(Fill(1, 12), Fill(2, 48));
        var commit = Fill(0x5C, 32);
        var core = KeyBlockCodec.EncodeCoreElement(2, new VaultTimestamp(1), Fill(0x77, EvkLength), new Slot[] { slot }, true, commit);
        var attribution = Parse(Concat(SimpleKeyBlock(), Attribution()), flags: 1).Attribution;
        var links = new[] { SampleLink(2) with { ReId = true, IdKeyCommit = commit }, SampleLink(1) };
        var encoded = KeyBlockCodec.Encode(core, links, attribution);
        var block = Parse(encoded, flags: 1);
        Assert.True(block.Core.ReId);
        Assert.Equal(commit, block.Core.IdKeyCommit!.Value.ToArray());
        Assert.Equal(new uint[] { 1, 2 }, block.Lineage.Select(l => l.Epoch).ToArray());
        Assert.True(block.Lineage[1].ReId);
        Assert.Equal(commit, block.Lineage[1].IdKeyCommit);
        Assert.Equal(links[1].Identity, block.Lineage[0].Identity);
        Assert.Equal(encoded, KeyBlockCodec.Encode(block.Core.EncodedElement.Span, block.Lineage, block.Attribution));
    }

    [Fact]
    public void LineageLink_Identity_IgnoresSignature()
    {
        var a = SampleLink(1);
        var b = a with { LinkSignature = Fill(0xEE, SignatureLength) };
        var c = a with { PrevCoreDigest = Fill(0x01, 32) };
        Assert.Equal(a.Identity, b.Identity);
        Assert.NotEqual(a.Identity, c.Identity);
    }

    [Fact]
    public void PassphrasePublicSlotData_Layout()
    {
        var salt = TestBytes.Seq(1, 32);
        var slot = PassphraseSlot.Draft(SlotId(1), salt, new KdfParameters(65_536, 4, 2), "H\u00e9");
        var expected = Concat(U64(2), Lp(salt), U64(65_536), U64(4), U64(2), Lp(new byte[] { 0x48, 0xC3, 0xA9 }));
        Assert.Equal(expected, slot.PublicSlotData());
    }

    [Fact]
    public void PassphrasePublicSlotData_NoHint_EndsWith00000000()
    {
        var data = PassphraseSlot.Draft(SlotId(1), TestBytes.Seq(1, 32), KdfParameters.Default, null).PublicSlotData()!;
        Assert.Equal(8 + 4 + 32 + 24 + 4, data.Length);
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, data[^4..]);
    }

    [Fact]
    public void PassphraseSlot_DraftAndWrapped_SamePublicSlotData()
    {
        var draft = Draft(SlotId(1));
        Assert.True(draft.IsDraft);
        Assert.False(draft.CanUnlock);
        Assert.Equal(0, draft.WrapNonce.Length);
        var wrapped = draft.WithWrap(Fill(1, 12), Fill(2, 48));
        Assert.False(wrapped.IsDraft);
        Assert.Equal(draft.SlotId, wrapped.SlotId);
        Assert.Equal(draft.PublicSlotData(), wrapped.PublicSlotData());
    }

    [Fact]
    public void EncodeCoreElement_DraftSlot_Throws()
        => Assert.Throws<InvalidOperationException>(
            () => KeyBlockCodec.EncodeCoreElement(1, new VaultTimestamp(0), Fill(0x77, EvkLength), new Slot[] { Draft(SlotId(1)) }, false, default));

    [Fact]
    public void OpaqueSlotCreate_Type2_RoundTripsThroughParse()
    {
        var created = OpaqueSlot.Create(
            SlotId(2),
            SlotTypes.X509,
            new[] { TlvElement.OfBytes(0x0020, Fill(0xA1, 32)), TlvElement.OfInt64(0x0021, 2), TlvElement.OfBytes(0x0023, Fill(0xA3, 65)) },
            Fill(1, 12),
            Fill(2, 48));
        Assert.False(created.IsMalformed);
        Assert.True(created.IsKnownType);
        var passphrase = Draft(SlotId(1)).WithWrap(Fill(3, 12), Fill(4, 48));
        var core = KeyBlockCodec.EncodeCoreElement(1, new VaultTimestamp(0), Fill(0x77, EvkLength), new Slot[] { created, passphrase }, false, default);
        var block = Parse(KeyBlockCodec.Encode(core, new[] { SampleLink(1) }, null));

        var parsed = Assert.IsType<OpaqueSlot>(SlotById(block, SlotId(2)));
        Assert.False(parsed.IsMalformed);
        Assert.Equal(SlotTypes.X509, parsed.SlotType);
        Assert.Equal(created.PublicSlotData(), parsed.PublicSlotData());
        Assert.Equal(created.CertSha256!.Value.ToArray(), parsed.CertSha256!.Value.ToArray());
        Assert.Equal(Fill(1, 12), parsed.WrapNonce.ToArray());
        Assert.Equal(Fill(2, 48), parsed.WrappedVdk.ToArray());
        Assert.Equal(core, KeyBlockCodec.EncodeCoreElement(1, new VaultTimestamp(0), Fill(0x77, EvkLength), block.Core.Slots, false, default));
    }

    [Fact]
    public void OpaqueSlotCreate_Type7_IsUnknownType()
    {
        var created = OpaqueSlot.Create(SlotId(3), 7, new[] { TlvElement.OfInt64(0x0070, 1) }, Fill(1, 12), Fill(2, 48));
        Assert.False(created.IsKnownType);
        Assert.False(created.IsMalformed);
        Assert.Null(created.PublicSlotData());
    }

    [Fact]
    public void KdfParameters_Bounds()
    {
        Assert.True(KdfParameters.Default.IsAllowedForWriters);
        Assert.True(KdfParameters.WriterMinimum.IsAllowedForWriters);
        Assert.True(new KdfParameters(19_456, 2, 1).IsWithinReaderBounds);
        Assert.False(new KdfParameters(19_456, 2, 1).IsAllowedForWriters);
        Assert.False(new KdfParameters(19_455, 2, 1).IsWithinReaderBounds);
        Assert.False(new KdfParameters(2_097_153, 3, 1).IsWithinReaderBounds);
        Assert.False(new KdfParameters(65_536, 3, 5).IsWithinReaderBounds);
        Assert.False(new KdfParameters(65_536, 3, 0).IsWithinReaderBounds);
        Assert.False(new KdfParameters(65_536, 2, 1).IsAllowedForWriters);
    }

    internal static PassphraseSlot Draft(Id16 id) => PassphraseSlot.Draft(id, TestBytes.Seq(1, 32), KdfParameters.Default, null);

    internal static byte[] Fill(byte value, int count) => Enumerable.Repeat(value, count).ToArray();

    internal static byte[] U64(long value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return bytes;
    }

    internal static byte[] Lp(byte[] value)
    {
        var bytes = new byte[4 + value.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, (uint)value.Length);
        value.CopyTo(bytes, 4);
        return bytes;
    }

    private static LineageLink SampleLink(uint epoch)
        => new(epoch, Fill(0x02, 32), Fill(0x03, EvkLength), Fill(0x00, 32), Fill(0x05, SignatureLength), false, null);
}
