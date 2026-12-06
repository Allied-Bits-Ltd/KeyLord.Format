// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Buffers.Binary;
using System.Security.Cryptography;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class ManifestTests
{
    private const ushort InfoTag = 0x0001;
    private const ushort DigestTag = 0x0002;
    private const ushort ObjectsTag = 0x0003;
    private const ushort RefTag = 0x0001;
    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);

    private static Id16 IdOf(int n)
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(12), (uint)n);
        return Id16.FromBytes(bytes);
    }

    private static TlvElement Ref(Id16 objectId, int changeLength = 16, int digestLength = 32) =>
        TlvElement.OfContainer(RefTag, new[]
        {
            TlvElement.OfId(0x0001, TlvType.Uuid, objectId),
            TlvElement.OfBytes(0x0002, new byte[changeLength]),
            TlvElement.OfBytes(0x0003, new byte[digestLength]),
        });

    private static List<TlvElement> InfoChildren() => new()
    {
        TlvElement.OfInt64(0x0001, 7),
        TlvElement.OfTimestamp(0x0002, Stamp),
        TlvElement.OfString(0x0003, "writer 1.0"),
        TlvElement.OfId(0x0004, TlvType.Uuid, Device),
    };

    private static List<TlvElement> Root(IEnumerable<TlvElement> objects, int digestLength = 32) => new()
    {
        TlvElement.OfContainer(InfoTag, InfoChildren()),
        TlvElement.OfBytes(DigestTag, new byte[digestLength]),
        TlvElement.OfContainer(ObjectsTag, objects),
    };

    private static byte[] Seal(List<TlvElement> root, bool padding = true, byte paddingByte = 0)
    {
        if (padding)
        {
            var pad = Padding.Create(TlvEncoder.EncodedLength(root), FormatLimits.MaxManifestPlaintextLength);
            root.Add(paddingByte == 0 ? pad : TlvElement.OfBytes(Padding.Tag, Enumerable.Repeat(paddingByte, pad.Value.Length).ToArray()));
        }

        return TlvEncoder.Encode(root);
    }

    private static Manifest Sample(int count)
    {
        var entries = Enumerable.Range(1, count)
            .Select(static i => new ManifestEntry(IdOf(i), IdOf(i + 1_000_000), SHA256.HashData(BitConverter.GetBytes(i))))
            .ToArray();
        return new Manifest(
            new ManifestInfo(7, Stamp, "writer 1.0", Device, "My vault"),
            SHA256.HashData([1, 2, 3]),
            entries,
            []);
    }

    private static void AssertCorrupt(Action action)
    {
        var ex = Assert.Throws<VaultFormatException>(action);
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void RoundTrip_KeepsFieldsAndEntries()
    {
        var original = Sample(5);
        var decoded = ManifestCodec.Decode(ManifestCodec.Encode(original), 0);
        Assert.Equal(original.Info, decoded.Info);
        Assert.Equal(original.KeyBlockDigest.ToArray(), decoded.KeyBlockDigest.ToArray());
        Assert.Equal(5, decoded.Objects.Count);
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(original.Objects[i].ObjectId, decoded.Objects[i].ObjectId);
            Assert.Equal(original.Objects[i].ChangeId, decoded.Objects[i].ChangeId);
            Assert.Equal(original.Objects[i].SealedDigest.ToArray(), decoded.Objects[i].SealedDigest.ToArray());
        }
    }

    [Fact]
    public void RoundTrip_WithoutVaultName_KeepsItNull()
    {
        var original = Sample(1);
        original = original with { Info = original.Info with { VaultName = null } };
        var decoded = ManifestCodec.Decode(ManifestCodec.Encode(original), 0);
        Assert.Null(decoded.Info.VaultName);
    }

    [Fact]
    public void RoundTrip_KeepsUnknownIgnorableElements()
    {
        var extra = TlvElement.OfBytes(0x8010, new byte[] { 9, 8, 7 });
        var root = Root([Ref(IdOf(1))]);
        root.Add(extra);
        var decoded = ManifestCodec.Decode(Seal(root), 0);
        Assert.Single(decoded.UnknownElements);
        Assert.Equal(0x8010, decoded.UnknownElements[0].Tag);

        var again = ManifestCodec.Decode(ManifestCodec.Encode(decoded), 0);
        Assert.Single(again.UnknownElements);
        Assert.Equal(new byte[] { 9, 8, 7 }, again.UnknownElements[0].Value.ToArray());
    }

    [Fact]
    public void RoundTrip_KeepsUnknownIgnorableElementsInVaultInfo()
    {
        var info = InfoChildren();
        info.Add(TlvElement.OfBytes(0x8010, new byte[] { 4, 5, 6 }));
        var root = new List<TlvElement>
        {
            TlvElement.OfContainer(InfoTag, info),
            TlvElement.OfBytes(DigestTag, new byte[32]),
            TlvElement.OfContainer(ObjectsTag, [Ref(IdOf(1))]),
        };
        var bytes = Seal(root);
        var decoded = ManifestCodec.Decode(bytes, 0);
        Array.Clear(bytes);
        Assert.Single(decoded.Info.UnknownElements);
        Assert.Equal(new byte[] { 4, 5, 6 }, decoded.Info.UnknownElements[0].Value.ToArray());

        var again = ManifestCodec.Decode(ManifestCodec.Encode(decoded), 0);
        Assert.Single(again.Info.UnknownElements);
        Assert.Equal(0x8010, again.Info.UnknownElements[0].Tag);
        Assert.Equal(new byte[] { 4, 5, 6 }, again.Info.UnknownElements[0].Value.ToArray());
    }

    [Fact]
    public void Encode_EmitsUnknownElementsInAscendingTagOrder()
    {
        var m = Sample(1);
        m = m with
        {
            Info = m.Info with { UnknownElements = [TlvElement.OfBytes(0x8030, new byte[1]), TlvElement.OfBytes(0x8010, new byte[1])] },
            UnknownElements = [TlvElement.OfBytes(0x8030, new byte[1]), TlvElement.OfBytes(0x8010, new byte[1])],
        };
        var decoded = ManifestCodec.Decode(ManifestCodec.Encode(m), 0);
        Assert.Equal(new ushort[] { 0x8010, 0x8030 }, decoded.UnknownElements.Select(static e => e.Tag).ToArray());
        Assert.Equal(new ushort[] { 0x8010, 0x8030 }, decoded.Info.UnknownElements.Select(static e => e.Tag).ToArray());
    }

    [Theory]
    [InlineData(0x0010, false)]
    [InlineData(0x0001, false)]
    [InlineData(0x8005, true)]
    [InlineData(0xFFFF, false)]
    [InlineData(0xFFFF, true)]
    public void Encode_RejectsBadUnknownElements(int tag, bool inInfo)
    {
        var m = Sample(1);
        var bad = new TlvElement[] { TlvElement.OfBytes((ushort)tag, new byte[1]) };
        m = inInfo ? m with { Info = m.Info with { UnknownElements = bad } } : m with { UnknownElements = bad };
        Assert.Throws<ArgumentException>(() => ManifestCodec.Encode(m));
    }

    [Fact]
    public void Decode_SortsByUnsignedRawBytes()
    {
        var low = Id16.Parse("01000000-0000-4000-8000-000000000000");
        var high = Id16.Parse("80000000-0000-4000-8000-000000000000");
        Assert.True(low.CompareTo(high) < 0);
        ManifestCodec.Decode(Seal(Root([Ref(low), Ref(high)])), 0);
        AssertCorrupt(() => ManifestCodec.Decode(Seal(Root([Ref(high), Ref(low)])), 0));

        var a = Id16.Parse("11111111-1111-4111-8fff-ffffffffffff");
        var b = Id16.Parse("11111111-1111-4111-9000-000000000000");
        ManifestCodec.Decode(Seal(Root([Ref(a), Ref(b)])), 0);
        AssertCorrupt(() => ManifestCodec.Decode(Seal(Root([Ref(b), Ref(a)])), 0));

        var hiDiffers = Id16.Parse("11111111-1111-4111-ffff-ffffffffffff");
        var next = Id16.Parse("11111111-1111-4112-0000-000000000000");
        ManifestCodec.Decode(Seal(Root([Ref(hiDiffers), Ref(next)])), 0);
        AssertCorrupt(() => ManifestCodec.Decode(Seal(Root([Ref(next), Ref(hiDiffers)])), 0));
    }

    [Fact]
    public void Decode_SurvivesWipingTheInputBuffer()
    {
        var root = Root([Ref(IdOf(1))]);
        root.Add(TlvElement.OfBytes(0x8010, new byte[] { 9, 8, 7 }));
        var bytes = Seal(root);
        var decoded = ManifestCodec.Decode(bytes, 0);
        Array.Clear(bytes);
        Assert.Equal(new byte[] { 9, 8, 7 }, decoded.UnknownElements[0].Value.ToArray());
        Assert.Equal(IdOf(1), decoded.Objects[0].ObjectId);
        Assert.Equal(new byte[32], decoded.KeyBlockDigest.ToArray());
        Assert.Equal(new byte[32], decoded.Objects[0].SealedDigest.ToArray());
    }

    [Fact]
    public void Decode_Unsorted_IsCorrupt()
    {
        var bytes = Seal(Root([Ref(IdOf(2)), Ref(IdOf(1))]));
        AssertCorrupt(() => ManifestCodec.Decode(bytes, 0));
    }

    [Fact]
    public void Decode_Duplicate_IsCorrupt()
    {
        var bytes = Seal(Root([Ref(IdOf(1)), Ref(IdOf(1))]));
        AssertCorrupt(() => ManifestCodec.Decode(bytes, 0));
    }

    [Fact]
    public void Decode_ZeroObjectId_IsCorrupt()
    {
        var bytes = Seal(Root([Ref(Id16.Nil), Ref(IdOf(1))]));
        AssertCorrupt(() => ManifestCodec.Decode(bytes, 0));
    }

    [Fact]
    public void Decode_500001Entries_IsCorrupt()
    {
        var bytes = Seal(Root(Enumerable.Range(1, 500_001).Select(static i => Ref(IdOf(i)))));
        AssertCorrupt(() => ManifestCodec.Decode(bytes, 0));
    }

    [Fact]
    public void Decode_500000Entries_IsAccepted()
    {
        var bytes = Seal(Root(Enumerable.Range(1, 500_000).Select(static i => Ref(IdOf(i)))));
        Assert.Equal(500_000, ManifestCodec.Decode(bytes, 0).Objects.Count);
    }

    [Fact]
    public void Decode_MissingRevision_IsCorrupt() => AssertMissingInfoElement(0x0001);

    [Theory]
    [InlineData(0x0002)]
    [InlineData(0x0003)]
    [InlineData(0x0004)]
    public void Decode_MissingOtherVaultInfoElement_IsCorrupt(int tag) => AssertMissingInfoElement((ushort)tag);

    private static void AssertMissingInfoElement(ushort tag)
    {
        var root = new List<TlvElement>
        {
            TlvElement.OfContainer(InfoTag, InfoChildren().Where(e => e.Tag != tag).ToList()),
            TlvElement.OfBytes(DigestTag, new byte[32]),
            TlvElement.OfContainer(ObjectsTag, [Ref(IdOf(1))]),
        };
        AssertCorrupt(() => ManifestCodec.Decode(Seal(root), 0));
    }

    [Fact]
    public void Decode_UnknownCriticalTag_Minor0_IsCorrupt_Minor3_IsUnsupportedVersion()
    {
        var root = Root([Ref(IdOf(1))]);
        root.Add(TlvElement.OfBytes(0x0010, new byte[] { 1 }));
        var bytes = Seal(root);
        var corrupt = Assert.Throws<VaultFormatException>(() => ManifestCodec.Decode(bytes, 0));
        Assert.Equal(FormatError.Corrupt, corrupt.Category);
        var newer = Assert.Throws<VaultFormatException>(() => ManifestCodec.Decode(bytes, 3));
        Assert.Equal(FormatError.UnsupportedVersion, newer.Category);
    }

    [Theory]
    [InlineData("ObjectsNotContainer")]
    [InlineData("ChangeId15Bytes")]
    [InlineData("SealedDigest31Bytes")]
    [InlineData("KeyBlockDigest31Bytes")]
    [InlineData("MissingPadding")]
    [InlineData("NonZeroPadding")]
    [InlineData("MissingObjects")]
    [InlineData("MissingKeyBlockDigest")]
    [InlineData("ObjectIdAsBytes")]
    [InlineData("MissingSealedDigest")]
    [InlineData("RevisionAsString")]
    public void Decode_Malformed_IsCorrupt(string mutation)
    {
        var root = mutation switch
        {
            "ObjectsNotContainer" => new List<TlvElement>
            {
                TlvElement.OfContainer(InfoTag, InfoChildren()),
                TlvElement.OfBytes(DigestTag, new byte[32]),
                TlvElement.OfBytes(ObjectsTag, new byte[4]),
            },
            "ChangeId15Bytes" => Root([Ref(IdOf(1), changeLength: 15)]),
            "SealedDigest31Bytes" => Root([Ref(IdOf(1), digestLength: 31)]),
            "KeyBlockDigest31Bytes" => Root([Ref(IdOf(1))], digestLength: 31),
            "MissingObjects" => Root([Ref(IdOf(1))]).Where(static e => e.Tag != ObjectsTag).ToList(),
            "MissingKeyBlockDigest" => Root([Ref(IdOf(1))]).Where(static e => e.Tag != DigestTag).ToList(),
            "ObjectIdAsBytes" => Root([TlvElement.OfContainer(RefTag, new[]
            {
                TlvElement.OfBytes(0x0001, new byte[16]),
                TlvElement.OfBytes(0x0002, new byte[16]),
                TlvElement.OfBytes(0x0003, new byte[32]),
            })]),
            "MissingSealedDigest" => Root([TlvElement.OfContainer(RefTag, new[]
            {
                TlvElement.OfId(0x0001, TlvType.Uuid, IdOf(1)),
                TlvElement.OfBytes(0x0002, new byte[16]),
            })]),
            "RevisionAsString" => new List<TlvElement>
            {
                TlvElement.OfContainer(InfoTag, InfoChildren().Where(static e => e.Tag != 0x0001).Append(TlvElement.OfString(0x0001, "7")).ToList()),
                TlvElement.OfBytes(DigestTag, new byte[32]),
                TlvElement.OfContainer(ObjectsTag, [Ref(IdOf(1))]),
            },
            _ => Root([Ref(IdOf(1))]),
        };
        var bytes = Seal(root, padding: mutation != "MissingPadding", paddingByte: mutation == "NonZeroPadding" ? (byte)5 : (byte)0);
        AssertCorrupt(() => ManifestCodec.Decode(bytes, 0));
    }

    [Fact]
    public void Decode_TooLong_IsCorrupt()
    {
        var bytes = new byte[FormatLimits.MaxManifestPlaintextLength + 1];
        AssertCorrupt(() => ManifestCodec.Decode(bytes, 0));
    }

    [Fact]
    public void Encode_SortsEntriesByRawObjectId()
    {
        var m = Sample(3);
        var shuffled = m with { Objects = [m.Objects[2], m.Objects[0], m.Objects[1]] };
        var decoded = ManifestCodec.Decode(ManifestCodec.Encode(shuffled), 0);
        Assert.Equal(m.Objects.Select(static o => o.ObjectId), decoded.Objects.Select(static o => o.ObjectId));
    }

    [Fact]
    public void Encode_RejectsDuplicatesZeroIdsAndBadDigestLengths()
    {
        var m = Sample(2);
        Assert.Throws<ArgumentException>(() => ManifestCodec.Encode(m with { Objects = [m.Objects[0], m.Objects[0]] }));
        Assert.Throws<ArgumentException>(() => ManifestCodec.Encode(m with { Objects = [m.Objects[0] with { ObjectId = Id16.Nil }] }));
        Assert.Throws<ArgumentException>(() => ManifestCodec.Encode(m with { KeyBlockDigest = new byte[31] }));
        Assert.Throws<ArgumentException>(() => ManifestCodec.Encode(m with { Objects = [m.Objects[0] with { SealedDigest = new byte[31] }] }));
    }

    [Fact]
    public void Encode_SmallManifest_Is256Bytes() =>
        Assert.Equal(256, ManifestCodec.Encode(Sample(1)).Length);

    [Fact]
    public void Encode_PadsToPowerOfTwoAbove4096()
    {
        var bytes = ManifestCodec.Encode(Sample(200));
        var padding = TlvDecoder.Decode(bytes, TlvSchema.Open, out _).Single(static e => e.Tag == Padding.Tag);
        var unpadded = bytes.Length - padding.EncodedLength;
        Assert.True(unpadded + 7 > 4096);
        var expected = 4096;
        while (expected < unpadded + 7)
        {
            expected <<= 1;
        }

        Assert.Equal(expected, bytes.Length);
        Assert.Equal(200, ManifestCodec.Decode(bytes, 0).Objects.Count);
    }

    [Theory]
    [InlineData(4089, 4096)]
    [InlineData(4090, 8192)]
    [InlineData(8185, 8192)]
    [InlineData(8186, 16384)]
    [InlineData(1_048_569, 1_048_576)]
    [InlineData(1_048_570, 2_097_152)]
    public void Padding_BucketEdges(int unpadded, int expected) =>
        Assert.Equal(expected, Padding.TargetLength(unpadded, FormatLimits.MaxObjectPlaintextLength));

    [Fact]
    public void Padding_ManifestLimitEdge()
    {
        Assert.Equal(67_108_864, Padding.TargetLength(67_108_857, FormatLimits.MaxManifestPlaintextLength));
        Assert.Equal(33_554_432, Padding.TargetLength(33_554_425, FormatLimits.MaxManifestPlaintextLength));
        Assert.Equal(67_108_864, Padding.TargetLength(33_554_426, FormatLimits.MaxManifestPlaintextLength));
        Assert.Throws<ArgumentException>(() => Padding.TargetLength(67_108_858, FormatLimits.MaxManifestPlaintextLength));
    }

    [Fact]
    public void KeyBlockDigest_IsSha256OfHeaderThenKeyBlock()
    {
        var header = Enumerable.Range(0, 32).Select(static i => (byte)i).ToArray();
        var keyBlock = Enumerable.Range(0, 100).Select(static i => (byte)(i * 3)).ToArray();
        var expected = SHA256.HashData([.. header, .. keyBlock]);
        Assert.Equal(expected, ManifestCodec.ComputeKeyBlockDigest(header, keyBlock));
    }
}
