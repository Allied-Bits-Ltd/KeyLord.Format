// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using KeyLord.Format.Objects;
using KeyLord.Format.Tlv;
using Xunit;

public class ObjectPlaintextTests
{
    private const long UnknownKind = 42;
    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly Id16 Change = Id16.Parse("01234567-89ab-4def-8123-456789abcdef");
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);

    private static List<TlvElement> InfoChildren(long kind, long lamport) => new()
    {
        TlvElement.OfInt64(0x0001, kind),
        TlvElement.OfInt64(0x0002, lamport),
        TlvElement.OfId(0x0003, TlvType.Uuid, Device),
        TlvElement.OfTimestamp(0x0004, Stamp),
    };

    private static TlvElement SmallBody() => TlvElement.OfContainer(0x0002, new[] { TlvElement.OfString(0x0001, "hello") });

    private static byte[] Build(IEnumerable<TlvElement> infoChildren, TlvElement? body = null, bool padding = true, byte paddingByte = 0)
    {
        var root = new List<TlvElement> { TlvElement.OfContainer(0x0001, infoChildren), body ?? SmallBody() };
        if (padding)
        {
            var pad = Padding.Create(TlvEncoder.EncodedLength(root), 4_194_304);
            root.Add(paddingByte == 0 ? pad : TlvElement.OfBytes(Padding.Tag, Enumerable.Repeat(paddingByte, pad.Value.Length).ToArray()));
        }

        return TlvEncoder.Encode(root);
    }

    private static ObjectInfo Info(long kind = UnknownKind) =>
        new((ObjectKind)kind, 5, Device, Stamp, new[] { Change }, Id16.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"), "app 1.2", null);

    [Fact]
    public void Ancestors_UnknownIgnorableChild_RoundTripsInsideAncestors()
    {
        var unknown = TlvElement.OfBytes(0x8001, new byte[] { 8, 8 });
        var children = InfoChildren(UnknownKind, 5);
        children.Add(TlvElement.OfContainer(0x0005, [TlvElement.OfId(0x0001, TlvType.ChangeRef, Change), unknown]));
        var decoded = ObjectPlaintextCodec.Decode(Build(children));
        Assert.Equal(new[] { Change }, decoded.Info.Ancestors);
        Assert.Equal(new byte[] { 8, 8 }, Assert.Single(decoded.Info.AncestorsUnknownElements).Value.ToArray());
        Assert.Empty(decoded.Info.UnknownElements);

        var reencoded = ObjectPlaintextCodec.Encode(decoded.Info, decoded.Body.Detach(), decoded.UnknownRootElements);
        var root = TlvDecoder.Decode(reencoded, TlvSchema.Open, out _);
        var ancestors = root.Single(static e => e.Tag == 0x0001).Children.Single(static c => c.Tag == 0x0005);
        Assert.Equal(new ushort[] { 0x0001, 0x8001 }, ancestors.Children.Select(static c => c.Tag).ToArray());
        Assert.Equal(new byte[] { 8, 8 }, ancestors.Children[1].Value.ToArray());
        Assert.Equal(Build(children), reencoded);

        var none = Info() with { Ancestors = [], AncestorsUnknownElements = [unknown] };
        var onlyUnknown = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(none, SmallBody()));
        Assert.Empty(onlyUnknown.Info.Ancestors);
        Assert.Single(onlyUnknown.Info.AncestorsUnknownElements);
        Assert.Empty((Info() with { AncestorsUnknownElements = null! }).AncestorsUnknownElements);
    }

    [Fact]
    public void Encode_NullUnknownElements_WrittenAsNone()
    {
        var info = new ObjectInfo((ObjectKind)UnknownKind, 1, Device, Stamp, [], null, null, null) { UnknownElements = null! };
        Assert.Empty(info.UnknownElements);
        var plaintext = ObjectPlaintextCodec.Encode(info, SmallBody(), null);
        Assert.Empty(ObjectPlaintextCodec.Decode(plaintext).Info.UnknownElements);
        Assert.Throws<ArgumentException>(() => ObjectPlaintextCodec.Encode(info, SmallBody(), [null!]));
    }

    [Fact]
    public void Decode_MissingPadding_IsCorrupt()
    {
        var bytes = Build(InfoChildren(UnknownKind, 1), padding: false);
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Decode_NonZeroPadding_IsCorrupt()
    {
        var bytes = Build(InfoChildren(UnknownKind, 1), paddingByte: 7);
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(4_611_686_018_427_387_905L)]
    public void Decode_LamportOutOfRange_IsCorrupt(long lamport)
    {
        var bytes = Build(InfoChildren(UnknownKind, lamport));
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Decode_Lamport2Pow62_Accepted()
    {
        var plaintext = ObjectPlaintextCodec.Decode(Build(InfoChildren(UnknownKind, 4_611_686_018_427_387_904L)));
        Assert.Equal(4_611_686_018_427_387_904L, plaintext.Info.Lamport);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public void Decode_KindNotPositive_IsCorrupt(long kind)
    {
        var bytes = Build(InfoChildren(kind, 1));
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void TryDecode_ReportsLamportOutOfRangeAndInvalidKindDistinctly()
    {
        Assert.False(ObjectPlaintextCodec.TryDecode(Build(InfoChildren(UnknownKind, 0)), out var r1, out var f1));
        Assert.Null(r1);
        Assert.Equal(PlaintextFailure.LamportOutOfRange, f1);

        Assert.False(ObjectPlaintextCodec.TryDecode(Build(InfoChildren(0, 1)), out _, out var f2));
        Assert.Equal(PlaintextFailure.InvalidKind, f2);

        Assert.False(ObjectPlaintextCodec.TryDecode(Build(InfoChildren(UnknownKind, 1), padding: false), out _, out var f3));
        Assert.Equal(PlaintextFailure.Malformed, f3);

        Assert.True(ObjectPlaintextCodec.TryDecode(Build(InfoChildren(UnknownKind, 1)), out var ok, out var f4));
        Assert.NotNull(ok);
        Assert.Equal(PlaintextFailure.None, f4);
    }

    [Fact]
    public void Decode_32Ancestors_Accepted()
    {
        var info = InfoChildren(UnknownKind, 1);
        info.Add(TlvElement.OfContainer(0x0005, Enumerable.Repeat(TlvElement.OfId(0x0001, TlvType.ChangeRef, Change), 32)));
        Assert.Equal(32, ObjectPlaintextCodec.Decode(Build(info)).Info.Ancestors.Count);
    }

    [Fact]
    public void Decode_33Ancestors_IsCorrupt()
    {
        var info = InfoChildren(UnknownKind, 1);
        info.Add(TlvElement.OfContainer(0x0005, Enumerable.Repeat(TlvElement.OfId(0x0001, TlvType.ChangeRef, Change), 33)));
        var bytes = Build(info);
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Decode_WriterVersion128Bytes_Accepted()
    {
        var info = InfoChildren(UnknownKind, 1);
        info.Add(TlvElement.OfString(0x8007, new string('a', 128)));
        Assert.Equal(128, ObjectPlaintextCodec.Decode(Build(info)).Info.WriterVersion!.Length);
    }

    [Fact]
    public void Decode_WriterVersion129Bytes_IsCorrupt()
    {
        var info = InfoChildren(UnknownKind, 1);
        info.Add(TlvElement.OfString(0x8007, new string('a', 129)));
        var bytes = Build(info);
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Decode_MissingRequiredInfoElement_IsCorrupt()
    {
        var info = InfoChildren(UnknownKind, 1).Where(static e => e.Tag != 0x0004);
        var bytes = Build(info);
        Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
    }

    [Fact]
    public void Decode_UnknownCriticalInObjectInfo_IsCorrupt()
    {
        var info = InfoChildren(UnknownKind, 1);
        info.Add(TlvElement.OfInt64(0x0077, 1));
        var bytes = Build(info);
        var ex = Assert.Throws<VaultFormatException>(() => ObjectPlaintextCodec.Decode(bytes));
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    [Fact]
    public void Decode_UnknownKind42_KeepsBodyOpaque()
    {
        var body = TlvElement.OfContainer(0x0002, new[] { TlvElement.OfInt64(0x0001, 9), TlvElement.OfString(0x0002, "x") });
        var plaintext = ObjectPlaintextCodec.Decode(Build(InfoChildren(UnknownKind, 1), body));
        Assert.Equal((ObjectKind)UnknownKind, plaintext.Info.Kind);
        Assert.Equal(2, plaintext.Body.Children.Count);
        Assert.False(plaintext.IsEditable);
    }

    [Fact]
    public void Decode_UnknownIgnorableInObjectInfo_KeptAndCounted()
    {
        var unknown = TlvElement.OfBytes(0x8099, new byte[10]);
        var info = InfoChildren(UnknownKind, 1);
        info.Add(unknown);
        var plaintext = ObjectPlaintextCodec.Decode(Build(info));
        Assert.Single(plaintext.Info.UnknownElements);
        Assert.Equal(0x8099, plaintext.Info.UnknownElements[0].Tag);
        Assert.True(plaintext.UnknownBytes >= unknown.EncodedLength);
    }

    [Fact]
    public void Decode_UnknownIgnorableRootElement_KeptAndCounted()
    {
        var root = new List<TlvElement>
        {
            TlvElement.OfContainer(0x0001, InfoChildren(UnknownKind, 1)),
            SmallBody(),
            TlvElement.OfBytes(0x8050, new byte[20]),
        };
        root.Add(Padding.Create(TlvEncoder.EncodedLength(root), 4_194_304));
        var plaintext = ObjectPlaintextCodec.Decode(TlvEncoder.Encode(root));
        Assert.Single(plaintext.UnknownRootElements);
        Assert.True(plaintext.UnknownBytes >= 27);
    }

    [Fact]
    public void Encode_SmallObject_Is256Bytes()
    {
        Assert.Equal(256, ObjectPlaintextCodec.Encode(Info(), SmallBody()).Length);
    }

    [Fact]
    public void Encode_OmitsEmptyAncestorsAndNullWriterVersion()
    {
        var info = Info() with { Ancestors = Array.Empty<Id16>(), WriterVersion = null, Parent = null };
        var decoded = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, SmallBody()));
        Assert.Empty(decoded.Info.Ancestors);
        Assert.Null(decoded.Info.WriterVersion);
        Assert.Null(decoded.Info.Parent);
        Assert.Null(decoded.Info.ConflictOf);
    }

    [Fact]
    public void EncodeDecodeEncode_IsByteIdentical()
    {
        var conflict = Id16.Parse("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff");
        var info = Info() with { ConflictOf = conflict };
        var body = TlvElement.OfContainer(
            0x0002,
            new[]
            {
                TlvElement.OfString(0x0002, "b"),
                TlvElement.OfContainer(0x0001, new[] { TlvElement.OfInt64(0x0002, 2), TlvElement.OfInt64(0x0001, 1) }),
            });
        var first = ObjectPlaintextCodec.Encode(info, body);

        var decoded = ObjectPlaintextCodec.Decode(first);
        Assert.Equal(info.Kind, decoded.Info.Kind);
        Assert.Equal(info.Lamport, decoded.Info.Lamport);
        Assert.Equal(info.Ancestors, decoded.Info.Ancestors);
        Assert.Equal(conflict, decoded.Info.ConflictOf);
        Assert.Equal(info.Parent, decoded.Info.Parent);
        Assert.Equal(info.WriterVersion, decoded.Info.WriterVersion);

        var second = ObjectPlaintextCodec.Encode(decoded.Info, decoded.Body.StripRaw(), decoded.UnknownRootElements);
        Assert.Equal(first, second);
    }

    [Fact]
    public void EncodeDecodeEncode_PreservesUnknownElements()
    {
        var info = Info() with { UnknownElements = new[] { TlvElement.OfBytes(0x8099, new byte[] { 1, 2, 3 }) } };
        var roots = new[] { TlvElement.OfBytes(0x8050, new byte[] { 4, 5 }) };
        var first = ObjectPlaintextCodec.Encode(info, SmallBody(), roots);
        var decoded = ObjectPlaintextCodec.Decode(first);
        Assert.Single(decoded.Info.UnknownElements);
        Assert.Single(decoded.UnknownRootElements);
        var second = ObjectPlaintextCodec.Encode(decoded.Info, decoded.Body.StripRaw(), decoded.UnknownRootElements);
        Assert.Equal(first, second);
    }

    [Fact]
    public void Encode_NonCanonicalBodyInput_IsSorted()
    {
        var body = TlvElement.OfContainer(0x0002, new[] { TlvElement.OfInt64(0x0002, 2), TlvElement.OfInt64(0x0001, 1) });
        var decoded = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(Info(), body));
        Assert.Equal(0x0001, decoded.Body.Children[0].Tag);
        Assert.Equal(0x0002, decoded.Body.Children[1].Tag);
    }

    [Fact]
    public void Encode_RejectsRuleBreakingInfo()
    {
        Assert.Throws<ArgumentException>(() => ObjectPlaintextCodec.Encode(Info() with { Lamport = 0 }, SmallBody()));
        Assert.Throws<ArgumentException>(() => ObjectPlaintextCodec.Encode(Info() with { Kind = 0 }, SmallBody()));
        Assert.Throws<ArgumentException>(() => ObjectPlaintextCodec.Encode(Info() with { WriterVersion = new string('a', 129) }, SmallBody()));
        Assert.Throws<ArgumentException>(() => ObjectPlaintextCodec.Encode(Info() with { Ancestors = Enumerable.Repeat(Change, 33).ToArray() }, SmallBody()));
        Assert.Throws<ArgumentException>(() => ObjectPlaintextCodec.Encode(Info(), TlvElement.OfContainer(0x0003, Array.Empty<TlvElement>())));
    }

    [Theory]
    [InlineData(1L, 4L, true)]
    [InlineData(2L, 4L, true)]
    [InlineData(3L, 4L, true)]
    [InlineData(42L, 4L, true)]
    [InlineData(2L, 2L, true)]
    [InlineData(7L, 4L, false)]
    [InlineData(5L, 4L, false)]
    [InlineData(6L, 4L, false)]
    [InlineData(8L, 4L, false)]
    [InlineData(9L, 4L, false)]
    [InlineData(1L, 2L, false)]
    public void IsAllowedSuccessor(long first, long next, bool expected)
    {
        Assert.Equal(expected, ObjectKindRules.IsAllowedSuccessor((ObjectKind)first, (ObjectKind)next));
    }

    [Theory]
    [InlineData(1L, false, true)]
    [InlineData(2L, true, true)]
    [InlineData(3L, true, true)]
    [InlineData(4L, false, false)]
    [InlineData(5L, false, false)]
    [InlineData(6L, false, false)]
    [InlineData(7L, false, false)]
    [InlineData(8L, false, false)]
    [InlineData(9L, false, false)]
    [InlineData(10L, true, true)]
    [InlineData(42L, true, true)]
    public void KindRules_CopyAndTombstone(long kind, bool canBeCopied, bool canBeTombstoned)
    {
        Assert.Equal(canBeCopied, ObjectKindRules.CanBeCopied((ObjectKind)kind));
        Assert.Equal(canBeTombstoned, ObjectKindRules.CanBeTombstoned((ObjectKind)kind));
    }

    [Theory]
    [InlineData(1L, true)]
    [InlineData(9L, true)]
    [InlineData(10L, false)]
    [InlineData(0L, false)]
    public void IsKnown(long kind, bool expected)
    {
        Assert.Equal(expected, ObjectKindRules.IsKnown((ObjectKind)kind));
    }

    [Theory]
    [InlineData(5L, true)]
    [InlineData(6L, true)]
    [InlineData(8L, true)]
    [InlineData(9L, true)]
    [InlineData(1L, false)]
    [InlineData(7L, false)]
    [InlineData(42L, false)]
    public void IsDerivedId(long kind, bool expected)
    {
        Assert.Equal(expected, ObjectKindRules.IsDerivedId((ObjectKind)kind));
    }

    [Fact]
    public void IsEditable_FalseAbove65536UnknownBytes()
    {
        var folder = Info(1);
        var empty = Array.Empty<TlvElement>();
        Assert.True(new ObjectPlaintext(folder, SmallBody(), empty, 65_536).IsEditable);
        Assert.False(new ObjectPlaintext(folder, SmallBody(), empty, 65_537).IsEditable);
        Assert.False(new ObjectPlaintext(Info(5), SmallBody(), empty, 0).IsEditable);
        Assert.False(new ObjectPlaintext(Info(42), SmallBody(), empty, 0).IsEditable);
    }

    [Fact]
    public void IsEditable_CountsUnknownHeaderBytes()
    {
        var info = InfoChildren(UnknownKind, 1);
        info.Add(TlvElement.OfBytes(0x8099, new byte[65_600]));
        var plaintext = ObjectPlaintextCodec.Decode(Build(info));
        Assert.True(plaintext.UnknownBytes > 65_536);
    }
}
