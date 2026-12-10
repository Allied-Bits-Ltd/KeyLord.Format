// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;
using KeyLord.Format.Tlv;

/// <summary>Reads and writes the key block.</summary>
public static class KeyBlockCodec
{
    internal const ushort CoreTag = 0x0001;
    internal const ushort LineageTag = 0x0002;
    internal const ushort AttributionTag = 0x0003;

    internal const ushort EpochTag = 0x0001;
    internal const ushort CreatedTag = 0x0002;
    internal const ushort EpochVerifyKeyTag = 0x0003;
    internal const ushort SlotTag = 0x0004;
    internal const ushort ReIdTag = 0x0005;
    internal const ushort IdKeyCommitTag = 0x0006;

    internal const ushort LinkTag = 0x0001;
    internal const ushort LinkEpochTag = 0x0001;
    internal const ushort LinkCoreDigestTag = 0x0002;
    internal const ushort LinkEpochVerifyKeyTag = 0x0003;
    internal const ushort LinkPrevCoreDigestTag = 0x0004;
    internal const ushort LinkSignatureTag = 0x0005;
    internal const ushort LinkReIdTag = 0x0006;
    internal const ushort LinkIdKeyCommitTag = 0x0007;

    private const int DigestLength = 32;
    private const int KeyLength = FormatLimits.EpochVerifyKeyLength;
    private const int SignatureLength = FormatLimits.EpochSignatureLength;

    private static readonly TlvSchema CoreSchema = TlvSchema.Of(
        new TlvTagRule(EpochTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(CreatedTag, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(EpochVerifyKeyTag, TlvType.Bytes, MinCount: 1) { ExactLength = KeyLength },
        new TlvTagRule(SlotTag, TlvType.Container, Repeatable: true, Children: TlvSchema.Open, MinCount: 1, MaxCount: FormatLimits.MaxSlots)
        {
            LenientChildren = true,
        },
        new TlvTagRule(ReIdTag, TlvType.Bool),
        new TlvTagRule(IdKeyCommitTag, TlvType.Bytes) { ExactLength = DigestLength });

    private static readonly TlvSchema LinkSchema = TlvSchema.Of(
        new TlvTagRule(LinkEpochTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(LinkCoreDigestTag, TlvType.Bytes, MinCount: 1) { ExactLength = DigestLength },
        new TlvTagRule(LinkEpochVerifyKeyTag, TlvType.Bytes, MinCount: 1) { ExactLength = KeyLength },
        new TlvTagRule(LinkPrevCoreDigestTag, TlvType.Bytes, MinCount: 1) { ExactLength = DigestLength },
        new TlvTagRule(LinkSignatureTag, TlvType.Bytes, MinCount: 1) { ExactLength = SignatureLength },
        new TlvTagRule(LinkReIdTag, TlvType.Bool),
        new TlvTagRule(LinkIdKeyCommitTag, TlvType.Bytes) { ExactLength = DigestLength });

    private static readonly TlvSchema LineageSchema = TlvSchema.Of(
        new TlvTagRule(LinkTag, TlvType.Container, Repeatable: true, Children: LinkSchema, MaxCount: FormatLimits.MaxLinks));

    private static readonly TlvSchema AttributionSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0003, TlvType.Bytes, MinCount: 1));

    private static readonly TlvSchema RootSchema = TlvSchema.Of(
        new TlvTagRule(CoreTag, TlvType.Container, Children: CoreSchema, MinCount: 1),
        new TlvTagRule(LineageTag, TlvType.Container, Children: LineageSchema, MinCount: 1),
        new TlvTagRule(AttributionTag, TlvType.Container, Children: AttributionSchema));

    /// <summary>Parses a key block.</summary>
    /// <param name="keyBlock">The key block bytes; their length must equal the header's <c>keyblock_length</c>.</param>
    /// <param name="header">The vault header.</param>
    /// <returns>The key block. It holds a private copy of the bytes.</returns>
    /// <exception cref="VaultFormatException">
    /// The key block is malformed (<see cref="FormatError.Corrupt"/>), or holds an unknown critical element written by a
    /// newer minor version (<see cref="FormatError.UnsupportedVersion"/>).
    /// </exception>
    public static KeyBlock Parse(ReadOnlyMemory<byte> keyBlock, VaultHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        if (keyBlock.Length != header.KeyBlockLength)
        {
            throw Corrupt("The key block length differs from the header.");
        }

        ReadOnlyMemory<byte> owned = keyBlock.ToArray();
        var root = TlvDecoder.Decode(owned, RootSchema, out _, header.FormatMinor);

        var coreElement = root.First(static e => e.Tag == CoreTag && e.IsKnown);
        var lineageElement = root.First(static e => e.Tag == LineageTag && e.IsKnown);
        var attribution = root.FirstOrDefault(static e => e.Tag == AttributionTag && e.IsKnown);
        if ((attribution is not null) != header.HasAttribution)
        {
            throw Corrupt("The attribution flag disagrees with the key block.");
        }

        var core = ParseCore(coreElement);
        var lineage = lineageElement.All(LinkTag).Select(ParseLink).ToArray();
        var unsigned = CollectUnsignedUnknown(root, core, lineageElement, lineage, attribution, header.FormatMinor);
        var coreDigest = CoreDigest.Compute(header.VaultId, core.EncodedElement.Span);
        return new KeyBlock(
            core,
            lineage,
            attribution,
            coreDigest,
            KeyDerivation.KeyBlockId(coreDigest),
            owned,
            root.Where(static e => !e.IsKnown).ToArray())
        {
            LineageUnknownElements = lineageElement.Unknown.ToArray(),
            UnsignedUnknownElements = unsigned,
        };
    }

    /// <summary>Encodes a canonical Core element, header included.</summary>
    /// <param name="epoch">The epoch, at least 1.</param>
    /// <param name="created">The creation time.</param>
    /// <param name="evk">The 2,049-byte epoch verify key.</param>
    /// <param name="slots">1 to 32 wrapped slots with distinct identifiers; they are written sorted by raw identifier.</param>
    /// <param name="reId">Whether this epoch re-IDs the vault; omitted when false.</param>
    /// <param name="idKeyCommit">The 32-byte ID key commitment when <paramref name="reId"/> is true; empty otherwise.</param>
    /// <returns>The encoded element.</returns>
    /// <exception cref="InvalidOperationException">A slot is a draft without a wrapped data key.</exception>
    internal static byte[] EncodeCoreElement(
        uint epoch,
        VaultTimestamp created,
        ReadOnlySpan<byte> evk,
        IReadOnlyList<Slot> slots,
        bool reId,
        ReadOnlySpan<byte> idKeyCommit)
    {
        ArgumentNullException.ThrowIfNull(slots);
        if (epoch == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(epoch), "The epoch starts at 1.");
        }

        if (evk.Length != KeyLength)
        {
            throw new ArgumentException("The epoch verify key must be 2,049 bytes.", nameof(evk));
        }

        if (slots.Count is 0 or > FormatLimits.MaxSlots)
        {
            throw new ArgumentException("A core holds 1 to 32 slots.", nameof(slots));
        }

        if (reId ? idKeyCommit.Length != DigestLength : !idKeyCommit.IsEmpty)
        {
            throw new ArgumentException("The ID key commitment is 32 bytes when re-IDing and absent otherwise.", nameof(idKeyCommit));
        }

        if (slots.Any(static s => !s.IsWrapped))
        {
            throw new InvalidOperationException("A draft slot cannot be encoded.");
        }

        var sorted = slots.OrderBy(static s => s.SlotId).ToArray();
        for (var i = 1; i < sorted.Length; i++)
        {
            if (sorted[i].SlotId == sorted[i - 1].SlotId)
            {
                throw new ArgumentException("Two slots share an identifier.", nameof(slots));
            }
        }

        var children = new List<TlvElement>(sorted.Length + 5)
        {
            TlvElement.OfInt64(EpochTag, epoch),
            TlvElement.OfTimestamp(CreatedTag, created),
            TlvElement.OfBytes(EpochVerifyKeyTag, evk.ToArray()),
        };
        children.AddRange(sorted.Select(static s => s.ToElement()));
        if (reId)
        {
            children.Add(TlvElement.OfBool(ReIdTag, true));
            children.Add(TlvElement.OfBytes(IdKeyCommitTag, idKeyCommit.ToArray()));
        }

        return TlvEncoder.Encode(new[] { TlvElement.OfContainer(CoreTag, children) });
    }

    /// <summary>Encodes a key block from an encoded Core element, the lineage and an optional attribution.</summary>
    /// <param name="coreElement">The encoded Core element, header included; it is copied unchanged.</param>
    /// <param name="lineage">The links; they are written in ascending epoch order. Their epochs must be consecutive.</param>
    /// <param name="attribution">The <c>Attribution</c> container, or null.</param>
    /// <returns>The key block bytes.</returns>
    /// <exception cref="InvalidOperationException">The key block would exceed 8 MiB.</exception>
    internal static byte[] Encode(ReadOnlySpan<byte> coreElement, IReadOnlyList<LineageLink> lineage, TlvElement? attribution)
        => TryEncode(coreElement, lineage, attribution, [], [], FormatLimits.MaxKeyBlockLength)
            ?? throw new InvalidOperationException("The key block exceeds 8 MiB.");

    /// <summary>
    /// Encodes a key block from an encoded Core element, the lineage, an optional attribution and the ignorable elements of the
    /// root and of the <c>Lineage</c> container, unless it would be longer than <paramref name="maxLength"/>. The links carry
    /// their own ignorable elements. Every container is written in canonical order, so the ignorable elements follow the known
    /// ones.
    /// </summary>
    /// <param name="coreElement">The encoded Core element, header included; it is copied unchanged.</param>
    /// <param name="lineage">The links; they are written in ascending epoch order. Their epochs must be consecutive.</param>
    /// <param name="attribution">The <c>Attribution</c> container, or null.</param>
    /// <param name="rootUnknownElements">Ignorable elements of the key-block root, re-emitted unchanged.</param>
    /// <param name="lineageUnknownElements">Ignorable elements of the <c>Lineage</c> container, re-emitted unchanged.</param>
    /// <param name="maxLength">The longest key block allowed, at most 8 MiB.</param>
    /// <returns>The key block bytes, or null when they would be longer than <paramref name="maxLength"/>.</returns>
    /// <exception cref="ArgumentException">A part is malformed, or an extra element is not ignorable.</exception>
    internal static byte[]? TryEncode(
        ReadOnlySpan<byte> coreElement,
        IReadOnlyList<LineageLink> lineage,
        TlvElement? attribution,
        IReadOnlyList<TlvElement> rootUnknownElements,
        IReadOnlyList<TlvElement> lineageUnknownElements,
        int maxLength)
    {
        ArgumentNullException.ThrowIfNull(lineage);
        ArgumentNullException.ThrowIfNull(rootUnknownElements);
        ArgumentNullException.ThrowIfNull(lineageUnknownElements);
        if (maxLength is < 1 or > FormatLimits.MaxKeyBlockLength)
        {
            throw new ArgumentOutOfRangeException(nameof(maxLength), "The key block limit is 1 to 8 MiB.");
        }

        if (rootUnknownElements.Concat(lineageUnknownElements).Any(static e => e is null || !e.IsIgnorable))
        {
            throw new ArgumentException("Only ignorable elements are re-emitted outside the known ones.", nameof(rootUnknownElements));
        }

        if (coreElement.Length < TlvHeader.Size || coreElement[0] != CoreTag || coreElement[1] != 0 || coreElement[2] != (byte)TlvType.Container)
        {
            throw new ArgumentException("Not an encoded Core element.", nameof(coreElement));
        }

        if (lineage.Count > FormatLimits.MaxLinks)
        {
            throw new ArgumentException("The lineage holds at most 1,024 links.", nameof(lineage));
        }

        if (attribution is not null && (attribution.Tag != AttributionTag || attribution.Type != TlvType.Container))
        {
            throw new ArgumentException("Not an Attribution container.", nameof(attribution));
        }

        var sortedLinks = lineage.OrderBy(static l => l.Epoch).ToArray();
        for (var i = 1; i < sortedLinks.Length; i++)
        {
            if (sortedLinks[i].Epoch != sortedLinks[i - 1].Epoch + 1)
            {
                throw new ArgumentException("The link epochs must be consecutive, without duplicates.", nameof(lineage));
            }
        }

        var links = sortedLinks.Select(LinkElement).Concat(lineageUnknownElements).ToArray();
        var tail = new List<TlvElement> { TlvElement.OfContainer(LineageTag, links) };
        if (attribution is not null)
        {
            tail.Add(attribution);
        }

        tail.AddRange(rootUnknownElements);
        var encodedTail = TlvEncoder.Encode(tail);
        if ((long)coreElement.Length + encodedTail.Length > maxLength)
        {
            return null;
        }

        using var builder = new ByteBuilder(coreElement.Length + encodedTail.Length);
        builder.Append(coreElement);
        builder.Append(encodedTail);
        return builder.ToArray();
    }

    /// <summary>
    /// Lists the ignorable elements anywhere in the key block (root, core, slots, the lineage container, links and
    /// attribution) and enforces one cap on their total encoded length. An element nested in another ignorable element counts
    /// once, with the outermost one. That includes the ignorable elements in the type-specific part of a slot of an unknown type, so every
    /// reader version computes the same total; the rest of such a payload does not count.
    /// </summary>
    private static List<KeyBlockUnknownElement> CollectUnsignedUnknown(
        IReadOnlyList<TlvElement> root,
        KeyBlockCore core,
        TlvElement lineageElement,
        LineageLink[] lineage,
        TlvElement? attribution,
        byte formatMinor)
    {
        var found = new List<KeyBlockUnknownElement>();
        var total = 0L;

        void Add(IEnumerable<TlvElement> elements, KeyBlockUnknownLocation location, uint? linkEpoch = null, Id16? slotId = null)
        {
            foreach (var element in elements.Where(static e => e.IsIgnorable))
            {
                found.Add(new KeyBlockUnknownElement(linkEpoch, element.Tag, element.EncodedLength, location, slotId));
                total += element.EncodedLength;
            }
        }

        Add(root, KeyBlockUnknownLocation.Root);
        Add(core.UnknownElements, KeyBlockUnknownLocation.Core);
        foreach (var slot in core.Slots)
        {
            Add(slot.UnknownElements, KeyBlockUnknownLocation.Slot, slotId: slot.SlotId);
        }

        Add(lineageElement.Unknown, KeyBlockUnknownLocation.Lineage);
        foreach (var link in lineage)
        {
            Add(link.UnknownElements, KeyBlockUnknownLocation.Link, link.Epoch);
        }

        if (attribution is not null)
        {
            Add(attribution.Unknown, KeyBlockUnknownLocation.Attribution);
        }

        if (total > FormatLimits.MaxKeyBlockIgnorableBytes)
        {
            throw new VaultFormatException(
                formatMinor > FormatLimits.KnownFormatMinor ? FormatError.UnsupportedVersion : FormatError.Corrupt,
                "The key block holds more than 64 KiB of ignorable elements.");
        }

        return found;
    }

    private static KeyBlockCore ParseCore(TlvElement core)
    {
        var epoch = core.Single(EpochTag)!.AsInt64();
        if (epoch is < 1 or > FormatLimits.MaxEpoch)
        {
            throw Corrupt("Epoch out of range.");
        }

        var slots = new List<Slot>();
        foreach (var element in core.All(SlotTag))
        {
            var slot = SlotRegistry.Parse(element);
            if (slots.Count > 0 && slot.SlotId.CompareTo(slots[^1].SlotId) <= 0)
            {
                throw Corrupt(slot.SlotId == slots[^1].SlotId ? "Two slots share an identifier." : "The slots are not in ascending order.");
            }

            slots.Add(slot);
        }

        var reId = core.Single(ReIdTag)?.AsBool() ?? false;
        ReadOnlyMemory<byte>? commit = core.Single(IdKeyCommitTag)?.AsBytes();
        if (commit.HasValue != reId)
        {
            throw Corrupt("IdKeyCommit must be present exactly when ReId is true.");
        }

        return new KeyBlockCore(
            (uint)epoch,
            core.Single(CreatedTag)!.AsTimestamp(),
            core.Single(EpochVerifyKeyTag)!.AsBytes(),
            slots,
            reId,
            commit,
            core.Unknown.ToArray(),
            core.Raw!.Value);
    }

    private static LineageLink ParseLink(TlvElement link)
    {
        var epoch = link.Single(LinkEpochTag)!.AsInt64();
        if (epoch is < 1 or > FormatLimits.MaxEpoch)
        {
            throw Corrupt("Link epoch out of range.");
        }

        var reId = link.Single(LinkReIdTag)?.AsBool() ?? false;
        var commit = link.Single(LinkIdKeyCommitTag)?.AsBytes().ToArray();
        if ((commit is not null) != reId)
        {
            throw Corrupt("A link's IdKeyCommit must be present exactly when its ReId is true.");
        }

        return new LineageLink(
            (uint)epoch,
            link.Single(LinkCoreDigestTag)!.AsBytes().ToArray(),
            link.Single(LinkEpochVerifyKeyTag)!.AsBytes().ToArray(),
            link.Single(LinkPrevCoreDigestTag)!.AsBytes().ToArray(),
            link.Single(LinkSignatureTag)!.AsBytes().ToArray(),
            reId,
            commit)
        {
            UnknownElements = link.Unknown.ToArray(),
        };
    }

    private static TlvElement LinkElement(LineageLink link)
    {
        if (link.Epoch == 0
            || link.CoreDigest.Length != DigestLength
            || link.EpochVerifyKey.Length != KeyLength
            || link.PrevCoreDigest.Length != DigestLength
            || link.LinkSignature.Length != SignatureLength
            || (link.ReId ? link.IdKeyCommit?.Length != DigestLength : link.IdKeyCommit is not null))
        {
            throw new ArgumentException("A lineage link has a field of the wrong size.", nameof(link));
        }

        var children = new List<TlvElement>
        {
            TlvElement.OfInt64(LinkEpochTag, link.Epoch),
            TlvElement.OfBytes(LinkCoreDigestTag, link.CoreDigest),
            TlvElement.OfBytes(LinkEpochVerifyKeyTag, link.EpochVerifyKey),
            TlvElement.OfBytes(LinkPrevCoreDigestTag, link.PrevCoreDigest),
            TlvElement.OfBytes(LinkSignatureTag, link.LinkSignature),
        };
        if (link.ReId)
        {
            children.Add(TlvElement.OfBool(LinkReIdTag, true));
            children.Add(TlvElement.OfBytes(LinkIdKeyCommitTag, link.IdKeyCommit!));
        }

        children.AddRange(link.UnknownElements);
        return TlvElement.OfContainer(LinkTag, children);
    }

    private static VaultFormatException Corrupt(string detail) => new(FormatError.Corrupt, detail);
}
