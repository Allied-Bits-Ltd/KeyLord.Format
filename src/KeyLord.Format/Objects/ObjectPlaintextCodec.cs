// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Tlv;

/// <summary>Decodes and encodes the plaintext of an object other than the manifest.</summary>
public static class ObjectPlaintextCodec
{
    private const ushort InfoTag = 0x0001;
    private const ushort BodyTag = 0x0002;
    private const ushort KindTag = 0x0001;
    private const ushort LamportTag = 0x0002;
    private const ushort DeviceIdTag = 0x0003;
    private const ushort ChangedAtTag = 0x0004;
    private const ushort AncestorsTag = 0x0005;
    private const ushort ParentTag = 0x0006;
    private const ushort WriterVersionTag = 0x8007;
    private const ushort ConflictOfTag = 0x8008;
    private const ushort AncestorTag = 0x0001;
    private const int MaxWriterVersionLength = 128;

    private static readonly TlvSchema AncestorsSchema = TlvSchema.Of(
        new TlvTagRule(AncestorTag, TlvType.ChangeRef, Repeatable: true, MaxCount: FormatLimits.MaxAncestors));

    private static readonly TlvSchema InfoSchema = TlvSchema.Of(
        new TlvTagRule(KindTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(LamportTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(DeviceIdTag, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(ChangedAtTag, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(AncestorsTag, TlvType.Container, Children: AncestorsSchema),
        new TlvTagRule(ParentTag, TlvType.ObjectRef),
        new TlvTagRule(WriterVersionTag, TlvType.String, MaxLength: MaxWriterVersionLength),
        new TlvTagRule(ConflictOfTag, TlvType.ObjectRef));

    private static readonly TlvSchema RootSchema = TlvSchema.Of(
        new TlvTagRule(InfoTag, TlvType.Container, Children: InfoSchema, MinCount: 1),
        new TlvTagRule(BodyTag, TlvType.Container, MinCount: 1) { OpaqueChildren = true },
        new TlvTagRule(Padding.Tag, TlvType.Bytes, MinCount: 1));

    /// <summary>Decodes an object plaintext.</summary>
    /// <param name="plaintext">The decrypted bytes.</param>
    /// <returns>The decoded object.</returns>
    /// <exception cref="VaultFormatException">The plaintext is malformed (<see cref="FormatError.Corrupt"/>).</exception>
    public static ObjectPlaintext Decode(ReadOnlyMemory<byte> plaintext)
    {
        if (TryDecode(plaintext, out var result, out _))
        {
            return result!;
        }

        throw new VaultFormatException(FormatError.Corrupt, "The object plaintext is malformed.");
    }

    /// <summary>Encodes an object plaintext canonically, padded to its size bucket.</summary>
    /// <param name="info">The common header.</param>
    /// <param name="body">The body element, a container with tag 0x0002.</param>
    /// <param name="unknownRootElements">Root elements to write back unchanged.</param>
    /// <returns>The plaintext; the caller owns it.</returns>
    /// <exception cref="ArgumentException">An argument breaks a format rule.</exception>
    public static byte[] Encode(ObjectInfo info, TlvElement body, IReadOnlyList<TlvElement>? unknownRootElements = null)
    {
        var root = BuildRoot(info, body, unknownRootElements);
        var unpadded = TlvEncoder.EncodedLength(root);
        root.Add(Padding.Create(unpadded, FormatLimits.MaxObjectPlaintextLength));
        return TlvEncoder.Encode(root);
    }

    /// <summary>Returns the length of the plaintext that <see cref="Encode"/> would produce, without the padding element.</summary>
    /// <param name="info">The common header.</param>
    /// <param name="body">The body element, a container with tag 0x0002.</param>
    /// <param name="unknownRootElements">Root elements to write back unchanged.</param>
    /// <returns>The unpadded length in bytes.</returns>
    /// <exception cref="ArgumentException">An argument breaks a format rule.</exception>
    internal static long UnpaddedLength(ObjectInfo info, TlvElement body, IReadOnlyList<TlvElement>? unknownRootElements)
    {
        long total = 0;
        foreach (var element in BuildRoot(info, body, unknownRootElements))
        {
            total += element.EncodedLength;
        }

        return total;
    }

    /// <summary>Builds the root elements of an object plaintext, without the padding element.</summary>
    private static List<TlvElement> BuildRoot(ObjectInfo info, TlvElement body, IReadOnlyList<TlvElement>? unknownRootElements)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(body);
        if (body.Tag != BodyTag || body.Type != TlvType.Container)
        {
            throw new ArgumentException("The body must be a container with tag 0x0002.", nameof(body));
        }

        var root = new List<TlvElement> { InfoElement(info), body };
        if (unknownRootElements is not null)
        {
            foreach (var element in unknownRootElements)
            {
                root.Add(element ?? throw new ArgumentException("An unknown root element is null.", nameof(unknownRootElements)));
            }
        }

        return root;
    }

    /// <summary>Builds the <c>0x0001 ObjectInfo</c> element exactly as <see cref="Encode"/> writes it.</summary>
    /// <param name="info">The common header.</param>
    /// <returns>The element; encoded alone, it gives the complete element bytes that deterministic change identifiers hash.</returns>
    /// <exception cref="ArgumentException">The header breaks a format rule.</exception>
    internal static TlvElement InfoElement(ObjectInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (info.Kind <= 0)
        {
            throw new ArgumentException("The Kind must be positive.", nameof(info));
        }

        if (info.Lamport < 1 || info.Lamport > FormatLimits.MaxLamport)
        {
            throw new ArgumentException("The Lamport value is out of range.", nameof(info));
        }

        if (info.Ancestors.Count > FormatLimits.MaxAncestors)
        {
            throw new ArgumentException("There are too many ancestors.", nameof(info));
        }

        var infoChildren = new List<TlvElement>
        {
            TlvElement.OfInt64(KindTag, (long)info.Kind),
            TlvElement.OfInt64(LamportTag, info.Lamport),
            TlvElement.OfId(DeviceIdTag, TlvType.Uuid, info.DeviceId),
            TlvElement.OfTimestamp(ChangedAtTag, info.ChangedAt),
        };

        // Unknown children of Ancestors are ignorable, so their tags sort after the Ancestor tag (0x0001): canonical order puts
        // them after the ancestors, in their original order.
        var ancestorsUnknown = info.AncestorsUnknownElements ?? [];
        if (info.Ancestors.Count > 0 || ancestorsUnknown.Count > 0)
        {
            infoChildren.Add(TlvElement.OfContainer(
                AncestorsTag,
                info.Ancestors.Select(static a => TlvElement.OfId(AncestorTag, TlvType.ChangeRef, a)).Concat(ancestorsUnknown)));
        }

        if (info.Parent is { } parent)
        {
            infoChildren.Add(TlvElement.OfId(ParentTag, TlvType.ObjectRef, parent));
        }

        if (info.WriterVersion is { } writerVersion)
        {
            var element = TlvElement.OfString(WriterVersionTag, writerVersion);
            if (element.Value.Length > MaxWriterVersionLength)
            {
                throw new ArgumentException("The writer version is too long.", nameof(info));
            }

            infoChildren.Add(element);
        }

        if (info.ConflictOf is { } conflictOf)
        {
            infoChildren.Add(TlvElement.OfId(ConflictOfTag, TlvType.ObjectRef, conflictOf));
        }

        infoChildren.AddRange(info.UnknownElements ?? []);

        return TlvElement.OfContainer(InfoTag, infoChildren);
    }

    /// <summary>Decodes an object plaintext and reports why it failed.</summary>
    /// <param name="plaintext">The decrypted bytes.</param>
    /// <param name="result">The decoded object, when the call succeeds.</param>
    /// <param name="failure">The reason, when the call fails.</param>
    /// <returns>True if the plaintext is valid.</returns>
    internal static bool TryDecode(ReadOnlyMemory<byte> plaintext, out ObjectPlaintext? result, out PlaintextFailure failure)
    {
        result = null;
        if (plaintext.Length > FormatLimits.MaxObjectPlaintextLength)
        {
            failure = PlaintextFailure.Malformed;
            return false;
        }

        IReadOnlyList<TlvElement> root;
        long unknownBytes;
        try
        {
            root = TlvDecoder.Decode(plaintext, RootSchema, out unknownBytes, formatMinor: 0);
            Padding.Verify(root.First(static e => e.Tag == Padding.Tag && e.IsKnown));
        }
        catch (VaultFormatException)
        {
            failure = PlaintextFailure.Malformed;
            return false;
        }

        var infoElement = root.First(static e => e.Tag == InfoTag && e.IsKnown);
        var bodyElement = root.First(static e => e.Tag == BodyTag && e.IsKnown);

        var kindValue = infoElement.Single(KindTag)!.AsInt64();

        // The body is parsed here, now that its Kind says which containers are opaque (a Group is read later, by the body codec).
        IReadOnlyList<TlvElement> parsedBody;
        try
        {
            parsedBody = TlvDecoder.ParseBodyContent(bodyElement.Value, kindValue > 0 ? ObjectSchemas.For((ObjectKind)kindValue) : TlvSchema.Open);
        }
        catch (VaultFormatException)
        {
            failure = PlaintextFailure.Malformed;
            return false;
        }

        if (kindValue <= 0)
        {
            failure = PlaintextFailure.InvalidKind;
            return false;
        }

        var lamport = infoElement.Single(LamportTag)!.AsInt64();
        if (lamport < 1 || lamport > FormatLimits.MaxLamport)
        {
            failure = PlaintextFailure.LamportOutOfRange;
            return false;
        }

        var kind = (ObjectKind)kindValue;
        if (!TlvDecoder.TryApply(parsedBody, ObjectSchemas.For(kind), out var bodyChildren, out var bodyUnknown))
        {
            failure = PlaintextFailure.Malformed;
            return false;
        }

        var info = new ObjectInfo(
            kind,
            lamport,
            infoElement.Single(DeviceIdTag)!.AsId(),
            infoElement.Single(ChangedAtTag)!.AsTimestamp(),
            infoElement.Single(AncestorsTag)?.All(AncestorTag).Select(static a => a.AsId()).ToArray() ?? [],
            infoElement.Single(ParentTag)?.AsId(),
            infoElement.Single(WriterVersionTag)?.AsString(),
            infoElement.Single(ConflictOfTag)?.AsId())
        {
            UnknownElements = infoElement.Children.Where(static c => !c.IsKnown).Select(static c => c.Detach()).ToArray(),
            AncestorsUnknownElements = infoElement.Single(AncestorsTag)?.Children.Where(static c => !c.IsKnown).Select(static c => c.Detach()).ToArray() ?? [],
        };

        result = new ObjectPlaintext(
            info,
            bodyElement.AsKnown(bodyChildren),
            root.Where(static e => !e.IsKnown).Select(static e => e.Detach()).ToArray(),
            unknownBytes + bodyUnknown + BodyCodec.GroupUnknownBytes(kind, bodyChildren));
        failure = PlaintextFailure.None;
        return true;
    }
}
