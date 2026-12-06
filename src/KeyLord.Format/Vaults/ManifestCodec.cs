// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
using KeyLord.Format.Tlv;

/// <summary>Decodes and encodes the manifest plaintext.</summary>
public static class ManifestCodec
{
    private const ushort InfoTag = 0x0001;
    private const ushort KeyBlockDigestTag = 0x0002;
    private const ushort ObjectsTag = 0x0003;
    private const ushort RevisionTag = 0x0001;
    private const ushort SavedAtTag = 0x0002;
    private const ushort WriterTag = 0x0003;
    private const ushort WriterDeviceIdTag = 0x0004;
    private const ushort VaultNameTag = 0x8005;
    private const ushort ObjectRefTag = 0x0001;
    private const ushort ObjectIdTag = 0x0001;
    private const ushort ChangeIdTag = 0x0002;
    private const ushort SealedDigestTag = 0x0003;
    private const int DigestLength = 32;
    private const int IdLength = 16;

    private static readonly TlvSchema InfoSchema = TlvSchema.Of(
        new TlvTagRule(RevisionTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(SavedAtTag, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(WriterTag, TlvType.String, MaxLength: FormatLimits.MaxStringLength, MinCount: 1),
        new TlvTagRule(WriterDeviceIdTag, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(VaultNameTag, TlvType.String, MaxLength: FormatLimits.MaxStringLength));

    private static readonly TlvSchema ObjectRefSchema = TlvSchema.Of(
        new TlvTagRule(ObjectIdTag, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(ChangeIdTag, TlvType.Bytes, MinCount: 1) { ExactLength = IdLength },
        new TlvTagRule(SealedDigestTag, TlvType.Bytes, MinCount: 1) { ExactLength = DigestLength });

    private static readonly TlvSchema ObjectsSchema = TlvSchema.Of(
        new TlvTagRule(ObjectRefTag, TlvType.Container, Repeatable: true, Children: ObjectRefSchema, MaxCount: FormatLimits.MaxObjects));

    private static readonly TlvSchema RootSchema = TlvSchema.Of(
        new TlvTagRule(InfoTag, TlvType.Container, Children: InfoSchema, MinCount: 1),
        new TlvTagRule(KeyBlockDigestTag, TlvType.Bytes, MinCount: 1) { ExactLength = DigestLength },
        new TlvTagRule(ObjectsTag, TlvType.Container, Children: ObjectsSchema, MinCount: 1),
        new TlvTagRule(Padding.Tag, TlvType.Bytes, MinCount: 1));

    /// <summary>Decodes a manifest plaintext.</summary>
    /// <param name="plaintext">The decrypted bytes.</param>
    /// <param name="formatMinor">The <c>format_minor</c> of the file header; it decides how an unknown critical tag is reported.</param>
    /// <returns>The manifest; unknown ignorable elements are kept at the root and inside the vault information, but not inside entries. It shares no memory with <paramref name="plaintext"/>, so the caller may wipe the input.</returns>
    /// <exception cref="VaultFormatException">
    /// The plaintext is malformed (<see cref="FormatError.Corrupt"/>), or holds an unknown critical tag
    /// (<see cref="FormatError.UnsupportedVersion"/> when <paramref name="formatMinor"/> is newer than this reader knows, otherwise <see cref="FormatError.Corrupt"/>).
    /// </exception>
    public static Manifest Decode(ReadOnlyMemory<byte> plaintext, byte formatMinor)
    {
        if (plaintext.Length > FormatLimits.MaxManifestPlaintextLength)
        {
            throw new VaultFormatException(FormatError.Corrupt, "The manifest is too long.");
        }

        var root = TlvDecoder.Decode(plaintext, RootSchema, out _, formatMinor);
        Padding.Verify(root.First(static e => e.Tag == Padding.Tag && e.IsKnown));

        var info = root.First(static e => e.Tag == InfoTag && e.IsKnown);
        var digest = root.First(static e => e.Tag == KeyBlockDigestTag && e.IsKnown);
        var objects = root.First(static e => e.Tag == ObjectsTag && e.IsKnown);

        var entries = new List<ManifestEntry>(objects.Children.Count);
        var previous = Id16.Nil;
        foreach (var entry in objects.All(ObjectRefTag))
        {
            var objectId = entry.Single(ObjectIdTag)!.AsId();
            if (objectId == Id16.Nil)
            {
                throw new VaultFormatException(FormatError.Corrupt, "A manifest entry has a zero object identifier.");
            }

            if (entries.Count > 0 && objectId.CompareTo(previous) <= 0)
            {
                throw new VaultFormatException(FormatError.Corrupt, "The manifest entries are not strictly ascending.");
            }

            previous = objectId;
            entries.Add(new ManifestEntry(
                objectId,
                Id16.FromBytes(entry.Single(ChangeIdTag)!.AsBytes().Span),
                entry.Single(SealedDigestTag)!.AsBytes().ToArray()));
        }

        var manifestInfo = new ManifestInfo(
            info.Single(RevisionTag)!.AsInt64(),
            info.Single(SavedAtTag)!.AsTimestamp(),
            info.Single(WriterTag)!.AsString(),
            info.Single(WriterDeviceIdTag)!.AsId(),
            info.Single(VaultNameTag)?.AsString())
        {
            UnknownElements = info.Children.Where(static e => !e.IsKnown).Select(static e => e.Detach()).ToArray(),
        };

        return new Manifest(
            manifestInfo,
            digest.AsBytes().ToArray(),
            entries,
            root.Where(static e => !e.IsKnown).Select(static e => e.Detach()).ToArray());
    }

    /// <summary>Encodes a manifest canonically: entries sorted by raw object identifier, padded to its size bucket.</summary>
    /// <param name="manifest">The manifest.</param>
    /// <returns>The plaintext; the caller owns it.</returns>
    /// <exception cref="ArgumentException">The manifest breaks a format rule, or is too large.</exception>
    public static byte[] Encode(Manifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        if (manifest.KeyBlockDigest.Length != DigestLength)
        {
            throw new ArgumentException("The key block digest must be 32 bytes.", nameof(manifest));
        }

        if (manifest.Objects.Count > FormatLimits.MaxObjects)
        {
            throw new ArgumentException("There are too many objects.", nameof(manifest));
        }

        var sorted = manifest.Objects.OrderBy(static e => e.ObjectId).ToArray();
        for (var i = 0; i < sorted.Length; i++)
        {
            if (sorted[i].ObjectId == Id16.Nil)
            {
                throw new ArgumentException("An object identifier must not be zero.", nameof(manifest));
            }

            if (sorted[i].SealedDigest.Length != DigestLength)
            {
                throw new ArgumentException("A sealed digest must be 32 bytes.", nameof(manifest));
            }

            if (i > 0 && sorted[i].ObjectId == sorted[i - 1].ObjectId)
            {
                throw new ArgumentException("An object identifier is listed twice.", nameof(manifest));
            }
        }

        ValidateUnknown(manifest.UnknownElements, RootSchema, nameof(manifest));
        ValidateUnknown(manifest.Info.UnknownElements, InfoSchema, nameof(manifest));
        var infoChildren = new List<TlvElement>
        {
            TlvElement.OfInt64(RevisionTag, manifest.Info.Revision),
            TlvElement.OfTimestamp(SavedAtTag, manifest.Info.SavedAt),
            TlvElement.OfString(WriterTag, manifest.Info.Writer),
            TlvElement.OfId(WriterDeviceIdTag, TlvType.Uuid, manifest.Info.WriterDeviceId),
        };
        if (manifest.Info.VaultName is { } name)
        {
            infoChildren.Add(TlvElement.OfString(VaultNameTag, name));
        }

        infoChildren.AddRange(manifest.Info.UnknownElements.OrderBy(static e => e.Tag));

        var root = new List<TlvElement>
        {
            TlvElement.OfContainer(InfoTag, infoChildren),
            TlvElement.OfBytes(KeyBlockDigestTag, manifest.KeyBlockDigest),
            TlvElement.OfContainer(
                ObjectsTag,
                sorted.Select(static e => TlvElement.OfContainer(
                    ObjectRefTag,
                    new[]
                    {
                        TlvElement.OfId(ObjectIdTag, TlvType.Uuid, e.ObjectId),
                        TlvElement.OfBytes(ChangeIdTag, e.ChangeId.ToArray()),
                        TlvElement.OfBytes(SealedDigestTag, e.SealedDigest),
                    }))),
        };
        root.AddRange(manifest.UnknownElements.OrderBy(static e => e.Tag));

        var unpadded = TlvEncoder.EncodedLength(root);
        root.Add(Padding.Create(unpadded, FormatLimits.MaxManifestPlaintextLength));
        return TlvEncoder.Encode(root);
    }

    private static void ValidateUnknown(IReadOnlyList<TlvElement> elements, TlvSchema schema, string paramName)
    {
        foreach (var element in elements)
        {
            if (element.Tag == Padding.Tag || !element.IsIgnorable || schema.TryGetRule(element.Tag, out _))
            {
                throw new ArgumentException("An unknown element must be ignorable and must not use a known tag.", paramName);
            }
        }
    }

    /// <summary>Computes the key block digest a manifest carries: SHA-256 of the header followed by the key block.</summary>
    /// <param name="header32">The 32-byte file header.</param>
    /// <param name="keyBlock">The encoded key block.</param>
    /// <returns>The 32-byte digest.</returns>
    public static byte[] ComputeKeyBlockDigest(ReadOnlySpan<byte> header32, ReadOnlySpan<byte> keyBlock)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(header32);
        hash.AppendData(keyBlock);
        return hash.GetHashAndReset();
    }
}
