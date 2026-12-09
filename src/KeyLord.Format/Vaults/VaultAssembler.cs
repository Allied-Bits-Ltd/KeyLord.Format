// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>Seals objects and the manifest and writes a whole file: the parts that creating and saving a vault share.</summary>
internal static class VaultAssembler
{
    /// <summary>Encodes and seals a non-manifest object. The plaintext is wiped after sealing.</summary>
    /// <param name="keys">The keys of the current epoch.</param>
    /// <param name="keyBlockId">The KeyBlockId of the current epoch.</param>
    /// <param name="objectId">The object identifier; not zero.</param>
    /// <param name="changeId">The change identifier of the new version.</param>
    /// <param name="info">The object information.</param>
    /// <param name="body">The body.</param>
    /// <param name="unknownRootElements">Unknown root-level elements to write back; empty for a new object.</param>
    /// <param name="random">The random source for the nonce.</param>
    /// <returns>The sealed object.</returns>
    internal static SealedObject SealObject(
        VaultKeys keys,
        Id16 keyBlockId,
        Id16 objectId,
        Id16 changeId,
        ObjectInfo info,
        IObjectBody body,
        IReadOnlyList<TlvElement> unknownRootElements,
        IRandomSource random)
    {
        var plaintext = EncodeObject(keys, objectId, info, body, unknownRootElements, random);
        try
        {
            return SealedObject.Seal(keys, keyBlockId, objectId, changeId, plaintext, random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Encodes and seals a non-manifest object version and returns it as a reader sees it after opening the file: the plaintext
    /// is decoded again, so nothing is written that cannot be read back. The plaintext is wiped; the returned object shares no
    /// memory with it, and a chunk's data is dropped as on open.
    /// </summary>
    /// <param name="keys">The keys of the current epoch.</param>
    /// <param name="keyBlockId">The KeyBlockId of the current epoch.</param>
    /// <param name="objectId">The object identifier; not zero.</param>
    /// <param name="changeId">The change identifier of the new version.</param>
    /// <param name="info">The object information.</param>
    /// <param name="body">The body.</param>
    /// <param name="unknownRootElements">Unknown root-level elements to write back.</param>
    /// <param name="random">The random source for the nonce.</param>
    /// <returns>The decoded version, with its sealed bytes.</returns>
    /// <exception cref="ArgumentException">The object breaks a format rule.</exception>
    internal static VaultObject SealVersion(
        VaultKeys keys,
        Id16 keyBlockId,
        Id16 objectId,
        Id16 changeId,
        ObjectInfo info,
        IObjectBody body,
        IReadOnlyList<TlvElement> unknownRootElements,
        IRandomSource random)
    {
        var plaintext = EncodeObject(keys, objectId, info, body, unknownRootElements, random);
        try
        {
            ObjectPlaintext? decoded;
            bool decodes;
            IObjectBody? decodedBody = null;
            try
            {
                decodes = ObjectPlaintextCodec.TryDecode(plaintext, out decoded, out _);
                if (decodes)
                {
                    decodedBody = BodyCodec.Decode(decoded!.Info.Kind, decoded.Body);
                }
            }
            catch (Exception ex) when (LockedVault.IsDecodeFailure(ex))
            {
                // Any failure a reader would quarantine the object for is a broken rule here.
                throw new ArgumentException("The body breaks a rule of its Kind.", nameof(body), ex);
            }

            if (!decodes || decoded is null || decodedBody is null)
            {
                throw new ArgumentException("The object does not decode after encoding.", nameof(info));
            }

            if (decodedBody is ChunkBody chunk)
            {
                if (MemoryMarshal.TryGetArray(chunk.Data, out var segment))
                {
                    CryptographicOperations.ZeroMemory(segment.AsSpan());
                }

                decodedBody = chunk with { Data = ReadOnlyMemory<byte>.Empty };
            }

            var sealedObject = SealedObject.Seal(keys, keyBlockId, objectId, changeId, plaintext, random);
            return new VaultObject(objectId, changeId, decoded.Info, decodedBody, decoded.UnknownBytes)
            {
                UnknownRootElements = decoded.UnknownRootElements,
                Sealed = sealedObject,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Returns the length of the object plaintext of a non-manifest object version without its padding element. The version
    /// fits the object limit when this length plus a padding header (7 bytes) is at most 4,194,304 bytes.
    /// </summary>
    /// <param name="info">The object information.</param>
    /// <param name="body">The body.</param>
    /// <param name="unknownRootElements">Unknown root-level elements to write back.</param>
    /// <returns>The unpadded length in bytes.</returns>
    /// <exception cref="ArgumentException">The object breaks a format rule.</exception>
    internal static long UnpaddedPlaintextLength(ObjectInfo info, IObjectBody body, IReadOnlyList<TlvElement> unknownRootElements)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(body);
        return ObjectPlaintextCodec.UnpaddedLength(info, BodyCodec.Encode(body), unknownRootElements);
    }

    /// <summary>Builds the manifest of a file.</summary>
    /// <param name="info">The vault information.</param>
    /// <param name="header32">The 32-byte header of the file.</param>
    /// <param name="keyBlock">The key block of the file.</param>
    /// <param name="objects">The objects of the file, in any order.</param>
    /// <param name="unknown">Unknown root-level manifest elements to write back.</param>
    /// <returns>The manifest, with its entries sorted by object identifier.</returns>
    internal static Manifest BuildManifest(
        ManifestInfo info,
        ReadOnlySpan<byte> header32,
        ReadOnlySpan<byte> keyBlock,
        IReadOnlyList<SealedObject> objects,
        IReadOnlyList<TlvElement> unknown)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(objects);
        ArgumentNullException.ThrowIfNull(unknown);
        if (header32.Length != VaultHeader.Length)
        {
            throw new ArgumentException("The header must be 32 bytes.", nameof(header32));
        }

        var entries = objects
            .Select(static o => new ManifestEntry(o.ObjectId, o.ChangeId, o.ComputeSealedDigest()))
            .OrderBy(static e => e.ObjectId)
            .ToArray();
        return new Manifest(info, ManifestCodec.ComputeKeyBlockDigest(header32, keyBlock), entries, unknown.ToArray());
    }

    /// <summary>Encodes and seals a manifest under a fresh random change identifier. The plaintext is wiped after sealing.</summary>
    /// <param name="keys">The keys of the current epoch.</param>
    /// <param name="keyBlockId">The KeyBlockId of the current epoch.</param>
    /// <param name="manifest">The manifest.</param>
    /// <param name="random">The random source for the change identifier and the nonce.</param>
    /// <returns>The sealed manifest.</returns>
    internal static SealedObject SealManifest(VaultKeys keys, Id16 keyBlockId, Manifest manifest, IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(random);
        var plaintext = ManifestCodec.Encode(manifest);
        try
        {
            return SealedObject.Seal(keys, keyBlockId, Id16.Nil, Id16.Random(random), plaintext, random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Builds and seals the manifest of a file.</summary>
    /// <param name="keys">The keys of the current epoch.</param>
    /// <param name="keyBlockId">The KeyBlockId of the current epoch.</param>
    /// <param name="info">The vault information.</param>
    /// <param name="header32">The 32-byte header of the file.</param>
    /// <param name="keyBlock">The key block of the file.</param>
    /// <param name="objects">The objects of the file, in any order.</param>
    /// <param name="unknown">Unknown root-level manifest elements to write back.</param>
    /// <param name="random">The random source.</param>
    /// <returns>The sealed manifest.</returns>
    internal static SealedObject SealManifest(
        VaultKeys keys,
        Id16 keyBlockId,
        ManifestInfo info,
        ReadOnlySpan<byte> header32,
        ReadOnlySpan<byte> keyBlock,
        IReadOnlyList<SealedObject> objects,
        IReadOnlyList<TlvElement> unknown,
        IRandomSource random)
        => SealManifest(keys, keyBlockId, BuildManifest(info, header32, keyBlock, objects, unknown), random);

    /// <summary>Writes a whole file: header, key block, manifest and objects.</summary>
    /// <param name="destination">The stream to write to; it is not flushed or disposed.</param>
    /// <param name="header32">The 32-byte header.</param>
    /// <param name="keyBlock">The key block; its length must match the header.</param>
    /// <param name="manifest">The sealed manifest.</param>
    /// <param name="objectsSortedById">The objects, strictly ascending by raw object identifier.</param>
    /// <exception cref="ArgumentException">The parts do not form a valid file.</exception>
    internal static void Write(
        Stream destination,
        ReadOnlySpan<byte> header32,
        ReadOnlySpan<byte> keyBlock,
        SealedObject manifest,
        IReadOnlyList<SealedObject> objectsSortedById)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(objectsSortedById);
        var header = CheckHeader(header32);
        if (header.KeyBlockLength != keyBlock.Length)
        {
            throw new ArgumentException("The key block length does not match the header.", nameof(keyBlock));
        }

        if (!manifest.IsManifest)
        {
            throw new ArgumentException("The manifest must have the zero object identifier.", nameof(manifest));
        }

        if (objectsSortedById.Count > FormatLimits.MaxObjects)
        {
            throw new ArgumentException("A file holds at most 500,000 objects.", nameof(objectsSortedById));
        }

        long total = VaultHeader.Length + keyBlock.Length + manifest.Bytes.Length;
        for (var i = 0; i < objectsSortedById.Count; i++)
        {
            var current = objectsSortedById[i] ?? throw new ArgumentException("An object is null.", nameof(objectsSortedById));
            if (current.IsManifest || (i > 0 && current.ObjectId.CompareTo(objectsSortedById[i - 1].ObjectId) <= 0))
            {
                throw new ArgumentException("The objects must be non-manifest and strictly ascending by identifier.", nameof(objectsSortedById));
            }

            total += current.Bytes.Length;
        }

        if (total > FormatLimits.MaxFileLength)
        {
            throw new ArgumentException("The file would exceed 4 GiB.", nameof(objectsSortedById));
        }

        destination.Write(header32);
        destination.Write(keyBlock);
        destination.Write(manifest.Bytes.Span);
        foreach (var sealedObject in objectsSortedById)
        {
            destination.Write(sealedObject.Bytes.Span);
        }
    }

    private static byte[] EncodeObject(
        VaultKeys keys,
        Id16 objectId,
        ObjectInfo info,
        IObjectBody body,
        IReadOnlyList<TlvElement> unknownRootElements,
        IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(body);
        ArgumentNullException.ThrowIfNull(unknownRootElements);
        ArgumentNullException.ThrowIfNull(random);
        if (objectId == Id16.Nil)
        {
            throw new ArgumentException("Only the manifest has the zero identifier.", nameof(objectId));
        }

        if (body.Kind != info.Kind)
        {
            throw new ArgumentException("The body does not belong to the Kind in the object information.", nameof(body));
        }

        return ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body), unknownRootElements);
    }

    private static VaultHeader CheckHeader(ReadOnlySpan<byte> header32)
    {
        if (header32.Length != VaultHeader.Length)
        {
            throw new ArgumentException("The header must be 32 bytes.", nameof(header32));
        }

        try
        {
            return VaultHeader.Parse(header32);
        }
        catch (VaultFormatException)
        {
            throw new ArgumentException("The header is not valid.", nameof(header32));
        }
    }
}
