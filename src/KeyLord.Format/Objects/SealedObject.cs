// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using System.Buffers.Binary;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;

/// <summary>An encrypted object as it is stored in a file or sent in a sync message.</summary>
public sealed class SealedObject
{
    /// <summary>The length of the header up to and including <c>sealed_length</c>.</summary>
    public const int FixedHeaderLength = 56;

    /// <summary>The length of everything before the ciphertext.</summary>
    public const int PrefixLength = 68;

    /// <summary>The length of the authentication tag.</summary>
    public const int TagLength = 16;

    private const int NonceLength = 12;
    private const int MinSealedLength = NonceLength + TagLength;
    private const long MaxManifestTotal = (long)FormatLimits.MaxManifestPlaintextLength + PrefixLength + TagLength;

    private readonly byte[] _bytes;

    private SealedObject(byte[] bytes)
    {
        _bytes = bytes;
    }

    /// <summary>Gets the object ID. All zero for the manifest.</summary>
    public Id16 ObjectId => Id16.FromBytes(_bytes.AsSpan(0, 16));

    /// <summary>Gets the change ID.</summary>
    public Id16 ChangeId => Id16.FromBytes(_bytes.AsSpan(16, 16));

    /// <summary>Gets the ID of the key block the object was sealed under.</summary>
    public Id16 KeyBlockId => Id16.FromBytes(_bytes.AsSpan(32, 16));

    /// <summary>Gets the epoch the object was sealed under.</summary>
    public uint Epoch => BinaryPrimitives.ReadUInt32LittleEndian(_bytes.AsSpan(48, 4));

    /// <summary>Gets the value of <c>sealed_length</c>: nonce, ciphertext and tag.</summary>
    public int SealedLength => (int)BinaryPrimitives.ReadUInt32LittleEndian(_bytes.AsSpan(52, 4));

    /// <summary>Gets the complete encoded object.</summary>
    public ReadOnlyMemory<byte> Bytes => _bytes;

    /// <summary>Gets a value indicating whether this is the manifest (object ID all zero).</summary>
    public bool IsManifest => ObjectId == Id16.Nil;

    /// <summary>Parses an object from a buffer that holds exactly that object.</summary>
    /// <param name="exact">The encoded object.</param>
    /// <returns>The object.</returns>
    /// <exception cref="VaultFormatException">The data is malformed or its length does not match.</exception>
    public static SealedObject Parse(ReadOnlyMemory<byte> exact)
    {
        CheckExact(exact.Span);
        return new SealedObject(exact.ToArray());
    }

    /// <summary>Reads one object from a stream. All length checks happen before the body is allocated or read.</summary>
    /// <param name="stream">The source.</param>
    /// <param name="bytesRemaining">The number of bytes left in the file or message, counting this object.</param>
    /// <param name="manifest">True to apply the manifest size limit.</param>
    /// <returns>The object.</returns>
    /// <exception cref="VaultFormatException">The data is malformed or exceeds a limit.</exception>
    public static SealedObject ReadFrom(Stream stream, long bytesRemaining, bool manifest)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (bytesRemaining < FixedHeaderLength)
        {
            throw Corrupt("fewer bytes remain than a sealed object header");
        }

        var header = new byte[FixedHeaderLength];
        ReadExactly(stream, header);
        var total = CheckLength(header, manifest, bytesRemaining);
        var bytes = new byte[total];
        header.CopyTo(bytes, 0);
        ReadExactly(stream, bytes.AsSpan(FixedHeaderLength));
        return new SealedObject(bytes);
    }

    /// <summary>Parses an object from a buffer that holds exactly that object and takes the buffer over without copying it.</summary>
    /// <param name="exact">The encoded object; the caller must not change it afterwards.</param>
    /// <returns>The object.</returns>
    /// <exception cref="VaultFormatException">The data is malformed or its length does not match.</exception>
    internal static SealedObject ParseOwned(byte[] exact)
    {
        ArgumentNullException.ThrowIfNull(exact);
        CheckExact(exact);
        return new SealedObject(exact);
    }

    /// <summary>Checks the <c>sealed_length</c> of a fixed header against the size limits and the bytes remaining.</summary>
    /// <param name="fixedHeader">The first 56 bytes of the object.</param>
    /// <param name="manifest">Whether the manifest limit applies.</param>
    /// <param name="bytesRemaining">The bytes available from the start of the object.</param>
    /// <returns>The total length of the object, header included.</returns>
    /// <exception cref="VaultFormatException">The length is below the minimum or above a limit (<see cref="FormatError.Corrupt"/>).</exception>
    internal static long TotalLength(ReadOnlySpan<byte> fixedHeader, bool manifest, long bytesRemaining)
    {
        if (fixedHeader.Length < FixedHeaderLength)
        {
            throw Corrupt("sealed object shorter than its header");
        }

        return CheckLength(fixedHeader, manifest, bytesRemaining);
    }

    /// <summary>Computes SHA-256 over the whole encoded object, tag included.</summary>
    /// <returns>The 32-byte digest.</returns>
    public byte[] ComputeSealedDigest() => SHA256.HashData(_bytes);

    /// <summary>Encrypts an object.</summary>
    internal static SealedObject Seal(VaultKeys keys, Id16 keyBlockId, Id16 objectId, Id16 changeId, ReadOnlySpan<byte> plaintext, IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(random);
        var manifest = objectId == Id16.Nil;
        var limit = manifest ? FormatLimits.MaxManifestPlaintextLength : FormatLimits.MaxObjectPlaintextLength;
        if (plaintext.Length > limit)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintext), "The plaintext exceeds the size limit of the object.");
        }

        var sealedLength = NonceLength + plaintext.Length + TagLength;
        var bytes = new byte[FixedHeaderLength + sealedLength];
        objectId.WriteTo(bytes.AsSpan(0, 16));
        changeId.WriteTo(bytes.AsSpan(16, 16));
        keyBlockId.WriteTo(bytes.AsSpan(32, 16));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(48, 4), keys.Epoch);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(52, 4), (uint)sealedLength);
        var nonce = bytes.AsSpan(FixedHeaderLength, NonceLength);
        random.Fill(nonce);

        var aad = ObjectAad.Build(keys.VaultId, objectId, changeId, keyBlockId, keys.Epoch);
        using var key = keys.ObjectKey(objectId, changeId);
        Aead.Seal(key.Span, nonce, plaintext, aad, bytes.AsSpan(PrefixLength));
        return new SealedObject(bytes);
    }

    /// <summary>Verifies and decrypts the object. The caller wipes the plaintext after use.</summary>
    internal bool TryUnseal(VaultKeys keys, out byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(keys);
        plaintext = Array.Empty<byte>();
        if (Epoch != keys.Epoch)
        {
            return false;
        }

        var buffer = new byte[SealedLength - MinSealedLength];
        var aad = ObjectAad.Build(keys.VaultId, ObjectId, ChangeId, KeyBlockId, Epoch);
        using var key = keys.ObjectKey(ObjectId, ChangeId);
        var ok = Aead.TryOpen(key.Span, _bytes.AsSpan(FixedHeaderLength, NonceLength), _bytes.AsSpan(PrefixLength), aad, buffer);
        plaintext = buffer;
        return ok;
    }

    private static void CheckExact(ReadOnlySpan<byte> span)
    {
        if (span.Length < FixedHeaderLength)
        {
            throw Corrupt("sealed object shorter than its header");
        }

        var manifest = span[..16].IndexOfAnyExcept((byte)0) < 0;
        var total = CheckLength(span, manifest, span.Length);
        if (total != span.Length)
        {
            throw Corrupt("sealed object length does not match its sealed_length");
        }
    }

    private static long CheckLength(ReadOnlySpan<byte> header, bool manifest, long bytesRemaining)
    {
        var sealedLength = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(52, 4));
        if (sealedLength < MinSealedLength)
        {
            throw Corrupt("sealed_length is below the minimum");
        }

        var total = FixedHeaderLength + (long)sealedLength;
        var limit = manifest ? MaxManifestTotal : FormatLimits.MaxSealedObjectLength;
        if (total > limit)
        {
            throw Corrupt("sealed object exceeds the size limit");
        }

        if (total > bytesRemaining)
        {
            throw Corrupt("sealed_length exceeds the bytes remaining");
        }

        return total;
    }

    private static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = stream.Read(buffer[read..]);
            if (n <= 0)
            {
                throw Corrupt("unexpected end of data in a sealed object");
            }

            read += n;
        }
    }

    private static VaultFormatException Corrupt(string detail) => new VaultFormatException(FormatError.Corrupt, detail);
}
