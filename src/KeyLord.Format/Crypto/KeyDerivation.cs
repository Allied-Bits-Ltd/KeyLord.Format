// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Security.Cryptography;

/// <summary>The key and identifier derivations of the file format (HKDF-SHA256 with the vault ID as salt).</summary>
internal static class KeyDerivation
{
    private const int KeyLength = 32;

    /// <summary>Derives the key that seals one content version of one object.</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID (HKDF salt).</param>
    /// <param name="epoch">The epoch.</param>
    /// <param name="objectId">The object ID.</param>
    /// <param name="changeId">The change ID of the content version.</param>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    public static SecretBuffer ObjectKey(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch, Id16 objectId, Id16 changeId)
    {
        using var info = new ByteBuilder();
        info.AppendAscii("KeyLord v4 object");
        info.AppendU32(epoch);
        info.AppendId(objectId);
        info.AppendId(changeId);
        return FromVdk(vdk, vaultId, info);
    }

    /// <summary>Derives the seed of the epoch's ML-DSA-65 key (FIPS 204 KeyGen seed).</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID (HKDF salt).</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>A 32-byte seed. The caller disposes it.</returns>
    public static SecretBuffer EpochSeed(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch) => ForEpoch(vdk, vaultId, "KeyLord v4 epoch key", epoch, KeyLength);

    /// <summary>Derives the seed of the epoch's ECDSA P-384 key; the private scalar is computed from it by <see cref="EcdsaP384.ScalarFromSeed"/>.</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID (HKDF salt).</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>A 64-byte seed. The caller disposes it.</returns>
    public static SecretBuffer EpochEcSeed(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch) => ForEpoch(vdk, vaultId, "KeyLord v4 epoch ecdsa", epoch, EcdsaP384.SeedLength);

    /// <summary>Derives the key that protects conflict information.</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID (HKDF salt).</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    public static SecretBuffer ConflictKey(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch) => ForEpoch(vdk, vaultId, "KeyLord v4 conflict", epoch, KeyLength);

    /// <summary>Derives the key from which derived identifiers are computed.</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID (HKDF salt).</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    public static SecretBuffer IdKey(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch) => ForEpoch(vdk, vaultId, "KeyLord v4 ids", epoch, KeyLength);

    /// <summary>Derives the key-encryption key of a slot.</summary>
    /// <param name="slotSecret">The slot secret.</param>
    /// <param name="vaultId">The vault ID (HKDF salt).</param>
    /// <param name="slotContext">The slot context (SHA-256 digest) bound into the derivation.</param>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    public static SecretBuffer Kek(ReadOnlySpan<byte> slotSecret, Id16 vaultId, ReadOnlySpan<byte> slotContext)
    {
        using var info = new ByteBuilder();
        info.AppendAscii("KeyLord v4 slot");
        info.Append(slotContext);
        return FromVdk(slotSecret, vaultId, info);
    }

    /// <summary>Computes a keyed identifier: HMAC-SHA256 of the label, truncated to 16 bytes, with UUID version 4 bits.</summary>
    /// <param name="idKey">The ID key of the epoch.</param>
    /// <param name="label">The label.</param>
    /// <returns>The identifier.</returns>
    public static Id16 DerivedId(ReadOnlySpan<byte> idKey, ReadOnlySpan<byte> label)
    {
        Span<byte> mac = stackalloc byte[32];
        try
        {
            HMACSHA256.HashData(idKey, label, mac);
            return Id16.WithUuidV4Bits(mac[..16]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    /// <summary>Computes the commitment to an ID key: SHA-256 over a fixed prefix and the key.</summary>
    /// <param name="idKey">The ID key.</param>
    /// <returns>The 32-byte commitment.</returns>
    public static byte[] IdKeyCommit(ReadOnlySpan<byte> idKey)
    {
        using var input = new ByteBuilder();
        input.AppendAscii("KLIDC4");
        input.Append(idKey);
        return SHA256.HashData(input.AsSpan());
    }

    /// <summary>Computes the identifier of a key block from the digest of its core.</summary>
    /// <param name="coreDigest">The digest of the key block core.</param>
    /// <returns>The first 16 bytes of SHA-256 over a fixed prefix and the digest.</returns>
    public static Id16 KeyBlockId(ReadOnlySpan<byte> coreDigest)
    {
        using var input = new ByteBuilder();
        input.AppendAscii("KLKBID4");
        input.Append(coreDigest);
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input.AsSpan(), hash);
        return Id16.FromBytes(hash[..16]);
    }

    /// <summary>HKDF-SHA256 into a pinned buffer.</summary>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="info">The context information.</param>
    /// <param name="length">The output length in bytes.</param>
    /// <returns>The derived key. The caller disposes it.</returns>
    internal static SecretBuffer Hkdf(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length)
    {
        var output = SecretBuffer.Allocate(length);
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, output.Span, salt, info);
            return output;
        }
        catch
        {
            output.Dispose();
            throw;
        }
    }

    private static SecretBuffer ForEpoch(ReadOnlySpan<byte> vdk, Id16 vaultId, string prefix, uint epoch, int length)
    {
        using var info = new ByteBuilder();
        info.AppendAscii(prefix);
        info.AppendU32(epoch);
        return FromVdk(vdk, vaultId, info, length);
    }

    private static SecretBuffer FromVdk(ReadOnlySpan<byte> ikm, Id16 vaultId, ByteBuilder info, int length = KeyLength)
    {
        Span<byte> salt = stackalloc byte[16];
        vaultId.WriteTo(salt);
        return Hkdf(ikm, salt, info.AsSpan(), length);
    }
}
