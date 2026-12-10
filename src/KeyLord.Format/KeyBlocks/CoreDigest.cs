// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Security.Cryptography;
using System.Text;

/// <summary>Computes the core digest of a key block.</summary>
public static class CoreDigest
{
    /// <summary>Computes SHA-256(<c>"KLCORE4"</c> || u8(4) || vault_id || the encoded Core element).</summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="encodedCoreElement">The complete Core element, including its seven-byte header, exactly as stored.</param>
    /// <returns>The 32-byte digest.</returns>
    public static byte[] Compute(Id16 vaultId, ReadOnlySpan<byte> encodedCoreElement)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> prefix = stackalloc byte[7 + 1 + 16];
        Encoding.ASCII.GetBytes("KLCORE4", prefix);
        prefix[7] = VaultHeader.FormatMajor;
        vaultId.WriteTo(prefix.Slice(8));
        hash.AppendData(prefix);
        hash.AppendData(encodedCoreElement);
        return hash.GetHashAndReset();
    }
}
