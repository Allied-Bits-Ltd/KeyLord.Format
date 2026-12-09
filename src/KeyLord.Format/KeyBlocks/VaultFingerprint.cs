// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Globalization;
using KeyLord.Format.Crypto;

/// <summary>
/// The vault fingerprint: 30 bytes stretched with Argon2id from the vault identifier and the genesis epoch verify key.
/// It never changes for the lifetime of a vault, and users compare it as 30 digits in six groups.
/// </summary>
public sealed class VaultFingerprint
{
    private const int Length = 30;
    private const int GroupLength = 5;
    private const int KeyLength = FormatLimits.EpochVerifyKeyLength;

    private static readonly KdfParameters FingerprintKdf = new(65_536, 3, 1);

    private readonly byte[] _bytes;
    private readonly string[] _groups;

    private VaultFingerprint(byte[] bytes)
    {
        _bytes = bytes;
        _groups = new string[Length / GroupLength];
        for (var g = 0; g < _groups.Length; g++)
        {
            ulong value = 0;
            foreach (var b in bytes.AsSpan(g * GroupLength, GroupLength))
            {
                value = (value << 8) | b;
            }

            _groups[g] = (value % 100_000).ToString("D5", CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Gets the 30 fingerprint bytes.</summary>
    public ReadOnlyMemory<byte> Bytes => _bytes;

    /// <summary>Gets the six five-digit groups: each 5-byte group read as a big-endian integer, modulo 100,000.</summary>
    public IReadOnlyList<string> Groups => Array.AsReadOnly(_groups);

    /// <summary>
    /// Computes Argon2id(P = <c>"KLFP4" || vault_id || EpochVerifyKey of epoch 1</c>, salt = <c>"KeyLord-v4-fp-01"</c>,
    /// m = 65,536 KiB, t = 3, p = 1, 30 bytes).
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="genesisEpochVerifyKey">The 2,049-byte epoch verify key of epoch 1.</param>
    /// <returns>The fingerprint.</returns>
    /// <exception cref="ArgumentException">The key is not 2,049 bytes.</exception>
    public static VaultFingerprint Compute(Id16 vaultId, ReadOnlySpan<byte> genesisEpochVerifyKey)
    {
        if (genesisEpochVerifyKey.Length != KeyLength)
        {
            throw new ArgumentException("The epoch verify key must be 2,049 bytes.", nameof(genesisEpochVerifyKey));
        }

        using var password = new ByteBuilder(5 + 16 + KeyLength);
        password.AppendAscii("KLFP4");
        password.AppendId(vaultId);
        password.Append(genesisEpochVerifyKey);
        using var tag = Argon2id.Derive(password.AsSpan(), "KeyLord-v4-fp-01"u8, FingerprintKdf, Length);
        return new VaultFingerprint(tag.Span.ToArray());
    }

    /// <summary>Returns the 30 digits of the six groups, without separators.</summary>
    /// <returns>The digits.</returns>
    public string ToDigits() => string.Concat(_groups);

    /// <summary>Creates a fingerprint from its 30 bytes.</summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>The fingerprint.</returns>
    /// <exception cref="ArgumentException">The input is not 30 bytes.</exception>
    internal static VaultFingerprint FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Length)
        {
            throw new ArgumentException("A vault fingerprint is 30 bytes.", nameof(bytes));
        }

        return new VaultFingerprint(bytes.ToArray());
    }
}
