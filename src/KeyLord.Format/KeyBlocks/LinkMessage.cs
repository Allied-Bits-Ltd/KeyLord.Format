// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>Builds the message that a lineage link signature covers.</summary>
public static class LinkMessage
{
    private const int DigestLength = 32;
    private const int KeyLength = FormatLimits.EpochVerifyKeyLength;

    /// <summary>
    /// Builds <c>"KLLINK4" || u8(4) || vault_id || u32(Epoch) || CoreDigest || EpochVerifyKey || PrevCoreDigest || u8(ReId) || (IdKeyCommit if ReId)</c>.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the link.</param>
    /// <param name="coreDigest">The 32-byte core digest of that epoch.</param>
    /// <param name="evk">The 2,049-byte epoch verify key of that epoch.</param>
    /// <param name="prevCoreDigest">The 32-byte core digest of the previous epoch; all zero for epoch 1.</param>
    /// <param name="reId">Whether that epoch re-IDs the vault.</param>
    /// <param name="idKeyCommit">The 32-byte ID key commitment when <paramref name="reId"/> is true; empty otherwise.</param>
    /// <returns>The message: 2,142 bytes, or 2,174 with a commitment.</returns>
    /// <exception cref="ArgumentException">A field has the wrong length.</exception>
    public static byte[] Build(
        Id16 vaultId,
        uint epoch,
        ReadOnlySpan<byte> coreDigest,
        ReadOnlySpan<byte> evk,
        ReadOnlySpan<byte> prevCoreDigest,
        bool reId,
        ReadOnlySpan<byte> idKeyCommit)
    {
        if (coreDigest.Length != DigestLength)
        {
            throw new ArgumentException("The core digest must be 32 bytes.", nameof(coreDigest));
        }

        if (evk.Length != KeyLength)
        {
            throw new ArgumentException("The epoch verify key must be 2,049 bytes.", nameof(evk));
        }

        if (prevCoreDigest.Length != DigestLength)
        {
            throw new ArgumentException("The previous core digest must be 32 bytes.", nameof(prevCoreDigest));
        }

        if (reId ? idKeyCommit.Length != DigestLength : !idKeyCommit.IsEmpty)
        {
            throw new ArgumentException("The ID key commitment is 32 bytes when re-IDing and absent otherwise.", nameof(idKeyCommit));
        }

        using var message = new ByteBuilder(2_174);
        message.AppendAscii("KLLINK4");
        message.AppendU8(VaultHeader.FormatMajor);
        message.AppendId(vaultId);
        message.AppendU32(epoch);
        message.Append(coreDigest);
        message.Append(evk);
        message.Append(prevCoreDigest);
        message.AppendU8(reId ? (byte)1 : (byte)0);
        message.Append(idKeyCommit);
        return message.ToArray();
    }
}
