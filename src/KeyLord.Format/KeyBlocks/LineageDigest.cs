// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Buffers.Binary;
using System.Security.Cryptography;

/// <summary>
/// The digest of a lineage up to a head epoch, which a trust store pins. It covers every link's identity and never a signature,
/// so a link that carries another valid signature keeps the digest.
/// </summary>
public static class LineageDigest
{
    /// <summary>
    /// Computes <c>SHA-256("KLLDG4" || u8(format_major) || vault_id || for each link 1..head: u32(Epoch) || CoreDigest ||
    /// EpochVerifyKey || PrevCoreDigest || u8(ReId) || (IdKeyCommit if ReId))</c>.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="links">The links in ascending epoch order, starting at epoch 1; links beyond <paramref name="headEpoch"/> are ignored.</param>
    /// <param name="headEpoch">The last epoch the digest covers; at least 1.</param>
    /// <returns>The 32-byte digest.</returns>
    /// <exception cref="ArgumentException">The links do not run 1 to <paramref name="headEpoch"/>.</exception>
    public static byte[] Compute(Id16 vaultId, IReadOnlyList<LineageLink> links, uint headEpoch)
    {
        ArgumentNullException.ThrowIfNull(links);
        if (headEpoch == 0 || links.Count < headEpoch)
        {
            throw new ArgumentException("The links do not run from epoch 1 to the head epoch.", nameof(links));
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("KLLDG4"u8);
        hash.AppendData([VaultHeader.FormatMajor]);
        hash.AppendData(vaultId.ToArray());
        Span<byte> epoch = stackalloc byte[4];
        for (var i = 0; i < headEpoch; i++)
        {
            var link = links[i];
            if (link.Epoch != (uint)(i + 1))
            {
                throw new ArgumentException("The links do not run from epoch 1 to the head epoch.", nameof(links));
            }

            BinaryPrimitives.WriteUInt32LittleEndian(epoch, link.Epoch);
            hash.AppendData(epoch);
            hash.AppendData(link.CoreDigest);
            hash.AppendData(link.EpochVerifyKey);
            hash.AppendData(link.PrevCoreDigest);
            hash.AppendData([link.ReId ? (byte)1 : (byte)0]);
            if (link.ReId)
            {
                hash.AppendData(link.IdKeyCommit ?? throw new ArgumentException("A re-ID link has no ID key commitment.", nameof(links)));
            }
        }

        return hash.GetHashAndReset();
    }
}
