// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;
using KeyLord.Format.Tlv;

/// <summary>One link of the key block lineage: the signed record of one epoch's core.</summary>
/// <param name="Epoch">The epoch.</param>
/// <param name="CoreDigest">The 32-byte core digest of that epoch's core.</param>
/// <param name="EpochVerifyKey">The 32-byte Ed25519 public key of that epoch.</param>
/// <param name="PrevCoreDigest">The 32-byte core digest of the previous epoch; all zero for epoch 1.</param>
/// <param name="LinkSignature">The 64-byte Ed25519 signature by the previous epoch's key (its own for epoch 1).</param>
/// <param name="ReId">Whether that epoch re-IDs the vault.</param>
/// <param name="IdKeyCommit">The 32-byte ID key commitment, present only when <paramref name="ReId"/> is true.</param>
#pragma warning disable CA1819 // The link fields are fixed-size byte strings.
public sealed record LineageLink(
    uint Epoch,
    byte[] CoreDigest,
    byte[] EpochVerifyKey,
    byte[] PrevCoreDigest,
    byte[] LinkSignature,
    bool ReId,
    byte[]? IdKeyCommit)
#pragma warning restore CA1819
{
    /// <summary>Gets the ignorable elements of the link this reader does not understand; they are re-emitted unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = Array.Empty<TlvElement>();

    /// <summary>Gets the fields that decide link equality; the signature is not among them.</summary>
    public LinkIdentity Identity => new(Epoch, CoreDigest, EpochVerifyKey, PrevCoreDigest);

    /// <summary>Creates a link and signs its link message.</summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the link.</param>
    /// <param name="coreDigest">The 32-byte core digest of that epoch.</param>
    /// <param name="evk">The 32-byte epoch verify key of that epoch.</param>
    /// <param name="prevCoreDigest">The 32-byte core digest of the previous epoch; all zero for epoch 1.</param>
    /// <param name="reId">Whether that epoch re-IDs the vault.</param>
    /// <param name="idKeyCommit">The 32-byte ID key commitment when <paramref name="reId"/> is true; null otherwise.</param>
    /// <param name="signer">The key of the previous epoch, or of the epoch itself for epoch 1.</param>
    /// <returns>The signed link. It holds copies of the byte arrays.</returns>
    internal static LineageLink Create(
        Id16 vaultId,
        uint epoch,
        byte[] coreDigest,
        byte[] evk,
        byte[] prevCoreDigest,
        bool reId,
        byte[]? idKeyCommit,
        EpochKeyPair signer)
    {
        ArgumentNullException.ThrowIfNull(coreDigest);
        ArgumentNullException.ThrowIfNull(evk);
        ArgumentNullException.ThrowIfNull(prevCoreDigest);
        ArgumentNullException.ThrowIfNull(signer);
        if (epoch == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(epoch), "Epochs start at 1.");
        }

        if (!reId && idKeyCommit is not null)
        {
            throw new ArgumentException("The ID key commitment is present only when re-IDing.", nameof(idKeyCommit));
        }

        var message = LinkMessage.Build(vaultId, epoch, coreDigest, evk, prevCoreDigest, reId, idKeyCommit ?? Array.Empty<byte>());
        return new LineageLink(
            epoch,
            (byte[])coreDigest.Clone(),
            (byte[])evk.Clone(),
            (byte[])prevCoreDigest.Clone(),
            signer.Sign(message),
            reId,
            (byte[]?)idKeyCommit?.Clone());
    }
}
