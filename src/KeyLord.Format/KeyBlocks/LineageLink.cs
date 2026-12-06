// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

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
}
