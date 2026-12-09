// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>What a trust store has pinned for a vault: a head epoch and the lineage digest up to it.</summary>
/// <param name="Epoch">The pinned head epoch.</param>
/// <param name="LineageDigest">The 32-byte digest of the lineage up to <paramref name="Epoch"/>, as <see cref="KeyBlocks.LineageDigest.Compute"/> returns it.</param>
public sealed record LineagePin(uint Epoch, ReadOnlyMemory<byte> LineageDigest)
{
    /// <summary>
    /// Gets the SHA-256 of the header and the key block that was fully verified before; when the file's key block has the same
    /// digest, its signatures are not verified again.
    /// </summary>
    public ReadOnlyMemory<byte>? VerifiedKeyBlockDigest { get; init; }
}
