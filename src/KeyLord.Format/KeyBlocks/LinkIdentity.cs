// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>
/// The identity of a lineage link: <c>Epoch</c>, <c>CoreDigest</c>, <c>EpochVerifyKey</c> and <c>PrevCoreDigest</c>,
/// compared byte-wise. The signature is never compared, because one link can carry several valid signatures.
/// </summary>
public readonly struct LinkIdentity : IEquatable<LinkIdentity>
{
    private readonly byte[] _coreDigest;
    private readonly byte[] _epochVerifyKey;
    private readonly byte[] _prevCoreDigest;

    /// <summary>Initializes a new instance of the <see cref="LinkIdentity"/> struct.</summary>
    /// <param name="epoch">The epoch.</param>
    /// <param name="coreDigest">The core digest.</param>
    /// <param name="epochVerifyKey">The epoch verify key.</param>
    /// <param name="prevCoreDigest">The previous core digest.</param>
    public LinkIdentity(uint epoch, byte[] coreDigest, byte[] epochVerifyKey, byte[] prevCoreDigest)
    {
        ArgumentNullException.ThrowIfNull(coreDigest);
        ArgumentNullException.ThrowIfNull(epochVerifyKey);
        ArgumentNullException.ThrowIfNull(prevCoreDigest);
        Epoch = epoch;
        _coreDigest = coreDigest;
        _epochVerifyKey = epochVerifyKey;
        _prevCoreDigest = prevCoreDigest;
    }

    /// <summary>Gets the epoch.</summary>
    public uint Epoch { get; }

    /// <summary>Compares two identities.</summary>
    /// <param name="left">The first identity.</param>
    /// <param name="right">The second identity.</param>
    /// <returns>True if equal.</returns>
    public static bool operator ==(LinkIdentity left, LinkIdentity right) => left.Equals(right);

    /// <summary>Compares two identities.</summary>
    /// <param name="left">The first identity.</param>
    /// <param name="right">The second identity.</param>
    /// <returns>True if different.</returns>
    public static bool operator !=(LinkIdentity left, LinkIdentity right) => !left.Equals(right);

    /// <inheritdoc/>
    public bool Equals(LinkIdentity other)
        => Epoch == other.Epoch
        && Same(_coreDigest, other._coreDigest)
        && Same(_epochVerifyKey, other._epochVerifyKey)
        && Same(_prevCoreDigest, other._prevCoreDigest);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is LinkIdentity other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        HashCode hash = default;
        hash.Add(Epoch);
        hash.AddBytes(_coreDigest ?? Array.Empty<byte>());
        return hash.ToHashCode();
    }

    private static bool Same(byte[]? a, byte[]? b) => (a ?? Array.Empty<byte>()).AsSpan().SequenceEqual(b ?? Array.Empty<byte>());
}
