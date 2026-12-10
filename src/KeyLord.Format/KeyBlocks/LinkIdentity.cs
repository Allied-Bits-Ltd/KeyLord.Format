// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>
/// The identity of a lineage link: <c>Epoch</c>, <c>CoreDigest</c>, <c>EpochVerifyKey</c>, <c>PrevCoreDigest</c>, <c>ReId</c> and
/// (when <c>ReId</c> is set) <c>IdKeyCommit</c>, compared byte-wise. These are the fields the lineage digest covers. The signature
/// is never compared, because one link can carry several valid signatures.
/// </summary>
public readonly struct LinkIdentity : IEquatable<LinkIdentity>
{
    private readonly byte[] _coreDigest;
    private readonly byte[] _epochVerifyKey;
    private readonly byte[] _prevCoreDigest;
    private readonly byte[]? _idKeyCommit;

    /// <summary>Initializes a new instance of the <see cref="LinkIdentity"/> struct. The arrays are copied, so later changes to them don't change the identity.</summary>
    /// <param name="epoch">The epoch.</param>
    /// <param name="coreDigest">The core digest.</param>
    /// <param name="epochVerifyKey">The epoch verify key.</param>
    /// <param name="prevCoreDigest">The previous core digest.</param>
    /// <param name="reId">Whether the epoch re-IDs the vault.</param>
    /// <param name="idKeyCommit">The ID key commitment; it counts only when <paramref name="reId"/> is true.</param>
    public LinkIdentity(uint epoch, byte[] coreDigest, byte[] epochVerifyKey, byte[] prevCoreDigest, bool reId, byte[]? idKeyCommit)
    {
        ArgumentNullException.ThrowIfNull(coreDigest);
        ArgumentNullException.ThrowIfNull(epochVerifyKey);
        ArgumentNullException.ThrowIfNull(prevCoreDigest);
        Epoch = epoch;
        _coreDigest = (byte[])coreDigest.Clone();
        _epochVerifyKey = (byte[])epochVerifyKey.Clone();
        _prevCoreDigest = (byte[])prevCoreDigest.Clone();
        ReId = reId;
        _idKeyCommit = reId ? (byte[]?)idKeyCommit?.Clone() : null;
    }

    /// <summary>Gets the epoch.</summary>
    public uint Epoch { get; }

    /// <summary>Gets a value indicating whether the epoch re-IDs the vault.</summary>
    public bool ReId { get; }

    /// <summary>Gets the core digest, for persisting the identity (a trust store pins it, spec 9.3). It is a read-only view of the identity's own copy.</summary>
    public ReadOnlyMemory<byte> CoreDigest => _coreDigest;

    /// <summary>Gets the epoch verify key.</summary>
    public ReadOnlyMemory<byte> EpochVerifyKey => _epochVerifyKey;

    /// <summary>Gets the previous core digest.</summary>
    public ReadOnlyMemory<byte> PrevCoreDigest => _prevCoreDigest;

    /// <summary>Gets the ID key commitment; null unless <see cref="ReId"/> is true.</summary>
    public ReadOnlyMemory<byte>? IdKeyCommit => _idKeyCommit is null ? default(ReadOnlyMemory<byte>?) : new ReadOnlyMemory<byte>(_idKeyCommit);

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
        && Same(_prevCoreDigest, other._prevCoreDigest)
        && ReId == other.ReId
        && Same(_idKeyCommit, other._idKeyCommit);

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
