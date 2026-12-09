// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Tlv;

/// <summary>The decoded <c>Core</c> of a key block: the epoch, its verify key and the slots.</summary>
public sealed class KeyBlockCore
{
    /// <summary>Initializes a new instance of the <see cref="KeyBlockCore"/> class.</summary>
    /// <param name="epoch">The epoch.</param>
    /// <param name="created">The creation time.</param>
    /// <param name="epochVerifyKey">The 2,049-byte composite public key of the epoch (ML-DSA-65 then P-384).</param>
    /// <param name="slots">The slots, in file order.</param>
    /// <param name="reId">Whether this epoch re-IDs the vault.</param>
    /// <param name="idKeyCommit">The 32-byte ID key commitment, present only when <paramref name="reId"/> is true.</param>
    /// <param name="unknownElements">The elements of the core this reader does not understand.</param>
    /// <param name="encodedElement">The raw Core element, header included.</param>
    internal KeyBlockCore(
        uint epoch,
        VaultTimestamp created,
        ReadOnlyMemory<byte> epochVerifyKey,
        IReadOnlyList<Slot> slots,
        bool reId,
        ReadOnlyMemory<byte>? idKeyCommit,
        IReadOnlyList<TlvElement> unknownElements,
        ReadOnlyMemory<byte> encodedElement)
    {
        Epoch = epoch;
        Created = created;
        EpochVerifyKey = epochVerifyKey;
        Slots = slots;
        ReId = reId;
        IdKeyCommit = idKeyCommit;
        UnknownElements = unknownElements;
        EncodedElement = encodedElement;
    }

    /// <summary>Gets the epoch, 1 to 2^32 - 1.</summary>
    public uint Epoch { get; }

    /// <summary>Gets the time the core was created.</summary>
    public VaultTimestamp Created { get; }

    /// <summary>Gets the 2,049-byte composite public key of the epoch key: the ML-DSA-65 public key followed by the P-384 point.</summary>
    public ReadOnlyMemory<byte> EpochVerifyKey { get; }

    /// <summary>Gets the slots, in file order.</summary>
    public IReadOnlyList<Slot> Slots { get; }

    /// <summary>Gets a value indicating whether this epoch re-IDs the vault.</summary>
    public bool ReId { get; }

    /// <summary>Gets the 32-byte commitment to the ID key of a re-ID epoch; null otherwise.</summary>
    public ReadOnlyMemory<byte>? IdKeyCommit { get; }

    /// <summary>Gets the ignorable elements of the core this reader does not understand.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; }

    /// <summary>Gets the raw Core element exactly as read, including its seven-byte header. The core digest covers these bytes.</summary>
    public ReadOnlyMemory<byte> EncodedElement { get; }
}
