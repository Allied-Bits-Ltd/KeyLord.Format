// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Tlv;

/// <summary>A decoded key block: the core, the lineage and the optional attribution.</summary>
public sealed class KeyBlock
{
    private readonly byte[] _coreDigest;

    /// <summary>Initializes a new instance of the <see cref="KeyBlock"/> class.</summary>
    /// <param name="core">The core.</param>
    /// <param name="lineage">The links, in file order.</param>
    /// <param name="attribution">The attribution element as read, or null.</param>
    /// <param name="coreDigest">The core digest over the raw Core element.</param>
    /// <param name="keyBlockId">The key block identifier.</param>
    /// <param name="encoded">The key block bytes as read.</param>
    /// <param name="unknownElements">The root elements this reader does not understand.</param>
    internal KeyBlock(
        KeyBlockCore core,
        IReadOnlyList<LineageLink> lineage,
        TlvElement? attribution,
        byte[] coreDigest,
        Id16 keyBlockId,
        ReadOnlyMemory<byte> encoded,
        IReadOnlyList<TlvElement> unknownElements)
    {
        Core = core;
        Lineage = lineage;
        Attribution = attribution;
        _coreDigest = coreDigest;
        KeyBlockId = keyBlockId;
        Encoded = encoded;
        UnknownElements = unknownElements;
    }

    /// <summary>Gets the core.</summary>
    public KeyBlockCore Core { get; }

    /// <summary>
    /// Gets the lineage links in file order. A valid lineage runs in strictly ascending epoch order; the lineage validator
    /// rejects any other order.
    /// </summary>
    public IReadOnlyList<LineageLink> Lineage { get; }

    /// <summary>Gets the attribution element, kept as read; null when absent.</summary>
    public TlvElement? Attribution { get; }

    /// <summary>Gets a copy of the 32-byte core digest, computed over the raw Core element.</summary>
#pragma warning disable CA1819 // A fresh copy is returned on every call.
    public byte[] CoreDigest => (byte[])_coreDigest.Clone();
#pragma warning restore CA1819

    /// <summary>Gets the key block identifier derived from the core digest.</summary>
    public Id16 KeyBlockId { get; }

    /// <summary>Gets the key block bytes as read.</summary>
    public ReadOnlyMemory<byte> Encoded { get; }

    /// <summary>Gets the ignorable root elements this reader does not understand.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; }

    /// <summary>Gets the ignorable elements of the <c>Lineage</c> container, outside any link, that this reader does not understand.</summary>
    public IReadOnlyList<TlvElement> LineageUnknownElements { get; internal init; } = [];

    /// <summary>
    /// Gets the ignorable elements anywhere in the key block, outermost only, in the order root, core, slots, lineage container,
    /// links, attribution. The key block holds at most <see cref="FormatLimits.MaxKeyBlockIgnorableBytes"/> bytes of them.
    /// </summary>
    public IReadOnlyList<KeyBlockUnknownElement> UnsignedUnknownElements { get; internal init; } = [];

    /// <summary>Gets the total encoded length of <see cref="UnsignedUnknownElements"/>, headers included.</summary>
    public int UnsignedUnknownBytes => UnsignedUnknownElements.Sum(static e => e.EncodedLength);
}
