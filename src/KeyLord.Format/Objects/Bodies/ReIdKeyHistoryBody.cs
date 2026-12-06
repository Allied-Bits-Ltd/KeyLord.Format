// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of the re-identification key history: the identifier keys of the epochs that re-identified the vault.</summary>
/// <param name="Entries">The entries; the writer emits them in ascending epoch order and the reader keeps the stored order.</param>
public sealed record ReIdKeyHistoryBody(IReadOnlyList<ReIdKeyEntry> Entries) : IObjectBody
{
    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.ReIdKeyHistory"/>.</summary>
    public ObjectKind Kind => ObjectKind.ReIdKeyHistory;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>The identifier key of one epoch.</summary>
/// <param name="Epoch">The epoch.</param>
/// <param name="IdKey">The identifier key; 32 bytes.</param>
public sealed record ReIdKeyEntry(uint Epoch, ReadOnlyMemory<byte> IdKey)
{
    /// <summary>Gets the entry elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
