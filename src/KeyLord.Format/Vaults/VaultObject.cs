// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects;
using KeyLord.Format.Tlv;

/// <summary>An object of an unlocked vault, as authenticated and decoded.</summary>
/// <param name="ObjectId">The object identifier.</param>
/// <param name="ChangeId">The change identifier of this version.</param>
/// <param name="Info">The object information.</param>
/// <param name="Body">The decoded body.</param>
/// <param name="UnknownBytes">The number of bytes of elements this reader does not understand.</param>
public sealed record VaultObject(Id16 ObjectId, Id16 ChangeId, ObjectInfo Info, IObjectBody Body, long UnknownBytes)
{
    /// <summary>Gets the Kind of the object.</summary>
    public ObjectKind Kind => Info.Kind;

    /// <summary>
    /// Gets a value indicating whether the body of the object may be edited: its Kind is known, it is neither a derived-ID
    /// Kind, a tombstone nor an attachment chunk, and it holds at most 64 KiB of unknown data. Tombstoning is governed by
    /// <see cref="ObjectKindRules.CanBeTombstoned"/> instead.
    /// </summary>
    public bool IsEditable =>
        UnknownBytes <= FormatLimits.MaxUnknownBytesPerObject
        && ObjectKindRules.IsKnown(Info.Kind)
        && !ObjectKindRules.IsDerivedId(Info.Kind)
        && Info.Kind is not (ObjectKind.Tombstone or ObjectKind.AttachmentChunk);

    /// <summary>Gets the unknown root-level elements of the plaintext, which a save writes back.</summary>
    internal IReadOnlyList<TlvElement> UnknownRootElements { get; init; } = [];

    /// <summary>Gets the exact sealed bytes the object was read from or written as; a save copies an unchanged object from them.</summary>
    internal SealedObject Sealed { get; init; } = null!;
}
