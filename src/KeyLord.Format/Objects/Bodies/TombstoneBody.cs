// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of a tombstone, which replaces a deleted object.</summary>
/// <param name="DeletedAt">When the object was deleted.</param>
/// <param name="PreviousKind">The Kind the object had before it was deleted.</param>
public sealed record TombstoneBody(VaultTimestamp DeletedAt, ObjectKind PreviousKind) : IObjectBody
{
    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.Tombstone"/>.</summary>
    public ObjectKind Kind => ObjectKind.Tombstone;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
