// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of a deleted-set shard: the objects whose identifiers start with one byte value and that were deleted.</summary>
/// <param name="Entries">The entries; the writer sorts them by object identifier, the reader accepts any order.</param>
public sealed record DeletedSetShardBody(IReadOnlyList<DeletedEntry> Entries) : IObjectBody
{
    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.DeletedSetShard"/>.</summary>
    public ObjectKind Kind => ObjectKind.DeletedSetShard;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>One deleted object in a shard.</summary>
/// <param name="ObjectId">The identifier of the deleted object.</param>
/// <param name="FinalChangeId">The identifier of the last change of the object.</param>
/// <param name="DeletedAt">When the object was deleted.</param>
public sealed record DeletedEntry(Id16 ObjectId, Id16 FinalChangeId, VaultTimestamp DeletedAt)
{
    /// <summary>Gets the entry elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
