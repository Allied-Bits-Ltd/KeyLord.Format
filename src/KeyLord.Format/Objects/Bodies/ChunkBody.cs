// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of an attachment chunk: one piece of the attachment content.</summary>
/// <param name="Index">The position of the chunk in the attachment's chunk list, at least 0.</param>
/// <param name="Data">The content bytes, 1 to 1,047,552.</param>
public sealed record ChunkBody(long Index, ReadOnlyMemory<byte> Data) : IObjectBody
{
    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.AttachmentChunk"/>.</summary>
    public ObjectKind Kind => ObjectKind.AttachmentChunk;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
