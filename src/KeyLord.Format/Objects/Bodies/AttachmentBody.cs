// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of an attachment: the description of a file whose content lives in chunk objects.</summary>
/// <param name="Name">The file name as stored; at most 255 scalar values. Sanitize it before using it as a path.</param>
/// <param name="Size">The content length in bytes, 0 to 268,435,456.</param>
/// <param name="Sha256">The SHA-256 of the complete content, 32 bytes.</param>
/// <param name="Chunks">The chunk objects in order; their count is the content length divided by the chunk size, rounded up.</param>
/// <param name="MediaType">The informational media type; never used for launching.</param>
/// <param name="Created">When the attachment was created.</param>
public sealed record AttachmentBody(
    string Name,
    long Size,
    ReadOnlyMemory<byte> Sha256,
    IReadOnlyList<Id16> Chunks,
    string? MediaType,
    VaultTimestamp Created) : IObjectBody
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("NameLength = ").Append(Name?.Length ?? 0).Append(", Size = ").Append(Size).Append(", Chunks = ").Append(Chunks?.Count ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.Attachment"/>.</summary>
    public ObjectKind Kind => ObjectKind.Attachment;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];

    /// <summary>Gets the unknown elements inside the chunk list, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> ChunkListUnknownElements { get; init; } = [];
}
