// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Attachments;

/// <summary>The outcome of extracting an attachment.</summary>
public enum AttachmentExtractStatus
{
    /// <summary>The content was verified and written to the destination.</summary>
    Ok,

    /// <summary>A chunk listed by the attachment was not found.</summary>
    MissingChunk,

    /// <summary>A chunk does not belong to the attachment.</summary>
    ChunkParentMismatch,

    /// <summary>A chunk's index differs from its position in the chunk list.</summary>
    ChunkIndexMismatch,

    /// <summary>The number of chunks does not fit the attachment size.</summary>
    ChunkCountMismatch,

    /// <summary>The chunks do not add up to the attachment size.</summary>
    SizeMismatch,

    /// <summary>The SHA-256 of the content differs from the one recorded.</summary>
    HashMismatch,
}
