// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>The Kind of an object. Every value not listed here, including the reserved 10, is an unknown Kind.</summary>
public enum ObjectKind : long
{
    /// <summary>A folder.</summary>
    Folder = 1,

    /// <summary>A record.</summary>
    Record = 2,

    /// <summary>An attachment.</summary>
    Attachment = 3,

    /// <summary>A tombstone that replaces a deleted object.</summary>
    Tombstone = 4,

    /// <summary>A shard of the deleted set.</summary>
    DeletedSetShard = 5,

    /// <summary>The state of one device.</summary>
    DeviceState = 6,

    /// <summary>A chunk of an attachment.</summary>
    AttachmentChunk = 7,

    /// <summary>The epoch recipients.</summary>
    EpochRecipients = 8,

    /// <summary>The history of re-identification keys.</summary>
    ReIdKeyHistory = 9,
}
