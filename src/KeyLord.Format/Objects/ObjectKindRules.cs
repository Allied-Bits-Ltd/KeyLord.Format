// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>Rules that depend only on the Kind of an object.</summary>
public static class ObjectKindRules
{
    /// <summary>Tells whether the Kind is one of the nine defined Kinds.</summary>
    /// <param name="kind">The Kind.</param>
    /// <returns>True for the defined Kinds.</returns>
    public static bool IsKnown(ObjectKind kind) => kind >= ObjectKind.Folder && kind <= ObjectKind.ReIdKeyHistory;

    /// <summary>Tells whether objects of the Kind have identifiers derived from the vault keys.</summary>
    /// <param name="kind">The Kind.</param>
    /// <returns>True for deleted-set shards, device states, epoch recipients and re-identification key history.</returns>
    public static bool IsDerivedId(ObjectKind kind) =>
        kind is ObjectKind.DeletedSetShard or ObjectKind.DeviceState or ObjectKind.EpochRecipients or ObjectKind.ReIdKeyHistory;

    /// <summary>Tells whether an object of the Kind may be replaced by a tombstone.</summary>
    /// <param name="kind">The Kind.</param>
    /// <returns>True for folders, records, attachments and unknown Kinds; never for chunks, tombstones or derived-identifier Kinds.</returns>
    public static bool CanBeTombstoned(ObjectKind kind) =>
        kind is ObjectKind.Folder or ObjectKind.Record or ObjectKind.Attachment || !IsKnown(kind);

    /// <summary>Tells whether an object of the Kind may be copied.</summary>
    /// <param name="kind">The Kind.</param>
    /// <returns>True for records, attachments and unknown Kinds.</returns>
    public static bool CanBeCopied(ObjectKind kind) =>
        kind is ObjectKind.Record or ObjectKind.Attachment || !IsKnown(kind);

    /// <summary>Tells whether a version of Kind <paramref name="next"/> may follow a version of Kind <paramref name="first"/> for the same object.</summary>
    /// <param name="first">The Kind of the earlier version.</param>
    /// <param name="next">The Kind of the later version.</param>
    /// <returns>True if the Kind is unchanged, or the later version is a tombstone of an eligible Kind.</returns>
    public static bool IsAllowedSuccessor(ObjectKind first, ObjectKind next) =>
        first == next || (next == ObjectKind.Tombstone && CanBeTombstoned(first));

    /// <summary>Tells whether a value is allowed as the previous Kind of a tombstone: a folder, record or attachment, or an unknown Kind.</summary>
    /// <param name="previousKind">The stored value.</param>
    /// <returns>True for 1, 2, 3 and any value of 10 or more.</returns>
    public static bool IsValidTombstonePreviousKind(long previousKind) =>
        previousKind is >= 1 and <= 3 || previousKind >= (long)ObjectKind.ReIdKeyHistory + 1;

    /// <summary>Tells whether a version of Kind <paramref name="next"/> may follow a version of Kind <paramref name="first"/>, taking the previous Kind a tombstone records into account.</summary>
    /// <param name="first">The Kind of the earlier version.</param>
    /// <param name="next">The Kind of the later version.</param>
    /// <param name="tombstonePreviousKind">The previous Kind recorded by the later version when it is a tombstone; otherwise null.</param>
    /// <returns>True if the Kind is unchanged, or the later version is a tombstone of an eligible Kind that records that Kind.</returns>
    public static bool IsAllowedSuccessor(ObjectKind first, ObjectKind next, ObjectKind? tombstonePreviousKind) =>
        first == next || (next == ObjectKind.Tombstone && CanBeTombstoned(first) && tombstonePreviousKind == first);
}
