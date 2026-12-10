// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>
/// A group: one entity made of several named parts that belong together, for example an SSH key with its passphrase. For
/// repeats, history, required checks and card changes it is a single field value.
/// </summary>
/// <param name="Parts">The parts, 1 to 16, with distinct identifiers. They are written sorted by the raw bytes of their identifiers.</param>
public sealed record GroupValue(IReadOnlyList<GroupPart> Parts) : FieldValue
{
    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Group;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Parts = ").Append(Parts?.Count ?? 0);
        return true;
    }

    /// <summary>Gets the elements of the group that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>One part of a group.</summary>
/// <param name="PartId">The identifier of the part: a lowercase letter followed by up to 63 lowercase letters, digits or underscores.</param>
/// <param name="Value">The value, of any storage kind except <see cref="StorageKind.Group"/>.</param>
public sealed record GroupPart(string PartId, FieldValue Value)
{
    /// <summary>Gets the elements of the part that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>
/// A group that breaks a rule of the format. The field that holds it is an unknown field: masked, read-only, preserved and
/// deletable. Its bytes are written back exactly as they were read: the parts are never re-sorted or re-encoded.
/// </summary>
public sealed record MalformedGroupValue : FieldValue
{
    internal MalformedGroupValue(MalformedGroupReason reason, TlvElement raw)
    {
        Reason = reason;
        Raw = raw;
    }

    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Group;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Reason = ").Append(Reason);
        return true;
    }

    /// <summary>Gets the first rule the group breaks.</summary>
    public MalformedGroupReason Reason { get; }

    /// <summary>Gets the original <c>Group</c> element, header included.</summary>
    public ReadOnlyMemory<byte> EncodedElement => Raw.Raw ?? ReadOnlyMemory<byte>.Empty;

    /// <summary>Gets the original element, written back as it is.</summary>
    internal TlvElement Raw { get; }
}

/// <summary>The rule that a malformed group breaks.</summary>
public enum MalformedGroupReason
{
    /// <summary>The group has no parts.</summary>
    NoParts,

    /// <summary>The group has more than 16 parts.</summary>
    TooManyParts,

    /// <summary>The group is longer than 262,144 bytes.</summary>
    TooLarge,

    /// <summary>Two parts share an identifier.</summary>
    DuplicatePartId,

    /// <summary>The parts are not sorted by the raw bytes of their identifiers.</summary>
    PartsOutOfOrder,

    /// <summary>A part has no identifier, or one that does not match the identifier pattern.</summary>
    InvalidPartId,

    /// <summary>A part does not hold exactly one value.</summary>
    PartValueCount,

    /// <summary>A part holds another group.</summary>
    NestedGroup,

    /// <summary>A part value is longer than a field value may be.</summary>
    PartValueTooLarge,

    /// <summary>The group is in a custom field, which never holds a group.</summary>
    InCustomField,

    /// <summary>The contents of the group are faulty: an unknown critical tag, a wrong type, a broken value or a broken structure.</summary>
    InvalidContent,
}
