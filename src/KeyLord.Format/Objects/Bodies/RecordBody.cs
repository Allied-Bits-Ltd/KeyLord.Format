// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of a record.</summary>
/// <param name="Title">The title.</param>
/// <param name="Created">When the record was created.</param>
/// <param name="Modified">When the record was last modified.</param>
/// <param name="Label">The optional label.</param>
/// <param name="CardType">The identifier of the catalog card.</param>
/// <param name="CatalogVersion">The catalog version of the writer, informational.</param>
/// <param name="Fields">The fields, in display order.</param>
/// <param name="CustomFields">The user-defined fields, in display order.</param>
/// <param name="Notes">The notes, kept verbatim.</param>
/// <param name="Expiry">The expiry, if any.</param>
/// <param name="History">The earlier values, oldest first.</param>
public sealed record RecordBody(
    string Title,
    VaultTimestamp Created,
    VaultTimestamp Modified,
    string? Label,
    string CardType,
    long? CatalogVersion,
    IReadOnlyList<RecordField> Fields,
    IReadOnlyList<CustomField> CustomFields,
    string? Notes,
    RecordExpiry? Expiry,
    IReadOnlyList<HistoryItem> History) : IObjectBody
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Fields = ").Append(Fields?.Count ?? 0).Append(", CustomFields = ").Append(CustomFields?.Count ?? 0).Append(", History = ").Append(History?.Count ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.Record"/>.</summary>
    public ObjectKind Kind => ObjectKind.Record;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];

    /// <summary>Gets the elements of the history container that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> HistoryUnknownElements { get; init; } = [];

    /// <summary>Gets the log of changes to key parts, oldest first, in the order they were written (never sorted by time). At most <see cref="FormatLimits.MaxKeyChanges"/> entries.</summary>
    public IReadOnlyList<KeyChange> KeyChanges { get; init; } = [];

    /// <summary>Gets the elements of the key-change container that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> KeyChangesUnknownElements { get; init; } = [];
}

/// <summary>The value of a field, in one of the five storage kinds.</summary>
public abstract record FieldValue
{
    private protected FieldValue()
    {
    }

    /// <summary>Gets the storage kind of the value.</summary>
    public abstract StorageKind Kind { get; }
}

/// <summary>A text value.</summary>
/// <param name="Value">The text.</param>
public sealed record TextValue(string Value) : FieldValue
{
    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Text;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Length = ").Append(Value?.Length ?? 0);
        return true;
    }
}

/// <summary>An integer value.</summary>
/// <param name="Value">The integer.</param>
public sealed record IntegerValue(long Value) : FieldValue
{
    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Integer;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("<redacted>");
        return true;
    }
}

/// <summary>A flag value.</summary>
/// <param name="Value">The flag.</param>
public sealed record FlagValue(bool Value) : FieldValue
{
    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Flag;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("<redacted>");
        return true;
    }
}

/// <summary>A date value; any millisecond count is valid, including dates before 1970.</summary>
/// <param name="Value">The point in time.</param>
public sealed record DateValue(VaultTimestamp Value) : FieldValue
{
    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Date;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("<redacted>");
        return true;
    }
}

/// <summary>A binary value of at most 64 KiB.</summary>
/// <param name="Bytes">The bytes.</param>
public sealed record BinaryValue(ReadOnlyMemory<byte> Bytes) : FieldValue
{
    /// <inheritdoc/>
    public override StorageKind Kind => StorageKind.Binary;

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    protected override bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Length = ").Append(Bytes.Length);
        return true;
    }
}

/// <summary>A field of a record or of a history item.</summary>
/// <param name="FieldId">The identifier of the field in the card catalog: a lowercase letter followed by up to 63 lowercase letters, digits or underscores.</param>
/// <param name="Value">The value.</param>
public sealed record RecordField(string FieldId, FieldValue Value)
{
    /// <summary>Gets the elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>A field the user defined.</summary>
/// <param name="Caption">The caption, at most 128 Unicode scalar values.</param>
/// <param name="Secret">Whether the value is masked.</param>
/// <param name="Value">The value.</param>
public sealed record CustomField(string Caption, bool Secret, FieldValue Value)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Secret = ").Append(Secret).Append(", CaptionLength = ").Append(Caption?.Length ?? 0).Append(", Value = ").Append(Value);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>When a record expires.</summary>
/// <param name="ExpiresAt">The expiry time.</param>
/// <param name="WarnDays">How many days before the expiry to warn, 0 to 3,650.</param>
public sealed record RecordExpiry(VaultTimestamp ExpiresAt, long? WarnDays)
{
    /// <summary>Prints no member: the expiry date and the warning days are vault content (spec 11.4).</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("ExpiresAt = <redacted>, WarnDays = <redacted>, UnknownElements = ").Append(UnknownElements?.Count ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>The values a record had before one change.</summary>
/// <param name="ChangedAt">When the change was made, if known.</param>
/// <param name="Fields">The earlier values, 1 to 32 of them.</param>
public sealed record HistoryItem(VaultTimestamp? ChangedAt, IReadOnlyList<RecordField> Fields)
{
    /// <summary>Gets the elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>One entry of the key-change log of a record: a key part whose value was added, replaced or removed.</summary>
/// <param name="ChangedAt">When the change was made; informational only.</param>
/// <param name="FieldId">The identifier of the field that holds the key: a lowercase letter followed by up to 63 lowercase letters, digits or underscores.</param>
/// <param name="PartId">The identifier of the part of the field, with the same pattern as <paramref name="FieldId"/>.</param>
/// <param name="OldFingerprint">The 32-byte fingerprint of the earlier value; null if the part was added.</param>
/// <param name="NewFingerprint">The 32-byte fingerprint of the new value; null if the part was removed.</param>
public sealed record KeyChange(
    VaultTimestamp ChangedAt,
    string FieldId,
    string PartId,
    ReadOnlyMemory<byte>? OldFingerprint,
    ReadOnlyMemory<byte>? NewFingerprint)
{
    /// <summary>Gets the elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
