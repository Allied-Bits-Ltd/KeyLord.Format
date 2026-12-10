// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

#pragma warning disable SA1649 // The file groups the catalog model types.

namespace KeyLord.Format.Catalog;

using System.Text.Json.Serialization;
using KeyLord.Format.Objects;

/// <summary>The format of a field: its storage kind, canonical stored form and editor behavior.</summary>
public enum FieldFormat
{
    /// <summary>A single line of text.</summary>
    [JsonStringEnumMemberName("text")]
    Text,

    /// <summary>Text with line breaks.</summary>
    [JsonStringEnumMemberName("multiline")]
    Multiline,

    /// <summary>An absolute URI.</summary>
    [JsonStringEnumMemberName("url")]
    Url,

    /// <summary>An email address.</summary>
    [JsonStringEnumMemberName("email")]
    Email,

    /// <summary>A phone number.</summary>
    [JsonStringEnumMemberName("phone")]
    Phone,

    /// <summary>A DNS name, an IPv4 address or an IPv6 address.</summary>
    [JsonStringEnumMemberName("hostname")]
    Hostname,

    /// <summary>An integer.</summary>
    [JsonStringEnumMemberName("integer")]
    Integer,

    /// <summary>A decimal number stored as text.</summary>
    [JsonStringEnumMemberName("decimal")]
    Decimal,

    /// <summary>A calendar date.</summary>
    [JsonStringEnumMemberName("date")]
    Date,

    /// <summary>A month and year.</summary>
    [JsonStringEnumMemberName("month_year")]
    MonthYear,

    /// <summary>A date and time.</summary>
    [JsonStringEnumMemberName("datetime")]
    DateTime,

    /// <summary>A yes or no value.</summary>
    [JsonStringEnumMemberName("boolean")]
    Boolean,

    /// <summary>One of a fixed list of options.</summary>
    [JsonStringEnumMemberName("choice")]
    Choice,

    /// <summary>A time-based one-time password key URI.</summary>
    [JsonStringEnumMemberName("totp")]
    Totp,

    /// <summary>Opaque bytes.</summary>
    [JsonStringEnumMemberName("blob")]
    Blob,

    /// <summary>An SSH key pair with its passphrase: a group of parts.</summary>
    [JsonStringEnumMemberName("ssh_key")]
    SshKey,

    /// <summary>An X.509 certificate, optionally with chain and private key: a group of parts.</summary>
    [JsonStringEnumMemberName("x509_certificate")]
    X509Certificate,

    /// <summary>A PKCS#12 bundle with its password: a group of parts.</summary>
    [JsonStringEnumMemberName("pkcs12")]
    Pkcs12,
}

/// <summary>Helpers for <see cref="FieldFormat"/>.</summary>
public static class FieldFormats
{
    /// <summary>Gets the storage kind that a format uses.</summary>
    /// <param name="format">The format.</param>
    /// <returns>The storage kind.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The format is not a defined member.</exception>
    public static StorageKind StorageOf(FieldFormat format) => format switch
    {
        FieldFormat.Text or FieldFormat.Multiline or FieldFormat.Url or FieldFormat.Email or FieldFormat.Phone
            or FieldFormat.Hostname or FieldFormat.Decimal or FieldFormat.Choice or FieldFormat.Totp => StorageKind.Text,
        FieldFormat.Integer => StorageKind.Integer,
        FieldFormat.Date or FieldFormat.MonthYear or FieldFormat.DateTime => StorageKind.Date,
        FieldFormat.Boolean => StorageKind.Flag,
        FieldFormat.Blob => StorageKind.Binary,
        FieldFormat.SshKey or FieldFormat.X509Certificate or FieldFormat.Pkcs12 => StorageKind.Group,
        _ => throw new ArgumentOutOfRangeException(nameof(format)),
    };

    /// <summary>Gets the name that the catalog JSON uses for a format.</summary>
    /// <param name="format">The format.</param>
    /// <returns>The name, for example <c>month_year</c>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The format is not a defined member.</exception>
    public static string NameOf(FieldFormat format) => format switch
    {
        FieldFormat.Text => "text",
        FieldFormat.Multiline => "multiline",
        FieldFormat.Url => "url",
        FieldFormat.Email => "email",
        FieldFormat.Phone => "phone",
        FieldFormat.Hostname => "hostname",
        FieldFormat.Integer => "integer",
        FieldFormat.Decimal => "decimal",
        FieldFormat.Date => "date",
        FieldFormat.MonthYear => "month_year",
        FieldFormat.DateTime => "datetime",
        FieldFormat.Boolean => "boolean",
        FieldFormat.Choice => "choice",
        FieldFormat.Totp => "totp",
        FieldFormat.Blob => "blob",
        FieldFormat.SshKey => "ssh_key",
        FieldFormat.X509Certificate => "x509_certificate",
        FieldFormat.Pkcs12 => "pkcs12",
        _ => throw new ArgumentOutOfRangeException(nameof(format)),
    };

    /// <summary>Finds the format that has the given catalog JSON name; the match is case-sensitive.</summary>
    /// <param name="name">The name.</param>
    /// <param name="format">The format, when the name is known.</param>
    /// <returns><see langword="true"/> when the name is known.</returns>
    public static bool TryParse(string? name, out FieldFormat format)
    {
        foreach (FieldFormat candidate in Enum.GetValues<FieldFormat>())
        {
            if (string.Equals(NameOf(candidate), name, StringComparison.Ordinal))
            {
                format = candidate;
                return true;
            }
        }

        format = default;
        return false;
    }
}

/// <summary>One option of a <see cref="FieldFormat.Choice"/> field.</summary>
/// <param name="Id">The option identifier, which is what a record stores.</param>
/// <param name="LabelKey">The resource key of the label.</param>
public sealed record ChoiceOption(string Id, string LabelKey);

/// <summary>A flag on a card field: how the app treats the field on that card. Flags are catalog-only and never stored in a vault.</summary>
public enum FieldFlag
{
    /// <summary>The field is one of the card's main fields and is shown prominently.</summary>
    [JsonStringEnumMemberName("important")]
    Important,

    /// <summary>A Copy to Clipboard operation is defined for a value of the field.</summary>
    [JsonStringEnumMemberName("canCopy")]
    CanCopy,
}

/// <summary>Helpers for <see cref="FieldFlag"/>.</summary>
public static class FieldFlags
{
    /// <summary>Gets the name that the catalog JSON uses for a flag.</summary>
    /// <param name="flag">The flag.</param>
    /// <returns>The name, for example <c>canCopy</c>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The flag is not a defined member.</exception>
    public static string NameOf(FieldFlag flag) => flag switch
    {
        FieldFlag.Important => "important",
        FieldFlag.CanCopy => "canCopy",
        _ => throw new ArgumentOutOfRangeException(nameof(flag)),
    };

    /// <summary>Finds the flag that has the given catalog JSON name; the match is case-sensitive.</summary>
    /// <param name="name">The name.</param>
    /// <param name="flag">The flag, when the name is known.</param>
    /// <returns><see langword="true"/> when the name is known.</returns>
    public static bool TryParse(string? name, out FieldFlag flag)
    {
        foreach (FieldFlag candidate in Enum.GetValues<FieldFlag>())
        {
            if (string.Equals(NameOf(candidate), name, StringComparison.Ordinal))
            {
                flag = candidate;
                return true;
            }
        }

        flag = default;
        return false;
    }
}

/// <summary>The restrictions of a card field. They are checked only when a user edits a value.</summary>
/// <param name="MinLength">The minimum length in Unicode scalar values.</param>
/// <param name="MaxLength">The maximum length in Unicode scalar values.</param>
/// <param name="Pattern">An anchored .NET regular expression.</param>
/// <param name="Min">The inclusive lower bound.</param>
/// <param name="Max">The inclusive upper bound.</param>
/// <param name="Options">The options of a choice field.</param>
/// <param name="Validator">The name of a named check.</param>
/// <param name="MaxCount">The maximum number of values of a repeatable field.</param>
public sealed record FieldRestrictions(
    int? MinLength,
    int? MaxLength,
    string? Pattern,
    string? Min,
    string? Max,
    IReadOnlyList<ChoiceOption>? Options,
    string? Validator,
    int? MaxCount);

/// <summary>A field as a card declares it.</summary>
/// <param name="Id">The global field identifier.</param>
/// <param name="CaptionKey">The resource key that overrides the registry caption, or <see langword="null"/>.</param>
/// <param name="Format">The format.</param>
/// <param name="Required">Whether a new record needs a value.</param>
/// <param name="Repeatable">Whether the field may have several values.</param>
/// <param name="Generator">Whether to offer the password generator.</param>
/// <param name="Searchable">Whether search covers the field.</param>
/// <param name="Role">The optional autofill role.</param>
/// <param name="HintKey">The optional resource key of a hint.</param>
/// <param name="Restrictions">The restrictions.</param>
public sealed record CardFieldDefinition(
    string Id,
    string? CaptionKey,
    FieldFormat Format,
    bool Required,
    bool Repeatable,
    bool Generator,
    bool Searchable,
    string? Role,
    string? HintKey,
    FieldRestrictions Restrictions)
{
    private readonly IReadOnlyList<FieldFlag> _flags = Array.AsReadOnly(Array.Empty<FieldFlag>());

    /// <summary>
    /// Gets the flags of the field on this card, each at most once in a valid catalog; empty when the field has none. The list is
    /// a read-only copy of the one it was set from.
    /// </summary>
    public IReadOnlyList<FieldFlag> Flags
    {
        get => _flags;
        init => _flags = Array.AsReadOnly((value ?? throw new ArgumentNullException(nameof(value))).ToArray());
    }

    /// <summary>Gets a value indicating whether the field has the <see cref="FieldFlag.Important"/> flag.</summary>
    public bool IsImportant => Flags.Contains(FieldFlag.Important);

    /// <summary>Gets a value indicating whether the field has the <see cref="FieldFlag.CanCopy"/> flag.</summary>
    public bool CanCopy => Flags.Contains(FieldFlag.CanCopy);

    /// <summary>Gets the maximum number of values: the declared <c>maxCount</c>, else 4 for a group format and 16 otherwise.</summary>
    public int EffectiveMaxCount => Restrictions.MaxCount ?? (GroupFormats.IsGroup(Format) ? 4 : 16);
}

/// <summary>A card: one kind of record.</summary>
/// <param name="Id">The card identifier.</param>
/// <param name="NameKey">The resource key of the name.</param>
/// <param name="IconKey">The optional icon key; <see langword="null"/> means the category icon.</param>
/// <param name="Category">The category identifier.</param>
/// <param name="Deprecated">Whether the card is hidden from the new-record list.</param>
/// <param name="Fields">The fields, in display order.</param>
public sealed record CardDefinition(
    string Id,
    string NameKey,
    string? IconKey,
    string Category,
    bool Deprecated,
    IReadOnlyList<CardFieldDefinition> Fields);

/// <summary>A global field identifier with its single meaning.</summary>
/// <param name="Id">The field identifier.</param>
/// <param name="Storage">The storage kind, which never changes.</param>
/// <param name="CaptionKey">The resource key of the caption.</param>
/// <param name="Secret">Whether the field is masked and never searched.</param>
/// <param name="History">Whether old values are kept in the record history.</param>
/// <param name="Deprecated">Whether editors hide the field unless it has a value.</param>
public sealed record FieldRegistryEntry(
    string Id,
    StorageKind Storage,
    string CaptionKey,
    bool Secret,
    bool History,
    bool Deprecated)
{
    /// <summary>Gets the group format of a <see cref="StorageKind.Group"/> field, taken from the cards that use it; <see langword="null"/> when no card uses the field as a group.</summary>
    public FieldFormat? GroupFormat { get; init; }
}
