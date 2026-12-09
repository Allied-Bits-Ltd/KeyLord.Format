// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

#pragma warning disable SA1649 // The file groups the group-format types.

namespace KeyLord.Format.Catalog;

using KeyLord.Format.Objects;

/// <summary>One part of a group format.</summary>
/// <param name="PartId">The part identifier.</param>
/// <param name="Storage">The storage kind of the part's value.</param>
/// <param name="Secret">Whether the part is masked and never searched.</param>
/// <param name="Required">Whether a new value needs the part.</param>
/// <param name="KeyBearing">Whether a change of the part counts as a change of the key.</param>
public sealed record GroupPartDefinition(string PartId, StorageKind Storage, bool Secret, bool Required, bool KeyBearing);

/// <summary>The parts of each group format.</summary>
public static class GroupFormats
{
    private static readonly IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> Formats =
        new Dictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>>
        {
            [FieldFormat.SshKey] =
            [
                new("private_key", StorageKind.Text, true, true, true),
                new("public_key", StorageKind.Text, false, true, true),
                new("passphrase", StorageKind.Text, true, false, false),
                new("comment", StorageKind.Text, false, false, false),
            ],
            [FieldFormat.X509Certificate] =
            [
                new("certificate", StorageKind.Binary, false, true, true),
                new("chain", StorageKind.Binary, false, false, true),
                new("private_key", StorageKind.Binary, true, false, true),
                new("key_password", StorageKind.Text, true, false, false),
            ],
            [FieldFormat.Pkcs12] =
            [
                new("file", StorageKind.Binary, true, true, true),
                new("password", StorageKind.Text, true, false, false),
            ],
        };

    /// <summary>Gets every group format with its parts.</summary>
    public static IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> All => Formats;

    /// <summary>Tells whether a format is a group format.</summary>
    /// <param name="format">The format.</param>
    /// <returns><see langword="true"/> when the format stores a group of parts.</returns>
    public static bool IsGroup(FieldFormat format) => Formats.ContainsKey(format);

    /// <summary>Gets the parts of a group format.</summary>
    /// <param name="format">The format.</param>
    /// <returns>The parts, or an empty list when the format is not a group format.</returns>
    public static IReadOnlyList<GroupPartDefinition> PartsOf(FieldFormat format) =>
        Formats.TryGetValue(format, out IReadOnlyList<GroupPartDefinition>? parts) ? parts : [];
}
