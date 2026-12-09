// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>The rule for one tag within a <see cref="TlvSchema"/>.</summary>
/// <param name="Tag">The tag.</param>
/// <param name="Type">The required value type.</param>
/// <param name="Repeatable">Whether the tag may occur more than once.</param>
/// <param name="MaxLength">The largest allowed value length in bytes.</param>
/// <param name="Children">The schema of a container's children; null decodes them generically.</param>
/// <param name="MinCount">The least number of occurrences; 1 makes the tag required.</param>
/// <param name="MaxCount">The greatest number of occurrences.</param>
public sealed record TlvTagRule(
    ushort Tag,
    TlvType Type,
    bool Repeatable = false,
    int MaxLength = int.MaxValue,
    TlvSchema? Children = null,
    int MinCount = 0,
    int MaxCount = int.MaxValue)
{
    /// <summary>Gets the exact value length in bytes, when the rule fixes one.</summary>
    public int? ExactLength { get; init; }

    /// <summary>
    /// Gets a value indicating whether the container's children are decoded with the structural checks only
    /// (the fixed lengths, Bool values and strings are not checked yet); the owner then validates them with <see cref="TlvDecoder.TryApply"/>.
    /// </summary>
    public bool LenientChildren { get; init; }

    /// <summary>
    /// Gets a value indicating whether the contents of the container are left unparsed: the element keeps its bytes and has
    /// no children, and a fault inside it can never fail the structure around it. The owner reads the contents itself.
    /// </summary>
    public bool OpaqueChildren { get; init; }
}
