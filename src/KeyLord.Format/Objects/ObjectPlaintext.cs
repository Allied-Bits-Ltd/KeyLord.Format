// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Tlv;

/// <summary>A decoded object plaintext.</summary>
public sealed class ObjectPlaintext
{
    internal ObjectPlaintext(ObjectInfo info, TlvElement body, IReadOnlyList<TlvElement> unknownRootElements, long unknownBytes)
    {
        Info = info;
        Body = body;
        UnknownRootElements = unknownRootElements;
        UnknownBytes = unknownBytes;
    }

    /// <summary>Gets the common header.</summary>
    public ObjectInfo Info { get; }

    /// <summary>
    /// Gets the body element. It shares memory with the plaintext it was decoded from: decode it (or call
    /// <see cref="TlvElement.Detach"/>) before that buffer is wiped, and do not keep this instance after the wipe.
    /// </summary>
    public TlvElement Body { get; }

    /// <summary>Gets the root elements that this reader does not know.</summary>
    public IReadOnlyList<TlvElement> UnknownRootElements { get; }

    /// <summary>Gets the total length of the unknown elements in the header, the root and the body.</summary>
    public long UnknownBytes { get; }

    /// <summary>
    /// Gets a value indicating whether the body may be edited: the unknown data fits the limit, the Kind is known
    /// and its identifiers are not derived. Tombstoning is governed by <see cref="ObjectKindRules.CanBeTombstoned"/> instead.
    /// </summary>
    public bool IsEditable =>
        UnknownBytes <= FormatLimits.MaxUnknownBytesPerObject
        && ObjectKindRules.IsKnown(Info.Kind)
        && !ObjectKindRules.IsDerivedId(Info.Kind);
}
