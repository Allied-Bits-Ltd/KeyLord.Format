// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Tlv;

/// <summary>The decoded body of an object.</summary>
public interface IObjectBody
{
    /// <summary>Gets the Kind of the object the body belongs to.</summary>
    ObjectKind Kind { get; }

    /// <summary>Gets the body elements that this reader does not know.</summary>
    IReadOnlyList<TlvElement> UnknownElements { get; }
}
