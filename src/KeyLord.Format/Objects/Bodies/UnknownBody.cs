// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of an object of an unknown Kind, kept as it was read.</summary>
/// <param name="Kind">The Kind of the object.</param>
/// <param name="Raw">The body element.</param>
public sealed record UnknownBody(ObjectKind Kind, TlvElement Raw) : IObjectBody
{
    /// <summary>Gets the children of the body, none of which is interpreted.</summary>
    public IReadOnlyList<TlvElement> UnknownElements => Raw.Children;
}
