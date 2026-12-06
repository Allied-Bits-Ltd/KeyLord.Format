// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Tlv;

/// <summary>The schema of the body of each Kind.</summary>
internal static class ObjectSchemas
{
    /// <summary>Returns the schema that validates the body of the Kind.</summary>
    /// <param name="kind">The Kind.</param>
    /// <returns>The schema; unknown Kinds use the open schema.</returns>
    public static TlvSchema For(ObjectKind kind) => TlvSchema.Open;
}
