// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>
/// Compares field values as stored: text ordinally, binary values byte for byte, groups part by part in their order (identifiers,
/// values and unknown elements), and malformed groups by their encoded bytes.
/// </summary>
internal static class FieldValueComparer
{
    /// <summary>Tells whether two field values are equal as stored.</summary>
    public static bool Equal(FieldValue a, FieldValue b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        return (a, b) switch
        {
            (TextValue x, TextValue y) => string.Equals(x.Value, y.Value, StringComparison.Ordinal),
            (IntegerValue x, IntegerValue y) => x.Value == y.Value,
            (FlagValue x, FlagValue y) => x.Value == y.Value,
            (DateValue x, DateValue y) => x.Value == y.Value,
            (BinaryValue x, BinaryValue y) => x.Bytes.Span.SequenceEqual(y.Bytes.Span),
            (GroupValue x, GroupValue y) => GroupsEqual(x, y),
            (MalformedGroupValue x, MalformedGroupValue y) => x.EncodedElement.Span.SequenceEqual(y.EncodedElement.Span),
            _ => false,
        };
    }

    /// <summary>Tells whether two value lists are equal: the same count and equal values in the same order.</summary>
    public static bool ListsEqual(IReadOnlyList<FieldValue> a, IReadOnlyList<FieldValue> b)
    {
        if (a.Count != b.Count)
        {
            return false;
        }

        for (var i = 0; i < a.Count; i++)
        {
            if (!Equal(a[i], b[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool GroupsEqual(GroupValue a, GroupValue b)
    {
        if (a.Parts.Count != b.Parts.Count || !ElementsEqual(a.UnknownElements, b.UnknownElements))
        {
            return false;
        }

        for (var i = 0; i < a.Parts.Count; i++)
        {
            var x = a.Parts[i];
            var y = b.Parts[i];
            if (!string.Equals(x.PartId, y.PartId, StringComparison.Ordinal) || !Equal(x.Value, y.Value) || !ElementsEqual(x.UnknownElements, y.UnknownElements))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Tells whether two lists of elements are equal: tags, types, values and children, in order.</summary>
    public static bool ElementsEqual(IReadOnlyList<TlvElement> a, IReadOnlyList<TlvElement> b)
    {
        if (a.Count != b.Count)
        {
            return false;
        }

        for (var i = 0; i < a.Count; i++)
        {
            var x = a[i];
            var y = b[i];
            if (x.Tag != y.Tag || x.Type != y.Type || !x.Value.Span.SequenceEqual(y.Value.Span) || !ElementsEqual(x.Children, y.Children))
            {
                return false;
            }
        }

        return true;
    }
}
