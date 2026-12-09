// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>Decodes TLV sequences and checks them against a schema.</summary>
public static class TlvDecoder
{
    private const ushort PaddingTag = 0xFFFF;

    private enum Outcome
    {
        Ok,
        UnknownCritical,
        Breach,
    }

    /// <summary>Decodes a sequence of elements and validates it against a schema.</summary>
    /// <param name="sequence">The encoded elements.</param>
    /// <param name="schema">The schema.</param>
    /// <param name="unknownBytes">The total encoded length of the outermost unknown elements, at any depth.</param>
    /// <param name="formatMinor">The <c>format_minor</c> that decides how an unknown critical tag is reported.</param>
    /// <returns>The elements in input order.</returns>
    /// <exception cref="VaultFormatException">The sequence is malformed or breaks the schema.</exception>
    public static IReadOnlyList<TlvElement> Decode(ReadOnlyMemory<byte> sequence, TlvSchema schema, out long unknownBytes, byte formatMinor = 0)
    {
        ArgumentNullException.ThrowIfNull(schema);
        var parsed = ParseSequence(sequence, 0, schema, deferValues: false);
        long unknown = 0;
        var outcome = Validate(parsed, schema, ref unknown, out var validated);
        switch (outcome)
        {
            case Outcome.UnknownCritical:
                throw new VaultFormatException(
                    formatMinor > FormatLimits.KnownFormatMinor ? FormatError.UnsupportedVersion : FormatError.Corrupt,
                    "Unknown critical element.");
            case Outcome.Breach:
                throw new VaultFormatException(FormatError.Corrupt, "Element breaks the schema.");
            default:
                unknownBytes = unknown;
                return validated;
        }
    }

    /// <summary>Applies the schema checks to elements that were decoded leniently.</summary>
    /// <param name="elements">The elements.</param>
    /// <param name="schema">The schema.</param>
    /// <param name="validated">The elements with known ones marked, when the schema holds.</param>
    /// <param name="unknownBytes">The total encoded length of the outermost unknown elements, counted as <see cref="Decode"/> does; zero on failure.</param>
    /// <returns>True if the elements satisfy the schema; false for any breach, including an unknown critical tag, an invalid string, a wrong fixed length or a Bool value other than 0 or 1.</returns>
    public static bool TryApply(IReadOnlyList<TlvElement> elements, TlvSchema schema, out IReadOnlyList<TlvElement> validated, out long unknownBytes)
    {
        ArgumentNullException.ThrowIfNull(elements);
        ArgumentNullException.ThrowIfNull(schema);
        validated = Array.Empty<TlvElement>();
        unknownBytes = 0;
        foreach (var element in elements)
        {
            if (!ValuesValid(element))
            {
                return false;
            }
        }

        long unknown = 0;
        if (Validate(elements, schema, ref unknown, out var result) != Outcome.Ok)
        {
            return false;
        }

        validated = result;
        unknownBytes = unknown;
        return true;
    }

    private static bool ValuesValid(TlvElement element)
    {
        if (!TlvValues.IsValid(element.Type, element.Value.Span))
        {
            return false;
        }

        foreach (var child in element.Children)
        {
            if (!ValuesValid(child))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Parses the content of an object body against the schema of its Kind, strictly; opaque containers are not entered.</summary>
    /// <param name="content">The encoded children of the body element.</param>
    /// <param name="schema">The schema whose rules tell which containers are opaque.</param>
    /// <returns>The elements, not yet validated.</returns>
    internal static IReadOnlyList<TlvElement> ParseBodyContent(ReadOnlyMemory<byte> content, TlvSchema schema)
        => ParseSequence(content, 1, schema, deferValues: false);

    private static List<TlvElement> ParseSequence(ReadOnlyMemory<byte> sequence, int depth, TlvSchema schema, bool deferValues)
    {
        var result = new List<TlvElement>();
        var reader = new TlvReader(sequence.Span, deferValues);
        while (reader.TryRead(out var header, out var value, out var offset))
        {
            var raw = sequence.Slice(offset, TlvHeader.Size + value.Length);
            var valueMemory = raw.Slice(TlvHeader.Size);
            TlvTagRule? rule = null;
            if (!schema.IsOpen && schema.TryGetRule(header.Tag, out var found) && found.Type == header.Type)
            {
                rule = found;
            }

            if (header.Type == TlvType.String && !deferValues)
            {
                TlvValues.ReadString(value);
            }

            IReadOnlyList<TlvElement> children = Array.Empty<TlvElement>();
            if (header.Type == TlvType.Container && !(rule?.OpaqueChildren ?? false))
            {
                if (depth + 1 > FormatLimits.MaxDepth)
                {
                    throw new VaultFormatException(FormatError.Corrupt, "Containers are nested too deeply.");
                }

                var childSchema = rule?.Children ?? TlvSchema.Open;
                var childDefer = deferValues || (rule?.LenientChildren ?? false);
                children = ParseSequence(valueMemory, depth + 1, childSchema, childDefer);
            }

            result.Add(TlvElement.Decoded(header.Tag, header.Type, valueMemory, children, raw));
        }

        return result;
    }

    private static Outcome Validate(IReadOnlyList<TlvElement> elements, TlvSchema schema, ref long unknown, out IReadOnlyList<TlvElement> validated)
    {
        if (schema.IsOpen)
        {
            foreach (var element in elements)
            {
                unknown += element.EncodedLength;
            }

            validated = elements;
            return Outcome.Ok;
        }

        var counts = new Dictionary<ushort, int>();
        var result = new List<TlvElement>(elements.Count);
        validated = result;
        foreach (var element in elements)
        {
            if (!schema.TryGetRule(element.Tag, out var rule))
            {
                if (!element.IsIgnorable)
                {
                    return Outcome.UnknownCritical;
                }

                unknown += element.EncodedLength;
                result.Add(element);
                continue;
            }

            if (element.Type != rule.Type)
            {
                return Outcome.Breach;
            }

            var length = element.Value.Length;
            if (element.Tag != PaddingTag
                && (length > rule.MaxLength || (rule.ExactLength is { } exact && length != exact)))
            {
                return Outcome.Breach;
            }

            counts.TryGetValue(element.Tag, out var seen);
            seen++;
            counts[element.Tag] = seen;
            if ((!rule.Repeatable && seen > 1) || seen > rule.MaxCount)
            {
                return Outcome.Breach;
            }

            var children = element.Children;
            if (element.Type == TlvType.Container && rule.Children is { } childSchema && !rule.LenientChildren)
            {
                var childOutcome = Validate(children, childSchema, ref unknown, out var checkedChildren);
                if (childOutcome != Outcome.Ok)
                {
                    return childOutcome;
                }

                children = checkedChildren;
            }

            result.Add(element.AsKnown(children));
        }

        foreach (var rule in schema.Rules)
        {
            counts.TryGetValue(rule.Tag, out var seen);
            if (seen < rule.MinCount)
            {
                return Outcome.Breach;
            }
        }

        return Outcome.Ok;
    }
}
