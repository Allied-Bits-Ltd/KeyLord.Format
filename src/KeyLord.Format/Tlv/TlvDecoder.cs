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
        var parsed = ParseSequence(sequence, 0);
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
    /// <returns>True if the elements satisfy the schema; false for any breach, including an unknown critical tag.</returns>
    public static bool TryApply(IReadOnlyList<TlvElement> elements, TlvSchema schema, out IReadOnlyList<TlvElement> validated)
    {
        ArgumentNullException.ThrowIfNull(elements);
        ArgumentNullException.ThrowIfNull(schema);
        long unknown = 0;
        if (Validate(elements, schema, ref unknown, out var result) == Outcome.Ok)
        {
            validated = result;
            return true;
        }

        validated = Array.Empty<TlvElement>();
        return false;
    }

    private static List<TlvElement> ParseSequence(ReadOnlyMemory<byte> sequence, int depth)
    {
        var result = new List<TlvElement>();
        var reader = new TlvReader(sequence.Span);
        while (reader.TryRead(out var header, out var value, out var offset))
        {
            var raw = sequence.Slice(offset, TlvHeader.Size + value.Length);
            var valueMemory = raw.Slice(TlvHeader.Size);
            IReadOnlyList<TlvElement> children = Array.Empty<TlvElement>();
            if (header.Type == TlvType.Container)
            {
                if (depth + 1 > FormatLimits.MaxDepth)
                {
                    throw new VaultFormatException(FormatError.Corrupt, "Containers are nested too deeply.");
                }

                children = ParseSequence(valueMemory, depth + 1);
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
