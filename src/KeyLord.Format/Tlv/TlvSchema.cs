// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>The set of tags a sequence may contain.</summary>
public sealed class TlvSchema
{
    private readonly Dictionary<ushort, TlvTagRule> _rules;

    private TlvSchema(Dictionary<ushort, TlvTagRule> rules, bool isOpen)
    {
        _rules = rules;
        IsOpen = isOpen;
    }

    /// <summary>Gets a schema that accepts every tag and decodes each one generically as unknown.</summary>
    public static TlvSchema Open { get; } = new(new Dictionary<ushort, TlvTagRule>(), true);

    /// <summary>Gets a value indicating whether this is the open schema.</summary>
    internal bool IsOpen { get; }

    /// <summary>Gets the rules of the schema.</summary>
    internal IEnumerable<TlvTagRule> Rules => _rules.Values;

    /// <summary>Creates a schema from rules with distinct tags.</summary>
    /// <param name="rules">The rules.</param>
    /// <returns>The schema.</returns>
    public static TlvSchema Of(params TlvTagRule[] rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var map = new Dictionary<ushort, TlvTagRule>(rules.Length);
        foreach (var rule in rules)
        {
            if (!map.TryAdd(rule.Tag, rule))
            {
                throw new ArgumentException("Two rules share a tag.", nameof(rules));
            }
        }

        return new TlvSchema(map, false);
    }

    /// <summary>Finds the rule for a tag.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="rule">The rule, when found.</param>
    /// <returns>True if the schema has a rule for the tag.</returns>
    internal bool TryGetRule(ushort tag, out TlvTagRule rule) => _rules.TryGetValue(tag, out rule!);
}
