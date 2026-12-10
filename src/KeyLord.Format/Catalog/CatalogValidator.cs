// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Catalog;

using System.Globalization;
using System.Text.RegularExpressions;
using KeyLord.Format.Objects;

/// <summary>Checks a catalog against the schema and the identifier rules.</summary>
public static partial class CatalogValidator
{
    private static readonly HashSet<string> Categories = new(StringComparer.Ordinal)
    {
        "accounts", "finance", "identity", "infrastructure", "other",
    };

    private static readonly HashSet<string> Validators = new(StringComparer.Ordinal)
    {
        "luhn", "iban", "bic", "email", "url", "hostname", "base32", "digits",
    };

    /// <summary>Checks a catalog.</summary>
    /// <param name="catalog">The catalog.</param>
    /// <returns>A description of each problem; empty when the catalog is valid.</returns>
    public static IReadOnlyList<string> Validate(CardCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        List<string> problems = [];

        HashSet<string> registryIds = new(StringComparer.Ordinal);
        foreach (FieldRegistryEntry entry in catalog.RegistryEntries)
        {
            if (!FieldIdPattern().IsMatch(entry.Id))
            {
                problems.Add($"Registry field '{entry.Id}' has an invalid identifier.");
            }

            if (!registryIds.Add(entry.Id))
            {
                problems.Add($"Registry field '{entry.Id}' is listed twice.");
            }

            if (!Enum.IsDefined(entry.Storage))
            {
                problems.Add($"Registry field '{entry.Id}' has an unknown storage kind.");
            }

            if (entry.Storage == StorageKind.Group && entry.GroupFormat is FieldFormat groupFormat
                && entry.Secret != GroupFormats.PartsOf(groupFormat).Any(p => p.Secret))
            {
                problems.Add($"Registry field '{entry.Id}' must be secret exactly when its group format has a secret part.");
            }

            if (entry.CaptionKey != "field." + entry.Id)
            {
                problems.Add($"Registry field '{entry.Id}' must have the caption key 'field.{entry.Id}'.");
            }
        }

        HashSet<string> cardIds = new(StringComparer.Ordinal);
        foreach (CardDefinition card in catalog.Cards)
        {
            if (!CardIdPattern().IsMatch(card.Id) || !card.Id.StartsWith("kl.", StringComparison.Ordinal))
            {
                problems.Add($"Card '{card.Id}' has an invalid identifier.");
            }

            if (!cardIds.Add(card.Id))
            {
                problems.Add($"Card '{card.Id}' is listed twice.");
            }

            if (!Categories.Contains(card.Category))
            {
                problems.Add($"Card '{card.Id}' has the unknown category '{card.Category}'.");
            }

            ValidateFields(catalog, card, problems);
        }

        return problems;
    }

    [GeneratedRegex(@"^[a-z][a-z0-9_.]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CardIdPattern();

    [GeneratedRegex(@"^[a-z][a-z0-9_]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex FieldIdPattern();

    private static void ValidateFields(CardCatalog catalog, CardDefinition card, List<string> problems)
    {
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (CardFieldDefinition field in card.Fields)
        {
            string where = $"Card '{card.Id}' field '{field.Id}'";
            if (!FieldIdPattern().IsMatch(field.Id))
            {
                problems.Add($"{where} has an invalid identifier.");
            }

            if (!seen.Add(field.Id))
            {
                problems.Add($"{where} is declared twice.");
            }

            bool formatKnown = Enum.IsDefined(field.Format);
            if (!formatKnown)
            {
                problems.Add($"{where} has an unknown format.");
            }

            if (!catalog.Registry.TryGetValue(field.Id, out FieldRegistryEntry? entry))
            {
                problems.Add($"{where} is not in the field registry.");
            }
            else
            {
                bool groupFormat = formatKnown && GroupFormats.IsGroup(field.Format);
                bool groupEntry = entry.Storage == StorageKind.Group;
                if (groupFormat && !groupEntry)
                {
                    problems.Add($"{where} uses a group format but the registry field is not a Group.");
                }
                else if (groupEntry && !groupFormat)
                {
                    problems.Add($"{where} is a Group in the registry but its format is not a group format.");
                }
                else if (formatKnown && FieldFormats.StorageOf(field.Format) != entry.Storage)
                {
                    problems.Add($"{where} has a format whose storage kind differs from the registry.");
                }

                if (groupFormat && groupEntry && entry.GroupFormat != field.Format)
                {
                    problems.Add($"{where} uses a group format that differs from the other cards that use the field.");
                }

                // A group field's secret flag means "has secret parts"; search and masking are decided per part.
                if (entry.Secret && field.Searchable && !groupEntry)
                {
                    problems.Add($"{where} is secret and must not be searchable.");
                }
            }

            ValidateFlags(where, field, formatKnown, problems);
            ValidateRestrictions(where, field, formatKnown, problems);
        }
    }

    private static void ValidateFlags(string where, CardFieldDefinition field, bool formatKnown, List<string> problems)
    {
        HashSet<FieldFlag> seenFlags = [];
        foreach (FieldFlag flag in field.Flags)
        {
            if (!Enum.IsDefined(flag))
            {
                problems.Add($"{where} has an unknown flag.");
            }
            else if (!seenFlags.Add(flag))
            {
                problems.Add($"{where} lists the flag '{FieldFlags.NameOf(flag)}' twice.");
            }
        }

        if (formatKnown && field.CanCopy && field.Format is FieldFormat.Boolean or FieldFormat.Choice or FieldFormat.Blob or FieldFormat.Pkcs12)
        {
            problems.Add($"{where} has the flag 'canCopy' on a format that has no clipboard text.");
        }
    }

    private static void ValidateRestrictions(string where, CardFieldDefinition field, bool formatKnown, List<string> problems)
    {
        FieldRestrictions r = field.Restrictions;
        bool textFormat = formatKnown && FieldFormats.StorageOf(field.Format) == StorageKind.Text && field.Format != FieldFormat.Choice;
        bool rangeFormat = field.Format is FieldFormat.Integer or FieldFormat.Decimal or FieldFormat.Date or FieldFormat.MonthYear or FieldFormat.DateTime;

        if ((r.MinLength is not null || r.MaxLength is not null) && !textFormat)
        {
            problems.Add($"{where} uses a length restriction on a format that is not text.");
        }

        if (r.MinLength is < 0 || r.MaxLength is < 0 || (r.MinLength is not null && r.MaxLength is not null && r.MinLength > r.MaxLength))
        {
            problems.Add($"{where} has an invalid length restriction.");
        }

        if (r.Pattern is not null)
        {
            if (!textFormat)
            {
                problems.Add($"{where} uses a pattern on a format that is not text.");
            }

            try
            {
                _ = new Regex(r.Pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
            }
            catch (ArgumentException)
            {
                problems.Add($"{where} has a pattern that does not compile.");
            }
        }

        if (r.Validator is not null)
        {
            if (!textFormat)
            {
                problems.Add($"{where} uses a validator on a format that is not text.");
            }

            if (!Validators.Contains(r.Validator))
            {
                problems.Add($"{where} names the unknown validator '{r.Validator}'.");
            }
        }

        if ((r.Min is not null || r.Max is not null) && !rangeFormat)
        {
            problems.Add($"{where} uses a bound on a format that has no range.");
        }
        else if (rangeFormat)
        {
            CheckBound(where, field.Format, r.Min, problems);
            CheckBound(where, field.Format, r.Max, problems);
        }

        if (field.Format == FieldFormat.Choice)
        {
            if (r.Options is null || r.Options.Count == 0)
            {
                problems.Add($"{where} is a choice without options.");
            }
            else if (r.Options.Select(o => o.Id).Distinct(StringComparer.Ordinal).Count() != r.Options.Count)
            {
                problems.Add($"{where} has duplicate option identifiers.");
            }
        }
        else if (r.Options is not null)
        {
            problems.Add($"{where} has options but is not a choice.");
        }

        if (r.MaxCount is not null && (!field.Repeatable || r.MaxCount < 1))
        {
            problems.Add($"{where} has an invalid maximum count.");
        }
    }

    private static void CheckBound(string where, FieldFormat format, string? bound, List<string> problems)
    {
        if (bound is null)
        {
            return;
        }

        bool ok = format switch
        {
            FieldFormat.Integer => long.TryParse(bound, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _),
            FieldFormat.Decimal => decimal.TryParse(bound, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out _),
            _ => DateTimeOffset.TryParse(bound, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _),
        };
        if (!ok)
        {
            problems.Add($"{where} has the bound '{bound}' that does not parse for its format.");
        }
    }
}
