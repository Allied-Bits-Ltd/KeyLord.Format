// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Catalog;

using System.Globalization;
using System.Text;

/// <summary>Checks that a catalog stays compatible with the previously released one.</summary>
public static class CatalogCompatibility
{
    /// <summary>Compares a catalog with the previous release.</summary>
    /// <param name="previous">The previously released catalog.</param>
    /// <param name="current">The catalog to release.</param>
    /// <returns>A description of each violation; empty when the change is allowed.</returns>
    public static IReadOnlyList<string> Check(CardCatalog previous, CardCatalog current)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(current);
        List<string> violations = [];

        foreach (FieldRegistryEntry old in previous.RegistryEntries)
        {
            if (!current.Registry.TryGetValue(old.Id, out FieldRegistryEntry? now))
            {
                violations.Add($"Registry field '{old.Id}' was removed.");
                continue;
            }

            if (now.Storage != old.Storage)
            {
                violations.Add($"Registry field '{old.Id}' changed its storage kind.");
            }

            if (old.Secret && !now.Secret)
            {
                violations.Add($"Registry field '{old.Id}' is no longer secret.");
            }

            if (old.History && !now.History)
            {
                violations.Add($"Registry field '{old.Id}' no longer keeps history.");
            }
        }

        foreach (CardDefinition oldCard in previous.Cards)
        {
            CardDefinition? newCard = current.FindCard(oldCard.Id);
            if (newCard is null)
            {
                violations.Add($"Card '{oldCard.Id}' was removed.");
                continue;
            }

            foreach (CardFieldDefinition oldField in oldCard.Fields)
            {
                CardFieldDefinition? newField = newCard.Fields.FirstOrDefault(f => f.Id == oldField.Id);
                if (newField is null)
                {
                    violations.Add($"Card '{oldCard.Id}' lost the field '{oldField.Id}'.");
                    continue;
                }

                CheckField(oldCard.Id, oldField, newField, violations);
            }
        }

        foreach (CardDefinition card in current.Cards)
        {
            foreach (CardFieldDefinition field in card.Fields)
            {
                if (field.Searchable && current.Registry.TryGetValue(field.Id, out FieldRegistryEntry? entry) && entry.Secret)
                {
                    violations.Add($"Card '{card.Id}' field '{field.Id}' is secret but searchable.");
                }
            }
        }

        if (current.CatalogVersion < previous.CatalogVersion)
        {
            violations.Add("catalogVersion went down.");
        }
        else if (current.CatalogVersion == previous.CatalogVersion && Canonical(previous) != Canonical(current))
        {
            violations.Add("The content changed but catalogVersion did not increase.");
        }

        return violations;
    }

    private static void CheckField(string cardId, CardFieldDefinition old, CardFieldDefinition now, List<string> violations)
    {
        string where = $"Card '{cardId}' field '{old.Id}'";
        if (now.Format != old.Format)
        {
            bool allowed = old.Format == FieldFormat.Text && now.Format == FieldFormat.Multiline;
            if (!allowed)
            {
                violations.Add($"{where} changed its format in a way that is not allowed.");
            }
        }

        if (old.Restrictions.Options is not null)
        {
            HashSet<string> kept = (now.Restrictions.Options ?? []).Select(o => o.Id).ToHashSet(StringComparer.Ordinal);
            foreach (ChoiceOption option in old.Restrictions.Options)
            {
                if (!kept.Contains(option.Id))
                {
                    violations.Add($"{where} lost the option '{option.Id}'.");
                }
            }
        }
    }

    private static string Canonical(CardCatalog catalog)
    {
        StringBuilder sb = new();
        sb.Append(CultureInfo.InvariantCulture, $"v={catalog.CatalogVersion}\n");
        foreach (FieldRegistryEntry e in catalog.RegistryEntries)
        {
            sb.Append(CultureInfo.InvariantCulture, $"r|{e.Id}|{e.Storage}|{e.CaptionKey}|{e.Secret}|{e.History}|{e.Deprecated}\n");
        }

        foreach (CardDefinition c in catalog.Cards)
        {
            sb.Append(CultureInfo.InvariantCulture, $"c|{c.Id}|{c.NameKey}|{c.IconKey}|{c.Category}|{c.Deprecated}\n");
            foreach (CardFieldDefinition f in c.Fields)
            {
                FieldRestrictions r = f.Restrictions;
                sb.Append(CultureInfo.InvariantCulture, $"f|{f.Id}|{f.CaptionKey}|{f.Format}|{f.Required}|{f.Repeatable}|{f.Generator}|{f.Searchable}|{f.Role}|{f.HintKey}");
                sb.Append(CultureInfo.InvariantCulture, $"|{r.MinLength}|{r.MaxLength}|{r.Pattern}|{r.Min}|{r.Max}|{r.Validator}|{r.MaxCount}");
                foreach (ChoiceOption o in r.Options ?? [])
                {
                    sb.Append(CultureInfo.InvariantCulture, $"|o:{o.Id}={o.LabelKey}");
                }

                sb.Append('\n');
            }
        }

        return sb.ToString();
    }
}
