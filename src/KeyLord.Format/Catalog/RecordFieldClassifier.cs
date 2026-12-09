// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Catalog;

using KeyLord.Format.Objects.Bodies;

/// <summary>Decides how the fields of a record are presented, so that no value is ever hidden or exposed by mistake.</summary>
public static class RecordFieldClassifier
{
    /// <summary>Classifies the fields of a record against a catalog.</summary>
    /// <param name="record">The record.</param>
    /// <param name="catalog">The catalog.</param>
    /// <returns>One entry per field of the record, in the same order.</returns>
    public static IReadOnlyList<ClassifiedField> Classify(RecordBody record, CardCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(catalog);

        CardDefinition? card = catalog.FindCard(record.CardType);
        List<ClassifiedField> result = new(record.Fields.Count);
        if (card is null)
        {
            foreach (RecordField field in record.Fields)
            {
                result.Add(new ClassifiedField(field, FieldPlacement.UnknownCard, true, false, false));
            }

            return result;
        }

        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (RecordField field in record.Fields)
        {
            if (!catalog.Registry.TryGetValue(field.FieldId, out FieldRegistryEntry? entry))
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherUnknownField, true, false, false));
                continue;
            }

            if (field.Value.Kind != entry.Storage)
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherKindMismatch, true, false, false));
                continue;
            }

            CardFieldDefinition? declared = card.Fields.FirstOrDefault(f => f.Id == field.FieldId);
            if (declared is null)
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherRegistryField, entry.Secret, false, false));
                continue;
            }

            bool first = seen.Add(field.FieldId);
            result.Add(new ClassifiedField(
                field,
                FieldPlacement.Card,
                entry.Secret,
                first || declared.Repeatable,
                declared.Searchable && !entry.Secret));
        }

        return result;
    }

    /// <summary>Decides how a user-defined field is presented.</summary>
    /// <param name="field">The field.</param>
    /// <returns>Whether the value is masked and whether search covers it. A custom field is always read-only.</returns>
    public static (bool Masked, bool Searchable) ClassifyCustom(CustomField field)
    {
        ArgumentNullException.ThrowIfNull(field);
        bool binary = field.Value is BinaryValue or GroupValue or MalformedGroupValue;
        return (field.Secret || binary, !field.Secret && !binary);
    }
}

/// <summary>Where a field of a record is shown.</summary>
public enum FieldPlacement
{
    /// <summary>With the fields of the card.</summary>
    Card,

    /// <summary>Under "Other fields": the field identifier is not in the registry.</summary>
    OtherUnknownField,

    /// <summary>Under "Other fields": the value's storage kind differs from the registry's.</summary>
    OtherKindMismatch,

    /// <summary>Under "Other fields": a known registry field that the record's card does not declare.</summary>
    OtherRegistryField,

    /// <summary>The record's card is not in the catalog.</summary>
    UnknownCard,
}

/// <summary>A record field with the way an application should present it.</summary>
/// <param name="Field">The field.</param>
/// <param name="Placement">Where the field is shown.</param>
/// <param name="Masked">Whether the value is masked.</param>
/// <param name="Editable">Whether the user may edit the value.</param>
/// <param name="Searchable">Whether search covers the value.</param>
public sealed record ClassifiedField(RecordField Field, FieldPlacement Placement, bool Masked, bool Editable, bool Searchable);
