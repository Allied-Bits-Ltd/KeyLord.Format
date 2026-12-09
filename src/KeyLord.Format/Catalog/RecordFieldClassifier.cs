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
                result.Add(new ClassifiedField(field, FieldPlacement.UnknownCard, true, false, false) { Parts = MaskedParts(field.Value) });
            }

            return result;
        }

        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (RecordField field in record.Fields)
        {
            if (field.Value is MalformedGroupValue)
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherMalformedGroup, true, false, false));
                continue;
            }

            if (!catalog.Registry.TryGetValue(field.FieldId, out FieldRegistryEntry? entry))
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherUnknownField, true, false, false) { Parts = MaskedParts(field.Value) });
                continue;
            }

            if (field.Value.Kind != entry.Storage)
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherKindMismatch, true, false, false) { Parts = MaskedParts(field.Value) });
                continue;
            }

            CardFieldDefinition? declared = card.Fields.FirstOrDefault(f => f.Id == field.FieldId);
            if (declared is null)
            {
                result.Add(new ClassifiedField(field, FieldPlacement.OtherRegistryField, entry.Secret, false, false) { Parts = MaskedParts(field.Value) });
                continue;
            }

            bool first = seen.Add(field.FieldId);
            bool editable = first || declared.Repeatable;
            if (field.Value is GroupValue group)
            {
                IReadOnlyList<ClassifiedPart> parts = ClassifyParts(group, declared, editable);
                result.Add(new ClassifiedField(field, FieldPlacement.Card, entry.Secret, editable, parts.Any(p => p.Searchable)) { Parts = parts });
                continue;
            }

            result.Add(new ClassifiedField(
                field,
                FieldPlacement.Card,
                entry.Secret,
                editable,
                declared.Searchable && !entry.Secret));
        }

        return result;
    }

    /// <summary>Lists the texts that search covers in a record.</summary>
    /// <param name="record">The record.</param>
    /// <param name="catalog">The catalog.</param>
    /// <returns>The title, the label, the notes, the text values of the searchable fields that are not secret and the text values of the searchable parts of groups and the text values of the custom fields that are not secret.</returns>
    public static IEnumerable<string> SearchableTexts(RecordBody record, CardCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(catalog);

        List<string> texts = [record.Title];
        if (record.Label is not null)
        {
            texts.Add(record.Label);
        }

        if (record.Notes is not null)
        {
            texts.Add(record.Notes);
        }

        foreach (ClassifiedField classified in Classify(record, catalog))
        {
            if (!classified.Searchable)
            {
                continue;
            }

            if (classified.Field.Value is TextValue text)
            {
                texts.Add(text.Value);
            }

            foreach (ClassifiedPart part in classified.Parts)
            {
                if (part.Searchable && part.Part.Value is TextValue partText)
                {
                    texts.Add(partText.Value);
                }
            }
        }

        foreach (CustomField custom in record.CustomFields)
        {
            if (ClassifyCustom(custom).Searchable && custom.Value is TextValue customText)
            {
                texts.Add(customText.Value);
            }
        }

        return texts;
    }

    private static IReadOnlyList<ClassifiedPart> MaskedParts(FieldValue value)
    {
        if (value is not GroupValue group)
        {
            return [];
        }

        return group.Parts.Select(p => new ClassifiedPart(p, PartPlacement.UnknownPart, true, false, false)).ToList();
    }

    private static IReadOnlyList<ClassifiedPart> ClassifyParts(GroupValue group, CardFieldDefinition declared, bool editable)
    {
        IReadOnlyList<GroupPartDefinition> definitions = GroupFormats.PartsOf(declared.Format);
        List<ClassifiedPart> parts = new(group.Parts.Count);
        foreach (GroupPart part in group.Parts)
        {
            GroupPartDefinition? definition = definitions.FirstOrDefault(d => string.Equals(d.PartId, part.PartId, StringComparison.Ordinal));
            if (definition is null)
            {
                parts.Add(new ClassifiedPart(part, PartPlacement.UnknownPart, true, false, false));
            }
            else if (definition.Storage != part.Value.Kind)
            {
                parts.Add(new ClassifiedPart(part, PartPlacement.KindMismatch, true, false, false));
            }
            else
            {
                parts.Add(new ClassifiedPart(part, PartPlacement.Defined, definition.Secret, editable, declared.Searchable && !definition.Secret));
            }
        }

        return parts;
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

    /// <summary>Under "Other fields": the group is malformed, so the field is unknown.</summary>
    OtherMalformedGroup,

    /// <summary>The record's card is not in the catalog.</summary>
    UnknownCard,
}

/// <summary>A record field with the way an application should present it.</summary>
/// <param name="Field">The field.</param>
/// <param name="Placement">Where the field is shown.</param>
/// <param name="Masked">Whether the value is masked.</param>
/// <param name="Editable">Whether the user may edit the value.</param>
/// <param name="Searchable">Whether search covers the value.</param>
public sealed record ClassifiedField(RecordField Field, FieldPlacement Placement, bool Masked, bool Editable, bool Searchable)
{
    /// <summary>Gets the parts of a group value with the way each is presented; empty for any other value.</summary>
    public IReadOnlyList<ClassifiedPart> Parts { get; init; } = [];
}

/// <summary>How a part of a group value is related to its definition.</summary>
public enum PartPlacement
{
    /// <summary>The part is defined by the group format and holds the right kind of value.</summary>
    Defined,

    /// <summary>The group format does not define the part, or the group is outside its card.</summary>
    UnknownPart,

    /// <summary>The part is defined but holds another storage kind.</summary>
    KindMismatch,
}

/// <summary>A part of a group value with the way an application should present it.</summary>
/// <param name="Part">The part.</param>
/// <param name="Placement">How the part relates to its definition.</param>
/// <param name="Masked">Whether the value is masked.</param>
/// <param name="Editable">Whether the user may edit the value.</param>
/// <param name="Searchable">Whether search covers the value.</param>
public sealed record ClassifiedPart(GroupPart Part, PartPlacement Placement, bool Masked, bool Editable, bool Searchable);
