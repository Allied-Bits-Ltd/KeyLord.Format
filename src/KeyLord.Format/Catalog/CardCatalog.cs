// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Catalog;

using System.Text.Json;
using KeyLord.Format.Objects;

/// <summary>The card catalog: the set of cards and the registry of global field identifiers.</summary>
public sealed class CardCatalog
{
    private const string ResourceName = "KeyLord.Format.Catalog.CardCatalog.json";

    private static readonly Lazy<CardCatalog> DefaultCatalog = new(LoadDefault);

    private readonly Dictionary<string, CardDefinition> _cardsById;

    private CardCatalog(
        int catalogVersion,
        IReadOnlyList<FieldRegistryEntry> registryEntries,
        IReadOnlyList<CardDefinition> cards)
    {
        CatalogVersion = catalogVersion;
        Cards = cards;

        // A group field's format comes from the first card that uses it as a group; the validator checks the others agree.
        Dictionary<string, FieldFormat> groupFormats = new(StringComparer.Ordinal);
        foreach (CardDefinition card in cards)
        {
            foreach (CardFieldDefinition field in card.Fields)
            {
                if (GroupFormats.IsGroup(field.Format))
                {
                    groupFormats.TryAdd(field.Id, field.Format);
                }
            }
        }

        List<FieldRegistryEntry> entries = new(registryEntries.Count);
        Dictionary<string, FieldRegistryEntry> registry = new(StringComparer.Ordinal);
        foreach (FieldRegistryEntry source in registryEntries)
        {
            FieldRegistryEntry entry = source with { GroupFormat = groupFormats.TryGetValue(source.Id, out FieldFormat format) ? format : null };
            entries.Add(entry);
            registry.TryAdd(entry.Id, entry);
        }

        RegistryEntries = entries;
        Registry = registry;

        _cardsById = new Dictionary<string, CardDefinition>(StringComparer.Ordinal);
        foreach (CardDefinition card in cards)
        {
            _cardsById.TryAdd(card.Id, card);
        }
    }

    /// <summary>Gets the catalog that is built into this library. It is checked on first use.</summary>
    /// <exception cref="InvalidOperationException">The built-in catalog is invalid.</exception>
    public static CardCatalog Default => DefaultCatalog.Value;

    /// <summary>Gets the version of the catalog.</summary>
    public int CatalogVersion { get; }

    /// <summary>Gets the cards.</summary>
    public IReadOnlyList<CardDefinition> Cards { get; }

    /// <summary>Gets the field registry by field identifier.</summary>
    public IReadOnlyDictionary<string, FieldRegistryEntry> Registry { get; }

    internal IReadOnlyList<FieldRegistryEntry> RegistryEntries { get; }

    /// <summary>Loads a catalog from JSON. The catalog is not validated; use <see cref="CatalogValidator"/> for that.</summary>
    /// <param name="json">The JSON document.</param>
    /// <returns>The catalog.</returns>
    /// <exception cref="InvalidDataException">The document does not have the catalog shape, or names an unknown storage kind or format.</exception>
    public static CardCatalog Load(Stream json)
    {
        ArgumentNullException.ThrowIfNull(json);
        CatalogDocument? document;
        try
        {
            document = JsonSerializer.Deserialize(json, CatalogJsonContext.Default.CatalogDocument);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The card catalog is not valid JSON of the expected shape.", ex);
        }

        if (document is null)
        {
            throw new InvalidDataException("The card catalog is empty.");
        }

        List<FieldRegistryEntry> registry = [];
        foreach (RegistryEntryDto entry in document.Registry)
        {
            registry.Add(new FieldRegistryEntry(
                entry.Id,
                ParseStorage(entry.Storage),
                entry.CaptionKey,
                entry.Secret,
                entry.History,
                entry.Deprecated));
        }

        List<CardDefinition> cards = [];
        foreach (CardDto card in document.Cards)
        {
            List<CardFieldDefinition> fields = [];
            foreach (CardFieldDto field in card.Fields)
            {
                if (!FieldFormats.TryParse(field.Format, out FieldFormat format))
                {
                    throw new InvalidDataException("The card catalog names an unknown field format.");
                }

                RestrictionsDto r = field.Restrictions ?? new RestrictionsDto();
                IReadOnlyList<ChoiceOption>? options = r.Options?.Select(o => new ChoiceOption(o.Id, o.LabelKey)).ToList();
                List<FieldFlag> flags = [];
                foreach (string flagName in field.Flags ?? [])
                {
                    // An unknown name is kept as an undefined value, so that the validator reports it.
                    flags.Add(FieldFlags.TryParse(flagName, out FieldFlag flag) ? flag : (FieldFlag)(-1));
                }

                fields.Add(new CardFieldDefinition(
                    field.Id,
                    field.CaptionKey,
                    format,
                    field.Required,
                    field.Repeatable,
                    field.Generator,
                    field.Searchable,
                    field.Role,
                    field.HintKey,
                    new FieldRestrictions(r.MinLength, r.MaxLength, r.Pattern, r.Min, r.Max, options, r.Validator, r.MaxCount))
                {
                    Flags = flags,
                });
            }

            cards.Add(new CardDefinition(card.Id, card.NameKey, card.IconKey, card.Category, card.Deprecated, fields));
        }

        return new CardCatalog(document.CatalogVersion, registry, cards);
    }

    /// <summary>Finds a card by its identifier.</summary>
    /// <param name="id">The card identifier.</param>
    /// <returns>The card, or <see langword="null"/> when this catalog does not know it.</returns>
    public CardDefinition? FindCard(string id) => _cardsById.GetValueOrDefault(id);

    internal static CardCatalog Create(
        int catalogVersion,
        IEnumerable<FieldRegistryEntry> registryEntries,
        IEnumerable<CardDefinition> cards) =>
        new(catalogVersion, registryEntries.ToList(), cards.ToList());

    private static CardCatalog LoadDefault()
    {
        using Stream stream = typeof(CardCatalog).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("The built-in card catalog resource is missing.");
        CardCatalog catalog;
        try
        {
            catalog = Load(stream);
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidOperationException("The built-in card catalog cannot be loaded.", ex);
        }

        IReadOnlyList<string> problems = CatalogValidator.Validate(catalog);
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("The built-in card catalog is invalid: " + string.Join("; ", problems));
        }

        return catalog;
    }

    private static StorageKind ParseStorage(string name) => name switch
    {
        "Text" => StorageKind.Text,
        "Integer" => StorageKind.Integer,
        "Flag" => StorageKind.Flag,
        "Date" => StorageKind.Date,
        "Binary" => StorageKind.Binary,
        "Group" => StorageKind.Group,
        _ => throw new InvalidDataException("The card catalog names an unknown storage kind."),
    };
}
