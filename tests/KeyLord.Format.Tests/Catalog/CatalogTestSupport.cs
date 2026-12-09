// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Catalog;

using System.Text.Json;
using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;

internal static class CatalogTestSupport
{
    public static CardCatalog LoadGolden()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Catalog", "Golden", "CardCatalog.v1.json");
        using FileStream stream = File.OpenRead(path);
        return CardCatalog.Load(stream);
    }

    public static string ReadEmbeddedJson()
    {
        using Stream stream = typeof(CardCatalog).Assembly.GetManifestResourceStream("KeyLord.Format.Catalog.CardCatalog.json")!;
        using StreamReader reader = new(stream);
        return reader.ReadToEnd();
    }

    public static CardCatalog LoadText(string json)
    {
        using MemoryStream stream = new(System.Text.Encoding.UTF8.GetBytes(json));
        return CardCatalog.Load(stream);
    }

    public static CardCatalog Rebuild(
        CardCatalog source,
        int? version = null,
        Func<IReadOnlyList<FieldRegistryEntry>, IEnumerable<FieldRegistryEntry>>? registry = null,
        Func<IReadOnlyList<CardDefinition>, IEnumerable<CardDefinition>>? cards = null)
    {
        IEnumerable<FieldRegistryEntry> newRegistry = registry is null ? source.RegistryEntries : registry(source.RegistryEntries);
        IEnumerable<CardDefinition> newCards = cards is null ? source.Cards : cards(source.Cards);
        return CardCatalog.Create(version ?? source.CatalogVersion, newRegistry, newCards);
    }

    public static CardCatalog WithCard(CardCatalog source, string cardId, Func<CardDefinition, CardDefinition> change, int? version = null)
    {
        return Rebuild(source, version, cards: list => list.Select(c => c.Id == cardId ? change(c) : c));
    }

    public static CardCatalog WithField(
        CardCatalog source,
        string cardId,
        string fieldId,
        Func<CardFieldDefinition, CardFieldDefinition> change,
        int? version = null)
    {
        return WithCard(
            source,
            cardId,
            c => c with { Fields = c.Fields.Select(f => f.Id == fieldId ? change(f) : f).ToList() },
            version);
    }

    public static CardCatalog WithRegistry(CardCatalog source, string fieldId, Func<FieldRegistryEntry, FieldRegistryEntry> change, int? version = null)
    {
        return Rebuild(source, version, registry: list => list.Select(e => e.Id == fieldId ? change(e) : e));
    }

    public static IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> LoadGoldenGroupFormats()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Catalog", "Golden", "GroupFormats.v1.json");
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
        Dictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> result = [];
        foreach (JsonProperty format in document.RootElement.GetProperty("formats").EnumerateObject())
        {
            if (!FieldFormats.TryParse(format.Name, out FieldFormat parsed))
            {
                throw new InvalidDataException("The golden group formats name an unknown format.");
            }

            result[parsed] = format.Value.EnumerateArray()
                .Select(p => new GroupPartDefinition(
                    p.GetProperty("partId").GetString()!,
                    Enum.Parse<StorageKind>(p.GetProperty("storage").GetString()!),
                    p.GetProperty("secret").GetBoolean(),
                    p.GetProperty("required").GetBoolean(),
                    p.GetProperty("keyBearing").GetBoolean()))
                .ToList();
        }

        return result;
    }

    public static IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> MutateParts(
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> source,
        FieldFormat format,
        Func<IReadOnlyList<GroupPartDefinition>, IReadOnlyList<GroupPartDefinition>> change)
    {
        return source.ToDictionary(kv => kv.Key, kv => kv.Key == format ? change(kv.Value) : kv.Value);
    }
}
