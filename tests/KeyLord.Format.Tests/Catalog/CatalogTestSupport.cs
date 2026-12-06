// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Catalog;

using KeyLord.Format.Catalog;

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
}
