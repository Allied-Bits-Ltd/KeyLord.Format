// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Catalog;

using System.Text.Json.Serialization;

/// <summary>Source-generated serialization metadata for the catalog document. Unknown members are errors.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(CatalogDocument))]
internal sealed partial class CatalogJsonContext : JsonSerializerContext
{
}

/// <summary>The JSON shape of the catalog document.</summary>
internal sealed class CatalogDocument
{
    [JsonRequired]
    public int CatalogVersion { get; init; }

    [JsonRequired]
    public List<RegistryEntryDto> Registry { get; init; } = [];

    [JsonRequired]
    public List<CardDto> Cards { get; init; } = [];
}

/// <summary>The JSON shape of a registry entry.</summary>
internal sealed class RegistryEntryDto
{
    [JsonRequired]
    public string Id { get; init; } = string.Empty;

    [JsonRequired]
    public string Storage { get; init; } = string.Empty;

    [JsonRequired]
    public string CaptionKey { get; init; } = string.Empty;

    [JsonRequired]
    public bool Secret { get; init; }

    [JsonRequired]
    public bool History { get; init; }

    [JsonRequired]
    public bool Deprecated { get; init; }
}

/// <summary>The JSON shape of a card.</summary>
internal sealed class CardDto
{
    [JsonRequired]
    public string Id { get; init; } = string.Empty;

    [JsonRequired]
    public string NameKey { get; init; } = string.Empty;

    public string? IconKey { get; init; }

    [JsonRequired]
    public string Category { get; init; } = string.Empty;

    [JsonRequired]
    public bool Deprecated { get; init; }

    [JsonRequired]
    public List<CardFieldDto> Fields { get; init; } = [];
}

/// <summary>The JSON shape of a card field.</summary>
internal sealed class CardFieldDto
{
    [JsonRequired]
    public string Id { get; init; } = string.Empty;

    public string? CaptionKey { get; init; }

    [JsonRequired]
    public string Format { get; init; } = string.Empty;

    [JsonRequired]
    public bool Required { get; init; }

    [JsonRequired]
    public bool Repeatable { get; init; }

    [JsonRequired]
    public bool Generator { get; init; }

    [JsonRequired]
    public bool Searchable { get; init; }

    public string? Role { get; init; }

    public string? HintKey { get; init; }

    public List<string>? Flags { get; init; }

    public RestrictionsDto? Restrictions { get; init; }
}

/// <summary>The JSON shape of field restrictions.</summary>
internal sealed class RestrictionsDto
{
    public int? MinLength { get; init; }

    public int? MaxLength { get; init; }

    public string? Pattern { get; init; }

    public string? Min { get; init; }

    public string? Max { get; init; }

    public List<OptionDto>? Options { get; init; }

    public string? Validator { get; init; }

    public int? MaxCount { get; init; }
}

/// <summary>The JSON shape of a choice option.</summary>
internal sealed class OptionDto
{
    [JsonRequired]
    public string Id { get; init; } = string.Empty;

    [JsonRequired]
    public string LabelKey { get; init; } = string.Empty;
}
