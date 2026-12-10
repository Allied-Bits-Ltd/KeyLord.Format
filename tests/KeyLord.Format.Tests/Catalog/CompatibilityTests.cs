// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Catalog;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using Xunit;

public class CompatibilityTests
{
    // The golden file is a frozen copy of the catalog as released and is never edited once a release uses it. This guard fails as
    // soon as the embedded catalog drops or retypes something that was released, or changes without a version bump.
    [Fact]
    public void Compatibility_DefaultAgainstGoldenV1_Clean()
    {
        Assert.Empty(CatalogCompatibility.Check(CatalogTestSupport.LoadGolden(), CardCatalog.Default));
    }

    [Fact]
    public void Compatibility_GoldenAgainstItself_Clean()
    {
        CardCatalog golden = CatalogTestSupport.LoadGolden();

        Assert.Empty(CatalogCompatibility.Check(golden, golden));
    }

    [Theory]
    [InlineData("RemovedCard")]
    [InlineData("RemovedField")]
    [InlineData("StorageChange")]
    [InlineData("TextToInteger")]
    [InlineData("MultilineToText")]
    [InlineData("OptionRemoved")]
    [InlineData("SecretTrueToFalse")]
    [InlineData("HistoryTrueToFalse")]
    [InlineData("SecretMadeSearchable")]
    [InlineData("ContentChangedWithoutVersionBump")]
    public void Compatibility_ReportsViolation(string mutation)
    {
        CardCatalog golden = CatalogTestSupport.LoadGolden();
        CardCatalog mutated = mutation switch
        {
            "RemovedCard" => CatalogTestSupport.Rebuild(golden, version: 2, cards: l => l.Where(c => c.Id != "kl.note")),
            "RemovedField" => CatalogTestSupport.WithCard(golden, "kl.login", c => c with { Fields = c.Fields.Where(f => f.Id != "totp").ToList() }, 2),
            "StorageChange" => CatalogTestSupport.WithRegistry(golden, "port", e => e with { Storage = StorageKind.Text }, 2),
            "TextToInteger" => CatalogTestSupport.WithField(golden, "kl.login", "username", f => f with { Format = FieldFormat.Integer }, 2),
            "MultilineToText" => CatalogTestSupport.WithField(golden, "kl.server", "key_text", f => f with { Format = FieldFormat.Text }, 2),
            "OptionRemoved" => CatalogTestSupport.WithField(
                golden, "kl.wifi", "security", f => f with { Restrictions = f.Restrictions with { Options = f.Restrictions.Options!.Where(o => o.Id != "wep").ToList() } }, 2),
            "SecretTrueToFalse" => CatalogTestSupport.WithRegistry(golden, "password", e => e with { Secret = false }, 2),
            "HistoryTrueToFalse" => CatalogTestSupport.WithRegistry(golden, "pin", e => e with { History = false }, 2),
            "SecretMadeSearchable" => CatalogTestSupport.WithField(golden, "kl.login", "password", f => f with { Searchable = true }, 2),
            "ContentChangedWithoutVersionBump" => CatalogTestSupport.WithCard(golden, "kl.login", c => c with { NameKey = "card.login.title" }),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };

        Assert.NotEmpty(CatalogCompatibility.Check(golden, mutated));
    }

    [Fact]
    public void Compatibility_TextToMultiline_Allowed()
    {
        CardCatalog golden = CatalogTestSupport.LoadGolden();
        CardCatalog widened = CatalogTestSupport.WithField(golden, "kl.login", "username", f => f with { Format = FieldFormat.Multiline }, 2);

        Assert.Empty(CatalogCompatibility.Check(golden, widened));
    }

    [Fact]
    public void Compatibility_AddedOption_AllowedWithBump()
    {
        CardCatalog golden = CatalogTestSupport.LoadGolden();
        CardCatalog grown = CatalogTestSupport.WithField(
            golden,
            "kl.wifi",
            "security",
            f => f with { Restrictions = f.Restrictions with { Options = f.Restrictions.Options!.Append(new ChoiceOption("owe", "opt.wifi.owe")).ToList() } },
            2);

        Assert.Empty(CatalogCompatibility.Check(golden, grown));
    }

    [Fact]
    public void Compatibility_FieldMadeSecret_Allowed()
    {
        CardCatalog golden = CatalogTestSupport.LoadGolden();
        CardCatalog stricter = CatalogTestSupport.WithRegistry(golden, "username", e => e with { Secret = true }, 2);
        stricter = CatalogTestSupport.Rebuild(
            stricter,
            cards: l => l.Select(c => c with { Fields = c.Fields.Select(f => f.Id == "username" ? f with { Searchable = false } : f).ToList() }));

        Assert.Empty(CatalogCompatibility.Check(golden, stricter));
    }

    [Fact]
    public void Compatibility_FlagChangeIsCompatible()
    {
        CardCatalog golden = CatalogTestSupport.LoadGolden();
        CardCatalog flagged = CatalogTestSupport.WithField(golden, "kl.login", "email", f => f with { Flags = [FieldFlag.Important] });
        flagged = CatalogTestSupport.WithField(flagged, "kl.login", "password", f => f with { Flags = [] });

        Assert.Empty(CatalogCompatibility.Check(golden, flagged));
        Assert.Empty(CatalogCompatibility.Check(flagged, golden));
    }
}
