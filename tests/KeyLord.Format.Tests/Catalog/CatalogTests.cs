// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Catalog;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using Xunit;

public class CatalogTests
{
    private static readonly string[] CardIds =
    [
        "kl.classic", "kl.login", "kl.payment_card", "kl.bank_account", "kl.identity", "kl.wifi", "kl.server",
        "kl.email_account", "kl.license", "kl.note", "kl.crypto_wallet", "kl.api_key", "kl.membership", "kl.database",
    ];

    private static readonly string[] SecretIds =
    [
        "password", "totp", "card_number", "cvv", "pin", "private_key", "license_key", "seed_phrase", "api_secret", "connection_string",
    ];

    private static readonly string[] HistoryIds = ["password", "pin", "api_secret"];

    // Row form: "<card id>|<field>:<format>[:<flags>],..." where the flags are R repeatable, Q required,
    // S secret, H history, G generator.
    public static TheoryData<string> CardRows() => new()
    {
        "kl.classic|location:text,location2:text,username:text,account:text,password:text:SHG",
        "kl.login|url:url:R,username:text,email:email,password:text:SHG,totp:totp:S",
        "kl.payment_card|holder_name:text,card_number:text:S,card_expiry:month_year,cvv:text:S,pin:text:SH,issuer:text,support_phone:phone",
        "kl.bank_account|bank_name:text,holder_name:text,iban:text,bic:text,account_number:text,routing_number:text,url:url:R,username:text,password:text:SHG",
        "kl.identity|document_type:choice,full_name:text,document_number:text,issuing_authority:text,issue_date:date,expiry_date:date,birth_date:date,nationality:text",
        "kl.wifi|ssid:text:Q,password:text:SHG,security:choice",
        "kl.server|hostname:hostname:R,port:integer,protocol:choice,username:text,password:text:SHG,private_key:multiline:S",
        "kl.email_account|email:email,username:text,password:text:SHG,incoming_server:hostname,incoming_port:integer,outgoing_server:hostname,outgoing_port:integer",
        "kl.license|product:text,license_key:multiline:S,licensed_to:text,email:email,purchase_date:date,order_number:text",
        "kl.note|",
        "kl.crypto_wallet|wallet_type:text,address:text:R,seed_phrase:multiline:S,password:text:SHG,pin:text:SH,derivation_path:text",
        "kl.api_key|service:text,url:url:R,key_id:text,api_secret:multiline:SH,expiry_date:date,scopes:multiline",
        "kl.membership|program:text,member_number:text,holder_name:text,pin:text:SH,expiry_date:date,support_phone:phone,url:url:R",
        "kl.database|db_type:choice,hostname:hostname,port:integer,database_name:text,username:text,password:text:SHG,connection_string:multiline:S",
    };

    [Fact]
    public void Default_LoadsAndValidatesClean()
    {
        CardCatalog catalog = CardCatalog.Default;

        Assert.Empty(CatalogValidator.Validate(catalog));
        Assert.Equal(1, catalog.CatalogVersion);
    }

    [Fact]
    public void Default_Has14SpecCards()
    {
        Assert.Equal(CardIds.Order(StringComparer.Ordinal), CardCatalog.Default.Cards.Select(c => c.Id).Order(StringComparer.Ordinal));
        Assert.NotNull(CardCatalog.Default.FindCard("kl.wifi"));
        Assert.Null(CardCatalog.Default.FindCard("kl.nothing"));
    }

    [Fact]
    public void Default_SecretAndHistorySets_MatchSpec()
    {
        CardCatalog catalog = CardCatalog.Default;

        Assert.Equal(SecretIds.Order(StringComparer.Ordinal), catalog.Registry.Values.Where(e => e.Secret).Select(e => e.Id).Order(StringComparer.Ordinal));
        Assert.Equal(HistoryIds.Order(StringComparer.Ordinal), catalog.Registry.Values.Where(e => e.History).Select(e => e.Id).Order(StringComparer.Ordinal));
        Assert.All(catalog.Registry.Values, e => Assert.Equal("field." + e.Id, e.CaptionKey));
    }

    [Fact]
    public void Default_RegistryStorage_MatchesSpec()
    {
        IReadOnlyDictionary<string, FieldRegistryEntry> registry = CardCatalog.Default.Registry;

        Assert.Equal(56, registry.Count);
        string[] dates = ["card_expiry", "issue_date", "expiry_date", "birth_date", "purchase_date"];
        string[] integers = ["port", "incoming_port", "outgoing_port"];
        foreach (FieldRegistryEntry entry in registry.Values)
        {
            StorageKind expected = dates.Contains(entry.Id) ? StorageKind.Date : integers.Contains(entry.Id) ? StorageKind.Integer : StorageKind.Text;
            Assert.Equal(expected, entry.Storage);
        }
    }

    [Fact]
    public void Default_Categories_MatchSpec()
    {
        Dictionary<string, string[]> expected = new()
        {
            ["accounts"] = ["kl.classic", "kl.login", "kl.email_account", "kl.api_key"],
            ["finance"] = ["kl.payment_card", "kl.bank_account", "kl.crypto_wallet"],
            ["identity"] = ["kl.identity", "kl.membership"],
            ["infrastructure"] = ["kl.wifi", "kl.server", "kl.database"],
            ["other"] = ["kl.license", "kl.note"],
        };

        foreach ((string category, string[] ids) in expected)
        {
            string[] actual = CardCatalog.Default.Cards.Where(c => c.Category == category).Select(c => c.Id).ToArray();
            Assert.Equal(ids.Order(StringComparer.Ordinal), actual.Order(StringComparer.Ordinal));
        }

        Assert.Equal(14, CardCatalog.Default.Cards.Count);
    }

    [Theory]
    [MemberData(nameof(CardRows))]
    public void Default_CardFieldsFormatsFlags_MatchSpec(string row)
    {
        string[] parts = row.Split('|');
        CardDefinition? card = CardCatalog.Default.FindCard(parts[0]);
        Assert.NotNull(card);
        Assert.Equal("card." + parts[0][3..] + ".name", card.NameKey);
        Assert.Null(card.IconKey);
        Assert.False(card.Deprecated);

        string[] expected = parts[1].Length == 0 ? [] : parts[1].Split(',');
        Assert.Equal(expected.Length, card.Fields.Count);
        for (int i = 0; i < expected.Length; i++)
        {
            string[] f = expected[i].Split(':');
            string flags = f.Length > 2 ? f[2] : string.Empty;
            CardFieldDefinition field = card.Fields[i];
            FieldRegistryEntry entry = CardCatalog.Default.Registry[field.Id];

            Assert.Equal(f[0], field.Id);
            Assert.Equal(f[1], FieldFormats.NameOf(field.Format));
            Assert.Equal(flags.Contains('R'), field.Repeatable);
            Assert.Equal(flags.Contains('Q'), field.Required);
            Assert.Equal(flags.Contains('G'), field.Generator);
            Assert.Equal(flags.Contains('S'), entry.Secret);
            Assert.Equal(flags.Contains('H'), entry.History);
            Assert.Equal(!entry.Secret, field.Searchable);
        }
    }

    [Fact]
    public void Default_RestrictionsAndOptions_MatchSpec()
    {
        static CardFieldDefinition Field(string card, string id) => CardCatalog.Default.FindCard(card)!.Fields.Single(f => f.Id == id);

        FieldRestrictions number = Field("kl.payment_card", "card_number").Restrictions;
        Assert.Equal("luhn", number.Validator);
        Assert.Equal("^[0-9 ]+$", number.Pattern);
        Assert.Equal("^[0-9]{3,4}$", Field("kl.payment_card", "cvv").Restrictions.Pattern);
        Assert.Equal("digits", Field("kl.payment_card", "pin").Restrictions.Validator);
        Assert.Equal("iban", Field("kl.bank_account", "iban").Restrictions.Validator);
        Assert.Equal("bic", Field("kl.bank_account", "bic").Restrictions.Validator);
        foreach ((string card, string id) in new[] { ("kl.server", "port"), ("kl.database", "port"), ("kl.email_account", "incoming_port"), ("kl.email_account", "outgoing_port") })
        {
            Assert.Equal("1", Field(card, id).Restrictions.Min);
            Assert.Equal("65535", Field(card, id).Restrictions.Max);
        }

        IReadOnlyList<ChoiceOption> options = Field("kl.wifi", "security").Restrictions.Options!;
        Assert.Equal(["open", "wep", "wpa", "wpa2", "wpa3", "enterprise"], options.Select(o => o.Id));
        Assert.Equal("opt.wifi.wpa2", options.Single(o => o.Id == "wpa2").LabelKey);
        Assert.Equal(5, Field("kl.identity", "document_type").Restrictions.Options!.Count);
        Assert.Equal(7, Field("kl.server", "protocol").Restrictions.Options!.Count);
        Assert.Equal(9, Field("kl.database", "db_type").Restrictions.Options!.Count);
    }

    [Fact]
    public void Default_Roles_OnlyForAutofillFields()
    {
        string[] roles = ["url", "username", "email", "password", "totp"];
        foreach (CardFieldDefinition field in CardCatalog.Default.Cards.SelectMany(c => c.Fields))
        {
            Assert.Equal(roles.Contains(field.Id) ? field.Id : null, field.Role);
        }
    }

    [Theory]
    [InlineData("CardIdUppercase")]
    [InlineData("FormatStorageMismatch")]
    [InlineData("SecretSearchable")]
    [InlineData("UnknownValidatorCrc")]
    [InlineData("UnknownFormatColour")]
    [InlineData("MinOnText")]
    public void Validator_ReportsMutation(string mutation)
    {
        CardCatalog source = CardCatalog.Default;
        CardCatalog mutated = mutation switch
        {
            "CardIdUppercase" => CatalogTestSupport.WithCard(source, "kl.login", c => c with { Id = "kl.Login" }),
            "FormatStorageMismatch" => CatalogTestSupport.WithField(source, "kl.login", "username", f => f with { Format = FieldFormat.Integer }),
            "SecretSearchable" => CatalogTestSupport.WithField(source, "kl.login", "password", f => f with { Searchable = true }),
            "UnknownValidatorCrc" => CatalogTestSupport.WithField(source, "kl.payment_card", "card_number", f => f with { Restrictions = f.Restrictions with { Validator = "crc" } }),
            "UnknownFormatColour" => CatalogTestSupport.WithField(source, "kl.login", "username", f => f with { Format = (FieldFormat)999 }),
            "MinOnText" => CatalogTestSupport.WithField(source, "kl.login", "username", f => f with { Restrictions = f.Restrictions with { Min = "1" } }),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };

        Assert.NotEmpty(CatalogValidator.Validate(mutated));
    }

    [Fact]
    public void Validator_ReportsMoreRuleViolations()
    {
        CardCatalog source = CardCatalog.Default;

        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithCard(source, "kl.login", c => c with { Id = "login" })));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithCard(source, "kl.login", c => c with { Category = "misc" })));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.Rebuild(source, cards: l => l.Concat([l[0]]))));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithField(
            source, "kl.wifi", "security", f => f with { Restrictions = f.Restrictions with { Options = [] } })));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithField(
            source, "kl.wifi", "security", f => f with { Restrictions = f.Restrictions with { Options = [new("a", "x"), new("a", "y")] } })));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithField(
            source, "kl.login", "username", f => f with { Restrictions = f.Restrictions with { Pattern = "([" } })));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithField(
            source, "kl.login", "username", f => f with { Id = "not_in_registry" })));
        Assert.NotEmpty(CatalogValidator.Validate(CatalogTestSupport.WithField(
            source, "kl.login", "username", f => f with { Restrictions = f.Restrictions with { MaxCount = 3 } })));
    }

    [Fact]
    public void Load_StorageNamesAreCaseExact_LowercaseStorageRejected()
    {
        string json = CatalogTestSupport.ReadEmbeddedJson();
        string lowered = json.Replace("\"storage\": \"Text\"", "\"storage\": \"text\"", StringComparison.Ordinal);

        Assert.NotEqual(json, lowered);
        Assert.ThrowsAny<Exception>(() => CatalogTestSupport.LoadText(lowered));
    }

    [Fact]
    public void Load_UnknownNamesAndMembers_AreLoadErrors()
    {
        string json = CatalogTestSupport.ReadEmbeddedJson();

        Assert.ThrowsAny<Exception>(() => CatalogTestSupport.LoadText(json.Replace("\"format\": \"url\"", "\"format\": \"colour\"", StringComparison.Ordinal)));
        Assert.ThrowsAny<Exception>(() => CatalogTestSupport.LoadText(json.Replace("\"format\": \"url\"", "\"format\": \"URL\"", StringComparison.Ordinal)));
        Assert.ThrowsAny<Exception>(() => CatalogTestSupport.LoadText(json.Replace("\"catalogVersion\": 1,", "\"catalogVersion\": 1, \"extra\": 1,", StringComparison.Ordinal)));
    }

    [Fact]
    public void Load_MonthYearAndDatetimeFormatNames_Map()
    {
        string json = CatalogTestSupport.ReadEmbeddedJson()
            .Replace("\"format\": \"url\"", "\"format\": \"datetime\"", StringComparison.Ordinal);
        CardCatalog catalog = CatalogTestSupport.LoadText(json);

        Assert.Equal(FieldFormat.DateTime, catalog.FindCard("kl.login")!.Fields[0].Format);
        Assert.Equal(FieldFormat.MonthYear, CardCatalog.Default.FindCard("kl.payment_card")!.Fields.Single(f => f.Id == "card_expiry").Format);
        Assert.Equal("month_year", FieldFormats.NameOf(FieldFormat.MonthYear));
        Assert.Equal("datetime", FieldFormats.NameOf(FieldFormat.DateTime));
    }

    [Theory]
    [InlineData(FieldFormat.Text, StorageKind.Text)]
    [InlineData(FieldFormat.Multiline, StorageKind.Text)]
    [InlineData(FieldFormat.Url, StorageKind.Text)]
    [InlineData(FieldFormat.Email, StorageKind.Text)]
    [InlineData(FieldFormat.Phone, StorageKind.Text)]
    [InlineData(FieldFormat.Hostname, StorageKind.Text)]
    [InlineData(FieldFormat.Integer, StorageKind.Integer)]
    [InlineData(FieldFormat.Decimal, StorageKind.Text)]
    [InlineData(FieldFormat.Date, StorageKind.Date)]
    [InlineData(FieldFormat.MonthYear, StorageKind.Date)]
    [InlineData(FieldFormat.DateTime, StorageKind.Date)]
    [InlineData(FieldFormat.Boolean, StorageKind.Flag)]
    [InlineData(FieldFormat.Choice, StorageKind.Text)]
    [InlineData(FieldFormat.Totp, StorageKind.Text)]
    [InlineData(FieldFormat.Blob, StorageKind.Binary)]
    public void StorageOf_MatchesSpecTable(FieldFormat format, StorageKind expected)
    {
        Assert.Equal(expected, FieldFormats.StorageOf(format));
    }
}
