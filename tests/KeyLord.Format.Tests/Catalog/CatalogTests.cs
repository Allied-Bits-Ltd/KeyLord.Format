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
        "kl.ssh_key", "kl.certificate",
    ];

    private static readonly string[] SecretIds =
    [
        "password", "totp", "card_number", "cvv", "pin", "license_key", "seed_phrase", "api_secret", "connection_string",
        "key_text", "ssh_key", "certificate", "pkcs12",
    ];

    private static readonly string[] HistoryIds = ["password", "pin", "api_secret", "ssh_key", "certificate", "pkcs12", "key_text"];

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
        "kl.server|hostname:hostname:R,port:integer,protocol:choice,username:text,password:text:SHG,ssh_key:ssh_key:SHR,key_text:multiline:SH",
        "kl.email_account|email:email,username:text,password:text:SHG,incoming_server:hostname,incoming_port:integer,outgoing_server:hostname,outgoing_port:integer",
        "kl.license|product:text,license_key:multiline:S,licensed_to:text,email:email,purchase_date:date,order_number:text",
        "kl.note|",
        "kl.crypto_wallet|wallet_type:text,address:text:R,seed_phrase:multiline:S,password:text:SHG,pin:text:SH,derivation_path:text",
        "kl.api_key|service:text,url:url:R,key_id:text,api_secret:multiline:SH,expiry_date:date,scopes:multiline",
        "kl.membership|program:text,member_number:text,holder_name:text,pin:text:SH,expiry_date:date,support_phone:phone,url:url:R",
        "kl.database|db_type:choice,hostname:hostname,port:integer,database_name:text,username:text,password:text:SHG,connection_string:multiline:S",
        "kl.ssh_key|ssh_key:ssh_key:SHQ,hostname:hostname:R,username:text,key_text:multiline:SH",
        "kl.certificate|certificate:x509_certificate:SH,pkcs12:pkcs12:SH,expiry_date:date,key_text:multiline:SH",
    };

    public static TheoryData<string, string, StorageKind, bool, bool, bool> PartRows() => new()
    {
        { "ssh_key", "private_key", StorageKind.Text, true, true, true },
        { "ssh_key", "public_key", StorageKind.Text, false, true, true },
        { "ssh_key", "passphrase", StorageKind.Text, true, false, false },
        { "ssh_key", "comment", StorageKind.Text, false, false, false },
        { "x509_certificate", "certificate", StorageKind.Binary, false, true, true },
        { "x509_certificate", "chain", StorageKind.Binary, false, false, true },
        { "x509_certificate", "private_key", StorageKind.Binary, true, false, true },
        { "x509_certificate", "key_password", StorageKind.Text, true, false, false },
        { "pkcs12", "file", StorageKind.Binary, true, true, true },
        { "pkcs12", "password", StorageKind.Text, true, false, false },
    };

    [Fact]
    public void Default_LoadsAndValidatesClean()
    {
        CardCatalog catalog = CardCatalog.Default;

        Assert.Empty(CatalogValidator.Validate(catalog));
        Assert.Equal(1, catalog.CatalogVersion);
    }

    [Fact]
    public void Default_HasSpecCards()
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

        Assert.Equal(59, registry.Count);
        string[] dates = ["card_expiry", "issue_date", "expiry_date", "birth_date", "purchase_date"];
        string[] integers = ["port", "incoming_port", "outgoing_port"];
        string[] groups = ["ssh_key", "certificate", "pkcs12"];
        foreach (FieldRegistryEntry entry in registry.Values)
        {
            StorageKind expected = dates.Contains(entry.Id) ? StorageKind.Date
                : integers.Contains(entry.Id) ? StorageKind.Integer
                : groups.Contains(entry.Id) ? StorageKind.Group
                : StorageKind.Text;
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
            ["infrastructure"] = ["kl.wifi", "kl.server", "kl.database", "kl.ssh_key", "kl.certificate"],
            ["other"] = ["kl.license", "kl.note"],
        };

        foreach ((string category, string[] ids) in expected)
        {
            string[] actual = CardCatalog.Default.Cards.Where(c => c.Category == category).Select(c => c.Id).ToArray();
            Assert.Equal(ids.Order(StringComparer.Ordinal), actual.Order(StringComparer.Ordinal));
        }

        Assert.Equal(16, CardCatalog.Default.Cards.Count);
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
            Assert.Equal(!entry.Secret || entry.Storage == StorageKind.Group, field.Searchable);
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
    [InlineData(FieldFormat.SshKey, StorageKind.Group)]
    [InlineData(FieldFormat.X509Certificate, StorageKind.Group)]
    [InlineData(FieldFormat.Pkcs12, StorageKind.Group)]
    public void StorageOf_MatchesSpecTable(FieldFormat format, StorageKind expected)
    {
        Assert.Equal(expected, FieldFormats.StorageOf(format));
    }

    [Fact]
    public void Default_HasSshKeyAndCertificateCards_InInfrastructure()
    {
        CardDefinition ssh = CardCatalog.Default.FindCard("kl.ssh_key")!;
        CardDefinition certificate = CardCatalog.Default.FindCard("kl.certificate")!;

        Assert.Equal("infrastructure", ssh.Category);
        Assert.Equal("infrastructure", certificate.Category);
        Assert.True(ssh.Fields.Single(f => f.Id == "ssh_key").Required);
        Assert.True(ssh.Fields.Single(f => f.Id == "hostname").Repeatable);
        Assert.All(ssh.Fields.Concat(certificate.Fields).Where(f => f.Id is "ssh_key" or "certificate" or "pkcs12"), f => Assert.True(f.Searchable));
    }

    [Fact]
    public void Registry_GroupFields_GroupStorageSecretHistoryAndFormat()
    {
        (string Id, FieldFormat Format)[] groups = [("ssh_key", FieldFormat.SshKey), ("certificate", FieldFormat.X509Certificate), ("pkcs12", FieldFormat.Pkcs12)];
        foreach ((string id, FieldFormat format) in groups)
        {
            FieldRegistryEntry entry = CardCatalog.Default.Registry[id];
            Assert.Equal(StorageKind.Group, entry.Storage);
            Assert.True(entry.Secret);
            Assert.True(entry.History);
            Assert.Equal(format, entry.GroupFormat);
        }

        Assert.Null(CardCatalog.Default.Registry["password"].GroupFormat);
        FieldRegistryEntry keyText = CardCatalog.Default.Registry["key_text"];
        Assert.Equal(StorageKind.Text, keyText.Storage);
        Assert.True(keyText.Secret);
        Assert.True(keyText.History);
    }

    [Fact]
    public void Server_SshKey_RepeatableMaxCount4()
    {
        CardFieldDefinition field = CardCatalog.Default.FindCard("kl.server")!.Fields.Single(f => f.Id == "ssh_key");

        Assert.True(field.Repeatable);
        Assert.Equal(FieldFormat.SshKey, field.Format);
        Assert.Equal(4, field.Restrictions.MaxCount);
        Assert.Equal(4, field.EffectiveMaxCount);
    }

    [Fact]
    public void EffectiveMaxCount_DefaultsByGroupOrNot()
    {
        CardFieldDefinition hostname = CardCatalog.Default.FindCard("kl.server")!.Fields.Single(f => f.Id == "hostname");
        CardFieldDefinition group = CardCatalog.Default.FindCard("kl.server")!.Fields.Single(f => f.Id == "ssh_key");

        Assert.Equal(16, hostname.EffectiveMaxCount);
        Assert.Equal(4, (group with { Restrictions = group.Restrictions with { MaxCount = null } }).EffectiveMaxCount);
        Assert.Equal(7, (group with { Restrictions = group.Restrictions with { MaxCount = 7 } }).EffectiveMaxCount);
    }

    [Theory]
    [InlineData("kl.ssh_key")]
    [InlineData("kl.certificate")]
    [InlineData("kl.server")]
    public void KeyCards_HaveKeyTextMultilineSecretHistory(string cardId)
    {
        CardFieldDefinition field = CardCatalog.Default.FindCard(cardId)!.Fields.Single(f => f.Id == "key_text");
        FieldRegistryEntry entry = CardCatalog.Default.Registry["key_text"];

        Assert.Equal(FieldFormat.Multiline, field.Format);
        Assert.False(field.Searchable);
        Assert.False(field.Repeatable);
        Assert.True(entry.Secret);
        Assert.True(entry.History);
    }

    [Fact]
    public void Registry_HasNoPlainPrivateKey_ServerHasNoPrivateKeyField()
    {
        Assert.False(CardCatalog.Default.Registry.ContainsKey("private_key"));
        Assert.DoesNotContain(CardCatalog.Default.Cards.SelectMany(c => c.Fields), f => f.Id == "private_key");
    }

    [Theory]
    [MemberData(nameof(PartRows))]
    public void GroupFormats_PartsMatchFormatTable(string format, string partId, StorageKind storage, bool secret, bool required, bool keyBearing)
    {
        Assert.True(FieldFormats.TryParse(format, out FieldFormat parsed));
        Assert.True(GroupFormats.IsGroup(parsed));

        GroupPartDefinition part = Assert.Single(GroupFormats.PartsOf(parsed), p => p.PartId == partId);

        Assert.Equal(new GroupPartDefinition(partId, storage, secret, required, keyBearing), part);
    }

    [Fact]
    public void GroupFormats_HaveExactlyTheTenTableParts_AndNonGroupFormatsNone()
    {
        Assert.Equal(10, GroupFormats.All.Values.Sum(parts => parts.Count));
        Assert.Equal(3, GroupFormats.All.Count);
        Assert.False(GroupFormats.IsGroup(FieldFormat.Text));
        Assert.False(GroupFormats.IsGroup(FieldFormat.Blob));
        Assert.Empty(GroupFormats.PartsOf(FieldFormat.Text));
    }

    [Fact]
    public void Validate_Default_NoErrors()
    {
        Assert.Empty(CatalogValidator.Validate(CardCatalog.Default));
    }

    [Theory]
    [InlineData("group_format_on_text_field")]
    [InlineData("cards_disagree_on_group_format")]
    [InlineData("group_secret_not_derived")]
    [InlineData("pattern_on_group")]
    public void Validate_GroupRuleBroken_ReportsError(string mutation)
    {
        CardCatalog source = CardCatalog.Default;
        CardCatalog mutated = mutation switch
        {
            "group_format_on_text_field" => CatalogTestSupport.WithField(source, "kl.login", "username", f => f with { Format = FieldFormat.SshKey }),
            "cards_disagree_on_group_format" => CatalogTestSupport.WithField(source, "kl.server", "ssh_key", f => f with { Format = FieldFormat.Pkcs12 }),
            "group_secret_not_derived" => CatalogTestSupport.WithRegistry(source, "pkcs12", e => e with { Secret = false }),
            "pattern_on_group" => CatalogTestSupport.WithField(source, "kl.ssh_key", "ssh_key", f => f with { Restrictions = f.Restrictions with { Pattern = "^a$" } }),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };

        Assert.NotEmpty(CatalogValidator.Validate(mutated));
    }

    [Fact]
    public void Validate_GroupRegistryEntryOnTextFormatField_Reported()
    {
        CardCatalog mutated = CatalogTestSupport.WithField(CardCatalog.Default, "kl.certificate", "pkcs12", f => f with { Format = FieldFormat.Multiline });

        Assert.Contains(CatalogValidator.Validate(mutated), p => p.Contains("group", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Validate_SecretGroupFieldSearchable_NotAnError()
    {
        Assert.True(CardCatalog.Default.FindCard("kl.ssh_key")!.Fields.Single(f => f.Id == "ssh_key").Searchable);
        Assert.Empty(CatalogValidator.Validate(CardCatalog.Default));
    }

    [Fact]
    public void Load_StorageGroup_Parses()
    {
        const string Json = """
            {
              "catalogVersion": 1,
              "registry": [
                { "id": "keys", "storage": "Group", "captionKey": "field.keys", "secret": true, "history": true, "deprecated": false }
              ],
              "cards": [
                {
                  "id": "kl.keys", "nameKey": "card.keys.name", "iconKey": null, "category": "other", "deprecated": false,
                  "fields": [
                    { "id": "keys", "captionKey": null, "format": "ssh_key", "required": false, "repeatable": false, "generator": false,
                      "searchable": true, "role": null, "hintKey": null, "restrictions": {} }
                  ]
                }
              ]
            }
            """;

        CardCatalog catalog = CatalogTestSupport.LoadText(Json);

        Assert.Equal(StorageKind.Group, catalog.Registry["keys"].Storage);
        Assert.Equal(FieldFormat.SshKey, catalog.Registry["keys"].GroupFormat);
        Assert.Empty(CatalogValidator.Validate(catalog));
    }

    [Fact]
    public void CheckGroupFormats_CodeMatchesGolden()
    {
        Assert.Empty(CatalogCompatibility.CheckGroupFormats(CatalogTestSupport.LoadGoldenGroupFormats(), GroupFormats.All));
    }

    [Theory]
    [InlineData("part_removed")]
    [InlineData("part_storage_changed")]
    [InlineData("part_secret_true_to_false")]
    public void CheckGroupFormats_ForbiddenChange_Reported(string mutation)
    {
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> golden = CatalogTestSupport.LoadGoldenGroupFormats();
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> mutated = mutation switch
        {
            "part_removed" => CatalogTestSupport.MutateParts(golden, FieldFormat.SshKey, parts => parts.Where(p => p.PartId != "comment").ToList()),
            "part_storage_changed" => CatalogTestSupport.MutateParts(golden, FieldFormat.SshKey, parts => parts.Select(p => p.PartId == "comment" ? p with { Storage = StorageKind.Binary } : p).ToList()),
            "part_secret_true_to_false" => CatalogTestSupport.MutateParts(golden, FieldFormat.SshKey, parts => parts.Select(p => p.PartId == "passphrase" ? p with { Secret = false } : p).ToList()),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };

        Assert.NotEmpty(CatalogCompatibility.CheckGroupFormats(golden, mutated));
    }

    [Fact]
    public void CheckGroupFormats_FormatRemoved_Reported()
    {
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> golden = CatalogTestSupport.LoadGoldenGroupFormats();
        Dictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> current = golden.Where(kv => kv.Key != FieldFormat.Pkcs12).ToDictionary(kv => kv.Key, kv => kv.Value);

        Assert.Equal(2, CatalogCompatibility.CheckGroupFormats(golden, current).Count);
    }

    [Fact]
    public void CheckGroupFormats_PartAdded_Allowed()
    {
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> golden = CatalogTestSupport.LoadGoldenGroupFormats();
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> grown = CatalogTestSupport.MutateParts(
            golden, FieldFormat.Pkcs12, parts => parts.Append(new GroupPartDefinition("note", StorageKind.Text, false, false, false)).ToList());

        Assert.Empty(CatalogCompatibility.CheckGroupFormats(golden, grown));
    }

    [Fact]
    public void CheckGroupFormats_PartSecretFalseToTrue_Allowed()
    {
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> golden = CatalogTestSupport.LoadGoldenGroupFormats();
        IReadOnlyDictionary<FieldFormat, IReadOnlyList<GroupPartDefinition>> stricter = CatalogTestSupport.MutateParts(
            golden, FieldFormat.SshKey, parts => parts.Select(p => p.PartId == "comment" ? p with { Secret = true } : p).ToList());

        Assert.Empty(CatalogCompatibility.CheckGroupFormats(golden, stricter));
    }

    // Row form: "<card id>|<field>:<letters>,..." where the letters are I important and C canCopy (card catalog spec, 5.1).
    private static readonly string[] FlagRows =
    [
        "kl.classic|location:C,location2:C,username:IC,account:C,password:IC",
        "kl.login|url:IC,username:IC,email:C,password:IC,totp:IC",
        "kl.payment_card|holder_name:C,card_number:IC,card_expiry:IC,cvv:C,pin:C,issuer:,support_phone:C",
        "kl.bank_account|bank_name:I,holder_name:C,iban:IC,bic:C,account_number:IC,routing_number:C,url:C,username:C,password:C",
        "kl.identity|document_type:I,full_name:IC,document_number:IC,issuing_authority:,issue_date:,expiry_date:I,birth_date:,nationality:",
        "kl.wifi|ssid:IC,password:IC,security:",
        "kl.server|hostname:IC,port:C,protocol:,username:IC,password:IC,ssh_key:C,key_text:C",
        "kl.email_account|email:IC,username:C,password:IC,incoming_server:C,incoming_port:C,outgoing_server:C,outgoing_port:C",
        "kl.license|product:I,license_key:IC,licensed_to:C,email:C,purchase_date:,order_number:C",
        "kl.note|",
        "kl.crypto_wallet|wallet_type:I,address:IC,seed_phrase:C,password:C,pin:C,derivation_path:C",
        "kl.api_key|service:I,url:C,key_id:IC,api_secret:IC,expiry_date:I,scopes:",
        "kl.membership|program:I,member_number:IC,holder_name:C,pin:C,expiry_date:,support_phone:C,url:C",
        "kl.ssh_key|ssh_key:IC,hostname:IC,username:C,key_text:C",
        "kl.certificate|certificate:IC,pkcs12:,expiry_date:I,key_text:C",
        "kl.database|db_type:I,hostname:IC,port:C,database_name:C,username:C,password:IC,connection_string:C",
    ];

    [Fact]
    public void Catalog_FlagsParsed_ImportantAndCanCopy()
    {
        CardFieldDefinition password = CardCatalog.Default.FindCard("kl.login")!.Fields.Single(f => f.Id == "password");
        Assert.Equal([FieldFlag.Important, FieldFlag.CanCopy], password.Flags);
        Assert.True(password.IsImportant);
        Assert.True(password.CanCopy);

        CardFieldDefinition issuer = CardCatalog.Default.FindCard("kl.payment_card")!.Fields.Single(f => f.Id == "issuer");
        Assert.Empty(issuer.Flags);
        Assert.False(issuer.IsImportant);
        Assert.False(issuer.CanCopy);

        CardFieldDefinition email = CardCatalog.Default.FindCard("kl.login")!.Fields.Single(f => f.Id == "email");
        Assert.False(email.IsImportant);
        Assert.True(email.CanCopy);
    }

    [Fact]
    public void Catalog_EveryFieldFlagsMatchSpecTable()
    {
        Assert.Equal(CardIds.Length, FlagRows.Length);
        foreach (string row in FlagRows)
        {
            string[] parts = row.Split('|');
            CardDefinition card = CardCatalog.Default.FindCard(parts[0])!;
            string[] expected = parts[1].Length == 0 ? [] : parts[1].Split(',');
            Assert.Equal(expected.Length, card.Fields.Count);
            for (int i = 0; i < expected.Length; i++)
            {
                string[] f = expected[i].Split(':');
                CardFieldDefinition field = card.Fields[i];
                string where = parts[0] + "/" + f[0];
                Assert.True(f[0] == field.Id, where);
                Assert.True(f[1].Contains('I') == field.IsImportant, where + " important");
                Assert.True(f[1].Contains('C') == field.CanCopy, where + " canCopy");
                Assert.Equal(f[1].Length, field.Flags.Count);
            }
        }
    }

    [Fact]
    public void Load_FlagNamesAreCaseExact_UnknownNameLoadsButValidatorReports()
    {
        string json = CatalogTestSupport.ReadEmbeddedJson().Replace("\"canCopy\"", "\"CanCopy\"", StringComparison.Ordinal);
        CardCatalog loaded = CatalogTestSupport.LoadText(json);

        Assert.NotEmpty(CatalogValidator.Validate(loaded));
    }

    [Fact]
    public void Validator_UnknownFlag_SchemaError()
    {
        CardCatalog mutated = CatalogTestSupport.WithField(CardCatalog.Default, "kl.login", "username", f => f with { Flags = [(FieldFlag)99] });

        Assert.Contains(CatalogValidator.Validate(mutated), p => p.Contains("unknown flag", StringComparison.Ordinal));
    }

    [Fact]
    public void Validator_DuplicateFlag_SchemaError()
    {
        CardCatalog mutated = CatalogTestSupport.WithField(
            CardCatalog.Default, "kl.login", "username", f => f with { Flags = [FieldFlag.Important, FieldFlag.CanCopy, FieldFlag.Important] });

        Assert.Contains(CatalogValidator.Validate(mutated), p => p.Contains("twice", StringComparison.Ordinal));
    }

    [Fact]
    public void CardFieldDefinition_Flags_ReadOnlyCopy()
    {
        List<FieldFlag> source = [FieldFlag.Important];
        CardFieldDefinition field = CardCatalog.Default.Cards.First(c => c.Id == "kl.login").Fields.First(f => f.Id == "username") with { Flags = source };
        source.Add(FieldFlag.CanCopy);

        Assert.Equal([FieldFlag.Important], field.Flags);
        Assert.False(field.Flags is List<FieldFlag>);
        Assert.True(((ICollection<FieldFlag>)field.Flags).IsReadOnly);
        foreach (CardFieldDefinition loaded in CardCatalog.Default.Cards.SelectMany(static c => c.Fields))
        {
            Assert.True(((ICollection<FieldFlag>)loaded.Flags).IsReadOnly);
        }
    }

    [Theory]
    [InlineData("kl.identity", "document_type", FieldFormat.Choice)]
    [InlineData("kl.login", "username", FieldFormat.Boolean)]
    [InlineData("kl.login", "username", FieldFormat.Blob)]
    [InlineData("kl.certificate", "pkcs12", FieldFormat.Pkcs12)]
    public void Validator_CanCopyOnBooleanChoiceBlobPkcs12_SchemaError(string cardId, string fieldId, FieldFormat format)
    {
        CardCatalog mutated = CatalogTestSupport.WithField(
            CardCatalog.Default, cardId, fieldId, f => f with { Format = format, Flags = [FieldFlag.CanCopy] });

        Assert.Contains(CatalogValidator.Validate(mutated), p => p.Contains("canCopy", StringComparison.Ordinal));
    }
}
