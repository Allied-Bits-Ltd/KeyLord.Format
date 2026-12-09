// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Catalog;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;
using Xunit;

public class ClassifierTests
{
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);

    private static RecordField Text(string id, string value = "v") => new(id, new TextValue(value));

    private static RecordBody Record(string card, params RecordField[] fields) =>
        new("title", Stamp, Stamp, null, card, 1, fields, [], null, null, []);

    private static IReadOnlyList<ClassifiedField> Classify(RecordBody record) =>
        RecordFieldClassifier.Classify(record, CardCatalog.Default);

    [Fact]
    public void Classify_UnknownCard_AllMaskedReadOnly()
    {
        IReadOnlyList<ClassifiedField> result = Classify(Record("kl.future_card", Text("username"), new RecordField("port", new IntegerValue(22))));

        Assert.Equal(2, result.Count);
        Assert.All(result, c =>
        {
            Assert.Equal(FieldPlacement.UnknownCard, c.Placement);
            Assert.True(c.Masked);
            Assert.False(c.Editable);
            Assert.False(c.Searchable);
        });
    }

    [Fact]
    public void Classify_UnknownField_OtherUnknownField()
    {
        ClassifiedField field = Classify(Record("kl.login", Text("future_field"))).Single();

        Assert.Equal(FieldPlacement.OtherUnknownField, field.Placement);
        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
    }

    [Fact]
    public void Record_WithLegacyPrivateKeyField_ClassifiedOtherUnknownField()
    {
        ClassifiedField field = Classify(Record("kl.server", Text("private_key", "-----BEGIN KEY-----"))).Single();

        Assert.Equal(FieldPlacement.OtherUnknownField, field.Placement);
        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
    }

    [Fact]
    public void Classify_KindMismatch_OtherKindMismatch()
    {
        ClassifiedField field = Classify(Record("kl.login", new RecordField("password", new IntegerValue(1)))).Single();

        Assert.Equal(FieldPlacement.OtherKindMismatch, field.Placement);
        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
    }

    [Fact]
    public void Classify_DeclaredFields_CardPlacementWithMaskAndSearch()
    {
        IReadOnlyList<ClassifiedField> result = Classify(Record("kl.login", Text("username"), Text("password"), Text("totp")));

        Assert.All(result, c => Assert.Equal(FieldPlacement.Card, c.Placement));
        Assert.False(result[0].Masked);
        Assert.True(result[0].Searchable);
        Assert.True(result[0].Editable);
        Assert.True(result[1].Masked);
        Assert.False(result[1].Searchable);
        Assert.True(result[2].Masked);
    }

    [Fact]
    public void Classify_DuplicateNonRepeatable_OnlyFirstEditable()
    {
        IReadOnlyList<ClassifiedField> result = Classify(Record("kl.login", Text("username", "a"), Text("username", "b")));

        Assert.True(result[0].Editable);
        Assert.False(result[1].Editable);
        Assert.Equal(FieldPlacement.Card, result[1].Placement);
    }

    [Fact]
    public void Classify_RepeatableUrlTwice_BothEditable()
    {
        IReadOnlyList<ClassifiedField> result = Classify(Record("kl.login", Text("url", "https://a"), Text("url", "https://b")));

        Assert.All(result, c => Assert.True(c.Editable));
    }

    [Fact]
    public void Classify_AfterCardChangeLoginToServer_UrlIsOtherRegistryField_UsernamePasswordOnCard()
    {
        IReadOnlyList<ClassifiedField> result = Classify(Record("kl.server", Text("url", "https://a"), Text("username"), Text("password")));

        Assert.Equal(FieldPlacement.OtherRegistryField, result[0].Placement);
        Assert.False(result[0].Masked);
        Assert.False(result[0].Editable);
        Assert.False(result[0].Searchable);
        Assert.Equal(FieldPlacement.Card, result[1].Placement);
        Assert.Equal(FieldPlacement.Card, result[2].Placement);
    }

    [Fact]
    public void Classify_RegistrySecretNotOnCard_OtherRegistryField_Masked()
    {
        ClassifiedField field = Classify(Record("kl.login", Text("pin"))).Single();

        Assert.Equal(FieldPlacement.OtherRegistryField, field.Placement);
        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
    }

    [Fact]
    public void ClassifyCustom_SecretOrBinary_Masked()
    {
        (bool masked, bool searchable) = RecordFieldClassifier.ClassifyCustom(new CustomField("c", true, new TextValue("x")));
        Assert.True(masked);
        Assert.False(searchable);

        (masked, searchable) = RecordFieldClassifier.ClassifyCustom(new CustomField("c", false, new BinaryValue(new byte[] { 1 })));
        Assert.True(masked);
        Assert.False(searchable);

        (masked, searchable) = RecordFieldClassifier.ClassifyCustom(new CustomField("c", false, new TextValue("x")));
        Assert.False(masked);
        Assert.True(searchable);
    }

    private static RecordField Group(string id, params (string Part, FieldValue Value)[] parts) =>
        new(id, new GroupValue(parts.Select(p => new GroupPart(p.Part, p.Value)).ToList()));

    private static RecordField SshKey(string id = "ssh_key") =>
        Group(
            id,
            ("private_key", new TextValue("PRIVATE")),
            ("public_key", new TextValue("PUBLIC")),
            ("passphrase", new TextValue("PASS")),
            ("comment", new TextValue("COMMENT")));

    [Fact]
    public void Classify_SshKeyOnServer_SecretPartsMasked_PublicKeyAndCommentSearchable()
    {
        ClassifiedField field = Classify(Record("kl.server", SshKey())).Single();

        Assert.Equal(FieldPlacement.Card, field.Placement);
        Assert.True(field.Masked);
        Assert.True(field.Editable);
        Assert.Equal(4, field.Parts.Count);
        Assert.All(field.Parts, p => Assert.Equal(PartPlacement.Defined, p.Placement));
        Assert.All(field.Parts, p => Assert.True(p.Editable));
        ClassifiedPart Part(string id) => field.Parts.Single(p => p.Part.PartId == id);
        Assert.True(Part("private_key").Masked);
        Assert.False(Part("private_key").Searchable);
        Assert.True(Part("passphrase").Masked);
        Assert.False(Part("passphrase").Searchable);
        Assert.False(Part("public_key").Masked);
        Assert.True(Part("public_key").Searchable);
        Assert.False(Part("comment").Masked);
        Assert.True(Part("comment").Searchable);
    }

    [Fact]
    public void Classify_UnknownPart_MaskedReadOnlyNotSearchable()
    {
        ClassifiedField field = Classify(Record("kl.server", Group("ssh_key", ("future", new TextValue("x")), ("public_key", new TextValue("p"))))).Single();

        ClassifiedPart unknown = field.Parts.Single(p => p.Part.PartId == "future");
        Assert.Equal(PartPlacement.UnknownPart, unknown.Placement);
        Assert.True(unknown.Masked);
        Assert.False(unknown.Editable);
        Assert.False(unknown.Searchable);
        Assert.Equal(PartPlacement.Defined, field.Parts.Single(p => p.Part.PartId == "public_key").Placement);
    }

    [Fact]
    public void Classify_PartOfWrongStorageKind_KindMismatchMasked()
    {
        ClassifiedField field = Classify(Record("kl.server", Group("ssh_key", ("comment", new BinaryValue(new byte[] { 1 }))))).Single();

        ClassifiedPart part = field.Parts.Single();
        Assert.Equal(PartPlacement.KindMismatch, part.Placement);
        Assert.True(part.Masked);
        Assert.False(part.Editable);
        Assert.False(part.Searchable);
    }

    [Theory]
    [InlineData("unknown_card")]
    [InlineData("unknown_field")]
    [InlineData("not_on_card")]
    public void Classify_GroupOutsideItsCard_EveryPartMasked(string situation)
    {
        RecordBody record = situation switch
        {
            "unknown_card" => Record("kl.future_card", SshKey()),
            "unknown_field" => Record("kl.server", SshKey("future_key")),
            _ => Record("kl.login", SshKey()),
        };

        ClassifiedField field = Classify(record).Single();

        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
        Assert.Equal(4, field.Parts.Count);
        Assert.All(field.Parts, p =>
        {
            Assert.True(p.Masked);
            Assert.False(p.Editable);
            Assert.False(p.Searchable);
        });
    }

    [Fact]
    public void Classify_MalformedGroup_OtherMalformedGroup()
    {
        var malformed = new MalformedGroupValue(MalformedGroupReason.NoParts, TlvElement.OfContainer(0x0030, []));
        ClassifiedField field = Classify(Record("kl.server", new RecordField("ssh_key", malformed))).Single();

        Assert.Equal(FieldPlacement.OtherMalformedGroup, field.Placement);
        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
        Assert.Empty(field.Parts);
    }

    [Fact]
    public void Classify_TextValueInGroupRegistryField_KindMismatch()
    {
        ClassifiedField field = Classify(Record("kl.server", Text("ssh_key", "ssh-ed25519 AAAA"))).Single();

        Assert.Equal(FieldPlacement.OtherKindMismatch, field.Placement);
        Assert.True(field.Masked);
        Assert.False(field.Editable);
        Assert.False(field.Searchable);
        Assert.Empty(field.Parts);
    }

    [Fact]
    public void ClassifyCustom_GroupValue_MaskedNotSearchable()
    {
        var malformed = new MalformedGroupValue(MalformedGroupReason.InCustomField, TlvElement.OfContainer(0x0030, []));
        (bool masked, bool searchable) = RecordFieldClassifier.ClassifyCustom(new CustomField("c", false, malformed));
        Assert.True(masked);
        Assert.False(searchable);

        (masked, searchable) = RecordFieldClassifier.ClassifyCustom(new CustomField("c", false, new GroupValue([new GroupPart("a", new TextValue("x"))])));
        Assert.True(masked);
        Assert.False(searchable);
    }

    [Fact]
    public void SearchableTexts_IncludesNonSecretPartsOnly()
    {
        RecordBody record = new("TITLE", Stamp, Stamp, "LABEL", "kl.server", 1, [Text("username", "USER"), Text("password", "SECRETPW"), SshKey()], [], "NOTES", null, []);

        List<string> texts = RecordFieldClassifier.SearchableTexts(record, CardCatalog.Default).ToList();

        Assert.Contains("TITLE", texts);
        Assert.Contains("LABEL", texts);
        Assert.Contains("NOTES", texts);
        Assert.Contains("USER", texts);
        Assert.Contains("PUBLIC", texts);
        Assert.Contains("COMMENT", texts);
        Assert.DoesNotContain("SECRETPW", texts);
        Assert.DoesNotContain("PRIVATE", texts);
        Assert.DoesNotContain("PASS", texts);
    }

    [Fact]
    public void SecondValueOfNonRepeatableGroupField_ReadOnly()
    {
        CardCatalog catalog = CatalogTestSupport.WithField(CardCatalog.Default, "kl.server", "ssh_key", f => f with { Repeatable = false });

        IReadOnlyList<ClassifiedField> result = RecordFieldClassifier.Classify(Record("kl.server", SshKey(), SshKey()), catalog);

        Assert.True(result[0].Editable);
        Assert.All(result[0].Parts, p => Assert.True(p.Editable));
        Assert.False(result[1].Editable);
        Assert.Equal(FieldPlacement.Card, result[1].Placement);
        Assert.All(result[1].Parts, p => Assert.False(p.Editable));
    }

    [Fact]
    public void Classify_SshKeyField_FieldSearchableBecauseItHasNonSecretPart()
    {
        Assert.True(Classify(Record("kl.server", SshKey())).Single().Searchable);
    }

    [Fact]
    public void Classify_Pkcs12Field_AllPartsSecret_FieldNotSearchable()
    {
        ClassifiedField field = Classify(Record("kl.certificate", Group("pkcs12", ("file", new BinaryValue(new byte[] { 1 })), ("password", new TextValue("pw"))))).Single();

        Assert.Equal(FieldPlacement.Card, field.Placement);
        Assert.False(field.Searchable);
        Assert.All(field.Parts, p => Assert.False(p.Searchable));
    }

    [Fact]
    public void Classify_MalformedGroup_FieldNotSearchable()
    {
        var malformed = new MalformedGroupValue(MalformedGroupReason.NoParts, TlvElement.OfContainer(0x0030, []));
        Assert.False(Classify(Record("kl.server", new RecordField("ssh_key", malformed))).Single().Searchable);
    }

    [Fact]
    public void SearchableTexts_CustomFields_OnlyNonSecretText()
    {
        RecordBody record = new("T", Stamp, Stamp, null, "kl.login", 1, [], [new CustomField("a", false, new TextValue("OPEN")), new CustomField("b", true, new TextValue("HIDDEN")), new CustomField("c", false, new BinaryValue(new byte[] { 1 }))], null, null, []);

        List<string> texts = RecordFieldClassifier.SearchableTexts(record, CardCatalog.Default).ToList();

        Assert.Contains("OPEN", texts);
        Assert.DoesNotContain("HIDDEN", texts);
        Assert.Equal(2, texts.Count);
    }
}
