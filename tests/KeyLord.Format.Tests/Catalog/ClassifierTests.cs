// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Catalog;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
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
}
