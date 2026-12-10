// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Reflection;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Vaults;
using Xunit;

public sealed class RedactionTests
{
    private const string Marker = "zq9marker7x";

    [Fact]
    public void TextValue_ToString_HidesValue()
    {
        var text = new TextValue("hunter2-secret").ToString();

        Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
        Assert.Contains("14", text, StringComparison.Ordinal);
    }

    [Fact]
    public void BinaryValue_ToString_HidesBytes()
    {
        var text = new BinaryValue(new byte[] { 0xDE, 0xAD }).ToString();

        Assert.DoesNotContain("DE", text, StringComparison.Ordinal);
        Assert.DoesNotContain("AD", text, StringComparison.Ordinal);
        Assert.DoesNotContain("222", text, StringComparison.Ordinal);
        Assert.DoesNotContain("173", text, StringComparison.Ordinal);
    }

    [Fact]
    public void GroupPart_ToString_HidesNestedValue()
    {
        var text = new GroupPart("password", new TextValue("hunter2")).ToString();

        Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
    }

    [Fact]
    public void RecordField_ToString_HidesValue()
    {
        var text = new RecordField("password", new TextValue("hunter2")).ToString();

        Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
    }

    [Fact]
    public void IntegerValue_ToString_HidesValue()
    {
        Assert.DoesNotContain("4815162342", new IntegerValue(4815162342L).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void DateValue_ToString_HidesValue()
    {
        Assert.DoesNotContain("1700000123456", new DateValue(new VaultTimestamp(1_700_000_123_456L)).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void FlagValue_ToString_HidesValue()
    {
        var text = new FlagValue(true).ToString();

        Assert.DoesNotContain("True", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void KeptSlot_ToString_HidesPassphrases()
    {
        var slot = new KeptPassphraseSlot(Id16.Parse("11111111-2222-4333-8444-555555555555"), (Marker + "cur").ToCharArray())
        {
            NewPassphrase = (Marker + "new").ToCharArray(),
        };

        Assert.DoesNotContain(Marker, slot.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void PassphraseSlotSpec_ToString_HidesPassphrase()
    {
        var spec = new PassphraseSlotSpec(Marker.ToCharArray());

        var text = spec.ToString();

        Assert.DoesNotContain(Marker, text, StringComparison.Ordinal);
        Assert.Contains("<redacted>", text, StringComparison.Ordinal);
    }

    [Fact]
    public void RecordBody_ToString_HidesContent()
    {
        var body = new RecordBody(
            Marker + "title",
            new VaultTimestamp(1_700_000_000_000L),
            new VaultTimestamp(1_700_000_000_000L),
            Marker + "label",
            Marker + "card",
            1,
            [new RecordField("password", new TextValue(Marker + "value"))],
            [new CustomField(Marker + "caption", true, new TextValue(Marker + "custom"))],
            Marker + "notes",
            null,
            []);

        Assert.DoesNotContain(Marker, body.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void CustomField_ToString_HidesCaptionAndValue()
    {
        var text = new CustomField(Marker + "caption", true, new TextValue(Marker + "custom")).ToString();

        Assert.DoesNotContain(Marker, text, StringComparison.Ordinal);
    }

    [Fact]
    public void FolderBody_ToString_HidesTitleAndLabel()
    {
        var stamp = new VaultTimestamp(1_700_000_000_000L);

        Assert.DoesNotContain(Marker, new FolderBody(Marker + "title", stamp, stamp, Marker + "label").ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void AttachmentBody_ToString_HidesNameAndMediaType()
    {
        var body = new AttachmentBody(Marker + "name", 10, new byte[32], [], Marker + "type", new VaultTimestamp(1_700_000_000_000L));

        Assert.DoesNotContain(Marker, body.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void LabelCarryingRecords_ToString_HideLabels()
    {
        var slot = Id16.Parse("11111111-2222-4333-8444-555555555555");
        var stamp = new VaultTimestamp(1_700_000_000_000L);

        Assert.DoesNotContain(Marker, new RecipientEntry(slot, Marker + "label").ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, new RecipientInfo(slot, 1, Marker + "label", true).ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, new ManifestInfo(1, stamp, "app", slot, Marker + "name").ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, new WriterIdentity(slot, "app", "1", Marker + "label").ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, new SlotSummary(slot, 1, null, true, null, null, Marker + "hint", Marker + "raw").ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, new DeviceStateBody(1, 1, new byte[32], 1, stamp, [], [], false, Marker + "label").ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void NewVaultSpec_ToString_HidesVaultName()
    {
        var spec = new NewVaultSpec([new PassphraseSlotSpec(Marker.ToCharArray())], Marker + "name");

        Assert.DoesNotContain(Marker, spec.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void EveryConcreteFieldValue_DeclaresItsOwnPrintMembers()
    {
        var concrete = typeof(FieldValue).Assembly.GetTypes()
            .Where(t => !t.IsAbstract && typeof(FieldValue).IsAssignableFrom(t))
            .ToList();

        Assert.NotEmpty(concrete);
        foreach (var type in concrete)
        {
            var method = type.GetMethod("PrintMembers", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
            Assert.True(method is not null, type.Name + " does not declare PrintMembers.");
        }
    }

    [Fact]
    public void AllPublicRecords_WithPassphraseMember_Redact()
    {
        var swept = 0;
        foreach (var type in typeof(PassphraseSlotSpec).Assembly.GetExportedTypes())
        {
            if (type.IsAbstract || type.GetMethod("<Clone>$") is null)
            {
                continue;
            }

            var properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Where(p => p.Name.Contains("Passphrase", StringComparison.Ordinal))
                .ToList();
            if (properties.Count == 0)
            {
                continue;
            }

            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var args = ctor.GetParameters().Select(p => Sample(p.ParameterType, p.Name!)).ToArray();
            var instance = ctor.Invoke(args);
            foreach (var property in properties.Where(p => p.SetMethod is not null && p.PropertyType == typeof(char[])))
            {
                property.SetValue(instance, (Marker + property.Name).ToCharArray());
            }

            Assert.DoesNotContain(Marker, instance.ToString(), StringComparison.Ordinal);
            swept++;
        }

        Assert.True(swept >= 2);
    }

    private static object? Sample(Type type, string name)
    {
        if (type == typeof(char[]))
        {
            return (Marker + name).ToCharArray();
        }

        if (type == typeof(Id16))
        {
            return Id16.Parse("11111111-2222-4333-8444-555555555555");
        }

        return type.IsValueType ? Activator.CreateInstance(type) : null;
    }
}
