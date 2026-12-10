// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Reflection;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Trust;
using KeyLord.Format.Vaults;
using Xunit;

public sealed class RedactionTests
{
    private const string Marker = "zq9marker7x";

    /// <summary>The byte every sample byte array is filled with; its hex form must never appear.</summary>
    private const byte MarkerByte = 0xA7;

    /// <summary>
    /// Public records whose content-typed members are all catalog definitions shipped with the application (identifiers,
    /// resource keys, patterns and limits), never vault content; the sweep leaves them out.
    /// </summary>
    private static readonly Dictionary<string, string> CatalogDefinitions = new(StringComparer.Ordinal)
    {
        ["ChoiceOption"] = "a choice identifier and the resource key of its label",
        ["FieldRestrictions"] = "the catalog's pattern, bounds and validator name",
        ["CardFieldDefinition"] = "a field identifier, resource keys and an autofill role",
        ["CardDefinition"] = "a card identifier, resource keys and a category",
        ["FieldRegistryEntry"] = "a registry field identifier and its format",
        ["GroupPartDefinition"] = "a part identifier and its resource key",
    };

    /// <summary>
    /// Public record members of a content type that are not vault content and may print as is, each with the reason. The sweep
    /// gives them a valid identifier instead of the marker.
    /// </summary>
    private static readonly Dictionary<string, string> NotContent = new(StringComparer.Ordinal)
    {
        ["RecordField.FieldId"] = "a catalog field identifier",
        ["GroupPart.PartId"] = "a part identifier defined by the field format",
        ["KeyChange.FieldId"] = "a catalog field identifier",
        ["KeyChange.PartId"] = "a part identifier defined by the field format",
        ["ChangedKeyPart.FieldId"] = "a catalog field identifier",
        ["ChangedKeyPart.PartId"] = "a part identifier defined by the field format",
        ["ObjectInfo.WriterVersion"] = "the writing application's name and version",
        ["AtomicWriteOptions.BackupPath"] = "a file-system path chosen by the application, not vault content",
    };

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

    [Fact]
    public void RecordExpiry_ToString_HidesDateAndWarnDays()
    {
        var text = new RecordExpiry(new VaultTimestamp(1_812_345_678_901L), 4242).ToString();

        Assert.DoesNotContain("1812345678901", text, StringComparison.Ordinal);
        Assert.DoesNotContain("4242", text, StringComparison.Ordinal);
    }

    [Fact]
    public void AllPublicRecords_WithContentMembers_Redact()
    {
        var swept = new List<string>();
        var leaks = new List<string>();
        foreach (var type in typeof(PassphraseSlotSpec).Assembly.GetExportedTypes())
        {
            if (type.IsAbstract || type.IsGenericTypeDefinition || type.GetMethod("<Clone>$") is null || CatalogDefinitions.ContainsKey(type.Name))
            {
                continue;
            }

            var properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(p => IsContentType(p.PropertyType)).ToList();
            if (properties.Count == 0)
            {
                continue;
            }

            // The widest constructor, internal ones included; the record's copy constructor is left out.
            var ctor = type.GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)
                .Where(c => c.GetParameters() is not [{ } only] || only.ParameterType != type)
                .OrderByDescending(c => c.GetParameters().Length)
                .First();
            var args = ctor.GetParameters().Select(p => SweepSample(type, p.ParameterType, p.Name!)).ToArray();
            object instance;
            try
            {
                instance = ctor.Invoke(args);
            }
            catch (TargetInvocationException ex)
            {
                Assert.Fail($"{type.Name} could not be built for the sweep: {ex.InnerException?.Message}");
                return;
            }

            foreach (var property in properties.Where(p => p.SetMethod is { IsPublic: true }))
            {
                property.SetValue(instance, SweepSample(type, property.PropertyType, property.Name));
            }

            var text = instance.ToString()!;
            if (text.Contains(Marker, StringComparison.Ordinal)
                || text.Contains("A7A7", StringComparison.OrdinalIgnoreCase)
                || text.Contains("A7-A7", StringComparison.OrdinalIgnoreCase)
                || text.Contains("p6en", StringComparison.Ordinal))
            {
                leaks.Add(text);
            }

            swept.Add(type.Name);
        }

        Assert.Empty(leaks);

        // The sweep reaches the records that carry vault content.
        Assert.Contains(nameof(RecordBody), swept);
        Assert.Contains(nameof(PinnedSlot), swept);
        Assert.Contains(nameof(TrustEntry), swept);
        Assert.Contains(nameof(SlotSummary), swept);
        Assert.Contains(nameof(KeyChange), swept);

        // Every allow-listed type exists, and every allow-listed member is a content-typed member of a swept record.
        var exported = typeof(PassphraseSlotSpec).Assembly.GetExportedTypes().Select(static t => t.Name).ToHashSet(StringComparer.Ordinal);
        Assert.All(CatalogDefinitions.Keys, name => Assert.Contains(name, exported));
        foreach (var member in NotContent.Keys)
        {
            var parts = member.Split('.');
            Assert.Contains(parts[0], swept);
            var type = typeof(PassphraseSlotSpec).Assembly.GetExportedTypes().Single(t => t.Name == parts[0]);
            Assert.True(type.GetProperty(parts[1]) is { } p && IsContentType(p.PropertyType), member + " is not a content member.");
        }
    }

    private static bool IsContentType(Type type)
        => type == typeof(string)
        || type == typeof(char[])
        || type == typeof(byte[])
        || type == typeof(ReadOnlyMemory<byte>)
        || type == typeof(ReadOnlyMemory<byte>?);

    private static object? SweepSample(Type owner, Type type, string name)
    {
        var member = owner.Name + "." + char.ToUpperInvariant(name[0]) + name[1..];
        if (type == typeof(string))
        {
            return NotContent.ContainsKey(member) ? "abc" : Marker + name;
        }

        if (type == typeof(byte[]) || type == typeof(ReadOnlyMemory<byte>) || type == typeof(ReadOnlyMemory<byte>?))
        {
            var bytes = Enumerable.Repeat(MarkerByte, 32).ToArray();
            return type == typeof(byte[]) ? bytes : (object)new ReadOnlyMemory<byte>(bytes);
        }

        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IReadOnlyList<>))
        {
            return Array.CreateInstance(type.GetGenericArguments()[0], 0);
        }

        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IReadOnlyDictionary<,>))
        {
            return Activator.CreateInstance(typeof(Dictionary<,>).MakeGenericType(type.GetGenericArguments()));
        }

        return Sample(type, name);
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
