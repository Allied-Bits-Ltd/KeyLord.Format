// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Reflection;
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
