// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class DerStructureTests
{
    [Fact]
    public void IndefiniteLength_RejectedUnlessAllowed()
    {
        byte[] ber = [0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00];

        Assert.False(DerStructure.IsSingleElement(ber, allowIndefinite: false));
        Assert.True(DerStructure.IsSingleElement(ber, allowIndefinite: true));
    }

    [Fact]
    public void IndefiniteLength_OnPrimitive_Rejected()
    {
        Assert.False(DerStructure.IsSingleElement([0x04, 0x80, 0x00, 0x00], allowIndefinite: true));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Depth_AcceptedAtCap_RejectedAbove(bool indefinite)
    {
        Assert.True(DerStructure.IsSingleElement(Nested(33, indefinite), allowIndefinite: indefinite));
        Assert.False(DerStructure.IsSingleElement(Nested(34, indefinite), allowIndefinite: indefinite));
    }

    [Fact]
    public void LengthOfMoreThanFourOctets_Rejected()
    {
        Assert.True(DerStructure.IsSingleElement([0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0xAA], allowIndefinite: false));
        Assert.False(DerStructure.IsSingleElement([0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0xAA], allowIndefinite: false));
    }

    [Theory]
    [InlineData(new byte[] { 0x30, 0x05, 0x02, 0x01, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF })]
    [InlineData(new byte[] { 0x30, 0x03, 0x02, 0x05, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x82, 0x01 })]
    public void LengthPastEnd_Rejected(byte[] data)
    {
        Assert.False(DerStructure.IsSingleElement(data, allowIndefinite: true));
    }

    [Fact]
    public void IndefiniteWithoutEndMarker_Rejected()
    {
        Assert.False(DerStructure.IsSingleElement([0x30, 0x80, 0x02, 0x01, 0x00], allowIndefinite: true));
        Assert.False(DerStructure.IsSingleElement([0x30, 0x80, 0x02, 0x01, 0x00, 0x00], allowIndefinite: true));
    }

    [Fact]
    public void BerPfx_Accepted_SameBytesNotCertificateOrPkcs8()
    {
        var ber = ToIndefiniteOuter(TestKeyMaterial.Pfx());

        Assert.True(KeyMaterialFormat.IsDecodable(FieldFormat.Pkcs12, "file", new BinaryValue(ber)));
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, "certificate", new BinaryValue(ber)));
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, "private_key", new BinaryValue(ber)));
    }

    [Fact]
    public void BerPkcs8_Rejected()
    {
        var ber = ToIndefiniteOuter(TestKeyMaterial.Pkcs8Der());

        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, "private_key", new BinaryValue(ber)));
        Assert.True(KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, "private_key", new BinaryValue(TestKeyMaterial.Pkcs8Der())));
    }

    [Fact]
    public void MalformedInput_Undecodable_NeverThrows()
    {
        var random = new Random(4242);
        var samples = new List<byte[]>
        {
            Nested(5000, indefinite: true),
            Nested(5000, indefinite: false)[..^1],
            new byte[] { 0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF },
            new byte[] { 0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00 },
            Array.Empty<byte>(),
        };
        foreach (var good in new[] { TestKeyMaterial.Pfx(), TestKeyMaterial.Pkcs8Der(), TestKeyMaterial.CertificateDer() })
        {
            for (var cut = 1; cut < good.Length; cut += 7)
            {
                samples.Add(good[..cut]);
            }

            for (var i = 0; i < 300; i++)
            {
                var mutated = (byte[])good.Clone();
                mutated[random.Next(mutated.Length)] = (byte)random.Next(256);
                samples.Add(mutated);
            }
        }

        for (var i = 0; i < 2000; i++)
        {
            var bytes = new byte[random.Next(1, 64)];
            random.NextBytes(bytes);
            if (i % 2 == 0)
            {
                bytes[0] = 0x30;
            }

            samples.Add(bytes);
        }

        var parts = new (FieldFormat Format, string PartId)[]
        {
            (FieldFormat.X509Certificate, "certificate"),
            (FieldFormat.X509Certificate, "chain"),
            (FieldFormat.X509Certificate, "private_key"),
            (FieldFormat.Pkcs12, "file"),
        };
        foreach (var sample in samples)
        {
            foreach (var (format, partId) in parts)
            {
                var ex = Record.Exception(() => KeyMaterialFormat.IsDecodable(format, partId, new BinaryValue(sample)));
                Assert.Null(ex);
            }

            Assert.Null(Record.Exception(() => DerStructure.IsSingleElement(sample, allowIndefinite: true)));
        }

        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.Pkcs12, "file", new BinaryValue(samples[0])));
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, "private_key", new BinaryValue(samples[2])));
    }

    /// <summary>Builds <paramref name="levels"/> nested SEQUENCEs, the innermost empty.</summary>
    private static byte[] Nested(int levels, bool indefinite)
    {
        if (indefinite)
        {
            var result = new List<byte>();
            for (var i = 0; i < levels; i++)
            {
                result.Add(0x30);
                result.Add(0x80);
            }

            for (var i = 0; i < levels; i++)
            {
                result.Add(0x00);
                result.Add(0x00);
            }

            return result.ToArray();
        }

        byte[] inner = [0x30, 0x00];
        for (var i = 1; i < levels; i++)
        {
            inner = [0x30, .. Length(inner.Length), .. inner];
        }

        return inner;
    }

    private static byte[] Length(int length) => length switch
    {
        < 0x80 => [(byte)length],
        < 0x100 => [0x81, (byte)length],
        < 0x10000 => [0x82, (byte)(length >> 8), (byte)length],
        _ => [0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length],
    };

    /// <summary>Re-encodes the outer definite-length SEQUENCE of a DER value with an indefinite length.</summary>
    private static byte[] ToIndefiniteOuter(byte[] der)
    {
        Assert.Equal(0x30, der[0]);
        var headerLength = der[1] < 0x80 ? 2 : 2 + (der[1] & 0x7F);
        return [0x30, 0x80, .. der[headerLength..], 0x00, 0x00];
    }
}
