// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;
using KeyLord.Format.Tests.TestSupport;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Utilities;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public class CompositePrimitivesTests
{
    // The order n of the P-384 base point, as given in SEC 2 (version 2), section 2.5.1, and FIPS 186-5.
    private const string P384OrderHex =
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973";

    // The coordinates of the P-384 base point G, from the same sources.
    private const string P384GeneratorXHex =
        "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7";

    private const string P384GeneratorYHex =
        "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F";

    private static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly byte[] Vdk = TestBytes.Seq(100, 32);
    private static readonly byte[] Message = Encoding.ASCII.GetBytes("composite epoch signature test message");

    [Fact]
    public void MlDsa65_FromSeed_PublicKeyIs1952Bytes_SameSeedSameKey()
    {
        var seed = TestBytes.Seq(7, 32);
        var first = MlDsa65.FromSeed(seed);
        var second = MlDsa65.FromSeed(seed);
        var other = MlDsa65.FromSeed(TestBytes.Seq(8, 32));

        Assert.Equal(MlDsa65.PublicKeyLength, first.GetPublicKeyEncoded().Length);
        Assert.Equal(1952, MlDsa65.PublicKeyLength);
        Assert.Equal(first.GetPublicKeyEncoded(), second.GetPublicKeyEncoded());
        Assert.NotEqual(first.GetPublicKeyEncoded(), other.GetPublicKeyEncoded());

        // The pinned seed copy handed to BouncyCastle is wiped afterwards; the expanded key must still sign.
        Assert.True(MlDsa65.Verify(first.GetPublicKeyEncoded(), Message, MlDsa65.SignDeterministic(first, Message)));
        Assert.Throws<ArgumentException>(() => MlDsa65.FromSeed(new byte[31]));
    }

    [Fact]
    public void MlDsa65_PublicKey_MatchesPlatformSeedImport()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The platform has no ML-DSA implementation.");
        var seed = TestBytes.Seq(21, 32);
        using var platform = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed);
        Assert.Equal(platform.ExportMLDsaPublicKey(), MlDsa65.FromSeed(seed).GetPublicKeyEncoded());
    }

    [Fact]
    public void MlDsa65_DeterministicSign_SameBytesTwice_3309Bytes()
    {
        var key = MlDsa65.FromSeed(TestBytes.Seq(1, 32));
        var first = MlDsa65.SignDeterministic(key, Message);
        var second = MlDsa65.SignDeterministic(key, Message);

        Assert.Equal(3309, MlDsa65.SignatureLength);
        Assert.Equal(MlDsa65.SignatureLength, first.Length);
        Assert.Equal(first, second);
        Assert.True(MlDsa65.Verify(key.GetPublicKeyEncoded(), Message, first));
    }

    [Fact]
    public void MlDsa65_HedgedSign_DiffersFromDeterministic_BothVerify()
    {
        var key = MlDsa65.FromSeed(TestBytes.Seq(1, 32));
        IRandomSource random = new DeterministicRandom("ML-DSA hedged signing");
        var deterministic = MlDsa65.SignDeterministic(key, Message);
        var hedged = MlDsa65.Sign(key, Message, random.AsSecureRandom());

        Assert.Equal(MlDsa65.SignatureLength, hedged.Length);
        Assert.NotEqual(deterministic, hedged);
        Assert.True(MlDsa65.Verify(key.GetPublicKeyEncoded(), Message, deterministic));
        Assert.True(MlDsa65.Verify(key.GetPublicKeyEncoded(), Message, hedged));
        Assert.False(MlDsa65.Verify(key.GetPublicKeyEncoded(), Encoding.ASCII.GetBytes("another message"), hedged));
    }

    [Fact]
    public void MlDsa65_HedgedSign_DrawsFromSuppliedRandom()
    {
        var key = MlDsa65.FromSeed(TestBytes.Seq(1, 32));
        IRandomSource first = new DeterministicRandom("ML-DSA random stream");
        IRandomSource same = new DeterministicRandom("ML-DSA random stream");
        IRandomSource other = new DeterministicRandom("another ML-DSA random stream");
        var a = MlDsa65.Sign(key, Message, first.AsSecureRandom());
        var b = MlDsa65.Sign(key, Message, same.AsSecureRandom());
        var c = MlDsa65.Sign(key, Message, other.AsSecureRandom());

        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
        Assert.True(MlDsa65.Verify(key.GetPublicKeyEncoded(), Message, c));
    }

    [Fact]
    public void MlDsa65_Sign_NullRandom_Throws()
    {
        var key = MlDsa65.FromSeed(TestBytes.Seq(1, 32));
        Assert.Throws<ArgumentNullException>(() => MlDsa65.Sign(key, Message, null!));
    }

    [Fact]
    public void MlDsa65_Signature_VerifiesOnPlatformWithContext()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The platform has no ML-DSA implementation.");
        var seed = TestBytes.Seq(33, 32);
        var key = MlDsa65.FromSeed(seed);
        IRandomSource random = new SystemRandomSource();
        using var platform = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, key.GetPublicKeyEncoded());

        foreach (var signature in new[] { MlDsa65.SignDeterministic(key, Message), MlDsa65.Sign(key, Message, random.AsSecureRandom()) })
        {
            Assert.True(platform.VerifyData(Message, signature, "KeyLord v4 epoch link"u8.ToArray()));
            Assert.False(platform.VerifyData(Message, signature, Array.Empty<byte>()));
        }

        Assert.Equal("KeyLord v4 epoch link"u8.ToArray(), MlDsa65.Context.ToArray());
    }

    [Fact]
    public void MlDsa65_OtherOrEmptyContext_DoesNotVerify()
    {
        var key = MlDsa65.FromSeed(TestBytes.Seq(1, 32));

        var otherContext = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        otherContext.Init(true, new ParametersWithContext(key, "x"u8.ToArray()));
        otherContext.BlockUpdate(Message, 0, Message.Length);
        var withOtherContext = otherContext.GenerateSignature();

        var noContext = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        noContext.Init(true, key);
        noContext.BlockUpdate(Message, 0, Message.Length);
        var withoutContext = noContext.GenerateSignature();

        Assert.False(MlDsa65.Verify(key.GetPublicKeyEncoded(), Message, withOtherContext));
        Assert.False(MlDsa65.Verify(key.GetPublicKeyEncoded(), Message, withoutContext));
    }

    [Fact]
    public void MlDsa65_Verify_MalformedInput_FalseWithoutThrowing()
    {
        var key = MlDsa65.FromSeed(TestBytes.Seq(1, 32));
        var publicKey = key.GetPublicKeyEncoded();
        var signature = MlDsa65.SignDeterministic(key, Message);

        Assert.False(MlDsa65.Verify(publicKey.AsSpan(1), Message, signature));
        Assert.False(MlDsa65.Verify(publicKey, Message, signature.AsSpan(1)));
        Assert.False(MlDsa65.Verify(new byte[MlDsa65.PublicKeyLength], Message, signature));
        Assert.False(MlDsa65.Verify(publicKey, Message, new byte[MlDsa65.SignatureLength]));
    }

    [Fact]
    public void EcdsaP384_SeedAllZero_ScalarOne_PointIsPlatformGenerator()
    {
        var d = EcdsaP384.ScalarFromSeed(new byte[64]);
        Assert.Equal(BigInteger.One, d);

        // The generator as published in SEC 2 (version 2), section 2.5.1, and FIPS 186-5. The platform is not asked to export it:
        // macOS cannot export explicit curve parameters (PlatformNotSupportedException), only named curves.
        var expected = TestBytes.Hex("04" + P384GeneratorXHex + P384GeneratorYHex);
        var point = EcdsaP384.PublicPoint(d);
        Assert.Equal(expected, point);
        Assert.Equal(EcdsaP384.PointLength, expected.Length);

        // The platform's own generator must agree: a signature made with d = 1 only verifies under a public point equal to
        // 1*G if the platform's G is the point we computed.
        using var platform = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = point[1..49], Y = point[49..97] },
        });
        Assert.True(platform.VerifyData(Message, EcdsaP384.Sign(d, Message), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    [Fact]
    public void EcdsaP384_SeedLastByteOne_ScalarTwo()
    {
        var seed = new byte[64];
        seed[63] = 0x01;
        Assert.Equal(BigInteger.Two, EcdsaP384.ScalarFromSeed(seed));
    }

    [Fact]
    public void EcdsaP384_SeedEqualsNMinus1_ScalarOne()
    {
        var n = new BigInteger(P384OrderHex, 16);
        var seed = new byte[16].Concat(BigIntegers.AsUnsignedByteArray(48, n.Subtract(BigInteger.One))).ToArray();
        Assert.Equal(64, seed.Length);
        Assert.Equal(BigInteger.One, EcdsaP384.ScalarFromSeed(seed));
        Assert.Throws<ArgumentException>(() => EcdsaP384.ScalarFromSeed(new byte[32]));
    }

    [Fact]
    public void EcdsaP384_OrderConstant_MatchesBouncyCastleAndPlatform()
    {
        var n = new BigInteger(P384OrderHex, 16);
        Assert.Equal(n, NistNamedCurves.GetByName("P-384").N);

        // The platform cannot be asked for the order (macOS does not export explicit curve parameters), so check it by use:
        // a signature made with the largest scalar, n - 1, verifies on the platform only if both sides agree on n.
        var d = n.Subtract(BigInteger.One);
        var point = EcdsaP384.PublicPoint(d);
        using var platform = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = point[1..49], Y = point[49..97] },
        });
        Assert.True(platform.VerifyData(Message, EcdsaP384.Sign(d, Message), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    [Fact]
    public void EcdsaP384_PlatformSignatureWithD_VerifiesUnderOurPoint()
    {
        var d = EcdsaP384.ScalarFromSeed(TestBytes.Seq(40, 64));
        var point = EcdsaP384.PublicPoint(d);
        using var platform = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            D = BigIntegers.AsUnsignedByteArray(EcdsaP384.ScalarLength, d),
            Q = new ECPoint { X = point[1..49], Y = point[49..97] },
        });
        var signature = platform.SignData(Message, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        Assert.True(EcdsaP384.Verify(point, Message, signature));
    }

    [Fact]
    public void EcdsaP384_OurSignature_VerifiesOnPlatform_96Bytes()
    {
        var d = EcdsaP384.ScalarFromSeed(TestBytes.Seq(50, 64));
        var point = EcdsaP384.PublicPoint(d);
        var signature = EcdsaP384.Sign(d, Message);
        Assert.Equal(96, EcdsaP384.SignatureLength);
        Assert.Equal(EcdsaP384.SignatureLength, signature.Length);

        using var platform = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = point[1..49], Y = point[49..97] },
        });
        Assert.True(platform.VerifyData(Message, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.True(EcdsaP384.Verify(point, Message, signature));
        Assert.False(EcdsaP384.Verify(point, Encoding.ASCII.GetBytes("another message"), signature));
    }

    [Fact]
    public void EcdsaP384_Sign_IsDeterministic()
    {
        var d = EcdsaP384.ScalarFromSeed(TestBytes.Seq(60, 64));
        Assert.Equal(EcdsaP384.Sign(d, Message), EcdsaP384.Sign(d, Message));
    }

    [Fact]
    public void EcdsaP384_Rfc6979SampleVector()
    {
        // RFC 6979, appendix A.2.6: ECDSA, 384 bits (prime field), SHA-384, message "sample".
        var x = new BigInteger("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5", 16);
        var ux = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13";
        var uy = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720";
        var k = new BigInteger("94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9", 16);
        var r = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46";
        var s = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8";
        var message = Encoding.ASCII.GetBytes("sample");

        Assert.Equal(TestBytes.Hex("04" + ux + uy), EcdsaP384.PublicPoint(x));

        var calculator = new HMacDsaKCalculator(new Sha384Digest());
        calculator.Init(new BigInteger(P384OrderHex, 16), x, SHA384.HashData(message));
        Assert.Equal(k, calculator.NextK());

        var signature = EcdsaP384.Sign(x, message);
        Assert.Equal(TestBytes.Hex(r + s), signature);
        Assert.True(EcdsaP384.Verify(EcdsaP384.PublicPoint(x), message, signature));
    }

    [Theory]
    [InlineData("infinity")]
    [InlineData("compressed")]
    [InlineData("offcurve")]
    [InlineData("short")]
    public void EcdsaP384_Verify_BadPoint_FalseWithoutThrowing(string kind)
    {
        var d = EcdsaP384.ScalarFromSeed(TestBytes.Seq(70, 64));
        var point = EcdsaP384.PublicPoint(d);
        var signature = EcdsaP384.Sign(d, Message);
        Assert.True(EcdsaP384.Verify(point, Message, signature));

        var bad = kind switch
        {
            "infinity" => new byte[] { 0x00 },
            "compressed" => new[] { (byte)(0x02 | (point[96] & 1)) }.Concat(point[1..49]).ToArray(),
            "offcurve" => OffCurve(point),
            "short" => point[..96],
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        Assert.False(EcdsaP384.Verify(bad, Message, signature));
    }

    [Fact]
    public void EcdsaP384_Verify_MalformedSignatureOrPrefix_FalseWithoutThrowing()
    {
        var d = EcdsaP384.ScalarFromSeed(TestBytes.Seq(80, 64));
        var point = EcdsaP384.PublicPoint(d);
        var signature = EcdsaP384.Sign(d, Message);

        var wrongPrefix = (byte[])point.Clone();
        wrongPrefix[0] = 0x06;
        Assert.False(EcdsaP384.Verify(wrongPrefix, Message, signature));
        Assert.False(EcdsaP384.Verify(point, Message, signature.AsSpan(1)));
        Assert.False(EcdsaP384.Verify(point, Message, new byte[EcdsaP384.SignatureLength]));
        Assert.False(EcdsaP384.Verify(new byte[] { 0x04 }.Concat(new byte[96]).ToArray(), Message, signature));
    }

    [Fact]
    public void EpochEcSeed_Is64Bytes_HkdfWithEcdsaLabel()
    {
        using var seed = KeyDerivation.EpochEcSeed(Vdk, VaultId, 7);
        var info = Encoding.ASCII.GetBytes("KeyLord v4 epoch ecdsa").Concat(new byte[] { 7, 0, 0, 0 }).ToArray();
        Assert.Equal(64, seed.Length);
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, Vdk, 64, VaultId.ToArray(), info), seed.Span.ToArray());

        using var otherEpoch = KeyDerivation.EpochEcSeed(Vdk, VaultId, 8);
        Assert.NotEqual(seed.Span.ToArray(), otherEpoch.Span.ToArray());
    }

    [Fact]
    public void AsSecureRandom_DeterministicSource_YieldsTheSourceStream()
    {
        IRandomSource source = new DeterministicRandom("secure random bridge");
        IRandomSource reference = new DeterministicRandom("secure random bridge");
        var random = source.AsSecureRandom();

        var actual = new byte[100];
        random.NextBytes(actual, 0, 40);
        random.NextBytes(actual.AsSpan(40));
        var expected = new byte[100];
        reference.Fill(expected);

        Assert.Equal(expected, actual);
    }

    private static byte[] OffCurve(byte[] point)
    {
        var result = (byte[])point.Clone();
        result[96] ^= 0x01;
        return result;
    }
}
