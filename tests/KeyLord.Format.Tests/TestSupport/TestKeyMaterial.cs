// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.TestSupport;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using KeyLord.Format.Objects.Bodies;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

/// <summary>Synthetic key material generated for tests only; no value here is a real key of anyone.</summary>
internal static class TestKeyMaterial
{
    private static readonly ConcurrentDictionary<int, string> PrivateKeys = new();

    private static readonly Lazy<RSA> Rsa = new(static () => RSA.Create(1024));

    private static readonly Lazy<(byte[] Certificate, byte[] Pkcs8, byte[] Pfx)> Certificate = new(CreateCertificate);

    private static readonly Lazy<byte[]> SecondCertificate = new(static () =>
    {
        using var certificate = CreateSelfSigned("CN=Synthetic Test Two");
        return certificate.RawData;
    });

    /// <summary>Gets the decoded public-key blob of the synthetic Ed25519 key number <paramref name="seed"/>.</summary>
    public static byte[] Ed25519Blob(int seed) => OpenSshPublicKeyUtilities.EncodePublicKey(PrivateKey(seed).GeneratePublicKey());

    /// <summary>Gets the OpenSSH public-key line of the synthetic Ed25519 key number <paramref name="seed"/>.</summary>
    public static string Ed25519Line(int seed, string comment = "test@example") =>
        "ssh-ed25519 " + Convert.ToBase64String(Ed25519Blob(seed)) + (comment.Length == 0 ? string.Empty : " " + comment);

    /// <summary>
    /// Gets the unencrypted OpenSSH private key of the synthetic Ed25519 key number <paramref name="seed"/>. The encoding holds random
    /// check bytes, so it is made once per key number and reused.
    /// </summary>
    public static string OpenSshPrivate(int seed) =>
        PrivateKeys.GetOrAdd(seed, static s => Armor("OPENSSH PRIVATE KEY", OpenSshPrivateKeyUtilities.EncodePrivateKey(PrivateKey(s))));

    /// <summary>
    /// Gets an encrypted OpenSSH private-key container whose encrypted section is random bytes: the structure of an encrypted key,
    /// which only a parse that never decrypts accepts.
    /// </summary>
    public static string OpenSshEncryptedSynthetic()
    {
        var blob = new List<byte>(Encoding.ASCII.GetBytes("openssh-key-v1\0"));
        AppendString(blob, Encoding.ASCII.GetBytes("aes256-ctr"));
        AppendString(blob, Encoding.ASCII.GetBytes("bcrypt"));
        var kdfOptions = new List<byte>();
        AppendString(kdfOptions, Bytes(16, 7));
        AppendU32(kdfOptions, 16);
        AppendString(blob, kdfOptions.ToArray());
        AppendU32(blob, 1);
        AppendString(blob, Ed25519Blob(9));
        AppendString(blob, Bytes(160, 11));
        return Armor("OPENSSH PRIVATE KEY", blob.ToArray());
    }

    /// <summary>Gets a PKCS#1 PEM RSA private key of a key generated for this test run.</summary>
    public static string PemPkcs1() => Rsa.Value.ExportRSAPrivateKeyPem();

    /// <summary>Gets an encrypted PKCS#8 PEM private key of a key generated for this test run.</summary>
    public static string PemPkcs8Encrypted() =>
        Rsa.Value.ExportEncryptedPkcs8PrivateKeyPem("synthetic", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1_000));

    /// <summary>Gets a self-signed DER certificate generated for this test run.</summary>
    public static byte[] CertificateDer() => (byte[])Certificate.Value.Certificate.Clone();

    /// <summary>Gets a second self-signed DER certificate generated for this test run.</summary>
    public static byte[] SecondCertificateDer() => (byte[])SecondCertificate.Value.Clone();

    /// <summary>Gets the PKCS#8 DER private key of <see cref="CertificateDer"/>.</summary>
    public static byte[] Pkcs8Der() => (byte[])Certificate.Value.Pkcs8.Clone();

    /// <summary>Gets a PKCS#12 file holding <see cref="CertificateDer"/> and its key.</summary>
    public static byte[] Pfx() => (byte[])Certificate.Value.Pfx.Clone();

    /// <summary>Builds an <c>ssh_key</c> group of the synthetic key number <paramref name="seed"/> with a decodable private and public key.</summary>
    public static GroupValue SshKey(int seed, string comment = "test@example", string? passphrase = null)
    {
        var parts = new List<GroupPart>
        {
            new("private_key", new TextValue(OpenSshPrivate(seed))),
            new("public_key", new TextValue(Ed25519Line(seed, comment))),
        };
        if (passphrase is not null)
        {
            parts.Insert(0, new GroupPart("passphrase", new TextValue(passphrase)));
        }

        return new GroupValue(parts.OrderBy(static p => p.PartId, StringComparer.Ordinal).ToArray());
    }

    /// <summary>Returns <paramref name="length"/> deterministic bytes.</summary>
    public static byte[] Bytes(int length, int seed)
    {
        var result = new byte[length];
        for (var i = 0; i < length; i++)
        {
            result[i] = (byte)((i * 31) + (seed * 17) + 5);
        }

        return result;
    }

    /// <summary>Wraps <paramref name="body"/> in PEM armor with 70-character lines, as OpenSSH writes it.</summary>
    public static string Armor(string label, byte[] body)
    {
        var text = Convert.ToBase64String(body);
        var builder = new StringBuilder().Append("-----BEGIN ").Append(label).Append("-----\n");
        for (var i = 0; i < text.Length; i += 70)
        {
            builder.Append(text, i, Math.Min(70, text.Length - i)).Append('\n');
        }

        return builder.Append("-----END ").Append(label).Append("-----\n").ToString();
    }

    /// <summary>Appends an SSH string: a big-endian u32 length and the bytes.</summary>
    public static void AppendString(List<byte> target, byte[] value)
    {
        AppendU32(target, (uint)value.Length);
        target.AddRange(value);
    }

    private static void AppendU32(List<byte> target, uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        target.AddRange(bytes);
    }

    private static Ed25519PrivateKeyParameters PrivateKey(int seed) =>
        new(SHA256.HashData(Encoding.ASCII.GetBytes("synthetic test key " + seed.ToString(System.Globalization.CultureInfo.InvariantCulture))));

    private static (byte[] Certificate, byte[] Pkcs8, byte[] Pfx) CreateCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Synthetic Test", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var pfx = certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, "synthetic");
        return (certificate.RawData, key.ExportPkcs8PrivateKey(), pfx);
    }

    private static X509Certificate2 CreateSelfSigned(string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));
    }
}
