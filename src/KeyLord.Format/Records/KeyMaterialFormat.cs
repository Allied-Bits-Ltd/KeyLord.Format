// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using System.Buffers.Binary;
using System.Security.Cryptography;
using KeyLord.Format.Catalog;
using KeyLord.Format.Objects.Bodies;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

/// <summary>
/// Checks whether the value of a key-bearing part decodes as the key material it must hold. Only the structure is checked: an
/// encrypted key is parsed, never decrypted. Secret material is checked in place, or in buffers that are wiped afterwards.
/// </summary>
public static class KeyMaterialFormat
{
    private const string BeginPrefix = "-----BEGIN ";
    private const string EndPrefix = "-----END ";
    private const string ArmorSuffix = "-----";

    private static readonly byte[] OpenSshMagic = "openssh-key-v1\0"u8.ToArray();

    /// <summary>
    /// Tells whether the value of a key-bearing part decodes: an OpenSSH or PEM (PKCS#1 or PKCS#8, encrypted or not) private key
    /// or an OpenSSH public-key line for <c>ssh_key</c>; one DER certificate, one or more consecutive DER certificates, or a DER
    /// PKCS#8 private key (plain or encrypted) for <c>x509_certificate</c>; a PKCS#12 structure for <c>pkcs12</c>. A value of
    /// another storage kind than the part's does not decode.
    /// </summary>
    /// <param name="format">The group format of the field.</param>
    /// <param name="partId">The part identifier.</param>
    /// <param name="value">The value of the part.</param>
    /// <returns><see langword="true"/> when the value decodes.</returns>
    /// <exception cref="ArgumentException">The part is not a key-bearing part of the format.</exception>
    public static bool IsDecodable(FieldFormat format, string partId, FieldValue value)
    {
        ArgumentNullException.ThrowIfNull(partId);
        ArgumentNullException.ThrowIfNull(value);
        if (!KeyFingerprint.IsKeyBearing(format, partId))
        {
            throw new ArgumentException("The part is not a key-bearing part of the format.", nameof(partId));
        }

        return (format, partId, value) switch
        {
            (FieldFormat.SshKey, "private_key", TextValue text) => IsSshPrivateKey(text.Value),
            (FieldFormat.SshKey, "public_key", TextValue text) => KeyFingerprint.TryDecodeSshPublicKey(text.Value, out _),
            (FieldFormat.X509Certificate, "certificate", BinaryValue binary) => IsCertificate(binary.Bytes.Span),
            (FieldFormat.X509Certificate, "chain", BinaryValue binary) => IsChain(binary.Bytes.Span),
            (FieldFormat.X509Certificate, "private_key", BinaryValue binary) => IsPkcs8(binary.Bytes.Span, encrypted: false) || IsPkcs8(binary.Bytes.Span, encrypted: true),
            (FieldFormat.Pkcs12, "file", BinaryValue binary) => IsPfx(binary.Bytes.Span),
            _ => false,
        };
    }

    private static bool IsSshPrivateKey(string value)
    {
        var text = value.AsSpan().Trim(" \t\r\n");
        if (!text.StartsWith(BeginPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        // Lines: the BEGIN line, optional RFC 1421 headers and a blank line, the base64 body, the END line.
        var lines = new List<Range>();
        foreach (var line in text.Split('\n'))
        {
            lines.Add(line);
        }

        if (lines.Count < 3)
        {
            return false;
        }

        var begin = Line(text, lines[0]);
        var end = Line(text, lines[^1]);
        if (!begin.EndsWith(ArmorSuffix, StringComparison.Ordinal) || !end.StartsWith(EndPrefix, StringComparison.Ordinal)
            || !end.EndsWith(ArmorSuffix, StringComparison.Ordinal))
        {
            return false;
        }

        var label = begin[BeginPrefix.Length..^ArmorSuffix.Length];
        if (label.Length == 0 || !end[EndPrefix.Length..^ArmorSuffix.Length].SequenceEqual(label))
        {
            return false;
        }

        var bodyStart = 1;
        var encrypted = false;
        if (Line(text, lines[1]).Contains(':'))
        {
            var procType = false;
            var dekInfo = false;
            while (bodyStart < lines.Count - 1 && Line(text, lines[bodyStart]).Length > 0)
            {
                var header = Line(text, lines[bodyStart]);
                procType |= header.StartsWith("Proc-Type: 4,ENCRYPTED", StringComparison.Ordinal);
                dekInfo |= header.StartsWith("DEK-Info: ", StringComparison.Ordinal);
                bodyStart++;
            }

            // Headers only on a legacy encrypted PKCS#1 key, and they end with a blank line.
            encrypted = procType && dekInfo;
            if (!encrypted || bodyStart >= lines.Count - 1 || label.SequenceEqual("OPENSSH PRIVATE KEY") || label.SequenceEqual("PRIVATE KEY")
                || label.SequenceEqual("ENCRYPTED PRIVATE KEY"))
            {
                return false;
            }

            bodyStart++;
        }

        var length = 0;
        for (var i = bodyStart; i < lines.Count - 1; i++)
        {
            length += Line(text, lines[i]).Length;
        }

        var chars = new char[length];
        byte[]? body = null;
        try
        {
            var written = 0;
            for (var i = bodyStart; i < lines.Count - 1; i++)
            {
                var line = Line(text, lines[i]);
                if (line.Length == 0)
                {
                    return false;
                }

                line.CopyTo(chars.AsSpan(written));
                written += line.Length;
            }

            if (length == 0 || !StrictBase64.TryDecode(chars, out body))
            {
                return false;
            }

            return label switch
            {
                "OPENSSH PRIVATE KEY" => IsOpenSshContainer(body),
                "PRIVATE KEY" => IsPkcs8(body, encrypted: false),
                "ENCRYPTED PRIVATE KEY" => IsPkcs8(body, encrypted: true),
                "RSA PRIVATE KEY" or "DSA PRIVATE KEY" or "EC PRIVATE KEY" when encrypted => body.Length > 0,
                "RSA PRIVATE KEY" => IsIntegerSequence(body, 9),
                "DSA PRIVATE KEY" => IsIntegerSequence(body, 6),
                "EC PRIVATE KEY" => IsEcPrivateKey(body),
                _ => false,
            };
        }
        finally
        {
            Array.Clear(chars);
            if (body is not null)
            {
                CryptographicOperations.ZeroMemory(body);
            }
        }
    }

    /// <summary>Returns a line without a trailing CR, spaces or tabs.</summary>
    private static ReadOnlySpan<char> Line(ReadOnlySpan<char> text, Range range) => text[range].TrimEnd(" \t\r");

    /// <summary>
    /// Checks an <c>openssh-key-v1</c> container: the magic, then cipher name, KDF name and KDF options as SSH strings, the key
    /// count (at least one), each public key, and the private section, every length within the blob. An authenticated cipher's
    /// tag may follow the private section.
    /// </summary>
    private static bool IsOpenSshContainer(ReadOnlySpan<byte> blob)
    {
        if (!blob.StartsWith(OpenSshMagic))
        {
            return false;
        }

        var rest = blob[OpenSshMagic.Length..];
        if (!SkipString(ref rest) || !SkipString(ref rest) || !SkipString(ref rest) || rest.Length < 4)
        {
            return false;
        }

        var count = BinaryPrimitives.ReadUInt32BigEndian(rest);
        rest = rest[4..];
        if (count == 0 || count > (uint)rest.Length / 4)
        {
            return false;
        }

        for (var i = 0u; i < count; i++)
        {
            if (!SkipString(ref rest))
            {
                return false;
            }
        }

        return SkipString(ref rest);
    }

    private static bool SkipString(ref ReadOnlySpan<byte> rest)
    {
        if (rest.Length < 4)
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(rest);
        if (length > (uint)(rest.Length - 4))
        {
            return false;
        }

        rest = rest[(4 + (int)length)..];
        return true;
    }

    /// <summary>A PKCS#8 <c>PrivateKeyInfo</c> (version, algorithm, key, ...) or <c>EncryptedPrivateKeyInfo</c> (algorithm, data).</summary>
    private static bool IsPkcs8(ReadOnlySpan<byte> der, bool encrypted)
    {
        var children = new List<byte>();
        if (!DerStructure.TryReadChildren(der, DerStructure.Sequence, allowIndefinite: false, children))
        {
            return false;
        }

        return encrypted
            ? children is [DerStructure.Sequence, DerStructure.OctetString]
            : children is [DerStructure.Integer, DerStructure.Sequence, DerStructure.OctetString, ..];
    }

    /// <summary>A PKCS#1 RSA or a DSA private key: a sequence of at least <paramref name="minimum"/> integers and nothing else.</summary>
    private static bool IsIntegerSequence(ReadOnlySpan<byte> der, int minimum)
    {
        var children = new List<byte>();
        return DerStructure.TryReadChildren(der, DerStructure.Sequence, allowIndefinite: false, children)
            && children.Count >= minimum && children.TrueForAll(static c => c == DerStructure.Integer);
    }

    /// <summary>An RFC 5915 EC private key: version, private key, then optional tagged fields.</summary>
    private static bool IsEcPrivateKey(ReadOnlySpan<byte> der)
    {
        var children = new List<byte>();
        return DerStructure.TryReadChildren(der, DerStructure.Sequence, allowIndefinite: false, children)
            && children is [DerStructure.Integer, DerStructure.OctetString, ..];
    }

    /// <summary>A PKCS#12 <c>PFX</c>: version, authenticated safe (a content info), optional MAC data. BER is allowed.</summary>
    private static bool IsPfx(ReadOnlySpan<byte> data)
    {
        var children = new List<byte>();
        return DerStructure.TryReadChildren(data, DerStructure.Sequence, allowIndefinite: true, children)
            && children is [DerStructure.Integer, DerStructure.Sequence] or [DerStructure.Integer, DerStructure.Sequence, DerStructure.Sequence];
    }

    private static bool IsCertificate(ReadOnlySpan<byte> der)
    {
        if (!DerStructure.IsSingleElement(der, allowIndefinite: false))
        {
            return false;
        }

        try
        {
            return X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(der.ToArray())) is not null;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or InvalidCastException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private static bool IsChain(ReadOnlySpan<byte> der)
    {
        var elements = new List<Range>();
        if (!DerStructure.TrySplit(der, allowIndefinite: false, elements))
        {
            return false;
        }

        foreach (var element in elements)
        {
            if (!IsCertificate(der[element]))
            {
                return false;
            }
        }

        return true;
    }
}
