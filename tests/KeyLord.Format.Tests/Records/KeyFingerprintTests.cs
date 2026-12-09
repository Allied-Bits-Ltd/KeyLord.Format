// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Catalog;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class KeyFingerprintTests
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    [Fact]
    public void SshPublicKey_OverDecodedBlob_CommentIgnored()
    {
        var first = KeyFingerprint.Compute(FieldFormat.SshKey, "public_key", new TextValue(TestKeyMaterial.Ed25519Line(1, "alice@host")));
        var second = KeyFingerprint.Compute(FieldFormat.SshKey, "public_key", new TextValue(TestKeyMaterial.Ed25519Line(1, "bob@other")));

        Assert.Equal(SHA256.HashData(TestKeyMaterial.Ed25519Blob(1)), first);
        Assert.Equal(first, second);
        Assert.NotEqual(first, KeyFingerprint.Compute(FieldFormat.SshKey, "public_key", new TextValue(TestKeyMaterial.Ed25519Line(2, "alice@host"))));
    }

    [Theory]
    [InlineData("not a key")]
    [InlineData("ssh-ed25519 !!!notbase64")]
    [InlineData("ssh-rsa <ed25519 blob>")]
    [InlineData("")]
    [InlineData("inner_lf")]
    [InlineData("nbsp_separator")]
    [InlineData("space_inside_base64")]
    [InlineData("length_not_multiple_of_4")]
    [InlineData("equals_inside")]
    [InlineData("padding_missing")]
    [InlineData("nonzero_unused_bits")]
    [InlineData("first_string_length_past_blob")]
    [InlineData("authorized_keys_options")]
    public void SshPublicKey_Undecodable_OverStoredUtf8(string line)
    {
        var text = UndecodableLine(line);

        Assert.False(KeyFingerprint.TryDecodeSshPublicKey(text, out _));
        Assert.Equal(
            SHA256.HashData(Encoding.UTF8.GetBytes(text)),
            KeyFingerprint.Compute(FieldFormat.SshKey, "public_key", new TextValue(text)));
    }

    [Fact]
    public void SshPublicKey_SurroundingCrLfAndTabs_Stripped_Decodes()
    {
        var text = "\r\n\t  " + TestKeyMaterial.Ed25519Line(1) + " \t\r\n";

        Assert.True(KeyFingerprint.TryDecodeSshPublicKey(text, out var blob));
        Assert.Equal(TestKeyMaterial.Ed25519Blob(1), blob);
        Assert.Equal(SHA256.HashData(TestKeyMaterial.Ed25519Blob(1)), KeyFingerprint.Compute(FieldFormat.SshKey, "public_key", new TextValue(text)));
    }

    [Fact]
    public void SshPublicKey_GarbageAfterFirstString_StillDecodes_FingerprintOverWholeBlob()
    {
        var builder = new List<byte>();
        TestKeyMaterial.AppendString(builder, Encoding.ASCII.GetBytes("ssh-ed25519"));
        builder.AddRange(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3 });
        var blob = builder.ToArray();
        var text = "ssh-ed25519 " + Convert.ToBase64String(blob) + " comment with  several\twords";

        Assert.True(KeyFingerprint.TryDecodeSshPublicKey(text, out var decoded));
        Assert.Equal(blob, decoded);
        Assert.Equal(SHA256.HashData(blob), KeyFingerprint.Compute(FieldFormat.SshKey, "public_key", new TextValue(text)));
    }

    [Theory]
    [InlineData("Zg==")]
    [InlineData("Zm8=")]
    [InlineData("Zm9v")]
    public void StrictBase64_Valid(string text)
    {
        Assert.True(StrictBase64.TryDecode(text, out var bytes));
        Assert.Equal(Convert.FromBase64String(text), bytes);
    }

    [Theory]
    [InlineData("Zh==")]
    [InlineData("Zg=")]
    [InlineData("Z g==")]
    [InlineData("Zg==Zg==")]
    [InlineData("Zg\n==")]
    public void StrictBase64_Invalid(string text)
    {
        Assert.False(StrictBase64.TryDecode(text, out _));
    }

    [Theory]
    [InlineData("x509_certificate", "certificate")]
    [InlineData("x509_certificate", "chain")]
    [InlineData("x509_certificate", "private_key")]
    [InlineData("pkcs12", "file")]
    [InlineData("ssh_key", "private_key")]
    public void OtherKeyBearingParts_OverStoredBytes(string format, string partId)
    {
        Assert.True(FieldFormats.TryParse(format, out var parsed));
        FieldValue value;
        byte[] stored;
        if (parsed == FieldFormat.SshKey)
        {
            var text = TestKeyMaterial.OpenSshPrivate(3);
            value = new TextValue(text);
            stored = Encoding.UTF8.GetBytes(text);
        }
        else
        {
            stored = partId == "certificate" ? TestKeyMaterial.CertificateDer() : TestKeyMaterial.Bytes(40, 2);
            value = new BinaryValue(stored);
        }

        Assert.Equal(SHA256.HashData(stored), KeyFingerprint.Compute(parsed, partId, value));
    }

    [Theory]
    [InlineData("ssh_key", "passphrase")]
    [InlineData("x509_certificate", "key_password")]
    [InlineData("pkcs12", "password")]
    [InlineData("ssh_key", "comment")]
    public void NotKeyBearing_Throws(string format, string partId)
    {
        Assert.True(FieldFormats.TryParse(format, out var parsed));

        Assert.Throws<ArgumentException>(() => KeyFingerprint.Compute(parsed, partId, new TextValue("secret")));
    }

    private static string UndecodableLine(string name)
    {
        var blob = TestKeyMaterial.Ed25519Blob(1);
        var encoded = Convert.ToBase64String(blob);
        var longer = blob.Append((byte)0x42).ToArray();
        var longerEncoded = Convert.ToBase64String(longer);
        Assert.Equal(51, blob.Length);
        Assert.EndsWith("==", longerEncoded, StringComparison.Ordinal);
        switch (name)
        {
            case "ssh-rsa <ed25519 blob>":
                return "ssh-rsa " + encoded;
            case "inner_lf":
                return "ssh-ed25519 " + encoded + "\ncomment";
            case "nbsp_separator":
                return "ssh-ed25519\u00A0" + encoded;
            case "space_inside_base64":
                return "ssh-ed25519 " + encoded[..8] + " " + encoded[8..];
            case "length_not_multiple_of_4":
                return "ssh-ed25519 " + encoded[..^1];
            case "equals_inside":
                return "ssh-ed25519 " + encoded[..10] + "=" + encoded[11..];
            case "padding_missing":
                return "ssh-ed25519 " + longerEncoded.TrimEnd('=');
            case "nonzero_unused_bits":
            {
                var index = longerEncoded.Length - 3;
                var value = Alphabet.IndexOf(longerEncoded[index], StringComparison.Ordinal);
                Assert.Equal(0, value & 0x0F);
                return "ssh-ed25519 " + longerEncoded[..index] + Alphabet[value | 1] + "==";
            }

            case "first_string_length_past_blob":
            {
                var broken = (byte[])blob.Clone();
                BinaryPrimitives.WriteUInt32BigEndian(broken, (uint)broken.Length);
                return "ssh-ed25519 " + Convert.ToBase64String(broken);
            }

            case "authorized_keys_options":
                return "no-pty,no-agent-forwarding " + TestKeyMaterial.Ed25519Line(1);
            default:
                return name;
        }
    }
}
