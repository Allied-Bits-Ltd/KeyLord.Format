// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Vaults;
using Xunit;

public class KeyMaterialFormatTests
{
    [Fact]
    public void Save_PasswordPastedIntoPublicKey_RefusedUndecodableKeyValue_NothingWritten()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), RecordFixtures.SshRecord(TestKeyMaterial.SshKey(1)));
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var stored = (RecordBody)vault.Find(recordId)!.Body;
        var pasted = new GroupValue(
        [
            new GroupPart("private_key", new TextValue(TestKeyMaterial.OpenSshPrivate(1))),
            new GroupPart("public_key", new TextValue("correct horse battery staple")),
        ]);

        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Fields = [new RecordField("ssh_key", pasted)] });
        using var destination = new MemoryStream();
        var ex = Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination));

        Assert.Equal(EditRefusal.UndecodableKeyValue, ex.Reason);
        Assert.Equal(recordId, ex.ObjectId);
        Assert.Equal(0, destination.Length);
        Assert.Equal(1, vault.Manifest.Revision);
    }

    [Fact]
    public void Save_AddRecordWithUndecodablePrivateKey_Refused()
    {
        using var tv = TestVaults.Build();
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var group = new GroupValue(
        [
            new GroupPart("private_key", new TextValue("hunter2")),
            new GroupPart("public_key", new TextValue(TestKeyMaterial.Ed25519Line(1))),
        ]);

        var changes = vault.BeginChanges();
        var id = changes.AddRecord(RecordFixtures.SshRecord(group), null);
        using var destination = new MemoryStream();
        var ex = Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination));

        Assert.Equal(EditRefusal.UndecodableKeyValue, ex.Reason);
        Assert.Equal(id, ex.ObjectId);
        Assert.Equal(0, destination.Length);
    }

    [Theory]
    [InlineData("openssh_plain")]
    [InlineData("openssh_encrypted")]
    [InlineData("pem_pkcs1")]
    [InlineData("pem_pkcs8_encrypted")]
    public void IsDecodable_PrivateKeyForms_AcceptedWithoutDecrypting(string form)
    {
        var text = form switch
        {
            "openssh_plain" => TestKeyMaterial.OpenSshPrivate(1),
            "openssh_encrypted" => TestKeyMaterial.OpenSshEncryptedSynthetic(),
            "pem_pkcs1" => TestKeyMaterial.PemPkcs1(),
            _ => TestKeyMaterial.PemPkcs8Encrypted(),
        };

        Assert.True(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "private_key", new TextValue(text)));
        Assert.True(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "private_key", new TextValue(text.Replace("\n", "\r\n", StringComparison.Ordinal))));
    }

    [Theory]
    [InlineData("hunter2")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")]
    [InlineData("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END RSA PRIVATE KEY-----\n")]
    [InlineData("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")]
    public void IsDecodable_PrivateKeyNotAKey_Rejected(string text)
    {
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "private_key", new TextValue(text)));
    }

    [Fact]
    public void IsDecodable_PrivateKeyWithTextAroundArmor_Rejected()
    {
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "private_key", new TextValue("my key:\n" + TestKeyMaterial.OpenSshPrivate(1))));
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "private_key", new TextValue(TestKeyMaterial.PemPkcs1() + "trailer")));
    }

    [Fact]
    public void IsDecodable_PublicKey_LineDecodes()
    {
        Assert.True(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "public_key", new TextValue(TestKeyMaterial.Ed25519Line(1))));
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "public_key", new TextValue("hunter2")));
    }

    [Theory]
    [InlineData("certificate", "der", true)]
    [InlineData("certificate", "der_plus_byte", false)]
    [InlineData("chain", "two_der", true)]
    [InlineData("chain", "two_der_plus_garbage", false)]
    [InlineData("private_key", "pkcs8_der", true)]
    [InlineData("private_key", "text_bytes", false)]
    public void IsDecodable_X509Parts(string partId, string sample, bool expected)
    {
        var bytes = sample switch
        {
            "der" => TestKeyMaterial.CertificateDer(),
            "der_plus_byte" => [.. TestKeyMaterial.CertificateDer(), 0x00],
            "two_der" => [.. TestKeyMaterial.CertificateDer(), .. TestKeyMaterial.SecondCertificateDer()],
            "two_der_plus_garbage" => [.. TestKeyMaterial.CertificateDer(), .. TestKeyMaterial.SecondCertificateDer(), 0x30, 0x03, 0x01],
            "pkcs8_der" => TestKeyMaterial.Pkcs8Der(),
            _ => "correct horse battery staple"u8.ToArray(),
        };

        Assert.Equal(expected, KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, partId, new BinaryValue(bytes)));
    }

    [Theory]
    [InlineData("pfx", true)]
    [InlineData("random_bytes", false)]
    public void IsDecodable_Pkcs12File(string sample, bool expected)
    {
        var bytes = sample == "pfx" ? TestKeyMaterial.Pfx() : TestKeyMaterial.Bytes(300, 4);

        Assert.Equal(expected, KeyMaterialFormat.IsDecodable(FieldFormat.Pkcs12, "file", new BinaryValue(bytes)));
    }

    [Fact]
    public void IsDecodable_WrongStorageKind_False_NotKeyBearing_Throws()
    {
        Assert.False(KeyMaterialFormat.IsDecodable(FieldFormat.X509Certificate, "certificate", new TextValue("MAA=")));
        Assert.Throws<ArgumentException>(() => KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, "passphrase", new TextValue("x")));
    }

    [Fact]
    public void Save_UnchangedUndecodablePartFromOtherWriter_Accepted()
    {
        using var tv = TestVaults.Build();
        var planted = new GroupValue(
        [
            new GroupPart("comment", new TextValue("old")),
            new GroupPart("private_key", new TextValue("not a key at all")),
            new GroupPart("public_key", new TextValue("neither is this")),
        ]);
        var recordId = tv.Add(tv.Info(ObjectKind.Record), RecordFixtures.SshRecord(planted));
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var stored = (RecordBody)vault.Find(recordId)!.Body;
        var edited = new GroupValue([new GroupPart("comment", new TextValue("new")), planted.Parts[1], planted.Parts[2]]);

        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Title = "renamed", Fields = [new RecordField("ssh_key", edited)] });
        using var destination = new MemoryStream();
        vault.Save(changes, TestVaults.Writer(), destination);
        using var reopened = RecordFixtures.Open(destination.ToArray());

        var body = (RecordBody)reopened.Find(recordId)!.Body;
        Assert.Equal("renamed", body.Title);
        Assert.Empty(body.KeyChanges);
        Assert.Empty(body.History);
    }
}
