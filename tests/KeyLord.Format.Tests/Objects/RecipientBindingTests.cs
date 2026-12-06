// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Security.Cryptography;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.KeyBlocks;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Text;
using Xunit;

public class RecipientBindingTests
{
    private static readonly byte[] Digest = TestBytes.Seq(0, 32);
    private static readonly byte[] Cert = TestBytes.Seq(10, 40);
    private static readonly byte[] Spki = TestBytes.Seq(60, 40);

    private static Id16 Slot(int n) => KeyBlockFixture.SlotId(n);

    private static byte[] PassphraseSlotBytes(int n) => KeyBlockFixture.PassphraseSlotBytes(Slot(n));

    private static byte[] X509Slot(int n, byte[] cert) => KeyBlockFixture.SlotBytes(
        KeyBlockFixture.CommonSlot(Slot(n), 2),
        KeyBlockFixture.Bytes(0x0020, SHA256.HashData(cert)),
        KeyBlockFixture.Int(0x0021, 1),
        KeyBlockFixture.Bytes(0x0022, 8, 0x55));

    private static byte[] DeviceSlot(int n, byte[] spki) => KeyBlockFixture.SlotBytes(
        KeyBlockFixture.CommonSlot(Slot(n), 3),
        KeyBlockFixture.Bytes(0x0030, SHA256.HashData(spki)),
        KeyBlockFixture.Int(0x0021, 1),
        KeyBlockFixture.Bytes(0x0022, 8, 0x55));

    private static byte[] PgpSlot(int n) => KeyBlockFixture.SlotBytes(
        KeyBlockFixture.CommonSlot(Slot(n), 4),
        KeyBlockFixture.Bytes(0x0040, 20, 0x66),
        KeyBlockFixture.Bytes(0x0041, 12, 0x77));

    private static byte[] UnknownSlot(int n, long type) => KeyBlockFixture.SlotBytes(KeyBlockFixture.CommonSlot(Slot(n), type));

    private static byte[] MalformedX509Slot(int n) => KeyBlockFixture.SlotBytes(KeyBlockFixture.CommonSlot(Slot(n), 2));

    private static KeyBlockCore CoreOf(params byte[][] slots)
    {
        var bytes = KeyBlockFixture.Concat(KeyBlockFixture.Core(1, slots), KeyBlockFixture.Lineage(KeyBlockFixture.Link(1)));
        return KeyBlockFixture.Parse(bytes).Core;
    }

    private static EpochRecipientsBody Body(params RecipientEntry[] entries) => new(Digest, entries);

    private static void AssertTampered(Action act)
    {
        var ex = Assert.Throws<VaultFormatException>(act);
        Assert.Equal(FormatError.Tampered, ex.Category);
    }

    [Fact]
    public void Binding_PassphraseSlot_IdentityVerified()
    {
        var info = Assert.Single(RecipientBinding.Verify(CoreOf(PassphraseSlotBytes(1)), Body(new RecipientEntry(Slot(1), "Main"))));
        Assert.Equal(Slot(1), info.SlotId);
        Assert.Equal(1L, info.SlotType);
        Assert.True(info.IdentityVerified);
    }

    [Fact]
    public void Binding_MissingRecipient_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1), X509Slot(2, Cert));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)))));
    }

    [Fact]
    public void Binding_ExtraRecipient_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2)))));
    }

    [Fact]
    public void Binding_DuplicateRecipient_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1), PassphraseSlotBytes(2));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(1)))));
    }

    [Fact]
    public void Binding_PassphraseSlotWithCertificate_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1), Certificate: Cert))));
    }

    [Fact]
    public void Binding_CertHashMismatch_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1), X509Slot(2, Cert));
        var other = TestBytes.Seq(99, 40);
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), Certificate: other))));
    }

    [Fact]
    public void Binding_CertHashMatch_Verified()
    {
        var core = CoreOf(PassphraseSlotBytes(1), X509Slot(2, Cert));
        var infos = RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(2), Certificate: Cert), new RecipientEntry(Slot(1))));
        Assert.Equal([Slot(1), Slot(2)], infos.Select(static i => i.SlotId).ToArray());
        Assert.All(infos, static i => Assert.True(i.IdentityVerified));
    }

    [Fact]
    public void Binding_SpkiHashMatch_Verified()
    {
        var core = CoreOf(PassphraseSlotBytes(1), DeviceSlot(2, Spki));
        var infos = RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), PublicKey: Spki)));
        Assert.Equal(3L, infos[1].SlotType);
        Assert.True(infos[1].IdentityVerified);
    }

    [Fact]
    public void Binding_SpkiHashMismatch_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1), DeviceSlot(2, Spki));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), PublicKey: Cert))));
    }

    [Fact]
    public void Binding_WrongImpliedTypeForX509_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1), X509Slot(2, Cert));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), PublicKey: Cert))));
    }

    [Fact]
    public void Binding_Type4_CountAndTypeOnly_IdentityNotVerified()
    {
        var core = CoreOf(PassphraseSlotBytes(1), PgpSlot(2));
        var infos = RecipientBinding.Verify(
            core,
            Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), PgpPublicKey: TestBytes.Seq(1, 30))));
        Assert.Equal(4L, infos[1].SlotType);
        Assert.False(infos[1].IdentityVerified);

        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), Certificate: Cert))));
    }

    [Theory]
    [InlineData("None")]
    [InlineData("Certificate")]
    [InlineData("PublicKey")]
    [InlineData("PgpPublicKey")]
    public void Binding_UnknownSlotType7_AnyImpliedType_NotTampered_IdentityNotVerified(string present)
    {
        var bytes = new byte[] { 1, 2, 3 };
        var entry = present switch
        {
            "Certificate" => new RecipientEntry(Slot(2), Certificate: bytes),
            "PublicKey" => new RecipientEntry(Slot(2), PublicKey: bytes),
            "PgpPublicKey" => new RecipientEntry(Slot(2), PgpPublicKey: bytes),
            _ => new RecipientEntry(Slot(2)),
        };
        var core = CoreOf(PassphraseSlotBytes(1), UnknownSlot(2, 7));
        var infos = RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), entry));
        Assert.Equal(7L, infos[1].SlotType);
        Assert.False(infos[1].IdentityVerified);
    }

    [Fact]
    public void Binding_UnknownSlotType7_MissingEntry_Tampered()
    {
        var core = CoreOf(PassphraseSlotBytes(1), UnknownSlot(2, 7));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)))));
    }

    [Fact]
    public void Binding_MalformedType2Slot_HashSkipped_IdentityNotVerified()
    {
        var core = CoreOf(PassphraseSlotBytes(1), MalformedX509Slot(2));
        var infos = RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2), Certificate: Cert)));
        Assert.Equal(2L, infos[1].SlotType);
        Assert.False(infos[1].IdentityVerified);
    }

    [Fact]
    public void Binding_MalformedType2Slot_ImpliedTypeStillChecked()
    {
        var core = CoreOf(PassphraseSlotBytes(1), MalformedX509Slot(2));
        AssertTampered(() => RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1)), new RecipientEntry(Slot(2)))));
    }

    [Fact]
    public void Binding_LabelIsStripped()
    {
        var core = CoreOf(PassphraseSlotBytes(1));
        var info = Assert.Single(RecipientBinding.Verify(core, Body(new RecipientEntry(Slot(1), "Ann\u202Ee"))));
        Assert.Equal(DisplayText.StripUnsafe("Ann\u202Ee"), info.DisplayLabel);
        Assert.DoesNotContain('\u202E', info.DisplayLabel!);
    }

    [Fact]
    public void Binding_NoLabel_DisplayLabelIsNull()
    {
        var info = Assert.Single(RecipientBinding.Verify(CoreOf(PassphraseSlotBytes(1)), Body(new RecipientEntry(Slot(1)))));
        Assert.Null(info.DisplayLabel);
    }
}
