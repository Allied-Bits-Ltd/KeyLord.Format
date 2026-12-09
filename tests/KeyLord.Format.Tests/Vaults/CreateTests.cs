// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Buffers.Binary;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class CreateTests
{
    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    [Fact]
    public void CreateNew_Header()
    {
        var file = Create(out var vault);
        using (vault)
        {
            Assert.Equal("KLRD"u8.ToArray(), file[..4]);
            Assert.Equal(4, file[4]);
            Assert.Equal(0, file[5]);
            Assert.Equal(32, BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(6)));
            Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(8)));
            Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(10)));
            var vaultId = Id16.FromBytes(file.AsSpan(12, 16));
            Assert.True(vaultId.IsUuidV4);
            Assert.Equal(vault.Header.VaultId, vaultId);

            var keyBlockLength = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(28));
            Assert.Equal((uint)vault.KeyBlock.Encoded.Length, keyBlockLength);
            Assert.Equal(vault.KeyBlock.Encoded.ToArray(), file.AsSpan(32, (int)keyBlockLength).ToArray());
            Assert.Equal(vault.Header, VaultHeader.Parse(file.AsSpan(0, 32)));
        }
    }

    [Fact]
    public void CreateNew_GenesisLink_Epoch1_PrevZero_SelfSigned_LineageValid()
    {
        var file = Create(out var vault);
        using (vault)
        {
            var parsed = Read(file, vault);
            Assert.Equal(1u, parsed.KeyBlock.Core.Epoch);
            Assert.Equal(Now, parsed.KeyBlock.Core.Created);
            Assert.False(parsed.KeyBlock.Core.ReId);
            var link = Assert.Single(parsed.KeyBlock.Lineage);
            Assert.Equal(1u, link.Epoch);
            Assert.Equal(new byte[32], link.PrevCoreDigest);
            Assert.Equal(parsed.KeyBlock.CoreDigest, link.CoreDigest);
            Assert.Equal(parsed.KeyBlock.Core.EpochVerifyKey.ToArray(), link.EpochVerifyKey);
            Assert.Equal(vault.Keys.EpochKey.PublicKey, link.EpochVerifyKey);
            var message = LinkMessage.Build(parsed.Header.VaultId, 1, link.CoreDigest, link.EpochVerifyKey, link.PrevCoreDigest, false, ReadOnlySpan<byte>.Empty);
            Assert.True(EpochKeyPair.Verify(link.EpochVerifyKey, message, link.LinkSignature));
            LineageValidator.Validate(parsed.Header.VaultId, parsed.KeyBlock);
        }
    }

    [Fact]
    public void CreateNew_TwoSlots_SortedBySlotId_EachUnwrapsVdk()
    {
        var file = Create(out var vault, slots: [TestVaults.Slot("first passphrase"), TestVaults.Slot("second passphrase")]);
        using (vault)
        {
            var parsed = Read(file, vault);
            var slots = parsed.KeyBlock.Core.Slots;
            Assert.Equal(2, slots.Count);
            Assert.True(slots[0].SlotId.CompareTo(slots[1].SlotId) < 0);
            Assert.All(slots, static s => Assert.True(s.SlotId.IsUuidV4));

            var unwrapped = 0;
            foreach (var passphrase in new[] { "first passphrase", "second passphrase" })
            {
                foreach (var slot in slots.Cast<PassphraseSlot>())
                {
                    Assert.Equal(TestVaults.Kdf, slot.Kdf);
                    Assert.Equal(PassphraseSlot.MaxSaltLength, slot.KdfSalt.Length);
                    using var vdk = slot.TryUnwrapVdk(passphrase, parsed.Header.VaultId, 1, parsed.KeyBlock.Core.EpochVerifyKey.Span);
                    if (vdk is not null)
                    {
                        Assert.Equal(vault.Keys.Vdk.Span.ToArray(), vdk.Span.ToArray());
                        unwrapped++;
                    }
                }
            }

            Assert.Equal(2, unwrapped);
        }
    }

    [Fact]
    public void CreateNew_Objects_AreKind8AndOwnDeviceState_WithDerivedIds()
    {
        var file = Create(out var vault);
        using (vault)
        {
            var parsed = Read(file, vault);
            var recipientsId = DerivedIds.EpochRecipients(vault.Keys);
            var stateId = DerivedIds.DeviceState(vault.Keys, TestVaults.DeviceId);
            Assert.Equal(new[] { recipientsId, stateId }.Order().ToArray(), parsed.Objects.Select(static o => o.Sealed.ObjectId).ToArray());

            foreach (var (sealedObject, plaintext) in parsed.Objects)
            {
                Assert.Equal(parsed.KeyBlock.KeyBlockId, sealedObject.KeyBlockId);
                Assert.Equal(1u, sealedObject.Epoch);
                Assert.Equal(1L, plaintext.Info.Lamport);
                Assert.Equal(TestVaults.DeviceId, plaintext.Info.DeviceId);
                Assert.Equal(Now, plaintext.Info.ChangedAt);
                Assert.Equal(TestVaults.WriterVersion, plaintext.Info.WriterVersion);
                Assert.Empty(plaintext.Info.Ancestors);
                Assert.Null(plaintext.Info.Parent);
                var expectedKind = sealedObject.ObjectId == recipientsId ? ObjectKind.EpochRecipients : ObjectKind.DeviceState;
                Assert.Equal(expectedKind, plaintext.Info.Kind);
            }

            Assert.Equal(parsed.Objects.Select(static o => o.Sealed.ObjectId), vault.Objects.Select(static o => o.ObjectId));
            Assert.All(vault.Objects, static o => Assert.False(o.IsEditable));
            Assert.Empty(vault.Quarantined);
            var kind8 = vault.Find(recipientsId);
            Assert.NotNull(kind8);
            Assert.Equal(ObjectKind.EpochRecipients, kind8.Kind);
            Assert.IsType<EpochRecipientsBody>(kind8.Body);
            Assert.Equal(parsed.Objects.Single(o => o.Sealed.ObjectId == recipientsId).Sealed.Bytes.ToArray(), kind8.Sealed.Bytes.ToArray());
            Assert.Null(vault.Find(Id16.Nil));
        }
    }

    [Fact]
    public void CreateNew_ManifestKeyBlockDigestMatches_Revision1()
    {
        var file = Create(out var vault, vaultName: "Family vault");
        using (vault)
        {
            var parsed = Read(file, vault);
            var keyBlockLength = (int)parsed.Header.KeyBlockLength;
            Assert.Equal(SHA256.HashData(file.AsSpan(0, 32 + keyBlockLength)), parsed.Manifest.KeyBlockDigest.ToArray());
            Assert.Equal(1L, parsed.Manifest.Info.Revision);
            Assert.Equal(Now, parsed.Manifest.Info.SavedAt);
            Assert.Equal(TestVaults.WriterName, parsed.Manifest.Info.Writer);
            Assert.Equal(TestVaults.DeviceId, parsed.Manifest.Info.WriterDeviceId);
            Assert.Equal("Family vault", parsed.Manifest.Info.VaultName);
            Assert.True(parsed.ManifestSealed.IsManifest);
            Assert.Equal(parsed.KeyBlock.KeyBlockId, parsed.ManifestSealed.KeyBlockId);

            Assert.Equal(parsed.Objects.Count, parsed.Manifest.Objects.Count);
            for (var i = 0; i < parsed.Objects.Count; i++)
            {
                var entry = parsed.Manifest.Objects[i];
                var sealedObject = parsed.Objects[i].Sealed;
                Assert.Equal(sealedObject.ObjectId, entry.ObjectId);
                Assert.Equal(sealedObject.ChangeId, entry.ChangeId);
                Assert.Equal(SHA256.HashData(sealedObject.Bytes.Span), entry.SealedDigest.ToArray());
            }

            Assert.Equal(parsed.Manifest.Info, vault.Manifest);
            Assert.Equal(parsed.Manifest.Objects.Select(static e => e.ObjectId), vault.FullManifest.Objects.Select(static e => e.ObjectId));
        }
    }

    [Fact]
    public void CreateNew_DeviceState_Counter1_HeadsDigestOverKind8_ObjectCount1()
    {
        var file = Create(out var vault);
        using (vault)
        {
            var parsed = Read(file, vault);
            var recipientsId = DerivedIds.EpochRecipients(vault.Keys);
            var stateId = DerivedIds.DeviceState(vault.Keys, TestVaults.DeviceId);
            var kind8 = parsed.Objects.Single(o => o.Sealed.ObjectId == recipientsId).Sealed;
            var state = Assert.IsType<DeviceStateBody>(
                BodyCodec.Decode(ObjectKind.DeviceState, parsed.Objects.Single(o => o.Sealed.ObjectId == stateId).Plaintext.Body));

            Assert.Equal(1L, state.Counter);
            Assert.Equal(1L, state.Epoch);
            Assert.Equal(HeadsDigest.Compute([(recipientsId, kind8.ChangeId, ObjectKind.EpochRecipients)]), state.HeadsDigest.ToArray());
            Assert.Equal(1L, state.ObjectCount);
            Assert.Equal(Now, state.SavedAt);
            Assert.Empty(state.Merged);
            var pair = Assert.Single(state.Introduced);
            Assert.Equal(recipientsId, pair.Object);
            Assert.Equal(kind8.ChangeId, pair.Change);
            Assert.False(state.IntroducedTruncated);
            Assert.Equal(TestVaults.DeviceLabel, state.DeviceLabel);
        }
    }

    [Fact]
    public void CreateNew_TwoVaults_DifferentVaultIdsAndKeyBlocks()
    {
        var first = Create(out var vault1, seed: "first vault");
        var second = Create(out var vault2, seed: "second vault");
        using (vault1)
        using (vault2)
        {
            Assert.NotEqual(vault1.Header.VaultId, vault2.Header.VaultId);
            Assert.NotEqual(vault1.Keys.Vdk.Span.ToArray(), vault2.Keys.Vdk.Span.ToArray());
            Assert.NotEqual(vault1.KeyBlock.Encoded.ToArray(), vault2.KeyBlock.Encoded.ToArray());
            Assert.NotEqual(vault1.KeyBlock.KeyBlockId, vault2.KeyBlock.KeyBlockId);
            Assert.NotEqual(first, second);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(33)]
    public void CreateNew_SlotCountOutOfRange_Throws(int n)
    {
        var slots = Enumerable.Range(0, n).Select(i => TestVaults.Slot("passphrase number " + i)).ToArray();
        using var destination = new MemoryStream();

        Assert.ThrowsAny<ArgumentException>(() => VaultFile.CreateNew(
            new NewVaultSpec(slots), TestVaults.Writer(), destination, TestVaults.Context(), WriterCheckBypass.KdfMinimum));
        Assert.Equal(0, destination.Length);
    }

    [Fact]
    public void CreateNew_KdfBelowWriterMinimum_Throws()
    {
        var slot = new PassphraseSlotSpec("a long passphrase".ToCharArray(), Kdf: new KdfParameters(65_535, 3, 1));
        using var destination = new MemoryStream();

        Assert.Throws<ArgumentOutOfRangeException>(() => VaultFile.CreateNew(new NewVaultSpec([slot]), TestVaults.Writer(), destination));
        Assert.Equal(0, destination.Length);
    }

    [Fact]
    public void CreateNew_HintTooSimilar_Throws()
    {
        var slot = TestVaults.Slot("Sunflower2026", hint: "sunflower2026");
        using var destination = new MemoryStream();

        Assert.Throws<ArgumentException>(() => VaultFile.CreateNew(
            new NewVaultSpec([slot]), TestVaults.Writer(), destination, TestVaults.Context(), WriterCheckBypass.KdfMinimum));
        Assert.Equal(0, destination.Length);
    }

    [Fact]
    public void PassphraseSlotSpec_NullKdf_ResolvesToWriterDefault()
    {
        var spec = new PassphraseSlotSpec("a long passphrase".ToCharArray());
        Assert.Null(spec.Kdf);
        Assert.Equal(new KdfParameters(262_144, 3, 1), spec.ResolvedKdf);
        Assert.Same(KdfParameters.Default, spec.ResolvedKdf);
        Assert.Equal(TestVaults.Kdf, (spec with { Kdf = TestVaults.Kdf }).ResolvedKdf);

        var requested = new List<KdfParameters>();
        SecretBuffer FakeKdf(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
        {
            requested.Add(p);
            return SecretBuffer.CopyOf(SHA256.HashData(salt));
        }

        using var destination = new MemoryStream();
        using var vault = VaultFile.CreateNew(new NewVaultSpec([spec]), TestVaults.Writer(), destination, TestVaults.Context(), WriterCheckBypass.None, FakeKdf);

        Assert.Equal([KdfParameters.Default], requested);
        var slot = Assert.IsType<PassphraseSlot>(Assert.Single(vault.KeyBlock.Core.Slots));
        Assert.Equal(new KdfParameters(262_144, 3, 1), slot.Kdf);
        var parsed = Read(destination.ToArray(), vault);
        Assert.Equal(new KdfParameters(262_144, 3, 1), Assert.IsType<PassphraseSlot>(Assert.Single(parsed.KeyBlock.Core.Slots)).Kdf);
    }

    [Fact]
    public void CreateNew_Kind8HasPassphraseEntryPerSlot_WithLabel_BindingVerifies()
    {
        var file = Create(
            out var vault,
            slots: [TestVaults.Slot("first passphrase", label: "Alice"), TestVaults.Slot("second passphrase", hint: "the usual one")]);
        using (vault)
        {
            var parsed = Read(file, vault);
            var recipientsId = DerivedIds.EpochRecipients(vault.Keys);
            var body = Assert.IsType<EpochRecipientsBody>(
                BodyCodec.Decode(ObjectKind.EpochRecipients, parsed.Objects.Single(o => o.Sealed.ObjectId == recipientsId).Plaintext.Body));

            Assert.Equal(parsed.KeyBlock.CoreDigest, body.CoreDigest.ToArray());
            Assert.Equal(parsed.KeyBlock.Core.Slots.Select(static s => s.SlotId), body.Recipients.Select(static r => r.SlotId));
            Assert.All(body.Recipients, static r => Assert.Equal(SlotTypes.Passphrase, r.ImpliedSlotType));
            Assert.Equal(["Alice"], body.Recipients.Select(static r => r.Label).OfType<string>().ToArray());

            var infos = RecipientBinding.Verify(parsed.KeyBlock.Core, body);
            Assert.Equal(2, infos.Count);
            Assert.All(infos, static i => Assert.True(i.IdentityVerified));
            Assert.Contains(infos, static i => i.DisplayLabel == "Alice");

            var hinted = parsed.KeyBlock.Core.Slots.Cast<PassphraseSlot>().Single(static s => s.Hint is not null);
            Assert.Equal("the usual one", hinted.Hint);
        }
    }

    [Fact]
    public void DeviceStateComputer_Next_FromNullAndFromPrevious()
    {
        var other = Id16.Parse("bbbbbbbb-0000-4000-8000-000000000002");
        var heads = new List<(Id16 ObjectId, Id16 ChangeId, ObjectKind Kind)>
        {
            (Id(1), Id(101), ObjectKind.Record),
            (Id(2), Id(102), ObjectKind.DeviceState),
            (Id(3), Id(103), ObjectKind.Folder),
        };

        var first = DeviceStateComputer.Next(null, 3, Now, heads, [new IntroducedPair(Id(1), Id(101))], "Laptop");
        Assert.Equal(1L, first.Counter);
        Assert.Equal(3L, first.Epoch);
        Assert.Equal(Now, first.SavedAt);
        Assert.Equal(2L, first.ObjectCount);
        Assert.Equal(HeadsDigest.Compute([heads[0], heads[2]]), first.HeadsDigest.ToArray());
        Assert.Empty(first.Merged);
        Assert.Single(first.Introduced);
        Assert.False(first.IntroducedTruncated);
        Assert.Equal("Laptop", first.DeviceLabel);
        Assert.Empty(first.UnknownElements);

        var unknown = TlvElement.OfString(0x8077, "from a newer writer");
        var previous = first with
        {
            Counter = 41,
            Merged = [new MergedEntry(other, 7) { UnknownElements = [unknown] }],
            UnknownElements = [unknown],
        };
        var introduced = Enumerable.Range(0, 2_049).Select(static i => new IntroducedPair(Id(10_000 + i), Id(20_000 + i))).ToArray();
        var later = new VaultTimestamp(Now.UnixMilliseconds + 1_000);

        var next = DeviceStateComputer.Next(previous, 4, later, heads.Take(1), introduced, null);
        Assert.Equal(42L, next.Counter);
        Assert.Equal(4L, next.Epoch);
        Assert.Equal(later, next.SavedAt);
        Assert.Equal(1L, next.ObjectCount);
        Assert.Equal(HeadsDigest.Compute([heads[0]]), next.HeadsDigest.ToArray());
        Assert.Equal([new MergedEntry(other, 7)], next.Merged);
        Assert.Empty(next.Merged[0].UnknownElements);
        Assert.Equal(2_048, next.Introduced.Count);
        Assert.Equal(introduced.Take(2_048), next.Introduced);
        Assert.True(next.IntroducedTruncated);
        Assert.Null(next.DeviceLabel);
        Assert.Empty(next.UnknownElements);

        var exactly = DeviceStateComputer.Next(null, 1, Now, [], introduced.Take(2_048).ToArray(), null);
        Assert.Equal(2_048, exactly.Introduced.Count);
        Assert.False(exactly.IntroducedTruncated);
        Assert.Equal(0L, exactly.ObjectCount);
    }

    [Fact]
    public void VaultAssembler_TwoEpochReIdTestVault_IsConsistent()
    {
        var opaqueId = Id16.Parse("77777777-0000-4000-8000-000000000007");
        using var built = TestVaults.Build(new TestVaultOptions
        {
            ReIdSecondEpoch = true,
            OpaqueSlots = [new TestOpaqueSlot(opaqueId, 7, [], new RecipientEntry(opaqueId))],
        });
        var file = built.ToBytes();

        var parsed = Read(file, built.Keys);
        Assert.Equal(2u, parsed.KeyBlock.Core.Epoch);
        Assert.True(parsed.KeyBlock.Core.ReId);
        LineageValidator.Validate(parsed.Header.VaultId, parsed.KeyBlock);
        Assert.Equal(SHA256.HashData(file.AsSpan(0, 32 + (int)parsed.Header.KeyBlockLength)), parsed.Manifest.KeyBlockDigest.ToArray());
        Assert.Equal(parsed.Objects.Select(static o => o.Sealed.ObjectId), parsed.Manifest.Objects.Select(static e => e.ObjectId));
        Assert.Equal(
            [ObjectKind.DeviceState, ObjectKind.EpochRecipients, ObjectKind.ReIdKeyHistory],
            parsed.Objects.Select(static o => o.Plaintext.Info.Kind).Order().ToArray());

        var history = Assert.IsType<ReIdKeyHistoryBody>(
            BodyCodec.Decode(ObjectKind.ReIdKeyHistory, parsed.Objects.Single(o => o.Sealed.ObjectId == built.ReIdHistoryId).Plaintext.Body));
        var entry = Assert.Single(history.Entries);
        Assert.Equal(2u, entry.Epoch);
        Assert.Equal(parsed.KeyBlock.Core.IdKeyCommit!.Value.ToArray(), KeyDerivation.IdKeyCommit(entry.IdKey.Span));

        var recipients = Assert.IsType<EpochRecipientsBody>(
            BodyCodec.Decode(ObjectKind.EpochRecipients, parsed.Objects.Single(o => o.Sealed.ObjectId == built.RecipientsId).Plaintext.Body));
        var infos = RecipientBinding.Verify(parsed.KeyBlock.Core, recipients);
        Assert.Contains(infos, i => i.SlotId == opaqueId && !i.IdentityVerified);
    }

    private static Id16 Id(int n)
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteInt32BigEndian(bytes, n);
        bytes[6] = 0x40;
        bytes[8] = 0x80;
        return Id16.FromBytes(bytes);
    }

    private static byte[] Create(
        out UnlockedVault vault,
        string seed = "create tests",
        string? vaultName = null,
        PassphraseSlotSpec[]? slots = null)
    {
        using var destination = new MemoryStream();
        vault = VaultFile.CreateNew(
            new NewVaultSpec(slots ?? [TestVaults.Slot()], vaultName),
            TestVaults.Writer(),
            destination,
            TestVaults.Context(seed),
            WriterCheckBypass.KdfMinimum);
        return destination.ToArray();
    }

    private static ParsedFile Read(byte[] file, UnlockedVault vault) => Read(file, vault.Keys);

    private static ParsedFile Read(byte[] file, VaultKeys keys)
    {
        var header = VaultHeader.Parse(file.AsSpan(0, 32));
        var keyBlock = KeyBlockCodec.Parse(file.AsMemory(32, (int)header.KeyBlockLength), header);
        using var stream = new MemoryStream(file);
        stream.Position = 32 + header.KeyBlockLength;
        var manifestSealed = SealedObject.ReadFrom(stream, stream.Length - stream.Position, manifest: true);
        Assert.True(manifestSealed.TryUnseal(keys, out var manifestPlaintext));
        var manifest = ManifestCodec.Decode(manifestPlaintext, header.FormatMinor);

        var objects = new List<(SealedObject Sealed, ObjectPlaintext Plaintext)>();
        while (stream.Position < stream.Length)
        {
            var sealedObject = SealedObject.ReadFrom(stream, stream.Length - stream.Position, manifest: false);
            Assert.True(sealedObject.TryUnseal(keys, out var plaintext));
            objects.Add((sealedObject, ObjectPlaintextCodec.Decode(plaintext)));
        }

        return new ParsedFile(header, keyBlock, manifestSealed, manifest, objects);
    }

    private sealed record ParsedFile(
        VaultHeader Header,
        KeyBlock KeyBlock,
        SealedObject ManifestSealed,
        Manifest Manifest,
        IReadOnlyList<(SealedObject Sealed, ObjectPlaintext Plaintext)> Objects);
}
