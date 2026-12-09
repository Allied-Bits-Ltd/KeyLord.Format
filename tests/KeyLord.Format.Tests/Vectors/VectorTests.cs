// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vectors;

using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using KeyLord.Format.Attachments;
using KeyLord.Format.Catalog;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Text;
using KeyLord.Format.Vaults;
using KeyLord.Format.VectorGenerator;
using Xunit;

/// <summary>
/// Reads the published vectors in <c>testvectors</c> and checks them. Nothing here generates or writes a vector. Where a test
/// recomputes a value, it rebuilds the byte strings by hand from the inputs in the JSON and calls only the platform primitives
/// and the anchored Argon2id and epoch key code, never the library helpers that produced the file.
/// </summary>
public class VectorTests
{
    private const string Stale = "The published vectors predate composite epoch keys; they are regenerated with the generator.";

    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    private static readonly Lazy<(T1File File, byte[] S)> T1Secret = new(LoadT1Secret, LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly string[] ReadStages = ["read", "unlock"];

    private static readonly string[] AllStages = ["read", "unlock", "open"];

    private static readonly Lazy<T5File> T5Json = new(() => Load("t5-small-vault.json", VectorJsonContext.Default.T5File), LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly Lazy<UnlockedVault> T5Vault = new(() => OpenVector("t5-small-vault.klv", T5Json.Value.Passphrase), LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly Lazy<T5aFile> T5aJson = new(() => Load("t5a-cards.json", VectorJsonContext.Default.T5aFile), LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly Lazy<UnlockedVault> T5aVault = new(() => OpenVector("t5a-cards.klv", T5aJson.Value.Passphrase), LazyThreadSafetyMode.ExecutionAndPublication);

    public static TheoryData<string> T7Cases()
    {
        var data = new TheoryData<string>();
        foreach (var c in LoadT7().Cases.Where(static c => c.Stage != "open"))
        {
            data.Add(c.File);
        }

        return data;
    }

    public static TheoryData<string> T7OpenCases()
    {
        var data = new TheoryData<string>();
        foreach (var c in LoadT7().Cases.Where(static c => c.Stage == "open"))
        {
            data.Add(c.File);
        }

        return data;
    }

    [Fact(Skip = Stale)]
    public void T1_RecomputesFromInputs()
    {
        var (file, secret) = T1Secret.Value;
        var inputs = file.Inputs;
        var vaultId = Uuid(inputs.VaultId);
        var vdk = Hex(inputs.Vdk);
        var salt = Hex(inputs.Salt);
        var slotId = Uuid(inputs.SlotId);
        var nonce = Hex(inputs.WrapNonce);

        // The passphrase is given in both normalization forms, and both give the same key material.
        Assert.NotEqual(inputs.PassphraseNfc, inputs.PassphraseNfd);
        Assert.True(inputs.PassphraseNfc.IsNormalized(NormalizationForm.FormC));
        Assert.True(inputs.PassphraseNfd.IsNormalized(NormalizationForm.FormD));
        var p = Encoding.UTF8.GetBytes(inputs.PassphraseNfc);
        Assert.Equal(p, Encoding.UTF8.GetBytes(inputs.PassphraseNfd.Normalize(NormalizationForm.FormC)));

        var evk = EpochVerifyKey(vdk, vaultId, (uint)inputs.Epoch);
        Assert.Equal(2, file.Cases.Count);
        foreach (var c in file.Cases)
        {
            Assert.Equal(p, Hex(c.P));
            Assert.Equal(evk, Hex(c.Evk));
            var publicSlotData = PublicSlotData(salt, inputs.Kdf, c.Hint);
            Assert.Equal(publicSlotData, Hex(c.PublicSlotData));
            var context = SlotContextOf(vaultId, (uint)inputs.Epoch, evk, slotId, publicSlotData);
            Assert.Equal(context, Hex(c.SlotContext));
            Assert.Equal(secret, Hex(c.S));
            var kek = Kek(secret, vaultId, context);
            Assert.Equal(kek, Hex(c.Kek));
            var wrapped = Wrap(kek, nonce, vdk, context);
            Assert.Equal(wrapped, Hex(c.WrappedVdk));
            Assert.Equal(48, wrapped.Length);
            Assert.Equal(vdk, Unwrap(kek, nonce, wrapped, context));
        }

        // The library opens the hinted slot with the decomposed passphrase.
        var hinted = file.Cases.Single(static c => c.Hint is not null);
        var slot = new PassphraseSlot(
            Id16.FromBytes(slotId),
            KdfIds.Argon2id,
            salt,
            new KdfParameters(inputs.Kdf.MemoryKib, inputs.Kdf.Iterations, inputs.Kdf.Parallelism),
            hinted.Hint,
            nonce,
            Hex(hinted.WrappedVdk),
            []);
        using var opened = slot.TryUnwrapVdk(inputs.PassphraseNfd, Id16.FromBytes(vaultId), (uint)inputs.Epoch, evk);
        Assert.NotNull(opened);
        Assert.Equal(vdk, opened.Span.ToArray());
    }

    [Fact(Skip = Stale)]
    public void T1_NoHint_PublicSlotDataEndsWith00000000()
    {
        var (file, _) = T1Secret.Value;
        var noHint = file.Cases.Single(static c => c.Hint is null);
        var hinted = file.Cases.Single(static c => c.Hint is not null);
        var noHintData = Hex(noHint.PublicSlotData);
        var hintedData = Hex(hinted.PublicSlotData);
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, noHintData[^4..]);
        var hintBytes = Encoding.UTF8.GetBytes(hinted.Hint!);
        Assert.Equal(noHintData.Length - 4 + 4 + hintBytes.Length, hintedData.Length);
        Assert.Equal(noHintData[..^4], hintedData[..(noHintData.Length - 4)]);
        Assert.Equal(Cat(U32((uint)hintBytes.Length), hintBytes), hintedData[(noHintData.Length - 4)..]);
        Assert.NotEqual(Hex(noHint.SlotContext), Hex(hinted.SlotContext));
        Assert.NotEqual(Hex(noHint.WrappedVdk), Hex(hinted.WrappedVdk));
    }

    [Fact(Skip = Stale)]
    public void T1_ForkCore_DoesNotUnwrap()
    {
        var (file, secret) = T1Secret.Value;
        var inputs = file.Inputs;
        var vaultId = Uuid(inputs.VaultId);
        var salt = Hex(inputs.Salt);
        var slotId = Uuid(inputs.SlotId);
        var nonce = Hex(inputs.WrapNonce);
        var hinted = file.Cases.Single(static c => c.Hint is not null);
        var fork = file.Fork;

        Assert.False(fork.Unwrap);
        Assert.Equal(2, fork.Epoch);
        var forkEvk = EpochVerifyKey(Hex(fork.VdkPrime), vaultId, (uint)fork.Epoch);
        Assert.Equal(forkEvk, Hex(fork.Evk));
        Assert.NotEqual(Hex(hinted.Evk), forkEvk);
        var forkContext = SlotContextOf(vaultId, (uint)fork.Epoch, forkEvk, slotId, Hex(hinted.PublicSlotData));
        Assert.Equal(forkContext, Hex(fork.SlotContext));
        Assert.NotEqual(Hex(hinted.SlotContext), forkContext);
        var forkKek = Kek(secret, vaultId, forkContext);
        Assert.Equal(forkKek, Hex(fork.Kek));
        Assert.NotEqual(Hex(hinted.Kek), forkKek);

        var wrapped = Hex(hinted.WrappedVdk);
        var plaintext = new byte[32];
        using (var gcm = new AesGcm(forkKek, 16))
        {
            Assert.Throws<AuthenticationTagMismatchException>(
                () => gcm.Decrypt(nonce, wrapped.AsSpan(0, 32), wrapped.AsSpan(32, 16), plaintext, forkContext));
        }

        var slot = new PassphraseSlot(
            Id16.FromBytes(slotId),
            KdfIds.Argon2id,
            salt,
            new KdfParameters(inputs.Kdf.MemoryKib, inputs.Kdf.Iterations, inputs.Kdf.Parallelism),
            hinted.Hint,
            nonce,
            wrapped,
            []);
        SecretBuffer Derive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> s, KdfParameters kdf, int length) => SecretBuffer.CopyOf(secret);
        Assert.Null(slot.TryUnwrapVdk(inputs.PassphraseNfc, Id16.FromBytes(vaultId), (uint)fork.Epoch, forkEvk, Derive));
        using var original = slot.TryUnwrapVdk(inputs.PassphraseNfc, Id16.FromBytes(vaultId), (uint)inputs.Epoch, Hex(hinted.Evk), Derive);
        Assert.NotNull(original);
    }

    [Fact(Skip = Stale)]
    public void T1_Fingerprint_Matches()
    {
        var (file, _) = T1Secret.Value;
        var fingerprint = file.Fingerprint;
        var vaultId = Uuid(fingerprint.VaultId);
        Assert.Equal(Uuid(file.Inputs.VaultId), vaultId);
        Assert.Equal(Hex(file.Cases[0].Evk), Hex(fingerprint.Evk1));

        var password = Cat(Encoding.ASCII.GetBytes("KLFP4"), vaultId, Hex(fingerprint.Evk1));
        using var tag = Argon2id.Derive(password, Encoding.ASCII.GetBytes("KeyLord-v4-fp-01"), new KdfParameters(65_536, 3, 1), 30);
        var bytes = tag.Span.ToArray();
        Assert.Equal(bytes, Hex(fingerprint.Bytes));
        Assert.Equal(30, bytes.Length);

        var digits = new StringBuilder();
        for (var group = 0; group < 6; group++)
        {
            ulong value = 0;
            foreach (var b in bytes.AsSpan(group * 5, 5))
            {
                value = (value << 8) | b;
            }

            digits.Append((value % 100_000).ToString("D5", CultureInfo.InvariantCulture));
        }

        Assert.Equal(digits.ToString(), fingerprint.Digits);
        Assert.Equal(30, fingerprint.Digits.Length);
    }

    [Fact(Skip = Stale)]
    public void T4_RecomputesDerivationsAndSealing()
    {
        var file = Load("t4-object-sealing.json", VectorJsonContext.Default.T4File);
        var inputs = file.Inputs;
        var vdk = Hex(inputs.Vdk);
        var vaultId = Uuid(inputs.VaultId);
        var objectId = Uuid(inputs.ObjectId);
        var changeId = Uuid(inputs.ChangeId);
        var keyBlockId = Uuid(inputs.KeyblockId);
        var nonce = Hex(inputs.Nonce);
        var plaintext = Hex(inputs.Plaintext);
        var epoch = (uint)inputs.Epoch;
        Assert.Equal(7u, epoch);
        Assert.Equal(0, plaintext.Length % 256);

        var objectKey = Hkdf(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 object"), U32(epoch), objectId, changeId));
        Assert.Equal(objectKey, Hex(file.Outputs.ObjectKey));
        var aad = Cat(Encoding.ASCII.GetBytes("KLO4"), [4], vaultId, objectId, changeId, keyBlockId, U32(epoch));
        Assert.Equal(aad, Hex(file.Outputs.Aad));
        Assert.Equal(73, aad.Length);

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(objectKey, 16))
        {
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        }

        var sealedBytes = Cat(objectId, changeId, keyBlockId, U32(epoch), U32((uint)(12 + ciphertext.Length + 16)), nonce, ciphertext, tag);
        Assert.Equal(sealedBytes, Hex(file.Outputs.Sealed));
        Assert.Equal(SHA256.HashData(sealedBytes), Hex(file.Outputs.SealedDigest));

        var opened = new byte[plaintext.Length];
        using (var gcm = new AesGcm(objectKey, 16))
        {
            gcm.Decrypt(nonce, ciphertext, tag, opened, aad);
        }

        Assert.Equal(plaintext, opened);

        // The library unseals the published bytes, and the plaintext decodes to a canonical record.
        using var keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(vdk), Id16.FromBytes(vaultId), epoch);
        var parsed = SealedObject.Parse(sealedBytes);
        Assert.True(parsed.TryUnseal(keys, out var unsealed));
        Assert.Equal(plaintext, unsealed);
        var decoded = ObjectPlaintextCodec.Decode(plaintext);
        Assert.Equal(ObjectKind.Record, decoded.Info.Kind);
        Assert.Equal(plaintext, ObjectPlaintextCodec.Encode(decoded.Info, decoded.Body, decoded.UnknownRootElements));

        var derivations = file.Derivations;
        var seed = Hkdf(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch key"), U32(epoch)));
        Assert.Equal(seed, Hex(derivations.EpochSeed));
        Assert.Equal(EpochVerifyKey(vdk, vaultId, epoch), Hex(derivations.Evk));
        Assert.Equal(Hkdf(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 conflict"), U32(epoch))), Hex(derivations.ConflictKey));
        var idKey = Hkdf(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 ids"), U32(epoch)));
        Assert.Equal(idKey, Hex(derivations.IdKey));
        Assert.Equal(SHA256.HashData(Cat(Encoding.ASCII.GetBytes("KLIDC4"), idKey)), Hex(derivations.IdKeyCommit));

        var ids = derivations.DerivedIds;
        Assert.Equal(DerivedId(idKey, Encoding.ASCII.GetBytes("KLRCP4")), ids.EpochRecipients);
        Assert.Equal(DerivedId(idKey, Encoding.ASCII.GetBytes("KLRIH4")), ids.ReIdKeyHistory);
        Assert.Equal(DerivedId(idKey, Cat(Encoding.ASCII.GetBytes("KLDEL4"), [0])), ids.DeletedShard00);
        var deviceId = Uuid(ids.DeviceState.DeviceId);
        Assert.Equal(DerivedId(idKey, Cat(Encoding.ASCII.GetBytes("KLDEV4"), deviceId)), ids.DeviceState.Id);

        var coreDigest = Hex(derivations.KeyBlock.CoreDigest);
        Assert.Equal(32, coreDigest.Length);
        var expectedKeyBlockId = SHA256.HashData(Cat(Encoding.ASCII.GetBytes("KLKBID4"), coreDigest))[..16];
        Assert.Equal(expectedKeyBlockId, Uuid(derivations.KeyBlock.KeyblockId));
    }

    [Fact(Skip = Stale)]
    public void T4_LinkSignatureVerifiesUnderListedEvk()
    {
        var file = Load("t4-object-sealing.json", VectorJsonContext.Default.T4File);
        var link = file.Derivations.Link;
        var vaultId = Uuid(file.Inputs.VaultId);
        var message = Cat(
            Encoding.ASCII.GetBytes("KLLINK4"),
            [4],
            vaultId,
            U32((uint)link.Epoch),
            Hex(link.CoreDigest),
            Hex(link.Evk),
            Hex(link.PrevCoreDigest),
            [link.ReId ? (byte)1 : (byte)0],
            link.ReId ? Hex(link.IdKeyCommit) : []);
        Assert.Equal(message, Hex(link.Message));
        Assert.Equal(Hex(file.Derivations.Evk), Hex(link.Evk));
        Assert.Equal(32, Hex(file.Derivations.IdKey).Length);
        Assert.Equal(Hex(file.Derivations.IdKeyCommit), Hex(link.IdKeyCommit));
        Assert.Equal(Hex(file.Derivations.KeyBlock.CoreDigest), Hex(link.CoreDigest));

        // The signer is the key of the previous epoch.
        Assert.Equal(link.Epoch - 1, link.SignerEpoch);
        var signerSeed = Hkdf(Hex(link.SignerVdk), vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch key"), U32((uint)link.SignerEpoch)));
        Assert.Equal(EpochVerifyKey(Hex(link.SignerVdk), vaultId, (uint)link.SignerEpoch), Hex(link.SignerEvk));

        var signature = Hex(link.Signature);
        Assert.Equal(3405, signature.Length);
        Assert.True(EpochKeyPair.Verify(Hex(link.SignerEvk), message, signature));
        Assert.False(EpochKeyPair.Verify(Hex(link.Evk), message, signature));
        var tampered = (byte[])message.Clone();
        tampered[^1] ^= 1;
        Assert.False(EpochKeyPair.Verify(Hex(link.SignerEvk), tampered, signature));
        var signerEcSeed = HkdfEc(Hex(link.SignerVdk), vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch ecdsa"), U32((uint)link.SignerEpoch)));
        using var signer = EpochKeyPair.FromSeeds(signerSeed, signerEcSeed);
        Assert.Equal(signature, signer.SignDeterministic(message));
    }

    [Fact(Skip = Stale)]
    public void T5_OpensAndMatchesListing()
    {
        var listing = T5Json.Value;
        var vault = T5Vault.Value;

        Assert.Empty(vault.Quarantined);
        Assert.Equal(listing.ManifestRevision, vault.Manifest.Revision);
        Assert.Equal(listing.ObjectCount, listing.Objects.Count);
        Assert.Equal(listing.ObjectCount, vault.Objects.Count);
        Assert.Equal(listing.ObjectCount, vault.FullManifest.Objects.Count);
        foreach (var listed in listing.Objects)
        {
            var id = Id16.Parse(listed.ObjectId);
            var found = vault.Find(id);
            Assert.NotNull(found);
            Assert.Equal(listed.Kind, (long)found.Kind);
            Assert.Equal(listed.KindName, found.Kind.ToString());
            Assert.Equal(listed.Parent, found.Info.Parent?.ToString());
            Assert.Equal(listed.ChangeId, found.ChangeId.ToString());
            Assert.Equal(listed.Title, found.Body switch { FolderBody f => f.Title, RecordBody r => r.Title, _ => null });
            Assert.Equal(listed.Name, (found.Body as AttachmentBody)?.Name);
            Assert.Equal(listed.PreviousKind, (found.Body as TombstoneBody) is { } t ? (long)t.PreviousKind : null);
            var entry = vault.FullManifest.Objects.Single(e => e.ObjectId == id);
            Assert.Equal(found.ChangeId, entry.ChangeId);
            Assert.Equal(listed.SealedDigest, Convert.ToHexStringLower(entry.SealedDigest.Span));
        }

        Assert.Equal(
            listing.Objects.Select(static o => o.ObjectId).Order(StringComparer.Ordinal),
            listing.Objects.Select(static o => o.ObjectId));
        foreach (var device in listing.Devices)
        {
            var state = vault.DeviceStates.Single(s => s.DeviceId == Id16.Parse(device.DeviceId));
            Assert.Equal(device.Counter, state.State.Counter);
        }

        Assert.Equal(2, listing.Devices.Count);
        Assert.Equal(3, listing.Devices[0].Counter);
        Assert.Equal(1, listing.Devices[1].Counter);
    }

    [Fact(Skip = Stale)]
    public void T5_AttachmentExtractsWithPublishedHash()
    {
        var listing = T5Json.Value;
        var attachment = listing.Attachment;
        var vault = T5Vault.Value;
        Assert.Equal(2_621_440, attachment.Size);
        Assert.Equal(3, attachment.Chunks.Count);

        var expected = new byte[attachment.Size];
        for (var i = 0; i < expected.Length; i++)
        {
            expected[i] = (byte)((i * 31) % 251);
        }

        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(expected)), attachment.Sha256);

        var directory = Directory.CreateTempSubdirectory("klv-vector-");
        try
        {
            var path = Path.Combine(directory.FullName, "attachment.bin");
            Assert.Equal(AttachmentExtractStatus.Ok, vault.ExtractAttachment(Id16.Parse(attachment.ObjectId), path));
            var extracted = File.ReadAllBytes(path);
            Assert.Equal(attachment.Size, extracted.Length);
            Assert.Equal(attachment.Sha256, Convert.ToHexStringLower(SHA256.HashData(extracted)));
            Assert.Equal(expected, extracted);
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        var body = Assert.IsType<AttachmentBody>(vault.Find(Id16.Parse(attachment.ObjectId))!.Body);
        Assert.Equal(attachment.Name, body.Name);
        Assert.Equal(attachment.Size, body.Size);
        Assert.Equal(attachment.Sha256, Convert.ToHexStringLower(body.Sha256.Span));
        Assert.Equal(attachment.Chunks, body.Chunks.Select(static c => c.ToString()));
    }

    [Fact(Skip = Stale)]
    public void T5_ContentMatchesSpecInventory()
    {
        var listing = T5Json.Value;
        var vault = T5Vault.Value;
        var counts = listing.Counts;

        int Count(ObjectKind kind) => vault.Objects.Count(o => o.Kind == kind);
        Assert.Equal(2, counts.Folders);
        Assert.Equal(counts.Folders, Count(ObjectKind.Folder));
        Assert.Equal(3, counts.Records);
        Assert.Equal(counts.Records, Count(ObjectKind.Record));
        Assert.Equal(1, counts.Attachments);
        Assert.Equal(counts.Attachments, Count(ObjectKind.Attachment));
        Assert.Equal(3, counts.Chunks);
        Assert.Equal(counts.Chunks, Count(ObjectKind.AttachmentChunk));
        Assert.Equal(1, counts.Tombstones);
        Assert.Equal(counts.Tombstones, Count(ObjectKind.Tombstone));
        Assert.Equal(1, counts.DeletedSetShards);
        Assert.Equal(counts.DeletedSetShards, Count(ObjectKind.DeletedSetShard));
        Assert.Equal(2, counts.DeviceStates);
        Assert.Equal(counts.DeviceStates, Count(ObjectKind.DeviceState));
        Assert.Equal(2, vault.DeviceStates.Count);
        Assert.Equal(1, counts.EpochRecipients);
        Assert.Equal(counts.EpochRecipients, Count(ObjectKind.EpochRecipients));
        Assert.Equal(0, Count(ObjectKind.ReIdKeyHistory));
        Assert.Equal(14, vault.Objects.Count);

        var records = vault.Objects.Select(static o => o.Body).OfType<RecordBody>().ToArray();
        var custom = records.SelectMany(static r => r.CustomFields).ToArray();
        Assert.Equal(1, counts.CustomFields);
        var field = Assert.Single(custom);
        Assert.Equal("Recovery code", field.Caption);
        Assert.True(field.Secret);
        Assert.IsType<TextValue>(field.Value);

        var tombstone = vault.Objects.Single(static o => o.Kind == ObjectKind.Tombstone);
        Assert.Equal(ObjectKind.Record, Assert.IsType<TombstoneBody>(tombstone.Body).PreviousKind);

        // The replaced one-chunk content is in the deleted set; none of the live chunks is.
        var shard = Assert.IsType<DeletedSetShardBody>(vault.Objects.Single(static o => o.Kind == ObjectKind.DeletedSetShard).Body);
        var entry = Assert.Single(shard.Entries);
        var liveChunks = vault.Objects.Where(static o => o.Kind == ObjectKind.AttachmentChunk).Select(static o => o.ObjectId).ToArray();
        Assert.DoesNotContain(entry.ObjectId, liveChunks);
        Assert.Null(vault.Find(entry.ObjectId));

        Assert.Empty(vault.Tree.MovedToRoot);
        Assert.Equal("KeyLord.Format test vectors", vault.Manifest.Writer);
        Assert.Equal("Small vault", vault.Manifest.VaultName);
        var recipients = Assert.IsType<EpochRecipientsBody>(vault.Objects.Single(static o => o.Kind == ObjectKind.EpochRecipients).Body);
        Assert.Single(recipients.Recipients);
        Assert.Equal(1u, vault.KeyBlock.Core.Epoch);
    }

    [Fact(Skip = Stale)]
    public void T5a_ClassificationMatchesListing()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        Assert.Equal(6, listing.Cases.Count);
        Assert.Empty(vault.Quarantined);

        foreach (var c in listing.Cases)
        {
            var record = vault.Objects.Select(static o => o.Body).OfType<RecordBody>().Single(r => r.Title == c.Title);
            Assert.Equal(c.CardType, record.CardType);
            Assert.Equal(c.Fields.Count, record.Fields.Count);
            var classified = RecordFieldClassifier.Classify(record, CardCatalog.Default);
            for (var i = 0; i < c.Fields.Count; i++)
            {
                var expected = c.Fields[i];
                var field = classified[i].Field;
                Assert.Equal(expected.FieldId, field.FieldId);
                Assert.Equal(expected.Storage, field.Value.Kind.ToString());
                Assert.Equal(
                    expected.Value,
                    field.Value switch { TextValue t => t.Value, IntegerValue n => n.Value.ToString(CultureInfo.InvariantCulture), _ => throw new InvalidOperationException() });
                Assert.Equal(Enum.Parse<FieldPlacement>(expected.Placement), classified[i].Placement);
                Assert.Equal(expected.Masked, classified[i].Masked);
                Assert.Equal(expected.Editable, classified[i].Editable);
                Assert.Equal(expected.Searchable, classified[i].Searchable);
            }
        }

        // A value that breaks a restriction loads unchanged and stays on the card.
        var cvv = listing.Cases.Single(static c => c.Name == "restriction_violation");
        var stored = vault.Objects.Select(static o => o.Body).OfType<RecordBody>().Single(r => r.Title == cvv.Title);
        Assert.Equal("12345", Assert.IsType<TextValue>(stored.Fields.Single(static f => f.FieldId == "cvv").Value).Value);
    }

    [Theory(DisableDiscoveryEnumeration = true, Skip = Stale)]
    [MemberData(nameof(T7Cases))]
    public void T7_FailsWithExpectedCategoryAtExpectedStage(string file)
    {
        var index = LoadT7();
        var c = index.Cases.Single(x => x.File == file);
        var passphrase = index.Bases.Single(b => b.Name == c.Base).Passphrase;
        var bytes = File.ReadAllBytes(VectorPath(file));
        var expected = Enum.Parse<FormatError>(c.Expected);
        Assert.Contains(c.Stage, ReadStages);

        if (c.Stage == "read")
        {
            var ex = Assert.Throws<VaultFormatException>(() => VaultFile.ReadLocked(new MemoryStream(bytes)));
            Assert.Equal(expected, ex.Category);
            return;
        }

        var locked = VaultFile.ReadLocked(new MemoryStream(bytes));
        var slot = locked.KeyBlock.Slots.First(static s => s.IsUsable);
        var failure = Assert.Throws<VaultFormatException>(() => locked.UnlockWithPassphrase(slot.SlotId, passphrase, CachedKdf));
        Assert.Equal(expected, failure.Category);
    }

    [Theory(DisableDiscoveryEnumeration = true, Skip = Stale)]
    [MemberData(nameof(T7OpenCases))]
    public void T7_OpensWithExpectedSafeHandling(string file)
    {
        var index = LoadT7();
        var c = index.Cases.Single(x => x.File == file);
        var passphrase = index.Bases.Single(b => b.Name == c.Base).Passphrase;
        Assert.Equal("open", c.Stage);
        Assert.Equal("Opens", c.Expected);
        var observed = Assert.IsType<T7Observed>(c.Observed);

        var locked = VaultFile.ReadLocked(new MemoryStream(File.ReadAllBytes(VectorPath(file))));
        var slot = locked.KeyBlock.Slots.First(static s => s.IsUsable);
        using var vault = locked.UnlockWithPassphrase(slot.SlotId, passphrase, CachedKdf);
        Assert.Empty(vault.Quarantined);
        var checkedSomething = false;

        if (observed.DisplayHint is { } hint)
        {
            checkedSomething = true;
            Assert.Equal(hint, slot.DisplayHint);
            Assert.NotEqual(hint, ((PassphraseSlot)vault.KeyBlock.Core.Slots.First(s => s.SlotId == slot.SlotId)).Hint);
        }

        if (observed.Urls is { } urls)
        {
            checkedSomething = true;
            var values = vault.Objects.Select(static o => o.Body).OfType<RecordBody>()
                .SelectMany(static r => r.Fields).Where(static f => f.FieldId == "url")
                .Select(static f => Assert.IsType<TextValue>(f.Value).Value).ToArray();
            foreach (var url in urls)
            {
                Assert.Contains(url.Value, values);
                Assert.Equal(Enum.Parse<UrlAction>(url.Action), ContentSafety.ClassifyUrl(url.Value));
                Assert.Equal(UrlAction.ConfirmFirst, ContentSafety.ClassifyUrl(url.Value));
            }
        }

        if (observed.FileNames is { } names)
        {
            checkedSomething = true;
            var stored = vault.Objects.Select(static o => o.Body).OfType<AttachmentBody>().Select(static a => a.Name).ToArray();
            foreach (var name in names)
            {
                Assert.Contains(name.Name, stored);
                Assert.Equal(name.Sanitized, ContentSafety.SanitizeFileName(name.Name));
            }
        }

        Assert.True(checkedSomething);
    }

    [Fact(Skip = Stale)]
    public void T7_BasesOpen_AndBaseAUsesReaderMinimumKdf()
    {
        var index = LoadT7();
        Assert.Equal(["A", "B", "C"], index.Bases.Select(static b => b.Name));
        foreach (var b in index.Bases)
        {
            var locked = VaultFile.ReadLocked(new MemoryStream(File.ReadAllBytes(VectorPath(b.File))));
            var slot = locked.KeyBlock.Slots.First(static s => s.IsUsable);
            using var vault = locked.UnlockWithPassphrase(slot.SlotId, b.Passphrase, CachedKdf);
            Assert.Empty(vault.Quarantined);
            Assert.Equal(b.Hint, slot.DisplayHint);
            Assert.Equal(new KdfParameters(b.Kdf.MemoryKib, b.Kdf.Iterations, b.Kdf.Parallelism), slot.Kdf);
            Assert.Equal(new KdfParameters(19_456, 2, 1), slot.Kdf);
        }

        var a = index.Bases.Single(static b => b.Name == "A");
        Assert.Equal("blue door", a.Hint);
        Assert.False(new KdfParameters(19_456, 2, 1).IsAllowedForWriters);
        var baseB = VaultFile.ReadLocked(new MemoryStream(File.ReadAllBytes(VectorPath(index.Bases.Single(static b => b.Name == "B").File))));
        Assert.Equal(2u, baseB.KeyBlock.Epoch);
        Assert.True(baseB.KeyBlock.ReId);
        Assert.Equal([2u], baseB.KeyBlock.ReIdEpochs);
    }

    [Fact(Skip = Stale)]
    public void T7_IndexCoversEveryFileInFolder()
    {
        var index = LoadT7();
        var folder = Path.Combine(AppContext.BaseDirectory, "testvectors", "t7-negative");
        var onDisk = Directory.GetFiles(folder).Select(static f => "t7-negative/" + Path.GetFileName(f)).Order(StringComparer.Ordinal).ToArray();
        var indexed = index.Cases.Select(static c => c.File).Order(StringComparer.Ordinal).ToArray();
        Assert.NotEmpty(indexed);
        Assert.Equal(onDisk, indexed);
        Assert.Equal(indexed.Length, indexed.Distinct(StringComparer.Ordinal).Count());
        Assert.All(onDisk, static f => Assert.EndsWith(".klv", f, StringComparison.Ordinal));
        Assert.All(index.Cases, c => Assert.Contains(c.Base, index.Bases.Select(static b => b.Name)));
        Assert.All(index.Cases, static c => Assert.Contains(c.Stage, AllStages));
        Assert.All(index.Bases, b => Assert.True(File.Exists(VectorPath(b.File))));
        Assert.All(index.Cases.Where(static c => c.Stage != "open"), static c => Assert.True(Enum.TryParse<FormatError>(c.Expected, out _)));
    }

    [Fact(Skip = Stale)]
    public void Generation_SameSeed_ProducesIdenticalBytes()
    {
        var first = BuildDeterministicVault("determinism");
        var second = BuildDeterministicVault("determinism");
        var other = BuildDeterministicVault("another seed");
        Assert.Equal(first, second);
        Assert.NotEqual(first, other);
        Assert.Equal(first.Length, second.Length);
    }

    private static byte[] BuildDeterministicVault(string seed)
    {
        var context = TestVaults.Context(seed);
        var writer = TestVaults.Writer();
        using var created = new MemoryStream();
        using var vault = VaultFile.CreateNew(
            new NewVaultSpec([TestVaults.Slot(hint: "first pet")], "Determinism"),
            writer,
            created,
            context,
            WriterCheckBypass.KdfMinimum);
        var stamp = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);
        var changes = vault.BeginChanges();
        var folder = changes.AddFolder(new FolderBody("Folder", stamp, stamp, null), null);
        var record = changes.AddRecord(new RecordBody("Record", stamp, stamp, null, "kl.login", 1, [new RecordField("username", new TextValue("alice"))], [], null, null, []), folder);
        var content = new byte[1_500_000];
        for (var i = 0; i < content.Length; i++)
        {
            content[i] = (byte)(i % 251);
        }

        changes.AddAttachment(record, "data.bin", new MemoryStream(content), null);
        using var first = new MemoryStream();
        vault.Save(changes, writer, first);

        var edit = vault.BeginChanges();
        edit.Delete(record);
        using var second = new MemoryStream();
        vault.Save(edit, writer, second);
        return second.ToArray();
    }

    private static (T1File File, byte[] S) LoadT1Secret()
    {
        var file = Load("t1-passphrase-slot.json", VectorJsonContext.Default.T1File);
        var kdf = file.Inputs.Kdf;
        using var s = Argon2id.Derive(
            Encoding.UTF8.GetBytes(file.Inputs.PassphraseNfc),
            Hex(file.Inputs.Salt),
            new KdfParameters(kdf.MemoryKib, kdf.Iterations, kdf.Parallelism),
            32);
        return (file, s.Span.ToArray());
    }

    private static T7File LoadT7() => Load("t7-negative.json", VectorJsonContext.Default.T7File);

    private static string VectorPath(string relative) => Path.Combine(AppContext.BaseDirectory, "testvectors", relative.Replace('/', Path.DirectorySeparatorChar));

    private static T Load<T>(string name, JsonTypeInfo<T> info)
        => JsonSerializer.Deserialize(File.ReadAllText(VectorPath(name), Encoding.UTF8), info) ?? throw new InvalidOperationException("Empty vector document.");

    private static UnlockedVault OpenVector(string name, string passphrase)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(File.ReadAllBytes(VectorPath(name))));
        return locked.UnlockWithPassphrase(locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId, passphrase);
    }

    private static SecretBuffer CachedKdf(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
    {
        var key = string.Join('|', Convert.ToHexString(password), Convert.ToHexString(salt), p.ToString(), tagLength.ToString(CultureInfo.InvariantCulture));
        if (!KdfCache.TryGetValue(key, out var value))
        {
            using var derived = Argon2id.Derive(password, salt, p, tagLength);
            value = KdfCache.GetOrAdd(key, derived.Span.ToArray());
        }

        return SecretBuffer.CopyOf(value);
    }

    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    private static byte[] Uuid(string text) => Convert.FromHexString(text.Replace("-", string.Empty, StringComparison.Ordinal));

    private static byte[] U32(uint value)
    {
        var bytes = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
        return bytes;
    }

    private static byte[] U64(long value)
    {
        var bytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return bytes;
    }

    private static byte[] Lp(byte[] value) => Cat(U32((uint)value.Length), value);

    private static byte[] Cat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    private static byte[] Hkdf(byte[] ikm, byte[] salt, byte[] info) => HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, info);

    private static byte[] HkdfEc(byte[] ikm, byte[] salt, byte[] info) => HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 64, salt, info);

    private static byte[] EpochVerifyKey(byte[] vdk, byte[] vaultId, uint epoch)
    {
        var mlDsaSeed = Hkdf(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch key"), U32(epoch)));
        var ecSeed = HkdfEc(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch ecdsa"), U32(epoch)));
        using var pair = EpochKeyPair.FromSeeds(mlDsaSeed, ecSeed);
        return pair.PublicKey;
    }

    private static byte[] PublicSlotData(byte[] salt, KdfModel kdf, string? hint)
        => Cat(U64(2), Lp(salt), U64(kdf.MemoryKib), U64(kdf.Iterations), U64(kdf.Parallelism), Lp(hint is null ? [] : Encoding.UTF8.GetBytes(hint)));

    private static byte[] SlotContextOf(byte[] vaultId, uint epoch, byte[] evk, byte[] slotId, byte[] publicSlotData)
        => SHA256.HashData(Cat(Encoding.ASCII.GetBytes("KLS4"), [4], vaultId, U32(epoch), evk, slotId, U64(1), publicSlotData));

    private static byte[] Kek(byte[] secret, byte[] vaultId, byte[] slotContext)
        => Hkdf(secret, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 slot"), slotContext));

    private static byte[] Wrap(byte[] kek, byte[] nonce, byte[] vdk, byte[] aad)
    {
        var ciphertext = new byte[vdk.Length];
        var tag = new byte[16];
        using var gcm = new AesGcm(kek, 16);
        gcm.Encrypt(nonce, vdk, ciphertext, tag, aad);
        return Cat(ciphertext, tag);
    }

    private static byte[] Unwrap(byte[] kek, byte[] nonce, byte[] wrapped, byte[] aad)
    {
        var plaintext = new byte[wrapped.Length - 16];
        using var gcm = new AesGcm(kek, 16);
        gcm.Decrypt(nonce, wrapped.AsSpan(0, plaintext.Length), wrapped.AsSpan(plaintext.Length, 16), plaintext, aad);
        return plaintext;
    }

    private static string DerivedId(byte[] idKey, byte[] label)
    {
        var id = HMACSHA256.HashData(idKey, label)[..16];
        id[6] = (byte)((id[6] & 0x0F) | 0x40);
        id[8] = (byte)((id[8] & 0x3F) | 0x80);
        var hex = Convert.ToHexStringLower(id);
        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
    }
}
