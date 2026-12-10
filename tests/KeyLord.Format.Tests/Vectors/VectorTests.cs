// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vectors;

using System.Collections.Concurrent;
using System.Globalization;
using System.Numerics;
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
using KeyLord.Format.Records;
using KeyLord.Format.ReId;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Text;
using KeyLord.Format.Tlv;
using KeyLord.Format.Trust;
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
    /// <summary>The order n of the P-384 base point (FIPS 186-5).</summary>
    private const string P384Order = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

    private static readonly Comparer<byte[]> ByteOrder = Comparer<byte[]>.Create(static (a, b) => a.AsSpan().SequenceCompareTo(b));

    private static readonly Lazy<T0File> T0Json = new(() => Load("t0-epoch-keys.json", VectorJsonContext.Default.T0File), LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly Lazy<T6File> T6Json = new(() => Load("t6-reid.json", VectorJsonContext.Default.T6File), LazyThreadSafetyMode.ExecutionAndPublication);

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

    [Fact]
    public void T0_RecomputesSeedsScalarAndKeys()
    {
        var file = T0Json.Value;
        var vaultId = Uuid(file.Inputs.VaultId);
        var vdk = Hex(file.Inputs.Vdk);
        var epoch = (uint)file.Inputs.Epoch;
        Assert.Equal(3u, epoch);

        var seed = Hkdf(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch key"), U32(epoch)));
        var ecSeed = HkdfEc(vdk, vaultId, Cat(Encoding.ASCII.GetBytes("KeyLord v4 epoch ecdsa"), U32(epoch)));
        Assert.Equal(seed, Hex(file.Keys.EpochSeed));
        Assert.Equal(ecSeed, Hex(file.Keys.EpochEcSeed));
        Assert.Equal(64, ecSeed.Length);

        // d = (OS2IP(seed) mod (n - 1)) + 1, with OS2IP big-endian and n the order of P-384 (FIPS 186-5).
        var n = BigInteger.Parse("0" + P384Order, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        var d = (new BigInteger(ecSeed, isUnsigned: true, isBigEndian: true) % (n - 1)) + 1;
        var scalar = new byte[48];
        var dBytes = d.ToByteArray(isUnsigned: true, isBigEndian: true);
        dBytes.CopyTo(scalar, 48 - dBytes.Length);
        Assert.Equal(scalar, Hex(file.Keys.EcScalar));

        using var ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP384, D = scalar });
        var q = ecdsa.ExportParameters(false).Q;
        var point = Cat([4], q.X!, q.Y!);
        Assert.Equal(point, Hex(file.Keys.EcPoint));
        Assert.Equal(97, point.Length);

        var mlDsaPublicKey = Hex(file.Keys.MlDsaPublicKey);
        Assert.Equal(1952, mlDsaPublicKey.Length);
        using (var pair = EpochKeyPair.FromSeeds(seed, ecSeed))
        {
            Assert.Equal(Cat(mlDsaPublicKey, point), pair.PublicKey);
        }

        if (MLDsa.IsSupported)
        {
            using var mlDsa = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed);
            Assert.Equal(mlDsaPublicKey, mlDsa.ExportMLDsaPublicKey());
        }

        Assert.Equal(Cat(mlDsaPublicKey, point), Hex(file.Keys.EpochVerifyKey));
        Assert.Equal(2049, Hex(file.Keys.EpochVerifyKey).Length);
    }

    [Fact]
    public void T0_DeterministicSignatureMatchesAndVerifies()
    {
        var file = T0Json.Value;
        var link = file.Link;
        var evk = Hex(file.Keys.EpochVerifyKey);
        var message = T0Message(file);
        Assert.Equal(message, Hex(link.Message));
        Assert.False(link.ReId);

        // The link of epoch N is signed with the key of epoch N - 1: the link is for epoch 4, signed with the epoch-3 key.
        Assert.Equal(file.Inputs.Epoch + 1, link.Epoch);
        var vaultId = Uuid(file.Inputs.VaultId);
        Assert.Equal(EpochVerifyKey(Hex(link.EvkVdk), vaultId, (uint)link.Epoch), Hex(link.Evk));
        Assert.NotEqual(evk, Hex(link.Evk));
        Assert.False(EpochKeyPair.Verify(Hex(link.Evk), message, Hex(link.DeterministicSignature)));

        var signature = Hex(link.DeterministicSignature);
        Assert.Equal(3405, signature.Length);
        Assert.True(EpochKeyPair.Verify(evk, message, signature));
        Assert.True(PlatformVerify(evk, message, signature));
        Assert.Equal(signature, Hex(file.Signatures.Single(static s => s.Name == "deterministic").Signature));

        var seed = Hex(file.Keys.EpochSeed);
        var ecSeed = Hex(file.Keys.EpochEcSeed);
        using var pair = EpochKeyPair.FromSeeds(seed, ecSeed);
        Assert.Equal(signature, pair.SignDeterministic(message));
    }

    [Fact]
    public void T0_HedgedSignatureVerifies()
    {
        var file = T0Json.Value;
        var evk = Hex(file.Keys.EpochVerifyKey);
        var message = T0Message(file);
        var hedged = Hex(file.Link.HedgedSignature);
        var deterministic = Hex(file.Link.DeterministicSignature);

        Assert.Equal(3405, hedged.Length);
        Assert.NotEqual(deterministic.AsSpan(0, 3309).ToArray(), hedged.AsSpan(0, 3309).ToArray());
        Assert.Equal(deterministic.AsSpan(3309).ToArray(), hedged.AsSpan(3309).ToArray());
        Assert.True(EpochKeyPair.Verify(evk, message, hedged));
        Assert.True(PlatformVerify(evk, message, hedged));
        Assert.True(file.Signatures.Single(static s => s.Name == "hedged").Valid);
    }

    [Fact]
    public void T0_HalfInvalidSignatures_DoNotVerify()
    {
        var file = T0Json.Value;
        var evk = Hex(file.Keys.EpochVerifyKey);
        var message = T0Message(file);
        var deterministic = Hex(file.Link.DeterministicSignature);
        Assert.Equal(4, file.Signatures.Count);
        foreach (var listed in file.Signatures)
        {
            Assert.Equal(listed.Valid, EpochKeyPair.Verify(evk, message, Hex(listed.Signature)));
        }

        var ecdsaFlipped = Hex(file.Signatures.Single(static s => s.Name == "ecdsa_half_flipped").Signature);
        Assert.Equal(deterministic.AsSpan(0, 3309).ToArray(), ecdsaFlipped.AsSpan(0, 3309).ToArray());
        Assert.Equal(deterministic[3309] ^ 1, ecdsaFlipped[3309]);
        Assert.False(EcdsaVerify(evk.AsSpan(1952).ToArray(), message, ecdsaFlipped.AsSpan(3309).ToArray()));

        var mlDsaFlipped = Hex(file.Signatures.Single(static s => s.Name == "ml_dsa_half_flipped").Signature);
        Assert.Equal(deterministic.AsSpan(3309).ToArray(), mlDsaFlipped.AsSpan(3309).ToArray());
        Assert.Equal(deterministic[0] ^ 1, mlDsaFlipped[0]);
        Assert.True(EcdsaVerify(evk.AsSpan(1952).ToArray(), message, mlDsaFlipped.AsSpan(3309).ToArray()));
        Assert.False(PlatformVerify(evk, message, mlDsaFlipped));
        Assert.False(PlatformVerify(evk, message, ecdsaFlipped));
    }

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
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

    [Fact]
    public void T5a_ClassificationMatchesListing()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        Assert.Equal(19, listing.Cases.Count);
        Assert.Single(vault.Quarantined);

        foreach (var c in listing.Cases.Where(static c => !c.Quarantined))
        {
            var record = RecordOf(vault, c);
            Assert.Equal(c.Title, record.Title);
            Assert.Equal(c.CardType, record.CardType);
            if (c.Fields.Count == 0)
            {
                continue;
            }

            Assert.Equal(c.Fields.Count, record.Fields.Count);
            var classified = RecordFieldClassifier.Classify(record, CardCatalog.Default);
            for (var i = 0; i < c.Fields.Count; i++)
            {
                var expected = c.Fields[i];
                var field = classified[i].Field;
                Assert.Equal(expected.FieldId, field.FieldId);
                Assert.Equal(expected.Storage, field.Value.Kind.ToString());
                Assert.Equal(expected.Value, ValueText(field.Value));
                Assert.Equal(Enum.Parse<FieldPlacement>(expected.Placement), classified[i].Placement);
                Assert.Equal(expected.Masked, classified[i].Masked);
                Assert.Equal(expected.Editable, classified[i].Editable);
                Assert.Equal(expected.Searchable, classified[i].Searchable);
                Assert.Equal(expected.MalformedReason, (field.Value as MalformedGroupValue)?.Reason.ToString());
                Assert.Equal(
                    expected.Parts?.Select(static p => (p.PartId, p.Storage, p.Value, p.Placement, p.Masked, p.Editable, p.Searchable)) ?? [],
                    classified[i].Parts.Select(static p => (p.Part.PartId, p.Part.Value.Kind.ToString(), ValueText(p.Part.Value), p.Placement.ToString(), p.Masked, p.Editable, p.Searchable)));
            }
        }

        // A value that breaks a restriction loads unchanged and stays on the card.
        var cvv = listing.Cases.Single(static c => c.Name == "restriction_violation");
        Assert.Equal("12345", Assert.IsType<TextValue>(RecordOf(vault, cvv).Fields.Single(static f => f.FieldId == "cvv").Value).Value);
    }

    [Fact]
    public void T5a_GroupClassificationMatchesListing()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        var group = listing.Cases.Single(static c => c.Name == "ssh_key_group");
        var field = Assert.Single(group.Fields);
        Assert.Equal(("ssh_key", "Group", "Card", true), (field.FieldId, field.Storage, field.Placement, field.Masked));
        var parts = Assert.IsType<IReadOnlyList<T5aPart>>(field.Parts, exactMatch: false);
        Assert.Equal(["comment", "passphrase", "private_key", "public_key"], parts.Select(static p => p.PartId));
        Assert.Equal([false, true, true, false], parts.Select(static p => p.Masked));
        Assert.Equal([true, false, false, true], parts.Select(static p => p.Searchable));

        var faulty = listing.Cases.Single(static c => c.Name == "group_unknown_and_wrong_kind_parts");
        var faultyParts = Assert.IsType<IReadOnlyList<T5aPart>>(Assert.Single(faulty.Fields).Parts, exactMatch: false);
        Assert.Equal(["Defined", "UnknownPart", "KindMismatch", "Defined"], faultyParts.Select(static p => p.Placement));
        Assert.Equal([false, true, true, false], faultyParts.Select(static p => p.Masked));
        Assert.Equal([true, false, false, true], faultyParts.Select(static p => p.Editable));

        foreach (var c in new[] { group, faulty })
        {
            var classified = Assert.Single(RecordFieldClassifier.Classify(RecordOf(vault, c), CardCatalog.Default));
            var listedParts = c.Fields[0].Parts!;
            Assert.Equal(listedParts.Count, classified.Parts.Count);
            for (var i = 0; i < listedParts.Count; i++)
            {
                Assert.Equal(listedParts[i].PartId, classified.Parts[i].Part.PartId);
                Assert.Equal(listedParts[i].Storage, classified.Parts[i].Part.Value.Kind.ToString());
                Assert.Equal(listedParts[i].Value, ValueText(classified.Parts[i].Part.Value));
                Assert.Equal(Enum.Parse<PartPlacement>(listedParts[i].Placement), classified.Parts[i].Placement);
                Assert.Equal(listedParts[i].Masked, classified.Parts[i].Masked);
                Assert.Equal(listedParts[i].Editable, classified.Parts[i].Editable);
                Assert.Equal(listedParts[i].Searchable, classified.Parts[i].Searchable);
            }
        }
    }

    [Fact]
    public void T5a_MalformedGroupsOpenAsUnknownFields()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        var malformed = listing.Cases.Where(static c => c.Name.StartsWith("malformed_", StringComparison.Ordinal)).ToArray();
        Assert.Equal(6, malformed.Length);

        var reasons = new List<MalformedGroupReason>();
        foreach (var c in malformed)
        {
            var record = RecordOf(vault, c);
            Assert.DoesNotContain(vault.Quarantined, q => q.ObjectId == Id16.Parse(c.ObjectId));
            foreach (var (listed, stored) in c.Fields.Zip(record.Fields))
            {
                var value = Assert.IsType<MalformedGroupValue>(stored.Value);
                Assert.Equal(listed.MalformedReason, value.Reason.ToString());
                Assert.Equal(Hex(listed.Value), value.EncodedElement.ToArray());
                Assert.Equal(0x15, Hex(listed.Value)[0]);
                Assert.Equal("OtherMalformedGroup", listed.Placement);
                Assert.True(listed.Masked);
                Assert.False(listed.Editable);
                Assert.False(listed.Searchable);
                reasons.Add(value.Reason);
            }

            foreach (var (listed, stored) in (c.CustomFields ?? []).Zip(record.CustomFields))
            {
                var value = Assert.IsType<MalformedGroupValue>(stored.Value);
                Assert.Equal(listed.MalformedReason, value.Reason.ToString());
                Assert.Equal(Hex(listed.Value), value.EncodedElement.ToArray());
                Assert.Equal((listed.Masked, listed.Searchable), RecordFieldClassifier.ClassifyCustom(stored));
                Assert.Equal((true, false), (listed.Masked, listed.Searchable));
                reasons.Add(value.Reason);
            }
        }

        Assert.Equal(
            new[]
            {
                MalformedGroupReason.DuplicatePartId,
                MalformedGroupReason.PartsOutOfOrder,
                MalformedGroupReason.NestedGroup,
                MalformedGroupReason.TooManyParts,
                MalformedGroupReason.PartValueCount,
                MalformedGroupReason.InCustomField,
            }.Order(),
            reasons.Order());
    }

    [Fact]
    public void T5a_KeyChangesAndHistoryMatchListing()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        var logged = listing.Cases.Where(static c => c.History is not null).ToArray();
        Assert.Equal(["key_swap", "comment_only_edit", "key_deleted_and_re_added"], logged.Select(static c => c.Name));
        foreach (var c in logged)
        {
            var record = RecordOf(vault, c);
            AssertKeyChanges(c.KeyChanges!, record.KeyChanges);
            Assert.Equal(c.History!.Count, record.History.Count);
            foreach (var (listed, item) in c.History.Zip(record.History))
            {
                Assert.Equal(listed.Count, item.Fields.Count);
                foreach (var (listedField, field) in listed.Zip(item.Fields))
                {
                    Assert.Equal(listedField.FieldId, field.FieldId);
                    var group = Assert.IsType<GroupValue>(field.Value);
                    Assert.Equal(listedField.Parts.Select(static p => (p.PartId, p.Storage, p.Value)), group.Parts.Select(static p => (p.PartId, p.Value.Kind.ToString(), ValueText(p.Value))));
                }
            }
        }

        // A comment-only edit of the public-key line keeps the previous line in the history and writes no key change.
        var commentOnly = logged.Single(static c => c.Name == "comment_only_edit");
        Assert.Empty(commentOnly.KeyChanges!);
        var before = commentOnly.History!.Single().Single().Parts.Single(static p => p.PartId == "public_key").Value;
        var after = commentOnly.Fields.Single().Parts!.Single(static p => p.PartId == "public_key").Value;
        Assert.NotEqual(before, after);
        Assert.Equal(SshFingerprint(before), SshFingerprint(after));

        // A deleted and re-added key is recorded part by part: removed, then added.
        var readded = logged.Single(static c => c.Name == "key_deleted_and_re_added").KeyChanges!;
        Assert.Equal(["private_key", "public_key", "private_key", "public_key"], readded.Select(static k => k.PartId));
        Assert.All(readded.Take(2), static k => Assert.Null(k.NewFingerprint));
        Assert.All(readded.Skip(2), static k => Assert.Null(k.OldFingerprint));

        // A swapped key: the fingerprints are SHA-256 of the decoded public-key blob and of the private key's stored bytes.
        var swap = logged.Single(static c => c.Name == "key_swap");
        var oldGroup = swap.History!.Single().Single().Parts;
        var newGroup = swap.Fields.Single().Parts!;
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(oldGroup.Single(static p => p.PartId == "private_key").Value))), swap.KeyChanges![0].OldFingerprint);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(newGroup.Single(static p => p.PartId == "private_key").Value))), swap.KeyChanges[0].NewFingerprint);
        Assert.Equal(SshFingerprint(oldGroup.Single(static p => p.PartId == "public_key").Value), swap.KeyChanges[1].OldFingerprint);
        Assert.Equal(SshFingerprint(newGroup.Single(static p => p.PartId == "public_key").Value), swap.KeyChanges[1].NewFingerprint);
    }

    [Fact]
    public void T5a_TrimmedRecordKeepsKeyChanges()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        var c = listing.Cases.Single(static c => c.Name == "trimmed_history");
        var record = RecordOf(vault, c);
        Assert.True(c.DroppedHistoryItems > 0);
        Assert.Equal(c.HistoryItemCount, record.History.Count);
        Assert.Equal(25, c.DroppedHistoryItems + c.HistoryItemCount);
        AssertKeyChanges(c.KeyChanges!, record.KeyChanges);
        Assert.Equal(50, record.KeyChanges.Count);

        // Every swap is in KeyChanges, as a chain of public keys, including those whose history items were dropped.
        var publicKeys = c.KeyChanges!.Where(static k => k.PartId == "public_key").ToArray();
        Assert.Equal(25, publicKeys.Length);
        for (var i = 1; i < publicKeys.Length; i++)
        {
            Assert.Equal(publicKeys[i - 1].NewFingerprint, publicKeys[i].OldFingerprint);
        }

        var held = record.History.Select(static h => Assert.IsType<GroupValue>(h.Fields.Single().Value).Parts.Single(static p => p.PartId == "public_key").Value)
            .Select(static v => SshFingerprint(Assert.IsType<TextValue>(v).Value)).ToArray();
        Assert.Equal(publicKeys.Skip(c.DroppedHistoryItems!.Value).Select(static k => k.OldFingerprint), held);
        Assert.DoesNotContain(publicKeys[0].OldFingerprint, held);

        var info = vault.Find(Id16.Parse(c.ObjectId))!.Info;
        Assert.True(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(record)).Length <= 4_194_304);
    }

    [Fact]
    public void T5a_SixtyFiveKeyChangesQuarantined()
    {
        var listing = T5aJson.Value;
        var vault = T5aVault.Value;
        var c = listing.Cases.Single(static c => c.Quarantined);
        Assert.Equal("sixty_five_key_changes", c.Name);
        var id = Id16.Parse(c.ObjectId);
        var quarantined = Assert.Single(vault.Quarantined);
        Assert.Equal(id, quarantined.ObjectId);
        Assert.True(quarantined.AuthenticationPassed);
        Assert.Null(vault.Find(id));
    }

    [Fact]
    public void T5a_KeyChangeAuditMatchesListing()
    {
        var listing = Load("t5a-key-changes.json", VectorJsonContext.Default.T5aKeyChangesFile);
        Assert.Equal(19, listing.Cases.Count);
        foreach (var c in listing.Cases)
        {
            var held = DecodeRecord(c.Held);
            var newer = DecodeRecord(c.Newer);
            var verdict = KeyChangeAudit.Compare(held, newer, CardCatalog.Default, c.Descends);
            Assert.True(c.ChangedKey == verdict.ChangedKey, c.Name);
            Assert.True(c.Alert == verdict.Alert, c.Name);
            Assert.Equal(c.ChangedParts.Select(static p => (p.FieldId, p.Index, p.PartId)), verdict.ChangedParts.Select(static p => (p.FieldId, p.ValueIndex, p.PartId)));
        }

        bool Alert(string name) => listing.Cases.Single(c => c.Name == name).Alert;
        Assert.True(Alert("descendant_without_key_change"));
        Assert.False(Alert("descendant_with_matching_entry"));
        Assert.False(Alert("concurrent_key_edits"));
        Assert.False(Alert("replay_removed_then_changed"));
        Assert.False(Alert("replay_changed_then_re_added"));
        Assert.True(Alert("replay_no_entries"));
        Assert.True(Alert("field_over_max_count"));
        Assert.True(Alert("junk_entry"));
        Assert.True(Alert("entry_for_part_that_is_not_key_bearing"));
        Assert.False(Alert("held_list_empty_newer_at_cap_after_bulk_edit"));
        Assert.False(listing.Cases.Single(static c => c.Name == "comment_only_edit_received").ChangedKey);
    }

    [Fact]
    public void T5a_FingerprintsRecomputeWithSha256()
    {
        var listing = Load("t5a-key-changes.json", VectorJsonContext.Default.T5aKeyChangesFile);
        Assert.Equal(13, listing.Fingerprints.Count);
        foreach (var c in listing.Fingerprints)
        {
            var expected = c.Decodable && c.PartId == "public_key"
                ? SshFingerprint(c.Value)
                : Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(c.Value)));
            Assert.Equal(expected, c.Fingerprint);
            Assert.Equal("ssh_key", c.Format);
            var value = new TextValue(c.Value);
            Assert.Equal(c.Decodable, KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, c.PartId, value));
            Assert.Equal(c.Fingerprint, Convert.ToHexStringLower(KeyFingerprint.Compute(FieldFormat.SshKey, c.PartId, value)));
        }

        var same = listing.Fingerprints.Where(static c => c.Name.StartsWith("public_key_", StringComparison.Ordinal) && c.Decodable && c.Name != "public_key_padded")
            .Select(static c => c.Fingerprint).Distinct().ToArray();
        Assert.Single(same);
        string[] undecodable = ["public_key_padding_removed", "public_key_unused_bits", "public_key_type_mismatch", "public_key_inner_cr", "public_key_inner_lf"];
        Assert.All(undecodable, name => Assert.False(listing.Fingerprints.Single(c => c.Name == name).Decodable));
        Assert.EndsWith("=", listing.Fingerprints.Single(static c => c.Name == "public_key_padded").Value.Split(' ')[1], StringComparison.Ordinal);
    }

    [Fact]
    public void T6_ReIdCasesRecomputeWithHmac()
    {
        var file = T6Json.Value;
        var idKey = Hex(file.Inputs.IdKey);
        Assert.Equal(32, idKey.Length);

        foreach (var c in file.Plaintexts)
        {
            var expected = Hex(c.Plaintext);
            foreach (var mapping in c.ObjectIds)
            {
                Assert.Equal(DerivedId(idKey, Cat(Encoding.ASCII.GetBytes("KLREID4"), Uuid(mapping.From))), mapping.To);
                ReplaceAll(expected, Uuid(mapping.From), Uuid(mapping.To));
            }

            foreach (var mapping in c.ChangeIds)
            {
                Assert.Equal(MapChange(idKey, Uuid(mapping.From)), Uuid(mapping.To));
                ReplaceAll(expected, Uuid(mapping.From), Uuid(mapping.To));
            }

            Assert.Equal(expected, Hex(c.Mapped));
            var plaintext = Hex(c.Plaintext);
            var mapped = Hex(c.Mapped);
            Assert.Equal(plaintext.Length, mapped.Length);
        }

        var shards = file.Shards;
        Assert.Equal(3, shards.Inputs.Count);
        AssertRebuild(idKey, shards.Inputs, shards.Rebuilt, shards.CoreCreated);
        Assert.All(shards.Rebuilt, static r => Assert.NotNull(r.EncodedBody));

        // A damaged shard on two devices: each input stands for the damaged version, and the results never share a change ID.
        var damaged = file.DamagedShard;
        Assert.Equal(2, damaged.Devices.Count);
        foreach (var device in damaged.Devices)
        {
            var input = device.Input;
            Assert.Equal(damaged.DamagedChangeId, input.ChangeId);
            Assert.Equal(device.LastValid.Lamport, input.Lamport);
            Assert.Equal(device.LastValid.ChangedAt, input.ChangedAt);
            Assert.Equal(Id16.Nil.ToString(), input.DeviceId);
            var merged = device.LastValid.Entries!.Concat(damaged.Salvaged).DistinctBy(static e => e.ObjectId).OrderBy(static e => Uuid(e.ObjectId), ByteOrder).ToArray();
            Assert.Equal(merged, input.Entries);
            AssertRebuild(idKey, [input], device.Rebuilt, damaged.CoreCreated);
        }

        Assert.NotEqual(damaged.Devices[0].Input.Lamport, damaged.Devices[1].Input.Lamport);
        Assert.Empty(damaged.Devices[0].Rebuilt.Select(static r => r.ChangeId).Intersect(damaged.Devices[1].Rebuilt.Select(static r => r.ChangeId)));

        // Never one change ID with two plaintexts, across every rebuilt shard of the file.
        var all = shards.Rebuilt.Concat(damaged.Devices.SelectMany(static d => d.Rebuilt)).Concat(file.AllShards.Rebuilt);
        foreach (var group in all.GroupBy(static r => r.ChangeId))
        {
            Assert.Single(group.Select(static r => r.InfoSha256 + r.BodySha256).Distinct());
        }

        // Identical entries under two change IDs: both devices keep the greater version by the total order.
        var versions = file.IdenticalEntries.Versions;
        Assert.Equal(2, versions.Count);
        Assert.Equal(versions[0].EncodedBody, versions[1].EncodedBody);
        Assert.NotEqual(versions[0].ChangeId, versions[1].ChangeId);
        var kept = versions.OrderByDescending(static v => v.Lamport)
            .ThenByDescending(static v => Uuid(v.DeviceId), ByteOrder)
            .ThenByDescending(static v => Uuid(v.ChangeId), ByteOrder)
            .First();
        Assert.Equal(kept.ChangeId, file.IdenticalEntries.Kept);
    }

    [Fact]
    public void T6_All256Shards_AncestorsAtMost32NewestFirst()
    {
        var file = T6Json.Value;
        var idKey = Hex(file.Inputs.IdKey);
        var all = file.AllShards;
        Assert.Equal(256, all.Inputs.Count);
        var inputs = all.Inputs.Select((input, s) => input with { Entries = RuleEntries((byte)s, all.EntriesPerShard, all.DeletedAt) }).ToArray();
        var contributions = AssertRebuild(idKey, inputs, all.Rebuilt, all.CoreCreated);
        Assert.Contains(contributions, static c => c > 32);
        Assert.All(all.Rebuilt, static r => Assert.True(r.Ancestors.Count <= 32));
        Assert.Contains(all.Rebuilt, static r => r.Ancestors.Count == 32);
        Assert.Equal(256 * all.EntriesPerShard, all.Rebuilt.Sum(static r => r.EntryCount));

        // A second copy, built by the library from the inputs in the opposite order, is identical.
        using var map = new ReIdMap((uint)file.Inputs.Epoch, SecretBuffer.CopyOf(idKey));
        var rebuilt = ShardRebuilder.Rebuild(
            inputs.Reverse().Select(static i => new ShardInput(
                Id16.Parse(i.ChangeId),
                i.Lamport,
                Id16.Parse(i.DeviceId),
                i.ChangedAt is { } t ? new VaultTimestamp(t) : null,
                i.Entries!.Select(static e => new DeletedEntry(Id16.Parse(e.ObjectId), Id16.Parse(e.FinalChangeId), new VaultTimestamp(e.DeletedAt))).ToArray())).ToArray(),
            [],
            new VaultTimestamp(all.Now),
            new VaultTimestamp(all.CoreCreated),
            map,
            new HashSet<Id16>());
        Assert.Equal(all.Rebuilt.Select(static r => (r.Shard, r.ChangeId, string.Join(',', r.Ancestors))), rebuilt.Select(static r => ((long)r.Shard, r.ChangeId.ToString(), string.Join(',', r.Ancestors))));
    }

    [Theory(DisableDiscoveryEnumeration = true)]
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

    [Theory(DisableDiscoveryEnumeration = true)]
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
        var checkedSomething = false;
        if (observed.Quarantined is { } quarantined)
        {
            checkedSomething = true;
            Assert.Equal(quarantined.Order(StringComparer.Ordinal), vault.Quarantined.Select(static q => q.ObjectId.ToString()).Order(StringComparer.Ordinal));
            Assert.All(quarantined, id => Assert.Null(vault.Find(Id16.Parse(id))));
        }
        else
        {
            Assert.Empty(vault.Quarantined);
        }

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

    [Fact]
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
        }

        var a = index.Bases.Single(static b => b.Name == "A");
        Assert.Equal("blue door", a.Hint);
        Assert.Equal(new KdfModel(19_456, 2, 1), a.Kdf);
        Assert.False(new KdfParameters(19_456, 2, 1).IsAllowedForWriters);
        var baseB = VaultFile.ReadLocked(new MemoryStream(File.ReadAllBytes(VectorPath(index.Bases.Single(static b => b.Name == "B").File))));
        Assert.Equal(2u, baseB.KeyBlock.Epoch);
        Assert.True(baseB.KeyBlock.ReId);
        Assert.Equal([2u], baseB.KeyBlock.ReIdEpochs);
    }

    [Fact]
    public void T7_BaseBIsGenuineChangeProtection()
    {
        var index = LoadT7();
        var b = index.Bases.Single(static b => b.Name == "B");
        var locked = VaultFile.ReadLocked(new MemoryStream(File.ReadAllBytes(VectorPath(b.File))));
        Assert.Equal(2u, locked.KeyBlock.Epoch);
        Assert.Equal(2, locked.KeyBlock.Links.Count);
        Assert.True(locked.KeyBlock.Links[1].ReId);
        Assert.False(locked.KeyBlock.Links[0].ReId);
        Assert.Single(locked.KeyBlock.Slots);
        var slot = locked.KeyBlock.Slots.Single();
        using var vault = locked.UnlockWithPassphrase(slot.SlotId, b.Passphrase, CachedKdf);
        Assert.Empty(vault.Quarantined);
        Assert.Equal(KdfParameters.WriterMinimum, slot.Kdf);

        // The Kind 9 object holds the epoch-2 ID key, and its commitment is the one the core and the link sign.
        var history = Assert.IsType<ReIdKeyHistoryBody>(Assert.Single(vault.Objects, static o => o.Kind == ObjectKind.ReIdKeyHistory).Body);
        var entry = Assert.Single(history.Entries);
        Assert.Equal(2u, entry.Epoch);
        var commit = SHA256.HashData(Cat(Encoding.ASCII.GetBytes("KLIDC4"), entry.IdKey.ToArray()));
        Assert.Equal(commit, vault.KeyBlock.Core.IdKeyCommit!.Value.ToArray());
        Assert.Equal(commit, locked.KeyBlock.Links[1].IdKeyCommit);

        // The epoch-recipients object lists only the kept slot, and the record survived the re-ID.
        var recipients = Assert.IsType<EpochRecipientsBody>(Assert.Single(vault.Objects, static o => o.Kind == ObjectKind.EpochRecipients).Body);
        Assert.Equal(slot.SlotId, Assert.Single(recipients.Recipients).SlotId);
        Assert.Equal("T7 record", Assert.IsType<RecordBody>(Assert.Single(vault.Objects, static o => o.Kind == ObjectKind.Record).Body).Title);
    }

    [Fact]
    public void T7_LinkSignatureEcdsaHalf_OnlyByte3309Differs()
    {
        var index = LoadT7();
        var c = index.Cases.Single(static c => c.File.EndsWith("-link-signature-ecdsa-half.klv", StringComparison.Ordinal));
        var baseBytes = File.ReadAllBytes(VectorPath(index.Bases.Single(b => b.Name == c.Base).File));
        var mutated = File.ReadAllBytes(VectorPath(c.File));
        var signature = VaultFile.ReadLocked(new MemoryStream(baseBytes)).KeyBlock.Links[0].LinkSignature;
        var start = baseBytes.AsSpan().IndexOf(signature);
        Assert.True(start > 0);
        Assert.Equal(baseBytes.Length, mutated.Length);
        var differing = Assert.Single(Enumerable.Range(0, baseBytes.Length), i => baseBytes[i] != mutated[i]);
        Assert.Equal(start + 3309, differing);
        Assert.Equal(baseBytes[differing] ^ 1, mutated[differing]);
    }

    [Fact]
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

    [Fact]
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

    private static byte[] T0Message(T0File file)
        => Cat(
            Encoding.ASCII.GetBytes("KLLINK4"),
            [4],
            Uuid(file.Inputs.VaultId),
            U32((uint)file.Link.Epoch),
            Hex(file.Link.CoreDigest),
            Hex(file.Link.Evk),
            Hex(file.Link.PrevCoreDigest),
            [file.Link.ReId ? (byte)1 : (byte)0]);

    /// <summary>Verifies both halves with the platform: ECDSA always, ML-DSA-65 when the platform has it (else the anchored library code).</summary>
    private static bool PlatformVerify(byte[] evk, byte[] message, byte[] signature)
    {
        var mlDsaKey = evk.AsSpan(0, 1952).ToArray();
        var mlDsaSignature = signature.AsSpan(0, 3309).ToArray();
        bool mlDsaValid;
        if (MLDsa.IsSupported)
        {
            using var mlDsa = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, mlDsaKey);
            mlDsaValid = mlDsa.VerifyData(message, mlDsaSignature, Encoding.ASCII.GetBytes("KeyLord v4 epoch link"));
        }
        else
        {
            mlDsaValid = MlDsa65.Verify(mlDsaKey, message, mlDsaSignature);
        }

        return EcdsaVerify(evk.AsSpan(1952).ToArray(), message, signature.AsSpan(3309).ToArray()) && mlDsaValid;
    }

    private static bool EcdsaVerify(byte[] point, byte[] message, byte[] signature)
    {
        Assert.Equal(4, point[0]);
        using var ecdsa = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = point.AsSpan(1, 48).ToArray(), Y = point.AsSpan(49, 48).ToArray() },
        });
        return ecdsa.VerifyData(message, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static RecordBody RecordOf(UnlockedVault vault, T5aCase c)
        => Assert.IsType<RecordBody>(vault.Find(Id16.Parse(c.ObjectId))!.Body);

    private static RecordBody DecodeRecord(string plaintextHex)
        => Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, ObjectPlaintextCodec.Decode(Hex(plaintextHex)).Body));

    private static string ValueText(FieldValue value) => value switch
    {
        TextValue t => t.Value,
        IntegerValue n => n.Value.ToString(CultureInfo.InvariantCulture),
        BinaryValue b => Convert.ToHexStringLower(b.Bytes.Span),
        GroupValue => string.Empty,
        MalformedGroupValue m => Convert.ToHexStringLower(m.EncodedElement.Span),
        _ => throw new InvalidOperationException(),
    };

    private static void AssertKeyChanges(IReadOnlyList<T5aKeyChange> listed, IReadOnlyList<KeyChange> stored)
        => Assert.Equal(
            listed.Select(static k => (k.FieldId, k.PartId, k.OldFingerprint, k.NewFingerprint)),
            stored.Select(static k => (
                k.FieldId,
                k.PartId,
                k.OldFingerprint is { } o ? Convert.ToHexStringLower(o.Span) : null,
                k.NewFingerprint is { } n ? Convert.ToHexStringLower(n.Span) : null)));

    /// <summary>SHA-256 of the decoded blob of an OpenSSH public-key line, parsed by hand.</summary>
    private static string SshFingerprint(string line)
    {
        var tokens = line.Trim(' ', '\t', '\r', '\n').Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        var blob = Convert.FromBase64String(tokens[1]);
        Assert.Equal(tokens[0], Encoding.ASCII.GetString(blob, 4, (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(blob)));
        return Convert.ToHexStringLower(SHA256.HashData(blob));
    }

    private static byte[] MapChange(byte[] idKey, byte[] changeId) => HMACSHA256.HashData(idKey, Cat(Encoding.ASCII.GetBytes("KLRECH4"), changeId))[..16];

    private static string IdText(byte[] id) => Id16.FromBytes(id).ToString();

    private static void ReplaceAll(byte[] bytes, byte[] from, byte[] to)
    {
        var found = false;
        for (var i = 0; i + 16 <= bytes.Length; i++)
        {
            if (bytes.AsSpan(i, 16).SequenceEqual(from))
            {
                to.CopyTo(bytes, i);
                found = true;
            }
        }

        Assert.True(found);
    }

    private static IReadOnlyList<T6Entry> RuleEntries(byte shard, int count, long deletedAt)
        => Enumerable.Range(0, count).Select(j =>
        {
            var objectId = Cat([shard], SHA256.HashData(Cat(Encoding.ASCII.GetBytes("KeyLord v4 test vector T6 entry"), [shard, (byte)j]))[..15]);
            objectId[6] = (byte)((objectId[6] & 0x0F) | 0x40);
            objectId[8] = (byte)((objectId[8] & 0x3F) | 0x80);
            var change = SHA256.HashData(Cat(Encoding.ASCII.GetBytes("KeyLord v4 test vector T6 change"), [shard, (byte)j]))[..16];
            return new T6Entry(IdText(objectId), IdText(change), deletedAt);
        }).ToArray();

    /// <summary>
    /// Rebuilds the shards by hand from the inputs and checks the listing: entries mapped and grouped by the first byte of their new
    /// identifier, Lamport, ChangedAt, Ancestors (newest 32 by the total order), the digests of the encoded elements and the change ID.
    /// </summary>
    /// <returns>The number of inputs of each rebuilt shard.</returns>
    private static int[] AssertRebuild(byte[] idKey, IReadOnlyList<T6ShardInput> inputs, IReadOnlyList<T6RebuiltShard> rebuilt, long coreCreated)
    {
        var builds = new SortedDictionary<byte, (Dictionary<string, T6Entry> Entries, Dictionary<string, (long Lamport, byte[] Device, byte[] Change, long? ChangedAt)> Inputs)>();
        foreach (var input in inputs)
        {
            var mappedChange = MapChange(idKey, Uuid(input.ChangeId));
            foreach (var entry in input.Entries!)
            {
                var objectId = Uuid(DerivedId(idKey, Cat(Encoding.ASCII.GetBytes("KLREID4"), Uuid(entry.ObjectId))));
                var mapped = new T6Entry(IdText(objectId), IdText(MapChange(idKey, Uuid(entry.FinalChangeId))), entry.DeletedAt);
                if (!builds.TryGetValue(objectId[0], out var build))
                {
                    builds[objectId[0]] = build = ([], []);
                }

                Assert.True(build.Entries.TryAdd(mapped.ObjectId, mapped));
                build.Inputs[IdText(mappedChange)] = (input.Lamport, Uuid(input.DeviceId), mappedChange, input.ChangedAt);
            }
        }

        Assert.Equal(builds.Keys.Select(static k => (long)k), rebuilt.Select(static r => r.Shard));
        var counts = new List<int>();
        foreach (var listed in rebuilt)
        {
            var (entries, sources) = builds[(byte)listed.Shard];
            counts.Add(sources.Count);
            var lamport = sources.Values.Max(static i => i.Lamport) + 1;
            var changedAt = sources.Values.Max(static i => i.ChangedAt) ?? coreCreated;
            var ancestors = sources.Values
                .OrderByDescending(static i => i.Lamport)
                .ThenByDescending(static i => i.Device, ByteOrder)
                .ThenByDescending(static i => i.Change, ByteOrder)
                .Take(32)
                .Select(static i => IdText(i.Change))
                .ToArray();
            var sorted = entries.Values.OrderBy(static e => Uuid(e.ObjectId), ByteOrder).ToArray();
            Assert.Equal(lamport, listed.Lamport);
            Assert.Equal(changedAt, listed.ChangedAt);
            Assert.Equal(ancestors, listed.Ancestors);
            Assert.Equal(sorted.Length, listed.EntryCount);
            if (listed.Entries is not null)
            {
                Assert.Equal(sorted, listed.Entries);
            }

            var info = TlvEncoder.Encode([ObjectPlaintextCodec.InfoElement(new ObjectInfo(
                ObjectKind.DeletedSetShard,
                lamport,
                Id16.Nil,
                new VaultTimestamp(changedAt),
                ancestors.Select(Id16.Parse).ToArray(),
                null,
                null,
                null))]);
            var body = TlvEncoder.Encode([BodyCodec.Encode(new DeletedSetShardBody(
                sorted.Select(static e => new DeletedEntry(Id16.Parse(e.ObjectId), Id16.Parse(e.FinalChangeId), new VaultTimestamp(e.DeletedAt))).ToArray()))]);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(info)), listed.InfoSha256);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(body)), listed.BodySha256);
            if (listed.EncodedInfo is not null)
            {
                Assert.Equal(info, Hex(listed.EncodedInfo));
                Assert.Equal(body, Hex(listed.EncodedBody!));
            }

            var changeId = HMACSHA256.HashData(
                idKey,
                Cat(
                    Encoding.ASCII.GetBytes("KLRESH4"),
                    [(byte)listed.Shard],
                    Cat(sources.Values.Select(static i => i.Change).OrderBy(static c => c, ByteOrder).ToArray()),
                    SHA256.HashData(info),
                    SHA256.HashData(body)))[..16];
            Assert.Equal(IdText(changeId), listed.ChangeId);
        }

        return [.. counts];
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

    [Fact]
    public void T8_TrustPolicyMatchesListing()
    {
        var file = Load("t8-trust.json", VectorJsonContext.Default.T8File);

        Assert.Equal(19, file.Cases.Count);
        Assert.Equal(3, file.ForkCases.Count);
        Assert.Equal(file.Cases.Count, file.Cases.Select(static c => c.Name).Distinct(StringComparer.Ordinal).Count());
        var used = file.Cases.Select(static c => c.KeyBlock).Concat(file.ForkCases.SelectMany(static f => new[] { f.First, f.Second })).ToHashSet(StringComparer.Ordinal);
        Assert.True(used.SetEquals(file.KeyBlocks.Keys), "Every stored key block is used and every used one is stored.");
        foreach (var c in file.Cases)
        {
            var summary = T8KeyBlock(file.KeyBlocks[c.KeyBlock]);
            var entry = c.Pinned is null ? null : T8Entry(c.Pinned);
            var verdict = TrustPolicy.Classify(entry, summary, new VaultTimestamp(c.Now), c.OwnCounterInFile);

            Assert.True(c.Expected.Case == verdict.Case.ToString(), $"{c.Name}: {verdict.Case}");
            Assert.True(c.Expected.Blocking.SequenceEqual(verdict.Blocking.Select(static b => b.ToString())), c.Name);
            Assert.True(c.Expected.Added.SequenceEqual(verdict.AddedSlots.Select(static s => T8Id(s.SlotId))), c.Name);
            Assert.True(c.Expected.Removed.SequenceEqual(verdict.RemovedSlots.Select(static s => T8Id(s.SlotId))), c.Name);
            Assert.True(
                c.Expected.Changed.SequenceEqual(verdict.ChangedSlots.Select(static s => new T8ChangedSlot(T8Id(s.SlotId), s.SaltChanged, s.ParametersChanged, s.HintChanged))),
                c.Name);
            Assert.True(c.Expected.EpochsSpanned == verdict.EpochsSpanned, c.Name);
            Assert.True(c.Expected.AllowsAutomaticUnlock == verdict.AllowsAutomaticUnlock, c.Name);

            // The pinned lineage digest works as a pin: a file that continues the head reads with it.
            if (verdict.Case is TrustCase.Known or TrustCase.Extended)
            {
                using var stream = new MemoryStream(Convert.FromHexString(file.KeyBlocks[c.KeyBlock]));
                Assert.Equal(summary.Epoch, VaultFile.ReadLocked(stream, TrustPolicy.PinFor(entry, null)).KeyBlock.Epoch);
            }
        }

        foreach (var f in file.ForkCases)
        {
            Assert.True(f.Default == TrustPolicy.ChooseForkDefault(T8KeyBlock(file.KeyBlocks[f.First]), T8KeyBlock(file.KeyBlocks[f.Second])), f.Name);
        }
    }

    private static KeyBlockSummary T8KeyBlock(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var header = VaultHeader.Parse(bytes.AsSpan(0, VaultHeader.Length));
        Assert.Equal(VaultHeader.Length + (long)header.KeyBlockLength, bytes.Length);
        return VaultFile.ReadLocked(new MemoryStream(bytes)).KeyBlock;
    }

    private static string T8Id(Id16 id) => id.ToString();

    private static Id16 T8ParseId(string text) => Id16.Parse(text);

    private static byte[]? T8Bytes(string? hex) => hex is null ? null : Convert.FromHexString(hex);

    private static LinkIdentity T8Identity(T8Link link)
        => new((uint)link.Epoch, T8Bytes(link.CoreDigest)!, T8Bytes(link.EpochVerifyKey)!, T8Bytes(link.PrevCoreDigest)!, link.ReId, T8Bytes(link.IdKeyCommit));

    private static TrustEntry T8Entry(T8Pinned p)
        => new(
            T8ParseId(p.VaultId),
            T8Bytes(p.Fingerprint),
            T8Identity(p.Genesis),
            T8Identity(p.Head),
            T8ParseId(p.HeadKeyBlockId),
            T8Bytes(p.LineageDigest),
            new VaultTimestamp(p.PinnedAt),
            new VaultTimestamp(p.LastCurrent),
            p.EpochLog.Select(static e => new EpochAcceptance((uint)e.Epoch, new VaultTimestamp(e.AcceptedAt))).ToArray(),
            p.Slots.Select(static s => new PinnedSlot(
                T8ParseId(s.SlotId),
                s.SlotType,
                T8Bytes(s.SlotContext),
                s.Kdf is { } k ? new KdfParameters(k.MemoryKib, k.Iterations, k.Parallelism) : null,
                T8Bytes(s.KdfSalt),
                s.Hint,
                s.Label)).ToArray(),
            p.Revoked.Select(static r => new RevokedIdentity(T8ParseId(r.SlotId), r.SlotType, (uint)r.Epoch)).ToArray(),
            p.DeviceStates.ToDictionary(static d => T8ParseId(d.Key), static d => d.Value),
            T8ParseId(p.DeviceId),
            p.UnlockedSlots.Select(T8ParseId).ToArray(),
            p.LastSlot is null ? null : T8ParseId(p.LastSlot),
            p.MaxRevision);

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
