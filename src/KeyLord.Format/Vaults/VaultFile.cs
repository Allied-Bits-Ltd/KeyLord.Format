// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>Creates and opens vault files.</summary>
public static class VaultFile
{
    /// <summary>
    /// Creates a new passphrase-protected vault in epoch 1 and writes it to <paramref name="destination"/>. Nothing is written
    /// unless the whole file could be built.
    /// </summary>
    /// <param name="spec">The passphrase slots and the vault name.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="destination">The stream to write to; it is not flushed or disposed.</param>
    /// <returns>The new vault, unlocked. The caller disposes it.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The slot count or the Argon2id parameters are not allowed.</exception>
    /// <exception cref="ArgumentException">A passphrase, hint, label, name or writer value is not allowed.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// Unicode normalization is not available (globalization invariant mode), so no key can be derived from a passphrase.
    /// </exception>
    public static UnlockedVault CreateNew(NewVaultSpec spec, WriterIdentity writer, Stream destination)
        => CreateNew(spec, writer, destination, VaultContext.Default, WriterCheckBypass.None);

    /// <summary>Creates a new vault with the given randomness, clock and writer checks.</summary>
    /// <param name="spec">The passphrase slots and the vault name.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="destination">The stream to write to.</param>
    /// <param name="context">The randomness and clock.</param>
    /// <param name="bypass">The writer checks to skip; only test vaults and published vectors skip any.</param>
    /// <returns>The new vault, unlocked.</returns>
    internal static UnlockedVault CreateNew(NewVaultSpec spec, WriterIdentity writer, Stream destination, VaultContext context, WriterCheckBypass bypass)
        => CreateNew(spec, writer, destination, context, bypass, null);

    /// <summary>Creates a new vault with the given randomness, clock, writer checks and key derivation function.</summary>
    /// <param name="spec">The passphrase slots and the vault name.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="destination">The stream to write to.</param>
    /// <param name="context">The randomness and clock.</param>
    /// <param name="bypass">The writer checks to skip.</param>
    /// <param name="deriveKey">The key derivation function of the slots; null means Argon2id.</param>
    /// <returns>The new vault, unlocked.</returns>
    internal static UnlockedVault CreateNew(
        NewVaultSpec spec,
        WriterIdentity writer,
        Stream destination,
        VaultContext context,
        WriterCheckBypass bypass,
        KdfFunction? deriveKey)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(context);
        if (!destination.CanWrite)
        {
            throw new ArgumentException("The destination is not writable.", nameof(destination));
        }

        spec.Validate(bypass);
        writer.Validate();

        var random = context.Random;
        var now = VaultTimestamp.FromDateTimeOffset(context.Time.GetUtcNow());
        var vaultId = Id16.NewUuidV4(random);
        var slotIds = NewDistinctIds(random, spec.PassphraseSlots.Count);

        BuiltKeyBlock? built;
        using (var vdk = SecretBuffer.Allocate(32))
        {
            random.Fill(vdk.Span);
            built = KeyBlockBuilder.Build(
                vaultId,
                1,
                now,
                vdk,
                c => spec.PassphraseSlots
                    .Select((slot, i) => (Slot)PassphraseSlot.Create(
                        slotIds[i],
                        slot.Passphrase,
                        slot.Hint,
                        slot.ResolvedKdf,
                        c.Vdk,
                        c.VaultId,
                        c.Epoch,
                        c.EpochVerifyKey.Span,
                        random,
                        bypass: bypass,
                        deriveKey: deriveKey))
                    .ToArray(),
                [],
                null,
                reId: false,
                random);
        }

        try
        {
            var keys = built.Keys;
            var keyBlockId = built.KeyBlock.KeyBlockId;
            var headerBytes = new byte[VaultHeader.Length];
            built.Header.WriteTo(headerBytes);

            var recipientsId = DerivedIds.EpochRecipients(keys);
            var recipients = new EpochRecipientsBody(
                built.KeyBlock.CoreDigest,
                spec.PassphraseSlots.Select((slot, i) => new RecipientEntry(slotIds[i], string.IsNullOrEmpty(slot.Label) ? null : slot.Label)).ToArray());
            var recipientsObject = Build(keys, keyBlockId, recipientsId, NewInfo(ObjectKind.EpochRecipients, writer, now), recipients, random);

            var state = DeviceStateComputer.Next(
                null,
                keys.Epoch,
                now,
                [(recipientsId, recipientsObject.ChangeId, ObjectKind.EpochRecipients)],
                [new IntroducedPair(recipientsId, recipientsObject.ChangeId)],
                writer.DeviceLabel);
            var stateObject = Build(keys, keyBlockId, DerivedIds.DeviceState(keys, writer.DeviceId), NewInfo(ObjectKind.DeviceState, writer, now), state, random);

            var objects = new[] { recipientsObject, stateObject }.OrderBy(static o => o.ObjectId).ToArray();
            var sealedObjects = objects.Select(static o => o.Sealed).ToArray();
            var manifest = VaultAssembler.BuildManifest(
                new ManifestInfo(1, now, writer.WriterName, writer.DeviceId, spec.VaultName),
                headerBytes,
                built.KeyBlockBytes,
                sealedObjects,
                []);
            var sealedManifest = VaultAssembler.SealManifest(keys, keyBlockId, manifest, random);

            VaultAssembler.Write(destination, headerBytes, built.KeyBlockBytes, sealedManifest, sealedObjects);
            var recipientInfo = RecipientBinding.Verify(built.KeyBlock.Core, recipients);
            var vault = new UnlockedVault(
                built.Header,
                headerBytes,
                built.KeyBlockBytes,
                built.KeyBlock,
                new KeyBlockSummary(built.Header, headerBytes, built.KeyBlockBytes, built.KeyBlock, LineageVerification.Full),
                keys,
                manifest,
                sealedObjects,
                objects,
                [],
                recipientInfo,
                UnlockedVault.BuildTree(objects),
                context);
            built = null;
            return vault;
        }
        finally
        {
            built?.Dispose();
        }
    }

    /// <summary>
    /// Reads the header and the key block of a vault file, exactly 32 + <c>keyblock_length</c> bytes, and validates the lineage.
    /// No private-key operation happens. The result exposes what the trust decision needs and unlocks the rest of the file.
    /// </summary>
    /// <param name="source">The file, positioned at its start. It is never disposed; keep it open and unmoved until the unlock.</param>
    /// <returns>The locked vault.</returns>
    /// <exception cref="VaultFormatException">
    /// The header or the key block is malformed or cut short (<see cref="FormatError.Corrupt"/>), uses an unsupported version
    /// (<see cref="FormatError.UnsupportedVersion"/>), or the lineage is invalid (<see cref="FormatError.Tampered"/>).
    /// </exception>
    public static LockedVault ReadLocked(Stream source) => ReadLocked(source, VaultContext.Default, null);

    /// <summary>
    /// Reads the header and the key block of a vault file as <see cref="ReadLocked(Stream)"/> does, and verifies the lineage
    /// against what a trust store pinned. Structural checks always cover every link. When the links up to the pinned head are
    /// the pinned ones, only the signatures after it are verified (<see cref="LineageVerification.AfterPin"/>); when the key
    /// block's digest equals <see cref="LineagePin.VerifiedKeyBlockDigest"/>, no signature is verified
    /// (<see cref="LineageVerification.PreviouslyVerified"/>). The result tells which case applied
    /// (<see cref="KeyBlockSummary.LineageVerification"/>); a vault that was not fully verified cannot be saved until
    /// <see cref="UnlockedVault.VerifyLineage"/> succeeds.
    /// </summary>
    /// <param name="source">The file, positioned at its start. It is never disposed; keep it open and unmoved until the unlock.</param>
    /// <param name="pin">What the trust store pinned; null verifies everything.</param>
    /// <returns>The locked vault.</returns>
    /// <exception cref="VaultFormatException">
    /// The header or the key block is malformed or cut short (<see cref="FormatError.Corrupt"/>), uses an unsupported version
    /// (<see cref="FormatError.UnsupportedVersion"/>), or the lineage is invalid (<see cref="FormatError.Tampered"/>).
    /// </exception>
    public static LockedVault ReadLocked(Stream source, LineagePin? pin) => ReadLocked(source, VaultContext.Default, pin);

    /// <summary>Reads the header and the key block of a vault file; the context is handed to the unlocked vault.</summary>
    /// <param name="source">The file, positioned at its start.</param>
    /// <param name="context">The randomness and clock of later saves.</param>
    /// <returns>The locked vault.</returns>
    internal static LockedVault ReadLocked(Stream source, VaultContext context) => ReadLocked(source, context, null);

    /// <summary>Reads the header and the key block of a vault file, verifying the lineage against a pin.</summary>
    /// <param name="source">The file, positioned at its start.</param>
    /// <param name="context">The randomness and clock of later saves.</param>
    /// <param name="pin">What the trust store pinned; null verifies everything.</param>
    /// <returns>The locked vault.</returns>
    internal static LockedVault ReadLocked(Stream source, VaultContext context, LineagePin? pin)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(context);
        if (!source.CanRead)
        {
            throw new ArgumentException("The source is not readable.", nameof(source));
        }

        var reader = new FileReader(source, 0);
        var headerBytes = reader.ReadExact(VaultHeader.Length, "the header");
        var header = VaultHeader.Parse(headerBytes);
        var keyBlockBytes = reader.ReadExact((int)header.KeyBlockLength, "the key block");
        var keyBlock = KeyBlockCodec.Parse(keyBlockBytes, header);
        LineageVerification verification;
        if (pin?.VerifiedKeyBlockDigest is { } verified && SameKeyBlock(headerBytes, keyBlockBytes, verified.Span))
        {
            LineageValidator.ValidateStructureOnly(header.VaultId, keyBlock);
            verification = LineageVerification.PreviouslyVerified;
        }
        else
        {
            verification = LineageValidator.Validate(header.VaultId, keyBlock, pin);
        }

        return new LockedVault(source, header, headerBytes, keyBlockBytes, keyBlock, context, verification);
    }

    private static bool SameKeyBlock(byte[] headerBytes, byte[] keyBlockBytes, ReadOnlySpan<byte> verifiedDigest)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(headerBytes);
        hash.AppendData(keyBlockBytes);
        return hash.GetHashAndReset().AsSpan().SequenceEqual(verifiedDigest);
    }

    private static Id16[] NewDistinctIds(IRandomSource random, int count)
    {
        var ids = new HashSet<Id16>();
        var result = new Id16[count];
        for (var i = 0; i < count; i++)
        {
            Id16 id;
            do
            {
                id = Id16.NewUuidV4(random);
            }
            while (!ids.Add(id));
            result[i] = id;
        }

        return result;
    }

    private static ObjectInfo NewInfo(ObjectKind kind, WriterIdentity writer, VaultTimestamp now)
        => new(kind, 1, writer.DeviceId, now, [], null, writer.WriterVersion, null);

    private static VaultObject Build(VaultKeys keys, Id16 keyBlockId, Id16 objectId, ObjectInfo info, IObjectBody body, IRandomSource random)
    {
        var changeId = Id16.Random(random);
        var sealedObject = VaultAssembler.SealObject(keys, keyBlockId, objectId, changeId, info, body, [], random);
        return new VaultObject(objectId, changeId, info, body, 0) { Sealed = sealedObject };
    }
}
