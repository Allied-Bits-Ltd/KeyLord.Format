// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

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
                reId: false);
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
            var vault = new UnlockedVault(built.Header, headerBytes, built.KeyBlockBytes, built.KeyBlock, keys, manifest, sealedObjects, objects, [], context);
            built = null;
            return vault;
        }
        finally
        {
            built?.Dispose();
        }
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
