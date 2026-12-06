// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using System.Security.Cryptography;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Text;

/// <summary>Checks the epoch recipients against the slots of the core.</summary>
public static class RecipientBinding
{
    /// <summary>
    /// Verifies that there is exactly one entry per slot and that each entry matches its slot: the implied type for slots of a known type,
    /// and the hash of the certificate or public key for well-formed X.509 and device-key slots. Slots of an unknown type
    /// skip the type check, malformed slots skip the hash check, and OpenPGP identities are not verified.
    /// This method does not compare the body's CoreDigest with the core; the caller checks that first.
    /// </summary>
    /// <param name="core">The core of the epoch.</param>
    /// <param name="body">The epoch recipients.</param>
    /// <returns>One item per slot, in slot order.</returns>
    /// <exception cref="VaultFormatException">An entry is missing, extra, or does not match its slot (<see cref="FormatError.Tampered"/>).</exception>
    public static IReadOnlyList<RecipientInfo> Verify(KeyBlockCore core, EpochRecipientsBody body)
    {
        ArgumentNullException.ThrowIfNull(core);
        ArgumentNullException.ThrowIfNull(body);

        var entries = new Dictionary<Id16, RecipientEntry>(body.Recipients.Count);
        foreach (var entry in body.Recipients)
        {
            if (!entries.TryAdd(entry.SlotId, entry))
            {
                throw Tampered();
            }
        }

        if (entries.Count != core.Slots.Count)
        {
            throw Tampered();
        }

        var seen = new HashSet<Id16>();
        var result = new List<RecipientInfo>(core.Slots.Count);
        foreach (var slot in core.Slots)
        {
            if (!entries.TryGetValue(slot.SlotId, out var entry) || !seen.Add(slot.SlotId))
            {
                throw Tampered();
            }

            result.Add(new RecipientInfo(
                slot.SlotId,
                slot.SlotType,
                entry.Label is null ? null : DisplayText.StripUnsafe(entry.Label),
                Check(slot, entry)));
        }

        return result;
    }

    private static bool Check(Slot slot, RecipientEntry entry)
    {
        if (slot is PassphraseSlot)
        {
            if (entry.ImpliedSlotType != SlotTypes.Passphrase)
            {
                throw Tampered();
            }

            return true;
        }

        if (slot is not OpaqueSlot opaque || !opaque.IsKnownType)
        {
            return false;
        }

        if (entry.ImpliedSlotType != slot.SlotType)
        {
            throw Tampered();
        }

        if (opaque.IsMalformed)
        {
            return false;
        }

        return slot.SlotType switch
        {
            SlotTypes.X509 => RequireHash(entry.Certificate, opaque.CertSha256),
            SlotTypes.DeviceKey => RequireHash(entry.PublicKey, opaque.SpkiSha256),
            _ => false,
        };
    }

    private static bool RequireHash(ReadOnlyMemory<byte>? material, ReadOnlyMemory<byte>? expected)
    {
        if (material is not { } value
            || expected is not { } hash
            || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(value.Span), hash.Span))
        {
            throw Tampered();
        }

        return true;
    }

    private static VaultFormatException Tampered() => new(FormatError.Tampered, "The epoch recipients do not match the key slots.");
}
