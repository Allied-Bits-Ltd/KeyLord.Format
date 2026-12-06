// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Tlv;

/// <summary>
/// Classifies decoded slots. The common elements must be valid or the file is corrupt; the type-specific
/// elements of a known type that break its schema make only that slot unusable; the type-specific elements
/// of an unknown type are kept opaquely.
/// </summary>
internal static class SlotRegistry
{
    private const ushort CertSha256Tag = 0x0020;
    private const ushort WrapAlgTag = 0x0021;
    private const ushort EncryptedSecretTag = 0x0022;
    private const ushort EphemeralPublicKeyTag = 0x0023;
    private const ushort SpkiSha256Tag = 0x0030;
    private const ushort PgpFingerprintTag = 0x0040;
    private const ushort PgpMessageTag = 0x0041;

    private const long WrapAlgRsaOaep = 1;
    private const long WrapAlgEcdh = 2;

    private static readonly TlvSchema CommonSchema = TlvSchema.Of(
        new TlvTagRule(Slot.SlotIdTag, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(Slot.SlotTypeTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(Slot.WrapNonceTag, TlvType.Bytes, MinCount: 1) { ExactLength = Slot.WrapNonceLength },
        new TlvTagRule(Slot.WrappedVdkTag, TlvType.Bytes, MinCount: 1) { ExactLength = Slot.WrappedVdkLength });

    private static readonly TlvSchema PassphraseSchema = TlvSchema.Of(
        new TlvTagRule(PassphraseSlot.KdfIdTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(PassphraseSlot.KdfSaltTag, TlvType.Bytes, MaxLength: PassphraseSlot.MaxSaltLength, MinCount: 1),
        new TlvTagRule(PassphraseSlot.MemoryKiBTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(PassphraseSlot.IterationsTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(PassphraseSlot.ParallelismTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(PassphraseSlot.HintTag, TlvType.String, MaxLength: FormatLimits.MaxStringLength));

    private static readonly TlvSchema X509Schema = TlvSchema.Of(
        new TlvTagRule(CertSha256Tag, TlvType.Bytes, MinCount: 1) { ExactLength = 32 },
        new TlvTagRule(WrapAlgTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(EncryptedSecretTag, TlvType.Bytes),
        new TlvTagRule(EphemeralPublicKeyTag, TlvType.Bytes));

    private static readonly TlvSchema DeviceKeySchema = TlvSchema.Of(
        new TlvTagRule(SpkiSha256Tag, TlvType.Bytes, MinCount: 1) { ExactLength = 32 },
        new TlvTagRule(WrapAlgTag, TlvType.Int64, MinCount: 1),
        new TlvTagRule(EncryptedSecretTag, TlvType.Bytes),
        new TlvTagRule(EphemeralPublicKeyTag, TlvType.Bytes));

    private static readonly TlvSchema OpenPgpSchema = TlvSchema.Of(
        new TlvTagRule(PgpFingerprintTag, TlvType.Bytes, MinCount: 1) { ExactLength = 20 },
        new TlvTagRule(PgpMessageTag, TlvType.Bytes, MaxLength: FormatLimits.MaxPgpMessageLength, MinCount: 1));

    /// <summary>Classifies a decoded <c>Slot</c> container.</summary>
    /// <param name="slotElement">The container, decoded with lenient children.</param>
    /// <returns>The slot.</returns>
    /// <exception cref="VaultFormatException">A common element is missing or malformed (<see cref="FormatError.Corrupt"/>).</exception>
    public static Slot Parse(TlvElement slotElement)
    {
        var common = new List<TlvElement>(4);
        var typeSpecific = new List<TlvElement>();
        foreach (var child in slotElement.Children)
        {
            if (child.Tag is >= Slot.SlotIdTag and <= Slot.WrappedVdkTag)
            {
                common.Add(child);
            }
            else
            {
                typeSpecific.Add(child);
            }
        }

        if (!TlvDecoder.TryApply(common, CommonSchema, out var validated, out _))
        {
            throw new VaultFormatException(FormatError.Corrupt, "A slot's common elements are missing or malformed.");
        }

        TlvElement? Find(ushort tag) => validated.FirstOrDefault(e => e.Tag == tag);
        return Classify(
            Find(Slot.SlotIdTag)!.AsId(),
            Find(Slot.SlotTypeTag)!.AsInt64(),
            Find(Slot.WrapNonceTag)!.AsBytes(),
            Find(Slot.WrappedVdkTag)!.AsBytes(),
            typeSpecific);
    }

    /// <summary>Classifies a slot from its common values and type-specific elements.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="slotType">The slot type.</param>
    /// <param name="wrapNonce">The wrap nonce.</param>
    /// <param name="wrappedVdk">The wrapped data key.</param>
    /// <param name="typeSpecific">The type-specific elements.</param>
    /// <returns>A <see cref="PassphraseSlot"/> for a well-formed type 1, otherwise an <see cref="OpaqueSlot"/>.</returns>
    /// <exception cref="VaultFormatException">An element of an unknown slot type holds an invalid string (<see cref="FormatError.Corrupt"/>).</exception>
    public static Slot Classify(
        Id16 slotId,
        long slotType,
        ReadOnlyMemory<byte> wrapNonce,
        ReadOnlyMemory<byte> wrappedVdk,
        IReadOnlyList<TlvElement> typeSpecific)
    {
        var schema = slotType switch
        {
            SlotTypes.Passphrase => PassphraseSchema,
            SlotTypes.X509 => X509Schema,
            SlotTypes.DeviceKey => DeviceKeySchema,
            SlotTypes.OpenPgp => OpenPgpSchema,
            _ => null,
        };

        if (schema is null)
        {
            // Unknown slot type: the elements keep the structural and type checks; the critical-tag rule does not apply.
            if (!TlvDecoder.TryApply(typeSpecific, TlvSchema.Open, out _, out _))
            {
                throw new VaultFormatException(FormatError.Corrupt, "A slot element holds an invalid string.");
            }

            return Opaque(slotId, slotType, wrapNonce, wrappedVdk, typeSpecific, typeSpecific, false, null, null, null);
        }

        if (!TlvDecoder.TryApply(typeSpecific, schema, out var validated, out _))
        {
            return Malformed(slotId, slotType, wrapNonce, wrappedVdk, typeSpecific);
        }

        var unknown = typeSpecific.Where(e => !schema.TryGetRule(e.Tag, out _)).ToArray();
        TlvElement? Find(ushort tag) => validated.FirstOrDefault(e => e.Tag == tag);

        switch (slotType)
        {
            case SlotTypes.Passphrase:
            {
                var salt = Find(PassphraseSlot.KdfSaltTag)!.AsBytes();
                if (salt.Length < PassphraseSlot.MinSaltLength)
                {
                    return Malformed(slotId, slotType, wrapNonce, wrappedVdk, typeSpecific);
                }

                var kdf = new KdfParameters(
                    Find(PassphraseSlot.MemoryKiBTag)!.AsInt64(),
                    Find(PassphraseSlot.IterationsTag)!.AsInt64(),
                    Find(PassphraseSlot.ParallelismTag)!.AsInt64());
                return new PassphraseSlot(
                    slotId,
                    Find(PassphraseSlot.KdfIdTag)!.AsInt64(),
                    salt,
                    kdf,
                    Find(PassphraseSlot.HintTag)?.AsString(),
                    wrapNonce,
                    wrappedVdk,
                    unknown);
            }

            case SlotTypes.X509:
            case SlotTypes.DeviceKey:
            {
                var hash = Find(slotType == SlotTypes.X509 ? CertSha256Tag : SpkiSha256Tag)!.AsBytes();
                var wrapAlg = Find(WrapAlgTag)!.AsInt64();
                var encrypted = Find(EncryptedSecretTag);
                var ephemeral = Find(EphemeralPublicKeyTag);
                var secret = (encrypted, ephemeral) switch
                {
                    ({ } e, null) when wrapAlg != WrapAlgEcdh => e,
                    (null, { } p) when wrapAlg != WrapAlgRsaOaep => p,
                    _ => null,
                };
                if (secret is null)
                {
                    return Malformed(slotId, slotType, wrapNonce, wrappedVdk, typeSpecific);
                }

                using var builder = new ByteBuilder();
                builder.AppendLp(hash.Span);
                builder.AppendU64(unchecked((ulong)wrapAlg));
                builder.AppendLp(secret.AsBytes().Span);
                return Opaque(
                    slotId,
                    slotType,
                    wrapNonce,
                    wrappedVdk,
                    typeSpecific,
                    unknown,
                    false,
                    builder.ToArray(),
                    slotType == SlotTypes.X509 ? hash : null,
                    slotType == SlotTypes.DeviceKey ? hash : null);
            }

            default:
            {
                using var builder = new ByteBuilder();
                builder.AppendLp(Find(PgpFingerprintTag)!.AsBytes().Span);
                builder.AppendLp(Find(PgpMessageTag)!.AsBytes().Span);
                return Opaque(slotId, slotType, wrapNonce, wrappedVdk, typeSpecific, unknown, false, builder.ToArray(), null, null);
            }
        }
    }

    private static OpaqueSlot Malformed(
        Id16 slotId,
        long slotType,
        ReadOnlyMemory<byte> wrapNonce,
        ReadOnlyMemory<byte> wrappedVdk,
        IReadOnlyList<TlvElement> typeSpecific)
        => Opaque(slotId, slotType, wrapNonce, wrappedVdk, typeSpecific, typeSpecific, true, null, null, null);

    private static OpaqueSlot Opaque(
        Id16 slotId,
        long slotType,
        ReadOnlyMemory<byte> wrapNonce,
        ReadOnlyMemory<byte> wrappedVdk,
        IReadOnlyList<TlvElement> typeSpecific,
        IReadOnlyList<TlvElement> unknown,
        bool isMalformed,
        byte[]? publicSlotData,
        ReadOnlyMemory<byte>? certSha256,
        ReadOnlyMemory<byte>? spkiSha256)
        => new(
            slotId,
            slotType,
            wrapNonce,
            wrappedVdk,
            typeSpecific.ToArray(),
            unknown.ToArray(),
            isMalformed,
            publicSlotData,
            certSha256,
            spkiSha256);
}
