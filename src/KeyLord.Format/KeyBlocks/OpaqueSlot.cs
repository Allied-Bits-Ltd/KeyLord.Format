// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Tlv;

/// <summary>
/// A slot this library keeps but cannot unlock: a well-formed X.509, device key or OpenPGP slot, a slot of a
/// known type whose type-specific elements are malformed, or a slot of a type this reader does not know.
/// </summary>
public sealed class OpaqueSlot : Slot
{
    private readonly IReadOnlyList<TlvElement> _typeSpecific;
    private readonly byte[]? _publicSlotData;

    /// <summary>Initializes a new instance of the <see cref="OpaqueSlot"/> class.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="slotType">The slot type.</param>
    /// <param name="wrapNonce">The wrap nonce.</param>
    /// <param name="wrappedVdk">The wrapped data key.</param>
    /// <param name="typeSpecific">Every type-specific element, as given.</param>
    /// <param name="unknownElements">The type-specific elements this reader does not understand.</param>
    /// <param name="isMalformed">Whether the type-specific elements failed the schema or the value rules.</param>
    /// <param name="publicSlotData">The public slot data of a well-formed known type.</param>
    /// <param name="certSha256">The certificate hash of a well-formed X.509 slot.</param>
    /// <param name="spkiSha256">The public key hash of a well-formed device key slot.</param>
    internal OpaqueSlot(
        Id16 slotId,
        long slotType,
        ReadOnlyMemory<byte> wrapNonce,
        ReadOnlyMemory<byte> wrappedVdk,
        IReadOnlyList<TlvElement> typeSpecific,
        IReadOnlyList<TlvElement> unknownElements,
        bool isMalformed,
        byte[]? publicSlotData,
        ReadOnlyMemory<byte>? certSha256,
        ReadOnlyMemory<byte>? spkiSha256)
        : base(slotId, slotType, wrapNonce, wrappedVdk, unknownElements)
    {
        _typeSpecific = typeSpecific;
        _publicSlotData = publicSlotData;
        IsMalformed = isMalformed;
        CertSha256 = certSha256;
        SpkiSha256 = spkiSha256;
    }

    /// <summary>Gets a value indicating whether the type-specific elements break the schema of a known type (1 to 4), or break the value rules of their element types (a wrong fixed length, a Bool other than 0 or 1, an invalid string) in a slot of any type.</summary>
    public bool IsMalformed { get; }

    /// <summary>Gets a value indicating whether the slot type is one that format version 4.0 defines (1 to 4).</summary>
    public bool IsKnownType => SlotTypes.IsKnown(SlotType);

    /// <inheritdoc/>
    public override bool CanUnlock => false;

    /// <summary>Gets the SHA-256 of the certificate of a well-formed X.509 slot; otherwise null.</summary>
    internal ReadOnlyMemory<byte>? CertSha256 { get; }

    /// <summary>Gets the SHA-256 of the public key of a well-formed device key slot; otherwise null.</summary>
    internal ReadOnlyMemory<byte>? SpkiSha256 { get; }

    /// <inheritdoc/>
    public override byte[]? PublicSlotData() => (byte[]?)_publicSlotData?.Clone();

    /// <summary>Builds a slot from its parts, classified exactly as a parsed slot would be.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="slotType">The slot type; a well-formed passphrase slot is refused.</param>
    /// <param name="typeSpecificElements">The type-specific elements.</param>
    /// <param name="wrapNonce">The 12-byte wrap nonce.</param>
    /// <param name="wrappedVdk">The 48-byte wrapped data key.</param>
    /// <returns>The slot.</returns>
    internal static OpaqueSlot Create(
        Id16 slotId,
        long slotType,
        IReadOnlyList<TlvElement> typeSpecificElements,
        ReadOnlyMemory<byte> wrapNonce,
        ReadOnlyMemory<byte> wrappedVdk)
    {
        ArgumentNullException.ThrowIfNull(typeSpecificElements);
        if (wrapNonce.Length != WrapNonceLength)
        {
            throw new ArgumentException("The wrap nonce must be 12 bytes.", nameof(wrapNonce));
        }

        if (wrappedVdk.Length != WrappedVdkLength)
        {
            throw new ArgumentException("The wrapped data key must be 48 bytes.", nameof(wrappedVdk));
        }

        foreach (var element in typeSpecificElements)
        {
            if (element.Tag is >= Slot.SlotIdTag and <= Slot.WrappedVdkTag)
            {
                throw new ArgumentException("A common slot element is not type-specific.", nameof(typeSpecificElements));
            }
        }

        return SlotRegistry.Classify(slotId, slotType, wrapNonce, wrappedVdk, typeSpecificElements) as OpaqueSlot
            ?? throw new ArgumentException("A well-formed passphrase slot is not opaque.", nameof(slotType));
    }

    /// <inheritdoc/>
    internal override IEnumerable<TlvElement> TypeSpecificElements() => _typeSpecific;
}
