// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Tlv;

/// <summary>A key slot in the key block core: one way to obtain the vault data key.</summary>
public abstract class Slot
{
    /// <summary>The length of <see cref="WrapNonce"/> in bytes.</summary>
    public const int WrapNonceLength = 12;

    /// <summary>The length of <see cref="WrappedVdk"/> in bytes.</summary>
    public const int WrappedVdkLength = 48;

    internal const ushort SlotIdTag = 0x0001;
    internal const ushort SlotTypeTag = 0x0002;
    internal const ushort WrapNonceTag = 0x0003;
    internal const ushort WrappedVdkTag = 0x0004;

    /// <summary>Initializes a new instance of the <see cref="Slot"/> class.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="slotType">The slot type.</param>
    /// <param name="wrapNonce">The nonce of the wrapped data key; empty while the slot is a draft.</param>
    /// <param name="wrappedVdk">The wrapped data key; empty while the slot is a draft.</param>
    /// <param name="unknownElements">The type-specific elements this reader does not understand.</param>
    private protected Slot(Id16 slotId, long slotType, ReadOnlyMemory<byte> wrapNonce, ReadOnlyMemory<byte> wrappedVdk, IReadOnlyList<TlvElement> unknownElements)
    {
        SlotId = slotId;
        SlotType = slotType;
        WrapNonce = wrapNonce;
        WrappedVdk = wrappedVdk;
        UnknownElements = unknownElements;
    }

    /// <summary>Gets the slot identifier, unique within its core.</summary>
    public Id16 SlotId { get; }

    /// <summary>Gets the slot type; see <see cref="SlotTypes"/>.</summary>
    public long SlotType { get; }

    /// <summary>Gets the 12-byte nonce used to wrap the vault data key.</summary>
    public ReadOnlyMemory<byte> WrapNonce { get; }

    /// <summary>Gets the 48-byte wrapped vault data key (ciphertext and tag).</summary>
    public ReadOnlyMemory<byte> WrappedVdk { get; }

    /// <summary>Gets the type-specific elements this reader keeps without understanding them.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; }

    /// <summary>Gets a value indicating whether this library can use the slot to obtain the vault data key.</summary>
    public abstract bool CanUnlock { get; }

    /// <summary>Gets a value indicating whether the wrap fields are set, so the slot can be encoded.</summary>
    internal bool IsWrapped => WrapNonce.Length == WrapNonceLength && WrappedVdk.Length == WrappedVdkLength;

    /// <summary>Returns the type-specific public data that the slot context covers.</summary>
    /// <returns>A new array, or null when the slot type is unknown or the slot is malformed.</returns>
    public abstract byte[]? PublicSlotData();

    /// <summary>Returns the type-specific elements to encode, unknown ones included.</summary>
    /// <returns>The elements.</returns>
    internal abstract IEnumerable<TlvElement> TypeSpecificElements();

    /// <summary>Builds the <c>Slot</c> container element.</summary>
    /// <returns>The element.</returns>
    internal TlvElement ToElement()
    {
        if (!IsWrapped)
        {
            throw new InvalidOperationException("A slot without a wrapped data key cannot be encoded.");
        }

        var children = new List<TlvElement>
        {
            TlvElement.OfId(SlotIdTag, TlvType.Uuid, SlotId),
            TlvElement.OfInt64(SlotTypeTag, SlotType),
            TlvElement.OfBytes(WrapNonceTag, WrapNonce),
            TlvElement.OfBytes(WrappedVdkTag, WrappedVdk),
        };
        children.AddRange(TypeSpecificElements());
        return TlvElement.OfContainer(KeyBlockCodec.SlotTag, children);
    }
}
