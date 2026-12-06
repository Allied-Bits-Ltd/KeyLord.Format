// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Text;
using KeyLord.Format.Tlv;

/// <summary>A well-formed passphrase slot (type 1): the slot secret is Argon2id of the passphrase.</summary>
public sealed class PassphraseSlot : Slot
{
    /// <summary>The shortest salt readers accept, in bytes.</summary>
    public const int MinSaltLength = 16;

    /// <summary>The longest salt readers accept, and the length writers use, in bytes.</summary>
    public const int MaxSaltLength = 32;

    internal const ushort KdfIdTag = 0x0010;
    internal const ushort KdfSaltTag = 0x0011;
    internal const ushort MemoryKiBTag = 0x0012;
    internal const ushort IterationsTag = 0x0013;
    internal const ushort ParallelismTag = 0x0014;
    internal const ushort HintTag = 0x0015;

    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>Initializes a new instance of the <see cref="PassphraseSlot"/> class.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="kdfId">The key derivation function identifier.</param>
    /// <param name="kdfSalt">The salt, 16 to 32 bytes.</param>
    /// <param name="kdf">The Argon2id parameters.</param>
    /// <param name="hint">The passphrase hint, or null.</param>
    /// <param name="wrapNonce">The wrap nonce; empty for a draft.</param>
    /// <param name="wrappedVdk">The wrapped data key; empty for a draft.</param>
    /// <param name="unknownElements">The type-specific elements this reader does not understand.</param>
    internal PassphraseSlot(
        Id16 slotId,
        long kdfId,
        ReadOnlyMemory<byte> kdfSalt,
        KdfParameters kdf,
        string? hint,
        ReadOnlyMemory<byte> wrapNonce,
        ReadOnlyMemory<byte> wrappedVdk,
        IReadOnlyList<TlvElement> unknownElements)
        : base(slotId, SlotTypes.Passphrase, wrapNonce, wrappedVdk, unknownElements)
    {
        ArgumentNullException.ThrowIfNull(kdf);
        if (kdfSalt.Length is < MinSaltLength or > MaxSaltLength)
        {
            throw new ArgumentException("The salt must be 16 to 32 bytes.", nameof(kdfSalt));
        }

        KdfId = kdfId;
        KdfSalt = kdfSalt;
        Kdf = kdf;
        Hint = hint;
    }

    /// <summary>Gets the key derivation function identifier; see <see cref="KdfIds"/>.</summary>
    public long KdfId { get; }

    /// <summary>Gets the salt.</summary>
    public ReadOnlyMemory<byte> KdfSalt { get; }

    /// <summary>Gets the Argon2id parameters.</summary>
    public KdfParameters Kdf { get; }

    /// <summary>Gets the passphrase hint, or null. It is unauthenticated unless the vault is pinned.</summary>
    public string? Hint { get; }

    /// <summary>Gets a value indicating whether the slot uses Argon2id within the reader bounds.</summary>
    public bool IsUsable => KdfId == KdfIds.Argon2id && Kdf.IsWithinReaderBounds;

    /// <summary>Gets a value indicating whether the slot is a draft whose data key is not wrapped yet.</summary>
    public bool IsDraft => !IsWrapped;

    /// <inheritdoc/>
    public override bool CanUnlock => IsUsable && !IsDraft;

    /// <inheritdoc/>
    /// <remarks>The layout is <c>u64(KdfId) ‖ lp(KdfSalt) ‖ u64(m) ‖ u64(t) ‖ u64(p) ‖ lp(UTF-8(Hint))</c>; it does not depend on the wrap fields.</remarks>
    public override byte[] PublicSlotData()
    {
        using var builder = new ByteBuilder();
        builder.AppendU64(unchecked((ulong)KdfId));
        builder.AppendLp(KdfSalt.Span);
        builder.AppendU64(unchecked((ulong)Kdf.MemoryKiB));
        builder.AppendU64(unchecked((ulong)Kdf.Iterations));
        builder.AppendU64(unchecked((ulong)Kdf.Parallelism));
        builder.AppendLp(StrictUtf8.GetBytes(Hint ?? string.Empty));
        return builder.ToArray();
    }

    /// <summary>Creates a draft slot with Argon2id and no wrapped data key, so its slot context can be computed first.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="kdfSalt">The salt, 16 to 32 bytes.</param>
    /// <param name="kdf">The Argon2id parameters.</param>
    /// <param name="hint">The passphrase hint, or null.</param>
    /// <returns>The draft.</returns>
    internal static PassphraseSlot Draft(Id16 slotId, ReadOnlyMemory<byte> kdfSalt, KdfParameters kdf, string? hint)
        => new(slotId, KdfIds.Argon2id, kdfSalt, kdf, hint, ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty, Array.Empty<TlvElement>());

    /// <summary>Returns a copy of this slot with the wrap fields set.</summary>
    /// <param name="wrapNonce">The 12-byte nonce.</param>
    /// <param name="wrappedVdk">The 48-byte wrapped data key.</param>
    /// <returns>The wrapped slot.</returns>
    internal PassphraseSlot WithWrap(ReadOnlyMemory<byte> wrapNonce, ReadOnlyMemory<byte> wrappedVdk)
    {
        if (wrapNonce.Length != WrapNonceLength)
        {
            throw new ArgumentException("The wrap nonce must be 12 bytes.", nameof(wrapNonce));
        }

        if (wrappedVdk.Length != WrappedVdkLength)
        {
            throw new ArgumentException("The wrapped data key must be 48 bytes.", nameof(wrappedVdk));
        }

        return new PassphraseSlot(SlotId, KdfId, KdfSalt, Kdf, Hint, wrapNonce, wrappedVdk, UnknownElements);
    }

    /// <inheritdoc/>
    internal override IEnumerable<TlvElement> TypeSpecificElements()
    {
        yield return TlvElement.OfInt64(KdfIdTag, KdfId);
        yield return TlvElement.OfBytes(KdfSaltTag, KdfSalt);
        yield return TlvElement.OfInt64(MemoryKiBTag, Kdf.MemoryKiB);
        yield return TlvElement.OfInt64(IterationsTag, Kdf.Iterations);
        yield return TlvElement.OfInt64(ParallelismTag, Kdf.Parallelism);
        if (Hint is not null)
        {
            yield return TlvElement.OfString(HintTag, Hint);
        }

        foreach (var element in UnknownElements)
        {
            yield return element;
        }
    }
}
