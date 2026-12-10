// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;
using KeyLord.Format.Text;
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
    /// <remarks>The layout is <c>u64(KdfId) || lp(KdfSalt) || u64(m) || u64(t) || u64(p) || lp(UTF-8(Hint))</c>; it does not depend on the wrap fields.</remarks>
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

    /// <summary>Creates a passphrase slot that wraps the vault data key under a key derived from the passphrase.</summary>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="passphrase">The passphrase.</param>
    /// <param name="hint">The hint, or null; an empty hint is written as absent.</param>
    /// <param name="kdf">The Argon2id parameters.</param>
    /// <param name="vdk">The 32-byte vault data key.</param>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the core that will hold the slot.</param>
    /// <param name="evk">The 2,049-byte epoch verify key of that core.</param>
    /// <param name="random">The random source.</param>
    /// <param name="keepSalt">An existing salt to keep (re-wrapping the same passphrase), or null to draw 32 new bytes.</param>
    /// <param name="bypass">Checks to skip; only test vaults and published vectors use anything but <see cref="WriterCheckBypass.None"/>.</param>
    /// <param name="deriveKey">The key derivation function; null means Argon2id. Tests pass a fast stand-in.</param>
    /// <returns>The wrapped slot.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The parameters are not allowed for writers.</exception>
    /// <exception cref="ArgumentException">The passphrase is not valid, the hint breaks the hint rules, or a key has the wrong length.</exception>
    internal static PassphraseSlot Create(
        Id16 slotId,
        ReadOnlySpan<char> passphrase,
        string? hint,
        KdfParameters kdf,
        SecretBuffer vdk,
        Id16 vaultId,
        uint epoch,
        ReadOnlySpan<byte> evk,
        IRandomSource random,
        ReadOnlyMemory<byte>? keepSalt = null,
        WriterCheckBypass bypass = WriterCheckBypass.None,
        KdfFunction? deriveKey = null)
    {
        ArgumentNullException.ThrowIfNull(kdf);
        ArgumentNullException.ThrowIfNull(vdk);
        ArgumentNullException.ThrowIfNull(random);
        var kdfAllowed = (bypass & WriterCheckBypass.KdfMinimum) != 0 ? kdf.IsWithinReaderBounds : kdf.IsAllowedForWriters;
        if (!kdfAllowed)
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "The Argon2id parameters are not allowed for writers.");
        }

        if (vdk.Length != 32)
        {
            throw new ArgumentException("The data key must be 32 bytes.", nameof(vdk));
        }

        if (evk.Length != FormatLimits.EpochVerifyKeyLength)
        {
            throw new ArgumentException("The epoch verify key must be 2,049 bytes.", nameof(evk));
        }

        using var material = PassphraseText.ToKeyMaterial(passphrase);
        if (string.IsNullOrEmpty(hint))
        {
            hint = null;
        }
        else if ((bypass & WriterCheckBypass.HintRules) == 0 && HintText.Check(hint, passphrase) != HintCheck.Ok)
        {
            throw new ArgumentException("The hint breaks the hint rules.", nameof(hint));
        }

        ReadOnlyMemory<byte> salt;
        if (keepSalt is { } kept)
        {
            salt = kept.ToArray();
        }
        else
        {
            var fresh = new byte[MaxSaltLength];
            random.Fill(fresh);
            salt = fresh;
        }

        var draft = Draft(slotId, salt, kdf, hint);
        using var s = (deriveKey ?? Argon2id.Derive)(material.Span, salt.Span, kdf, 32);
        return Wrap(draft, s.Span, vdk.Span, vaultId, epoch, evk, random);
    }

    /// <summary>
    /// Creates a passphrase slot from a slot secret that is already known, such as the one <see cref="TryUnwrap"/> returned:
    /// a new wrap of the vault data key with a fresh wrap nonce, and no Argon2id run.
    /// </summary>
    /// <remarks>
    /// The caller has checked the writer rules: the parameters, and the hint against the passphrase the slot secret was derived
    /// from. The slot secret must be Argon2id of that passphrase with <paramref name="kdfSalt"/> and <paramref name="kdf"/>.
    /// </remarks>
    /// <param name="slotId">The slot identifier.</param>
    /// <param name="kdfSalt">The salt the slot secret was derived with, 16 to 32 bytes.</param>
    /// <param name="kdf">The Argon2id parameters the slot secret was derived with.</param>
    /// <param name="hint">The hint, or null; an empty hint is written as absent.</param>
    /// <param name="slotSecret">The 32-byte slot secret. It is borrowed, not disposed.</param>
    /// <param name="context">The vault, epoch, epoch verify key and data key of the core that will hold the slot.</param>
    /// <param name="random">The random source of the wrap nonce.</param>
    /// <returns>The wrapped slot.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The parameters are outside the reader bounds.</exception>
    /// <exception cref="ArgumentException">The salt, a key or the epoch verify key has the wrong length.</exception>
    internal static PassphraseSlot CreateFromSecret(
        Id16 slotId,
        ReadOnlyMemory<byte> kdfSalt,
        KdfParameters kdf,
        string? hint,
        SecretBuffer slotSecret,
        SlotBuildContext context,
        IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(kdf);
        ArgumentNullException.ThrowIfNull(slotSecret);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(random);
        if (!kdf.IsWithinReaderBounds)
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "The Argon2id parameters are outside the reader bounds.");
        }

        if (slotSecret.Length != 32)
        {
            throw new ArgumentException("The slot secret must be 32 bytes.", nameof(slotSecret));
        }

        if (context.Vdk.Length != 32)
        {
            throw new ArgumentException("The data key must be 32 bytes.", nameof(context));
        }

        if (context.EpochVerifyKey.Length != FormatLimits.EpochVerifyKeyLength)
        {
            throw new ArgumentException("The epoch verify key must be 2,049 bytes.", nameof(context));
        }

        var draft = Draft(slotId, kdfSalt.ToArray(), kdf, string.IsNullOrEmpty(hint) ? null : hint);
        return Wrap(draft, slotSecret.Span, context.Vdk.Span, context.VaultId, context.Epoch, context.EpochVerifyKey.Span, random);
    }

    /// <summary>Unwraps the vault data key with a passphrase.</summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the core that holds the slot.</param>
    /// <param name="evk">The 2,049-byte epoch verify key of that core.</param>
    /// <returns>The vault data key in a pinned buffer that the caller disposes, or null when the slot cannot be used or the passphrase is wrong.</returns>
    /// <exception cref="PlatformNotSupportedException">Unicode normalization is not available (globalization invariant mode).</exception>
    internal SecretBuffer? TryUnwrapVdk(ReadOnlySpan<char> passphrase, Id16 vaultId, uint epoch, ReadOnlySpan<byte> evk)
        => TryUnwrapVdk(passphrase, vaultId, epoch, evk, Argon2id.Derive);

    /// <summary>Unwraps the vault data key with a passphrase, using the given key derivation function.</summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the core that holds the slot.</param>
    /// <param name="evk">The 2,049-byte epoch verify key of that core.</param>
    /// <param name="deriveKey">The key derivation function; it is not called for a slot that cannot be used.</param>
    /// <returns>The vault data key, or null.</returns>
    /// <exception cref="PlatformNotSupportedException">Unicode normalization is not available (globalization invariant mode).</exception>
    internal SecretBuffer? TryUnwrapVdk(ReadOnlySpan<char> passphrase, Id16 vaultId, uint epoch, ReadOnlySpan<byte> evk, KdfFunction deriveKey)
    {
        var vdk = TryUnwrap(passphrase, vaultId, epoch, evk, deriveKey, out var slotSecret);
        slotSecret?.Dispose();
        return vdk;
    }

    /// <summary>Unwraps the vault data key with a passphrase and returns the slot secret too, so the slot can be wrapped again without Argon2id.</summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the core that holds the slot.</param>
    /// <param name="evk">The 2,049-byte epoch verify key of that core.</param>
    /// <param name="deriveKey">The key derivation function; it is not called for a slot that cannot be used.</param>
    /// <param name="slotSecret">The 32-byte slot secret S in a pinned buffer that the caller disposes, or null when the result is null.</param>
    /// <returns>The vault data key in a pinned buffer that the caller disposes, or null when the slot cannot be used or the passphrase is wrong.</returns>
    /// <exception cref="PlatformNotSupportedException">Unicode normalization is not available (globalization invariant mode).</exception>
    internal SecretBuffer? TryUnwrap(
        ReadOnlySpan<char> passphrase,
        Id16 vaultId,
        uint epoch,
        ReadOnlySpan<byte> evk,
        KdfFunction deriveKey,
        out SecretBuffer? slotSecret)
    {
        ArgumentNullException.ThrowIfNull(deriveKey);
        slotSecret = null;
        if (!CanUnlock)
        {
            return null;
        }

        SecretBuffer? material = null;
        SecretBuffer? s = null;
        SecretBuffer? vdk = null;
        try
        {
            try
            {
                material = PassphraseText.ToKeyMaterial(passphrase);
            }
            catch (ArgumentException)
            {
                return null;
            }

            var context = SlotContext.Compute(vaultId, epoch, evk, this);
            s = deriveKey(material.Span, KdfSalt.Span, Kdf, 32);
            using var kek = KeyDerivation.Kek(s.Span, vaultId, context);
            vdk = SecretBuffer.Allocate(32);
            if (!Aead.TryOpen(kek.Span, WrapNonce.Span, WrappedVdk.Span, context, vdk.Span))
            {
                return null;
            }

            // Ownership passes to the caller; the finally block must not dispose these.
            (slotSecret, s) = (s, null);
            var result = vdk;
            vdk = null;
            return result;
        }
        finally
        {
            material?.Dispose();
            s?.Dispose();
            vdk?.Dispose();
        }
    }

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

    /// <summary>Wraps the vault data key into a draft under the key derived from the slot secret and the draft's slot context.</summary>
    /// <param name="draft">The draft.</param>
    /// <param name="slotSecret">The 32-byte slot secret.</param>
    /// <param name="vdk">The 32-byte vault data key.</param>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the core that will hold the slot.</param>
    /// <param name="evk">The epoch verify key of that core.</param>
    /// <param name="random">The random source of the wrap nonce.</param>
    /// <returns>The wrapped slot.</returns>
    private static PassphraseSlot Wrap(
        PassphraseSlot draft,
        ReadOnlySpan<byte> slotSecret,
        ReadOnlySpan<byte> vdk,
        Id16 vaultId,
        uint epoch,
        ReadOnlySpan<byte> evk,
        IRandomSource random)
    {
        var context = SlotContext.Compute(vaultId, epoch, evk, draft);
        var nonce = new byte[WrapNonceLength];
        random.Fill(nonce);
        using var kek = KeyDerivation.Kek(slotSecret, vaultId, context);
        var wrapped = new byte[WrappedVdkLength];
        Aead.Seal(kek.Span, nonce, vdk, context, wrapped);
        return draft.WithWrap(nonce, wrapped);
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
