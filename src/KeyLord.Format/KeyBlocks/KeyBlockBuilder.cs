// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;

/// <summary>Builds the key block of a new epoch: the core, its signed lineage link and the header.</summary>
internal static class KeyBlockBuilder
{
    /// <summary>Builds and signs the key block of an epoch.</summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The new epoch, at least 1.</param>
    /// <param name="created">The creation time of the core.</param>
    /// <param name="vdk">The 32-byte vault data key of the new epoch. It is borrowed: the builder copies it for the result's keys and never disposes it.</param>
    /// <param name="createSlots">Creates the wrapped slots of the core from the epoch's context.</param>
    /// <param name="previousLinks">The links of epochs 1 to <paramref name="epoch"/> - 1; empty for a genesis.</param>
    /// <param name="previousEpochKey">The key of the previous epoch, which signs the new link; null for a genesis, whose link is self-signed.</param>
    /// <param name="reId">Whether the new epoch re-IDs the vault.</param>
    /// <param name="random">The random source of the hedged link signature.</param>
    /// <param name="formatMinor">The <c>format_minor</c> of the header.</param>
    /// <param name="flags">The header flags; the attribution flag is not allowed, because no attribution is written.</param>
    /// <returns>The key block, its header and the new epoch's keys. The caller disposes it.</returns>
    /// <exception cref="ArgumentException">The previous links or key do not continue to <paramref name="epoch"/>.</exception>
    /// <exception cref="VaultFormatException">The previous links do not form a valid lineage (<see cref="FormatError.Tampered"/>).</exception>
    internal static BuiltKeyBlock Build(
        Id16 vaultId,
        uint epoch,
        VaultTimestamp created,
        SecretBuffer vdk,
        Func<SlotBuildContext, IReadOnlyList<Slot>> createSlots,
        IReadOnlyList<LineageLink> previousLinks,
        EpochKeyPair? previousEpochKey,
        bool reId,
        IRandomSource random,
        byte formatMinor = 0,
        ushort flags = 0)
    {
        ArgumentNullException.ThrowIfNull(vdk);
        ArgumentNullException.ThrowIfNull(createSlots);
        ArgumentNullException.ThrowIfNull(previousLinks);
        ArgumentNullException.ThrowIfNull(random);
        if (epoch == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(epoch), "Epochs start at 1.");
        }

        if ((flags & VaultHeader.AttributionFlag) != 0)
        {
            throw new ArgumentException("The builder writes no attribution, so the attribution flag cannot be set.", nameof(flags));
        }

        var ordered = previousLinks.OrderBy(static l => l.Epoch).ToArray();
        if (ordered.Length != epoch - 1 || ordered.Where((l, i) => l.Epoch != (uint)(i + 1)).Any())
        {
            throw new ArgumentException("The previous links must cover epochs 1 to the previous epoch.", nameof(previousLinks));
        }

        byte[] prevCoreDigest;
        if (epoch == 1)
        {
            if (previousEpochKey is not null)
            {
                throw new ArgumentException("A genesis link is self-signed; there is no previous epoch key.", nameof(previousEpochKey));
            }

            prevCoreDigest = new byte[32];
        }
        else
        {
            ArgumentNullException.ThrowIfNull(previousEpochKey);
            var previous = ordered[^1];
            if (!previousEpochKey.PublicKey.AsSpan().SequenceEqual(previous.EpochVerifyKey))
            {
                throw new ArgumentException("The previous epoch key does not match the previous link.", nameof(previousEpochKey));
            }

            prevCoreDigest = previous.CoreDigest;
        }

        VaultKeys? keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(vdk.Span), vaultId, epoch);
        try
        {
            var evk = keys.EpochKey.PublicKey;
            var slots = createSlots(new SlotBuildContext(vaultId, epoch, evk, vdk));

            byte[]? idKeyCommit = null;
            if (reId)
            {
                using var idKey = keys.IdKey();
                idKeyCommit = KeyDerivation.IdKeyCommit(idKey.Span);
            }

            var coreElement = KeyBlockCodec.EncodeCoreElement(epoch, created, evk, slots, reId, idKeyCommit ?? Array.Empty<byte>());
            var coreDigest = CoreDigest.Compute(vaultId, coreElement);
            var link = LineageLink.Create(vaultId, epoch, coreDigest, evk, prevCoreDigest, reId, idKeyCommit, previousEpochKey ?? keys.EpochKey, random);

            var keyBlockBytes = KeyBlockCodec.Encode(coreElement, ordered.Append(link).ToArray(), attribution: null);
            var header = new VaultHeader(formatMinor, flags, vaultId, (uint)keyBlockBytes.Length);
            var keyBlock = KeyBlockCodec.Parse(keyBlockBytes, header);
            LineageValidator.Validate(vaultId, keyBlock);
            var result = new BuiltKeyBlock(header, keyBlockBytes, keyBlock, keys);
            keys = null;
            return result;
        }
        finally
        {
            keys?.Dispose();
        }
    }
}
