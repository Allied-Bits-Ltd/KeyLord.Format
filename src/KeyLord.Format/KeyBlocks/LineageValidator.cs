// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;

/// <summary>Checks that the lineage of a key block is valid. The check needs no secret and runs before any unlock.</summary>
public static class LineageValidator
{
    private static readonly byte[] ZeroDigest = new byte[32];

    /// <summary>
    /// Validates the lineage: the epochs run 1 to <c>Core.Epoch</c> without gaps, every link names the previous
    /// link's core digest (all zero for epoch 1), every signature verifies under the previous link's verify key (its own
    /// for epoch 1), and the last link matches the core's digest, verify key, <c>ReId</c> and <c>IdKeyCommit</c>.
    /// Links are taken in ascending epoch order, whatever their order in the file.
    /// </summary>
    /// <param name="vaultId">The vault identifier from the header.</param>
    /// <param name="keyBlock">The parsed key block.</param>
    /// <exception cref="VaultFormatException">A rule does not hold (<see cref="FormatError.Tampered"/>).</exception>
    public static void Validate(Id16 vaultId, KeyBlock keyBlock) => Run(vaultId, keyBlock, 0);

    /// <summary>
    /// Validates the lineage as <see cref="Validate(Id16, KeyBlock)"/> does, but skips the signatures of the links up to a pinned
    /// head when the links 1 to <c>pin.Epoch</c> are the pinned ones. The structural rules (consecutive epochs, previous core
    /// digests, the last link against the core) always run on every link.
    /// </summary>
    /// <param name="vaultId">The vault identifier from the header.</param>
    /// <param name="keyBlock">The parsed key block.</param>
    /// <param name="pin">What the trust store pinned, or null for none.</param>
    /// <returns>
    /// <see cref="LineageVerification.AfterPin"/> when the pin matched and only the links after it were verified;
    /// <see cref="LineageVerification.Full"/> when every signature was verified (no pin, a pin beyond the head, or a pinned digest that differs).
    /// </returns>
    /// <exception cref="VaultFormatException">A rule does not hold (<see cref="FormatError.Tampered"/>).</exception>
    public static LineageVerification Validate(Id16 vaultId, KeyBlock keyBlock, LineagePin? pin)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        return RunPinned(vaultId, keyBlock, pin);
    }

    /// <summary>Checks the structure of the lineage and no signature (the key block is byte-identical to a fully verified one).</summary>
    /// <param name="vaultId">The vault identifier from the header.</param>
    /// <param name="keyBlock">The parsed key block.</param>
    /// <exception cref="VaultFormatException">A structural rule does not hold (<see cref="FormatError.Tampered"/>).</exception>
    internal static void ValidateStructureOnly(Id16 vaultId, KeyBlock keyBlock)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        Run(vaultId, keyBlock, uint.MaxValue);
    }

    private static LineageVerification RunPinned(Id16 vaultId, KeyBlock keyBlock, LineagePin? pin)
    {
        var links = Structure(vaultId, keyBlock);
        var verifiedUpTo = 0u;
        if (pin is { Epoch: > 0 } && pin.Epoch <= links.Length
            && LineageDigest.Compute(vaultId, links, pin.Epoch).AsSpan().SequenceEqual(pin.LineageDigest.Span))
        {
            verifiedUpTo = pin.Epoch;
        }

        VerifySignatures(vaultId, links, verifiedUpTo);
        return verifiedUpTo == 0 ? LineageVerification.Full : LineageVerification.AfterPin;
    }

    private static void Run(Id16 vaultId, KeyBlock keyBlock, uint verifiedUpTo)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        VerifySignatures(vaultId, Structure(vaultId, keyBlock), verifiedUpTo);
    }

    /// <summary>Checks rules 1, 2, 4 and 5 and returns the links in ascending epoch order.</summary>
    private static LineageLink[] Structure(Id16 vaultId, KeyBlock keyBlock)
    {
        var core = keyBlock.Core;
        var links = keyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();

        if (links.Length == 0 || links.Length != core.Epoch)
        {
            throw Tampered("The lineage does not hold one link per epoch up to the core's epoch.");
        }

        LineageLink? previous = null;
        for (var i = 0; i < links.Length; i++)
        {
            var link = links[i];
            if (link.Epoch != (uint)(i + 1))
            {
                throw Tampered("The lineage epochs are not consecutive from 1.");
            }

            var expectedPrev = previous?.CoreDigest ?? ZeroDigest;
            if (!link.PrevCoreDigest.AsSpan().SequenceEqual(expectedPrev))
            {
                throw Tampered("A link does not name the previous core digest.");
            }

            previous = link;
        }

        var last = links[^1];
        var coreDigest = CoreDigest.Compute(vaultId, core.EncodedElement.Span);
        if (!last.CoreDigest.AsSpan().SequenceEqual(coreDigest) || !last.EpochVerifyKey.AsSpan().SequenceEqual(core.EpochVerifyKey.Span))
        {
            throw Tampered("The last link does not match the core.");
        }

        var commitsMatch = (last.IdKeyCommit, core.IdKeyCommit) switch
        {
            (null, null) => true,
            ({ } linkCommit, { } coreCommit) => linkCommit.AsSpan().SequenceEqual(coreCommit.Span),
            _ => false,
        };
        if (last.ReId != core.ReId || !commitsMatch)
        {
            throw Tampered("The last link's re-ID fields do not match the core.");
        }

        return links;
    }

    /// <summary>Verifies the signature of every link whose epoch is above <paramref name="verifiedUpTo"/>.</summary>
    private static void VerifySignatures(Id16 vaultId, LineageLink[] links, uint verifiedUpTo)
    {
        LineageLink? previous = null;
        foreach (var link in links)
        {
            if (link.Epoch > verifiedUpTo)
            {
                var message = LinkMessage.Build(
                    vaultId,
                    link.Epoch,
                    link.CoreDigest,
                    link.EpochVerifyKey,
                    link.PrevCoreDigest,
                    link.ReId,
                    link.IdKeyCommit ?? Array.Empty<byte>());
                var verifyKey = previous?.EpochVerifyKey ?? link.EpochVerifyKey;
                if (!EpochKeyPair.Verify(verifyKey, message, link.LinkSignature))
                {
                    throw Tampered("A link signature does not verify.");
                }
            }

            previous = link;
        }
    }

    private static VaultFormatException Tampered(string detail) => new(FormatError.Tampered, detail);
}
