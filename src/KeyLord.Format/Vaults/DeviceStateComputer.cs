// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>The rules for the writing device's own device state: the single implementation that creation and saving share.</summary>
internal static class DeviceStateComputer
{
    /// <summary>Computes the device state a save writes.</summary>
    /// <remarks>
    /// <para>
    /// The state is regenerated from scratch: elements this reader does not know, in the body, in <c>Merged</c> entries and in
    /// introduced pairs, are not carried over, because only values a writer can recompute belong in its own state.
    /// </para>
    /// <para>
    /// Quarantined states of other devices are counted in the object count and the heads digest like every other object: their
    /// Kind is unknown, so they cannot be told from objects of another Kind.
    /// </para>
    /// </remarks>
    /// <param name="previous">The device's state before the save, or null when it has none yet.</param>
    /// <param name="epoch">The current epoch.</param>
    /// <param name="now">The save time.</param>
    /// <param name="headsAfterSave">
    /// The heads of every object after the save, the manifest excluded. Device states (Kind 6) may be included; they are left out
    /// of the digest and the count.
    /// </param>
    /// <param name="introducedThisSave">
    /// The (object, change) pairs this save introduced, in the order they were introduced, without device states.
    /// </param>
    /// <param name="deviceLabel">The device label, or null.</param>
    /// <returns>
    /// The new state: the counter advanced by one (or 1), the epoch, the save time, the heads digest and object count without
    /// device states, the <c>Merged</c> entries of <paramref name="previous"/> without unknown elements, at most 2,048
    /// introduced pairs with <c>IntroducedTruncated</c> set when more were given, and the device label; no unknown elements.
    /// </returns>
    /// <exception cref="ArgumentException">Two heads share an object identifier.</exception>
    /// <exception cref="OverflowException">The counter cannot advance.</exception>
    internal static DeviceStateBody Next(
        DeviceStateBody? previous,
        uint epoch,
        VaultTimestamp now,
        IEnumerable<(Id16 ObjectId, Id16 ChangeId, ObjectKind Kind)> headsAfterSave,
        IReadOnlyList<IntroducedPair> introducedThisSave,
        string? deviceLabel)
    {
        ArgumentNullException.ThrowIfNull(headsAfterSave);
        ArgumentNullException.ThrowIfNull(introducedThisSave);
        if (epoch == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(epoch), "Epochs start at 1.");
        }

        var heads = headsAfterSave.ToArray();
        var digest = HeadsDigest.Compute(heads);
        var objectCount = heads.LongCount(static h => h.Kind != ObjectKind.DeviceState);
        var counter = previous is null ? 1 : checked(previous.Counter + 1);
        var truncated = introducedThisSave.Count > FormatLimits.MaxIntroducedPairs;
        var introduced = introducedThisSave
            .Take(FormatLimits.MaxIntroducedPairs)
            .Select(static p => new IntroducedPair(p.Object, p.Change))
            .ToArray();
        var merged = previous?.Merged.Select(static m => new MergedEntry(m.DeviceId, m.Counter)).ToArray() ?? [];

        return new DeviceStateBody(counter, epoch, digest, objectCount, now, merged, introduced, truncated, deviceLabel);
    }
}
