// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>
/// The total order of object versions: by <c>Lamport</c>, then <c>DeviceId</c>, then change identifier, compared numerically,
/// then by raw bytes. Every deterministic change with several inputs orders its <c>Ancestors</c> by it, newest first.
/// </summary>
internal static class VersionOrder
{
    /// <summary>Compares two versions.</summary>
    /// <param name="lamportA">The Lamport value of the first version.</param>
    /// <param name="deviceA">The device of the first version.</param>
    /// <param name="changeA">The change identifier of the first version.</param>
    /// <param name="lamportB">The Lamport value of the second version.</param>
    /// <param name="deviceB">The device of the second version.</param>
    /// <param name="changeB">The change identifier of the second version.</param>
    /// <returns>A negative number when the first is older, zero when the keys are equal, a positive number when it is newer.</returns>
    internal static int Compare(long lamportA, Id16 deviceA, Id16 changeA, long lamportB, Id16 deviceB, Id16 changeB)
    {
        var result = lamportA.CompareTo(lamportB);
        if (result == 0)
        {
            result = deviceA.CompareTo(deviceB);
        }

        if (result == 0)
        {
            result = changeA.CompareTo(changeB);
        }

        return Math.Sign(result);
    }

    /// <summary>
    /// Returns the change identifiers of the inputs, newest first, at most <paramref name="max"/> of them (the newest). An
    /// identifier that appears more than once is listed once, at the place of its newest occurrence.
    /// </summary>
    /// <param name="inputs">The inputs, in any order.</param>
    /// <param name="max">The most identifiers to return; 32 for <c>Ancestors</c>.</param>
    /// <returns>The change identifiers.</returns>
    internal static IReadOnlyList<Id16> NewestFirst(IEnumerable<(long Lamport, Id16 DeviceId, Id16 ChangeId)> inputs, int max = FormatLimits.MaxAncestors)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        ArgumentOutOfRangeException.ThrowIfNegative(max);
        var sorted = inputs.ToList();
        sorted.Sort(static (a, b) => Compare(b.Lamport, b.DeviceId, b.ChangeId, a.Lamport, a.DeviceId, a.ChangeId));
        var seen = new HashSet<Id16>();
        var result = new List<Id16>();
        foreach (var input in sorted)
        {
            if (result.Count == max)
            {
                break;
            }

            if (seen.Add(input.ChangeId))
            {
                result.Add(input.ChangeId);
            }
        }

        return result;
    }
}
