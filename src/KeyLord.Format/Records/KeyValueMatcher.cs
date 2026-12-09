// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using KeyLord.Format.Catalog;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// Matches the old and new values of one repeated group field, so that history and key changes describe real changes rather than
/// reorderings. Values are matched one to one by their identity part (<c>ssh_key</c>: <c>public_key</c>, else
/// <c>private_key</c>; <c>x509_certificate</c>: <c>certificate</c>; <c>pkcs12</c>: <c>file</c>; never <c>chain</c>): old values
/// in order, each with the first unmatched new value whose identity fingerprint is equal. The remaining old and new values are
/// then paired in order of appearance; anything left is removed or added. A malformed group or a value of another storage kind has
/// no key-bearing parts and so no identity.
/// </summary>
internal static class KeyValueMatcher
{
    /// <summary>Pairs the values.</summary>
    /// <param name="format">The group format of the field.</param>
    /// <param name="oldValues">The values of the stored version, in order.</param>
    /// <param name="newValues">The values of the edited version, in order.</param>
    /// <returns>
    /// The pairs in a fixed order: every paired old value by old index, then every removed old value by old index (new index
    /// null), then every added new value by new index (old index null).
    /// </returns>
    public static IReadOnlyList<(int? OldIndex, int? NewIndex)> Pair(FieldFormat format, IReadOnlyList<FieldValue> oldValues, IReadOnlyList<FieldValue> newValues)
    {
        ArgumentNullException.ThrowIfNull(oldValues);
        ArgumentNullException.ThrowIfNull(newValues);
        var partner = new int?[oldValues.Count];
        var taken = new bool[newValues.Count];

        var newIdentities = newValues.Select(v => Identity(format, v)).ToArray();
        for (var i = 0; i < oldValues.Count; i++)
        {
            if (Identity(format, oldValues[i]) is not { } identity)
            {
                continue;
            }

            for (var j = 0; j < newValues.Count; j++)
            {
                if (!taken[j] && newIdentities[j] is { } candidate && candidate.AsSpan().SequenceEqual(identity))
                {
                    partner[i] = j;
                    taken[j] = true;
                    break;
                }
            }
        }

        var next = 0;
        for (var i = 0; i < oldValues.Count; i++)
        {
            if (partner[i] is not null)
            {
                continue;
            }

            while (next < newValues.Count && taken[next])
            {
                next++;
            }

            if (next == newValues.Count)
            {
                break;
            }

            partner[i] = next;
            taken[next] = true;
        }

        var result = new List<(int? OldIndex, int? NewIndex)>(oldValues.Count + newValues.Count);
        for (var i = 0; i < oldValues.Count; i++)
        {
            if (partner[i] is { } j)
            {
                result.Add((i, j));
            }
        }

        for (var i = 0; i < oldValues.Count; i++)
        {
            if (partner[i] is null)
            {
                result.Add((i, null));
            }
        }

        for (var j = 0; j < newValues.Count; j++)
        {
            if (!taken[j])
            {
                result.Add((null, j));
            }
        }

        return result;
    }

    private static byte[]? Identity(FieldFormat format, FieldValue value)
    {
        foreach (var partId in IdentityParts(format))
        {
            var definition = KeyFingerprint.KeyBearingParts(format).First(p => p.PartId == partId);
            if (KeyFingerprint.Of(format, definition, value) is { } fingerprint)
            {
                return fingerprint;
            }
        }

        return null;
    }

    private static string[] IdentityParts(FieldFormat format) => format switch
    {
        FieldFormat.SshKey => ["public_key", "private_key"],
        FieldFormat.X509Certificate => ["certificate"],
        FieldFormat.Pkcs12 => ["file"],
        _ => [],
    };
}
