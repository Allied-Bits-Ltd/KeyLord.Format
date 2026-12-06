// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using System.Security.Cryptography;

/// <summary>Computes the digest of the heads of a vault that a device state records.</summary>
public static class HeadsDigest
{
    /// <summary>
    /// Computes SHA-256 over the (object identifier, change identifier) pairs of the given heads, sorted by the raw bytes of the
    /// object identifier. Device-state heads are left out.
    /// </summary>
    /// <param name="heads">The heads of all objects except the manifest.</param>
    /// <returns>The 32-byte digest.</returns>
    /// <exception cref="ArgumentException">Two heads share an object identifier.</exception>
    public static byte[] Compute(IEnumerable<(Id16 ObjectId, Id16 ChangeId, ObjectKind Kind)> heads)
    {
        ArgumentNullException.ThrowIfNull(heads);
        var all = heads.ToList();
        all.Sort(static (a, b) => a.ObjectId.CompareTo(b.ObjectId));
        for (var i = 1; i < all.Count; i++)
        {
            if (all[i].ObjectId == all[i - 1].ObjectId)
            {
                throw new ArgumentException("Two heads share an object identifier.", nameof(heads));
            }
        }

        var selected = all.Where(static h => h.Kind != ObjectKind.DeviceState).ToList();
        var buffer = new byte[selected.Count * 32];
        var offset = 0;
        foreach (var head in selected)
        {
            head.ObjectId.WriteTo(buffer.AsSpan(offset));
            head.ChangeId.WriteTo(buffer.AsSpan(offset + 16));
            offset += 32;
        }

        return SHA256.HashData(buffer);
    }
}
