// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>
/// Recovers what still parses from the plaintext of a damaged deleted-set shard. It walks the raw TLV and never throws for
/// malformed input.
/// </summary>
internal static class ShardSalvage
{
    private const ushort InfoTag = 0x0001;
    private const ushort BodyTag = 0x0002;
    private const ushort KindTag = 0x0001;
    private const ushort DeviceIdTag = 0x0003;
    private const ushort EntryTag = 0x0001;
    private const ushort ObjectIdTag = 0x0001;
    private const ushort FinalChangeIdTag = 0x0002;
    private const ushort DeletedAtTag = 0x0003;

    /// <summary>
    /// Returns every entry of the first root <c>Body</c> that parses on its own: a container with exactly one well-formed
    /// <c>ObjectId</c> (ObjectRef), <c>FinalChangeId</c> (ChangeRef) and <c>DeletedAt</c> (Timestamp), whose object identifier
    /// starts with <paramref name="shard"/>. Unknown elements are dropped. Different entries for one object resolve to the
    /// greatest by <c>DeletedAt</c>, then <c>FinalChangeId</c>, at the place of the first.
    /// </summary>
    /// <param name="plaintext">The plaintext of the damaged version, which passed AEAD.</param>
    /// <param name="shard">The shard number.</param>
    /// <returns>The entries in the order found; empty when nothing parses.</returns>
    internal static IReadOnlyList<DeletedEntry> Entries(ReadOnlySpan<byte> plaintext, byte shard)
    {
        var result = new List<DeletedEntry>();
        if (!TryFindRootContainer(plaintext, BodyTag, out var body))
        {
            return result;
        }

        var positions = new Dictionary<Id16, int>();
        var reader = new TlvReader(body);
        while (true)
        {
            TlvHeader header;
            ReadOnlySpan<byte> value;
            try
            {
                if (!reader.TryRead(out header, out value, out _))
                {
                    break;
                }
            }
            catch (VaultFormatException)
            {
                // The rest of the body does not parse; the entries found so far stand.
                break;
            }

            if (header.Tag == EntryTag
                && header.Type == TlvType.Container
                && TryParseEntry(value, out var entry)
                && FirstByte(entry.ObjectId) == shard)
            {
                if (positions.TryGetValue(entry.ObjectId, out var at))
                {
                    result[at] = DeletedEntryOrder.Greater(result[at], entry);
                }
                else
                {
                    positions[entry.ObjectId] = result.Count;
                    result.Add(entry);
                }
            }
        }

        return result;
    }

    /// <summary>Reads the Kind from the root <c>ObjectInfo</c> of a plaintext that may be malformed.</summary>
    /// <param name="plaintext">The plaintext.</param>
    /// <returns>The Kind, or null when it cannot be read.</returns>
    internal static long? Kind(ReadOnlySpan<byte> plaintext)
    {
        if (!TryFindRootContainer(plaintext, InfoTag, out var info))
        {
            return null;
        }

        long? kind = null;
        var reader = new TlvReader(info);
        try
        {
            while (reader.TryRead(out var header, out var value, out _))
            {
                if (header.Tag == KindTag)
                {
                    if (kind is not null || header.Type != TlvType.Int64)
                    {
                        return null;
                    }

                    kind = TlvValues.ReadInt64(value);
                }
            }
        }
        catch (VaultFormatException)
        {
            return null;
        }

        return kind;
    }

    /// <summary>Reads the DeviceId from the root <c>ObjectInfo</c> of a plaintext that may be malformed.</summary>
    /// <param name="plaintext">The plaintext.</param>
    /// <returns>The device identifier, or null when it cannot be read.</returns>
    internal static Id16? DeviceId(ReadOnlySpan<byte> plaintext)
    {
        if (!TryFindRootContainer(plaintext, InfoTag, out var info))
        {
            return null;
        }

        Id16? deviceId = null;
        var reader = new TlvReader(info);
        try
        {
            while (reader.TryRead(out var header, out var value, out _))
            {
                if (header.Tag == DeviceIdTag)
                {
                    if (deviceId is not null || header.Type != TlvType.Uuid || value.Length != 16)
                    {
                        return null;
                    }

                    deviceId = Id16.FromBytes(value);
                }
            }
        }
        catch (VaultFormatException)
        {
            return null;
        }

        return deviceId;
    }

    /// <summary>Finds the first root container with the given tag; root elements after it need not parse.</summary>
    private static bool TryFindRootContainer(ReadOnlySpan<byte> plaintext, ushort tag, out ReadOnlySpan<byte> value)
    {
        var reader = new TlvReader(plaintext);
        try
        {
            while (reader.TryRead(out var header, out value, out _))
            {
                if (header.Tag == tag)
                {
                    return header.Type == TlvType.Container;
                }
            }
        }
        catch (VaultFormatException)
        {
        }

        value = default;
        return false;
    }

    private static bool TryParseEntry(ReadOnlySpan<byte> children, out DeletedEntry entry)
    {
        entry = null!;
        Id16? objectId = null;
        Id16? finalChangeId = null;
        VaultTimestamp? deletedAt = null;
        var reader = new TlvReader(children);
        try
        {
            while (reader.TryRead(out var header, out var value, out _))
            {
                switch (header.Tag)
                {
                    case ObjectIdTag:
                        if (objectId is not null || header.Type != TlvType.ObjectRef)
                        {
                            return false;
                        }

                        objectId = Id16.FromBytes(value);
                        break;
                    case FinalChangeIdTag:
                        if (finalChangeId is not null || header.Type != TlvType.ChangeRef)
                        {
                            return false;
                        }

                        finalChangeId = Id16.FromBytes(value);
                        break;
                    case DeletedAtTag:
                        if (deletedAt is not null || header.Type != TlvType.Timestamp)
                        {
                            return false;
                        }

                        deletedAt = TlvValues.ReadTimestamp(value);
                        break;
                    default:
                        // Unknown elements are dropped.
                        break;
                }
            }
        }
        catch (VaultFormatException)
        {
            return false;
        }

        if (objectId is not { } id || finalChangeId is not { } change || deletedAt is not { } at)
        {
            return false;
        }

        entry = new DeletedEntry(id, change, at);
        return true;
    }

    private static byte FirstByte(Id16 id)
    {
        Span<byte> bytes = stackalloc byte[16];
        id.WriteTo(bytes);
        return bytes[0];
    }
}
