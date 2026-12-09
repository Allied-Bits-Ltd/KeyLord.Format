// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>
/// Wipes the byte arrays that decoding copied into decoded objects: binary field values and group parts, identifier keys and the bytes of
/// elements this reader does not know. Strings cannot be wiped.
/// </summary>
internal static class DecodedContentWiper
{
    /// <summary>Wipes the byte arrays of a decoded object. Its body is invalid afterwards.</summary>
    /// <param name="vaultObject">An object as the reader decoded it; its arrays are owned by the library.</param>
    internal static void Wipe(VaultObject vaultObject)
    {
        Wipe(vaultObject.Info.UnknownElements);
        Wipe(vaultObject.Info.AncestorsUnknownElements);
        Wipe(vaultObject.UnknownRootElements);
        Wipe(vaultObject.Body);
    }

    private static void Wipe(IObjectBody body)
    {
        switch (body)
        {
            case RecordBody record:
                Wipe(record.Fields);
                foreach (var custom in record.CustomFields)
                {
                    Wipe(custom.Value);
                    Wipe(custom.UnknownElements);
                }

                foreach (var item in record.History)
                {
                    Wipe(item.Fields);
                    Wipe(item.UnknownElements);
                }

                if (record.Expiry is { } expiry)
                {
                    Wipe(expiry.UnknownElements);
                }

                Wipe(record.HistoryUnknownElements);
                foreach (var change in record.KeyChanges)
                {
                    Wipe(change.UnknownElements);
                }

                Wipe(record.KeyChangesUnknownElements);
                break;
            case ReIdKeyHistoryBody history:
                foreach (var entry in history.Entries)
                {
                    Wipe(entry.IdKey);
                    Wipe(entry.UnknownElements);
                }

                break;
            case AttachmentBody attachment:
                Wipe(attachment.ChunkListUnknownElements);
                break;
            case UnknownBody unknown:
                Wipe(unknown.Raw);
                return;
            default:
                break;
        }

        Wipe(body.UnknownElements);
    }

    private static void Wipe(IReadOnlyList<RecordField> fields)
    {
        foreach (var field in fields)
        {
            Wipe(field.Value);
            Wipe(field.UnknownElements);
        }
    }

    private static void Wipe(FieldValue value)
    {
        switch (value)
        {
            case BinaryValue binary:
                Wipe(binary.Bytes);
                break;
            case GroupValue group:
                foreach (var part in group.Parts)
                {
                    Wipe(part.Value);
                    Wipe(part.UnknownElements);
                }

                Wipe(group.UnknownElements);
                break;
            case MalformedGroupValue malformed:
                Wipe(malformed.Raw);
                break;
            default:
                break;
        }
    }

    private static void Wipe(IReadOnlyList<TlvElement> elements)
    {
        foreach (var element in elements)
        {
            Wipe(element);
        }
    }

    private static void Wipe(TlvElement element)
    {
        if (element.Raw is { } raw)
        {
            Wipe(raw);
        }

        Wipe(element.Value);
        Wipe(element.Children);
    }

    private static void Wipe(ReadOnlyMemory<byte> data)
    {
        if (MemoryMarshal.TryGetArray(data, out var segment))
        {
            CryptographicOperations.ZeroMemory(segment.AsSpan());
        }
    }
}
