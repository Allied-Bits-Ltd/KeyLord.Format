// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Catalog;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// The fingerprints of key-bearing group parts: SHA-256 over the decoded public-key blob of an OpenSSH public-key line, and over
/// the stored value bytes of every other key-bearing part and of a public-key line that does not decode.
/// </summary>
public static class KeyFingerprint
{
    /// <summary>The length of a fingerprint in bytes.</summary>
    public const int Length = 32;

    private const string PublicKeyPart = "public_key";

    private static readonly Dictionary<FieldFormat, GroupPartDefinition[]> KeyBearing = GroupFormats.All.ToDictionary(
        static f => f.Key,
        static f => f.Value.Where(static p => p.KeyBearing).OrderBy(static p => p.PartId, StringComparer.Ordinal).ToArray());

    /// <summary>Computes the fingerprint of the value of a key-bearing part.</summary>
    /// <param name="format">The group format of the field.</param>
    /// <param name="partId">The part identifier.</param>
    /// <param name="value">The value of the part.</param>
    /// <returns>The 32-byte fingerprint.</returns>
    /// <exception cref="ArgumentException">The part is not a key-bearing part of the format, or the value is a group.</exception>
    public static byte[] Compute(FieldFormat format, string partId, FieldValue value)
    {
        ArgumentNullException.ThrowIfNull(partId);
        ArgumentNullException.ThrowIfNull(value);
        if (!IsKeyBearing(format, partId))
        {
            throw new ArgumentException("The part is not a key-bearing part of the format.", nameof(partId));
        }

        if (format == FieldFormat.SshKey && partId == PublicKeyPart && value is TextValue line && TryDecodeSshPublicKey(line.Value, out var blob))
        {
            return SHA256.HashData(blob);
        }

        return OverStoredBytes(value);
    }

    /// <summary>
    /// Decodes an OpenSSH public-key line (<c>type base64 [comment]</c>). Only ASCII space, tab, CR and LF are removed at the ends;
    /// a line that still holds CR or LF does not decode. Tokens are separated by runs of spaces and tabs only. The second token
    /// must be strict base64, and the blob's first SSH string must lie within the blob and equal the first token; nothing else in
    /// the blob is parsed. Anything else, including a line with <c>authorized_keys</c> options, does not decode.
    /// </summary>
    /// <param name="line">The line.</param>
    /// <param name="blob">The decoded public-key blob; empty when the line does not decode.</param>
    /// <returns><see langword="true"/> when the line decodes.</returns>
    public static bool TryDecodeSshPublicKey(string line, out byte[] blob)
    {
        ArgumentNullException.ThrowIfNull(line);
        blob = [];
        var text = line.AsSpan().Trim(" \t\r\n");
        if (text.ContainsAny('\r', '\n'))
        {
            return false;
        }

        if (!NextToken(ref text, out var type) || !NextToken(ref text, out var encoded))
        {
            return false;
        }

        if (!StrictBase64.TryDecode(encoded, out var decoded) || decoded.Length < 4)
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(decoded);
        if (length > (uint)(decoded.Length - 4))
        {
            return false;
        }

        var name = decoded.AsSpan(4, (int)length);
        var typeByteCount = Encoding.UTF8.GetByteCount(type);
        if (typeByteCount != name.Length)
        {
            return false;
        }

        Span<byte> typeBytes = typeByteCount <= 256 ? stackalloc byte[typeByteCount] : new byte[typeByteCount];
        Encoding.UTF8.GetBytes(type, typeBytes);
        if (!typeBytes.SequenceEqual(name))
        {
            return false;
        }

        blob = decoded;
        return true;
    }

    /// <summary>Tells whether a part of a group format is key-bearing.</summary>
    internal static bool IsKeyBearing(FieldFormat format, string partId) =>
        KeyBearing.TryGetValue(format, out var parts) && Array.Exists(parts, p => p.PartId == partId);

    /// <summary>Gets the key-bearing parts of a format, sorted by the raw bytes of their identifiers; empty for other formats.</summary>
    internal static IReadOnlyList<GroupPartDefinition> KeyBearingParts(FieldFormat format) =>
        KeyBearing.TryGetValue(format, out var parts) ? parts : [];

    /// <summary>
    /// Returns the value of a defined part of a field value: null when the field value is not a well-formed group, the part is
    /// absent, or its storage kind differs from the definition (such a part is unknown).
    /// </summary>
    internal static FieldValue? PartOf(FieldValue fieldValue, GroupPartDefinition part)
    {
        if (fieldValue is not GroupValue group)
        {
            return null;
        }

        foreach (var candidate in group.Parts)
        {
            if (candidate.PartId == part.PartId)
            {
                return candidate.Value.Kind == part.Storage ? candidate.Value : null;
            }
        }

        return null;
    }

    /// <summary>Returns the fingerprint of a key-bearing part of a field value, or null when the value has no such part.</summary>
    internal static byte[]? Of(FieldFormat format, GroupPartDefinition part, FieldValue fieldValue) =>
        PartOf(fieldValue, part) is { } value ? Compute(format, part.PartId, value) : null;

    private static bool NextToken(ref ReadOnlySpan<char> text, out ReadOnlySpan<char> token)
    {
        text = text.TrimStart(" \t");
        var end = text.IndexOfAny(' ', '\t');
        if (end < 0)
        {
            end = text.Length;
        }

        token = text[..end];
        text = text[end..];
        return token.Length > 0;
    }

    private static byte[] OverStoredBytes(FieldValue value)
    {
        switch (value)
        {
            case TextValue text:
            {
                var bytes = Encoding.UTF8.GetBytes(text.Value);
                try
                {
                    return SHA256.HashData(bytes);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }

            case BinaryValue binary:
                return SHA256.HashData(binary.Bytes.Span);
            case IntegerValue integer:
                return HashInt64(integer.Value);
            case DateValue date:
                return HashInt64(date.Value.UnixMilliseconds);
            case FlagValue flag:
                return SHA256.HashData([flag.Value ? (byte)1 : (byte)0]);
            default:
                throw new ArgumentException("A part never holds a group.", nameof(value));
        }
    }

    private static byte[] HashInt64(long value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return SHA256.HashData(bytes);
    }
}
