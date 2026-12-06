// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Buffers;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

/// <summary>Turns a typed passphrase into the key material that the key derivation function consumes.</summary>
public static class PassphraseText
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>Checks that text normalization works, which it does not in globalization invariant mode.</summary>
    /// <exception cref="PlatformNotSupportedException">Normalization is not available on this platform or in this configuration.</exception>
    public static void EnsureNormalizationAvailable()
    {
        if (!string.Equals("e\u0301".Normalize(), "\u00E9", StringComparison.Ordinal))
        {
            throw new PlatformNotSupportedException("Unicode normalization is not available (globalization invariant mode?); keys cannot be derived.");
        }
    }

    /// <summary>Normalizes a passphrase to NFC and encodes it as strict UTF-8. The text is never trimmed.</summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <returns>The UTF-8 bytes in a pinned buffer. The caller disposes it.</returns>
    /// <exception cref="ArgumentException">The passphrase is empty, contains an unpaired surrogate, or contains an unassigned code point. A passphrase made only of whitespace is accepted.</exception>
    /// <exception cref="PlatformNotSupportedException">Normalization is not available.</exception>
    public static SecretBuffer ToKeyMaterial(ReadOnlySpan<char> passphrase)
    {
        EnsureNormalizationAvailable();
        if (passphrase.IsEmpty)
        {
            throw new ArgumentException("The passphrase must not be empty.", nameof(passphrase));
        }

        var normalized = NormalizeToPinned(passphrase, NormalizationForm.FormC, out var length);
        try
        {
            var text = normalized.AsSpan(0, length);
            foreach (var rune in text.EnumerateRunes())
            {
                if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.OtherNotAssigned)
                {
                    throw new ArgumentException("The passphrase contains an unassigned code point.", nameof(passphrase));
                }
            }

            var buffer = SecretBuffer.Allocate(StrictUtf8.GetByteCount(text));
            try
            {
                StrictUtf8.GetBytes(text, buffer.Span);
                return buffer;
            }
            catch
            {
                buffer.Dispose();
                throw;
            }
        }
        finally
        {
            Wipe(normalized);
        }
    }

    /// <summary>
    /// Normalizes text into a pinned character array. The caller wipes the array with <see cref="Wipe(char[])"/>.
    /// </summary>
    /// <param name="text">The text.</param>
    /// <param name="form">The normalization form.</param>
    /// <param name="length">The number of characters used in the returned array.</param>
    /// <returns>The pinned array, possibly longer than <paramref name="length"/>.</returns>
    /// <exception cref="ArgumentException">The text contains an unpaired surrogate.</exception>
    internal static char[] NormalizeToPinned(ReadOnlySpan<char> text, NormalizationForm form, out int length)
    {
        RequireWellFormed(text);
        var size = Math.Max(16, (text.Length * 2) + 16);
        while (true)
        {
            var buffer = GC.AllocateArray<char>(size, pinned: true);
            if (text.TryNormalize(buffer, out var written, form))
            {
                length = written;
                return buffer;
            }

            Wipe(buffer);
            size = checked(size * 2);
        }
    }

    /// <summary>Overwrites a character array with zeros.</summary>
    /// <param name="chars">The array.</param>
    internal static void Wipe(char[] chars) => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(chars.AsSpan()));

    private static void RequireWellFormed(ReadOnlySpan<char> text)
    {
        var rest = text;
        while (!rest.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(rest, out _, out var consumed) != OperationStatus.Done)
            {
                throw new ArgumentException("The text contains an unpaired surrogate.", nameof(text));
            }

            rest = rest[consumed..];
        }
    }
}
