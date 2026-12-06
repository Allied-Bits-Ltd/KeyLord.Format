// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Text;

using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;

/// <summary>The outcome of checking a passphrase hint.</summary>
public enum HintCheck
{
    /// <summary>The hint is acceptable.</summary>
    Ok,

    /// <summary>The hint has more than 128 Unicode scalar values.</summary>
    TooLong,

    /// <summary>The hint spans more than one line.</summary>
    MultiLine,

    /// <summary>The hint contains a control, format or bidirectional control character, or an unpaired surrogate.</summary>
    ForbiddenCharacter,

    /// <summary>The hint shares too much with the passphrase or its reverse.</summary>
    TooSimilarToPassphrase,
}

/// <summary>The rules for passphrase hints that writers enforce and the way readers show them.</summary>
public static class HintText
{
    /// <summary>The longest hint in Unicode scalar values.</summary>
    public const int MaxScalars = 128;

    private const int SharedRunLength = 4;
    private const int MaxEditDistance = 2;

    /// <summary>Checks a hint against the writer rules.</summary>
    /// <param name="hint">The hint; null or empty means no hint.</param>
    /// <param name="passphrase">The passphrase, which must be valid passphrase text.</param>
    /// <returns><see cref="HintCheck.Ok"/> or the first rule the hint breaks.</returns>
    /// <exception cref="ArgumentException">The passphrase contains an unpaired surrogate.</exception>
    public static HintCheck Check(string? hint, ReadOnlySpan<char> passphrase)
    {
        if (string.IsNullOrEmpty(hint))
        {
            return HintCheck.Ok;
        }

        var scalars = 0;
        foreach (var rune in hint.EnumerateRunes())
        {
            _ = rune;
            scalars++;
        }

        if (scalars > MaxScalars)
        {
            return HintCheck.TooLong;
        }

        if (hint.AsSpan().IndexOfAny("\r\n\u2028\u2029") >= 0)
        {
            return HintCheck.MultiLine;
        }

        if (!IsWellFormed(hint))
        {
            return HintCheck.ForbiddenCharacter;
        }

        foreach (var rune in hint.EnumerateRunes())
        {
            if (DisplayText.IsUnsafe(rune))
            {
                return HintCheck.ForbiddenCharacter;
            }
        }

        return IsTooSimilar(hint, passphrase) ? HintCheck.TooSimilarToPassphrase : HintCheck.Ok;
    }

    /// <summary>Returns the hint as it is shown to the user: plain text without control, format and bidirectional control characters.</summary>
    /// <param name="hint">The hint read from a vault.</param>
    /// <returns>The text to show.</returns>
    public static string ForDisplay(string hint) => DisplayText.StripUnsafe(hint);

    private static bool IsWellFormed(string text)
    {
        var rest = text.AsSpan();
        while (!rest.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(rest, out _, out var consumed) != OperationStatus.Done)
            {
                return false;
            }

            rest = rest[consumed..];
        }

        return true;
    }

    private static bool IsTooSimilar(string hint, ReadOnlySpan<char> passphrase)
    {
        var hintScalars = Fold(hint, out var hintBuffer);
        var passphraseScalars = Fold(passphrase, out var passphraseBuffer);
        try
        {
            if (SharesRun(hintScalars, passphraseScalars))
            {
                return true;
            }

            if (Levenshtein(hintScalars, passphraseScalars) <= MaxEditDistance)
            {
                return true;
            }

            passphraseScalars.Reverse();
            return Levenshtein(hintScalars, passphraseScalars) <= MaxEditDistance;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(hintBuffer.AsSpan()));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(passphraseBuffer.AsSpan()));
        }
    }

    /// <summary>Applies NFKC and invariant lower-casing and returns the scalar values in a pinned array.</summary>
    private static Span<int> Fold(ReadOnlySpan<char> text, out int[] buffer)
    {
        var normalized = PassphraseText.NormalizeToPinned(text, NormalizationForm.FormKC, out var length);
        try
        {
            var lowered = GC.AllocateArray<char>(length, pinned: true);
            try
            {
                normalized.AsSpan(0, length).ToLowerInvariant(lowered);
                buffer = GC.AllocateArray<int>(length, pinned: true);
                var count = 0;
                foreach (var rune in ((ReadOnlySpan<char>)lowered).EnumerateRunes())
                {
                    buffer[count++] = rune.Value;
                }

                return buffer.AsSpan(0, count);
            }
            finally
            {
                PassphraseText.Wipe(lowered);
            }
        }
        finally
        {
            PassphraseText.Wipe(normalized);
        }
    }

    private static bool SharesRun(ReadOnlySpan<int> a, ReadOnlySpan<int> b)
    {
        if (a.Length < SharedRunLength || b.Length < SharedRunLength)
        {
            return false;
        }

        for (var i = 0; i <= a.Length - SharedRunLength; i++)
        {
            var window = a.Slice(i, SharedRunLength);
            for (var j = 0; j <= b.Length - SharedRunLength; j++)
            {
                if (window.SequenceEqual(b.Slice(j, SharedRunLength)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static int Levenshtein(ReadOnlySpan<int> a, ReadOnlySpan<int> b)
    {
        if (Math.Abs(a.Length - b.Length) > MaxEditDistance)
        {
            return MaxEditDistance + 1;
        }

        var previous = new int[b.Length + 1];
        var current = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++)
        {
            previous[j] = j;
        }

        for (var i = 1; i <= a.Length; i++)
        {
            current[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var substitution = previous[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1);
                current[j] = Math.Min(substitution, Math.Min(previous[j] + 1, current[j - 1] + 1));
            }

            (previous, current) = (current, previous);
        }

        return previous[b.Length];
    }
}
