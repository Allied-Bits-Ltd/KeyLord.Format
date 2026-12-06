// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Text;

using System.Globalization;
using System.Text;

/// <summary>Helpers for showing untrusted text from a vault as plain text.</summary>
public static class DisplayText
{
    /// <summary>Removes control (Cc), format (Cf) and bidirectional control characters.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The text without those characters.</returns>
    public static string StripUnsafe(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var builder = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes())
        {
            if (!IsUnsafe(rune))
            {
                builder.Append(rune.ToString());
            }
        }

        return builder.ToString();
    }

    /// <summary>Returns whether a character is a control (Cc), format (Cf) or bidirectional control character.</summary>
    /// <param name="rune">The character.</param>
    /// <returns>True for characters that must not appear in text shown to the user.</returns>
    public static bool IsUnsafe(Rune rune)
    {
        var category = Rune.GetUnicodeCategory(rune);
        if (category is UnicodeCategory.Control or UnicodeCategory.Format)
        {
            return true;
        }

        var value = rune.Value;
        return value == 0x061C
            || value is 0x200E or 0x200F
            || value is >= 0x202A and <= 0x202E
            || value is >= 0x2066 and <= 0x2069;
    }
}
