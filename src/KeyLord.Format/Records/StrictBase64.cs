// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

/// <summary>
/// A strict base64 decoder: the RFC 4648 section 4 alphabet only, a length that is a multiple of 4, <c>=</c> only as final
/// padding (at most two), and zero unused bits. Any other character, whitespace included, fails. Unlike
/// <see cref="Convert.FromBase64String(string)"/>, it never skips whitespace.
/// </summary>
internal static class StrictBase64
{
    /// <summary>Decodes strict base64.</summary>
    /// <param name="text">The text.</param>
    /// <param name="bytes">The decoded bytes; empty on failure.</param>
    /// <returns><see langword="true"/> when the text is strict base64.</returns>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] bytes)
    {
        bytes = [];
        if (text.Length % 4 != 0)
        {
            return false;
        }

        if (text.Length == 0)
        {
            return true;
        }

        var padding = text[^1] == '=' ? (text[^2] == '=' ? 2 : 1) : 0;
        var output = new byte[((text.Length / 4) * 3) - padding];
        var written = 0;
        for (var i = 0; i < text.Length; i += 4)
        {
            var last = i + 4 == text.Length;
            var a = Value(text[i]);
            var b = Value(text[i + 1]);
            var c = last && padding == 2 ? 0 : Value(text[i + 2]);
            var d = last && padding >= 1 ? 0 : Value(text[i + 3]);
            if ((a | b | c | d) < 0)
            {
                Array.Clear(output);
                return false;
            }

            if (last && padding == 2 && (b & 0x0F) != 0)
            {
                Array.Clear(output);
                return false;
            }

            if (last && padding == 1 && (c & 0x03) != 0)
            {
                Array.Clear(output);
                return false;
            }

            var group = (a << 18) | (b << 12) | (c << 6) | d;
            output[written++] = (byte)(group >> 16);
            if (written < output.Length)
            {
                output[written++] = (byte)(group >> 8);
            }

            if (written < output.Length)
            {
                output[written++] = (byte)group;
            }
        }

        bytes = output;
        return true;
    }

    private static int Value(char c) => c switch
    {
        >= 'A' and <= 'Z' => c - 'A',
        >= 'a' and <= 'z' => c - 'a' + 26,
        >= '0' and <= '9' => c - '0' + 52,
        '+' => 62,
        '/' => 63,
        _ => -1,
    };
}
