// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.TestSupport;

/// <summary>Helpers that build byte arrays for tests.</summary>
internal static class TestBytes
{
    /// <summary>Returns <paramref name="count"/> bytes counting up from <paramref name="start"/>, wrapping at 256.</summary>
    public static byte[] Seq(int start, int count)
    {
        var result = new byte[count];
        for (var i = 0; i < count; i++)
        {
            result[i] = (byte)(start + i);
        }

        return result;
    }

    /// <summary>Decodes a hexadecimal string; spaces and dashes are ignored.</summary>
    public static byte[] Hex(string hex)
    {
        return Convert.FromHexString(hex.Replace(" ", string.Empty, StringComparison.Ordinal).Replace("-", string.Empty, StringComparison.Ordinal));
    }
}
