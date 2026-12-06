// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Text;

using System.Text;

/// <summary>What to do with a URL taken from a vault.</summary>
public enum UrlAction
{
    /// <summary>The URL may be opened directly.</summary>
    OpenDirectly,

    /// <summary>The user must confirm before the URL is opened.</summary>
    ConfirmFirst,
}

/// <summary>Helpers that make untrusted file names and URLs from a vault safe to use.</summary>
public static class ContentSafety
{
    private const string FallbackName = "attachment";

    /// <summary>Decides whether a URL may be opened directly. Only an absolute http or https URL may.</summary>
    /// <param name="uri">The URL text.</param>
    /// <returns>The action to take.</returns>
    public static UrlAction ClassifyUrl(string uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (uri.Length == 0 || uri.Trim().Length != uri.Length || DisplayText.StripUnsafe(uri).Length != uri.Length)
        {
            return UrlAction.ConfirmFirst;
        }

        if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed) || parsed.Host.Length == 0)
        {
            return UrlAction.ConfirmFirst;
        }

        return parsed.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) || parsed.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
            ? UrlAction.OpenDirectly
            : UrlAction.ConfirmFirst;
    }

    /// <summary>
    /// Reduces an attachment name to a plain file name that is safe to create in a chosen folder: it keeps only the text after
    /// the last path separator, drops a drive prefix and any stream suffix, removes control, format and bidirectional
    /// characters, trims dots and spaces, and avoids reserved device names.
    /// </summary>
    /// <param name="name">The name as stored in the vault.</param>
    /// <returns>A file name; "attachment" when nothing usable is left.</returns>
    public static string SanitizeFileName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var result = name;
        var separator = result.LastIndexOfAny(['/', '\\']);
        if (separator >= 0)
        {
            result = result[(separator + 1)..];
        }

        if (result.Length >= 2 && result[1] == ':' && char.IsAsciiLetter(result[0]))
        {
            result = result[2..];
        }

        var colon = result.IndexOf(':', StringComparison.Ordinal);
        if (colon >= 0)
        {
            result = result[..colon];
        }

        result = DisplayText.StripUnsafe(result).Trim(['.', ' ']);
        if (result.Length == 0)
        {
            return FallbackName;
        }

        return IsReservedDeviceName(result) ? "_" + result : result;
    }

    private static bool IsReservedDeviceName(string name)
    {
        var dot = name.IndexOf('.', StringComparison.Ordinal);
        var stem = (dot >= 0 ? name[..dot] : name).TrimEnd(' ');
        if (stem.Equals("CON", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("AUX", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("NUL", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return stem.Length == 4
            && stem[3] is >= '1' and <= '9'
            && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase));
    }
}
