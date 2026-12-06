// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

/// <summary>Thrown when a vault cannot be read or written. The message is fixed per category; diagnostics are in <see cref="Detail"/>.</summary>
#pragma warning disable RCS1194 // The constructor shape is part of the public contract.
public sealed class VaultFormatException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="VaultFormatException"/> class.</summary>
    /// <param name="category">The failure category.</param>
    /// <param name="detail">A non-secret diagnostic text. It never appears in <see cref="Exception.Message"/>.</param>
    public VaultFormatException(FormatError category, string detail)
        : base(MessageFor(category))
    {
        Category = category;
        Detail = detail ?? string.Empty;
    }

    /// <summary>Gets the failure category.</summary>
    public FormatError Category { get; }

    /// <summary>Gets a non-secret diagnostic text, intended for logs and not for users.</summary>
    public string Detail { get; }

    private static string MessageFor(FormatError category) => category switch
    {
        FormatError.UnsupportedVersion => "The vault file format version is not supported.",
        FormatError.WrongCredentials => "The credentials do not open this vault.",
        FormatError.Tampered => "The vault data failed authentication.",
        FormatError.Corrupt => "The vault file is damaged or malformed.",
        FormatError.PolicyRefused => "The operation is refused by policy.",
        _ => "The vault operation failed.",
    };
}
