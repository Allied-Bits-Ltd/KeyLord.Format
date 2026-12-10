// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Text;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Text;

/// <summary>What a new vault is created with.</summary>
/// <param name="PassphraseSlots">The passphrase slots, 1 to 32.</param>
/// <param name="VaultName">An optional vault name, stored encrypted in the manifest.</param>
public sealed record NewVaultSpec(IReadOnlyList<PassphraseSlotSpec> PassphraseSlots, string? VaultName = null)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("PassphraseSlots = ").Append(PassphraseSlots?.Count ?? 0).Append(", VaultNameLength = ").Append(VaultName?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>Checks the specification before any key derivation runs.</summary>
    /// <param name="bypass">The writer checks to skip.</param>
    /// <exception cref="ArgumentException">The specification is not valid.</exception>
    internal void Validate(WriterCheckBypass bypass)
    {
        ArgumentNullException.ThrowIfNull(PassphraseSlots, nameof(PassphraseSlots));
        if (PassphraseSlots.Count is 0 or > FormatLimits.MaxSlots)
        {
            throw new ArgumentOutOfRangeException(nameof(PassphraseSlots), "A vault has 1 to 32 slots.");
        }

        foreach (var slot in PassphraseSlots)
        {
            ArgumentNullException.ThrowIfNull(slot, nameof(PassphraseSlots));
            slot.Validate(bypass);
        }

        CheckString(VaultName, nameof(VaultName));
    }

    /// <summary>Checks that an optional string is valid UTF-16 and at most 64 KiB in UTF-8.</summary>
    /// <param name="value">The string, or null.</param>
    /// <param name="paramName">The name reported in the exception.</param>
    internal static void CheckString(string? value, string paramName)
    {
        if (value is null)
        {
            return;
        }

        int length;
        try
        {
            length = StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException("The text is not valid Unicode.", paramName);
        }

        if (length > FormatLimits.MaxStringLength)
        {
            throw new ArgumentException("The text is longer than 64 KiB in UTF-8.", paramName);
        }
    }
}

/// <summary>A passphrase slot to create in a new vault.</summary>
/// <param name="Passphrase">
/// The passphrase. The caller owns the array and wipes it when it is no longer needed; the library wipes its own copies.
/// </param>
/// <param name="Hint">The passphrase hint, or null. It is stored unencrypted and must follow the hint rules.</param>
/// <param name="Label">An optional label for the epoch-recipients entry of the slot (untrusted free text).</param>
/// <param name="Kdf">The Argon2id parameters, or null for <see cref="KdfParameters.Default"/>.</param>
#pragma warning disable CA1819 // The passphrase is a char array so that the caller can wipe it.
public sealed record PassphraseSlotSpec(char[] Passphrase, string? Hint = null, string? Label = null, KdfParameters? Kdf = null)
#pragma warning restore CA1819
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Passphrase = <redacted>");
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the Argon2id parameters to use: <see cref="Kdf"/>, or the writer default when it is null.</summary>
    internal KdfParameters ResolvedKdf => Kdf ?? KdfParameters.Default;

    /// <summary>Checks everything that can be checked before any key derivation runs.</summary>
    /// <param name="bypass">The writer checks to skip.</param>
    /// <exception cref="ArgumentOutOfRangeException">The Argon2id parameters are not allowed for writers.</exception>
    /// <exception cref="ArgumentException">The passphrase is empty, or the hint or label is not allowed.</exception>
    internal void Validate(WriterCheckBypass bypass)
    {
        ArgumentNullException.ThrowIfNull(Passphrase, nameof(Passphrase));
        if (Passphrase.Length == 0)
        {
            throw new ArgumentException("The passphrase must not be empty.", nameof(Passphrase));
        }

        var kdf = ResolvedKdf;
        var kdfAllowed = (bypass & WriterCheckBypass.KdfMinimum) != 0 ? kdf.IsWithinReaderBounds : kdf.IsAllowedForWriters;
        if (!kdfAllowed)
        {
            throw new ArgumentOutOfRangeException(nameof(Kdf), "The Argon2id parameters are not allowed for writers.");
        }

        if (!string.IsNullOrEmpty(Hint)
            && (bypass & WriterCheckBypass.HintRules) == 0
            && HintText.Check(Hint, Passphrase) != HintCheck.Ok)
        {
            throw new ArgumentException("The hint breaks the hint rules.", nameof(Hint));
        }

        NewVaultSpec.CheckString(Label, nameof(Label));
    }
}
