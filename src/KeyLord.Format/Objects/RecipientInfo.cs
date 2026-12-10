// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>What a reader knows about the recipient of one slot.</summary>
/// <param name="SlotId">The slot.</param>
/// <param name="SlotType">The type of the slot.</param>
/// <param name="DisplayLabel">The label with the characters that are unsafe to show removed.</param>
/// <param name="IdentityVerified">Whether the identity was checked against the slot: true for passphrase slots and for X.509 and device-key slots whose hash matched.</param>
public sealed record RecipientInfo(Id16 SlotId, long SlotType, string? DisplayLabel, bool IdentityVerified)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("SlotId = ").Append(SlotId).Append(", SlotType = ").Append(SlotType).Append(", IdentityVerified = ").Append(IdentityVerified).Append(", DisplayLabelLength = ").Append(DisplayLabel?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822
}
