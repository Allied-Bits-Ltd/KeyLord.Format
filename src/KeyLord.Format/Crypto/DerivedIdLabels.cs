// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Text;

/// <summary>The labels from which the format derives well-known identifiers (see <see cref="KeyDerivation.DerivedId"/>).</summary>
internal static class DerivedIdLabels
{
    /// <summary>Gets the label of the record that lists the deleted objects of one shard.</summary>
    /// <param name="shard">The shard number.</param>
    /// <returns>The label bytes.</returns>
    public static byte[] DeletedShard(byte shard)
    {
        var label = new byte[7];
        Encoding.ASCII.GetBytes("KLDEL4", label);
        label[6] = shard;
        return label;
    }

    /// <summary>Gets the label of a device's state record.</summary>
    /// <param name="deviceId">The device ID.</param>
    /// <returns>The label bytes.</returns>
    public static byte[] DeviceState(Id16 deviceId)
    {
        var label = new byte[22];
        Encoding.ASCII.GetBytes("KLDEV4", label);
        deviceId.WriteTo(label.AsSpan(6));
        return label;
    }

    /// <summary>Gets the label of the epoch recipients record. Each access returns a fresh array.</summary>
    public static byte[] EpochRecipients => Encoding.ASCII.GetBytes("KLRCP4");

    /// <summary>Gets the label of the ID-key history record. Each access returns a fresh array.</summary>
    public static byte[] ReIdKeyHistory => Encoding.ASCII.GetBytes("KLRIH4");
}
