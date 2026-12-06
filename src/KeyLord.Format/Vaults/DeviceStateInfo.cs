// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects.Bodies;

/// <summary>The device state of one writing device. Its content is unverified: any current member can write it.</summary>
/// <param name="DeviceId">The device, taken from the object's ObjectInfo, whose value the object identifier was checked against.</param>
/// <param name="State">The decoded state.</param>
public sealed record DeviceStateInfo(Id16 DeviceId, DeviceStateBody State);
