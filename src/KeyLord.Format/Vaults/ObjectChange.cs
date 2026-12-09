// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>An object together with the change that is its head.</summary>
/// <param name="ObjectId">The object identifier.</param>
/// <param name="ChangeId">The change identifier of the head version.</param>
public readonly record struct ObjectChange(Id16 ObjectId, Id16 ChangeId);
