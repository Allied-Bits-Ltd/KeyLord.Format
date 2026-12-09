// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>A history list a save shortened.</summary>
/// <param name="ObjectId">The identifier of the object whose history was shortened.</param>
/// <param name="DroppedItems">The number of history items dropped.</param>
public sealed record HistoryTrim(Id16 ObjectId, int DroppedItems);
