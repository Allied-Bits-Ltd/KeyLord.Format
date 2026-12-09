// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects.Bodies;

/// <summary>
/// The deleted set as it applies to objects: the identifiers that a valid shard lists, except those derived from the epoch.
/// An entry that names a derived identifier is ignored wherever entries are applied; the entry itself stays in its shard.
/// </summary>
internal sealed class DeletedSetView
{
    private readonly HashSet<Id16> _listed;
    private readonly IReadOnlySet<Id16> _derived;

    /// <summary>Initializes a new instance of the <see cref="DeletedSetView"/> class.</summary>
    /// <param name="objects">The decoded objects; the valid shards among them are read.</param>
    /// <param name="derivedIds">The derived identifiers of the epoch (<see cref="DerivedIdSet"/>).</param>
    internal DeletedSetView(IEnumerable<VaultObject> objects, IReadOnlySet<Id16> derivedIds)
    {
        ArgumentNullException.ThrowIfNull(objects);
        ArgumentNullException.ThrowIfNull(derivedIds);
        _derived = derivedIds;
        _listed = objects
            .Select(static o => o.Body)
            .OfType<DeletedSetShardBody>()
            .SelectMany(static s => s.Entries)
            .Select(static e => e.ObjectId)
            .ToHashSet();
    }

    /// <summary>Tells whether the deleted set holds an object.</summary>
    /// <param name="objectId">The object identifier.</param>
    /// <returns>True when a valid shard lists it and it is not a derived identifier.</returns>
    internal bool Contains(Id16 objectId) => _listed.Contains(objectId) && !_derived.Contains(objectId);
}
