// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>
/// The tree of live objects as a reader shows it. Orphans, cycles and folders that are too deep are repaired in this
/// view only; nothing is written back.
/// </summary>
public sealed class VaultTree
{
    private readonly Dictionary<Id16, Id16?> _parents;
    private readonly HashSet<Id16> _hidden;

    private VaultTree(Dictionary<Id16, Id16?> parents, HashSet<Id16> hidden, IReadOnlyList<Id16> movedToRoot)
    {
        _parents = parents;
        _hidden = hidden;
        MovedToRoot = movedToRoot;
    }

    /// <summary>Gets the objects that the repairs moved to the root, ordered by identifier: orphan folders, records and unknown Kinds, cycle members and folders that were too deep.</summary>
    public IReadOnlyList<Id16> MovedToRoot { get; }

    /// <summary>
    /// Builds the tree of the live objects. Of a chain of folders deeper than 64 levels only the topmost over-deep folder moves
    /// to the root; the folders below it then count their depth from it.
    /// </summary>
    /// <param name="live">The live objects. Tombstones, deleted-set shards, device states, epoch recipients and re-identification key history do not take part in the tree.</param>
    /// <returns>The tree.</returns>
    /// <exception cref="ArgumentException">Two nodes have the same identifier.</exception>
    public static VaultTree Build(IEnumerable<VaultTreeNode> live)
    {
        ArgumentNullException.ThrowIfNull(live);
        var nodes = new Dictionary<Id16, VaultTreeNode>();
        foreach (var node in live)
        {
            if (!TakesPart(node.Kind))
            {
                continue;
            }

            if (!nodes.TryAdd(node.Id, node))
            {
                throw new ArgumentException("Two nodes have the same identifier.", nameof(live));
            }
        }

        var ordered = nodes.Values.OrderBy(static n => n.Id).ToArray();
        var parents = new Dictionary<Id16, Id16?>(ordered.Length);
        var hidden = new HashSet<Id16>();
        var moved = new HashSet<Id16>();

        // Orphans.
        foreach (var node in ordered)
        {
            if (node.Parent is { } parent && nodes.TryGetValue(parent, out var parentNode) && IsSuitableParent(node.Kind, parentNode.Kind))
            {
                parents[node.Id] = parent;
                continue;
            }

            parents[node.Id] = null;
            if (node.Kind is ObjectKind.Attachment or ObjectKind.AttachmentChunk)
            {
                hidden.Add(node.Id);
            }
            else if (node.Parent is not null)
            {
                moved.Add(node.Id);
            }
        }

        BreakCycles(ordered, nodes, parents, moved);

        var children = new Dictionary<Id16, List<Id16>>();
        var roots = new List<Id16>();
        foreach (var node in ordered)
        {
            if (parents[node.Id] is { } parent)
            {
                if (!children.TryGetValue(parent, out var list))
                {
                    children[parent] = list = new List<Id16>();
                }

                list.Add(node.Id);
            }
            else
            {
                roots.Add(node.Id);
            }
        }

        LimitDepth(roots, children, nodes, parents, moved);
        PropagateHidden(children, hidden);

        return new VaultTree(parents, hidden, moved.Order().ToArray());
    }

    /// <summary>Returns the parent the object has in the view.</summary>
    /// <param name="id">The object identifier.</param>
    /// <returns>The parent; null for an object at the root, and for a hidden orphan.</returns>
    /// <exception cref="ArgumentException">The object is not in the tree.</exception>
    public Id16? EffectiveParent(Id16 id) =>
        _parents.TryGetValue(id, out var parent) ? parent : throw new ArgumentException("The object is not in the tree.", nameof(id));

    /// <summary>Tells whether the object is hidden: an orphan attachment or chunk, or anything below one.</summary>
    /// <remarks>
    /// Objects of unknown Kinds stay in the tree so that cascades follow their <c>Parent</c>, and are not hidden here. Consumers
    /// filter unknown Kinds and derived-ID Kinds out of display themselves.
    /// </remarks>
    /// <param name="id">The object identifier.</param>
    /// <returns>True if the object is not shown.</returns>
    /// <exception cref="ArgumentException">The object is not in the tree.</exception>
    public bool IsHidden(Id16 id) =>
        _parents.ContainsKey(id) ? _hidden.Contains(id) : throw new ArgumentException("The object is not in the tree.", nameof(id));

    private static bool TakesPart(ObjectKind kind) =>
        kind is ObjectKind.Folder or ObjectKind.Record or ObjectKind.Attachment or ObjectKind.AttachmentChunk || !ObjectKindRules.IsKnown(kind);

    private static bool IsSuitableParent(ObjectKind child, ObjectKind parent) => child switch
    {
        ObjectKind.Folder or ObjectKind.Record => parent == ObjectKind.Folder,
        ObjectKind.Attachment => parent == ObjectKind.Record,
        ObjectKind.AttachmentChunk => parent == ObjectKind.Attachment,
        _ => true,
    };

    private static bool Outranks(VaultTreeNode a, VaultTreeNode b)
    {
        if (a.Lamport != b.Lamport)
        {
            return a.Lamport > b.Lamport;
        }

        var device = a.DeviceId.CompareTo(b.DeviceId);
        return device != 0 ? device > 0 : a.ChangeId.CompareTo(b.ChangeId) > 0;
    }

    private static void BreakCycles(
        VaultTreeNode[] ordered,
        Dictionary<Id16, VaultTreeNode> nodes,
        Dictionary<Id16, Id16?> parents,
        HashSet<Id16> moved)
    {
        var finished = new HashSet<Id16>();
        var walk = new Dictionary<Id16, int>();
        var number = 0;
        foreach (var start in ordered)
        {
            if (finished.Contains(start.Id))
            {
                continue;
            }

            number++;
            var path = new List<Id16>();
            Id16? current = start.Id;
            while (current is { } id && !finished.Contains(id))
            {
                if (walk.TryGetValue(id, out var seen) && seen == number)
                {
                    var from = path.IndexOf(id);
                    var winner = nodes[id];
                    for (var i = from; i < path.Count; i++)
                    {
                        var member = nodes[path[i]];
                        if (Outranks(member, winner))
                        {
                            winner = member;
                        }
                    }

                    parents[winner.Id] = null;
                    moved.Add(winner.Id);
                    break;
                }

                walk[id] = number;
                path.Add(id);
                current = parents[id];
            }

            foreach (var id in path)
            {
                finished.Add(id);
            }
        }
    }

    private static void LimitDepth(
        List<Id16> roots,
        Dictionary<Id16, List<Id16>> children,
        Dictionary<Id16, VaultTreeNode> nodes,
        Dictionary<Id16, Id16?> parents,
        HashSet<Id16> moved)
    {
        var queue = new Queue<(Id16 Id, int Depth)>();
        foreach (var root in roots)
        {
            if (nodes[root].Kind == ObjectKind.Folder)
            {
                queue.Enqueue((root, 1));
            }
        }

        while (queue.Count > 0)
        {
            var (id, depth) = queue.Dequeue();
            if (depth > FormatLimits.MaxFolderDepth)
            {
                parents[id] = null;
                moved.Add(id);
                depth = 1;
            }

            if (!children.TryGetValue(id, out var below))
            {
                continue;
            }

            foreach (var child in below)
            {
                if (nodes[child].Kind == ObjectKind.Folder)
                {
                    queue.Enqueue((child, depth + 1));
                }
            }
        }
    }

    private static void PropagateHidden(Dictionary<Id16, List<Id16>> children, HashSet<Id16> hidden)
    {
        var queue = new Queue<Id16>(hidden);
        while (queue.Count > 0)
        {
            if (!children.TryGetValue(queue.Dequeue(), out var below))
            {
                continue;
            }

            foreach (var child in below)
            {
                if (hidden.Add(child))
                {
                    queue.Enqueue(child);
                }
            }
        }
    }
}

/// <summary>A live object as the tree sees it.</summary>
/// <param name="Id">The object identifier.</param>
/// <param name="Kind">The Kind.</param>
/// <param name="Parent">The <c>Parent</c> link of the object's newest version.</param>
/// <param name="Lamport">The Lamport value of that version.</param>
/// <param name="DeviceId">The device that wrote that version.</param>
/// <param name="ChangeId">The change identifier of that version.</param>
public readonly record struct VaultTreeNode(Id16 Id, ObjectKind Kind, Id16? Parent, long Lamport, Id16 DeviceId, Id16 ChangeId);
