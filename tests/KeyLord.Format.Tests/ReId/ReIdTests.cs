// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.ReId;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.ReId;
using KeyLord.Format.Tests.Records;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using Xunit;

public class ReIdTests
{
    private static readonly byte[] Key = TestBytes.Seq(0x40, 32);
    private static readonly VaultTimestamp Now = new(1_800_000_000_000L);
    private static readonly VaultTimestamp Created = new(1_750_000_000_000L);
    private static readonly IReadOnlySet<Id16> NoDerived = new HashSet<Id16>();
    private static readonly Id16 DeviceA = Id16.Parse("aaaaaaaa-0000-4000-8000-000000000001");
    private static readonly Id16 DeviceB = Id16.Parse("bbbbbbbb-0000-4000-8000-000000000002");

    [Fact]
    public void MapId_IsDerivedIdOfKlreid4Label_WithV4Bits()
    {
        using var map = NewMap();
        var x = Id16.Parse("01234567-89ab-4cde-8f01-23456789abcd");

        var mac = HMACSHA256.HashData(Key, Label("KLREID4", x));
        mac[6] = (byte)((mac[6] & 0x0F) | 0x40);
        mac[8] = (byte)((mac[8] & 0x3F) | 0x80);

        var mapped = map.MapId(x);
        Assert.Equal(Id16.FromBytes(mac.AsSpan(0, 16)), mapped);
        Assert.True(mapped.IsUuidV4);
        Assert.Equal(2u, map.Epoch);
    }

    [Fact]
    public void MapChange_IsHmacKlrech4Truncated_NoVersionBits()
    {
        using var map = NewMap();

        // Pick a change ID whose raw HMAC lacks the version bits, so that setting them would be visible.
        for (var i = 0; i < 256; i++)
        {
            var c = Change((byte)i);
            var mac = HMACSHA256.HashData(Key, Label("KLRECH4", c));
            if ((mac[6] & 0xF0) == 0x40 && (mac[8] & 0xC0) == 0x80)
            {
                continue;
            }

            var mapped = map.MapChange(c);
            Assert.Equal(Id16.FromBytes(mac.AsSpan(0, 16)), mapped);
            Assert.False(mapped.IsUuidV4);
            return;
        }

        Assert.Fail("No suitable change ID found.");
    }

    [Fact]
    public void MapInPlace_EveryRefMapped_IncludingUnknownIgnorableContainer()
    {
        using var map = NewMap();
        var parent = Obj(1);
        var ancestor = Change(2);
        var inner = Obj(3);
        var innerChange = Change(4);

        byte[] Build(Func<Id16, Id16> o, Func<Id16, Id16> c) => Concat(
            Info(ObjectKind.Record, El(0x0005, TlvType.Container, IdEl(0x0001, TlvType.ChangeRef, c(ancestor))), IdEl(0x0006, TlvType.ObjectRef, o(parent))),
            El(
                0x0002,
                TlvType.Container,
                El(0x0001, TlvType.String, Encoding.ASCII.GetBytes("title")),
                El(0x8100, TlvType.Container, IdEl(0x0001, TlvType.ObjectRef, o(inner)), IdEl(0x0002, TlvType.ChangeRef, c(innerChange)))),
            El(0xFFFF, TlvType.Bytes, new byte[5]));

        var actual = Build(static x => x, static x => x);
        var original = (byte[])actual.Clone();
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId, map.MapChange), actual);
        Assert.NotEqual(original, actual);
    }

    [Fact]
    public void MapInPlace_NonCanonicalOrder_OnlyIdBytesChange()
    {
        using var map = NewMap();
        var parent = Obj(1);
        var ancestors = new[] { Change(5), Change(2), Change(9) };
        var entry = Obj(7);
        var final = Change(8);

        // Root elements, ObjectInfo children and Body children in descending tag order; ancestors unsorted.
        byte[] Build(Func<Id16, Id16> o, Func<Id16, Id16> c) => Concat(
            El(0xFFFF, TlvType.Bytes, new byte[3]),
            El(
                0x0002,
                TlvType.Container,
                El(0x0001, TlvType.Container, El(0x0003, TlvType.Timestamp, I64(5)), IdEl(0x0002, TlvType.ChangeRef, c(final)), IdEl(0x0001, TlvType.ObjectRef, o(entry)))),
            El(
                0x0001,
                TlvType.Container,
                IdEl(0x0006, TlvType.ObjectRef, o(parent)),
                El(0x0005, TlvType.Container, ancestors.Select(a => IdEl(0x0001, TlvType.ChangeRef, c(a))).ToArray()),
                El(0x0004, TlvType.Timestamp, I64(1)),
                IdEl(0x0003, TlvType.Uuid, DeviceA),
                El(0x0002, TlvType.Int64, I64(3)),
                El(0x0001, TlvType.Int64, I64(5))));

        var actual = Build(static x => x, static x => x);
        var original = (byte[])actual.Clone();
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId, map.MapChange), actual);

        // Exactly the six ID values changed: every differing byte is inside one of them.
        var differing = Enumerable.Range(0, actual.Length).Where(i => actual[i] != original[i]).ToArray();
        Assert.NotEmpty(differing);
        Assert.True(differing.Length <= 6 * 16);
    }

    [Fact]
    public void MapInPlace_AncestorsUnknownChild_Mapped()
    {
        using var map = NewMap();
        var known = Change(1);
        var unknown = Change(2);
        var nested = Obj(3);

        byte[] Build(Func<Id16, Id16> o, Func<Id16, Id16> c) => Concat(
            Info(
                ObjectKind.Record,
                El(
                    0x0005,
                    TlvType.Container,
                    IdEl(0x0001, TlvType.ChangeRef, c(known)),
                    IdEl(0x8002, TlvType.ChangeRef, c(unknown)),
                    El(0x8003, TlvType.Container, IdEl(0x0001, TlvType.ObjectRef, o(nested))))),
            El(0x0002, TlvType.Container),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(static x => x, static x => x);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId, map.MapChange), actual);
    }

    [Fact]
    public void MapInPlace_ChunkWithEmptyAncestors_OnlyParentMapped()
    {
        using var map = NewMap();
        var parent = Obj(1);

        // The chunk data looks like an ObjectRef element, but it is Bytes and must stay as it is.
        var data = Concat(new byte[] { 0x01, 0x00, (byte)TlvType.ObjectRef, 16, 0, 0, 0 }, Obj(9).ToArray());

        byte[] Build(Id16 p) => Concat(
            Info(ObjectKind.AttachmentChunk, El(0x0005, TlvType.Container), IdEl(0x0006, TlvType.ObjectRef, p)),
            El(0x0002, TlvType.Container, El(0x0001, TlvType.Bytes, data)),
            El(0xFFFF, TlvType.Bytes, new byte[2]));

        var actual = Build(parent);
        var original = (byte[])actual.Clone();
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId(parent)), actual);
        var differing = Enumerable.Range(0, actual.Length).Where(i => actual[i] != original[i]).ToArray();
        var parentOffset = IndexOf(original, parent.ToArray());
        Assert.All(differing, i => Assert.InRange(i, parentOffset, parentOffset + 15));
    }

    [Fact]
    public void MapInPlace_SameMapOnTwoCopies_IdenticalBytes()
    {
        var plaintext = Concat(
            Info(ObjectKind.Record, El(0x0005, TlvType.Container, IdEl(0x0001, TlvType.ChangeRef, Change(1))), IdEl(0x0006, TlvType.ObjectRef, Obj(2))),
            El(0x0002, TlvType.Container, IdEl(0x8001, TlvType.ObjectRef, Obj(3))),
            El(0xFFFF, TlvType.Bytes, new byte[4]));
        var first = (byte[])plaintext.Clone();
        var second = (byte[])plaintext.Clone();

        using (var map = NewMap())
        {
            ReIdRewriter.MapInPlace(first, map);
        }

        using (var map = NewMap())
        {
            ReIdRewriter.MapInPlace(second, map);
        }

        Assert.Equal(first, second);
        Assert.NotEqual(plaintext, first);
    }

    [Fact]
    public void MapInPlace_ConflictOfAndRestoredFrom_Mapped()
    {
        using var map = NewMap();
        var conflictOf = Obj(1);
        var restoredFrom = Change(2);

        byte[] Build(Func<Id16, Id16> o, Func<Id16, Id16> c) => Concat(
            Info(ObjectKind.Record, IdEl(0x8008, TlvType.ObjectRef, o(conflictOf)), IdEl(0x8009, TlvType.ChangeRef, c(restoredFrom))),
            El(0x0002, TlvType.Container),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(static x => x, static x => x);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId, map.MapChange), actual);
    }

    [Fact]
    public void MapInPlace_UnparseableContainer_LeftUnchanged_SiblingsMapped()
    {
        using var map = NewMap();
        var sibling = Obj(1);

        // A container whose content holds an ObjectRef followed by a truncated header: its content does not parse.
        var broken = Concat(IdEl(0x0001, TlvType.ObjectRef, Obj(2)), new byte[] { 0x02, 0x00, 0x08 });

        byte[] Build(Id16 s) => Concat(
            Info(ObjectKind.Record),
            El(0x0002, TlvType.Container, El(0x0015, TlvType.Container, broken), IdEl(0x8001, TlvType.ObjectRef, s)),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(sibling);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId(sibling)), actual);
    }

    [Fact]
    public void MapInPlace_RefOfWrongLength_Unchanged()
    {
        using var map = NewMap();
        var sibling = Obj(1);
        var shortRef = TestBytes.Seq(1, 15);

        byte[] Build(Id16 s) => Concat(
            Info(ObjectKind.Record),
            El(0x0002, TlvType.Container, El(0x8001, TlvType.Container, El(0x0001, TlvType.ObjectRef, shortRef), IdEl(0x0002, TlvType.ObjectRef, s))),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(sibling);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId(sibling)), actual);
    }

    [Fact]
    public void MapInPlace_RefInsideBytes_NotMapped()
    {
        using var map = NewMap();
        var sibling = Obj(1);
        var hidden = IdEl(0x0001, TlvType.ObjectRef, Obj(2));

        byte[] Build(Id16 s) => Concat(
            Info(ObjectKind.Record),
            El(0x0002, TlvType.Container, El(0x8001, TlvType.Bytes, hidden), El(0x8002, TlvType.String, hidden.Take(3).ToArray()), IdEl(0x8003, TlvType.ObjectRef, s)),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(sibling);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId(sibling)), actual);
    }

    [Fact]
    public void MapInPlace_ValueFaultsInContainer_StillWalked()
    {
        using var map = NewMap();
        var inner = Obj(1);
        var change = Change(2);

        // Wrong fixed lengths, a Bool of 2 and invalid UTF-8 are value faults, not structural ones.
        byte[] Build(Func<Id16, Id16> o, Func<Id16, Id16> c) => Concat(
            Info(ObjectKind.Record),
            El(
                0x0002,
                TlvType.Container,
                El(
                    0x0015,
                    TlvType.Container,
                    El(0x0001, TlvType.Int64, new byte[3]),
                    El(0x0002, TlvType.Bool, new byte[] { 2 }),
                    El(0x0003, TlvType.String, new byte[] { 0xC3, 0x28 }),
                    El(0x0004, TlvType.Timestamp, new byte[9]),
                    IdEl(0x0005, TlvType.ObjectRef, o(inner)),
                    El(0x0006, TlvType.Container, IdEl(0x0001, TlvType.ChangeRef, c(change))))),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(static x => x, static x => x);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId, map.MapChange), actual);
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void MapInPlace_RefNot16Bytes_Unchanged(int length)
    {
        using var map = NewMap();
        var sibling = Change(1);
        var odd = TestBytes.Seq(1, length);

        byte[] Build(Id16 s) => Concat(
            Info(ObjectKind.Record),
            El(0x0002, TlvType.Container, El(0x8001, TlvType.ObjectRef, odd), El(0x8002, TlvType.ChangeRef, odd), IdEl(0x8003, TlvType.ChangeRef, s)),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(sibling);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapChange(sibling)), actual);
    }

    [Fact]
    public void MapInPlace_BrokenNestedContainer_LeftWhole_ParentAndSiblingsWalked()
    {
        using var map = NewMap();
        var before = Obj(1);
        var after = Change(2);
        var parentRef = Obj(3);

        // A child whose type byte is undefined (0x0A) makes its container structurally broken; the ref before it stays too.
        var broken = Concat(IdEl(0x0001, TlvType.ObjectRef, Obj(4)), new byte[] { 0x02, 0x00, 0x0A, 0, 0, 0, 0 });

        byte[] Build(Func<Id16, Id16> o, Func<Id16, Id16> c) => Concat(
            Info(ObjectKind.Record, IdEl(0x0006, TlvType.ObjectRef, o(parentRef))),
            El(
                0x0002,
                TlvType.Container,
                IdEl(0x8001, TlvType.ObjectRef, o(before)),
                El(0x8002, TlvType.Container, El(0x0001, TlvType.Container, broken)),
                IdEl(0x8003, TlvType.ChangeRef, c(after))),
            El(0xFFFF, TlvType.Bytes, new byte[1]));

        var actual = Build(static x => x, static x => x);
        ReIdRewriter.MapInPlace(actual, map);

        Assert.Equal(Build(map.MapId, map.MapChange), actual);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Rebuild_DuplicateEntriesAcrossInputs_GreatestDeletedAtThenFinalChange(bool reversed)
    {
        using var map = NewMap();
        var x = Obj(0x11, 1);
        var y = Obj(0x11, 2);
        var a = Input(Change(1), 3, DeviceA, 100, Entry(x, Change(50), 20), Entry(y, Change(60), 7));
        var b = Input(Change(2), 4, DeviceB, 100, Entry(x, Change(51), 10), Entry(y, Change(61), 7));
        var greaterYFinal = new[] { map.MapChange(Change(60)), map.MapChange(Change(61)) }.Max();

        var result = ShardRebuilder.Rebuild(reversed ? [b, a] : [a, b], [], Now, Created, map, NoDerived);

        var entries = result.SelectMany(static r => r.Body.Entries).ToDictionary(static e => e.ObjectId);
        Assert.Equal(2, entries.Count);
        Assert.Equal(new VaultTimestamp(20), entries[map.MapId(x)].DeletedAt);
        Assert.Equal(map.MapChange(Change(50)), entries[map.MapId(x)].FinalChangeId);
        Assert.Equal(greaterYFinal, entries[map.MapId(y)].FinalChangeId);
    }

    [Fact]
    public void Rebuild_NewEntryGreaterThanInputEntry_ReplacesIt_ChangedAtNow()
    {
        using var map = NewMap();
        var x = Obj(0x11, 1);
        var input = Input(Change(1), 3, DeviceA, 100, Entry(x, Change(50), 20));
        var added = Entry(x, Change(51), 30);

        var shard = Assert.Single(ShardRebuilder.Rebuild([input], [added], Now, Created, map, NoDerived));

        var entry = Assert.Single(shard.Body.Entries);
        Assert.Equal(new VaultTimestamp(30), entry.DeletedAt);
        Assert.Equal(map.MapChange(Change(51)), entry.FinalChangeId);
        Assert.Equal(Now, shard.ChangedAt);
    }

    [Fact]
    public void Rebuild_NewEntrySmallerThanInputEntry_Ignored_ChangedAtFromInputs()
    {
        using var map = NewMap();
        var x = Obj(0x11, 1);
        var input = Input(Change(1), 3, DeviceA, 100, Entry(x, Change(50), 20));

        var shard = Assert.Single(ShardRebuilder.Rebuild([input], [Entry(x, Change(51), 10)], Now, Created, map, NoDerived));

        Assert.Equal(new VaultTimestamp(20), Assert.Single(shard.Body.Entries).DeletedAt);
        Assert.Equal(new VaultTimestamp(100), shard.ChangedAt);
    }

    [Fact]
    public void Damaged_SalvageReplacesEntryWithGreater_DamagedIsInput()
    {
        var e1 = Entry(Obj(0x11, 1), Change(50), 10);
        var valid = Input(Change(1), 6, DeviceA, 1000, e1);
        var later = e1 with { DeletedAt = new VaultTimestamp(11) };

        var input = ShardInput.Damaged(Change(7), valid, [later], NoDerived);

        Assert.Equal(Change(7), input.ChangeId);
        Assert.Equal(new[] { later }, input.Entries.ToArray());
    }

    [Fact]
    public void Damaged_SalvageHoldsSmallerDuplicate_ValidIsInput()
    {
        var e1 = Entry(Obj(0x11, 1), Change(50), 10);
        var valid = Input(Change(1), 6, DeviceA, 1000, e1);

        var input = ShardInput.Damaged(Change(7), valid, [e1 with { DeletedAt = new VaultTimestamp(9) }], NoDerived);

        Assert.Same(valid, input);
    }

    [Fact]
    public void Rebuild_EntriesMoveToNewFirstByte_SortedByMappedId()
    {
        using var map = NewMap();
        var a = Input(Change(1), 3, DeviceA, 100, Enumerable.Range(0, 20).Select(i => Entry(Obj(0x11, (byte)i), Change((byte)(100 + i)), 1000 + i)).ToArray());
        var b = Input(Change(2), 4, DeviceB, 200, Enumerable.Range(0, 20).Select(i => Entry(Obj(0x22, (byte)i), Change((byte)(150 + i)), 2000 + i)).ToArray());
        var originals = a.Entries.Concat(b.Entries).ToDictionary(e => map.MapId(e.ObjectId));

        var result = ShardRebuilder.Rebuild([a, b], [], Now, Created, map, NoDerived);

        Assert.Equal(originals.Keys.Select(FirstByte).Distinct().Order().ToArray(), result.Select(static r => r.Shard).ToArray());
        Assert.Equal(40, result.Sum(static r => r.Body.Entries.Count));
        foreach (var shard in result)
        {
            Assert.Empty(shard.Body.UnknownElements);
            Assert.Equal(shard.Body.Entries.Select(static e => e.ObjectId).Order().ToArray(), shard.Body.Entries.Select(static e => e.ObjectId).ToArray());
            foreach (var entry in shard.Body.Entries)
            {
                Assert.Equal(shard.Shard, FirstByte(entry.ObjectId));
                var original = originals[entry.ObjectId];
                Assert.Equal(map.MapChange(original.FinalChangeId), entry.FinalChangeId);
                Assert.Equal(original.DeletedAt, entry.DeletedAt);
                Assert.Empty(entry.UnknownElements);
            }
        }
    }

    [Fact]
    public void Rebuild_ChangeIdPerKlresh4_OverAllSortedMappedInputs()
    {
        using var map = NewMap();
        var target = FirstByte(map.MapId(Obj(0x11, 0)));
        var inputs = new[]
        {
            Input(Change(9), 2, DeviceA, 300, Entry(ObjectMappingTo(map, target, 0x11, 0), Change(50), 10)),
            Input(Change(1), 5, DeviceB, 100, Entry(ObjectMappingTo(map, target, 0x12, 0), Change(51), 11)),
            Input(Change(4), 3, DeviceA, 200, Entry(ObjectMappingTo(map, target, 0x13, 0), Change(52), 12)),
        };

        var shard = Assert.Single(ShardRebuilder.Rebuild(inputs, [], Now, Created, map, NoDerived));

        Assert.Equal(target, shard.Shard);
        Assert.Equal(ExpectedChangeId(map, shard, inputs.Select(i => map.MapChange(i.ChangeId))), shard.ChangeId);
    }

    [Fact]
    public void Rebuild_AncestorsNewestFirstByTotalOrder()
    {
        using var map = NewMap();
        var target = FirstByte(map.MapId(Obj(0x11, 0)));
        var a = Input(Change(1), 5, DeviceA, 1, Entry(ObjectMappingTo(map, target, 0x11, 0), Change(50), 10));
        var b = Input(Change(2), 7, DeviceA, 1, Entry(ObjectMappingTo(map, target, 0x12, 0), Change(51), 10));
        var c = Input(Change(3), 5, DeviceB, 1, Entry(ObjectMappingTo(map, target, 0x13, 0), Change(52), 10));
        var d = Input(Change(4), 5, DeviceB, 1, Entry(ObjectMappingTo(map, target, 0x14, 0), Change(53), 10));

        var shard = Assert.Single(ShardRebuilder.Rebuild([a, c, d, b], [], Now, Created, map, NoDerived));

        var cd = new[] { map.MapChange(c.ChangeId), map.MapChange(d.ChangeId) }.OrderDescending().ToArray();
        Assert.Equal(new[] { map.MapChange(b.ChangeId), cd[0], cd[1], map.MapChange(a.ChangeId) }, shard.Ancestors.ToArray());
    }

    [Fact]
    public void Rebuild_FortyInputs_AncestorsKeepNewest32()
    {
        using var map = NewMap();
        var target = FirstByte(map.MapId(Obj(0x11, 0)));
        var inputs = Enumerable.Range(1, 40)
            .Select(i => Input(Change((byte)i), i, DeviceA, i, Entry(ObjectMappingTo(map, target, 0x30, i), Change((byte)(100 + i)), i)))
            .ToArray();

        var shard = Assert.Single(ShardRebuilder.Rebuild(inputs, [], Now, Created, map, NoDerived));

        var expected = inputs.OrderByDescending(static i => i.Lamport).Take(32).Select(i => map.MapChange(i.ChangeId)).ToArray();
        Assert.Equal(expected, shard.Ancestors.ToArray());
        Assert.Equal(41, shard.Lamport);
        Assert.Equal(ExpectedChangeId(map, shard, inputs.Select(i => map.MapChange(i.ChangeId))), shard.ChangeId);
    }

    [Theory]
    [InlineData(1L, 2L, -1)]
    [InlineData(5L, 5L, 0)]
    public void VersionOrder_ComparesLamportFirst(long a, long b, int sign)
    {
        // The equal-Lamport row uses equal IDs; the other uses IDs that would order the other way.
        var (deviceA, changeA, deviceB, changeB) = a == b
            ? (DeviceA, Change(1), DeviceA, Change(1))
            : (DeviceB, Change(9), DeviceA, Change(1));

        Assert.Equal(sign, Math.Sign(VersionOrder.Compare(a, deviceA, changeA, b, deviceB, changeB)));
        Assert.Equal(-sign, Math.Sign(VersionOrder.Compare(b, deviceB, changeB, a, deviceA, changeA)));
    }

    [Fact]
    public void VersionOrder_TiesBrokenByDeviceThenChangeId()
    {
        Assert.True(VersionOrder.Compare(5, DeviceB, Change(1), 5, DeviceA, Change(9)) > 0);
        Assert.True(VersionOrder.Compare(5, DeviceA, Change(2), 5, DeviceA, Change(1)) > 0);
        Assert.Equal(
            new[] { Change(3), Change(1), Change(2) },
            VersionOrder.NewestFirst([(1, DeviceA, Change(2)), (9, DeviceA, Change(3)), (1, DeviceB, Change(1))]).ToArray());
        Assert.Equal(new[] { Change(3) }, VersionOrder.NewestFirst([(1, DeviceA, Change(2)), (9, DeviceA, Change(3))], 1).ToArray());
    }

    [Fact]
    public void Rebuild_LamportMaxPlusOne_ChangedAtMax()
    {
        using var map = NewMap();
        var target = FirstByte(map.MapId(Obj(0x11, 0)));
        var inputs = new[]
        {
            Input(Change(1), 3, DeviceA, 1000, Entry(ObjectMappingTo(map, target, 0x11, 0), Change(50), 10)),
            Input(Change(2), 9, DeviceA, 500, Entry(ObjectMappingTo(map, target, 0x12, 0), Change(51), 10)),
            Input(Change(3), 4, DeviceB, 2000, Entry(ObjectMappingTo(map, target, 0x13, 0), Change(52), 10)),
        };

        var shard = Assert.Single(ShardRebuilder.Rebuild(inputs, [], Now, Created, map, NoDerived));

        Assert.Equal(10, shard.Lamport);
        Assert.Equal(new VaultTimestamp(2000), shard.ChangedAt);
    }

    [Fact]
    public void Rebuild_LamportAtCap_StaysAtCap()
    {
        using var map = NewMap();
        var input = Input(Change(1), FormatLimits.MaxLamport, DeviceA, 1, Entry(Obj(0x11, 0), Change(50), 10));

        var shard = Assert.Single(ShardRebuilder.Rebuild([input], [], Now, Created, map, NoDerived));

        Assert.Equal(FormatLimits.MaxLamport, shard.Lamport);
    }

    [Fact]
    public void Rebuild_InputOnlyInAnotherShard_NotAnInput()
    {
        using var map = NewMap();
        var x = Obj(0x11, 0);
        var y = Enumerable.Range(0, 256).Select(i => Obj(0x12, (byte)i)).First(o => FirstByte(map.MapId(o)) != FirstByte(map.MapId(x)));
        var a = Input(Change(1), 3, DeviceA, 100, Entry(x, Change(50), 10));
        var b = Input(Change(2), 4, DeviceB, 200, Entry(y, Change(51), 10));

        var result = ShardRebuilder.Rebuild([a, b], [], Now, Created, map, NoDerived);

        Assert.Equal(2, result.Count);
        var forX = result.Single(r => r.Shard == FirstByte(map.MapId(x)));
        Assert.Equal(new[] { map.MapChange(a.ChangeId) }, forX.Ancestors.ToArray());
        Assert.Equal(4, forX.Lamport);
        Assert.Equal(new VaultTimestamp(100), forX.ChangedAt);
        Assert.Equal(ExpectedChangeId(map, forX, [map.MapChange(a.ChangeId)]), forX.ChangeId);
    }

    [Fact]
    public void Rebuild_NewEntriesOnly_Lamport1_NoAncestors_ChangedAtNow()
    {
        using var map = NewMap();
        var added = Entry(Obj(0x11, 0), Change(50), 10);

        var shard = Assert.Single(ShardRebuilder.Rebuild([], [added], Now, Created, map, NoDerived));

        Assert.Equal(1, shard.Lamport);
        Assert.Empty(shard.Ancestors);
        Assert.Equal(Now, shard.ChangedAt);
        Assert.Equal(map.MapId(added.ObjectId), Assert.Single(shard.Body.Entries).ObjectId);
        Assert.Equal(map.MapChange(added.FinalChangeId), shard.Body.Entries[0].FinalChangeId);
        Assert.Equal(ExpectedChangeId(map, shard, []), shard.ChangeId);
    }

    [Fact]
    public void Rebuild_NewEntryJoiningInputs_ChangedAtNow_InputsStayAncestors()
    {
        using var map = NewMap();
        var target = FirstByte(map.MapId(Obj(0x11, 0)));
        var input = Input(Change(1), 3, DeviceA, 9_000_000_000_000L, Entry(ObjectMappingTo(map, target, 0x11, 0), Change(50), 10));
        var added = Entry(ObjectMappingTo(map, target, 0x12, 0), Change(51), 11);

        var shard = Assert.Single(ShardRebuilder.Rebuild([input], [added], Now, Created, map, NoDerived));

        Assert.Equal(Now, shard.ChangedAt);
        Assert.Equal(4, shard.Lamport);
        Assert.Equal(new[] { map.MapChange(input.ChangeId) }, shard.Ancestors.ToArray());
        Assert.Equal(2, shard.Body.Entries.Count);
    }

    [Fact]
    public void Rebuild_ClosedHeader_HashedInfoIsTheWrittenInfo()
    {
        using var map = NewMap();
        var input = Input(Change(1), 3, DeviceA, 100, Entry(Obj(0x11, 0), Change(50), 10));

        var shard = Assert.Single(ShardRebuilder.Rebuild([input], [], Now, Created, map, NoDerived));

        var info = shard.Info;
        Assert.Equal(ObjectKind.DeletedSetShard, info.Kind);
        Assert.Equal(Id16.Nil, info.DeviceId);
        Assert.Null(info.WriterVersion);
        Assert.Null(info.Parent);
        Assert.Null(info.ConflictOf);
        Assert.Empty(info.UnknownElements);
        Assert.Empty(info.AncestorsUnknownElements);

        var plaintext = ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(shard.Body));
        var infoBytes = ExpectedInfo(shard);
        Assert.Equal(infoBytes, plaintext.AsSpan(0, infoBytes.Length).ToArray());
        var bodyBytes = ExpectedBody(shard);
        Assert.Equal(bodyBytes, plaintext.AsSpan(infoBytes.Length, bodyBytes.Length).ToArray());
    }

    [Fact]
    public void Rebuild_TwoIndependentRebuilds_ByteIdentical()
    {
        static (IReadOnlyList<RebuiltShard> Shards, byte[][] Plaintexts) Run(bool reversed)
        {
            using var map = NewMap();
            var inputs = new[]
            {
                Input(Change(1), 3, DeviceA, 100, Enumerable.Range(0, 30).Select(i => Entry(Obj(0x11, (byte)i), Change((byte)i), i)).ToArray()),
                Input(Change(2), 6, DeviceB, 200, Enumerable.Range(0, 30).Select(i => Entry(Obj(0x12, (byte)i), Change((byte)(i + 30)), i)).ToArray()),
            };
            var added = new[] { Entry(Obj(0x13, 0), Change(99), 5) };
            var shards = ShardRebuilder.Rebuild(reversed ? inputs.Reverse().ToArray() : inputs, added, Now, Created, map, NoDerived);
            return (shards, shards.Select(s => ObjectPlaintextCodec.Encode(s.Info, BodyCodec.Encode(s.Body))).ToArray());
        }

        var first = Run(false);
        var second = Run(true);

        Assert.Equal(first.Shards.Select(static s => s.ChangeId), second.Shards.Select(static s => s.ChangeId));
        Assert.Equal(first.Plaintexts, second.Plaintexts);
    }

    [Fact]
    public void Damaged_SalvageAddsEntries_OneInputWithDamagedChangeIdAndValidHeader()
    {
        var e1 = Entry(Obj(0x11, 1), Change(50), 10);
        var e2 = Entry(Obj(0x11, 2), Change(51), 11);
        var valid = Input(Change(1), 6, DeviceA, 1000, e1);

        var input = ShardInput.Damaged(Change(7), valid, [e1 with { DeletedAt = new VaultTimestamp(9) }, e2], NoDerived);

        Assert.Equal(Change(7), input.ChangeId);
        Assert.Equal(6, input.Lamport);
        Assert.Equal(Id16.Nil, input.DeviceId);
        Assert.Equal(new VaultTimestamp(1000), input.ChangedAt);
        Assert.Equal(new[] { e1, e2 }, input.Entries.ToArray());
    }

    [Fact]
    public void Damaged_NoValidVersion_LamportZero_NoChangedAt()
    {
        var e2 = Entry(Obj(0x11, 2), Change(51), 11);

        var input = ShardInput.Damaged(Change(7), null, [e2], NoDerived);

        Assert.Equal(0, input.Lamport);
        Assert.Null(input.ChangedAt);
        Assert.Equal(Id16.Nil, input.DeviceId);
        Assert.Equal(new[] { e2 }, input.Entries.ToArray());
    }

    [Fact]
    public void Damaged_SalvageAddsNothing_ValidVersionIsInput_SameAsDeviceHoldingOnlyValid()
    {
        var e1 = Entry(Obj(0x11, 1), Change(50), 10);
        var valid = Input(Change(1), 6, DeviceA, 1000, e1);

        var input = ShardInput.Damaged(Change(7), valid, [e1], NoDerived);
        Assert.Same(valid, input);

        using var map = NewMap();
        var fromDamaged = Assert.Single(ShardRebuilder.Rebuild([input], [], Now, Created, map, NoDerived));
        var fromValid = Assert.Single(ShardRebuilder.Rebuild([Input(Change(1), 6, DeviceA, 1000, e1)], [], Now, Created, map, NoDerived));
        Assert.Equal(fromValid.ChangeId, fromDamaged.ChangeId);
        Assert.Equal(
            ObjectPlaintextCodec.Encode(fromValid.Info, BodyCodec.Encode(fromValid.Body)),
            ObjectPlaintextCodec.Encode(fromDamaged.Info, BodyCodec.Encode(fromDamaged.Body)));
    }

    [Fact]
    public void Damaged_TwoDevicesWithDifferentLamportHistories_DifferentChangeIds()
    {
        var e1 = Entry(Obj(0x11, 1), Change(50), 10);
        var e2 = Entry(Obj(0x11, 2), Change(51), 11);
        using var map = NewMap();

        // Both devices hold the same damaged version (same change ID, same salvage) but different last valid versions.
        var onX = ShardInput.Damaged(Change(7), Input(Change(1), 4, DeviceA, 1000, e1), [e2], NoDerived);
        var onY = ShardInput.Damaged(Change(7), Input(Change(2), 6, DeviceA, 1000, e1), [e2], NoDerived);

        var x = ShardRebuilder.Rebuild([onX], [], Now, Created, map, NoDerived);
        var y = ShardRebuilder.Rebuild([onY], [], Now, Created, map, NoDerived);

        Assert.Equal(x.Select(static s => s.Shard), y.Select(static s => s.Shard));
        for (var i = 0; i < x.Count; i++)
        {
            Assert.Equal(
                x[i].Body.Entries.Select(static e => (e.ObjectId, e.FinalChangeId, e.DeletedAt)),
                y[i].Body.Entries.Select(static e => (e.ObjectId, e.FinalChangeId, e.DeletedAt)));
            Assert.NotEqual(x[i].Lamport, y[i].Lamport);
            Assert.NotEqual(x[i].ChangeId, y[i].ChangeId);
        }
    }

    [Fact]
    public void Rebuild_DamagedWithoutValidVersion_Lamport1_ChangedAtCoreCreated_DamagedIsAncestor()
    {
        using var map = NewMap();
        var input = ShardInput.Damaged(Change(7), null, [Entry(Obj(0x11, 2), Change(51), 11)], NoDerived);

        var shard = Assert.Single(ShardRebuilder.Rebuild([input], [], Now, Created, map, NoDerived));

        Assert.Equal(1, shard.Lamport);
        Assert.Equal(Created, shard.ChangedAt);
        Assert.Equal(new[] { map.MapChange(Change(7)) }, shard.Ancestors.ToArray());
    }

    [Fact]
    public void Rebuild_DamagedOnlyInputsOnTwoDevicesAtDifferentTimes_ByteIdentical()
    {
        static (Id16[] ChangeIds, byte[][] Plaintexts) Run(VaultTimestamp now)
        {
            using var map = NewMap();
            var input = ShardInput.Damaged(Change(7), null, [Entry(Obj(0x11, 2), Change(51), 11), Entry(Obj(0x11, 3), Change(52), 12)], NoDerived);
            var shards = ShardRebuilder.Rebuild([input], [], now, Created, map, NoDerived);
            Assert.All(shards, static s => Assert.Equal(Created, s.ChangedAt));
            return (shards.Select(static s => s.ChangeId).ToArray(), shards.Select(static s => ObjectPlaintextCodec.Encode(s.Info, BodyCodec.Encode(s.Body))).ToArray());
        }

        var x = Run(Now);
        var y = Run(new VaultTimestamp(Now.UnixMilliseconds + 86_400_000L));

        Assert.NotEmpty(x.ChangeIds);
        Assert.Equal(x.ChangeIds, y.ChangeIds);
        Assert.Equal(x.Plaintexts, y.Plaintexts);
    }

    [Fact]
    public void Damaged_SalvageAddsOnlyDerivedIdEntry_ValidVersionIsInput()
    {
        var e1 = Entry(Obj(0x11, 1), Change(50), 10);
        var derived = Obj(0x11, 9);
        var valid = Input(Change(1), 6, DeviceA, 1000, e1);

        var input = ShardInput.Damaged(Change(7), valid, [e1, Entry(derived, Change(51), 11)], new HashSet<Id16> { derived });

        Assert.Same(valid, input);
    }

    [Fact]
    public void Rebuild_DamagedContributingNothing_NotAnInput()
    {
        using var map = NewMap();
        var empty = ShardInput.Damaged(Change(7), null, [], NoDerived);
        var other = Input(Change(1), 3, DeviceA, 100, Entry(Obj(0x11, 0), Change(50), 10));

        var shard = Assert.Single(ShardRebuilder.Rebuild([empty, other], [], Now, Created, map, NoDerived));

        Assert.Equal(new[] { map.MapChange(other.ChangeId) }, shard.Ancestors.ToArray());
        Assert.Equal(ExpectedChangeId(map, shard, [map.MapChange(other.ChangeId)]), shard.ChangeId);
    }

    [Fact]
    public void Rebuild_EntryNamingDerivedId_Dropped()
    {
        using var map = NewMap();
        var derived = Obj(0x55, 5);
        var onlyDerived = Input(Change(1), 3, DeviceA, 100, Entry(derived, Change(50), 10));
        var normal = Input(Change(2), 4, DeviceA, 100, Entry(Obj(0x11, 0), Change(51), 10));

        var result = ShardRebuilder.Rebuild([onlyDerived, normal], [], Now, Created, map, new HashSet<Id16> { derived });

        var shard = Assert.Single(result);
        Assert.DoesNotContain(shard.Body.Entries, e => e.ObjectId == map.MapId(derived));
        Assert.Equal(new[] { map.MapChange(normal.ChangeId) }, shard.Ancestors.ToArray());
    }

    [Fact]
    public void Rebuild_DuplicateInputChangeIds_CountedOnce()
    {
        using var map = NewMap();
        var target = FirstByte(map.MapId(Obj(0x11, 0)));
        var a = Input(Change(1), 3, DeviceA, 100, Entry(ObjectMappingTo(map, target, 0x11, 0), Change(50), 10));
        var b = Input(Change(1), 5, DeviceB, 100, Entry(ObjectMappingTo(map, target, 0x12, 0), Change(51), 10));

        var shard = Assert.Single(ShardRebuilder.Rebuild([a, b], [], Now, Created, map, NoDerived));

        Assert.Equal(new[] { map.MapChange(Change(1)) }, shard.Ancestors.ToArray());
        Assert.Equal(6, shard.Lamport);
        Assert.Equal(ExpectedChangeId(map, shard, [map.MapChange(Change(1))]), shard.ChangeId);
    }

    [Fact]
    public void ReIdMapFor_EpochWithoutKind9Entry_Throws()
    {
        using var tv = TestVaults.Build(new TestVaultOptions { ReIdSecondEpoch = true });
        using var vault = RecordFixtures.Open(tv.ToBytes());

        Assert.Throws<ArgumentException>(() => vault.ReIdMapFor(1));
        Assert.Throws<ArgumentException>(() => vault.ReIdMapFor(3));
    }

    [Fact]
    public void ReIdMapFor_ReIdEpoch_UsesThatEpochsIdKey()
    {
        using var tv = TestVaults.Build(new TestVaultOptions { ReIdSecondEpoch = true });
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var x = Obj(0x11, 0);
        using var idKey = tv.Keys.IdKey();

        using var map = vault.ReIdMapFor(2);

        Assert.Equal(2u, map.Epoch);
        Assert.Equal(KeyDerivation.DerivedId(idKey.Span, Label("KLREID4", x)), map.MapId(x));
    }

    private static ReIdMap NewMap() => new(2, SecretBuffer.CopyOf(Key));

    private static Id16 Obj(byte first, byte last = 0)
    {
        var bytes = new byte[16];
        bytes[0] = first;
        bytes[15] = last;
        return Id16.WithUuidV4Bits(bytes);
    }

    private static Id16 Change(byte value)
    {
        var bytes = Enumerable.Repeat(value, 16).ToArray();
        bytes[0] = 0xC0;
        return Id16.FromBytes(bytes);
    }

    private static byte[] Label(string prefix, Id16 id) => [.. Encoding.ASCII.GetBytes(prefix), .. id.ToArray()];

    private static byte FirstByte(Id16 id) => id.ToArray()[0];

    /// <summary>Finds the <paramref name="skip"/>-th old object ID with the given first byte whose mapped ID lands in <paramref name="shard"/>.</summary>
    private static Id16 ObjectMappingTo(ReIdMap map, byte shard, byte oldFirst, int skip)
    {
        var bytes = new byte[16];
        bytes[0] = oldFirst;
        for (var i = 0; i < 0x10000; i++)
        {
            bytes[14] = (byte)(i >> 8);
            bytes[15] = (byte)i;
            var candidate = Id16.WithUuidV4Bits(bytes);
            if (FirstByte(map.MapId(candidate)) == shard && skip-- == 0)
            {
                return candidate;
            }
        }

        throw new InvalidOperationException("No candidate found.");
    }

    private static DeletedEntry Entry(Id16 objectId, Id16 finalChangeId, long deletedAt)
        => new(objectId, finalChangeId, new VaultTimestamp(deletedAt)) { UnknownElements = [TlvElement.OfBytes(0x8001, new byte[] { 1 })] };

    private static ShardInput Input(Id16 changeId, long lamport, Id16 deviceId, long? changedAt, params DeletedEntry[] entries)
        => new(changeId, lamport, deviceId, changedAt is { } at ? new VaultTimestamp(at) : null, entries);

    /// <summary>Encodes the closed header of a rebuilt shard by hand.</summary>
    private static byte[] ExpectedInfo(RebuiltShard shard)
    {
        var children = new List<TlvElement>
        {
            TlvElement.OfInt64(0x0001, 5),
            TlvElement.OfInt64(0x0002, shard.Lamport),
            TlvElement.OfId(0x0003, TlvType.Uuid, Id16.Nil),
            TlvElement.OfTimestamp(0x0004, shard.ChangedAt),
        };
        if (shard.Ancestors.Count > 0)
        {
            children.Add(TlvElement.OfContainer(0x0005, shard.Ancestors.Select(static a => TlvElement.OfId(0x0001, TlvType.ChangeRef, a))));
        }

        return TlvEncoder.Encode([TlvElement.OfContainer(0x0001, children)]);
    }

    /// <summary>Encodes the body of a rebuilt shard by hand.</summary>
    private static byte[] ExpectedBody(RebuiltShard shard)
        => TlvEncoder.Encode([TlvElement.OfContainer(
            0x0002,
            shard.Body.Entries.OrderBy(static e => e.ObjectId).Select(static e => TlvElement.OfContainer(
                0x0001,
                [
                    TlvElement.OfId(0x0001, TlvType.ObjectRef, e.ObjectId),
                    TlvElement.OfId(0x0002, TlvType.ChangeRef, e.FinalChangeId),
                    TlvElement.OfTimestamp(0x0003, e.DeletedAt),
                ])))]);

    private static Id16 ExpectedChangeId(ReIdMap map, RebuiltShard shard, IEnumerable<Id16> mappedInputs)
    {
        _ = map;
        var data = new List<byte>();
        data.AddRange(Encoding.ASCII.GetBytes("KLRESH4"));
        data.Add(shard.Shard);
        foreach (var id in mappedInputs.Order())
        {
            data.AddRange(id.ToArray());
        }

        data.AddRange(SHA256.HashData(ExpectedInfo(shard)));
        data.AddRange(SHA256.HashData(ExpectedBody(shard)));
        return Id16.FromBytes(HMACSHA256.HashData(Key, data.ToArray()).AsSpan(0, 16));
    }

    private static byte[] Info(ObjectKind kind, params byte[][] extra) => El(
        0x0001,
        TlvType.Container,
        [
            El(0x0001, TlvType.Int64, I64((long)kind)),
            El(0x0002, TlvType.Int64, I64(1)),
            IdEl(0x0003, TlvType.Uuid, DeviceA),
            El(0x0004, TlvType.Timestamp, I64(1)),
            .. extra,
        ]);

    private static byte[] IdEl(ushort tag, TlvType type, Id16 id) => El(tag, type, id.ToArray());

    private static byte[] El(ushort tag, TlvType type, params byte[][] value)
    {
        var content = Concat(value);
        var result = new byte[TlvHeader.Size + content.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(result, tag);
        result[2] = (byte)type;
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(3), (uint)content.Length);
        content.CopyTo(result, TlvHeader.Size);
        return result;
    }

    private static byte[] I64(long value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return bytes;
    }

    private static byte[] Concat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    private static int IndexOf(byte[] haystack, byte[] needle) => haystack.AsSpan().IndexOf(needle);
}
