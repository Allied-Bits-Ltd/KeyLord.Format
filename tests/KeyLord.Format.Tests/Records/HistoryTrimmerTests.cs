// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class HistoryTrimmerTests
{
    private static readonly VaultTimestamp Earlier = new(1_750_000_000_000L);

    private static readonly ObjectInfo Info =
        new(ObjectKind.Record, 1, Id16.Parse("d0d0d0d0-0000-4000-8000-000000000001"), Earlier, [], null, "tests", null);

    [Fact]
    public void Trim_RecordFits_Unchanged_NothingDropped()
    {
        var body = Record([Group(1), Password(2)]);

        var result = HistoryTrimmer.TrimKeyHistory(body, FitsWithItems(2), out var dropped);

        Assert.Same(body, result);
        Assert.Equal(0, dropped);
    }

    [Fact]
    public void Trim_KeepsKeyChangesAndOtherItems_InOrder()
    {
        var items = new[] { Group(1), Password(2), Group(3), Password(4), Group(5) };
        var keyChanges = new[]
        {
            new KeyChange(Earlier, "certificate", "certificate", (ReadOnlyMemory<byte>?)null, new byte[32]),
            new KeyChange(Earlier, "certificate", "certificate", new byte[32], Enumerable.Repeat((byte)1, 32).ToArray()),
        };
        var keyChangesUnknown = new[] { TlvElement.OfBytes(0x8010, new byte[] { 1, 2, 3 }) };
        var historyUnknown = new[] { TlvElement.OfBytes(0x8011, new byte[] { 4 }) };
        var body = Record(items) with
        {
            KeyChanges = keyChanges,
            KeyChangesUnknownElements = keyChangesUnknown,
            HistoryUnknownElements = historyUnknown,
        };

        var result = HistoryTrimmer.TrimKeyHistory(body, FitsWithItems(3), out var dropped);

        Assert.NotNull(result);
        Assert.Equal(2, dropped);
        Assert.Equal(new[] { items[1], items[3], items[4] }, result.History);
        Assert.Same(keyChanges, result.KeyChanges);
        Assert.Same(keyChangesUnknown, result.KeyChangesUnknownElements);
        Assert.Same(historyUnknown, result.HistoryUnknownElements);
        Assert.Equal(body with { History = result.History }, result);
    }

    [Fact]
    public void Trim_DropsOldestKeyTextHistoryToo_InAppendedOrder()
    {
        var items = new[] { Group(1), KeyText(2), Password(3), MalformedGroup(4), KeyText(5), Password(6) };
        var body = Record(items);

        var result = HistoryTrimmer.TrimKeyHistory(body, FitsWithItems(3), out var dropped);

        Assert.NotNull(result);
        Assert.Equal(3, dropped);
        Assert.Equal(new[] { items[2], items[4], items[5] }, result.History);
    }

    [Fact]
    public void Trim_MixedItemWithGroup_DroppedWhole()
    {
        var mixed = new HistoryItem(new VaultTimestamp(1), [Field("password", new TextValue("p")), CertificateField(1)]);
        var items = new[] { Password(0), mixed, Password(2) };

        var result = HistoryTrimmer.TrimKeyHistory(Record(items), FitsWithItems(2), out var dropped);

        Assert.NotNull(result);
        Assert.Equal(1, dropped);
        Assert.Equal(new[] { items[0], items[2] }, result.History);
    }

    [Fact]
    public void Trim_StillTooLargeWithoutKeyHistory_ReturnsNull()
    {
        var body = Record([Group(1), Password(2), Password(3)]);

        var result = HistoryTrimmer.TrimKeyHistory(body, FitsWithItems(1), out var dropped);

        Assert.Null(result);
        Assert.Equal(0, dropped);
    }

    [Fact]
    public void Trim_SameInput_SameResult()
    {
        var items = Enumerable.Range(0, 12).Select(static i => (i % 3) switch
        {
            0 => Group(i),
            1 => KeyText(i),
            _ => Password(i),
        }).ToArray();
        var body = Record(items);

        var first = HistoryTrimmer.TrimKeyHistory(body, FitsWithItems(7), out var firstDropped);
        var second = HistoryTrimmer.TrimKeyHistory(body, FitsWithItems(7), out var secondDropped);

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Equal(5, firstDropped);
        Assert.Equal(firstDropped, secondDropped);
        Assert.Equal(first.History, second.History);
        Assert.Equal(new[] { items[2], items[5], items[7], items[8], items[9], items[10], items[11] }, first.History);
    }

    [Fact]
    public void Trim_PlantedThousandKeyTextItemsThatCannotFit_RefusedAfterTwoEncodes()
    {
        var items = Enumerable.Range(0, 1_000).Select(KeyText).ToArray();
        var large = Enumerable.Range(0, 60).Select(static i => Field("username", new TextValue(new string('u', 60_000)))).ToArray();
        var body = Record(items) with { Notes = new string('n', FormatLimits.MaxNotesLength), Fields = large };
        var calls = 0;

        var result = HistoryTrimmer.TrimKeyHistory(
            body,
            r =>
            {
                calls++;
                return RealLength(r);
            },
            out var dropped);

        Assert.Null(result);
        Assert.Equal(0, dropped);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void Trim_ThousandDroppableItems_BoundedLengthCalls_SameAsOneByOne()
    {
        var items = Enumerable.Range(0, 1_000).Select(static i => i % 2 == 0 ? KeyText(i) : Group(i)).Append(Password(5_000)).ToArray();
        var body = Record(items);
        var calls = 0;
        Func<RecordBody, long> length = b =>
        {
            calls++;
            return FitsWithItems(101)(b);
        };

        var result = HistoryTrimmer.TrimKeyHistory(body, length, out var dropped);
        var expected = TrimOneByOne(body, FitsWithItems(101), out var expectedDropped);

        Assert.NotNull(result);
        Assert.Equal(900, dropped);
        Assert.Equal(expectedDropped, dropped);
        Assert.Equal(expected!.History, result.History);
        Assert.InRange(calls, 1, 2 + 10);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(37)]
    [InlineData(500)]
    [InlineData(2_000)]
    [InlineData(4_000)]
    [InlineData(100_000)]
    public void Trim_RealEncodedLengths_ByteIdenticalToOneByOne(int excess)
    {
        var items = Enumerable.Range(0, 30).Select(static i => (i % 4) switch
        {
            0 => Group(i),
            1 => KeyText(i),
            2 => Password(i),
            _ => MalformedGroup(i),
        }).ToArray();
        var body = Record(items) with { Notes = "notes" };

        // Shift the limit so that the record exceeds it by 'excess' bytes, exactly as measured by the encoder.
        var shift = FormatLimits.MaxObjectPlaintextLength - 7 - RealLength(body) + excess;
        Func<RecordBody, long> length = r => RealLength(r) + shift;
        var result = HistoryTrimmer.TrimKeyHistory(body, length, out var dropped);
        var expected = TrimOneByOne(body, length, out var expectedDropped);

        Assert.Equal(expectedDropped, dropped);
        Assert.Equal(expected is null, result is null);
        if (expected is not null)
        {
            Assert.Equal(Encoded(expected), Encoded(result!));
        }
    }

    /// <summary>The reference: drop the droppable items one at a time, oldest first, measuring after each.</summary>
    private static RecordBody? TrimOneByOne(RecordBody body, Func<RecordBody, long> unpaddedLength, out int dropped)
    {
        dropped = 0;
        if (unpaddedLength(body) + 7 <= FormatLimits.MaxObjectPlaintextLength)
        {
            return body;
        }

        var history = body.History.ToList();
        var count = 0;
        for (var i = 0; i < history.Count;)
        {
            if (!HistoryTrimmer.HoldsKeyHistory(history[i]))
            {
                i++;
                continue;
            }

            history.RemoveAt(i);
            count++;
            var trimmed = body with { History = history.ToArray() };
            if (unpaddedLength(trimmed) + 7 <= FormatLimits.MaxObjectPlaintextLength)
            {
                dropped = count;
                return trimmed;
            }
        }

        return null;
    }

    private static long RealLength(RecordBody body) => VaultAssembler.UnpaddedPlaintextLength(Info, body, []);

    private static byte[] Encoded(RecordBody body) => TlvEncoder.Encode([BodyCodec.Encode(body)]);

    /// <summary>A length function under which a record fits the object limit exactly when it holds at most the given number of history items.</summary>
    private static Func<RecordBody, long> FitsWithItems(int maxItems) =>
        b => FormatLimits.MaxObjectPlaintextLength - 7 - maxItems + b.History.Count;

    private static RecordBody Record(IReadOnlyList<HistoryItem> history) =>
        new("t", Earlier, Earlier, null, "kl.certificate", null, [CertificateField(99)], [], null, null, history);

    private static RecordField Field(string id, FieldValue value) => new(id, value);

    private static RecordField CertificateField(int n) =>
        Field("certificate", new GroupValue([new GroupPart("certificate", new BinaryValue(new byte[] { (byte)n, 1, 2 }))]));

    private static HistoryItem Group(int n) => new(new VaultTimestamp(n), [CertificateField(n)]);

    private static HistoryItem MalformedGroup(int n) =>
        new(new VaultTimestamp(n), [Field("certificate", new MalformedGroupValue(MalformedGroupReason.DuplicatePartId, TlvElement.OfContainer(0x0015, [])))]);

    private static HistoryItem KeyText(int n) => new(new VaultTimestamp(n), [Field("key_text", new TextValue("key " + n))]);

    private static HistoryItem Password(int n) => new(new VaultTimestamp(n), [Field("password", new TextValue("p" + n))]);
}
