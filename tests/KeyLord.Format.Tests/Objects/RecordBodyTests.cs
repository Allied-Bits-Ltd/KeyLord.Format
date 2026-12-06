// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;
using Xunit;

public class RecordBodyTests
{
    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);
    private static readonly string[] ExpectedFieldIds = ["username", "count", "active", "birthday", "key", "username"];
    private static readonly string[] ExpectedHistoryFieldIds = ["password", "count"];

    private static TlvElement Str(ushort tag, string value) => TlvElement.OfString(tag, value);

    private static TlvElement Field(string id, TlvElement value, ushort tag = 0x0022) =>
        TlvElement.OfContainer(tag, new[] { Str(0x0001, id), value });

    private static TlvElement TextField(string id, string text) => Field(id, Str(0x0010, text));

    private static List<TlvElement> Common() => new()
    {
        Str(0x0003, "Title"),
        TlvElement.OfTimestamp(0x0004, Stamp),
        TlvElement.OfTimestamp(0x0005, Stamp),
        Str(0x0020, "login"),
    };

    private static TlvElement Body(IEnumerable<TlvElement> children) => TlvElement.OfContainer(0x0002, children);

    private static void AssertCorrupt(Func<object?> act)
    {
        var ex = Assert.Throws<VaultFormatException>(act);
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    private static void AssertRecordCorrupt(IEnumerable<TlvElement> children) =>
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Record, Body(children)));

    private static RecordBody DecodeRecord(IEnumerable<TlvElement> children) =>
        Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, Body(children)));

    /// <summary>Encodes the body, wraps it in an object plaintext, decodes it again and decodes the body.</summary>
    private static T RoundTrip<T>(ObjectKind kind, T body)
        where T : IObjectBody
    {
        var info = new ObjectInfo(kind, 1, Device, Stamp, [], null, null, null);
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body)));
        return Assert.IsType<T>(BodyCodec.Decode(kind, plaintext.Body));
    }

    [Fact]
    public void Record_RoundTripsAllElements()
    {
        var unknownInRecord = TlvElement.OfBytes(0x8FF0, new byte[] { 1, 2, 3 });
        var unknownInField = TlvElement.OfInt64(0x8FF1, 7);
        var record = new RecordBody(
            "My login",
            Stamp,
            new VaultTimestamp(1_700_000_001_000L),
            "work",
            "login",
            12,
            new[]
            {
                new RecordField("username", new TextValue("alice")),
                new RecordField("count", new IntegerValue(-5)),
                new RecordField("active", new FlagValue(true)),
                new RecordField("birthday", new DateValue(new VaultTimestamp(86_400_000))),
                new RecordField("key", new BinaryValue(new byte[] { 9, 8, 7 })) { UnknownElements = new[] { unknownInField } },
                new RecordField("username", new TextValue("bob")),
            },
            new[]
            {
                new CustomField("Pin", true, new TextValue("1234")),
                new CustomField("Blob", false, new BinaryValue(new byte[] { 1 })),
            },
            "some notes",
            new RecordExpiry(new VaultTimestamp(1_800_000_000_000L), 30),
            new[]
            {
                new HistoryItem(new VaultTimestamp(1_600_000_000_000L), new[] { new RecordField("password", new TextValue("old1")) }),
                new HistoryItem(null, new[] { new RecordField("password", new TextValue("old0")), new RecordField("count", new IntegerValue(1)) }),
            })
        {
            UnknownElements = new[] { unknownInRecord },
        };

        var back = RoundTrip(ObjectKind.Record, record);

        Assert.Equal("My login", back.Title);
        Assert.Equal(Stamp, back.Created);
        Assert.Equal(new VaultTimestamp(1_700_000_001_000L), back.Modified);
        Assert.Equal("work", back.Label);
        Assert.Equal("login", back.CardType);
        Assert.Equal(12L, back.CatalogVersion);
        Assert.Equal(6, back.Fields.Count);
        Assert.Equal(ExpectedFieldIds, back.Fields.Select(f => f.FieldId));
        Assert.Equal(new TextValue("alice"), back.Fields[0].Value);
        Assert.Equal(new IntegerValue(-5), back.Fields[1].Value);
        Assert.Equal(new FlagValue(true), back.Fields[2].Value);
        Assert.Equal(new DateValue(new VaultTimestamp(86_400_000)), back.Fields[3].Value);
        Assert.Equal(new byte[] { 9, 8, 7 }, Assert.IsType<BinaryValue>(back.Fields[4].Value).Bytes.ToArray());
        Assert.Equal(StorageKind.Binary, back.Fields[4].Value.Kind);
        Assert.Equal(new TextValue("bob"), back.Fields[5].Value);
        Assert.Single(back.Fields[4].UnknownElements);
        Assert.Equal(0x8FF1, back.Fields[4].UnknownElements[0].Tag);

        Assert.Equal(2, back.CustomFields.Count);
        Assert.Equal("Pin", back.CustomFields[0].Caption);
        Assert.True(back.CustomFields[0].Secret);
        Assert.Equal(new TextValue("1234"), back.CustomFields[0].Value);
        Assert.False(back.CustomFields[1].Secret);
        Assert.IsType<BinaryValue>(back.CustomFields[1].Value);

        Assert.Equal("some notes", back.Notes);
        Assert.Equal(new VaultTimestamp(1_800_000_000_000L), back.Expiry!.ExpiresAt);
        Assert.Equal(30L, back.Expiry.WarnDays);

        Assert.Equal(2, back.History.Count);
        Assert.Equal(new VaultTimestamp(1_600_000_000_000L), back.History[0].ChangedAt);
        Assert.Single(back.History[0].Fields);
        Assert.Null(back.History[1].ChangedAt);
        Assert.Equal(ExpectedHistoryFieldIds, back.History[1].Fields.Select(f => f.FieldId));
        Assert.Equal(new TextValue("old0"), back.History[1].Fields[0].Value);

        Assert.Single(back.UnknownElements);
        Assert.Equal(0x8FF0, back.UnknownElements[0].Tag);
        Assert.Equal(ObjectKind.Record, back.Kind);
    }

    [Fact]
    public void Record_MinimalBody_DecodesWithEmptyCollections()
    {
        var record = DecodeRecord(Common());
        Assert.Null(record.Label);
        Assert.Null(record.CatalogVersion);
        Assert.Null(record.Notes);
        Assert.Null(record.Expiry);
        Assert.Empty(record.Fields);
        Assert.Empty(record.CustomFields);
        Assert.Empty(record.History);
        Assert.Empty(record.UnknownElements);
    }

    [Fact]
    public void Record_FieldWithTwoValues_IsCorrupt()
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0022, new[] { Str(0x0001, "url"), Str(0x0010, "a"), TlvElement.OfInt64(0x0011, 1) }));
        AssertRecordCorrupt(children);
    }

    [Fact]
    public void Record_FieldWithNoValue_IsCorrupt()
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0022, new[] { Str(0x0001, "url") }));
        AssertRecordCorrupt(children);
    }

    [Fact]
    public void Record_CustomFieldWithTwoValuesOrNone_IsCorrupt()
    {
        var two = Common();
        two.Add(TlvElement.OfContainer(0x0023, new[] { TlvElement.OfBool(0x0002, false), Str(0x0010, "a"), TlvElement.OfBool(0x0012, true) }));
        AssertRecordCorrupt(two);

        var none = Common();
        none.Add(TlvElement.OfContainer(0x0023, new[] { TlvElement.OfBool(0x0002, false) }));
        AssertRecordCorrupt(none);
    }

    [Fact]
    public void Record_CustomFieldWithoutSecret_IsCorrupt()
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0023, new[] { Str(0x0010, "a") }));
        AssertRecordCorrupt(children);
    }

    [Theory]
    [InlineData("Url")]
    [InlineData("1a")]
    [InlineData("a-b")]
    [InlineData("a0123456789012345678901234567890123456789012345678901234567890123")]
    public void Record_BadFieldId_IsCorrupt(string id)
    {
        var children = Common();
        children.Add(TextField(id, "x"));
        AssertRecordCorrupt(children);
    }

    [Fact]
    public void Record_FieldId64Characters_Accepted()
    {
        var children = Common();
        children.Add(TextField("a012345678901234567890123456789012345678901234567890123456789012", "x"));
        Assert.Equal(64, DecodeRecord(children).Fields[0].FieldId.Length);
    }

    [Fact]
    public void Record_256Fields_Accepted_257_Corrupt()
    {
        var ok = Common();
        ok.AddRange(Enumerable.Repeat(TextField("f", "x"), 256));
        Assert.Equal(256, DecodeRecord(ok).Fields.Count);

        var bad = Common();
        bad.AddRange(Enumerable.Repeat(TextField("f", "x"), 257));
        AssertRecordCorrupt(bad);
    }

    [Fact]
    public void Record_Binary65536_Accepted_65537_Corrupt()
    {
        var ok = Common();
        ok.Add(Field("blob", TlvElement.OfBytes(0x0014, new byte[65_536])));
        Assert.Equal(65_536, Assert.IsType<BinaryValue>(DecodeRecord(ok).Fields[0].Value).Bytes.Length);

        var bad = Common();
        bad.Add(Field("blob", TlvElement.OfBytes(0x0014, new byte[65_537])));
        AssertRecordCorrupt(bad);
    }

    [Fact]
    public void Record_Notes1048576_Accepted_1048577_Corrupt()
    {
        var ok = Common();
        ok.Add(Str(0x0025, new string('n', 1_048_576)));
        Assert.Equal(1_048_576, DecodeRecord(ok).Notes!.Length);

        var bad = Common();
        bad.Add(Str(0x0025, new string('n', 1_048_577)));
        AssertRecordCorrupt(bad);
    }

    [Fact]
    public void Record_Title65536Bytes_Accepted_65537Bytes_Corrupt()
    {
        var ok = Common();
        ok[0] = Str(0x0003, new string('t', 65_536));
        Assert.Equal(65_536, DecodeRecord(ok).Title.Length);

        var bad = Common();
        bad[0] = Str(0x0003, new string('t', 65_537));
        AssertRecordCorrupt(bad);
    }

    [Fact]
    public void Record_Title65537Bytes_IsCorrupt()
    {
        var bad = Common();
        bad[0] = Str(0x0003, new string('t', 65_537));
        AssertRecordCorrupt(bad);
    }

    [Fact]
    public void Record_TextValue65537Bytes_IsCorrupt()
    {
        var children = Common();
        children.Add(TextField("f", new string('x', 65_537)));
        AssertRecordCorrupt(children);
    }

    [Fact]
    public void Record_MissingRequiredElements_IsCorrupt()
    {
        foreach (var missing in new ushort[] { 0x0003, 0x0004, 0x0005, 0x0020 })
        {
            AssertRecordCorrupt(Common().Where(e => e.Tag != missing));
        }
    }

    [Theory]
    [InlineData(0L, true)]
    [InlineData(3650L, true)]
    [InlineData(3651L, false)]
    [InlineData(-1L, false)]
    public void Record_WarnDays_RangeIsChecked(long days, bool accepted)
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0026, new[] { TlvElement.OfTimestamp(0x0001, Stamp), TlvElement.OfInt64(0x0002, days) }));
        if (accepted)
        {
            Assert.Equal(days, DecodeRecord(children).Expiry!.WarnDays);
        }
        else
        {
            AssertRecordCorrupt(children);
        }
    }

    [Fact]
    public void Record_WarnDays3651_IsCorrupt()
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0026, new[] { TlvElement.OfTimestamp(0x0001, Stamp), TlvElement.OfInt64(0x0002, 3651) }));
        AssertRecordCorrupt(children);
    }

    [Fact]
    public void Record_ExpiryWithoutExpiresAt_IsCorrupt()
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0026, new[] { TlvElement.OfInt64(0x0002, 5) }));
        AssertRecordCorrupt(children);
    }

    private static TlvElement HistoryItemOf(int fields) => TlvElement.OfContainer(
        0x0001,
        new[] { TlvElement.OfTimestamp(0x0001, Stamp) }.Concat(Enumerable.Repeat(Field("f", Str(0x0010, "x"), 0x0002), fields)));

    private static List<TlvElement> WithHistory(params TlvElement[] items)
    {
        var children = Common();
        children.Add(TlvElement.OfContainer(0x0028, items));
        return children;
    }

    [Fact]
    public void Record_HistoryItem32Fields_Accepted()
    {
        Assert.Equal(32, DecodeRecord(WithHistory(HistoryItemOf(32))).History[0].Fields.Count);
    }

    [Fact]
    public void Record_HistoryItem33Fields_IsCorrupt() => AssertRecordCorrupt(WithHistory(HistoryItemOf(33)));

    [Fact]
    public void Record_HistoryItemNoFields_IsCorrupt() => AssertRecordCorrupt(WithHistory(HistoryItemOf(0)));

    [Fact]
    public void Record_1000HistoryItems_Accepted()
    {
        Assert.Equal(1000, DecodeRecord(WithHistory(Enumerable.Repeat(HistoryItemOf(1), 1000).ToArray())).History.Count);
    }

    [Fact]
    public void Record_1001HistoryItems_IsCorrupt() =>
        AssertRecordCorrupt(WithHistory(Enumerable.Repeat(HistoryItemOf(1), 1001).ToArray()));

    [Fact]
    public void Record_CustomFieldCaption128Runes_Accepted()
    {
        var emoji = char.ConvertFromUtf32(0x1F600);
        var ok = Common();
        ok.Add(TlvElement.OfContainer(0x0023, new[] { Str(0x0001, string.Concat(Enumerable.Repeat(emoji, 128))), TlvElement.OfBool(0x0002, false), Str(0x0010, "v") }));
        Assert.Equal(128, DecodeRecord(ok).CustomFields[0].Caption.EnumerateRunes().Count());
    }

    [Fact]
    public void Record_CustomFieldCaption129Runes_IsCorrupt()
    {
        var emoji = char.ConvertFromUtf32(0x1F600);
        var bad = Common();
        bad.Add(TlvElement.OfContainer(0x0023, new[] { Str(0x0001, string.Concat(Enumerable.Repeat(emoji, 129))), TlvElement.OfBool(0x0002, false), Str(0x0010, "v") }));
        AssertRecordCorrupt(bad);
    }

    [Fact]
    public void Record_UnknownCriticalElement_IsCorrupt()
    {
        var children = Common();
        children.Add(TlvElement.OfInt64(0x0FF0, 1));
        AssertRecordCorrupt(children);
    }

    [Fact]
    public void Record_UnknownIgnorableElements_SurviveReencode()
    {
        var history = TlvElement.OfContainer(
            0x0028,
            new[]
            {
                TlvElement.OfInt64(0x8FF5, 55),
                TlvElement.OfContainer(0x0001, new[] { Field("f", Str(0x0010, "x"), 0x0002), TlvElement.OfInt64(0x8FF6, 66) }),
            });
        var children = Common();
        children.Add(TlvElement.OfInt64(0x8FF0, 10));
        children.Add(TlvElement.OfContainer(0x0022, new[] { Str(0x0001, "f"), Str(0x0010, "x"), TlvElement.OfInt64(0x8FF1, 11) }));
        children.Add(TlvElement.OfContainer(0x0023, new[] { TlvElement.OfBool(0x0002, true), Str(0x0010, "x"), TlvElement.OfInt64(0x8FF2, 12) }));
        children.Add(TlvElement.OfContainer(0x0026, new[] { TlvElement.OfTimestamp(0x0001, Stamp), TlvElement.OfInt64(0x8FF3, 13) }));
        children.Add(history);

        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null);
        var first = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, Body(children)));
        var body = Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, first.Body));

        var second = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body)));
        Assert.Equal(first.Body.Children.Select(Describe).Order(), second.Body.Children.Select(Describe).Order());

        var again = Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, second.Body));
        Assert.Equal(0x8FF0, Assert.Single(again.UnknownElements).Tag);
        Assert.Equal(0x8FF1, Assert.Single(again.Fields[0].UnknownElements).Tag);
        Assert.Equal(0x8FF2, Assert.Single(again.CustomFields[0].UnknownElements).Tag);
        Assert.Equal(0x8FF3, Assert.Single(again.Expiry!.UnknownElements).Tag);
        Assert.Equal(0x8FF5, Assert.Single(again.HistoryUnknownElements).Tag);
        Assert.Equal(0x8FF6, Assert.Single(again.History[0].UnknownElements).Tag);
    }

    private static string Describe(TlvElement element) =>
        $"{element.Tag:X4}:{element.Type}:{Convert.ToHexString(element.Value.Span)}[{string.Join(',', element.Children.OrderBy(c => c.Tag).Select(Describe))}]";

    [Fact]
    public void Record_DateBefore1970_RoundTripsExactly()
    {
        var record = new RecordBody(
            "Old",
            new VaultTimestamp(-1),
            new VaultTimestamp(-1),
            null,
            "login",
            null,
            new[] { new RecordField("birthday", new DateValue(new VaultTimestamp(-631_152_000_000))) },
            [],
            null,
            new RecordExpiry(new VaultTimestamp(long.MinValue + 1), null),
            []);

        var back = RoundTrip(ObjectKind.Record, record);

        Assert.Equal(-1L, back.Created.UnixMilliseconds);
        Assert.Equal(-1L, back.Modified.UnixMilliseconds);
        Assert.Equal(-631_152_000_000L, Assert.IsType<DateValue>(back.Fields[0].Value).Value.UnixMilliseconds);
        Assert.Equal(long.MinValue + 1, back.Expiry!.ExpiresAt.UnixMilliseconds);
        Assert.Null(back.Expiry.WarnDays);
    }

    [Fact]
    public void Encode_EmptyTextValue_IsOmitted()
    {
        var record = new RecordBody(
            "T",
            Stamp,
            Stamp,
            string.Empty,
            "login",
            null,
            new[]
            {
                new RecordField("empty", new TextValue(string.Empty)),
                new RecordField("kept", new TextValue("x")),
            },
            new[] { new CustomField(string.Empty, false, new TextValue(string.Empty)) },
            string.Empty,
            null,
            new[] { new HistoryItem(null, new[] { new RecordField("empty", new TextValue(string.Empty)) }) });

        var encoded = BodyCodec.Encode(record);

        Assert.Equal(0x0002, encoded.Tag);
        Assert.Single(encoded.All(0x0022));
        Assert.Empty(encoded.All(0x0023));
        Assert.Empty(encoded.All(0x0028));
        Assert.Empty(encoded.All(0x0025));
        Assert.Empty(encoded.All(0x0006));
        var back = RoundTrip(ObjectKind.Record, record);
        Assert.Equal("kept", Assert.Single(back.Fields).FieldId);
        Assert.Empty(back.History);
    }

    [Fact]
    public void Encode_EmptyFieldWithUnknownElements_IsRejected()
    {
        var unknown = new[] { TlvElement.OfInt64(0x8FF0, 1) };
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(Minimal(
            fields: new[] { new RecordField("f", new TextValue(string.Empty)) { UnknownElements = unknown } })));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(Minimal(
            custom: new[] { new CustomField(string.Empty, false, new TextValue(string.Empty)) { UnknownElements = unknown } })));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(Minimal(
            custom: new[] { new CustomField("Caption", false, new TextValue(string.Empty)) })));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(Minimal(
            custom: new[] { new CustomField(string.Empty, true, new TextValue(string.Empty)) })));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(Minimal(
            history: new[] { new HistoryItem(null, new[] { new RecordField("f", new TextValue(string.Empty)) }) { UnknownElements = unknown } })));
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(Minimal(
            history: new[] { new HistoryItem(null, []) { UnknownElements = unknown } })));
    }

    [Fact]
    public void Encode_EmptyFieldsWithNothingElse_AreDropped()
    {
        var encoded = BodyCodec.Encode(Minimal(
            fields: new[] { new RecordField("f", new TextValue(string.Empty)) },
            custom: new[] { new CustomField(string.Empty, false, new TextValue(string.Empty)) },
            history: new[] { new HistoryItem(null, []) }));
        Assert.Empty(encoded.All(0x0022));
        Assert.Empty(encoded.All(0x0023));
        Assert.Empty(encoded.All(0x0028));
    }

    [Fact]
    public void Encode_NullUnknownElements_AreTreatedAsEmpty()
    {
        var record = Minimal(
            fields: new[] { new RecordField("f", new TextValue("x")) { UnknownElements = null! } },
            custom: new[] { new CustomField("c", false, new TextValue("x")) { UnknownElements = null! } },
            history: new[] { new HistoryItem(null, new[] { new RecordField("f", new TextValue("x")) }) { UnknownElements = null! } }) with
        {
            UnknownElements = null!,
            HistoryUnknownElements = null!,
        };
        Assert.Equal(0x0002, BodyCodec.Encode(record).Tag);
        Assert.Equal(0x0002, BodyCodec.Encode(new FolderBody("F", Stamp, Stamp, null) { UnknownElements = null! }).Tag);
        Assert.Equal(0x0002, BodyCodec.Encode(new TombstoneBody(Stamp, ObjectKind.Folder) { UnknownElements = null! }).Tag);
    }

    private static RecordBody Minimal(
        IReadOnlyList<RecordField>? fields = null,
        IReadOnlyList<CustomField>? custom = null,
        IReadOnlyList<HistoryItem>? history = null) =>
        new("T", Stamp, Stamp, null, "login", null, fields ?? [], custom ?? [], null, null, history ?? []);

    [Fact]
    public void Decode_UnknownElements_AreDetachedFromThePlaintextBuffer()
    {
        var nested = TlvElement.OfContainer(0x8FF9, new[] { TlvElement.OfBytes(0x8FFA, new byte[] { 1, 2, 3, 4 }), TlvElement.OfString(0x8FFB, "secret") });
        var children = Common();
        children.Add(nested);
        children.Add(TlvElement.OfContainer(0x0022, new[] { Str(0x0001, "f"), Str(0x0010, "x"), nested }));
        var info = new ObjectInfo(ObjectKind.Record, 1, Device, Stamp, [], null, null, null) { UnknownElements = new[] { nested } };
        var buffer = ObjectPlaintextCodec.Encode(info, Body(children), new[] { nested });

        var plaintext = ObjectPlaintextCodec.Decode(buffer);
        var record = Assert.IsType<RecordBody>(BodyCodec.Decode(ObjectKind.Record, plaintext.Body));
        var before = Convert.ToHexString(ObjectPlaintextCodec.Encode(plaintext.Info, BodyCodec.Encode(record), plaintext.UnknownRootElements));

        Array.Clear(buffer);

        var after = Convert.ToHexString(ObjectPlaintextCodec.Encode(plaintext.Info, BodyCodec.Encode(record), plaintext.UnknownRootElements));
        Assert.Equal(before, after);
        Assert.Contains(Convert.ToHexString(TlvEncoder.Encode(new[] { nested })), after, StringComparison.Ordinal);
    }

    [Fact]
    public void Decode_UnknownKindBody_IsDetachedFromThePlaintextBuffer()
    {
        var body = Body(new[] { TlvElement.OfContainer(0x0001, new[] { TlvElement.OfBytes(0x0002, new byte[] { 9, 9, 9 }) }) });
        var info = new ObjectInfo((ObjectKind)42, 1, Device, Stamp, [], null, null, null);
        var buffer = ObjectPlaintextCodec.Encode(info, body);

        var plaintext = ObjectPlaintextCodec.Decode(buffer);
        var unknown = BodyCodec.Decode((ObjectKind)42, plaintext.Body);
        var before = Convert.ToHexString(TlvEncoder.Encode(new[] { BodyCodec.Encode(unknown) }));

        Array.Clear(buffer);

        Assert.Equal(before, Convert.ToHexString(TlvEncoder.Encode(new[] { BodyCodec.Encode(unknown) })));
        Assert.Equal(Convert.ToHexString(TlvEncoder.Encode(new[] { body })), before);
    }

    [Fact]
    public void Encode_TooManyFields_IsRejected()
    {
        var record = new RecordBody(
            "T",
            Stamp,
            Stamp,
            null,
            "login",
            null,
            Enumerable.Repeat(new RecordField("f", new TextValue("x")), 257).ToArray(),
            [],
            null,
            null,
            []);
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(record));
    }

    [Fact]
    public void Encode_BadFieldId_IsRejected()
    {
        var record = new RecordBody("T", Stamp, Stamp, null, "login", null, new[] { new RecordField("Bad Id", new FlagValue(true)) }, [], null, null, []);
        Assert.Throws<ArgumentException>(() => BodyCodec.Encode(record));
    }

    [Fact]
    public void Folder_RoundTrip_WithLabelAndUnknownElement()
    {
        var folder = new FolderBody("Work", Stamp, new VaultTimestamp(1_700_000_005_000L), "blue")
        {
            UnknownElements = new[] { TlvElement.OfInt64(0x8FF0, 99) },
        };

        var back = RoundTrip(ObjectKind.Folder, folder);

        Assert.Equal("Work", back.Title);
        Assert.Equal(Stamp, back.Created);
        Assert.Equal(new VaultTimestamp(1_700_000_005_000L), back.Modified);
        Assert.Equal("blue", back.Label);
        Assert.Equal(ObjectKind.Folder, back.Kind);
        Assert.Equal(0x8FF0, Assert.Single(back.UnknownElements).Tag);
    }

    [Fact]
    public void Folder_MissingTitle_IsCorrupt()
    {
        var body = Body(new[] { TlvElement.OfTimestamp(0x0004, Stamp), TlvElement.OfTimestamp(0x0005, Stamp) });
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Folder, body));
    }

    [Fact]
    public void Folder_RecordElement_IsCorrupt()
    {
        var body = Body(Common());
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Folder, body));
    }

    [Fact]
    public void Folder_ThroughPlaintextCodec_RejectsMissingTitle()
    {
        var info = new ObjectInfo(ObjectKind.Folder, 1, Device, Stamp, [], null, null, null);
        var bytes = ObjectPlaintextCodec.Encode(info, Body(new[] { TlvElement.OfTimestamp(0x0004, Stamp), TlvElement.OfTimestamp(0x0005, Stamp) }));
        AssertCorrupt(() => ObjectPlaintextCodec.Decode(bytes));
    }

    [Fact]
    public void Tombstone_RoundTrip_PreviousKindAndDeletedAt()
    {
        var tombstone = new TombstoneBody(new VaultTimestamp(-5), ObjectKind.Record)
        {
            UnknownElements = new[] { TlvElement.OfInt64(0x8FF0, 1) },
        };

        var back = RoundTrip(ObjectKind.Tombstone, tombstone);

        Assert.Equal(-5L, back.DeletedAt.UnixMilliseconds);
        Assert.Equal(ObjectKind.Record, back.PreviousKind);
        Assert.Equal(ObjectKind.Tombstone, back.Kind);
        Assert.Single(back.UnknownElements);
    }

    [Fact]
    public void Tombstone_UnknownPreviousKind_RoundTrips()
    {
        var back = RoundTrip(ObjectKind.Tombstone, new TombstoneBody(Stamp, (ObjectKind)42));
        Assert.Equal((ObjectKind)42, back.PreviousKind);
    }

    [Fact]
    public void Tombstone_MissingPreviousKind_IsCorrupt()
    {
        var body = Body(new[] { TlvElement.OfTimestamp(0x0001, Stamp) });
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Tombstone, body));
    }

    [Fact]
    public void Tombstone_MissingDeletedAt_IsCorrupt()
    {
        var body = Body(new[] { TlvElement.OfInt64(0x0002, 2) });
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Tombstone, body));
    }

    [Fact]
    public void Tombstone_PreviousKindNotPositive_IsCorrupt()
    {
        var body = Body(new[] { TlvElement.OfTimestamp(0x0001, Stamp), TlvElement.OfInt64(0x0002, 0) });
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Tombstone, body));
    }

    [Fact]
    public void BodyCodec_DecodeKnownKinds_ReturnIObjectBodyWithMatchingKind()
    {
        var folder = BodyCodec.Decode(ObjectKind.Folder, BodyCodec.Encode(new FolderBody("F", Stamp, Stamp, null)));
        var record = BodyCodec.Decode(ObjectKind.Record, BodyCodec.Encode(new RecordBody("R", Stamp, Stamp, null, "login", null, [], [], null, null, [])));
        var tombstone = BodyCodec.Decode(ObjectKind.Tombstone, BodyCodec.Encode(new TombstoneBody(Stamp, ObjectKind.Folder)));

        Assert.IsType<FolderBody>(folder);
        Assert.Equal(ObjectKind.Folder, folder.Kind);
        Assert.IsType<RecordBody>(record);
        Assert.Equal(ObjectKind.Record, record.Kind);
        Assert.IsType<TombstoneBody>(tombstone);
        Assert.Equal(ObjectKind.Tombstone, tombstone.Kind);
    }

    [Fact]
    public void BodyCodec_UnknownKind_IsKeptAsUnknownBody()
    {
        var raw = Body(new[] { TlvElement.OfInt64(0x0001, 1) });
        var body = BodyCodec.Decode((ObjectKind)42, raw);
        var unknown = Assert.IsType<UnknownBody>(body);
        Assert.Equal((ObjectKind)42, unknown.Kind);
        Assert.Equal(TlvEncoder.Encode(new[] { raw }), TlvEncoder.Encode(new[] { BodyCodec.Encode(unknown) }));
    }

    [Fact]
    public void BodyCodec_BodyThatIsNotAContainerWithTag2_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Folder, TlvElement.OfContainer(0x0003, [])));
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Folder, TlvElement.OfInt64(0x0002, 1)));
    }
}
