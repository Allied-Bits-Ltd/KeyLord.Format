// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Attachments;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <summary>Decodes and encodes the body of an object.</summary>
public static partial class BodyCodec
{
    private const ushort BodyTag = 0x0002;
    private const ushort TitleTag = 0x0003;
    private const ushort CreatedTag = 0x0004;
    private const ushort ModifiedTag = 0x0005;
    private const ushort LabelTag = 0x0006;
    private const ushort CardTypeTag = 0x0020;
    private const ushort CatalogVersionTag = 0x8021;
    private const ushort FieldTag = 0x0022;
    private const ushort CustomFieldTag = 0x0023;
    private const ushort NotesTag = 0x0025;
    private const ushort ExpiryTag = 0x0026;
    private const ushort HistoryTag = 0x0028;
    private const ushort KeyChangesTag = 0x0029;
    private const ushort KeyChangeTag = 0x0001;
    private const ushort KeyChangeChangedAtTag = 0x0001;
    private const ushort KeyChangeFieldIdTag = 0x0002;
    private const ushort OldFingerprintTag = 0x0003;
    private const ushort NewFingerprintTag = 0x0004;
    private const ushort KeyChangePartIdTag = 0x0005;
    private const int FingerprintLength = 32;
    private const ushort HistoryItemTag = 0x0001;
    private const ushort HistoryFieldTag = 0x0002;
    private const ushort FieldIdTag = 0x0001;
    private const ushort CaptionTag = 0x0001;
    private const ushort SecretTag = 0x0002;
    private const ushort ChangedAtTag = 0x0001;
    private const ushort ExpiresAtTag = 0x0001;
    private const ushort WarnDaysTag = 0x0002;
    private const ushort DeletedAtTag = 0x0001;
    private const ushort PreviousKindTag = 0x0002;
    private const ushort TextTag = 0x0010;
    private const ushort IntegerTag = 0x0011;
    private const ushort FlagTag = 0x0012;
    private const ushort DateTag = 0x0013;
    private const ushort BinaryTag = 0x0014;
    private const ushort GroupTag = 0x0015;
    private const ushort PartTag = 0x0001;
    private const ushort PartIdTag = 0x0001;
    private const ushort AttachmentNameTag = 0x0002;
    private const ushort AttachmentSizeTag = 0x0003;
    private const ushort Sha256Tag = 0x0004;
    private const ushort ChunkListTag = 0x0005;
    private const ushort MediaTypeTag = 0x8006;
    private const ushort AttachmentCreatedTag = 0x0007;
    private const ushort ChunkRefTag = 0x0001;
    private const ushort ChunkIndexTag = 0x0001;
    private const ushort ChunkDataTag = 0x0002;
    private const int MaxAttachmentNameRunes = 255;
    private const int Sha256Length = 32;
    private const int MaxCaptionRunes = 128;
    private const int MaxFieldIdLength = 64;
    private const long MaxWarnDays = 3_650;

    private static readonly ushort[] FolderTags = [TitleTag, CreatedTag, ModifiedTag, LabelTag];

    private static readonly ushort[] RecordTags =
        [TitleTag, CreatedTag, ModifiedTag, LabelTag, CardTypeTag, CatalogVersionTag, FieldTag, CustomFieldTag, NotesTag, ExpiryTag, HistoryTag, KeyChangesTag];

    private static readonly ushort[] FieldElementTags = [FieldIdTag, TextTag, IntegerTag, FlagTag, DateTag, BinaryTag, GroupTag];
    private static readonly ushort[] CustomFieldElementTags = [CaptionTag, SecretTag, TextTag, IntegerTag, FlagTag, DateTag, BinaryTag, GroupTag];
    private static readonly ushort[] ExpiryElementTags = [ExpiresAtTag, WarnDaysTag];
    private static readonly ushort[] HistoryElementTags = [HistoryItemTag];
    private static readonly ushort[] HistoryItemElementTags = [ChangedAtTag, HistoryFieldTag];
    private static readonly ushort[] KeyChangesElementTags = [KeyChangeTag];

    private static readonly ushort[] KeyChangeElementTags =
        [KeyChangeChangedAtTag, KeyChangeFieldIdTag, OldFingerprintTag, NewFingerprintTag, KeyChangePartIdTag];

    private static readonly ushort[] TombstoneTags = [DeletedAtTag, PreviousKindTag];

    private static readonly ushort[] AttachmentTags =
        [AttachmentNameTag, AttachmentSizeTag, Sha256Tag, ChunkListTag, MediaTypeTag, AttachmentCreatedTag];

    private static readonly ushort[] ChunkListElementTags = [ChunkRefTag];
    private static readonly ushort[] ChunkTags = [ChunkIndexTag, ChunkDataTag];

    /// <summary>Decodes the body element of an object of the given Kind.</summary>
    /// <param name="kind">The Kind of the object.</param>
    /// <param name="body">The body element, a container with tag 0x0002.</param>
    /// <returns>The decoded body; folders, records, attachments, chunks, tombstones and the derived-identifier Kinds get their own types, any other Kind an <see cref="UnknownBody"/>.</returns>
    /// <exception cref="VaultFormatException">The body breaks the rules of its Kind (<see cref="FormatError.Corrupt"/>).</exception>
    public static IObjectBody Decode(ObjectKind kind, TlvElement body)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (body.Tag != BodyTag || body.Type != TlvType.Container)
        {
            throw Corrupt();
        }

        switch (kind)
        {
            case ObjectKind.Folder:
                return DecodeFolder(Validate(kind, body));
            case ObjectKind.Record:
                return DecodeRecord(Validate(kind, body));
            case ObjectKind.Tombstone:
                return DecodeTombstone(Validate(kind, body));
            case ObjectKind.Attachment:
                return DecodeAttachment(Validate(kind, body));
            case ObjectKind.AttachmentChunk:
                return DecodeChunk(Validate(kind, body));
            case ObjectKind.DeletedSetShard:
                return DecodeShard(Validate(kind, body));
            case ObjectKind.DeviceState:
                return DecodeDeviceState(Validate(kind, body));
            case ObjectKind.EpochRecipients:
                return DecodeRecipients(Validate(kind, body));
            case ObjectKind.ReIdKeyHistory:
                return DecodeReIdHistory(Validate(kind, body));
            default:
                return new UnknownBody(kind, body.Detach());
        }
    }

    /// <summary>
    /// Encodes a body into the body element of an object. An empty Text value is not written, so a field, custom field or
    /// history item that ends up empty is dropped; that is allowed only when it carries nothing else (for a custom field:
    /// no caption, not secret, no unknown elements). Otherwise the call fails rather than lose data.
    /// </summary>
    /// <param name="body">The body.</param>
    /// <returns>A container with tag 0x0002.</returns>
    /// <exception cref="ArgumentException">The body breaks a format rule, for example a limit or the field identifier pattern.</exception>
    public static TlvElement Encode(IObjectBody body)
    {
        ArgumentNullException.ThrowIfNull(body);
        return body switch
        {
            FolderBody folder => EncodeFolder(folder),
            RecordBody record => EncodeRecord(record),
            TombstoneBody tombstone => EncodeTombstone(tombstone),
            AttachmentBody attachment => EncodeAttachment(attachment),
            ChunkBody chunk => EncodeChunk(chunk),
            DeletedSetShardBody shard => EncodeShard(shard),
            DeviceStateBody state => EncodeDeviceState(state),
            EpochRecipientsBody recipients => EncodeRecipients(recipients),
            ReIdKeyHistoryBody history => EncodeReIdHistory(history),
            UnknownBody unknown => unknown.Raw,
            _ => throw new ArgumentException("The body type is not supported.", nameof(body)),
        };
    }

    private static IReadOnlyList<TlvElement> Extra(IReadOnlyList<TlvElement>? unknown) => unknown ?? [];

    private static VaultFormatException Corrupt() => new(FormatError.Corrupt, "The object body is malformed.");

    private static IReadOnlyList<TlvElement> Validate(ObjectKind kind, TlvElement body)
    {
        if (!TlvDecoder.TryApply(body.Children, ObjectSchemas.For(kind), out var validated, out _))
        {
            throw Corrupt();
        }

        return validated;
    }

    private static IReadOnlyList<TlvElement> UnknownOf(IReadOnlyList<TlvElement> children, ushort[] knownTags) =>
        children.Where(c => Array.IndexOf(knownTags, c.Tag) < 0).Select(static c => c.Detach()).ToArray();

    private static TlvElement? First(IReadOnlyList<TlvElement> children, ushort tag)
    {
        foreach (var child in children)
        {
            if (child.Tag == tag)
            {
                return child;
            }
        }

        return null;
    }

    private static FolderBody DecodeFolder(IReadOnlyList<TlvElement> children) =>
        new(
            First(children, TitleTag)!.AsString(),
            First(children, CreatedTag)!.AsTimestamp(),
            First(children, ModifiedTag)!.AsTimestamp(),
            First(children, LabelTag)?.AsString())
        {
            UnknownElements = UnknownOf(children, FolderTags),
        };

    private static TombstoneBody DecodeTombstone(IReadOnlyList<TlvElement> children)
    {
        var previous = First(children, PreviousKindTag)!.AsInt64();
        if (!ObjectKindRules.IsValidTombstonePreviousKind(previous))
        {
            throw Corrupt();
        }

        return new TombstoneBody(First(children, DeletedAtTag)!.AsTimestamp(), (ObjectKind)previous)
        {
            UnknownElements = UnknownOf(children, TombstoneTags),
        };
    }

    private static AttachmentBody DecodeAttachment(IReadOnlyList<TlvElement> children)
    {
        var name = First(children, AttachmentNameTag)!.AsString();
        var size = First(children, AttachmentSizeTag)!.AsInt64();
        var listElement = First(children, ChunkListTag);
        var chunks = listElement is null
            ? []
            : listElement.Children.Where(static c => c.Tag == ChunkRefTag).Select(static c => c.AsId()).ToArray();
        if (name.EnumerateRunes().Count() > MaxAttachmentNameRunes
            || size is < 0 or > FormatLimits.MaxAttachmentSize
            || chunks.Length != AttachmentChunkReader.ChunkCount(size))
        {
            throw Corrupt();
        }

        return new AttachmentBody(
            name,
            size,
            First(children, Sha256Tag)!.AsBytes().ToArray(),
            chunks,
            First(children, MediaTypeTag)?.AsString(),
            First(children, AttachmentCreatedTag)!.AsTimestamp())
        {
            UnknownElements = UnknownOf(children, AttachmentTags),
            ChunkListUnknownElements = listElement is null ? [] : UnknownOf(listElement.Children, ChunkListElementTags),
        };
    }

    private static ChunkBody DecodeChunk(IReadOnlyList<TlvElement> children)
    {
        var index = First(children, ChunkIndexTag)!.AsInt64();
        var data = First(children, ChunkDataTag)!.AsBytes();
        if (index < 0 || data.Length is 0 or > FormatLimits.ChunkSize)
        {
            throw Corrupt();
        }

        return new ChunkBody(index, data.ToArray())
        {
            UnknownElements = UnknownOf(children, ChunkTags),
        };
    }

    private static RecordBody DecodeRecord(IReadOnlyList<TlvElement> children)
    {
        var expiryElement = First(children, ExpiryTag);
        var historyElement = First(children, HistoryTag);
        var keyChangesElement = First(children, KeyChangesTag);
        return new RecordBody(
            First(children, TitleTag)!.AsString(),
            First(children, CreatedTag)!.AsTimestamp(),
            First(children, ModifiedTag)!.AsTimestamp(),
            First(children, LabelTag)?.AsString(),
            First(children, CardTypeTag)!.AsString(),
            First(children, CatalogVersionTag)?.AsInt64(),
            children.Where(static c => c.Tag == FieldTag).Select(static c => DecodeField(c)).ToArray(),
            children.Where(static c => c.Tag == CustomFieldTag).Select(static c => DecodeCustomField(c)).ToArray(),
            First(children, NotesTag)?.AsString(),
            expiryElement is null ? null : DecodeExpiry(expiryElement),
            historyElement is null ? [] : DecodeHistory(historyElement))
        {
            UnknownElements = UnknownOf(children, RecordTags),
            HistoryUnknownElements = historyElement is null ? [] : UnknownOf(historyElement.Children, HistoryElementTags),
            KeyChanges = keyChangesElement is null ? [] : DecodeKeyChanges(keyChangesElement),
            KeyChangesUnknownElements = keyChangesElement is null ? [] : UnknownOf(keyChangesElement.Children, KeyChangesElementTags),
        };
    }

    private static KeyChange[] DecodeKeyChanges(TlvElement element) =>
        element.Children
            .Where(static c => c.Tag == KeyChangeTag)
            .Select(static entry => DecodeKeyChange(entry))
            .ToArray();

    private static ReadOnlyMemory<byte>? Fingerprint(IReadOnlyList<TlvElement> children, ushort tag) =>
        First(children, tag) is { } element ? new ReadOnlyMemory<byte>(element.AsBytes().ToArray()) : (ReadOnlyMemory<byte>?)null;

    private static KeyChange DecodeKeyChange(TlvElement entry)
    {
        var fieldId = First(entry.Children, KeyChangeFieldIdTag)!.AsString();
        var partId = First(entry.Children, KeyChangePartIdTag)!.AsString();
        var oldFingerprint = Fingerprint(entry.Children, OldFingerprintTag);
        var newFingerprint = Fingerprint(entry.Children, NewFingerprintTag);
        if (!IsValidFieldId(fieldId) || !IsValidFieldId(partId) || (oldFingerprint is null && newFingerprint is null))
        {
            throw Corrupt();
        }

        return new KeyChange(First(entry.Children, KeyChangeChangedAtTag)!.AsTimestamp(), fieldId, partId, oldFingerprint, newFingerprint)
        {
            UnknownElements = UnknownOf(entry.Children, KeyChangeElementTags),
        };
    }

    private static RecordField DecodeField(TlvElement element)
    {
        var id = First(element.Children, FieldIdTag)!.AsString();
        if (!IsValidFieldId(id))
        {
            throw Corrupt();
        }

        return new RecordField(id, DecodeValue(element.Children, inCustomField: false))
        {
            UnknownElements = UnknownOf(element.Children, FieldElementTags),
        };
    }

    private static CustomField DecodeCustomField(TlvElement element)
    {
        var caption = First(element.Children, CaptionTag)?.AsString() ?? string.Empty;
        if (caption.EnumerateRunes().Count() > MaxCaptionRunes)
        {
            throw Corrupt();
        }

        return new CustomField(caption, First(element.Children, SecretTag)!.AsBool(), DecodeValue(element.Children, inCustomField: true))
        {
            UnknownElements = UnknownOf(element.Children, CustomFieldElementTags),
        };
    }

    private static FieldValue DecodeValue(IReadOnlyList<TlvElement> children, bool inCustomField)
    {
        FieldValue? value = null;
        foreach (var child in children)
        {
            var candidate = child.Tag == GroupTag ? DecodeGroup(child, inCustomField) : DecodeScalar(child);
            if (candidate is null)
            {
                continue;
            }

            if (value is not null)
            {
                throw Corrupt();
            }

            value = candidate;
        }

        return value ?? throw Corrupt();
    }

    private static FieldValue? DecodeScalar(TlvElement child) => child.Tag switch
    {
        TextTag => new TextValue(child.AsString()),
        IntegerTag => new IntegerValue(child.AsInt64()),
        FlagTag => new FlagValue(child.AsBool()),
        DateTag => new DateValue(child.AsTimestamp()),
        BinaryTag => new BinaryValue(child.AsBytes().ToArray()),
        _ => null,
    };

    private static bool IsValueTag(ushort tag) => tag is >= TextTag and <= BinaryTag;

    private static TlvType ValueTypeOf(ushort tag) => tag switch
    {
        TextTag => TlvType.String,
        IntegerTag => TlvType.Int64,
        FlagTag => TlvType.Bool,
        DateTag => TlvType.Timestamp,
        _ => TlvType.Bytes,
    };

    /// <summary>
    /// Decodes a Group from its own bytes. A group that breaks a rule of the format, or whose contents are faulty in any way,
    /// becomes a <see cref="MalformedGroupValue"/> (its field is unknown, the record stays valid). Only the header of the
    /// Group element is checked by the caller.
    /// </summary>
    private static FieldValue DecodeGroup(TlvElement element, bool inCustomField)
    {
        var raw = WithRawBytes(element);
        if (inCustomField)
        {
            return new MalformedGroupValue(MalformedGroupReason.InCustomField, raw);
        }

        var parsed = ParseGroup(raw, out var fault);
        if (fault is { } reason)
        {
            return new MalformedGroupValue(reason, raw);
        }

        return parsed!;
    }

    private static GroupValue? ParseGroup(TlvElement raw, out MalformedGroupReason? fault)
    {
        var parts = AnalyzeGroup(raw.Value, out var groupUnknown, out fault);
        if (parts is null)
        {
            return null;
        }

        return new GroupValue(parts.Select(static part => new GroupPart(
            First(part, PartIdTag)!.AsString(),
            DecodeScalar(part.First(static c => IsValueTag(c.Tag)))!)
        {
            UnknownElements = part.Where(static c => c.Tag != PartIdTag && !IsValueTag(c.Tag)).Select(static c => c.Detach()).ToArray(),
        }).ToArray())
        {
            UnknownElements = groupUnknown.Select(static c => c.Detach()).ToArray(),
        };
    }

    /// <summary>
    /// Checks a group's contents without copying or decoding any value: the elements it returns are views of the given bytes.
    /// </summary>
    /// <returns>The parts (their elements), or null when the group is malformed, with the reason in <paramref name="fault"/>.</returns>
    private static List<List<TlvElement>>? AnalyzeGroup(ReadOnlyMemory<byte> value, out List<TlvElement> groupUnknown, out MalformedGroupReason? fault)
    {
        fault = null;
        groupUnknown = [];
        if (value.Length > FormatLimits.MaxGroupLength)
        {
            fault = MalformedGroupReason.TooLarge;
            return null;
        }

        var top = ParseLevel(value);
        if (top is null)
        {
            fault = MalformedGroupReason.InvalidContent;
            return null;
        }

        var parts = new List<List<TlvElement>>();
        var groupNested = false;
        foreach (var child in top)
        {
            if (child.Tag == PartTag)
            {
                var content = child.Type == TlvType.Container ? ParseLevel(child.Value) : null;
                if (content is null)
                {
                    fault = MalformedGroupReason.InvalidContent;
                    return null;
                }

                parts.Add(content);
            }
            else if (child.Tag == GroupTag)
            {
                groupNested = true;
            }
            else if (child.IsIgnorable && ContentValid(child, 0))
            {
                groupUnknown.Add(child);
            }
            else
            {
                fault = MalformedGroupReason.InvalidContent;
                return null;
            }
        }

        foreach (var part in parts)
        {
            foreach (var child in part)
            {
                var valid = child.Tag == PartIdTag
                    ? child.Type == TlvType.String && TlvValues.IsValid(child.Type, child.Value.Span)
                    : IsValueTag(child.Tag)
                        ? child.Type == ValueTypeOf(child.Tag) && TlvValues.IsValid(child.Type, child.Value.Span)
                        : child.Tag == GroupTag ? child.Type == TlvType.Container : child.IsIgnorable && ContentValid(child, 0);
                if (!valid)
                {
                    fault = MalformedGroupReason.InvalidContent;
                    return null;
                }
            }
        }

        fault = FindGroupFault(parts, groupNested);
        if (fault is not null)
        {
            return null;
        }

        return parts;
    }

    private static MalformedGroupReason? FindGroupFault(List<List<TlvElement>> parts, bool groupNested)
    {
        if (groupNested)
        {
            return MalformedGroupReason.NestedGroup;
        }

        if (parts.Count == 0)
        {
            return MalformedGroupReason.NoParts;
        }

        if (parts.Count > FormatLimits.MaxGroupParts)
        {
            return MalformedGroupReason.TooManyParts;
        }

        var ids = new List<string>(parts.Count);
        foreach (var part in parts)
        {
            if (part.Any(static c => c.Tag == GroupTag))
            {
                return MalformedGroupReason.NestedGroup;
            }

            var idElements = part.Where(static c => c.Tag == PartIdTag).ToArray();
            if (idElements.Length != 1)
            {
                return MalformedGroupReason.InvalidPartId;
            }

            var id = idElements[0].AsString();
            if (!IsValidFieldId(id))
            {
                return MalformedGroupReason.InvalidPartId;
            }

            var values = part.Where(static c => IsValueTag(c.Tag)).ToArray();
            if (values.Length != 1)
            {
                return MalformedGroupReason.PartValueCount;
            }

            var value = values[0];
            if ((value.Tag == TextTag && value.Value.Length > FormatLimits.MaxStringLength)
                || (value.Tag == BinaryTag && value.Value.Length > FormatLimits.MaxBinaryLength))
            {
                return MalformedGroupReason.PartValueTooLarge;
            }

            ids.Add(id);
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < ids.Count; i++)
        {
            if (!seen.Add(ids[i]))
            {
                return MalformedGroupReason.DuplicatePartId;
            }

            // The identifiers are ASCII here, so the ordinal order is the order of the raw bytes.
            if (i > 0 && string.CompareOrdinal(ids[i - 1], ids[i]) > 0)
            {
                return MalformedGroupReason.PartsOutOfOrder;
            }
        }

        return null;
    }

    /// <summary>Reads one level of elements without entering containers; null when the structure is broken.</summary>
    private static List<TlvElement>? ParseLevel(ReadOnlyMemory<byte> sequence)
    {
        var result = new List<TlvElement>();
        try
        {
            var reader = new TlvReader(sequence.Span, deferValueChecks: true);
            while (reader.TryRead(out var header, out var value, out var offset))
            {
                var raw = sequence.Slice(offset, TlvHeader.Size + value.Length);
                result.Add(TlvElement.Decoded(header.Tag, header.Type, raw.Slice(TlvHeader.Size), [], raw));
            }
        }
        catch (VaultFormatException)
        {
            return null;
        }

        return result;
    }

    /// <summary>Checks the value rules of an element and, for a container, of everything inside it, within the depth limit.</summary>
    private static bool ContentValid(TlvElement element, int depth)
    {
        if (!TlvValues.IsValid(element.Type, element.Value.Span))
        {
            return false;
        }

        if (element.Type != TlvType.Container)
        {
            return true;
        }

        if (depth >= FormatLimits.MaxDepth)
        {
            return false;
        }

        var children = ParseLevel(element.Value);
        return children is not null && children.All(c => ContentValid(c, depth + 1));
    }

    /// <summary>Returns a detached element that carries its exact encoding and no children, building the encoding when the element was made in memory.</summary>
    private static TlvElement WithRawBytes(TlvElement element)
    {
        var bytes = element.Raw?.ToArray() ?? TlvEncoder.Encode([element]);
        return TlvElement.Decoded(element.Tag, element.Type, bytes.AsMemory(TlvHeader.Size), [], bytes);
    }

    /// <summary>
    /// Counts the ignorable unknown elements inside the well-formed groups of a decoded body; a malformed group counts nothing.
    /// </summary>
    internal static long GroupUnknownBytes(ObjectKind kind, IReadOnlyList<TlvElement> bodyChildren)
    {
        if (kind != ObjectKind.Record)
        {
            return 0;
        }

        long total = 0;
        foreach (var field in bodyChildren.Where(static c => c.Tag == FieldTag))
        {
            total += GroupUnknownBytes(field);
        }

        foreach (var item in bodyChildren.Where(static c => c.Tag == HistoryTag).SelectMany(static h => h.Children).Where(static c => c.Tag == HistoryItemTag))
        {
            foreach (var field in item.Children.Where(static c => c.Tag == HistoryFieldTag))
            {
                total += GroupUnknownBytes(field);
            }
        }

        return total;
    }

    private static long GroupUnknownBytes(TlvElement field)
    {
        var group = field.Children.FirstOrDefault(static c => c.Tag == GroupTag);
        if (group is null)
        {
            return 0;
        }

        // Only views of the bytes are used here: nothing is copied or decoded, so no secret is left behind in a transient copy.
        var parts = AnalyzeGroup(group.Value, out var groupUnknown, out _);
        if (parts is null)
        {
            return 0;
        }

        return groupUnknown.Sum(static e => (long)e.EncodedLength)
            + parts.Sum(static part => part.Where(static c => c.Tag != PartIdTag && !IsValueTag(c.Tag)).Sum(static e => (long)e.EncodedLength));
    }

    private static RecordExpiry DecodeExpiry(TlvElement element)
    {
        var warn = First(element.Children, WarnDaysTag)?.AsInt64();
        if (warn is < 0 or > MaxWarnDays)
        {
            throw Corrupt();
        }

        return new RecordExpiry(First(element.Children, ExpiresAtTag)!.AsTimestamp(), warn)
        {
            UnknownElements = UnknownOf(element.Children, ExpiryElementTags),
        };
    }

    private static HistoryItem[] DecodeHistory(TlvElement element) =>
        element.Children
            .Where(static c => c.Tag == HistoryItemTag)
            .Select(static item => new HistoryItem(
                First(item.Children, ChangedAtTag)?.AsTimestamp(),
                item.Children.Where(static c => c.Tag == HistoryFieldTag).Select(static c => DecodeField(c)).ToArray())
            {
                UnknownElements = UnknownOf(item.Children, HistoryItemElementTags),
            })
            .ToArray();

    private static bool IsValidFieldId(string id)
    {
        if (id.Length is 0 or > MaxFieldIdLength || id[0] is < 'a' or > 'z')
        {
            return false;
        }

        foreach (var c in id)
        {
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '_'))
            {
                return false;
            }
        }

        return true;
    }

    private static TlvElement EncodeFolder(FolderBody folder)
    {
        var children = new List<TlvElement>
        {
            Limited(TitleTag, folder.Title, FormatLimits.MaxStringLength),
            TlvElement.OfTimestamp(CreatedTag, folder.Created),
            TlvElement.OfTimestamp(ModifiedTag, folder.Modified),
        };
        AddOptionalString(children, LabelTag, folder.Label, FormatLimits.MaxStringLength);
        children.AddRange(Extra(folder.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeTombstone(TombstoneBody tombstone)
    {
        if (!ObjectKindRules.IsValidTombstonePreviousKind((long)tombstone.PreviousKind))
        {
            throw new ArgumentException("A tombstone's previous Kind is not valid.", nameof(tombstone));
        }

        var children = new List<TlvElement>
        {
            TlvElement.OfTimestamp(DeletedAtTag, tombstone.DeletedAt),
            TlvElement.OfInt64(PreviousKindTag, (long)tombstone.PreviousKind),
        };
        children.AddRange(Extra(tombstone.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeAttachment(AttachmentBody attachment)
    {
        ArgumentNullException.ThrowIfNull(attachment.Name);
        ArgumentNullException.ThrowIfNull(attachment.Chunks);
        if (attachment.Name.EnumerateRunes().Count() > MaxAttachmentNameRunes)
        {
            throw new ArgumentException("An attachment name is too long.", nameof(attachment));
        }

        if (attachment.Size is < 0 or > FormatLimits.MaxAttachmentSize)
        {
            throw new ArgumentException("An attachment size is out of range.", nameof(attachment));
        }

        if (attachment.Sha256.Length != Sha256Length)
        {
            throw new ArgumentException("An attachment hash is not 32 bytes.", nameof(attachment));
        }

        if (attachment.Chunks.Count != AttachmentChunkReader.ChunkCount(attachment.Size))
        {
            throw new ArgumentException("The chunk count does not fit the attachment size.", nameof(attachment));
        }

        var children = new List<TlvElement>
        {
            Limited(AttachmentNameTag, attachment.Name, FormatLimits.MaxStringLength),
            TlvElement.OfInt64(AttachmentSizeTag, attachment.Size),
            TlvElement.OfBytes(Sha256Tag, attachment.Sha256),
            TlvElement.OfTimestamp(AttachmentCreatedTag, attachment.Created),
        };
        AddOptionalString(children, MediaTypeTag, attachment.MediaType, FormatLimits.MaxStringLength);
        var list = attachment.Chunks.Select(static id => TlvElement.OfId(ChunkRefTag, TlvType.ObjectRef, id)).ToList();
        list.AddRange(Extra(attachment.ChunkListUnknownElements));
        if (list.Count > 0)
        {
            children.Add(TlvElement.OfContainer(ChunkListTag, list));
        }

        children.AddRange(Extra(attachment.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeChunk(ChunkBody chunk)
    {
        if (chunk.Index < 0)
        {
            throw new ArgumentException("A chunk index is negative.", nameof(chunk));
        }

        if (chunk.Data.Length is 0 or > FormatLimits.ChunkSize)
        {
            throw new ArgumentException("A chunk holds 1 to 1,047,552 bytes.", nameof(chunk));
        }

        var children = new List<TlvElement>
        {
            TlvElement.OfInt64(ChunkIndexTag, chunk.Index),
            TlvElement.OfBytes(ChunkDataTag, chunk.Data),
        };
        children.AddRange(Extra(chunk.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeRecord(RecordBody record)
    {
        ArgumentNullException.ThrowIfNull(record.Fields);
        ArgumentNullException.ThrowIfNull(record.CustomFields);
        ArgumentNullException.ThrowIfNull(record.History);
        if (record.Fields.Count > FormatLimits.MaxFieldsPerRecord)
        {
            throw new ArgumentException("A record has too many fields.", nameof(record));
        }

        if (record.History.Count > FormatLimits.MaxHistoryItems)
        {
            throw new ArgumentException("A record has too many history items.", nameof(record));
        }

        ArgumentNullException.ThrowIfNull(record.KeyChanges);
        if (record.KeyChanges.Count > FormatLimits.MaxKeyChanges)
        {
            throw new ArgumentException("A record has too many key changes.", nameof(record));
        }

        var children = new List<TlvElement>
        {
            Limited(TitleTag, record.Title, FormatLimits.MaxStringLength),
            TlvElement.OfTimestamp(CreatedTag, record.Created),
            TlvElement.OfTimestamp(ModifiedTag, record.Modified),
            Limited(CardTypeTag, record.CardType, FormatLimits.MaxStringLength),
        };
        AddOptionalString(children, LabelTag, record.Label, FormatLimits.MaxStringLength);
        if (record.CatalogVersion is { } catalogVersion)
        {
            children.Add(TlvElement.OfInt64(CatalogVersionTag, catalogVersion));
        }

        foreach (var field in record.Fields)
        {
            if (EncodeField(FieldTag, field) is { } element)
            {
                children.Add(element);
            }
        }

        foreach (var custom in record.CustomFields)
        {
            if (EncodeCustomField(custom) is { } element)
            {
                children.Add(element);
            }
        }

        AddOptionalString(children, NotesTag, record.Notes, FormatLimits.MaxNotesLength);
        if (record.Expiry is { } expiry)
        {
            children.Add(EncodeExpiry(expiry));
        }

        var items = new List<TlvElement>();
        foreach (var item in record.History)
        {
            if (EncodeHistoryItem(item) is { } element)
            {
                items.Add(element);
            }
        }

        items.AddRange(Extra(record.HistoryUnknownElements));
        if (items.Count > 0)
        {
            children.Add(TlvElement.OfContainer(HistoryTag, items));
        }

        var changes = record.KeyChanges.Select(static change => EncodeKeyChange(change)).Concat(Extra(record.KeyChangesUnknownElements)).ToList();
        if (changes.Count > 0)
        {
            children.Add(TlvElement.OfContainer(KeyChangesTag, changes));
        }

        children.AddRange(Extra(record.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeKeyChange(KeyChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.FieldId is null || !IsValidFieldId(change.FieldId) || change.PartId is null || !IsValidFieldId(change.PartId))
        {
            throw new ArgumentException("A key change identifier does not match the required pattern.", nameof(change));
        }

        if (change.OldFingerprint is null && change.NewFingerprint is null)
        {
            throw new ArgumentException("A key change carries no fingerprint.", nameof(change));
        }

        var children = new List<TlvElement>
        {
            TlvElement.OfTimestamp(KeyChangeChangedAtTag, change.ChangedAt),
            TlvElement.OfString(KeyChangeFieldIdTag, change.FieldId),
            TlvElement.OfString(KeyChangePartIdTag, change.PartId),
        };
        AddFingerprint(children, OldFingerprintTag, change.OldFingerprint);
        AddFingerprint(children, NewFingerprintTag, change.NewFingerprint);
        children.AddRange(Extra(change.UnknownElements));
        return TlvElement.OfContainer(KeyChangeTag, children);
    }

    private static void AddFingerprint(List<TlvElement> children, ushort tag, ReadOnlyMemory<byte>? fingerprint)
    {
        if (fingerprint is not { } value)
        {
            return;
        }

        if (value.Length != FingerprintLength)
        {
            throw new ArgumentException("A fingerprint is not 32 bytes long.", nameof(fingerprint));
        }

        children.Add(TlvElement.OfBytes(tag, value));
    }

    private static TlvElement? EncodeField(ushort tag, RecordField field)
    {
        ArgumentNullException.ThrowIfNull(field);
        if (field.FieldId is null || !IsValidFieldId(field.FieldId))
        {
            throw new ArgumentException("A field identifier does not match the required pattern.", nameof(field));
        }

        var value = EncodeValue(field.Value);
        if (value is null)
        {
            if (Extra(field.UnknownElements).Count > 0)
            {
                throw new ArgumentException("An empty field carries elements that would be lost.", nameof(field));
            }

            return null;
        }

        var children = new List<TlvElement> { TlvElement.OfString(FieldIdTag, field.FieldId), value };
        children.AddRange(Extra(field.UnknownElements));
        return TlvElement.OfContainer(tag, children);
    }

    private static TlvElement? EncodeCustomField(CustomField field)
    {
        ArgumentNullException.ThrowIfNull(field);
        var caption = field.Caption ?? string.Empty;
        if (caption.EnumerateRunes().Count() > MaxCaptionRunes)
        {
            throw new ArgumentException("A custom field caption is too long.", nameof(field));
        }

        if (field.Value is GroupValue)
        {
            throw new ArgumentException("A custom field never holds a group.", nameof(field));
        }

        var value = EncodeValue(field.Value);
        if (value is null)
        {
            if (caption.Length > 0 || field.Secret || Extra(field.UnknownElements).Count > 0)
            {
                throw new ArgumentException("An empty custom field carries data that would be lost.", nameof(field));
            }

            return null;
        }

        var children = new List<TlvElement> { TlvElement.OfBool(SecretTag, field.Secret), value };
        AddOptionalString(children, CaptionTag, caption, FormatLimits.MaxStringLength);
        children.AddRange(Extra(field.UnknownElements));
        return TlvElement.OfContainer(CustomFieldTag, children);
    }

    private static TlvElement? EncodeValue(FieldValue value)
    {
        switch (value)
        {
            case TextValue text:
                return text.Value.Length == 0 ? null : Limited(TextTag, text.Value, FormatLimits.MaxStringLength);
            case IntegerValue integer:
                return TlvElement.OfInt64(IntegerTag, integer.Value);
            case FlagValue flag:
                return TlvElement.OfBool(FlagTag, flag.Value);
            case DateValue date:
                return TlvElement.OfTimestamp(DateTag, date.Value);
            case BinaryValue binary:
                if (binary.Bytes.Length > FormatLimits.MaxBinaryLength)
                {
                    throw new ArgumentException("A binary value is too long.", nameof(value));
                }

                return TlvElement.OfBytes(BinaryTag, binary.Bytes);
            case GroupValue group:
                return EncodeGroup(group);
            case MalformedGroupValue malformed:
                return malformed.Raw;
            default:
                throw new ArgumentException("The value type is not supported.", nameof(value));
        }
    }

    private static TlvElement? EncodeGroup(GroupValue group)
    {
        ArgumentNullException.ThrowIfNull(group.Parts);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var part in group.Parts)
        {
            ArgumentNullException.ThrowIfNull(part);
            if (part.PartId is null || !IsValidFieldId(part.PartId))
            {
                throw new ArgumentException("A part identifier does not match the required pattern.", nameof(group));
            }

            if (!seen.Add(part.PartId))
            {
                throw new ArgumentException("Two parts of a group share an identifier.", nameof(group));
            }

            if (part.Value is GroupValue or MalformedGroupValue)
            {
                throw new ArgumentException("A group never holds another group.", nameof(group));
            }
        }

        var elements = new List<TlvElement>();
        foreach (var part in group.Parts.OrderBy(static p => p.PartId, StringComparer.Ordinal))
        {
            var value = part.Value is BinaryValue { Bytes.IsEmpty: true } ? null : EncodeValue(part.Value);
            if (value is null)
            {
                if (Extra(part.UnknownElements).Count > 0)
                {
                    throw new ArgumentException("An empty part carries elements that would be lost.", nameof(group));
                }

                continue;
            }

            var children = new List<TlvElement> { TlvElement.OfString(PartIdTag, part.PartId), value };
            children.AddRange(Extra(part.UnknownElements));
            elements.Add(TlvElement.OfContainer(PartTag, children));
        }

        if (elements.Count == 0)
        {
            if (Extra(group.UnknownElements).Count > 0)
            {
                throw new ArgumentException("An empty group carries elements that would be lost.", nameof(group));
            }

            return null;
        }

        if (elements.Count > FormatLimits.MaxGroupParts)
        {
            throw new ArgumentException("A group has too many parts.", nameof(group));
        }

        elements.AddRange(Extra(group.UnknownElements));
        var element = TlvElement.OfContainer(GroupTag, elements);
        if (element.EncodedLength - TlvHeader.Size > FormatLimits.MaxGroupLength)
        {
            throw new ArgumentException("A group is too long.", nameof(group));
        }

        return element;
    }

    private static TlvElement EncodeExpiry(RecordExpiry expiry)
    {
        var children = new List<TlvElement> { TlvElement.OfTimestamp(ExpiresAtTag, expiry.ExpiresAt) };
        if (expiry.WarnDays is { } days)
        {
            if (days is < 0 or > MaxWarnDays)
            {
                throw new ArgumentException("The warning period is out of range.", nameof(expiry));
            }

            children.Add(TlvElement.OfInt64(WarnDaysTag, days));
        }

        children.AddRange(Extra(expiry.UnknownElements));
        return TlvElement.OfContainer(ExpiryTag, children);
    }

    private static TlvElement? EncodeHistoryItem(HistoryItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(item.Fields);
        var children = new List<TlvElement>();
        var count = 0;
        foreach (var field in item.Fields)
        {
            if (EncodeField(HistoryFieldTag, field) is { } element)
            {
                children.Add(element);
                count++;
            }
        }

        if (count == 0)
        {
            if (Extra(item.UnknownElements).Count > 0)
            {
                throw new ArgumentException("An empty history item carries elements that would be lost.", nameof(item));
            }

            return null;
        }

        if (count > FormatLimits.MaxFieldsPerHistoryItem)
        {
            throw new ArgumentException("A history item has too many fields.", nameof(item));
        }

        if (item.ChangedAt is { } changedAt)
        {
            children.Add(TlvElement.OfTimestamp(ChangedAtTag, changedAt));
        }

        children.AddRange(Extra(item.UnknownElements));
        return TlvElement.OfContainer(HistoryItemTag, children);
    }

    private static TlvElement Limited(ushort tag, string value, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(value);
        var element = TlvElement.OfString(tag, value);
        if (element.Value.Length > maxBytes)
        {
            throw new ArgumentException("A string value is too long.", nameof(value));
        }

        return element;
    }

    private static void AddOptionalString(List<TlvElement> children, ushort tag, string? value, int maxBytes)
    {
        if (!string.IsNullOrEmpty(value))
        {
            children.Add(Limited(tag, value, maxBytes));
        }
    }
}
