// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Tlv;

/// <summary>The schema of the body of each Kind.</summary>
internal static class ObjectSchemas
{
    // The longest caption: 128 scalar values of at most four bytes each.
    private const int MaxCaptionBytes = 512;

    // The longest attachment name: 255 scalar values of at most four bytes each.
    private const int MaxAttachmentNameBytes = 1020;

    // The chunk count of an attachment of the largest size.
    private const int AttachmentChunkLimit = 257;

    private static readonly TlvSchema FieldSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.String, MaxLength: 64, MinCount: 1),
        new TlvTagRule(0x0010, TlvType.String, MaxLength: FormatLimits.MaxStringLength),
        new TlvTagRule(0x0011, TlvType.Int64),
        new TlvTagRule(0x0012, TlvType.Bool),
        new TlvTagRule(0x0013, TlvType.Timestamp),
        new TlvTagRule(0x0014, TlvType.Bytes, MaxLength: FormatLimits.MaxBinaryLength),
        new TlvTagRule(0x0015, TlvType.Container) { OpaqueChildren = true });

    private static readonly TlvSchema CustomFieldSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.String, MaxLength: MaxCaptionBytes),
        new TlvTagRule(0x0002, TlvType.Bool, MinCount: 1),
        new TlvTagRule(0x0010, TlvType.String, MaxLength: FormatLimits.MaxStringLength),
        new TlvTagRule(0x0011, TlvType.Int64),
        new TlvTagRule(0x0012, TlvType.Bool),
        new TlvTagRule(0x0013, TlvType.Timestamp),
        new TlvTagRule(0x0014, TlvType.Bytes, MaxLength: FormatLimits.MaxBinaryLength),
        new TlvTagRule(0x0015, TlvType.Container) { OpaqueChildren = true });

    private static readonly TlvSchema ExpirySchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Int64));

    private static readonly TlvSchema HistoryItemSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Timestamp),
        new TlvTagRule(0x0002, TlvType.Container, Repeatable: true, Children: FieldSchema, MinCount: 1, MaxCount: FormatLimits.MaxFieldsPerHistoryItem));

    private static readonly TlvSchema HistorySchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Container, Repeatable: true, Children: HistoryItemSchema, MaxCount: FormatLimits.MaxHistoryItems));

    private static readonly TlvSchema KeyChangeSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.String, MaxLength: 64, MinCount: 1),
        new TlvTagRule(0x0003, TlvType.Bytes) { ExactLength = 32 },
        new TlvTagRule(0x0004, TlvType.Bytes) { ExactLength = 32 },
        new TlvTagRule(0x0005, TlvType.String, MaxLength: 64, MinCount: 1));

    private static readonly TlvSchema KeyChangesSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Container, Repeatable: true, Children: KeyChangeSchema, MaxCount: FormatLimits.MaxKeyChanges));

    private static readonly TlvSchema FolderSchema = TlvSchema.Of(
        new TlvTagRule(0x0003, TlvType.String, MaxLength: FormatLimits.MaxStringLength, MinCount: 1),
        new TlvTagRule(0x0004, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0005, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0006, TlvType.String, MaxLength: FormatLimits.MaxStringLength));

    private static readonly TlvSchema RecordSchema = TlvSchema.Of(
        new TlvTagRule(0x0003, TlvType.String, MaxLength: FormatLimits.MaxStringLength, MinCount: 1),
        new TlvTagRule(0x0004, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0005, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0006, TlvType.String, MaxLength: FormatLimits.MaxStringLength),
        new TlvTagRule(0x0020, TlvType.String, MaxLength: FormatLimits.MaxStringLength, MinCount: 1),
        new TlvTagRule(0x8021, TlvType.Int64),
        new TlvTagRule(0x0022, TlvType.Container, Repeatable: true, Children: FieldSchema, MaxCount: FormatLimits.MaxFieldsPerRecord),
        new TlvTagRule(0x0023, TlvType.Container, Repeatable: true, Children: CustomFieldSchema),
        new TlvTagRule(0x0025, TlvType.String, MaxLength: FormatLimits.MaxNotesLength),
        new TlvTagRule(0x0026, TlvType.Container, Children: ExpirySchema),
        new TlvTagRule(0x0028, TlvType.Container, Children: HistorySchema),
        new TlvTagRule(0x0029, TlvType.Container, Children: KeyChangesSchema));

    private static readonly TlvSchema TombstoneSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Int64, MinCount: 1));

    private static readonly TlvSchema ChunkListSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.ObjectRef, Repeatable: true, MaxCount: AttachmentChunkLimit));

    private static readonly TlvSchema AttachmentSchema = TlvSchema.Of(
        new TlvTagRule(0x0002, TlvType.String, MaxLength: MaxAttachmentNameBytes, MinCount: 1),
        new TlvTagRule(0x0003, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0004, TlvType.Bytes, MinCount: 1) { ExactLength = 32 },
        new TlvTagRule(0x0005, TlvType.Container, Children: ChunkListSchema),
        new TlvTagRule(0x8006, TlvType.String, MaxLength: FormatLimits.MaxStringLength),
        new TlvTagRule(0x0007, TlvType.Timestamp, MinCount: 1));

    private static readonly TlvSchema ChunkSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Bytes, MaxLength: FormatLimits.ChunkSize, MinCount: 1));

    private static readonly TlvSchema ShardEntrySchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.ObjectRef, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.ChangeRef, MinCount: 1),
        new TlvTagRule(0x0003, TlvType.Timestamp, MinCount: 1));

    private static readonly TlvSchema DeletedShardSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Container, Repeatable: true, Children: ShardEntrySchema));

    private static readonly TlvSchema MergedEntrySchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Int64, MinCount: 1));

    private static readonly TlvSchema MergedSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Container, Repeatable: true, Children: MergedEntrySchema));

    private static readonly TlvSchema IntroducedPairSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.ObjectRef, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.ChangeRef, MinCount: 1));

    private static readonly TlvSchema IntroducedSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Container, Repeatable: true, Children: IntroducedPairSchema, MaxCount: FormatLimits.MaxIntroducedPairs));

    private static readonly TlvSchema DeviceStateSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0003, TlvType.Bytes, MinCount: 1) { ExactLength = 32 },
        new TlvTagRule(0x0004, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0005, TlvType.Timestamp, MinCount: 1),
        new TlvTagRule(0x0006, TlvType.Container, Children: MergedSchema),
        new TlvTagRule(0x0008, TlvType.Container, Children: IntroducedSchema),
        new TlvTagRule(0x0009, TlvType.Bool),
        new TlvTagRule(0x800A, TlvType.String, MaxLength: FormatLimits.MaxStringLength));

    private static readonly TlvSchema RecipientSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Uuid, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.String, MaxLength: FormatLimits.MaxStringLength),
        new TlvTagRule(0x0003, TlvType.Bytes, MaxLength: FormatLimits.MaxCertificateLength),
        new TlvTagRule(0x0004, TlvType.Bytes, MaxLength: FormatLimits.MaxCertificateLength),
        new TlvTagRule(0x0005, TlvType.Bytes, MaxLength: FormatLimits.MaxPgpPublicKeyLength),
        new TlvTagRule(0x8006, TlvType.Timestamp));

    private static readonly TlvSchema EpochRecipientsSchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Bytes, MinCount: 1) { ExactLength = 32 },
        new TlvTagRule(0x0002, TlvType.Container, Repeatable: true, Children: RecipientSchema));

    private static readonly TlvSchema ReIdEntrySchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Int64, MinCount: 1),
        new TlvTagRule(0x0002, TlvType.Bytes, MinCount: 1) { ExactLength = 32 });

    private static readonly TlvSchema ReIdKeyHistorySchema = TlvSchema.Of(
        new TlvTagRule(0x0001, TlvType.Container, Repeatable: true, Children: ReIdEntrySchema));

    /// <summary>Returns the schema that validates the body of the Kind.</summary>
    /// <param name="kind">The Kind.</param>
    /// <returns>The schema; the Kinds without a strict schema here, and unknown Kinds, use the open schema.</returns>
    public static TlvSchema For(ObjectKind kind) => kind switch
    {
        ObjectKind.Folder => FolderSchema,
        ObjectKind.Record => RecordSchema,
        ObjectKind.Tombstone => TombstoneSchema,
        ObjectKind.Attachment => AttachmentSchema,
        ObjectKind.AttachmentChunk => ChunkSchema,
        ObjectKind.DeletedSetShard => DeletedShardSchema,
        ObjectKind.DeviceState => DeviceStateSchema,
        ObjectKind.EpochRecipients => EpochRecipientsSchema,
        ObjectKind.ReIdKeyHistory => ReIdKeyHistorySchema,
        _ => TlvSchema.Open,
    };
}
