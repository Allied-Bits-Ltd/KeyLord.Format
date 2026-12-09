// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using System.Buffers.Binary;
using System.Text;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tlv;

/// <summary>Builds raw key block bytes element by element, so tests control every byte.</summary>
internal static class KeyBlockFixture
{
    public const int EvkLength = 2049;

    public const int SignatureLength = 3405;

    public static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");

    public static byte[] Element(ushort tag, TlvType type, byte[] value)
    {
        var bytes = new byte[TlvHeader.Size + value.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, tag);
        bytes[2] = (byte)type;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(3), (uint)value.Length);
        value.CopyTo(bytes, TlvHeader.Size);
        return bytes;
    }

    public static byte[] Int(ushort tag, long value)
    {
        var body = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(body, value);
        return Element(tag, TlvType.Int64, body);
    }

    public static byte[] Bool(ushort tag, bool value) => Element(tag, TlvType.Bool, new[] { value ? (byte)1 : (byte)0 });

    public static byte[] Bytes(ushort tag, byte[] value) => Element(tag, TlvType.Bytes, value);

    public static byte[] Bytes(ushort tag, int length, byte fill = 0)
    {
        var value = new byte[length];
        Array.Fill(value, fill);
        return Element(tag, TlvType.Bytes, value);
    }

    public static byte[] Str(ushort tag, string value) => Element(tag, TlvType.String, Encoding.UTF8.GetBytes(value));

    public static byte[] Uuid(ushort tag, Id16 value) => Element(tag, TlvType.Uuid, value.ToArray());

    public static byte[] Timestamp(ushort tag, long value)
    {
        var body = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(body, value);
        return Element(tag, TlvType.Timestamp, body);
    }

    public static byte[] Container(ushort tag, params byte[][] children) => Element(tag, TlvType.Container, Concat(children));

    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(static p => p).ToArray();

    public static Id16 SlotId(int n)
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteInt32BigEndian(bytes, n);
        bytes[6] = 0x40;
        bytes[8] = 0x80;
        return Id16.FromBytes(bytes);
    }

    public static byte[] CommonSlot(Id16 id, long slotType) => Concat(
        Uuid(0x0001, id),
        Int(0x0002, slotType),
        Bytes(0x0003, 12, 0x33),
        Bytes(0x0004, 48, 0x44));

    public static byte[] PassphraseSlotBytes(Id16 id, params byte[][] extra) => Container(
        0x0004,
        Concat(
            CommonSlot(id, 1),
            Int(0x0010, 2),
            Bytes(0x0011, 32, 0x11),
            Int(0x0012, 262_144),
            Int(0x0013, 3),
            Int(0x0014, 1),
            Concat(extra)));

    public static byte[] SlotBytes(params byte[][] children) => Container(0x0004, children);

    public static byte[] CoreFields(long epoch) => Concat(
        Int(0x0001, epoch),
        Timestamp(0x0002, 1_700_000_000_000),
        Bytes(0x0003, EvkLength, 0x77));

    public static byte[] Core(long epoch, params byte[][] rest) => Container(0x0001, Concat(CoreFields(epoch), Concat(rest)));

    public static byte[] Link(long epoch, params byte[][] extra) => Container(
        0x0001,
        Concat(
            Int(0x0001, epoch),
            Bytes(0x0002, 32, 0x02),
            Bytes(0x0003, EvkLength, 0x03),
            Bytes(0x0004, 32, 0x00),
            Bytes(0x0005, SignatureLength, 0x05),
            Concat(extra)));

    public static byte[] Lineage(params byte[][] links) => Container(0x0002, links);

    public static byte[] Attribution() => Container(
        0x0003,
        Uuid(0x0001, SlotId(9)),
        Int(0x0002, 2),
        Bytes(0x0003, 64, 0x0A));

    public static byte[] SimpleKeyBlock() => Concat(Core(1, PassphraseSlotBytes(SlotId(1))), Lineage(Link(1)));

    public static KeyBlock Parse(byte[] keyBlock, byte formatMinor = 0, ushort flags = 0)
        => KeyBlockCodec.Parse(keyBlock, new VaultHeader(formatMinor, flags, VaultId, (uint)keyBlock.Length));
}
