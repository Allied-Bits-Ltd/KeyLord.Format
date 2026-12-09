// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.KeyBlocks;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tlv;
using Xunit;
using static KeyLord.Format.Tests.KeyBlocks.KeyBlockCodecTests;
using static KeyLord.Format.Tests.KeyBlocks.KeyBlockFixture;

public class SlotContextTests
{
    [Fact]
    public void SlotContext_MatchesLayout()
    {
        var slot = Draft(SlotId(1));
        var evk = Fill(0x77, EvkLength);
        var epoch = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(epoch, 3);
        var expected = SHA256.HashData(Concat(
            Encoding.ASCII.GetBytes("KLS4"),
            new byte[] { 4 },
            VaultId.ToArray(),
            epoch,
            evk,
            SlotId(1).ToArray(),
            U64(1),
            slot.PublicSlotData()!));
        Assert.Equal(expected, SlotContext.Compute(VaultId, 3, evk, slot));
    }

    [Fact]
    public void SlotContext_ChangesWithEpochAndEvk()
    {
        var slot = Draft(SlotId(1));
        var evk = Fill(0x77, EvkLength);
        var baseline = SlotContext.Compute(VaultId, 1, evk, slot);
        Assert.Equal(32, baseline.Length);
        Assert.Equal(baseline, SlotContext.Compute(VaultId, 1, evk, slot.WithWrap(Fill(1, 12), Fill(2, 48))));
        Assert.NotEqual(baseline, SlotContext.Compute(VaultId, 2, evk, slot));
        Assert.NotEqual(baseline, SlotContext.Compute(VaultId, 1, Fill(0x78, EvkLength), slot));
        Assert.NotEqual(baseline, SlotContext.Compute(Id16.Parse("11111111-2222-4333-8444-555555555556"), 1, evk, slot));
    }

    [Fact]
    public void SlotContext_EvkNot2049Bytes_Throws()
    {
        var slot = Draft(SlotId(1));
        Assert.Throws<ArgumentException>(() => SlotContext.Compute(VaultId, 1, Fill(0x77, 32), slot));
        Assert.Throws<ArgumentException>(() => SlotContext.Compute(VaultId, 1, Fill(0x77, 2048), slot));
    }

    [Fact]
    public void SlotContext_UnknownOrMalformedType_Throws()
    {
        var evk = Fill(0x77, EvkLength);
        var unknown = OpaqueSlot.Create(SlotId(2), 7, new[] { TlvElement.OfInt64(0x0070, 1) }, Fill(1, 12), Fill(2, 48));
        Assert.Throws<InvalidOperationException>(() => SlotContext.Compute(VaultId, 1, evk, unknown));

        var malformed = OpaqueSlot.Create(
            SlotId(3),
            SlotTypes.X509,
            new[] { TlvElement.OfBytes(0x0020, Fill(0xA1, 31)), TlvElement.OfInt64(0x0021, 2), TlvElement.OfBytes(0x0023, Fill(0xA3, 65)) },
            Fill(1, 12),
            Fill(2, 48));
        Assert.True(malformed.IsMalformed);
        Assert.Throws<InvalidOperationException>(() => SlotContext.Compute(VaultId, 1, evk, malformed));
    }
}
