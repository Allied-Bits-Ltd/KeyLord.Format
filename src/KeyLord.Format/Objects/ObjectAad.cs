// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>Builds the associated data that binds a sealed object to its vault, identity and key block.</summary>
public static class ObjectAad
{
    /// <summary>Builds <c>"KLO4" || u8(4) || vault_id || object_id || change_id || keyblock_id || u32(epoch)</c> (73 bytes).</summary>
    /// <param name="vaultId">The vault ID.</param>
    /// <param name="objectId">The object ID.</param>
    /// <param name="changeId">The change ID.</param>
    /// <param name="keyBlockId">The key block ID of the epoch.</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>The associated data.</returns>
    public static byte[] Build(Id16 vaultId, Id16 objectId, Id16 changeId, Id16 keyBlockId, uint epoch)
    {
        using var builder = new ByteBuilder(73);
        builder.AppendAscii("KLO4");
        builder.AppendU8(4);
        builder.AppendId(vaultId);
        builder.AppendId(objectId);
        builder.AppendId(changeId);
        builder.AppendId(keyBlockId);
        builder.AppendU32(epoch);
        return builder.ToArray();
    }
}
