// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

/// <summary>A point in time as signed milliseconds since 1970-01-01T00:00:00Z.</summary>
/// <param name="UnixMilliseconds">The milliseconds since the Unix epoch; negative before it.</param>
public readonly record struct VaultTimestamp(long UnixMilliseconds)
{
    /// <summary>Creates a timestamp from a <see cref="DateTimeOffset"/>.</summary>
    /// <param name="value">The date and time.</param>
    /// <returns>The timestamp.</returns>
    public static VaultTimestamp FromDateTimeOffset(DateTimeOffset value) => new(value.ToUnixTimeMilliseconds());

    /// <summary>Converts the timestamp to a <see cref="DateTimeOffset"/> when it is in range.</summary>
    /// <param name="value">The result.</param>
    /// <returns>True if the timestamp is representable.</returns>
    public bool TryToDateTimeOffset(out DateTimeOffset value)
    {
        if (UnixMilliseconds < DateTimeOffset.MinValue.ToUnixTimeMilliseconds()
            || UnixMilliseconds > DateTimeOffset.MaxValue.ToUnixTimeMilliseconds())
        {
            value = default;
            return false;
        }

        value = DateTimeOffset.FromUnixTimeMilliseconds(UnixMilliseconds);
        return true;
    }
}
