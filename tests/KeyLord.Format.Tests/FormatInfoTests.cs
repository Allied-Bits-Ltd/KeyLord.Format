// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests;

using Xunit;

public class FormatInfoTests
{
    [Fact]
    public void FormatMajorIsFour()
    {
        Assert.Equal(4, FormatInfo.FormatMajor);
    }
}
