# Third-party notices

KeyLord.Format is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
This file lists every third-party component that the library uses at run time or that is bundled with it, with
its licence. A component is added here in the same change that first references it, and any attribution it
requires is added to [NOTICE](NOTICE).

## Runtime dependencies

| Component | License | Status |
|---|---|---|
| .NET runtime and base class libraries | MIT | in use |
| `BouncyCastle.Cryptography` 2.7.0 | MIT | in use |

`BouncyCastle.Cryptography` provides Argon2id, Ed25519 and OpenPGP. Its licence text is reproduced below.

## Development-time dependencies

These are used only to build and test the library and are not shipped with it.

| Component | License |
|---|---|
| `xunit.v3`, `xunit.runner.visualstudio` | Apache-2.0 |
| `Microsoft.NET.Test.Sdk` | MIT |
| `Microsoft.CodeAnalysis.NetAnalyzers` | MIT |
| `Roslynator.Analyzers` | Apache-2.0 |
| `StyleCop.Analyzers.Unstable` | MIT |

## License texts

### BouncyCastle.Cryptography 2.7.0

MIT License (https://opensource.org/licenses/MIT)

Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. (https://www.bouncycastle.org).
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sub license, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions: The above copyright notice and this
permission notice shall be included in all copies or substantial portions of the Software.

**THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.**
