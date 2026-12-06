# Third-party notices

KeyLord.Format is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
This file lists every third-party component that the library uses at run time or that is bundled with it, with
its licence. A component is added here in the same change that first references it, and any attribution it
requires is added to [NOTICE](NOTICE).

## Runtime dependencies

| Component | License | Status |
|---|---|---|
| .NET runtime and base class libraries | MIT | in use |

No other runtime dependencies are referenced yet. The format specification names `BouncyCastle.Cryptography`
(MIT) as the planned provider of Argon2id, Ed25519 and OpenPGP; it will be listed here when it is referenced.

## Development-time dependencies

These are used only to build and test the library and are not shipped with it.

| Component | License |
|---|---|
| `xunit.v3`, `xunit.runner.visualstudio` | Apache-2.0 |
| `Microsoft.NET.Test.Sdk` | MIT |
| `Microsoft.CodeAnalysis.NetAnalyzers` | MIT |
| `Roslynator.Analyzers` | Apache-2.0 |
| `StyleCop.Analyzers.Unstable` | MIT |
