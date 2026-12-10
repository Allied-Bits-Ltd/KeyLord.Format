# KeyLord.Format

[![CI](https://github.com/Allied-Bits-Ltd/KeyLord.Format/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Allied-Bits-Ltd/KeyLord.Format/actions/workflows/ci.yml)

KeyLord.Format is the reference implementation of the **KeyLord vault file format, version 4** (`.klv`): a .NET
library that reads and writes KeyLord vaults, together with the **built-in card catalog** that describes the
record types (website login, payment card, Wi-Fi network and so on) stored in them.

It is published so that anyone can inspect how KeyLord protects vault data, verify the format against its
specification, and read or write KeyLord vaults from their own tools.

## Status

- **The file format is frozen** for format 4.0 (text revision 0.7.4). Later corrections are recorded in the
  specification's "Changes after freeze" section.
- **The implementation is in progress.** The library creates, opens, saves and repairs passphrase-protected
  vaults and reads their attachments. Vault keys are protected by composite epoch keys (ML-DSA-65 and ECDSA
  P-384), with helpers for pinning the key lineage. It handles group values and the key-change log, and
  `ChangeProtection` changes a vault's passphrases and members, with or without re-ID. X.509, device-key and
  OpenPGP slots and the merge and synchronization engine are not implemented yet. There are no releases or
  NuGet packages.
- **Test vectors** (specification section 16) T0, T1, T4, T5, T5a, a subset of T6 and T7 are published in
  [testvectors/](testvectors/); T2 and T3 follow with the slot mechanisms they need. CI regenerates the
  vectors and fails if they differ from the committed files.

## Specifications

- [KeyLord vault file format, version 4](docs/spec/keylord-v4-file-format.md) (normative)
- [KeyLord card catalog](docs/spec/keylord-card-catalog.md)

## Building and testing

You need the .NET 10 SDK (the exact version is pinned in [global.json](global.json)). The library targets
`net10.0` and has no UI or operating-system-specific dependencies.

```bash
dotnet build KeyLord.Format.slnx
dotnet test --solution KeyLord.Format.slnx
```

`global.json` selects the Microsoft.Testing.Platform test runner, which is why the solution is passed with
`--solution`. CI builds and tests on Linux, Windows and macOS.

## Repository layout

| Path | Contents |
|---|---|
| `src/KeyLord.Format/` | The library |
| `tests/KeyLord.Format.Tests/` | Tests (xUnit v3) |
| `tests/KeyLord.Format.VectorGenerator/` | The console program that writes and checks the test vectors |
| `testvectors/` | Published test vectors (specification section 16) and their README |
| `docs/spec/` | The format and card catalog specifications |

## License

KeyLord.Format is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for attributions.

Copyright (c) Allied Bits Ltd.

## Contributing

Contributions are welcome under the Apache License 2.0, with a Developer Certificate of Origin sign-off. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please do not report security problems in public issues. See [SECURITY.md](SECURITY.md) for how to report them
privately.
