# Contributing to KeyLord.Format

Thank you for your interest in KeyLord.Format.

## Licensing of contributions (inbound = outbound)

KeyLord.Format is licensed under the [Apache License, Version 2.0](LICENSE). Contributions are accepted under the
same licence: as section 5 of the Apache License states, any contribution you intentionally submit for inclusion
in this project is licensed under the terms of the Apache License, Version 2.0, without any additional terms or
conditions. There is **no Contributor License Agreement** to sign.

## Developer Certificate of Origin

Every commit in a pull request must carry a `Signed-off-by` line, by which you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the contribution, or
otherwise have the right to submit it under the project's licence.

Add the line with `git commit -s`. It must use your real name and an e-mail address you can be reached at:

```
Signed-off-by: Jane Doe <jane.doe@example.com>
```

Pull requests with unsigned commits cannot be merged. To sign off commits you have already made, use
`git rebase --signoff main` and force-push the branch.

## Reporting security problems

Do not open a public issue or pull request for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## Ground rules

- **The specification is normative.** The format is frozen for 4.0. A change to behaviour or to the file layout
  needs a change to [the specification](docs/spec/keylord-v4-file-format.md) first; after the freeze, only
  problems found by the implementation or the test vectors are fixed, and each fix is recorded in the
  specification's "Changes after freeze" section.
- **No third-party code** that you did not write, unless its licence is compatible with Apache-2.0 and it is
  agreed with the maintainers first.
- **No new runtime dependencies** without prior agreement with the maintainers. Every runtime dependency is listed
  in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), and any attribution it requires goes into [NOTICE](NOTICE).
- **No secrets in logs, exceptions, tests, or test output.** Test vectors use fixed, published test values only.
- **Tests accompany every change.** Parsing and security-relevant behaviour need negative tests.

## Code conventions

- Every C# file starts with `// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.`
- File-scoped namespaces, nullable reference types enabled, four-space indentation, CRLF line endings for C# and
  MSBuild files (see [.editorconfig](.editorconfig) and [.gitattributes](.gitattributes)).
- Private fields are named `_camelCase`.
- The analyzers (.NET analyzers, Roslynator, StyleCop) run on every build; keep the build free of warnings.
- Package versions are pinned centrally in [Directory.Packages.props](Directory.Packages.props).

## Building and testing

Requirements: the .NET 10 SDK (see [global.json](global.json)).

```bash
dotnet build KeyLord.Format.slnx
dotnet test --solution KeyLord.Format.slnx
```

CI runs the build (with warnings treated as errors) and the tests on Linux, Windows and macOS.
