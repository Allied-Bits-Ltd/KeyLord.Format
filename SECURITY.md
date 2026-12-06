# Security policy

KeyLord.Format reads and writes encrypted password vaults, so we treat security reports as our highest priority.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a security problem.**

Report it privately through GitHub:
[Report a vulnerability](https://github.com/Allied-Bits-Ltd/KeyLord.Format/security/advisories/new)
(the **Security** tab of the repository, then **Report a vulnerability**).

Please include:

- the affected version or commit;
- the affected part (the format specification, the reader, the writer, the card catalog, the test vectors);
- steps to reproduce, or a proof of concept (for example a crafted vault file), and the impact you expect.

Never include real vaults, passphrases, private keys, or other personal secrets in a report. Use test vaults and
placeholders.

## What to expect

- We acknowledge a report within **3 business days**.
- We send a first assessment (accepted or not, and the severity) within **10 business days**.
- We keep you informed while we work on a fix, agree a disclosure date with you, and publish a GitHub security
  advisory with the fixed version. We credit you in the advisory unless you ask us not to.

## Supported versions

There are no releases yet. Until the first release, security fixes go into the `main` branch.

| Version | Supported |
|---|---|
| `main` | Yes |

## Scope

In scope: the code in this repository, the format and card catalog specifications in `docs/spec/`, and packages
built from this repository. A weakness in the format design itself is in scope.

Out of scope: vulnerabilities in third-party dependencies that do not affect KeyLord.Format (report those
upstream), and problems that need a compromised host or a misconfiguration that the documentation warns against.
If you are unsure, report it anyway.
