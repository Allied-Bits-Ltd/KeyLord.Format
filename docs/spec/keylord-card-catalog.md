# KeyLord card catalog (draft)

Status: draft 0.2. Card set, field registry and categories are fixed for format 4.0; the category icon artwork (C3) is still a placeholder.
Companion to: [KeyLord vault file format v4](keylord-v4-file-format.md), §8.1

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose

A **card** describes one kind of record: website login, payment card, Wi-Fi network and so on. It lists the record's fields with their captions, formats and restrictions. The **catalog** is the set of all cards.

- The catalog is **built into the app**. It is never stored in a vault.
- A record stores only its card ID and its field values keyed by field ID (format spec §8.1).
- So every rule here is a contract *between app versions*. Vaults written by any app version have to stay readable by every other version, older and newer.

Notes, expiry, title, label, attachments and history are part of every record (format spec §8.1). Cards don't declare them.

## 2. Where the catalog lives

- An embedded resource, `CardCatalog.json`, in the shared format library (`KeyLord.Format`). The app and the `.ek6` converter both use it.
- It is loaded once at startup and checked against the schema in §4. If the check fails, that's a build or test failure, never something the user sees at runtime.
- Captions, hints and option labels are **resource keys**, translated through the app's normal localization. The catalog holds no display text.
- In 1.0 users cannot edit the catalog or add their own cards (open decision C1).

## 3. Identifiers and compatibility rules

These rules are what keep vaults from different app versions compatible. A unit test enforces them (§7).

**Identifiers**
- **R1.** A card ID matches `^[a-z][a-z0-9_.]{0,63}$`. Built-in cards use the `kl.` prefix.
- **R2.** A field ID matches `^[a-z][a-z0-9_]{0,63}$`. **Field IDs are global.** The same ID means the same thing with the same storage kind on every card that uses it (registry in §5.2). That is why values carry over when a record changes card type.

**Never reuse or retype**
- **R3.** A card ID or field ID, once released, is never removed and never reused with a different meaning. A card or field that is no longer wanted is marked `deprecated`. A deprecated card is hidden from "new record" but fully supported for existing records. A deprecated field is hidden in editors unless it has a value.
- **R4.** A field's **storage kind never changes**. A field's **format** may change only to another format with the same storage kind *and* a canonical form that accepts every value the old one allowed (for example `text` → `multiline`).
- **R10.** For a `Group` format, a part ID, once released, is never removed or reused, and its storage kind never changes. New parts may be added. A part's `secret` flag may change only from `false` to `true`.

**Safe to change**
- **R5.** These may be added at any time: new fields on a card (shown empty on existing records), new cards, new choice options, and new validators.
- **R6.** Restrictions may be loosened at any time. Tightening one only affects later edits, because stored values are never validated on load (format spec §8.1).
- **R7.** Captions, hints, field order, icons and grouping may change freely, and so may a card field's `flags` (§4.3): they change only how the app presents and acts on a value, never what is stored.

**Secrecy**
- **R9.** `secret` and `history` belong to the **field ID** in the registry (§5.2), not to a card, so a field is equally protected on every card. They may change only from `false` to `true`, never back. A secret field is never `searchable`. **For a `Group` field**, the registry's `secret` flag is derived ("has secret parts") and does not govern search: search and masking are decided per part, by the parts' own `secret` flags (§4.1).

**Versioning**
- **R8.** `catalogVersion` is an integer that goes up by 1 with every released change. Records store the version that last edited them (`CatalogVersion`), for diagnostics only.

## 4. Catalog schema

```jsonc
{
  "catalogVersion": 1,
  "registry": [                            // the field registry (§5.2), one entry per global field ID
    {
      "id": "password",
      "storage": "Text",                   // Text | Integer | Flag | Date | Binary | Group
      "captionKey": "field.password",      // registry caption key: always "field.<id>"
      "secret": true,
      "history": true,
      "deprecated": false
    }
  ],
  "cards": [
    {
      "id": "kl.login",
      "nameKey": "card.login.name",        // resource key
      "iconKey": null,                     // optional card icon; null = use the category icon (§5.3)
      "category": "accounts",              // accounts | finance | identity | infrastructure | other (§5.3)
      "deprecated": false,
      "fields": [
        {
          "id": "url",                     // global field ID (§5.2)
          "captionKey": "field.url",       // optional per-card override of the registry caption
          "format": "url",                 // §4.1; must match the registry's storage kind
          "required": false,
          "repeatable": true,
          // "secret" and "history" are NOT set per card: they are properties of the field ID
          // in the field registry (§5.2, rule R9)
          "generator": false,              // offer the password generator
          "searchable": true,
          "role": "url",                   // optional autofill role, for future integrations
          "flags": ["important", "canCopy"], // §4.3; optional, default none
          "hintKey": null,
          "restrictions": { }              // §4.2
        }
      ]
    }
  ]
}
```

### 4.1 Formats

A format fixes a field's storage kind, the canonical form of its stored value, and how the editor behaves.

| Format | Storage kind | Canonical stored value | Editor |
|---|---|---|---|
| `text` | Text | single line, no CR/LF | text box |
| `multiline` | Text | line breaks stored as `\n` | multi-line box |
| `url` | Text | absolute URI (scheme required; `https://` is added on entry if missing) | open in browser |
| `email` | Text | `local@domain` | `mailto:` |
| `phone` | Text | free form; E.164 recommended, not enforced | dial or copy |
| `hostname` | Text | DNS name, IPv4 address, or IPv6 address without brackets | copy |
| `integer` | Integer | — | numeric box |
| `decimal` | Text | `^-?[0-9]+(\.[0-9]+)?$`, with `.` as the separator | locale-aware numeric box |
| `date` | Date | 00:00:00.000 **UTC** on that date, so the date never shifts with the time zone | date picker |
| `month_year` | Date | 00:00:00.000 UTC on day 1 of that month | month/year picker |
| `datetime` | Date | the instant, in UTC | date and time picker, shown in local time |
| `boolean` | Flag | — | check box |
| `choice` | Text | the option ID (`restrictions.options`). An unknown option ID is shown as stored. | drop-down |
| `totp` | Text | `otpauth://totp/...` key URI (Google Authenticator key URI format); a bare Base32 secret entered by the user is converted on save | shows the current code |
| `blob` | Binary | ≤ 64 KiB | import/export file, hex view |
| `ssh_key` | Group | parts below | key type, fingerprint and comment shown; public key copyable; "export private key" and "copy as authorized_keys line" |
| `x509_certificate` | Group | parts below | subject, issuer, validity and fingerprint shown; expiry warning; export as PEM or DER |
| `pkcs12` | Group | parts below | the contained certificates listed after unlocking with the password (certificate bags only, parsed in memory, format spec §11.5); export as a `.pfx` file |

**Group formats** define their parts. A part not listed is unknown (format spec §8.1).

| Format | Part ID | Storage | Secret | Required | Content |
|---|---|---|---|---|---|
| `ssh_key` | `private_key` | Text | yes | yes | The private key in OpenSSH format (`-----BEGIN OPENSSH PRIVATE KEY-----`), optionally encrypted with its own passphrase, or in PEM (PKCS#1, PKCS#8), which readers also accept here. PEM is converted on import where possible (see below). |
| | `public_key` | Text | no | yes | One-line OpenSSH public key (`ssh-ed25519 AAAA… comment`). Stored so it can be shown and searched without unlocking the key's own encryption; it is still inside the sealed record. Actions derive the public key from `private_key` where possible and flag a mismatch (format spec §11.5). |
| | `passphrase` | Text | yes | no | The key's own passphrase, if it is encrypted |
| | `comment` | Text | no | no | The key comment |
| `x509_certificate` | `certificate` | Binary | no | yes | The certificate, DER |
| | `chain` | Binary | no | no | Intermediate certificates, concatenated DER, leaf-side first |
| | `private_key` | Binary | yes | no | The private key, PKCS#8 DER, plain or encrypted |
| | `key_password` | Text | yes | no | The password of an encrypted `private_key` |
| `pkcs12` | `file` | Binary | yes | yes | The PKCS#12 (`.pfx`/`.p12`) file |
| | `password` | Text | yes | no | Its password |

`totp` stays a single Text value: its key URI already carries every parameter.

**Accepted inputs.** Besides the stored forms in the table, the editor and imports accept PuTTY private keys (`.ppk`), RFC 4716 public keys, `authorized_keys` lines (options removed), PEM certificates and PKCS#7 chains, and convert them (format spec §8.1). PuTTY keys are converted only when the user supplies their passphrase, and `.ppk` is never stored. A key value that doesn't decode goes to the card's `key_text` field with a note.

**Imports and conversions.** A PEM key that is encrypted on import is converted to OpenSSH format re-encrypted with **the same passphrase**, or, if conversion isn't possible, kept as the original PEM bytes. Libraries that can't write encrypted OpenSSH keys (BouncyCastle 2.7.0 writes only unencrypted ones) make keeping the original bytes the usual path. A decrypted copy is never stored silently; storing the key unencrypted needs an explicit user choice. Group fields that are repeatable have `maxCount` 4 unless the card says otherwise.

### 4.2 Restrictions

Restrictions are checked **only when the user edits**. They are never checked when a vault is loaded.

| Key | Applies to | Meaning |
|---|---|---|
| `minLength`, `maxLength` | Text formats | length in Unicode scalar values |
| `pattern` | Text formats | a .NET regular expression, anchored, `RegexOptions.CultureInvariant`, with a 100 ms timeout |
| `min`, `max` | `integer`, `decimal`, `date`, `month_year`, `datetime` | inclusive bounds. Dates are given as ISO 8601. |
| `options` | `choice` | `[{ "id": "wpa2", "labelKey": "opt.wifi.wpa2" }, ...]` |
| `validator` | Text formats | a named check: `luhn`, `iban`, `bic`, `email`, `url`, `hostname`, `base32`, `digits` |
| `maxCount` | repeatable fields | the maximum number of values (default 16) |

A value that fails a restriction is still kept. The editor shows a warning and asks for confirmation before saving, except for `required`, which blocks saving a *new* record.

### 4.3 Field flags

`flags` is an optional list of flag names on a card's field entry. A flag describes how the app treats that field **on that card**; the same field ID may carry different flags on different cards. Flags are part of the built-in catalog only: nothing about them is stored in a vault, so they need no change to the file format.

| Flag | Meaning |
|---|---|
| `important` | The field is one of the card's main fields. The app shows it prominently, for example first in the record view and in list previews or tooltips. How it is emphasised is up to the UI. |
| `canCopy` | A **Copy to Clipboard** operation is defined for a value of this field. The copied text is given below. Secret fields are copied with clipboard auto-clear (§6). |

**What `canCopy` copies.**
- Text formats (`text`, `multiline`, `url`, `email`, `phone`, `hostname`, `decimal`): the stored value.
- `integer`, `date`, `month_year`, `datetime`: the value as displayed in the current locale.
- `totp`: the current code, never the key URI.
- `ssh_key`: the one-line OpenSSH public key (derived from `private_key` where possible, otherwise the stored `public_key`), never the private key.
- `x509_certificate`: the certificate as PEM, never the private key.
- For a repeatable field, the operation is offered per value.

`canCopy` is not allowed on `boolean`, `choice`, `blob` and `pkcs12`, which have no defined clipboard text. Exporting a private key or a file is a separate action defined by the format (§4.1), not a copy.

The list holds each flag at most once. An unknown flag name is a schema error (§7, test 1); since the catalog is built into the app, an app never meets a catalog with flags it doesn't know.

## 5. Initial catalog (catalogVersion 1)

### 5.1 Cards

Flags: **S** = secret, **H** = history, **G** = generator, **R** = repeatable, **Q** = required, **I** = `important`, **C** = `canCopy` (§4.3).

| Card ID | Name | Fields (field ID: format, flags) |
|---|---|---|
| `kl.classic` | Classic record (for records converted from `.ek6`) | `location`: text C · `location2`: text C · `username`: text I C · `account`: text C · `password`: text S H G I C |
| `kl.login` | Website or app login | `url`: url R I C · `username`: text I C · `email`: email C · `password`: text S H G I C · `totp`: totp S I C |
| `kl.payment_card` | Payment card | `holder_name`: text C · `card_number`: text S I C (validator `luhn`, pattern digits and spaces) · `card_expiry`: month_year I C · `cvv`: text S C (pattern `^[0-9]{3,4}$`) · `pin`: text S H C (validator `digits`) · `issuer`: text · `support_phone`: phone C |
| `kl.bank_account` | Bank account | `bank_name`: text I · `holder_name`: text C · `iban`: text I C (validator `iban`) · `bic`: text C (validator `bic`) · `account_number`: text I C · `routing_number`: text C · `url`: url R C · `username`: text C · `password`: text S H G C |
| `kl.identity` | Identity document | `document_type`: choice I (`passport`, `national_id`, `driving_licence`, `residence_permit`, `other`) · `full_name`: text I C · `document_number`: text I C · `issuing_authority`: text · `issue_date`: date · `expiry_date`: date I · `birth_date`: date · `nationality`: text |
| `kl.wifi` | Wi-Fi network | `ssid`: text Q I C · `password`: text S H G I C · `security`: choice (`open`, `wep`, `wpa`, `wpa2`, `wpa3`, `enterprise`) |
| `kl.server` | Server or remote access | `hostname`: hostname R I C · `port`: integer (1–65535) C · `protocol`: choice (`ssh`, `sftp`, `ftp`, `rdp`, `vnc`, `http`, `other`) · `username`: text I C · `password`: text S H G I C · `ssh_key`: ssh_key S H R C (`maxCount` 4) · `key_text`: multiline S H C |
| `kl.email_account` | Email account | `email`: email I C · `username`: text C · `password`: text S H G I C · `incoming_server`: hostname C · `incoming_port`: integer (1–65535) C · `outgoing_server`: hostname C · `outgoing_port`: integer (1–65535) C |
| `kl.license` | Software license | `product`: text I · `license_key`: multiline S I C · `licensed_to`: text C · `email`: email C · `purchase_date`: date · `order_number`: text C |
| `kl.note` | Secure note | none (the record's Notes is the content) |
| `kl.crypto_wallet` | Crypto wallet | `wallet_type`: text I · `address`: text R I C · `seed_phrase`: multiline S C · `password`: text S H G C · `pin`: text S H C (validator `digits`) · `derivation_path`: text C |
| `kl.api_key` | API key or token | `service`: text I · `url`: url R C · `key_id`: text I C · `api_secret`: multiline S H I C · `expiry_date`: date I · `scopes`: multiline |
| `kl.membership` | Membership or loyalty | `program`: text I · `member_number`: text I C · `holder_name`: text C · `pin`: text S H C (validator `digits`) · `expiry_date`: date · `support_phone`: phone C · `url`: url R C |
| `kl.ssh_key` | SSH key | `ssh_key`: ssh_key S H Q I C · `hostname`: hostname R I C · `username`: text C · `key_text`: multiline S H C |
| `kl.certificate` | Certificate | `certificate`: x509_certificate S H I C · `pkcs12`: pkcs12 S H · `expiry_date`: date I · `key_text`: multiline S H C |
| `kl.database` | Database | `db_type`: choice I (`postgresql`, `mysql`, `mariadb`, `sqlserver`, `oracle`, `sqlite`, `mongodb`, `redis`, `other`) · `hostname`: hostname I C · `port`: integer (1–65535) C · `database_name`: text C · `username`: text C · `password`: text S H G I C · `connection_string`: multiline S C |

### 5.2 Field registry

Every field ID used by any card, with its single meaning and storage kind (rule R2).

**Secret fields** (masked, never searched, copied with clipboard auto-clear): `password`, `totp`, `card_number`, `cvv`, `pin`, `license_key`, `seed_phrase`, `api_secret`, `connection_string`, `key_text`, and the group fields `ssh_key`, `certificate`, `pkcs12`. For a group field, `secret` means "has secret parts" (rule R9): only the parts the format marks secret are masked, and its non-secret parts may be searched.
**History fields** (old values kept in the record's History): `password`, `pin`, `api_secret`, `ssh_key`, `certificate`, `pkcs12`, `key_text`.

The S and H flags in §5.1 just repeat these lists (rule R9).

| Field ID | Storage | Meaning |
|---|---|---|
| `location`, `location2` | Text | legacy free-form location |
| `account` | Text | legacy account number or ID |
| `url` | Text | web or app address |
| `username` | Text | login name |
| `email` | Text | email address |
| `password` | Text | password or passphrase |
| `totp` | Text | TOTP key URI |
| `holder_name` | Text | name of the card or account holder |
| `card_number` | Text | payment card number |
| `card_expiry` | Date | card expiry month |
| `cvv` | Text | card security code |
| `pin` | Text | PIN |
| `issuer`, `bank_name` | Text | issuing institution |
| `support_phone` | Text | support phone number |
| `iban`, `bic`, `account_number`, `routing_number` | Text | bank identifiers |
| `document_type` | Text | identity document kind (choice) |
| `full_name`, `document_number`, `issuing_authority`, `nationality` | Text | identity data |
| `issue_date`, `expiry_date`, `birth_date` | Date | dates |
| `ssid` | Text | Wi-Fi network name |
| `security` | Text | Wi-Fi security (choice) |
| `hostname` | Text | server address |
| `port`, `incoming_port`, `outgoing_port` | Integer | TCP port |
| `protocol` | Text | access protocol (choice) |
| `incoming_server`, `outgoing_server` | Text | mail server addresses |
| `product`, `licensed_to`, `order_number` | Text | license data |
| `license_key` | Text | license key |
| `purchase_date` | Date | purchase date |
| `wallet_type` | Text | wallet app or device |
| `address` | Text | public wallet address |
| `seed_phrase` | Text | recovery (seed) phrase |
| `derivation_path` | Text | key derivation path |
| `service` | Text | name of the service an API key belongs to |
| `key_id` | Text | public key ID or client ID |
| `api_secret` | Text | API secret or token |
| `scopes` | Text | granted permissions |
| `program`, `member_number` | Text | membership program data |
| `db_type` | Text | database engine (choice) |
| `database_name` | Text | database or schema name |
| `connection_string` | Text | full connection string |
| `key_text` | Text | a key or certificate value that couldn't be decoded or converted, kept as entered (format spec §8.1) |
| `ssh_key` | Group (`ssh_key`) | an SSH key pair with its passphrase |
| `certificate` | Group (`x509_certificate`) | an X.509 certificate, optionally with chain and private key |
| `pkcs12` | Group (`pkcs12`) | a PKCS#12 bundle with its password |

### 5.3 Categories and icons

Categories group cards in the "new record" picker and supply the default icon. A category's ID is stable under rules R3 and R5: categories can be added but never removed or renamed. Captions come from the resource keys `category.<id>.name`.

| Category ID | Caption (en) | Cards |
|---|---|---|
| `accounts` | Accounts | `kl.classic`, `kl.login`, `kl.email_account`, `kl.api_key` |
| `finance` | Finance | `kl.payment_card`, `kl.bank_account`, `kl.crypto_wallet` |
| `identity` | Identity & memberships | `kl.identity`, `kl.membership` |
| `infrastructure` | Networks & servers | `kl.wifi`, `kl.server`, `kl.database`, `kl.ssh_key`, `kl.certificate` |
| `other` | Other | `kl.license`, `kl.note` |

The application supplies the icon artwork for each category, keyed by its category ID. The current icons are **placeholders**. The current placeholder icons use:
- 24 × 24 viewBox;
- 1.75 stroke on `currentColor`, so they follow the theme's text colour in light and dark modes;
- no fill.

A card shows its own icon if `iconKey` is set, and the category icon otherwise. In 1.0 no card sets `iconKey`.

Card-level dates such as `expiry_date` and `card_expiry` are separate from the record's `Expiry` reminder. When such a field is set, the editor MAY offer to create the reminder.

## 6. Behaviour that depends on the catalog

These rules are restated from format spec §8.1 so that this document stands on its own.

- **Unknown card** (from a newer app): fields are shown by ID, with **every value masked, whatever its storage kind**. They are excluded from search, logs and crash reports, read-only, and preserved.
- **Unknown field, or a storage-kind mismatch:** listed under "Other fields", masked whatever its kind, excluded from search, read-only, and preserved until the user deletes it.
- **Custom fields** (format spec §8.1 `CustomField`): 1.0 shows them read-only, masked when `Secret` is true or the value is Binary, and lets the user delete them.
- **Card change:** values move to fields with the same ID and storage kind. The rest become "Other fields".
- **Group fields** are shown with a dedicated view per format. Secret parts are masked; an unknown part or a part with the wrong storage kind is masked, read-only and preserved.
- **Search** covers the title, label, notes and fields that are `searchable` and not `secret`, plus the non-secret parts of group fields.
- **Secret fields** are masked by default and copied with clipboard auto-clear. They are never written to logs or crash reports.

## 7. Tests the catalog must pass

1. Schema validity. Every format, validator and flag name is known; no field lists a flag twice; `canCopy` appears only on formats that define clipboard text (§4.3). Every field's format matches the storage kind in the field registry.
2. **Compatibility against the previous release.** A golden copy of every released catalog is checked in. The test fails if:
   - any released card or field ID is missing;
   - a field's storage kind changed;
   - a format changed in a way R4 disallows;
   - an option ID was removed;
   - a registry `secret` or `history` flag changed from `true` to `false`, or a secret field became `searchable`;
   - a released part of a group format was removed, or changed storage kind, or a part's `secret` flag changed from `true` to `false`; secrecy and searchability of group fields are checked **per part**;
   - `catalogVersion` did not increase while the content changed.
3. Every `captionKey`, `nameKey`, `hintKey` and option `labelKey` exists in the default (English) resources.
4. The `.ek6` converter's mapping to `kl.classic` (format spec §13) round-trips one fixture of each legacy record shape.

**Who runs which test.** Tests 1 and 2 belong to the format library, which embeds the catalog. Test 3 belongs to the app, which owns the English resources. Test 4 belongs to the converter.

## 8. Open decisions

| # | Question | Status |
|---|---|---|
| C1 | User-defined fields or cards | **Decided:** not in 1.0. A later format minor version adds **custom fields** stored in the record itself, each carrying its own caption and format, so the built-in catalog stays unchanged. User-defined card types are not planned. |
| C2 | Mapping `.ek6` records | **Decided:** always `kl.classic`, so nothing is guessed. The app may later offer a bulk "convert to Login". |
| C3 | Card icons and categories | **Decided:** five categories with every card assigned (§5.3). The category icons are placeholders until final artwork is supplied. |
| C4 | Additional cards | **Decided:** Crypto wallet, API key or token, Membership or loyalty, and Database are part of catalogVersion 1 (§5.1). |

## Changes after freeze

### 2026-12-06: clarifications found while preparing the reference implementation

| Topic | Clarification | Section |
|---|---|---|
| Registry in the JSON | A top-level `registry` array of `{id, storage, captionKey, secret, history, deprecated}`, with the caption key `field.<id>`. | §4 |
| Test ownership | Tests 1 and 2 run in the format library, test 3 in the app, test 4 in the converter. | §7 |

### 2026-12-09: group formats and key cards

| Topic | Change | Section |
|---|---|---|
| Group storage | Fields may use the new `Group` storage kind (format spec §8.1); rule R10 protects released parts | §3, §4 |
| New formats | `ssh_key`, `x509_certificate` and `pkcs12`, with their parts | §4.1 |
| New cards and fields | Cards `kl.ssh_key` and `kl.certificate`; group fields `ssh_key`, `certificate`, `pkcs12`; `kl.server` gains a repeatable `ssh_key` | §5.1, §5.2, §5.3 |
| Tests | Test 2 also checks group parts | §7 |

### 2026-12-09: search, imports and limits for group fields

| Topic | Change | Section |
|---|---|---|
| Search of group fields | The registry `secret` flag of a group field is derived and does not govern search; search and masking are per part. Test 2 checks secrecy per part. | §3 R9, §5.2, §7 |
| Public keys | Stored public key is still inside the sealed record; actions derive it from the private key and flag mismatches. | §4.1 |
| Imports | Encrypted PEM keys keep their passphrase protection; no silent decrypted copies. | §4.1 |
| Limits | Repeatable group fields have `maxCount` 4. | §4.1, §5.1 |

### 2026-12-09: PEM in `ssh_key`

| Topic | Change | Section |
|---|---|---|
| `ssh_key.private_key` | Readers also accept PEM (PKCS#1, PKCS#8), which is how encrypted imports are usually kept. | §4.1 |

### 2026-12-09: catalog version 1 not yet released

Catalog version 1 had not been released when the group formats and key cards were added, so it stays version 1. Any golden copy of version 1 made before that is replaced, not kept as a released version (§7 test 2 compares only with released catalogs).

### 2026-12-09: accepted key inputs

| Topic | Change | Section |
|---|---|---|
| Accepted inputs | PuTTY, RFC 4716, `authorized_keys`, PEM and PKCS#7 inputs are converted; undecodable values go to a plain secret text field | §4.1 |

### 2026-12-09: `key_text` field

| Topic | Change | Section |
|---|---|---|
| `key_text` | New registry field (multiline, secret, history) on `kl.ssh_key`, `kl.certificate` and `kl.server`, holding key values that couldn't be decoded or converted | §4.1, §5.1, §5.2 |
| PuTTY | Converted only with the user's passphrase; never stored as `.ppk` | §4.1 |

Catalog version 1 is still unreleased, so it stays version 1.

### 2026-12-09: server card private key

| Topic | Change | Section |
|---|---|---|
| `private_key` | Removed from `kl.server` and the registry: server keys go to `ssh_key`, or to `key_text` if they don't decode, so every key value has history and the changed-key marker. Catalog version 1 is still unreleased. | §5.1, §5.2 |

### 2026-12-10: field flags

| Topic | Change | Section |
|---|---|---|
| Field flags | Optional `flags` on a card's field entry: `important` (shown prominently) and `canCopy` (a Copy to Clipboard operation is defined, with the copied text fixed per format). Catalog only, nothing stored in vaults; flags may change freely between catalog versions. Assigned in catalog version 1, which is still unreleased | §3 R7, §4, §4.3, §5.1, §7 |
