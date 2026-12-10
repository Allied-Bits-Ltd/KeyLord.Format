# KeyLord vault format 4: test vectors

These files are the test vectors of section 16 of the [format specification](../docs/spec/keylord-v4-file-format.md) that
this library can already produce: T0, T1, T4, T5, T5a, the re-ID part of T6, and T7. They let other implementations check
themselves against this one without running any of its code. Every vector that holds a key block, a `SlotContext`, a
`keyblock_id` or the vault fingerprint is made with composite epoch keys (ML-DSA-65 and ECDSA P-384).

Not published yet:

- T2 and T3 come with the X.509, device-key and OpenPGP slot mechanisms, not before.
- The merge cases of T6 come with sync (the merge engine).
- T8 comes with the trust store.

## Conventions

- JSON files are UTF-8 with LF line endings, 2-space indents and `snake_case` names. They are ASCII only: non-ASCII text is
  written as `\uXXXX` escapes.
- Byte strings are lowercase hexadecimal without separators.
- Identifiers (`vault_id`, `slot_id`, `object_id`, `change_id`, `keyblock_id`, device IDs) are canonical UUID text, 8-4-4-4-12
  hexadecimal digits in RFC 9562 byte order. They are 16-byte identifiers; not every one of them is a version-4 UUID.
- Integers are numbers. The times inside the vault files come from a fixed clock: `2026-01-01T00:00:00Z`
  (1,767,225,600,000 ms). Times in the JSON are milliseconds since the Unix epoch.
- `.klv` files are binary and are never converted: `.gitattributes` marks them `binary`, and the JSON files and this README as
  `text eol=lf`, so byte-for-byte comparisons work on every platform.
- Every random value (salts, nonces, keys, identifiers) comes from a deterministic stream: the seed is hashed with a 32-bit
  little-endian counter, `SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ...`. The seeds are
  `KeyLord v4 test vector T0`, `... T4`, `... T5`, `... T5a`, `... T6` and `... T7`. T7 adds a suffix for each file it builds
  (` base A`, ` base B`, ` base C`, ` hint`, ` urls`, ` names`). T1 uses no random stream: its salt, nonce and keys are the
  fixed values listed in the file.
- All key material in the vectors is synthetic. SSH key number n has the public-key blob `string("ssh-ed25519") ||
  string(SHA-256("KeyLord v4 test vector synthetic key " || n))` (SSH strings: a big-endian u32 length and the bytes); its
  private key is an encrypted OpenSSH container whose encrypted section is deterministic bytes. Neither is a key of anyone.

## Files

### T0: `t0-epoch-keys.json`

The composite epoch key of epoch 3 for a fixed `vault_id` and data key `vdk`.

- `keys`: `epoch_seed` (HKDF, info `"KeyLord v4 epoch key" || u32(3)`, 32 bytes), `epoch_ec_seed` (info
  `"KeyLord v4 epoch ecdsa" || u32(3)`, 64 bytes), `ec_scalar` (d = (OS2IP(epoch_ec_seed) mod (n - 1)) + 1, with OS2IP
  big-endian; 48 bytes, big-endian), `ml_dsa_public_key` (FIPS 204 KeyGen from `epoch_seed`, 1,952 bytes), `ec_point` (d*G,
  SEC1 uncompressed, 97 bytes) and `epoch_verify_key` (their concatenation, 2,049 bytes).
- `link`: the lineage link of epoch 4 (`ReId` false), signed with the epoch-3 key above, as in a real lineage (the link of
  epoch N is signed with the key of epoch N - 1). Its `EpochVerifyKey` is derived from the next epoch's data key `evk_vdk`.
  `deterministic_signature` uses the deterministic variant of ML-DSA-65 and RFC 6979 ECDSA with SHA-384, so it is
  reproducible; `hedged_signature` uses hedged ML-DSA-65 (randomness from the T0 stream) and must also verify. Both ML-DSA
  signatures use the context string `KeyLord v4 epoch link`.
- `signatures`: the two signatures above (`valid` true), and two that must not verify: the deterministic signature with bit 0
  of byte 3,309 flipped (the ML-DSA-65 half verifies, the ECDSA half does not) and with bit 0 of byte 0 flipped (the ECDSA
  half verifies, the ML-DSA-65 half does not).

### T1: `t1-passphrase-slot.json`

A passphrase slot (SlotType 1) for the passphrase `Gr\u00fc\u00dfe, J\u00fcrgen` (written with \u escapes here: u-umlaut, sharp s), given both composed (NFC) and decomposed (NFD). Both give
the same key material `P` (the strict UTF-8 of the NFC form), the same `S` and the same slot.

- Inputs: `salt` (`00 01 ... 1f`), Argon2id with m = 65,536 KiB, t = 3, p = 1, `vault_id`, `epoch` 1, the data key `vdk`
  (`20 21 ... 3f`), `slot_id` and `wrap_nonce` (`a0 ... ab`).
- Per case (`hinted`, `no_hint`): `p`, `evk` (the 2,049-byte epoch verify key of epoch 1, derived from `vdk`),
  `public_slot_data`, `slot_context`, `s` (the Argon2id output, 32 bytes), `kek` and `wrapped_vdk` (48 bytes). Without a hint,
  `public_slot_data` ends with `00000000`, the length prefix of the empty string.
- `fork`: the hinted slot, bytes unchanged, evaluated in a forked core of epoch 2 whose epoch verify key comes from another
  data key (`40 41 ... 5f`). The slot context and the KEK differ, so `unwrap` is `false`: the AEAD tag does not verify.
- `fingerprint`: the 30 raw bytes and the 30 digits of the vault fingerprint for `vault_id` and the epoch-1 verify key.

### T4: `t4-object-sealing.json`

One object sealed with every input fixed: the data key, `vault_id`, epoch 7, `keyblock_id`, `object_id`, `change_id`, the
12-byte `nonce` and a canonical record plaintext (already padded).

- `outputs`: the object key, the AAD (73 bytes), the complete sealed object and its SHA-256 (`SealedDigest`).
- `derivations`: the epoch seed and epoch verify key, the conflict key, the ID key, the derived IDs of the epoch-recipients
  object, the re-ID key history, deleted-set shard 0 and a device state, the `IdKeyCommit`, the key block ID derived from a
  given core digest, and one lineage link message with its signature. The link is for epoch 7 and is signed with the key of
  epoch 6, which is derived from a second data key listed in the file. The signature is deterministic (as in T0).

### T5: `t5-small-vault.klv`, `t5-small-vault.json`

A small vault made by two devices in three saves. The passphrase is `correct horse battery staple` with Argon2id
m = 65,536 KiB, t = 3, p = 1.

1. Device A creates the vault and saves it: 2 folders, 4 records (one has the secret custom field `Recovery code`, one is the
   parent of the attachment, one is deleted by the next save) and a 1-chunk attachment (1,000 bytes of `i mod 251`).
2. Device A saves again: the attachment content is replaced by 2,621,440 bytes of `(i * 31) mod 251` (3 chunks, and the old
   chunk goes into a deleted-set shard), and the fourth record is deleted (a tombstone).
3. Device B opens the file and changes the title of one record.

The file holds 2 folders, 3 live records, 1 attachment with 3 chunks, 1 tombstone, 1 deleted-set shard, 2 device states, the
epoch recipients and the manifest (revision 4). The JSON lists every object (identifier, kind, parent, change ID, title or
name, and the SHA-256 of the sealed object as the manifest records it), the attachment size and SHA-256, and the device
counters (A = 3, B = 1).

### T5a: `t5a-cards.klv`, `t5a-cards.json`

One record for each card and group handling case; the JSON names each record by `object_id`. The passphrase is
`correct horse battery staple` (Argon2id m = 65,536 KiB, t = 3, p = 1).

- Cards: an unknown card, an unknown field, a kind mismatch, a duplicated non-repeatable field, a restriction violation (the
  `cvv` `12345` loads unchanged and stays on the card) and a card change (a `kl.login` record saved again as `kl.server`).
- Groups: an `ssh_key` group on `kl.ssh_key` (the parts are classified one by one: `private_key` and `passphrase` masked and
  not searched, `public_key` and `comment` shown and searched); a group with a part the format does not define and a part
  with the wrong storage kind (both masked and read-only).
- Malformed groups, each making its field unknown (`OtherMalformedGroup`, masked, read-only, preserved byte for byte) while
  the record stays valid: a duplicate `PartId`, parts out of order, a nested group, 17 parts, a part with two values, and a
  group in a `CustomField`. The JSON gives the encoded `Group` element and the reason.
- Logs written by later saves: a group in a `HistoryItem` (a swapped key: the history holds the previous group, and
  `KeyChanges` one entry per key-bearing part); a comment-only edit of the public-key line (a history item, no `KeyChange`);
  an `ssh_key` field deleted and another added in the next save (entries part by part, first without a new fingerprint, then
  without an old one).
- A record trimmed at the object limit: an `ssh_key` group of about 180 KiB swapped in 25 saves. Its history would exceed
  4 MiB, so the writer dropped the oldest items (`dropped_history_items`, `history_item_count`); `KeyChanges` still lists every
  swap. Its field values are not listed.
- A record whose `KeyChanges` holds 65 entries (sealed directly, with the manifest sealed again over it): the reader
  quarantines it, and it is the only quarantined object of the file.

The JSON gives each field's expected placement (`Card`, `OtherUnknownField`, `OtherKindMismatch`, `OtherRegistryField`,
`OtherMalformedGroup` or `UnknownCard`), whether it is masked, editable and searchable, and for groups each part's placement
(`Defined`, `UnknownPart` or `KindMismatch`), as the built-in card catalog classifies them. Values are text as is, integers in
decimal, bytes and malformed groups in hexadecimal; a well-formed group lists its parts instead. Fingerprints are hexadecimal.

### T5a key changes: `t5a-key-changes.json`

- `cases`: pairs of record versions, as complete object plaintexts (`held`, the version a device holds, and `newer`, the one
  it takes), with `descends` (false for the winner of a conflict) and the verdict of the changed-key check: `changed_key`,
  `alert` and the changed parts. The log is checked as a multiset replay: the entries appended since the held version,
  replayed in order over the multiset of the held version's fingerprints, must each apply and end at the newer version's
  multiset. The cases: a descendant without a `KeyChange` (alert); a comment-only edit (nothing marked); concurrent key edits
  (the conflict winner: changed, no alert); a matching entry; two entries in sequence and a broken sequence; two keys added in
  one edit; an entry that cannot apply; held [A, B] with "A -> absent" then "B -> C" and newer [C] (holds); held [A] with
  "A -> B" then "absent -> A" and newer [B, A] (holds); held [A], no entries, newer [B] (alert); a field over its `maxCount`
  without an entry (alert: every field is checked); a junk entry for a field neither version holds and an entry for a part
  that is not key-bearing (alert: every pair an appended entry names is checked); a cap that removed all held entries and a held list that
  was empty before a bulk edit filled the newer list to 64 entries (marked only: none of the device's entries remains in a list
  at the cap); reordered keys (nothing marked); an undecodable `public_key`,
  unchanged and changed.
- `fingerprints`: values of key-bearing parts with their fingerprints. A decodable public-key line gives SHA-256 of the
  decoded blob (comments and surrounding spaces, tabs, CR and LF do not matter); a line that does not decode (not a key,
  `authorized_keys` options, a base64 length that is not a multiple of 4, `=` padding removed, a non-zero unused bit in the
  last base64 symbol, a first token that differs from the blob's first SSH string, a CR or LF inside the line) and any other
  key-bearing part give SHA-256 of the stored UTF-8 bytes.

### T6 (re-ID): `t6-reid.json`

The re-ID part of T6, under a fixed `id_key` of epoch 4. `MapId(x)` = DerivedId(`"KLREID4"` || x), with the UUID version 4
bits set; `MapChange(c)` = HMAC-SHA256(IdKey, `"KLRECH4"` || c)[0..16].

- `plaintexts`: a record plaintext whose `Parent` and `Ancestors` are refs and with an unknown ignorable root element holding
  an `ObjectRef` and a `ChangeRef`, and the same record written with its `ObjectInfo` elements in descending tag order. Each is
  given with its mapped plaintext and the mappings: every ref is replaced in place, and no other byte changes.
- `shards`: three old deleted-set shards (unmapped) and the shards rebuilt from them: each rebuilt shard with its entries,
  Lamport, `ChangedAt`, `Ancestors`, the complete encoded `ObjectInfo` and `Body` elements, their SHA-256, and the change ID
  HMAC-SHA256(IdKey, `"KLRESH4"` || u8(s) || sorted mapped input change IDs || SHA-256(ObjectInfo) || SHA-256(Body))[0..16].
- `damaged_shard`: one damaged shard on two devices that hold different last valid versions: each device's input (the
  damaged change ID, the last valid Lamport and `ChangedAt`, the nil device, the merged entries) and its rebuilt shards. The
  change IDs differ: never one change ID with two plaintexts.
- `identical_entries`: two shard versions with identical entries under different change IDs, and the one both devices keep
  (the greater by Lamport, then device ID, then change ID, compared as raw bytes).
- `all_shards`: a re-ID with all 256 old shards populated, 40 entries each, following `entry_rule`. Most rebuilt shards have
  more than 32 inputs: `Ancestors` keeps the newest 32 by the total order, and two copies built from the inputs in opposite
  orders are identical. The rebuilt shards list the SHA-256 of their encoded elements instead of the elements.

### T7: `t7-negative.json`, `t7-base-*.klv`, `t7-negative/`

Files that a reader must refuse, and files that open but must be handled safely. All use the passphrase
`t7 base passphrase`. Bases A and C use the **reader-minimum** Argon2id parameters (m = 19,456 KiB, t = 2, p = 1). Writers
must not produce such parameters; readers accept them, and the vectors use them to stay fast.

Three base files are published, and every negative file differs from its base by one mutation:

| Base | Content |
|---|---|
| `A` (`t7-base-a.klv`) | A passphrase vault with the hint `blue door` and one record. |
| `B` (`t7-base-b.klv`) | A two-epoch vault made by a real ChangeProtection: created at epoch 1 with two passphrase slots and one record, then the second slot removed, and the kept slot raised to the writer-minimum Argon2id parameters (m = 65,536 KiB, t = 3, p = 1). The removal re-IDs the vault: the epoch-2 core and link have `ReId` set and an `IdKeyCommit`, and the re-ID key history (Kind 9) holds the epoch-2 ID key. |
| `C` (`t7-base-c.klv`) | Like `A` without a hint, plus a type-2 slot whose `CertSha256` matches the certificate in its epoch-recipients entry. |

`t7-negative.json` indexes the cases as `{file, base, description, stage, expected, observed}`:

- `stage` `read`: reading the header and key block fails with the category in `expected`.
- `stage` `unlock`: reading succeeds and unlocking with the base's passphrase fails with that category.
- `stage` `open`: the file opens (`expected` is `Opens`) and `observed` tells how it must be handled: the displayed hint
  with bidi and control characters removed, URLs with the schemes `file:` and `ms-msdt:` classified as confirm-first, the
  attachment names `..\x` and `CON` sanitized to `x` and `_CON`, or the objects that must be quarantined (a tombstone whose
  `PreviousKind` is 5, a deleted-set shard whose entries are out of order).

Besides a flipped bit in each header, core, link, slot, object-header and manifest field, the cases include the second half
of each composite value (byte 3,309 of a `LinkSignature`, byte 1,952 of the core `EpochVerifyKey`), two core slots, two links,
two manifest entries or two Kind 8 recipients swapped, and an ignorable key-block root element whose complete encoding is
65,537 bytes, one more than the 64 KiB limit of unknown key-block data.

"Flip" means: flip bit 0 of the first value byte of the named field, unless another bit or byte is named. Bit `n` of a
multi-byte field is bit `n mod 8` of byte `n / 8` in little-endian order. An object or manifest "sealed again" means that its
plaintext was changed and then sealed again with the correct keys (and the manifest sealed again over it), so only the changed
part is wrong.

## Objects placed by hand

A few objects are not written through the save API, because no writer produces them: the record with 65 key changes in
`t5a-cards.klv`, and the tombstone with `PreviousKind` 5 and the deleted-set shard with swapped entries in T7. They are sealed
directly and listed in a manifest sealed again over them, but no device state's `Introduced` list names them. `Introduced` is
a truncated, informational list, so a reader must not require an object to appear in it.

## Regenerating and checking

The files are produced by the console project `tests/KeyLord.Format.VectorGenerator`, from the repository root:

```bash
dotnet run --project tests/KeyLord.Format.VectorGenerator -- write testvectors
dotnet run --project tests/KeyLord.Format.VectorGenerator -- check testvectors
```

`check` lists the files that differ, are missing or are not generated and exits with 1; it exits with 0 when the folder is
byte-identical to a fresh run. `write` does not delete files that are no longer generated; `check` lists them as extra. The
tests in `tests/KeyLord.Format.Tests/Vectors` only read the committed files, and they recompute the values from the inputs in
the JSON with platform primitives, so an independent implementation can do the same.
