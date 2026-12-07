# KeyLord vault format 4: test vectors

These files are the test vectors of section 16 of the [format specification](../docs/spec/keylord-v4-file-format.md) that
this library can already produce: T1, T4, T5, T5a and T7. They let other implementations check themselves against this one
without running any of its code. The vectors T2, T3, T6 and T8 are not published yet; they need X.509, device-key and
OpenPGP slots, the merge engine and the trust store, which this library does not implement.

## Conventions

- JSON files are UTF-8 with LF line endings, 2-space indents and `snake_case` names. They are ASCII only: non-ASCII text is
  written as `\uXXXX` escapes.
- Byte strings are lowercase hexadecimal without separators.
- Identifiers (`vault_id`, `slot_id`, `object_id`, `change_id`, `keyblock_id`, device IDs) are canonical UUID text, 8-4-4-4-12
  hexadecimal digits in RFC 9562 byte order. They are 16-byte identifiers; not every one of them is a version-4 UUID.
- Integers are numbers. The times inside the vault files come from a fixed clock: `2026-01-01T00:00:00Z`
  (1,767,225,600,000 ms).
- `.klv` files are binary and are never converted: `.gitattributes` marks them `binary`, and the JSON files and this README as
  `text eol=lf`, so byte-for-byte comparisons work on every platform.
- Every random value (salts, nonces, keys, identifiers) comes from a deterministic stream: the seed is hashed with a 32-bit
  little-endian counter, `SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ...`. The seeds are
  `KeyLord v4 test vector T4`, `... T5`, `... T5a` and `... T7`. T7 adds a suffix for each file it builds
  (` base A`, ` base B`, ` base C`, ` hint`, ` urls`, ` names`). T1 uses no random stream: its salt, nonce and keys are the
  fixed values listed in the file.

## Files

### T1: `t1-passphrase-slot.json`

A passphrase slot (SlotType 1) for the passphrase `Gr\u00fc\u00dfe, J\u00fcrgen` (written with \u escapes here: u-umlaut, sharp s), given both composed (NFC) and decomposed (NFD). Both give
the same key material `P` (the strict UTF-8 of the NFC form), the same `S` and the same slot.

- Inputs: `salt` (`00 01 ... 1f`), Argon2id with m = 65,536 KiB, t = 3, p = 1, `vault_id`, `epoch` 1, the data key `vdk`
  (`20 21 ... 3f`), `slot_id` and `wrap_nonce` (`a0 ... ab`).
- Per case (`hinted`, `no_hint`): `p`, `evk` (the epoch verify key of epoch 1, derived from `vdk`), `public_slot_data`,
  `slot_context`, `s` (the Argon2id output, 32 bytes), `kek` and `wrapped_vdk` (48 bytes). Without a hint, `public_slot_data`
  ends with `00000000`, the length prefix of the empty string.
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
  epoch 6, which is derived from a second data key listed in the file. The signature is deterministic.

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

One record for each card handling case: an unknown card, an unknown field, a kind mismatch, a duplicated non-repeatable field,
a restriction violation (the `cvv` `12345` loads unchanged and stays on the card) and a card change (a `kl.login` record saved
again as `kl.server`). The JSON gives each field's expected placement (`Card`, `OtherUnknownField`, `OtherKindMismatch`,
`OtherRegistryField` or `UnknownCard`) and whether it is masked, editable and searchable, as the built-in card catalog
classifies it. The passphrase is `correct horse battery staple` (Argon2id m = 65,536 KiB, t = 3, p = 1).

### T7: `t7-negative.json`, `t7-base-*.klv`, `t7-negative/`

Files that a reader must refuse, and files that open but must be handled safely. All use the passphrase
`t7 base passphrase` and the **reader-minimum** Argon2id parameters (m = 19,456 KiB, t = 2, p = 1). Writers must not produce
such parameters; readers accept them, and the vectors use them to stay fast.

Three base files are published, and every negative file differs from its base by one mutation:

| Base | Content |
|---|---|
| `A` (`t7-base-a.klv`) | A passphrase vault with the hint `blue door` and one record. |
| `B` (`t7-base-b.klv`) | A two-epoch vault. The epoch-2 core and link have `ReId` set and an `IdKeyCommit`, and the re-ID key history object is present. |
| `C` (`t7-base-c.klv`) | Like `A` without a hint, plus a type-2 slot whose `CertSha256` matches the certificate in its epoch-recipients entry. |

`t7-negative.json` indexes the cases as `{file, base, description, stage, expected, observed}`:

- `stage` `read`: reading the header and key block fails with the category in `expected`.
- `stage` `unlock`: reading succeeds and unlocking with the base's passphrase fails with that category.
- `stage` `open`: the file opens (`expected` is `Opens`) and `observed` tells how it must be handled: the displayed hint
  with bidi and control characters removed, URLs with the schemes `file:` and `ms-msdt:` classified as confirm-first, and the
  attachment names `..\x` and `CON` sanitized to `x` and `_CON`.

"Flip" means: flip bit 0 of the first value byte of the named field, unless another bit is named. Bit `n` of a multi-byte field
is bit `n mod 8` of byte `n / 8` in little-endian order. A manifest "sealed again" means that the plaintext of the manifest was
changed and then sealed again with the correct keys, so only the changed field is wrong.

## Regenerating and checking

The files are produced by the console project `tests/KeyLord.Format.VectorGenerator`, from the repository root:

```bash
dotnet run --project tests/KeyLord.Format.VectorGenerator -- write testvectors
dotnet run --project tests/KeyLord.Format.VectorGenerator -- check testvectors
```

`check` lists the files that differ, are missing or are not generated and exits with 1; it exits with 0 when the folder is
byte-identical to a fresh run. The tests in `tests/KeyLord.Format.Tests/Vectors` only read the committed files, and they
recompute the values from the inputs in the JSON with platform primitives, so an independent implementation can do the same.
