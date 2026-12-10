# KeyLord vault file format, version 4

Status: frozen for format 4.0 (text revision 0.7.4). Changes after freeze are listed in the "Changes after freeze" section at the end of this document.

From now on, this text changes only for problems found by the reference implementation or the §16 test vectors. Each such change is recorded in a dated "Changes after freeze" entry.

Companion: [card catalog spec](keylord-card-catalog.md).

**This document is normative.** Where design notes or other documents disagree with it, this document wins.

The only legacy format to be converted is `.ek6`/`.ek3` (Windows), which a separate converter does (§13). The Android format was never released and is out of scope.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Goals and non-goals

Goals:
- **G1.** The file stores no secret that protects it: no passphrases, no private keys, no sync secret.
- **G2.** Saving needs no credentials. Changing protection revokes removed credentials for all later versions, for both reading and writing.
- **G3.** Passphrases are stretched with Argon2id.
- **G4.** All vault content (manifest and objects) is authenticated before it is parsed. The header and key block are parsed before authentication; their parsers are strictly bounded and must be fuzzed. The key block's lineage is verified *before* any private-key operation (§9.1).
- **G5.** A key block that was not produced by a holder of the pinned vault key is detected.
- **G6.** Records can be synchronized one at a time.
- **G7.** Parsing is strict, size-bounded and versioned. One bad object does not make the whole vault unreadable.
- **G8.** Everything can be implemented with the .NET 10 base library plus `BouncyCastle.Cryptography` ≥ 2.7.0 (Appendix A), on Windows, macOS and Linux.

Non-goals:
- Interoperability with other OpenPGP tools at the file level.
- A sync protocol or server. This spec defines the units, the merge rules and the trust rules such a protocol must follow (§10).
- Hiding object counts, size buckets, change patterns or recipient identifiers (§11.3).
- Authenticating *which* recipient wrote a given piece of content. Every VDK holder can write anything (§15, R1).

## 2. Terminology

| Term | Meaning |
|---|---|
| **Vault** | One KeyLord vault, identified by `vault_id`. Copies of the file share the identity; a "new vault" never does (§9.7). |
| **VDK** | Vault Data Key: 32 random bytes. It exists in plaintext only in memory. |
| **Epoch** | u32, 1…2³²−1. It goes up by exactly 1 each time the key block changes. Each epoch has its own VDK. |
| **Epoch key** | A composite signing key pair, ML-DSA-65 plus ECDSA P-384, derived from the VDK (§5). Its public half is `EpochVerifyKey`. |
| **Core** | The part of the key block that defines an epoch: epoch, created time, `EpochVerifyKey` and slots (§6.1). |
| **Core digest** | SHA-256 over the core (§6.1). |
| **Lineage** | The chain of links from epoch 1 to the current epoch. Each link is signed with the previous epoch's key (§6.5). |
| **KeyBlockId** | 16 bytes that identify an epoch's core: SHA-256(`"KLKBID4"` ‖ `CoreDigest`)[0..16]. |
| **Vault fingerprint** | A short value that users can compare between devices (§6.6). |
| **Slot secret (S)** | 32 bytes that a slot mechanism yields. |
| **Object** | One sealed unit (§7, §8). |
| **Change ID** | 16 random bytes, new whenever an object's content changes. |
| **Device** | One installation of the app, with a random `device_id`. |
| **Trust store** | Per-device, integrity-protected local state for each vault (§9.3). |

Conventions:
- Integers are little-endian, except where a cited standard fixes another order (for example `OS2IP` in §5, which is big-endian).
- Hashes are SHA-256 unless stated otherwise.
- `‖` means concatenation.
- `u8(x)`, `u32(x)` and `u64(x)` are fixed-width little-endian encodings, and `lp(x)` = `u32(len(x)) ‖ x`.
- String constants are ASCII.
- **UUIDs** are 16 bytes in RFC 9562 (big-endian) byte order. In .NET, use `new Guid(bytes, bigEndian: true)` and `TryWriteBytes(span, bigEndian: true, out _)`. Every "sorted by ID" rule means sorted by raw bytes, compared lexicographically, not by `Guid.CompareTo`.

## 3. File layout

```
Header (32 B) ‖ Key block (TLV, keyblock_length B) ‖ Manifest object ‖ Object 1 ‖ … ‖ Object N
```

File extension: `.klv`.

### 3.1 Header

| Offset | Size | Field | Value / rule |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `KLRD` |
| 4 | 1 | `format_major` | `4`; reject others |
| 5 | 1 | `format_minor` | `0`; any value accepted (§12) |
| 6 | 2 | `header_length` | `32`; reject others |
| 8 | 2 | `flags` | Bits 0–7 informational (unknown ones ignored); bits 8–15 critical (an unknown set bit means reject). Bit 0 = the key block has an attribution signature (§6.7); if bit 0 disagrees with whether `Attribution` is present, the file is `Corrupt`. Others 0. |
| 10 | 2 | `reserved` | `0`; reject others |
| 12 | 16 | `vault_id` | Random UUID v4 (§11.4 RNG rules) |
| 28 | 4 | `keyblock_length` | 1 … 8,388,608 |

The header is bound to the content through the manifest's `KeyBlockDigest` (§8.6). `vault_id` and `format_major` are also covered by the core digest.

## 4. TLV element encoding

Used for the key block, the manifest and every object's plaintext.

```
element = tag:u16 | type:u8 | length:u32 | value[length]
```

| Type | Name | Value rule |
|---|---|---|
| `0x01` | Container | A sequence of elements. Its length equals their encoded size exactly. |
| `0x02` | Bytes | Opaque bytes |
| `0x03` | String | Strict UTF-8 (decode with `throwOnInvalidBytes: true`): no BOM, no overlongs, no surrogates |
| `0x04` | Int64 | `length = 8` |
| `0x05` | Bool | `length = 1`, value `0x00` or `0x01` |
| `0x06` | Uuid | `length = 16`, RFC 9562 byte order |
| `0x07` | Timestamp | `length = 8`, Int64 milliseconds since the Unix epoch, UTC |
| `0x08` | ObjectRef | `length = 16`: a reference to an `object_id`. **Every** value of this type, in any element, known or unknown, ignorable or not, is rewritten by re-ID (§9.4a). Every reference to an object that any 4.x version defines MUST use this type. An `ObjectRef` never points at a derived-ID object (Kinds 5, 6, 8 and 9), and object IDs are never embedded inside `Bytes`. |
| `0x09` | ChangeRef | `length = 16`: a reference to a `change_id`. Every value of this type is rewritten by re-ID through `MapChange`. Every reference to a change in any 4.x version MUST use this type. |

Rules:
- **Fixed types.** Each tag has a fixed type in its container; a mismatch is an error.
- **Ignorable and critical tags.** Bit 15 (`0x8000`) marks a tag as ignorable; unknown ignorable tags are skipped, and unknown critical tags are an error. **Within format major 4, every element added to an object body or to `ObjectInfo` MUST be ignorable**. New critical elements are allowed only in the key block and the manifest, and a reader meets them only after a minor-version bump that its writer requires.
- **Repeats.** A tag appears at most once per container unless it is defined as repeatable.
- **Canonical encoding.** Writers MUST encode every container as follows:
  1. **All** elements, known or unknown, in ascending tag order, with `Padding` last, so the order does not depend on which tags a writer knows;
  2. repeated elements with the same tag in their semantic order (as defined for that tag), or in their original order if the tag is unknown;
  3. elements whose value equals their default (such as `ReId` = false) are **omitted**, and so are empty repeatable containers. A writer omits an empty element only when it carries no unknown elements; otherwise the element is kept, so that data from a newer writer is not lost.

  Readers accept any order, but writers always produce this one, so the same logical object always encodes to the same bytes in every app version. Deterministic copies, unions and merges depend on it (§10.3). Where this spec lists the elements of a container "in this order" (the key block root, the object root), it describes the order writers produce. Readers accept those containers in any order too.

  **Semantic order of repeated elements:**

  | Repeated element | Order |
  |---|---|
  | `Slot` in `Core` | by raw `SlotId` bytes |
  | `Link` in `Lineage` | ascending `Epoch` |
  | `Ancestor` | newest first |
  | `Chunk` in `Chunks` | by index |
  | `Field` | display order |
  | `Part` in a `Group` | by raw `PartId` bytes |
  | `HistoryItem` | oldest first, in the order appended; never re-sorted by `ChangedAt` |
  | `KeyChange` | the order appended, oldest first; never re-sorted by `ChangedAt` |
  | Deleted-set `Entry` | by raw `ObjectId` bytes; shards are rebuilt after re-ID (§9.4a) |
  | `Merged/Entry` in a device state | by raw `DeviceId` bytes |
  | `Introduced/Pair` | the writer's order; it is written by one device and never merged |
  | `Recipient` in Kind 8 | by raw `SlotId` bytes |
  | Kind 9 `Entry` | ascending `Epoch` |
  | Manifest `ObjectRef` entries | by raw `ObjectId` bytes |

  **Violations.** For the repeated elements above that are sorted by a key (Slot, Link, deleted-set Entry, Merged Entry, Recipient, Kind 9 Entry, manifest entries), a reader treats an out-of-order sequence or a duplicate key as a structural error:
  - in the key block or the manifest, `Corrupt` (an out-of-order `Lineage` is an invalid lineage, so `Tampered`);
  - in a Kind 9 object, `Tampered`, as for any other Kind 9 mismatch (§8.6);
  - in any other object, quarantine (§11.2).

  A deleted-set entry stored in the wrong shard (its `ObjectId`'s first byte is not the shard number) is treated the same way.
- **Bounds.** Before reading a value, the reader checks its length against the bytes left in the enclosing container and against the per-tag limit (§11.1). Reads are exact, and trailing bytes are an error. Containers nest at most 8 levels deep.
- **Preserved unknown elements.** A writer keeps ignorable elements it does not understand and re-emits them unchanged in the same container. In the key block, **every** ignorable element **anywhere** in it, known or not, counts toward a limit of **64 KiB in total**, measured as complete encodings with their TLV headers: at the root, in `Core` and in each `Slot`, in the `Lineage` container itself and in each link, and in `Attribution`. An ignorable element nested inside another counts once, as part of the outermost one. 4.0 defines no ignorable elements in the key block. Elements with the ignorable bit inside the type-specific part of a slot count like any other, whether or not the reader knows the slot type: a reader that doesn't know the type still parses that part as TLV (§6.1), so every version computes the same total. The rest of such a slot's payload doesn't count; only the key-block limit (8 MiB) bounds it. A key block over the limit is `UnsupportedVersion` when the header's `format_minor` is higher than the reader knows, otherwise `Corrupt`. **Exception:** the manifest and the writer's own device state (Kind 6) are regenerated from scratch on every save, so unknown elements inside them are not preserved. Any future element added to those two MUST therefore be something a writer can recompute (§12). Preservation is subject to all three of these:
  - **(a)** Ignorable elements MUST NOT carry secrets or security-relevant state. Anything a future version wants to make secret or security-relevant must use a construct that 4.0 already understands, such as `CustomField` (§8.1).
  - **(b)** A reader that finds more than 64 KiB of unknown bytes in an object keeps them, but **refuses to edit that object**. It tells the user to use a newer app, so a newer app's data is never destroyed. The limit stops a member from hiding bulk data in objects that older apps would carry forward unseen. The limit applies to deleted-set shards too, but a writer never refuses to extend a shard: a shard over the limit is repaired as described in §9.2a, which drops the unknown data with an alert.
  - **(c)** The app provides a "hidden data" view that lists unknown elements per object and lets the user purge them.
- **Padding.** Every sealed plaintext ends with `0xFFFF Padding`: type Bytes, ignorable, all zeros, which readers check. Its size is exempt from the per-tag Bytes limit. The writer picks it so that the total plaintext length `L` lands on a bucket:
  - if unpadded + 7 ≤ 4,096: the next multiple of 256;
  - otherwise: the next power of two, up to the object limit.

  Precisely: the buckets are 256, 512, …, 4,096, then 8,192, 16,384 and every larger power of two. `L` is the **smallest bucket ≥ unpadded + 7**; a size that already sits on a bucket edge uses that bucket. The `Padding` value is `L` − unpadded − 7 zero bytes, possibly none. The manifest is padded by the same rule, up to its 64 MiB plaintext limit.

## 5. Key derivation

```
OK(epoch, object_id, change_id) = HKDF-SHA256(IKM = VDK, salt = vault_id,
                                    info = "KeyLord v4 object" ‖ u32(epoch) ‖ object_id ‖ change_id, L = 32)
EpochSeed(epoch)                = HKDF-SHA256(IKM = VDK, salt = vault_id,
                                    info = "KeyLord v4 epoch key" ‖ u32(epoch), L = 32)
EpochEcSeed(epoch)              = HKDF-SHA256(IKM = VDK, salt = vault_id,
                                    info = "KeyLord v4 epoch ecdsa" ‖ u32(epoch), L = 64)
EpochKey(epoch)                 = the composite pair (ML-DSA-65 key, ECDSA P-384 key):
                                    ML-DSA-65 key = FIPS 204 KeyGen from the 32-byte seed EpochSeed(epoch)
                                    P-384 key     = private scalar d = (OS2IP(EpochEcSeed(epoch)) mod (n − 1)) + 1
ConflictKey(epoch)              = HKDF-SHA256(IKM = VDK, salt = vault_id, info = "KeyLord v4 conflict" ‖ u32(epoch), L = 32)
IdKey(epoch)                    = HKDF-SHA256(IKM = VDK, salt = vault_id, info = "KeyLord v4 ids" ‖ u32(epoch), L = 32)
DerivedId(epoch, label)         = UUIDv4bits( HMAC-SHA256(IdKey(epoch), label)[0..16] )
KEK(slot)                       = HKDF-SHA256(IKM = S, salt = vault_id,
                                    info = "KeyLord v4 slot" ‖ SlotContext(slot), L = 32)
```

`UUIDv4bits` sets the RFC 9562 version-4 and variant bits. Derived IDs are keyed, so anyone without the VDK cannot compute or recognise them. They change at every epoch (§9.4).

**Every epoch MUST have a freshly generated VDK**. A writer MUST NOT reuse a VDK from any earlier epoch.

Including `change_id` gives every content version its own key. That is defence in depth against a repeated nonce, for example after a VM snapshot restore.

**Composite epoch signatures.**
- `EpochVerifyKey` (2,049 bytes) = the ML-DSA-65 public key (1,952 bytes) ‖ the P-384 public point, SEC1 uncompressed (97 bytes).
- An epoch signature (3,405 bytes) = an ML-DSA-65 signature (3,309 bytes) ‖ an ECDSA-P384-SHA384 signature in IEEE P1363 form (96 bytes). Both are over the same message.
  - **ML-DSA:** pure ML-DSA-65, hedged signing, with the context string `"KeyLord v4 epoch link"` (ASCII). The signer is given the app's random source, `new SecureRandom(new CryptoApiRandomGenerator())` (§11.4), never BouncyCastle's default.
  - **ECDSA:** deterministic nonces per RFC 6979 with SHA-384 (BouncyCastle `HMacDsaKCalculator`). Every member's device holds the same P-384 scalar, so a nonce repeated after an RNG fault, such as a VM snapshot restore, would reveal it; deterministic nonces rule that out.
  - `OS2IP` in the P-384 derivation is big-endian, as in RFC 8017. This is an explicit exception to the little-endian rule in §2.
- A composite signature verifies **only if both parts verify**. ML-DSA protects against quantum and new classical attacks on elliptic curves; P-384 protects against an unexpected weakness in ML-DSA.
- Readers validate the P-384 point (on the curve, not at infinity) before verifying.
- ML-KEM encapsulation (§6.2, WrapAlg 3) is also given the app's random source.

ML-DSA-65 and ECDSA come from BouncyCastle (`MLDsaPrivateKeyParameters.FromSeed`, `MLDsaSigner`, `ECDsaSigner`); see Appendix A.

## 6. Key block

### 6.1 Structure

The key block is a TLV root sequence, in this order:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Container | `Core` | required, first |
| `0x0002` | Container | `Lineage` | required (§6.5) |
| `0x0003` | Container | `Attribution` | optional, last (§6.7) |

`Core`:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Int64 | `Epoch` | 1…2³²−1 |
| `0x0002` | Timestamp | `Created` | required |
| `0x0003` | Bytes | `EpochVerifyKey` | 2,049 bytes, the composite public key of `EpochKey(Epoch)` (§5) |
| `0x0004` | Container | `Slot` | repeatable, 1…32 |
| `0x0005` | Bool | `ReId` | optional, default false. True when this epoch re-IDs the vault (§9.4a). It is covered by the core digest, so every device knows before unlock that records were renamed. |
| `0x0006` | Bytes | `IdKeyCommit` | 32 bytes, present if and only if `ReId` = true: SHA-256(`"KLIDC4"` ‖ `IdKey(Epoch)`) |

**Core digest:**

```
CoreDigest = SHA-256( "KLCORE4" ‖ u8(format_major) ‖ vault_id ‖ <the complete encoded Core element, including its 7-byte TLV header> )
```

The core digest does not cover `keyblock_length`, `Lineage` or `Attribution`, which avoids a circular dependency.

Common `Slot` elements:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Uuid | `SlotId` | random v4, unique in the core |
| `0x0002` | Int64 | `SlotType` | `1` passphrase, `2` X.509, `3` device key, `4` OpenPGP key. `5` is reserved for a future post-quantum slot type, for example post-quantum certificates (§15, R13). |
| `0x0003` | Bytes | `WrapNonce` | 12 bytes |
| `0x0004` | Bytes | `WrappedVdk` | 48 bytes = AES-256-GCM(KEK, WrapNonce, VDK, AAD = SlotContext), 16-byte tag |

**Slots a reader can't use.** The common elements above are checked for every slot. In a slot whose `SlotType` the reader doesn't know (5 and above for 4.0), the type-specific elements are kept opaquely: their TLV encoding and types are checked as in §4, but the critical-tag rule doesn't apply inside them. Such a slot is unusable, and the file stays readable. In a slot of a known type (1–4), the type-specific elements are checked against §6.2; an unknown critical tag, a missing element or a wrong length makes **that slot** unusable, not the file. §9.4 step 1 still applies: ChangeProtection is refused while unusable slots of unknown types exist.

### 6.2 Slot types

| SlotType | Type-specific elements | Slot secret S |
|---|---|---|
| **1 Passphrase** | `0x0010 KdfId` Int64 = 2 (Argon2id v1.3; 1 is reserved for PBKDF2-HMAC-SHA256, not implemented); `0x0011 KdfSalt` Bytes 16–32; `0x0012 MemoryKiB` Int64; `0x0013 Iterations` Int64; `0x0014 Parallelism` Int64; `0x0015 Hint` String, optional (§6.3) | `S = Argon2id(P, KdfSalt, t, m, p, taglen = 32)`, where `P` = strict UTF-8 of the NFC-normalized passphrase (§11.4). No secret and no associated data. |
| **2 X.509** | `0x0020 CertSha256` Bytes 32 (SHA-256 of the certificate DER); `0x0021 WrapAlg` Int64 (1 or 2); plus `0x0022 EncryptedSecret` (only when WrapAlg = 1) *or* `0x0023 EphemeralPublicKey` (only when WrapAlg = 2) | as below |
| **3 Device key** | `0x0030 SpkiSha256` Bytes 32 (SHA-256 of the DER `SubjectPublicKeyInfo` of the device's classical key); `0x0021 WrapAlg` (1, 2 or 3); `0x0022` *or* `0x0023`, as for type 2; and, for WrapAlg 3, also `0x0031 MlKemKeySha256` Bytes 32 (SHA-256 of the device's ML-KEM-768 encapsulation key) and `0x0024 MlKemCiphertext` Bytes 1,088 | as below |
| **4 OpenPGP key** | `0x0040 PgpFingerprint` Bytes 20 (v4 primary-key fingerprint); `0x0041 PgpMessage` Bytes | the 32-byte Literal Data content (§6.4) |

**Writer rules for passphrase slots.**
- Writers stay within the reader bounds (§9.1 step 4: m ≤ 2,097,152 KiB, t ≤ 10, p ≤ 4) and at or above the O9 minimums (§14).
- Writers use 32-byte `KdfSalt` values; readers accept 16–32 bytes.
- **Writers reject an empty passphrase** (zero characters). This is the format library's only rule on passphrase content beyond §11.4; a passphrase made only of whitespace is accepted. Strength guidance belongs to the app's UI.

**WrapAlg** (types 2 and 3). Elements that don't belong to the slot's WrapAlg MUST be absent: WrapAlg 1 uses only `EncryptedSecret`; WrapAlg 2 uses only `EphemeralPublicKey`; WrapAlg 3 uses `EphemeralPublicKey`, `MlKemKeySha256` and `MlKemCiphertext`.

| Value | Algorithm | Rules |
|---|---|---|
| 1 | RSA-OAEP-SHA256, MGF1-SHA256, empty label | The writer picks a random 32-byte S. `EncryptedSecret` MUST be exactly the modulus length. The decrypted S MUST be exactly 32 bytes. New recipients MUST have a modulus ≥ 3,072 bits; readers accept ≥ 2,048 bits. |
| 2 | ECDH-ES on **P-384 or P-521** | `S = SHA-256("KeyLord v4 ecdh" ‖ lp(Z) ‖ lp(EphemeralPublicKey) ‖ lp(RecipientSpki))`. See the rules below. P-256 is **not** allowed for WrapAlg 2 (§15, R21). |
| 3 | **Hybrid: ML-KEM-768 + ECDH-ES** on P-256 or P-384. Device keys only (type 3). | The writer runs ECDH-ES as for WrapAlg 2, giving `Z`, and ML-KEM-768 encapsulation (FIPS 203) to the device's encapsulation key, giving the 32-byte shared secret `K` and `MlKemCiphertext`. `S = SHA-256("KeyLord v4 hybrid" ‖ lp(K) ‖ lp(Z) ‖ lp(MlKemCiphertext) ‖ lp(EphemeralPublicKey) ‖ lp(MlKemPublicKey) ‖ lp(RecipientSpki))`. The slot stays secure as long as **either** ML-KEM-768 or the elliptic curve holds, so P-256 is allowed here, which keeps hardware keys that only support P-256 (Secure Enclave, many TPMs) usable. Before encapsulating, the writer checks the encapsulation key as FIPS 203 requires. |

ECDH rules (WrapAlg 2, and the ECDH part of WrapAlg 3):
- `Z` = the raw shared secret, which is the x-coordinate in field-size bytes. In .NET, `DeriveKeyFromHash` with prepend `"KeyLord v4 ecdh" ‖ u32(len Z)` computes the WrapAlg 2 form and works with non-exportable keys (Appendix A). For WrapAlg 3, the prepend is `"KeyLord v4 hybrid" ‖ lp(K) ‖ u32(len Z)` and the append is the remaining length-prefixed inputs. Whether the TPM (Platform Crypto Provider) and Secure Enclave paths accept a secret prepend must be tested on each platform before relying on it.
- `RecipientSpki` = **the exact DER bytes of the `subjectPublicKeyInfo` element as they appear in the certificate** (type 2), or the stored SPKI (type 3). Never a re-encoding.
- **Point validation.** Before handing `EphemeralPublicKey` to any backend (BCL, CNG, Keychain, PKCS#11), KeyLord code MUST check all of these, and treat a failure as an unusable slot:
  - the algorithm is `id-ecPublicKey`;
  - the parameters are a **named curve** (no explicit parameters) equal to the recipient's curve;
  - the point is uncompressed, with coordinates within the field;
  - the point is on the curve and not at infinity;
  - the DER is canonical.

### 6.2a SlotContext

```
SlotContext = SHA-256( "KLS4" ‖ u8(format_major) ‖ vault_id ‖ u32(Epoch) ‖ EpochVerifyKey
                       ‖ SlotId ‖ u64(SlotType) ‖ PublicSlotData )
```

`Epoch` and `EpochVerifyKey` are the values in the core that contains the slot. `PublicSlotData` depends on the slot type:

| SlotType | PublicSlotData |
|---|---|
| 1 | `u64(KdfId) ‖ lp(KdfSalt) ‖ u64(m) ‖ u64(t) ‖ u64(p) ‖ lp(UTF-8(Hint))`. Without a hint, `lp` of the empty string = `u32(0)`. |
| 2 | `lp(CertSha256) ‖ u64(WrapAlg) ‖ lp(EncryptedSecret or EphemeralPublicKey)` |
| 3 | `lp(SpkiSha256) ‖ u64(WrapAlg) ‖ lp(EncryptedSecret or EphemeralPublicKey)`; for WrapAlg 3, followed by `‖ lp(MlKemKeySha256) ‖ lp(MlKemCiphertext)` |
| 4 | `lp(PgpFingerprint) ‖ lp(PgpMessage)` |

`SlotContext` is used three times: in the KEK derivation (§5), as the AAD of `WrappedVdk` (§6.1), and as a hash pinned in the trust store (§9.3).

**Why `EpochVerifyKey` is included.** A slot unwraps only inside the exact core it was built for. Copying an epoch-N slot into a forked core N+1′ changes `Epoch` and `EpochVerifyKey`, so the KEK is different and the slot fails to unwrap, even if the forger reused VDK_N.

### 6.3 Passphrase hints

The user decided to keep optional hints in the file (O4). Because the hint lives in the core, it is covered by the core digest. For a vault the device has pinned (§9.3), the lineage therefore authenticates the hint before unlock. For an unknown vault the hint is unauthenticated.

Rules:
- **Length:** ≤ 128 Unicode scalar values, on a single line. Writers treat U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR as line breaks, so a hint containing them is rejected as multi-line. Readers are unchanged.
- **What the writer rejects:**
  - control (Cc), format (Cf) and bidi characters;
  - any hint that, after NFKC and invariant case-folding of both strings, shares a substring of 4 or more characters with the passphrase, or is within an edit distance of 2 of it, or of it reversed.

  In .NET terms:
  - "NFKC and invariant case-folding" is `s.Normalize(NormalizationForm.FormKC).ToLowerInvariant()`;
  - "characters", lengths and edit distances count **Unicode scalar values** (`Rune`s);
  - "edit distance" is the Levenshtein distance;
  - "bidi characters" are U+061C, U+200E, U+200F, U+202A–U+202E and U+2066–U+2069.
- **What the writer warns before saving:** the hint is readable by anyone with the file, including every co-recipient and the storage provider.
- **How readers show it:**
  - always as plain text, after stripping Cc, Cf and bidi characters;
  - with a "not verified" marker when the vault is not pinned on this device;
  - never as instructions or UI chrome.
- **Changing it.** Adding, changing or removing a hint is a ChangeProtection (§9.4), because old copies keep the old hint.

### 6.4 OpenPGP slot message

`PgpMessage` MUST have exactly this grammar, and anything else makes the slot unusable:
- one or more PKESK v3 packets (tag 1), each to an encryption-capable subkey (or the primary key) of the key `PgpFingerprint`;
- then one SEIPD v1 packet (tag 18) holding exactly one Literal Data packet (tag 11): format `b`, empty filename, date 0, exactly 32 bytes of content;
- then the MDC.

Readers MUST:
- reject compressed (tag 8), SED (tag 9), SKESK, marker and any other packets **before** opening any data stream;
- after PKESK decryption, require the session-key algorithm to be 9 (AES-256), checked with `GetSymmetricAlgorithm` **before** calling `GetDataStream` (Appendix A);
- require `IsIntegrityProtected()`, read the stream to the end, then require `Verify()`;
- map every failure in this section to "slot unusable", which surfaces as `WrongCredentials` (§11.2).

**Verified signature.** In this spec, an OpenPGP signature is **verified** only if all of these hold:
- it is a valid signature by the primary key, or, for the embedded primary-key binding signature (type 0x19) that a signing subkey makes over its own binding, a valid signature by that subkey. Minimization keeps that embedded signature with the binding it belongs to;
- its hash is SHA-256, SHA-384 or SHA-512;
- its public-key algorithm is RSA with a modulus ≥ 3,072 bits, or ECDSA on P-384 or P-521. EdDSA (Ed25519, Ed448) and ECDSA on P-256 are not accepted, so a key whose primary key uses them can't be a recipient (§15, R21);
- it is version 4. v3 signatures carry no subpackets and are not verified, so a recipient whose only self-signatures or bindings are v3 becomes ineligible and is listed for refresh;
- its creation time is read from the **hashed** subpacket area. The unhashed area is never used for anything in this spec;
- its creation time is no more than **24 hours in the future**. A signature dated later is treated as unverified until that time arrives.

This one definition applies to eligibility, minimization, Kind 8 unions, monotonicity checks and `pgp_material`.

**Subkey eligibility.** A subkey (or the primary key) is eligible to receive a PKESK only if all of these hold:
1. **Binding.** For a subkey, its **newest** verified subkey-binding signature (type 0x18) from the primary key, by creation time and then by bytes, verified with `PgpSignature.VerifyCertification(masterKey, subkey)`. Older bindings are ignored, even if they verify. For the primary key, its newest verified direct-key or primary user-ID self-signature.
   "Verified" is as defined above; in particular, SHA-1, MD5 and RIPEMD-160 signatures are ignored.
2. **Key flags.** The key flags in **that verified signature** include encrypt-communications or encrypt-storage.
3. **Expiry.** The **key's** creation time + the key-expiration time in that signature is later than now, or the signature has no key-expiration time (RFC 4880 §5.2.3.6). It is never counted from the signature's creation time.
4. **Revocation.** There is no key-revocation (0x20) or subkey-revocation (0x28) signature from the primary key that **verifies**.
5. **Algorithm and size.** As listed below.

`GetValidSeconds` (both overloads) and `HasRevocation()` MUST NOT be used as eligibility tests. In 2.7.0 the first returns 0 both for "never expires" and for "no binding verifies", and the second does not verify anything (Appendix A).

The same eligibility rules apply when readers verify the epoch recipients (§8.6).

Writers MUST:
- encrypt only to eligible keys, with one PKESK per eligible encryption key;
- use RSA ≥ 3,072 bits, or ECDH on P-384 or P-521. ECDH on P-256, Curve25519 (cv25519) or Brainpool curves is **not** allowed (§15, R21). Readers treat a slot that uses one of them as unusable;
- not use ElGamal.

Readers accept existing ElGamal and RSA-2048 slots. OpenPGP slots are legacy-grade (PKCS#1 v1.5); prefer X.509 or device slots (§15, R12).

### 6.5 Lineage (key-block chain)

`Lineage` holds `0x0001 Link` (Container), repeatable, one per epoch, in ascending order, from epoch 1 to `Core.Epoch` inclusive with no gaps. At most 1,024 links.

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Int64 | `Epoch` | |
| `0x0002` | Bytes | `CoreDigest` | 32 bytes, the core digest of that epoch's core |
| `0x0003` | Bytes | `EpochVerifyKey` | 2,049 bytes, composite (§5) |
| `0x0004` | Bytes | `PrevCoreDigest` | 32 bytes; all zero for epoch 1 |
| `0x0005` | Bytes | `LinkSignature` | 3,405 bytes, composite (§5) |
| `0x0006` | Bool | `ReId` | equals that epoch's core `ReId` (default false). Signed, so every device knows from the lineage alone which epochs re-IDed the vault. |
| `0x0007` | Bytes | `IdKeyCommit` | equals that epoch's core `IdKeyCommit`; present if and only if `ReId` = true |

```
LinkMessage(link) = "KLLINK4" ‖ u8(format_major) ‖ vault_id ‖ u32(Epoch) ‖ CoreDigest ‖ EpochVerifyKey ‖ PrevCoreDigest ‖ u8(ReId) ‖ (IdKeyCommit if ReId)
```

`LinkSignature` is a composite signature (§5) made with `EpochKey(Epoch − 1)`, the **previous** epoch's key. For epoch 1, it is made with `EpochKey(1)` itself (self-signed genesis).

**Link equality** compares the fields `Epoch`, `CoreDigest`, `EpochVerifyKey`, `PrevCoreDigest`, `ReId` and `IdKeyCommit`, the same fields `LineageDigest` covers (§9.3). The signature bytes are not compared, because a signer can produce several valid signatures for the same link.

A lineage is **valid** if all of these hold:
1. The epochs run 1…N consecutively, and N = `Core.Epoch`.
2. Every link's `PrevCoreDigest` equals the previous link's `CoreDigest`, and epoch 1's is all zero.
3. Every `LinkSignature` verifies under the previous link's `EpochVerifyKey`, or under its own for epoch 1. Both parts of the composite signature must verify.
4. The last link's `CoreDigest` and `EpochVerifyKey` equal the computed core digest and `Core.EpochVerifyKey`.
5. The last link's `ReId` and `IdKeyCommit` equal the core's. **Every re-ID decision is made from the signed links**. After unlock, a device that holds the VDK of a re-ID epoch MUST check that `IdKeyCommit` = SHA-256(`"KLIDC4"` ‖ `IdKey(Epoch)`), deriving `IdKey` from that VDK; a mismatch is `Tampered`.

Checking validity needs no secret, so it is done **before** any private-key operation (§9.1).

After unwrapping the VDK, the reader MUST derive `EpochKey(Core.Epoch)` and check that its public key equals `Core.EpochVerifyKey`. Otherwise the result is `Tampered`. This ties the slots to the chain.

**Why it works.** Only someone who holds the VDK of epoch N can sign the link for epoch N+1. An outsider who has only public keys cannot extend a pinned chain. A removed member who still has an old VDK can only fork from an epoch before their removal, and every pinned device recognises that as a fork.

**Cost.** About 5.6 KB per epoch; 1,024 epochs take about 5.7 MB, within the 8 MiB key-block limit.

**At the cap.** A vault whose epoch has reached 1,024 cannot take another ChangeProtection; it must be re-founded (§9.8). Writers warn when the epoch they are about to write is 950 or higher, and apps show the current vault's epoch as near the cap from 950. An Extended change that skips several epochs is a blocking trust event (§9.3), so a member cannot quietly use up the remaining epochs to become unremovable.

### 6.6 Vault fingerprint

```
FP = Argon2id( P = "KLFP4" ‖ vault_id ‖ EpochVerifyKey of epoch 1,
               salt = "KeyLord-v4-fp-01" (16 ASCII bytes), m = 65,536 KiB, t = 3, p = 1, taglen = 30 )
```

**Display.** Six 5-byte groups. Each group is read as a big-endian integer mod 100,000 and shown as 5 digits, giving 30 digits in total (the scheme Signal uses for safety numbers). It is also shown as a QR code of the 30 raw bytes.

**Comparison.**
- Users compare the **whole** number, or scan the QR code with another device.
- During device pairing, the new device asks the user to type 10 digits that the old device displays at random positions.

The stretching and the whole-number comparison together make grinding for a partial match impractical. The fingerprint is computed once and stored in the trust store, it never changes for the vault's lifetime, and pairing transfers it.

### 6.7 Attribution signature (optional, informational only)

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Uuid | `SignerSlotId` | a type 2 or type 4 slot in **this** core |
| `0x0002` | Int64 | `SigAlg` | `1` RSA-PSS-SHA256 (salt 32), for RSA keys of ≥ 3,072 bits only; `2` is retired (it was ECDSA-P256-SHA256) and an attribution using it is ignored; `3` ECDSA-P384-SHA384, for P-384 keys only; `4` OpenPGP v4 detached binary signature, type 0x00, hash SHA-256 or SHA-512, made by a signing-capable key or subkey with a verified binding and an accepted algorithm (§6.4) |
| `0x0003` | Bytes | `Value` | IEEE P1363 (r‖s) format for 2 and 3; the signature packet for 4 |

The signed message is `"KLATTR4" ‖ u8(format_major) ‖ vault_id ‖ CoreDigest`.

The verification key MUST be the key whose hash is the signer slot's `CertSha256` / `PgpFingerprint`, taken from the epoch's verified recipients object (§8.6). The signer's identity is SHA-256 of its SPKI, or the OpenPGP primary fingerprint.

**The attribution grants no trust.** Acceptance of key blocks depends only on the lineage (§9.3). The UI shows the attribution as "protection set by ‹identity›", never as proof of who wrote the content.

## 7. Sealed objects

### 7.1 Form (in the file and as a sync unit)

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | `object_id`. All-zero = manifest. Otherwise a random UUID v4, or a derived ID (§8.4, §8.5, §10.3). It MUST have the RFC 9562 version-4 and variant bits set. |
| 16 | 16 | `change_id` (random) |
| 32 | 16 | `keyblock_id` (KeyBlockId of the epoch it was sealed under) |
| 48 | 4 | `epoch` |
| 52 | 4 | `sealed_length` = 12 + ciphertext length + 16 |
| 56 | 12 | `nonce` (random) |
| 68 | n | `ciphertext` |
| 68+n | 16 | `tag` |

```
AAD       = "KLO4" ‖ u8(format_major) ‖ vault_id ‖ object_id ‖ change_id ‖ keyblock_id ‖ u32(epoch)
ct ‖ tag  = AES-256-GCM( OK(epoch, object_id, change_id), nonce, plaintext, AAD )   ; new AesGcm(key, 16)
```

Readers MUST:
- check `sealed_length` against the bytes remaining in the file or sync message, and against the §11.1 limits, **before** allocating;
- verify the tag before parsing.

**Invalid object IDs.** An object other than the manifest whose header `object_id` lacks the version-4 and variant bits is quarantined (§11.2). So is an object of Kind 5, 6, 8 or 9 whose `object_id` is not the derived ID its Kind requires for the current epoch. A file whose only Kind 8 object is quarantined for this reason has no valid Kind 8, so it is `Corrupt` (§8.7 rule 4a). A second Kind 8 object at any other ID is quarantined, and the file still opens.

- **Device states.** The derived ID of a device state is computed from the device ID in its own `ObjectInfo`: a Kind 6 object is valid only if its `object_id` = `DerivedId(epoch, "KLDEV4" ‖ ObjectInfo.DeviceId)`. Readers check this on open, so an object at another device's state ID that claims a different `DeviceId` is quarantined.
- **Other Kinds at a derived ID.** An object of any other Kind found at a derived ID is quarantined under the Kind rule (§7.2). If that ID is the writer's own device-state ID or a shard ID it needs, the writer repairs it as described in §9.2a.

In a file, every object's `keyblock_id` and `epoch` MUST equal the current key block's. Sync handles other values as described in §10.5.

### 7.2 Object plaintext (non-manifest)

A TLV root sequence, in this order: `0x0001 ObjectInfo` (Container), `0x0002 Body` (Container), `0xFFFF Padding`. The Body's elements depend on the Kind (§8).

`0x0001 ObjectInfo`:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Int64 | `Kind` | `1` folder, `2` record, `3` attachment, `4` tombstone, `5` deleted-set shard, `6` device state, `7` attachment chunk, `8` epoch recipients, `9` re-ID key history; `10` is reserved (it was the successor announcement, dropped for 4.0). **Fixed for each `object_id`** (see below). |
| `0x0002` | Int64 | `Lamport` | 1 … 2⁶²; see §10.2 |
| `0x0003` | Uuid | `DeviceId` | the writing device; unverified (§15, R1) |
| `0x0004` | Timestamp | `ChangedAt` | required in every `ObjectInfo`; informational |
| `0x0005` | Container | `Ancestors` | 0…32 repeated `0x0001 Ancestor` ChangeRef, newest first (semantic order) |
| `0x0006` | ObjectRef | `Parent` | optional. The generic owner link: a folder or record → its parent folder; an attachment → its record; a chunk → its attachment. Tombstones keep the last value. Cascades follow it even for unknown Kinds. |
| `0x8007` | String | `WriterVersion` | app and catalog version of the writer; ≤ 128 bytes; omitted in chunks, copies, unions, Kind 8 merges and rebuilt shards (§9.4a); present in shards repaired by §9.2a, which are ordinary writes |
| `0x8008` | ObjectRef | `ConflictOf` | on conflict copies only: the winner's ID (§10.3). It lives in `ObjectInfo` so that unknown Kinds can carry it too. |
| `0x8009` | ChangeRef | `RestoredFrom` | on re-created objects only (§8.3): the change ID of the last version of the object it re-creates. It is set only when a restore re-creates an object; other new objects never copy it. Informational; set when the object is re-created and carried unchanged by every later version, so the link never moves or expires; re-ID maps it like any `ChangeRef`. |

**Kind is fixed per object.**
- An `object_id` keeps the Kind of its first version. The one exception is a tombstone (Kind 4) that replaces a Kind 1, 2, 3 or unknown object. Chunks (Kind 7) are never tombstoned: they are immutable, and a removed chunk goes straight into the deleted set (§8.2, §8.3).
- A version with any other Kind change raises an integrity alert and is quarantined (§11.2).
- Derived IDs (Kinds 5, 6, 8 and 9) accept only their own Kind, and **can never be tombstoned or copied**.

## 8. Content model

### 8.1 Folder (Kind 1) and Record (Kind 2)

Common Body elements:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0003` | String | `Title` | required |
| `0x0004` | Timestamp | `Created` | required |
| `0x0005` | Timestamp | `Modified` | required |
| `0x0006` | String | `Label` | optional |

Folders have no other elements. The expanded or collapsed state is UI state kept in local settings, not in the vault.

Record Body:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0020` | String | `CardType` | required; the ID of a catalog card |
| `0x8021` | Int64 | `CatalogVersion` | informational |
| `0x0022` | Container | `Field` | repeatable (see below) |
| `0x0023` | Container | `CustomField` | repeatable, user-defined field (see below) |
| `0x0025` | String | `Notes` | optional, verbatim |
| `0x0026` | Container | `Expiry` | `0x0001 ExpiresAt` Timestamp (required), `0x0002 WarnDays` Int64 (0–3,650). Whether the user was already warned or notified is local state. |
| `0x0028` | Container | `History` | repeatable `0x0001 HistoryItem`, oldest first: `0x0001 ChangedAt` Timestamp (optional), plus 1–32 `0x0002 Field` holding the values **before** the change |
| `0x0029` | Container | `KeyChanges` | repeatable `0x0001 KeyChange`, in the order appended (oldest first), at most 64: `0x0001 ChangedAt` Timestamp (required, informational), `0x0002 FieldId` String (required, field-ID pattern), `0x0005 PartId` String (required, part-ID pattern), `0x0003 OldFingerprint` Bytes 32 (absent when the part was added), `0x0004 NewFingerprint` Bytes 32 (absent when the part was removed); at least one fingerprint is present. A compact record of key changes (see below). It is never trimmed by the object-limit rule. |

**`Field`:** `0x0001 FieldId` String (`^[a-z][a-z0-9_]{0,63}$`), plus exactly one of `0x0010 Text` String, `0x0011 Integer` Int64, `0x0012 Flag` Bool, `0x0013 Date` Timestamp, `0x0014 Binary` Bytes (≤ 64 KiB) or `0x0015 Group` Container.

**`Group`** holds one entity made of several values that belong together, for example an SSH key with its passphrase, or a PKCS#12 file with its password. It contains 1–16 repeatable `0x0001 Part` Containers, each with:
- `0x0001 PartId` String (`^[a-z][a-z0-9_]{0,63}$`), unique within the group;
- exactly one of `0x0010`–`0x0014`, as in `Field`. A part never holds another `Group`.

Parts are sorted by raw `PartId` bytes. The catalog format of the field (card catalog §4.1) defines which parts exist, their storage kinds and which are secret. Rules:
- **Secrecy is per part.** Secret parts are masked, never searched, never logged, and copied with clipboard auto-clear. A part the format doesn't define, or whose storage kind differs from the definition, is treated like an unknown field: masked whatever its kind, read-only, preserved and deletable.
- **A group is one value.** Repeats, required checks, history and card changes treat the whole group as a single field value. `History` stores the whole previous group, but a writer adds a history entry for a group only when one of its **secret** parts changes.
- **Malformed groups.** A `Group` with a duplicate `PartId`, parts out of order, a nested `Group`, more than 16 parts, more than 256 KiB, a part without exactly one value, or a part value above the `Field` limits (§11.1), an unknown critical tag, a known tag with the wrong TLV type, or a §4 value-rule failure (for example invalid UTF-8, a Bool other than 0 or 1, or a fixed-length value of the wrong length) anywhere inside the `Group`, and a `Group` inside a `CustomField`, make **that field** an unknown field: masked, read-only, preserved and deletable. This applies only to faults strictly inside the `Group` element: its own TLV header (tag, type Container, and a length that fits its container) must be valid, or the record is quarantined (§11.2), as for any structural fault. A reader therefore parses a `Group`'s contents only after the record's structure, and never lets a fault inside one fail the record. The record itself stays valid; only object-level limits quarantine it (§11.2). A malformed group, like any unknown field, is **re-emitted byte for byte**: its parts are never re-sorted or re-encoded, including in conflict copies, so every device builds the same bytes. Ignorable unknown elements inside a well-formed `Group` or `Part` count toward the record's 64 KiB unknown-data limit, like those anywhere else in the record. A malformed group is a known element, so its bytes don't count toward the 64 KiB unknown-data limit (§4); the object limit bounds them, and they are visible in the UI as an unknown field, which the user can delete.
- **Staying within the object limit.** Before sealing a record that would exceed the object limit (§11.1), a writer drops the record's oldest `HistoryItem`s that hold group values or `key_text` and tells the user. If the record still exceeds the limit, the edit is refused and the app suggests an attachment instead. A conflict copy (§10.3) applies the same trimming **deterministically** (oldest `HistoryItem`s holding group values or `key_text` first, until it fits), so every device builds the same copy.
- **Key changes.** The **key-bearing parts** are `ssh_key.private_key` and `public_key`; `x509_certificate.certificate`, `chain` and `private_key`; and `pkcs12.file`.
  - In a field with `history: true`, a change to a key-bearing part that isn't secret (`public_key`, `certificate`, `chain`) also adds a history entry holding the previous value. `KeyChanges` doesn't depend on `history: true`: it is written for every key-bearing part.
  - **Only decodable key values are accepted when editing.** The app accepts a key-bearing part only if it decodes: an OpenSSH or PEM private key, an OpenSSH public-key line, a DER certificate or chain, a PKCS#12 structure. Encrypted keys are parsed, not decrypted. A password pasted into a key box by mistake is therefore rejected, and never reaches the unpurgeable `KeyChanges` as a fast hash. Undecodable values reach a fingerprint only when another app or a member wrote them. The editor **converts** where it can: PuTTY private keys (`.ppk` versions 2 and 3; an unencrypted one directly to an unencrypted OpenSSH key; an encrypted one only when the user supplies its passphrase, interactively or in the user's own import file, and only after its `Private-MAC` verifies) to OpenSSH format re-encrypted with the same passphrase, or, where the library can't write encrypted OpenSSH, to encrypted PKCS#8 PEM with PBKDF2-HMAC-SHA256 at 300,000 iterations and AES-256-CBC (the app notes that the key's own encryption changed), RFC 4716 public keys to an OpenSSH line, `authorized_keys` lines without their options, PEM certificates to DER, and PKCS#7 chains to concatenated DER. `.ppk` is never a stored form. Imports, from other password managers or the legacy converter, follow the same rule. The **editor** rejects a key value that still doesn't decode, and may offer to store it as key text; an **import** moves it there. Such a value, including a `.ppk` that can't be converted, is stored in the card's **`key_text`** field (card catalog §5.1), with a note to the user: it is never dropped silently, and never fingerprinted.
  - For **every** key-bearing part that changes, is added or is removed, the writer appends one `KeyChange`. Adding or deleting a whole field that holds such a group counts, part by part. No entry is written when both fingerprints are equal.
  - **Who writes them.** History entries and `KeyChange`s are written by the device that makes the edit, by comparing the stored version with the edited one; they are never copied from the edit's input. A **new record** has no stored version, so it starts with an empty `KeyChanges` (no "added" entries; its first version is the origin of the changed-key chain, §11.5) and an empty `History`; whatever the caller supplies for either, including unknown elements inside them, is ignored. The only exceptions are objects the writer builds from existing versions: a conflict copy carries the loser's, and a re-created object carries the restored version's, unchanged. An import from another format may fill `History` from the source's own history, never `KeyChanges`. The user may purge `History`; `KeyChanges` is only ever appended to. A writer puts one edit into one `HistoryItem`, split into several when more than 32 fields changed, and drops the oldest items above 1,000.
  - **Which changes add history.** Only fields whose registry entry has `history: true` (card catalog §5.2) get history entries. For a group field, an entry is written only when a secret part or a non-secret key-bearing part changes.
  - **Matching values of a repeatable group field** (for example the up to four `ssh_key`s of a server card), so that history and `KeyChanges` describe real changes rather than reorderings:
    1. values are matched **one to one** by their **identity part** (`ssh_key`: `public_key`, else `private_key`; `x509_certificate`: `certificate`; `pkcs12`: `file`): old values are taken in order, and each is paired with the first unmatched new value whose identity fingerprint is equal. `chain` is never an identity part, because certificates from one CA share it;
    2. remaining old and new values are paired in their order of appearance, and each pair is a change;
    3. anything still unpaired is a removed or added value, recorded as a deleted or added field.

    Every pair, however it was matched, is then **compared part by part**, so a swapped public key with an unchanged private key is still recorded. Pairing only produces the `KeyChange` entries; marking a record as having a changed key (§11.5) compares fingerprints, and the continuity check there replays entries over multisets, without pairing values. An unknown or malformed field has no key-bearing parts, so a valid key field that becomes unknown counts as removed.
  - **Fingerprints** are SHA-256 over:
    - for `ssh_key.public_key`, the decoded public-key blob (parsed exactly as follows: remove leading and trailing ASCII spaces, tabs, CR and LF only; a value that still contains CR or LF is undecodable; split only on runs of U+0020 and U+0009; decode the second token as base64 with the RFC 4648 §4 alphabet, a length that is a multiple of 4, `=` only as final padding, no other characters, and zero unused bits (a decoder that skips whitespace, such as .NET's, must not be relied on); parse **only the blob's first SSH string**: its length must lie within the blob, and it must equal the first token; nothing else in the blob is parsed, and the fingerprint is over the whole blob; the second token must carry `=` padding where its length requires it; any other value, including one with `authorized_keys` options, is undecodable), which is the value OpenSSH shows as its SHA256 fingerprint, so a comment edit is not a key change;
    - for `certificate`, the DER certificate; for `chain`, the concatenated DER certificates;
    - for any other key-bearing part, the stored value bytes.
    - A value that can't be decoded (a `public_key` line that doesn't parse, a `certificate` that isn't DER) is fingerprinted over its stored bytes, so every writer and every checking device computes the same value.

    Passphrase and password parts are never fingerprinted.
  - The list keeps at most 64 entries. A writer drops the oldest only when it appends in an edit; conflict copies and re-encoding never change the list.
  - History entries may later be trimmed (above), but `KeyChanges` is not, so evidence of a key change survives honest trimming. **`KeyChanges` is written by the editing device and is a claim**, like `DeviceId` (§15, R1): it does not survive a member who rewrites the record. §11.5 ("Changed keys") adds a local check that does.
  - **Malformed `KeyChanges`** (a missing element, a fingerprint that isn't 32 bytes, an ID outside its pattern, no fingerprint, more than 64 entries) quarantines the record (§11.2), because the element is critical and security-relevant.
- **Design constraint.** Parts can't hold an `ObjectRef`, so a group format can't point at an attachment or another object. That would need a new value kind and so a new major version (§12).
- **Empty parts are omitted;** a group with no parts left is omitted (§4).
- `CustomField` values never use `Group`.

**`CustomField`** (C1). The format is defined now so that 4.0 apps can display and delete such fields. Creating them comes in a later version.

| Tag | Name | Rule |
|---|---|---|
| `0x0001 Caption` | String | ≤ 128 scalar values |
| `0x0002 Secret` | Bool | required |
| `0x0010`–`0x0014` | value | exactly one, as in `Field` |

4.0 apps display custom fields read-only, **masked whenever `Secret` is true or the value is Binary**, exclude secret ones from search, and let the user delete them.

**Field rules.**
- **Values are not validated on load.** Catalog restrictions apply only when the user edits a field.
- **Repeats.** A repeatable field is stored as several `Field` elements, in display order. A field the catalog doesn't mark repeatable may still appear more than once: all values are kept and shown, and only the first is editable.
- **Empty values** are omitted.
- **Unknown cards, unknown fields, and storage-kind mismatches:** **every value is masked, whatever its storage kind**, read-only, excluded from search, logs and crash reports, preserved, and deletable. For an unknown field holding a `Group`, every part is masked.
- **Changing card type** carries values across when the field ID and storage kind both match. The rest become "Other fields".
- **History.** Editing a field whose registry entry has `history: true` (card catalog §5.2) appends a `HistoryItem`.

### 8.2 Attachment (Kind 3) and attachment chunk (Kind 7)

Attachment Body:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0002` | String | `Name` | required; ≤ 255 scalar values; see §11.5 for sanitizing |
| `0x0003` | Int64 | `Size` | 0 … 268,435,456 (256 MiB) |
| `0x0004` | Bytes | `Sha256` | 32 bytes, over the complete content |
| `0x0005` | Container | `Chunks` | repeatable `0x0001 Chunk` ObjectRef, in order; ⌈Size / 1,047,552⌉ entries |
| `0x8006` | String | `MediaType` | informational, never used for launching |
| `0x0007` | Timestamp | `Created` | required |

Chunk Body: `0x0001 Index` Int64, `0x0002 Data` Bytes.

**Chunk size.** Every chunk holds exactly **1,047,552 bytes** (1 MiB − 1 KiB), except the last, which holds 1–1,047,552 bytes. A full chunk plus its `ObjectInfo` and TLV overhead therefore fits the 1 MiB padding bucket instead of doubling to 2 MiB. Chunks have empty `Ancestors`; re-ID maps the (empty) list and never adds to it.

**Reader checks.**
- Each chunk's `Parent` must equal the attachment's `object_id`.
- Its `Index` must equal its position in `Chunks`.
- After reassembly, `Size` and `Sha256` must match.
- Content goes to a temporary file and is moved into place only after the hash check. Unverified content is never handed to the user.

**Immutability.** A chunk has exactly one version. A second version of a chunk `object_id` raises an integrity alert and is quarantined.

**Changing an attachment.**
- New content gets new chunk objects. The old chunks are **removed from the file and recorded directly in the deleted set**, without going through tombstones.
- Removed chunks do not count toward the object cap.

**Conflict copies.** A conflict copy of an attachment gets its own copy of every chunk:
- `object_id` = `DerivedId(epoch, "KLCCH4" ‖ copy_id ‖ u32(index))`;
- `change_id` = the first 16 bytes of HMAC-SHA256(`ConflictKey(epoch)`, `"chunk"` ‖ copy change_id ‖ u32(index));
- `Parent` = the copy;
- other `ObjectInfo` fields as on the copied chunk;
- the `Body` verbatim.

Chunking keeps memory use bounded with one-shot AES-GCM, and lets sync move attachments piece by piece.

### 8.3 Tombstone (Kind 4)

A deleted object keeps its `object_id` and gets a new change. Body: `0x0001 DeletedAt` Timestamp, `0x0002 PreviousKind` Int64. A tombstone's `PreviousKind` MUST be a Kind that may be tombstoned: 1, 2 or 3, or a Kind this reader doesn't know (10 and above). Any other value (zero or negative, or 4–9) is malformed, and the object is quarantined (§11.2). When the reader holds the object's previous version and `PreviousKind` differs from its Kind, the tombstone is also quarantined, as a Kind change (§7.2).

Deletion cascades along `Parent`, including unknown Kinds: every descendant becomes a tombstone in the same save, and unknown-Kind descendants are tombstoned too, although they are only carried and never edited. The exception is attachment chunks: when an attachment is deleted, its chunks are removed from the file and recorded directly in the deleted set, exactly as when its content changes (§8.2). A chunk that is live on one side and in the deleted set on the other is simply dropped; the "tombstone vs concurrent edit" prompt is raised for the attachment, never for its chunks. **Tombstones are never pruned outright** (O6). Instead, a tombstone MAY be compacted into the deleted set (§8.4) once **this device received it** more than 365 days ago. That age is taken from the device's own receipt time, never from `DeletedAt`.

**Restoring** a deleted object never revives its `object_id`. The object is **re-created** under a new `object_id`, with `RestoredFrom` naming the version it restores (§7.2, §10.3), together with any deleted ancestors on its `Parent` chain and its deleted descendants (all re-created, each with its own `RestoredFrom`), and its live children, which are re-parented. The deleted entries stay deleted.

### 8.4 Deleted-set shard (Kind 5)

There are 256 possible shards. Shard `s` (0–255) holds the deleted objects whose `object_id`'s first byte is `s`. Its ID is keyed per epoch:

```
object_id = DerivedId(epoch, "KLDEL4" ‖ u8(s))
```

Body: repeatable `0x0001 Entry`, each with `0x0001 ObjectId` ObjectRef, `0x0002 FinalChangeId` ChangeRef, `0x0003 DeletedAt` Timestamp. Entries are sorted by ObjectId, strictly increasing, so a shard holds at most one entry per object; a duplicate is an order violation (§4). After a re-ID, entries move to the shard of their new first byte.

**Merging** is a union of the entries, keyed by `ObjectId`. When the inputs hold different entries for the same `ObjectId` (in a merge, a repair's salvage, or a re-ID rebuild), the result keeps the one with the greatest (`DeletedAt`, then `FinalChangeId` as raw bytes), independent of input order. In a re-ID rebuild, entries are compared after mapping (§9.4a), so the tie-break uses the **mapped** `FinalChangeId`, the new epoch's ID. "The union adds entries" to a version means the result differs from that version's entries, by an added entry or a replaced one. A shard produces a new change only if the union actually adds entries; versions with identical entries converge on the greater one (§10.3). The same holds for ordinary saves (§9.2): a shard to which nothing is added is copied verbatim, never resealed. Entries are never removed; restoring re-creates the object instead (§8.3).

**A live local object whose `object_id` appears in a merged shard**, or in entries salvaged by a repair (§9.2a, §9.4), is not hidden or left out silently. It gets the same prompt as "tombstone vs concurrent edit" (§10.3), because any member can add entries. Until the user decides, it stays live, and ChangeProtection carries it into the new epoch.

### 8.5 Device state (Kind 6)

Each device that writes keeps one state object, with the keyed derived ID `DerivedId(epoch, "KLDEV4" ‖ device_id)`. Only that device is supposed to write it. Body:

| Tag | Type | Name |
|---|---|---|
| `0x0001` | Int64 | `Counter`: 0 … 2⁶², +1 on every save by this device, with checked arithmetic. A version with a `Counter` outside that range, or more than 2²⁰ above the highest recorded for that device (in `device_states`, or for its own state in the trust store), is malformed and quarantined (§11.2); with nothing recorded, only the range applies. A writer whose next `Counter` would exceed 2⁶² stays at 2⁶² and raises an integrity alert, because that device's counter no longer shows freshness; it never refuses to save. |
| `0x0002` | Int64 | `Epoch`: the epoch at save time |
| `0x0003` | Bytes | `HeadsDigest` = SHA-256 over the sorted pairs (`object_id` ‖ head `change_id`) of all objects except device states, as seen by this device at save time. "All objects" means every object the device writes into the file, including quarantined objects it carries verbatim; device-local side versions (§10.3 row 1) are not included. |
| `0x0004` | Int64 | `ObjectCount`: the number of objects this device held at save time, excluding the manifest and device states (Kind 6), and counting the same objects as `HeadsDigest` |
| `0x0005` | Timestamp | `SavedAt` (unverified) |
| `0x0006` | Container | `Merged`: repeatable `0x0001 Entry` (`0x0001 DeviceId` Uuid, `0x0002 Counter` Int64). For every other device, the highest `Counter` of that device's state that this device had merged when it saved. This is a version vector. |
| `0x0008` | Container | `Introduced`: repeated `0x0001 Pair` (`0x0001 Object` ObjectRef, `0x0002 Change` ChangeRef), the changes this save introduced, excluding derived-ID objects (Kinds 5, 6, 8 and 9), because an `ObjectRef` may never point at them (§4); `HeadsDigest` and `ObjectCount` still cover Kinds 5, 8 and 9. `Merged` can therefore advance without the device holding those derived-ID changes; only the `HeadsDigest` divergence check (§10.6) covers them. At most 2,048 pairs |
| `0x0009` | Bool | `IntroducedTruncated`: true if the save introduced more pairs than `Introduced` lists |
| `0x800A` | String | `DeviceLabel` (unverified free text) |

**After a re-ID,** `Introduced` is remapped like everything else. Each owner recomputes `HeadsDigest` at its next save, and `HeadsDigest`s from before the re-ID epoch are not compared.

**Advancing `Merged`.** A device sets `Merged[Y] = k` only after it holds every pair in Y's state *k* `Introduced` list, or after a whole-file sync if `IntroducedTruncated` is set. Entries for devices whose states have been gone for 180 days are pruned. The time at which another device's state disappeared from the file is device-local state, because the file does not record it. A writer that has no such time records the current time when it first notices the absence, and prunes the entry 180 days after that, so the vector cannot grow without bound.

**What device states can and cannot detect.** They detect withheld updates, rollback, forks and freezing by the storage or sync provider, as described in §10.6. They do **not** protect against a current member, who can write any device's state (§15, R1). `SavedAt` and `DeviceLabel` are shown as unverified.

### 8.6 Manifest (object_id = 0) and epoch recipients (Kind 8)

Manifest:

| Tag | Type | Name | Rule |
|---|---|---|---|
| `0x0001` | Container | `VaultInfo` | required: `0x0001 Revision` Int64 (required; informational; a merged save writes max + 1; readers accept any value; a writer at 2⁶³ − 1 writes 2⁶³ − 1 again: it saturates and never refuses to save), `0x0002 SavedAt` Timestamp (required), `0x0003 Writer` String (required), `0x0004 WriterDeviceId` Uuid (required), `0x8005 VaultName` String (optional) |
| `0x0002` | Bytes | `KeyBlockDigest` | required. SHA-256(header ‖ key block) |
| `0x0003` | Container | `Objects` | required. Repeatable `0x0001 ObjectRef` entry (a Container): `0x0001 ObjectId` Uuid, `0x0002 ChangeId` Bytes 16, `0x0003 SealedDigest` Bytes 32, all required. Sorted by raw ObjectId bytes. No duplicates. ObjectId 0 is forbidden. |

The manifest uses plain `Uuid` and `Bytes` here, not the `ObjectRef` and `ChangeRef` types. It is rebuilt on every save, it is never re-IDed in place, and it also lists derived-ID objects, which an `ObjectRef` may never point at (§4).

**`SealedDigest`** = SHA-256 of the complete sealed object, from offset 0 to the end of the tag (§7.1).

**Epoch recipients (Kind 8).** A sealed object with ID `DerivedId(epoch, "KLRCP4")`. It is an ordinary sync unit, so devices that sync object by object also receive verified identities. Body:
- `0x0001 CoreDigest` Bytes 32: MUST equal the current core digest. Otherwise the object is `Tampered`.
- `0x0002 Recipient`: repeatable (see below).

There is exactly one Kind 8 object per file, for the current epoch. A file without it is `Corrupt`.

**Monotonic key material.** For each OpenPGP recipient, the device's trust store keeps the **full verified, minimized key** with its newest binding and every verified revocation it has seen (`pgp_material`). A Kind 8 version that drops a verified revocation, or replaces a newer verified binding with an older one, raises an integrity alert. The device then **repairs** it by merging in its known-good material, and carries on. A monotonicity violation **never blocks ChangeProtection**. Users can refresh a recipient's key from their own keyring, which can only add material.

**Canonical minimized key.** A `PgpPublicKey` is serialized in a fixed order:
1. the primary key;
2. its revocations and direct-key signatures;
3. user IDs, each followed by its certifications;
4. subkeys, each followed by its binding and revocation signatures.

User IDs and subkeys are sorted by their bytes. Within each group, signatures are sorted by creation time, then by bytes. A signature without a creation-time subpacket is unverifiable and is dropped. Duplicate packets are dropped. Two devices that merge the same verified material therefore produce the same bytes.

**Minimization.**
- Kept per user ID: the newest verified self-certification.
- Kept per subkey: the newest verified binding.
- Kept always: every verified revocation.
- Always dropped: superseded self-signatures, and **all third-party certifications**, because nothing in the vault can verify them.

Minimizing happens before every write, and before the union in a Kind 8 merge. If the result still exceeds 256 KiB, the writer keeps the previous material and raises an alert; it never writes an oversized `PgpPublicKey`.

**Re-ID key history (Kind 9).** ID `DerivedId(epoch, "KLRIH4")`. Body: repeatable `0x0001 Entry` (`0x0001 Epoch` Int64, `0x0002 IdKey` Bytes 32), one for every epoch whose core had `ReId` = true, in ascending order. It is present in every file whose lineage contains a re-ID epoch, and is resealed at every epoch. Its entries MUST be exactly the epochs whose lineage links have `ReId` = true, and each `IdKey` MUST match its link's `IdKeyCommit`; any mismatch is `Tampered`. It lets a device that missed epochs compose the mappings (§9.4a). Revealing an old `IdKey` reveals nothing about any VDK.

**Recipient:** `0x0001 SlotId`, `0x0002 Label` String (optional, untrusted), plus exactly one of:
- `0x0003 Certificate` (DER), for type 2;
- `0x0004 PublicKey` (DER SPKI), for type 3, with `0x8006 DeviceCreated` Timestamp, and for WrapAlg 3 also `0x0007 MlKemPublicKey` Bytes 1,184 (the ML-KEM-768 encapsulation key, whose SHA-256 MUST equal the slot's `MlKemKeySha256`);
- `0x0005 PgpPublicKey`, for type 4: a **minimized** transferable public key (the primary key, the subkeys in use, their self-signatures and binding signatures; ≤ 256 KiB; no secret-key packets).

**Recipient binding.** Readers MUST verify all of these before using or showing any recipient:
- there is exactly one Recipient for each non-passphrase slot and one entry for each passphrase slot (SlotId only, plus the optional label), with no extras;
- `SlotId` and type match;
- SHA-256(Certificate) = `CertSha256`;
- SHA-256(PublicKey) = `SpkiSha256`;
- the OpenPGP primary fingerprint = `PgpFingerprint`, and every self-signature and binding signature that will be used verifies.

Any mismatch makes the file `Tampered`.

**Readers without OpenPGP support.** A reader that doesn't implement OpenPGP still checks the count, `SlotId` and type of every Recipient, and the hashes for types 2 and 3. It treats type-4 slots like slots of an unknown type: unusable, with identities marked unverified and never shown as verified or used. The file is not rejected for this reason. Such a reader refuses ChangeProtection while type-4 slots exist (§9.4 step 1).

**Identities are shown from verified material**, never from the label alone:
- X.509: the subject plus the SHA-256 of the SPKI;
- OpenPGP: the primary user ID plus the fingerprint;
- device: the device label plus the SPKI hash and its creation date.

### 8.7 File consistency

1. The first object is the manifest, and its `KeyBlockDigest` matches. If not: `Tampered`.
2. The objects that follow are exactly those in `Objects`, in that order, with matching `change_id` and digest, and no extras or omissions. If not: `Tampered`.
3. Every object's `keyblock_id` and `epoch` equal the key block's. If not: `Tampered`.
4. Rule 2 is checked first. If an object's digest matches but its AEAD tag fails (only a buggy writer can produce that), **only that object** is quarantined. Objects that authenticate but fail later checks are also quarantined (§11.2).
4a. There is exactly one epoch-recipients object (Kind 8), and its `CoreDigest` matches. If any lineage link has `ReId` = true, there is exactly one re-ID key history (Kind 9), and its entries match those links (§8.6).
5. Tree rules:
   - `Parent` must refer to a live object of a suitable Kind. Otherwise the object is an orphan: folders and records are shown at the root without being changed, and attachments and chunks are hidden but kept.
   - Cycles and folder depth above 64 are repaired as described in §10.4. On open, a reader applies these repairs to its view. A writer that implements §10.4 writes them as new changes at its next save. A writer that doesn't yet implement merging MAY keep them in the view only, without writing them.

Rule 2 needs only the manifest decrypted, so objects MAY be unsealed lazily.

## 9. Procedures

### 9.1 Open

1. Validate the header (§3.1).
2. Parse the key block within the limits of §11.1. Validate the lineage (§6.5). A malformed key block is `Corrupt`; an invalid lineage is `Tampered`. **No private-key operation happens before this step.**
   - **Cost.** When the trust store holds a pinned lineage digest (§9.3), the reader compares the file's links up to the pinned head against it, and verifies signatures only for the links after the head. A forged suffix therefore fails at its first link. If the digest does not match, the reader verifies the whole lineage in full and only then decides (Known, Extended or Fork); a mismatch alone is never a fork verdict. Re-validating a key block already seen, identified by its digest, is rate-limited, and **full verifications are rate-limited per vault**, whatever the digest, so a provider can't force them by sending fresh, altered key blocks. Full verification of every link on open happens only for an unknown vault. **A device never writes a key block whose lineage it hasn't fully verified at least once:** after opening, it verifies the skipped links in the background and caches the result per **key-block digest**, which covers the signatures; the result is never cached per `LineageDigest`, which doesn't. If that fails, it alerts and refuses to save. Saves requested before the background verification completes (including automatic saves and sync merges) wait. Their edits are written to the local pending change set **as soon as the wait begins**, so a crash during the wait loses nothing. The verification of the key block this device intends to write (§8.6 `KeyBlockDigest`) is **never deferred** by the per-vault rate limit; it can't be triggered by a provider, because that key block is the one this device already checked. A wait caused by rate-limited verification of remote copies shows the "not syncing" state (§15, R9). If the verification fails, the user can keep the edits in the pending set, export them, or open the vault read-only.
3. **Pre-unlock trust check** (§9.3). It gives one of:
   - **Known** (same head);
   - **Extended** (the file's lineage continues the pinned head);
   - **Unknown vault** (TOFU);
   - **Fork or rollback**.
4. **Unlock.**
   - **Automatic unlock** (a device key, a cached smart-card or PKCS#11 session, or a cached OpenPGP key) is allowed **only** in these cases:
     - **Known**: any slot.
     - **Extended with no blocking condition** (§9.3): only X.509 or device slots using RSA-OAEP, validated ECDH, or the hybrid WrapAlg 3. ML-KEM's implicit rejection gives no decryption oracle, and the ECDH half is validated. OpenPGP slots (PKCS#1 v1.5 or ElGamal) and PKCS#11 sessions need a user action unless the head is Known.
   - For Unknown vault, blocking Extended and Fork, unlocking happens only when the user starts it explicitly. Fork allows only "open as read-only archive".
   - **Passphrase.** The user picks the passphrase slot (shown with its hint, if any); the last-used slot is preselected. Only the chosen slot runs Argon2. A slot whose parameters are outside the reader bounds (m 19,456–2,097,152 KiB, t 2–10, p 1–4) is **unusable**, but the file is not rejected. Before running parameters that exceed the available memory, the app asks.
   - **Certificate, key or device.** Slots are matched by `CertSha256`, `SpkiSha256` or `PgpFingerprint`.
   - **Failures.** Every failure before a VDK is obtained, of any kind, is reported as `WrongCredentials` with uniform handling. Repeated failures on a key block that is not Known are rate-limited.
5. Derive `EpochKey(Core.Epoch)` and check its public key against `Core.EpochVerifyKey`. A mismatch is `Tampered`.
6. Unseal the manifest and the epoch-recipients object. Check §8.7 rules 1–4a. Verify recipient binding (§8.6).
7. Finish the trust decision (§9.3). Update the trust store.
8. Unseal objects, eagerly or lazily. Quarantine objects that fail (§11.2). Apply the tree rules.
9. Wipe the passphrase, S and the KEK (§11.4). Keep the VDK and the current epoch key only while the vault is open.

### 9.2 Save (protection unchanged)

0. A save that would have to write a new version of a quarantined **content** object (Kinds 1, 2, 3 and 7, or an unknown Kind) is refused, and that object is replaced only with the user's consent (§11.2). The writer's own device state and deleted-set shards are never a reason to refuse a save: when they are quarantined, or squatted by an object of another Kind, the writer repairs them as described in §9.2a.
1. For each object whose content changed:
   - generate a new `change_id`;
   - push the old one onto `Ancestors` (keep 32);
   - set `Lamport` (§10.2), `DeviceId` and `ChangedAt`;
   - derive a new OK;
   - reseal with a fresh nonce.
2. Update this device's state object (§8.5).
3. Copy unchanged objects verbatim.
4. Rebuild and reseal the manifest.
5. Copy the header and key block unchanged.
6. Write atomically (§9.6). Update the trust store, including the seen change IDs.

   The trust-store update MAY be done by a different component than the one that writes the file, for example the app rather than the format library. The writer then reports what the update needs: the head it wrote under, and the change IDs it wrote and saw. The update happens only after the atomic write succeeds.

### 9.2a Repairing the writer's own state and deleted-set shards

These objects are either owned by the writer or merged by union, so a writer can always repair them. Refusing to save would let any member, who can write them (§15, R1), stop a device from saving for good. So the writer repairs them automatically, **without asking for consent**, and raises an integrity alert that names the object.

- **Own device state** (quarantined, over the unknown-data limit, or squatted by another Kind at its derived ID). The writer writes a fresh state:
  - `Counter` = the **maximum** of the highest `Counter` it has recorded for itself in the trust store and the highest `Counter` of every **valid** version of its own state it has seen, including a damaged version that is valid but over the unknown-data limit, plus 1. Values from **quarantined** versions are never used, because a member may have set them out of bounds (§8.5);
  - `Lamport` = the highest Lamport of any **valid** version seen for that ID, or 0, plus 1. The damaged version's Lamport is never used; the new version descends from it through `Ancestors`, so it is taken regardless of Lamport (§10.3 row 7);
  - `Ancestors` = the change ID of the damaged version, then the writer's own last known state change ID, if any.

  The new version descends from the damaged one, so every device takes it (§10.3 row 7). The damaged version is never kept as a valid version.
- **Own device state missing** from the file. The writer writes a new state with `Counter` computed the same way (the trust store and every valid own version seen, plus 1; 1 only when neither exists), `Lamport` = the highest Lamport of any valid version seen for that ID, or 0, plus 1, and `Ancestors` = the writer's own last known state change ID, if any. Deleting a device's state therefore never rolls its counter back. §10.2 applies first: a device that sees another writer using its `device_id` regenerates it and writes its state under the new ID, so these maximums cover only versions it takes as its own. A version it can't tell apart from its own is counted; the jump bound of §8.5 limits the effect.
- **Deleted-set shard** (quarantined, over the unknown-data limit, or squatted). The writer repairs the shard, building it from:
  - the entries of the last valid version of that shard that it holds;
  - every entry of the damaged version that still parses on its own, if the damaged version passed AEAD;
  - the entries it must add now.

  Unknown elements are dropped. The repaired shard gets a random change ID, Lamport = the highest Lamport of any valid version seen for that ID, or 0, plus 1, DeviceId = the writer and ChangedAt = now; its `Ancestors` are the damaged version's change ID, then the change ID of the last valid version held, if any, so devices holding only that valid version take it as a descendant (§10.3 row 7). A ChangeProtection without re-ID moves it to the new derived ID with these values. Entries that could not be salvaged are lost, which at worst lets an object deleted long ago reappear from an old copy. The alert says so.

Other derived-ID objects (Kinds 8 and 9) are written only at ChangeProtection and by merges, which follow their own rules (§9.4, §10.3).

### 9.3 Trust store and trust policy

**Storage.**
- The trust store lives in the per-user app-data directory of the host. It is **never** placed next to the vault, including in portable mode, where it stays on the host.
- Its contents are integrity-protected with HMAC-SHA256, under a key held in the OS keystore (DPAPI, Keychain or libsecret).
- If the HMAC fails, the store is treated as absent and the user is warned.
- **Lost HMAC key** (the keystore exists, but the key is gone, for example after an OS reinstall). The app can't tell a lost key from a deleted one, so recovery re-adopts only each vault's `fingerprint` and genesis link, after the user re-confirms the fingerprint against another device. `revoked` and `pgp_material` are marked unverified, and `pgp_material` signatures are verified again on load.

**Rebuilding the head.**
- The **preferred** recovery is **pairing** with another device, which transfers `head`, `revoked` and `seen`.
- Without pairing, the first open after recovery is treated like TOFU at the head. The app:
  - recommends pairing outright, and explains why;
  - shows the epoch, the identities, the most recent removal recorded in the lineage, the head's `Created` date and the date of the last re-ID, and asks the user to confirm;
  - checks this device's own device-state `Counter` for staleness;
  - pins only the highest epoch seen across all sync sources for this vault.
- **No keystore available** (for example, Linux without a Secret Service): the trust store is kept **without** the HMAC, and `pgp_material` signatures are verified again whenever it is loaded. It is kept in the same per-user directory with owner-only permissions. The app warns once that local malware could alter it. **Pinning and every rule in this section still apply**. The app MUST NOT write the HMAC key to a file.
- **Freshness.** HMAC protects integrity but not freshness, so a trust store restored from backup could pin an old head. When a vault contains this device's own device-state object (§8.5) with a `Counter` higher than the trust store records, the store is stale: the app warns and requires confirmation before accepting anything other than Known. The app MAY also keep a monotonic counter in the OS keystore.

**Normative contents, per `vault_id`:**

| Item | Purpose |
|---|---|
| `fingerprint` | The vault fingerprint (§6.6), and the genesis link it was computed from |
| `head` | Epoch, `CoreDigest`, `EpochVerifyKey` and `KeyBlockId` of the newest accepted epoch, plus when it was pinned, plus `LineageDigest` = SHA-256(`"KLLDG4"` ‖ u8(format_major) ‖ vault_id ‖, for each link 1 … head in order, u32(Epoch) ‖ CoreDigest ‖ EpochVerifyKey ‖ PrevCoreDigest ‖ u8(ReId) ‖ (IdKeyCommit if ReId)), over the **equality fields** only and never over signature bytes, because valid signatures for the same link can differ. It is used to skip re-verifying those links (§9.1 step 2). |
| `last_current` | When this device last confirmed that its head was current: a Known open, or a sync that found no newer key block |
| `epoch_log` | When each accepted epoch was accepted, for the rate rule |
| `pgp_material` | Per OpenPGP identity: the newest verified binding and the verified revocations seen |
| `retired` | Set when the user re-founded the vault, with the successor `vault_id` (§9.8) |
| `reid_undo` | A **stack** of inverse mappings, one per re-ID epoch since the last *settled* epoch, at most **16 entries** (the oldest are dropped). An epoch is settled once 30 days pass without a fork **not seen before**; re-presenting a known fork doesn't reset the clock. Each entry holds only the IDs actually present locally. The **whole stack** is encrypted with AES-256-GCM under HKDF-SHA256(IKM = VDK of the current head, salt = `vault_id`, info = `"KeyLord v4 reid undo"`), with a fresh random 96-bit nonce for every encryption and AAD = `vault_id` ‖ `keyblock_id` of the head. It is **re-encrypted whenever a new head is adopted**, so every entry stays readable. |
| `slots` | For each slot of the head: `SlotId`, type, `SlotContext` (§6.2a; already a 32-byte hash, pinned as is), the verified identity (§8.6), the label, and the device-key creation date. For device slots with WrapAlg 3, the identity includes `MlKemKeySha256`. If this device's own slot names a different ML-KEM key than the one it holds, the app reports "this device's post-quantum key was replaced" instead of a bare `WrongCredentials`. |
| `revoked` | Identities removed at some epoch, with that epoch |
| `seen` | For each `object_id`: every `change_id` this device has seen, each with the `keyblock_id` under which it was first seen. MAY evict the oldest beyond 1,000 per object and beyond 4,000,000 in total. Eviction is safe: an evicted replay becomes at worst a deterministic copy flagged "probably an old version" (§10.3). Pairing transfers `seen` in a compact form: per object, the sorted 8-byte prefixes of its change IDs. |
| `device_states` | The highest `Counter` seen from each device |
| `device_id` | This device's ID for this vault |
| `last_slot` | Every passphrase slot this device has unlocked with, and which was used last |
| `max_revision` | Informational |

**Pre-unlock decision** (§9.1 step 3), comparing the file's lineage with the pinned `head`:

| Case | Condition | Action |
|---|---|---|
| **Known** | The last link equals `head`, and the file's genesis link equals the pinned one | Normal open |
| **Extended** | The lineage contains a link equal to `head` at `head.Epoch`, the genesis link equals the pinned one, and the lineage is valid | See "Extended handling" below. |
| **Unknown vault** | No entry for this `vault_id` | TOFU. After a user-initiated unlock, show the vault fingerprint, prompting the user to compare it on another device, and the verified identities. Passphrase slots are described as "anyone who knows this passphrase". Pin on confirmation. |
| **Fork or rollback** | `Core.Epoch` < `head.Epoch`, or the link at `head.Epoch` differs from `head` | `PolicyRefused`. Offer only a user-initiated "open as read-only archive". **Never** save, merge, or reseal anything into it, and never accept objects from it into the pinned vault automatically. Alert that the vault has a fork, which can be caused by a concurrent protection change or by a removed member (§10.5). |

**Extended handling.** Anyone who ever held the pinned head's VDK can produce an Extended key block: current members, members removed in epochs this device missed, and anyone who cracked an old slot. An Extended change is therefore **blocking** (it needs explicit user confirmation before automatic unlock, saving or merging) if any of these hold:
- it **adds an identity**: an X.509, device or OpenPGP identity not in the pinned `slots`, or a passphrase slot with a `SlotId` not in the pinned `slots`. A known `SlotId` whose salt, parameters or hint changed counts as **changed**, not added: it is listed in the notice, and blocks only under the `last_slot` rule below;
- it **re-adds an identity** listed in `revoked`;
- it spans **more than 3 epochs** at once, or would bring the epochs accepted in the last 30 days (`epoch_log`) above 10;
- `last_current` is **more than 30 days ago**;
- it **changes a passphrase slot this device has unlocked with** (any slot in `last_slot`): a different salt, parameters or hint under the same `SlotId`. On devices shared by several people, this protects each person's slot. When only the salt and parameters changed, the notice says that the parameters were raised, and never that the passphrase is unchanged: the user unlocks with their passphrase, which shows whether it also changed;
- the trust store is stale (above).

**SlotId persistence.** Passphrase slots keep their `SlotId` across epochs when the same passphrase is kept (§9.4). A new `SlotId` is therefore a genuinely added slot.

**What the confirmation shows.**
- The identities added and removed, from verified material (§8.6).
- The number of epochs spanned.
- The attribution, if any (§6.7).
- Advice: "If you did not expect this change, choose Cancel and check with the vault's owner."

If the user cancels, the vault opens as a read-only archive.

**Non-blocking Extended changes** (removals only, or the same `SlotId`s and identities, where passphrase slots other than this device's own have changed) are accepted, followed by a notice. The notice lists **every changed passphrase slot** by label. Removed identities go into `revoked`. The new head is pinned.

**Fork choice.** When both branches are present, the UI shows the identity differences between them, with passphrase-slot identity taken as the **full** (`SlotId`, `KdfSalt`, parameters, hint) for this comparison. The default is the branch whose identity set is a **strict subset** of the other's, which is the more restrictive branch, typically the one that carried out a removal. If neither set is a subset of the other, there is no default.

**Removing a person.** The UI reminds the user to also revoke that person's access to the sync location (folder share, WebDAV account), because the format cannot stop forks they deliver.

**Device pairing**, when added, MUST transfer the trust-store entry (fingerprint, genesis link, head, `revoked` and `seen`) to the new device.

### 9.4 ChangeProtection

Any change to the slot set is a ChangeProtection: adding or removing a recipient, changing a passphrase, changing Argon2 parameters, or adding, changing or removing a hint. Each one creates a new epoch:

1. **Check what can be rebuilt.**
   - Refuse while the core contains slot types this app does not understand, unless the user explicitly removes those slots.
   - Every passphrase slot that is to remain must have its passphrase entered now. A passphrase slot whose passphrase is not entered is **removed**, and the UI says so. S, KEKs and passphrases MUST NOT be persisted to make this easier.
   - **Each re-entered passphrase is verified** by unwrapping its current slot, which costs one Argon2 run per kept slot. A typo is reported instead of silently changing the passphrase. A kept slot keeps its `SlotId`, and keeps its salt unless the passphrase or the parameters change.
   - **Weak parameters** (inside the reader bounds but below the writer minimum, O9). A slot whose passphrase changes is a newly written credential: its parameters are raised to the caller's new parameters, or else to the defaults (m = 262,144 KiB, t = 3, p = 1), never kept below the minimum. A kept slot whose passphrase doesn't change is also raised to the defaults, with a new salt (one more Argon2 run); its passphrase is always available, because a kept passphrase slot must have its passphrase entered (above). So no slot below the writer minimum survives a ChangeProtection, and ChangeProtection never fails or blocks because of one. Outside ChangeProtection, the app warns about a weak slot whenever it finds one and offers to upgrade it, which is a ChangeProtection.
   - The operator does not need to know other people's passphrases. A slot whose owner is absent is removed, and the owner is re-added later by any member, with the owner typing the new passphrase themselves.
   - Other recipients come from the verified epoch-recipients object (Kind 8). If any is missing, ChangeProtection is blocked. A recipient whose keys are all ineligible (expired or revoked) is listed for removal or refresh, and does not block.
   - New X.509 recipients are checked when added: validity period, `keyEncipherment` or `keyAgreement` key usage, RSA ≥ 3,072 bits or an EC key on P-384 or P-521 (P-256 certificates are refused), and a warning near expiry.
   - New device keys use WrapAlg 3 (hybrid); WrapAlg 1 or 2 only when the device key is RSA ≥ 3,072 bits or P-384/P-521 **and** the platform has no ML-KEM storage. New OpenPGP recipients follow §6.4.
2. **Build the new epoch.**
   - Refuse if `epoch` is already 1,024; the vault must be re-founded (§9.8).
   - Generate a **fresh** VDK (never a reused one); `epoch + 1`.
   - Build a fresh core: new slots, new salts, new ephemerals and secrets, and the new `EpochVerifyKey`. The new core is built from scratch, so the old core's unknown elements are not carried over. Unknown ignorable elements at the key-block root, in the `Lineage` container and in links are carried over only within **64 KiB in total** (those in the old `Core`, its slots and the old `Attribution` are not, because both are rebuilt or dropped), and only if the new key block stays within its limit; otherwise they are dropped with an alert. ChangeProtection never fails because of carried unknown data. These elements aren't signed, so they are listed in the hidden-data view (§4) and ChangeProtection offers to purge them. The header keeps its `format_minor` and informational flags, with bit 0 set only if an attribution is written.
   - Append a link signed with the **current** epoch key, which is held in memory from the unlock.
3. **Reseal every object** under the new epoch and `keyblock_id`.
   - **Derived IDs.** Objects of Kinds 5, 6, 8 and 9 get their new epoch's derived IDs, and the old IDs are simply dropped from the file. The new epoch-recipients object (Kind 8) is a new object: Lamport 1, no `Ancestors`, a random `change_id`. The re-ID key history (Kind 9) is resealed with its `change_id` and content unchanged when the new epoch doesn't re-ID; when it does, it gets a new version with Lamport = old + 1, `Ancestors` = [the mapped old `change_id`], a random `change_id`, and the new entry.
   - **Quarantined objects.**
     - Quarantined **deleted-set shards** are first repaired as in §9.2a (from the last valid version and every salvageable entry), then moved to the new derived IDs, so no deleted-set entries are lost.
     - Other quarantined objects at the old epoch's **derived IDs** (§11.2) are dropped with those IDs, whether or not they passed AEAD, without consent and without blocking. A member therefore can't block a ChangeProtection by planting them. Each drop raises an integrity alert naming the object.
     - Other quarantined objects that passed AEAD are resealed with their plaintext unchanged. Under re-ID, only their header IDs are mapped, because their contents may not parse; they stay quarantined.
     - Other quarantined objects that failed AEAD (§8.7 rule 4) cannot be resealed. ChangeProtection asks the user to delete them, and refuses to proceed otherwise.
   - **When the change removes any recipient,** the new core sets `ReId` = true, and every object is renamed as described in §9.4a. A recipient counts as removed when a `SlotId` of the old core is missing from the new core.
   - **Changing a passphrase** under the same `SlotId` is not a removal by default, so it doesn't re-ID. The change dialog offers the option "someone else may know the old passphrase". If the user ticks it, the change counts as a removal and sets `ReId` = true.
   - The UI then lists the secret fields the removed recipients could read that have not been changed since. It recommends rotating them.
4. **Write and clean up.**
   - Optionally add an attribution signature (§6.7).
   - Save (§9.6).
   - **Replace the `.bak` with a copy of the new file**.
   - Update the trust store.

### 9.4a Re-ID

Re-ID is a **deterministic, total renaming** under the key `IdKey(e)` of the re-ID epoch *e*. It is not a content change.

```
MapId(x)     = DerivedId(e, "KLREID4" ‖ x)       for the object_id x of every object of Kinds 1–4 and 7 and unknown Kinds,
                                                   however that ID was made, conflict and chunk copies included
MapChange(c) = HMAC-SHA256(IdKey(e), "KLRECH4" ‖ c)[0..16]               for every change ID c
```

**Applied to every object, with every field mapped:**
- the header `object_id`, through `MapId`;
- the header `change_id`, through `MapChange`;
- **every `ObjectRef` and every `ChangeRef` value anywhere in the plaintext** (a semantic order is never defined in terms of these values, because in-place substitution would scramble it; deleted-set shards are rebuilt, so they are the exception), including unknown elements (§4): `Parent`, `ConflictOf`, `Chunks`, `Ancestors`, deleted-set entries, `Introduced`, and future references.

**How it is applied.** Re-ID is an **in-place substitution** of the 16-byte values. It never re-encodes or reorders the plaintext, so objects written non-canonically by another implementation still map identically on every device. Plaintext that doesn't fully parse, such as a malformed group (§8.1), is walked by one fixed rule:
- Refs are found by TLV **type** (`ObjectRef`, `ChangeRef`), not by tag, and only `Container` values are walked; the bytes of any other value are never searched.
- A container is walked only if its direct children **parse structurally**: each has a complete TLV header, a type byte defined in §4, and a length that fits within the container. Otherwise the whole container is left unchanged, refs inside it included; its siblings and its parent are still walked.
- Value faults (a fixed-length type with the wrong length, invalid UTF-8, a Bool other than 0 or 1) are not structural: the container is still walked.
- A ref element whose length isn't 16 is left unchanged.

**Deleted-set shards after re-ID.** Shards are rebuilt from the mapped entries. Each rebuilt shard *s* has:
- `change_id` = HMAC-SHA256(`IdKey(e)`, `"KLRESH4"` ‖ u8(s) ‖ sorted mapped input change IDs ‖ SHA-256(canonical result `ObjectInfo`) ‖ SHA-256(canonical result `Body`))[0..16]. The result `ObjectInfo` (Lamport, the nil DeviceId, ChangedAt, `Ancestors` in their order) holds no change ID of its own, so it is fully computed before the hash. A rebuilt shard's `ObjectInfo` holds exactly `Kind`, `Lamport`, `DeviceId`, `ChangedAt` and `Ancestors` (if any), with no `WriterVersion` and no other element; its hash, like the `Body` hash, is over the complete encoded `0x0001` element, TLV header included; devices whose inputs differ in any way produce different change IDs, never one change ID with two plaintexts;
- Lamport = max(inputs) + 1, DeviceId = the nil UUID, ChangedAt = the latest ChangedAt among the inputs that have one, or, when none has, the `Created` time of the new core (§6.1), which every device rebuilding for that epoch holds, so the rebuild stays byte-identical (a device that missed epochs rebuilds only for the head, see below);
- `Ancestors` = the mapped change IDs of the input shards, **newest first by the total order of §10.2** (applied to the mapped change IDs), **at most 32**: only the newest 32 are kept.

The **input shards** of rebuilt shard *s* are the old shards that contribute at least one entry to it. Shards are rebuilt only for numbers that receive entries.

**Damaged shards and new entries under re-ID.** No intermediate repaired version is built or written; the repair of §9.2a happens inside the rebuild.
- A **damaged** old shard (quarantined, over the unknown-data limit, or squatted) is one input. Its entries are those of the last valid version of that shard the writer holds plus every salvageable entry of the damaged version (§9.2a); the last valid version is not a separate input. Its change ID is the damaged version's `change_id` (mapped like any other); its Lamport and ChangedAt are those of the last valid version held (0, and no ChangedAt, when there is none); its DeviceId is the nil UUID. Its header is never otherwise trusted. **If the salvage adds no entry beyond the last valid version held, the damaged shard is not an input: that valid version is the input instead**, so a device holding the damaged shard and one holding only the valid version build the same rebuilt shard.
- A damaged shard that contributes no entry is not an input of any rebuilt shard. Nothing is lost: old-epoch shards are never merged into the new epoch (§10.5).
- **Entries added at this ChangeProtection** (consented deletions of quarantined content objects, chunks of deleted attachments, and the like) go into the rebuild as new entries. They contribute entries but no inputs. A rebuilt shard that receives them has ChangedAt = now.
- A rebuilt shard with **no inputs** has Lamport 1, ChangedAt = now and no `Ancestors`.
- Salvaged entries follow §8.4 like merged ones, and every repaired shard raises the integrity alert of §9.2a.

**Other devices' states under re-ID.** A device state of another device gets its new derived ID, its header `change_id` is mapped through `MapChange`, and its plaintext is mapped in place like any other object (so its `Introduced` and `Ancestors` stay consistent).

**Applied to the trust store and other device-local state:** `seen` (both IDs), pending local edits, review items, and any local state keyed by object ID, such as UI expansion, recently used records and search caches.

**Not changed:** Lamport, DeviceId, ChangedAt, `WriterVersion` and every other value stay **unchanged**. Derived-ID objects (Kinds 5, 6, 8 and 9) simply get their new epoch's IDs, as in every epoch.

**Consequences.**
- Every device that applies re-ID to the same objects produces **identical plaintexts**, so independently re-IDed versions compare as Equal (§10.3 row 2).
- Pending edits still descend from their renamed ancestors (rows 6 and 7).
- Chunks keep exactly one version.

**Plausibility.** The mapping itself is verified by `IdKeyCommit`, so it cannot be wrong. A plausibility check is used only as a **warning**, run against a **complete** remote snapshot: one that holds every object that the re-keying device's state claims (`ObjectCount`, `Introduced`). It never triggers a fallback.

**The older-key-block check (§10.5)** runs on an object's **unmapped** values first, and only then is the object mapped.

**Copies across a re-ID.** Before creating a conflict copy, a device looks for an existing copy whose `ConflictOf` and first `Ancestors` entry equal the (mapped) winner and loser, and reuses it.

**Fork switching.**
- A device that applied re-IDs keeps their inverse mappings (`reid_undo`, a stack of at most 16) back to the last **settled** epoch, meaning one with no previously unseen fork for 30 days.
- If the user then chooses the other branch of a fork, the device undoes its mappings back to the fork point and applies the chosen branch's mappings.
- Switching needs the user's credential for the chosen branch's key block.
- Inverses older than the last settled epoch are deleted.

**Devices that missed epochs.** A device that adopts a head several epochs ahead reads the Kind 9 history and applies, **in ascending order**, the mapping of every re-ID epoch after its old head. The mapping covers its whole local store, its pending edits, its `seen` entries and any old-epoch object accepted in review. It rebuilds its deleted-set shards **once**, for the head epoch, from its entries mapped through every one of those epochs, with `IdKey` of the head epoch (in KLRESH4 too, whether or not the head epoch itself re-IDed) and, for the `ChangedAt` fallback, the `Created` time of the head core; it never builds shards for an intermediate epoch, whose core it may not hold. Such a rebuild usually differs from the head file's shards, and the two converge by union (§10.3).

**Devices that cannot map.** A device can fail to map because the Kind 9 history has not arrived, or does not verify. Such a device:
- MUST NOT reseal unmapped objects;
- **while waiting,** keeps working on its old head: it can read and edit, and its changes are kept as pending and unsynced. The UI shows a persistent **"not syncing: waiting for …"** state, which says that these edits reach no other device;
- **never falls back automatically.** It tells the user what is missing. Only when the user explicitly chooses to does it take the remote vault as its new base;
- **keeps its own unsynced data** (local-only objects and unsynced edits) as a **local pending change set**, outside the review list and its bounds, so it is never lost. The set:
  - is sealed with **local-only IDs** under a random **pending-set key**. That key is **wrapped twice**:
    - under a device-local key held in the OS keystore, if one is available;
    - under the current head's key, HKDF(VDK of the head, `"KeyLord v4 pending"`). This wrap is **replaced whenever a new head is adopted**, fork switches included, and the old wrap is deleted.

    Either wrap recovers the set: the keystore wrap if the vault credential is unavailable, and the vault wrap if the keystore key is lost (OS reinstall, keyring reset, new machine). The set is never protected by a superseded epoch or a losing fork, so a leaked local cache doesn't expose it to the person who made that epoch;
  - treats a **locked or unreachable keystore as unavailable, not absent**: it waits, and never switches mode in a way that would orphan existing data. Before actions known to destroy keystore keys (such as resetting the app), the app warns and offers to export the pending set;
  - is **re-applied** to a new base as **new records marked "re-applied"**, each with a compare-and-merge view against the record it most likely came from. Existing records are never overwritten by guessed IDs;
  - can also be exported.

**What re-ID hides, and what it doesn't.** A removed member can't compute the mapping, so the old-to-new correspondence is hidden. Object count, size buckets, chunk-group sizes and edit timing may still let them re-identify distinctive objects (§15, R15).

### 9.5 (removed)

Upgrading Argon2 parameters is now a ChangeProtection (§9.4).

### 9.6 Atomic write

1. Resolve symlinks to the real target path.
2. Create `<name>.tmp-<random>` in the same directory with `FileMode.CreateNew`.
   - On Unix, use `UnixCreateMode = 0600`.
   - On Windows, copy the target's DACL when the target exists.
3. Write, then flush to disk (`Flush(true)` or `RandomAccess.FlushToDisk`).
4. Replace atomically:
   - Windows: `ReplaceFile` or `MoveFileEx(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
   - POSIX: `rename(2)`, then `fsync` on the directory through P/Invoke.
   - If the volume does not support atomic replace, the save fails with an explanation. A non-atomic "copy and verify" fallback is available only if the user opts in for that vault.
5. Keep one `.bak`.
   - By default it lives in the per-user app-data directory, **outside synced folders**.
   - The user may opt in to keeping it next to the vault.
   - The app warns that provider version history keeps old versions regardless.
6. At startup, delete leftover `.tmp-*` files of known vaults.

### 9.7 Save As, export and copies

- **"Save as new vault"** and **"export selected records as a new vault"**: a new `vault_id`, a new VDK, epoch 1 (genesis link), new `object_id`s for every object, new IDs for the deleted set and device state, and a new trust-store entry.
- **"Backup copy"**: an exact byte copy that keeps the identity. The UI states that it is the same vault.

### 9.8 Re-founding a vault

Re-founding is used when the epoch cap is reached, and is offered after a suspected compromise of the chain (for example, a fork whose origin is unclear):
1. Create a new vault as in §9.7: a new `vault_id`, VDK and genesis, with **every live object** (folders, records, attachments and chunks) copied under new IDs.
2. The user adds recipients **explicitly**. Nothing is carried over automatically.
3. **Every device adopts the new vault as a first contact (TOFU).** The new fingerprint is compared **in full**, or transferred by pairing, on every device. 4.0 has no in-band successor announcement: it was dropped because any holder of the vault key could misuse it.
4. On each device, the user marks the old vault `retired` explicitly. A retired vault opens only as a read-only archive, and its forks are ignored. The device offers to copy its unsynced local edits from the old vault into the new one.

## 10. Synchronization model

This section is normative for every merge: whole-file sync and object-level sync alike.

### 10.1 Sync unit

A sealed object (§7.1) plus its `vault_id`.
- A relay sees only `vault_id`, the object headers and sizes.
- Receivers verify the AEAD tag. **A unit that fails AEAD is dropped and counted, never stored**, and the user gets a rate-limited alert.
- The manifest is not a sync unit. Device states (Kind 6), epoch recipients (Kind 8) and the re-ID key history (Kind 9) are ordinary sync units.
- **An object present on only one side** is taken, subject to the deleted-set, Kind and key-block rules.
- Key blocks are exchanged as whole key blocks, and receivers MUST apply §9.3 before using any object sealed under them.

### 10.2 Clocks

- Lamport on edit = max(Lamport of the version being edited, highest Lamport seen for that object) + 1, using checked arithmetic. "Highest seen" is the highest Lamport of any version of that object that this device has seen, including versions it rejected as replays. It is device-local state. A device with no record beyond the stored version uses the stored version's Lamport.
- A received version whose Lamport exceeds the highest seen for that object by more than 2³², or exceeds 2⁶², is quarantined.
- Total order of versions: (Lamport, DeviceId, change_id), compared numerically, then by raw bytes.
- `DeviceId` is shown as unverified.
- A device that sees another writer using its own `device_id` regenerates its `device_id`. Versions that §10.3 row 6 classifies as replays or older, and any version whose `Counter` isn't above the `Counter` the device has recorded for itself, are never another writer: they are ignored, as replays are, so a provider replaying old copies can't force a regeneration. Another writer is detected when a valid version of the device's own state has a higher `Counter` and is neither its last known own state nor a descendant of it (one whose `Ancestors` contain that change ID). A descendant it can't account for, such as its own version lost in a crash before the trust store was updated, is counted, within the jump bound of §8.5 (§9.2a).

### 10.3 Merging two versions of one object

L is the local version and R the remote one, with the same `object_id`. Both are under key blocks in the pinned lineage; §10.5 covers the other cases. The rows are applied in order:

| # | Case | Result |
|---|---|---|
| 1 | R or L is quarantined | A quarantined version **never replaces** a valid one. It is kept as a bounded side version (at most 1 per object, device-local), and the object is hidden only if it has no valid version. |
| 2 | Same `change_id` and same `keyblock_id` | Same SealedDigest → **Equal**. Different SealedDigest → decrypt both: identical plaintexts → **Equal**, keeping the version with the lexicographically smaller SealedDigest, so that deterministic copies and unions sealed with different random nonces converge; different plaintexts → **integrity alert** (equivocation), then conflict. |
| 3 | Same `change_id`, **different** `keyblock_id` | **Equal.** Keep the version under the newer key block. The plaintexts MAY be compared, and a mismatch raises an integrity alert. A reseal at re-key is not equivocation. |
| 4 | Different Kind, except a tombstone replacing an eligible Kind | Integrity alert; quarantine R (§7.2) |
| 5 | `object_id` is in the deleted set | Ignore R. A live L gets the "tombstone vs concurrent edit" prompt (§8.4). This row never applies to an object at a derived ID (§11.2): a deleted-set entry for an ID that later turns out to be derived is ignored. |
| 6 | R.change_id is in `seen` and is not L.change_id, or is in L.Ancestors | **Replay or older: keep L** |
| 7 | L.change_id is in R.Ancestors | R descends from L: **take R** |
| 8 | otherwise | **Conflict** (below) |

**Conflict resolution.** The earlier "stale" row has been removed. Its outcome depended on which side ran the merge, and a member could inflate Lamport to suppress other people's edits. The winner is the greater version by (Lamport, DeviceId, change_id). **The winner keeps its own `change_id`: no new change is written for the winner.** Every device that merges the same pair therefore converges on the same state. The loser's `change_id` goes into `seen`.

By Kind:
- **Record (Kind 2), attachment (Kind 3) or unknown Kind:** these are the only Kinds that may be copied. The loser becomes a **conflict copy**, built exactly as follows:
  - `object_id` = `DerivedId(epoch, "KLCONF4" ‖ winner.change_id ‖ loser.change_id)`;
  - `change_id` = the first 16 bytes of HMAC-SHA256(`ConflictKey(epoch)`, `"copy"` ‖ loser.change_id);
  - `ObjectInfo` is the loser's, with `Ancestors` = [loser.change_id], `ConflictOf` = the winner's ID, and no `WriterVersion`;
  - `Body` = the loser's `Body` elements, unknown elements included, with their values unchanged, except that a Record's or attachment's `Title`/`Name` gets the fixed ASCII suffix `" (conflict)"`. The suffix is stored unlocalized; the UI may localize how it displays it. An unknown Kind's body is not changed;
  - the **whole copy** re-encoded canonically (§4).

  Devices that merge independently therefore produce **identical** plaintexts, which compare as Equal. Attachment copies get chunk copies (§8.2).

  **Old versions.** If loser.Lamport < winner.Lamport − 32, the copy is shown as **"probably an old version"** in a separate review view instead of in the tree. Both sides compute the same flag, so the outcome no longer depends on which side merges.

  There are at most 16 copies per object. Beyond that, further losers go to the device-local review list with an alert. Losers are **never** pushed into History.
- **Folder:** the greater version wins; no copy is made.
- **Tombstone vs concurrent edit:**
  - The tombstone stays in effect until the user decides.
  - The UI offers to restore with the edited version. Restoring re-creates the object (§8.3).
  - **Whichever choice the user makes, the device writes a change whose `Ancestors` contain both inputs.** "Keep deleted" writes a tombstone; "restore" writes a tombstone and re-creates the object. Every device then converges and the prompt is not raised again. If two devices resolve the same prompt concurrently, the greater tombstone wins as usual; a "restore" on either side keeps its re-created object, so two concurrent restores create two copies, which the user can delete. **Every** object a restore re-creates (the object itself, deleted ancestors on its `Parent` chain, and its deleted descendants) carries `RestoredFrom` = the change ID of the last version of the object it re-creates (for the restored object, the edited version), unchanged through all its later versions. It carries no `ConflictOf`, so the copy-reuse lookup (§9.4a) never mistakes it for a conflict copy. A device that kept that object deleted and sees a re-created object naming it tells its user. Two re-created objects with the same `RestoredFrom` are flagged as duplicate restores. Objects with `ConflictOf` are excluded from the notice and the flag, and only folders, records and attachments are flagged, never chunks.
  - Replays never reach this point (row 6). Tombstones and shards are never subject to the "probably an old version" flag.
- **Tombstone vs tombstone:** the greater version wins.
- **Closed header of deterministic merges.** The `ObjectInfo` of a union and of a Kind 8 merge holds exactly `Kind`, `Lamport`, `DeviceId`, `ChangedAt` and `Ancestors` (if any), with no `WriterVersion` and no other element, as for rebuilt shards (§9.4a).
- **Deleted-set shards:** union. If the union adds no entry to either version and the two versions differ, both devices keep the **greater** version by the total order of §10.2, and no new change is written, so versions with identical entries converge. Otherwise a new change is written only if the union adds entries; its `change_id` = the first 16 bytes of HMAC-SHA256(`ConflictKey(epoch)`, `"KLUNION4"` ‖ sorted input change IDs ‖ SHA-256(canonical result `Body`)). The key stops a provider from recognising union events. Where a change has several inputs (the deterministic unions, Kind 8 merges and rebuilt shards, and also prompt resolutions, which are ordinary user writes with random change IDs and no closed header), "newest first" in its `Ancestors` means descending total order (§10.2), and at most 32 are kept. "SHA-256(canonical result `Body`)", here and in the other deterministic merges, means SHA-256 over the complete encoded `0x0002 Body` element of the result, its 7-byte TLV header included, as `CoreDigest` does for `Core`. Its other fields are also fixed: Lamport = max(inputs) + 1, DeviceId = the nil UUID, ChangedAt = max(inputs), no `WriterVersion`, and `Ancestors` = the input change IDs. Concurrent unions of the same inputs are therefore Equal.
- **Device states:** only the owning device writes its state, so a conflict between two versions is an integrity alert. The version with the higher `Counter` (within the jump bound, §8.5) is kept.
- **Epoch recipients (Kind 8).** For each Recipient, `Certificate` and `PublicKey` must be byte-identical. For `PgpPublicKey`, the merged value is the **canonical union of the verified packets** of both versions (§8.6). A version whose verified material is a superset is therefore accepted, and a repair spreads. Unverifiable packets are dropped. A different primary key, certificate or SPKI raises an integrity alert, and L is kept. If it is identical, labels are merged per Recipient by the greater version, and the result is written as a fully deterministic merge: `change_id` = the first 16 bytes of HMAC-SHA256(`ConflictKey(epoch)`, `"KLRCPM4"` ‖ sorted input change IDs ‖ SHA-256(canonical result `Body`)). Because the content is included, two devices that produce different merged keys, for example because their clocks place a future-dated signature differently, create two ordinary concurrent versions that merge again, instead of an equivocation alert; Lamport = max(inputs) + 1; DeviceId = the nil UUID; ChangedAt = max(inputs); `Ancestors` = the input change IDs; Recipients sorted by `SlotId`. No copy is ever made.
- **Kind 9:** written once per epoch by the device that re-keys. Two versions that differ raise an integrity alert, and L is kept.

A device writes a new change only when it creates something new: an edit, a tree repair (§10.4), a union that grows, a Kind 8 label merge, or a prompt resolution. Taking a descendant, keeping a winner and creating a deterministic copy are not new changes.

### 10.4 Tree repair

After a merge:
- in every folder cycle, the member with the greatest (Lamport, DeviceId, change_id) moves to the root;
- on each path, only the topmost folder deeper than 64 levels moves to the root; the depths below it are then recounted from its new place. This makes the result deterministic.

Both repairs are written as new changes. Orphans are shown at the root without being changed. This applies to objects of unknown Kinds too: they keep their place in the folder tree by `Parent`, and an orphaned one is shown at the root without being changed, like any other orphan.

### 10.5 Other epochs and forks

- **Newer key block.** An object whose `keyblock_id` belongs to a key block newer than the pinned head waits until that key block has been obtained and accepted as **Extended** (§9.3). The waiting queue is bounded to 256 MiB and 30 days; overflow is dropped and counted.
- **After accepting an Extended key block,** a device reseals its local store under the new head **before** merging anything further. First it applies the mapping of every re-ID epoch it skipped, in order, from the Kind 9 history (§9.4a). If it cannot, it follows the "cannot map" rule.
- **Older key block.** An object whose `keyblock_id` belongs to an **older** key block than the pinned head is **never merged automatically**.
  - If its `Ancestors` or `change_id` contain a change ID that `seen` first recorded under a newer key block, it is rejected with an alert, because no honest holder of only the old VDK could know that change ID.
  - Otherwise it MAY be presented for review, labelled "from an older protection; may come from a removed member". Accepting it maps it through every re-ID epoch after its own, in order (§9.4a), and reseals it as a new local change.
- **Unknown key block** (neither pinned nor in the pinned lineage), such as a fork: the object is ignored. The fork alert from §9.3 applies.
- **Concurrent ChangeProtection** produces a fork: two links with the same `PrevCoreDigest`. The user chooses one branch. Never take the union of recipients, and never choose silently.
  - Objects from the other branch are offered for review as described above.
  - The chosen branch becomes the head, and the device sends it on.
- **`.bak` and conflicted-copy files** made by a sync provider are never merged automatically if their epoch is below the pinned one.

### 10.6 Completeness and freshness

After every sync, a device compares the device-state objects (§8.5):
- **Regression.** A `Counter` lower than the one recorded in `device_states` raises a regression alert. A `Counter` equal to the recorded one at the cap (2⁶²) is not a regression.
- **Divergence.** Two device states whose `Merged` vectors are equal (including each other's counters) have seen the same set of changes. If their `HeadsDigest`s differ, the device raises a divergence alert and fetches all objects again. `HeadsDigest`s are compared only between states with equal vectors.
- **Freezing.**
  - If another device's state has not advanced for 14 days while this device sees the vault changing, the user is told ("device X has not synced since …").
  - If this device's own vector for device X stops advancing while device X's state, as seen through a third device, advances, the user is warned about possible withholding.
- **Inactive devices.** Devices whose state is older than 180 days are listed, and the UI offers to remove their device-key slots.

These checks detect a provider. They do not protect against a current member, who can forge any device state (R1).

### 10.7 What a sync service learns

- `vault_id`, key-block size, epoch and link count;
- object counts and size buckets (chunk objects are recognisable by size, so attachment sizes leak to about 1 MiB);
- change timing, and which objects change. Device-state objects are recognisable because they change on every save, which reveals the number of devices and their activity.

Derived IDs are keyed, so shard, device-state and recipients objects cannot be computed from public data. A sync service learns nothing about content, titles, the tree or identities beyond the slot hashes (§11.3).

## 11. Limits, errors, metadata, platform rules

### 11.1 Limits

Exceeding a structural limit makes the file `Corrupt`. Exceeding a per-object limit quarantines that object.

| Item | Limit |
|---|---|
| File | ≤ 4 GiB |
| Key block | ≤ 8 MiB; ≤ 32 slots; ≤ 1,024 links |
| Objects | ≤ 500,000 |
| Sealed object, except the manifest | ≤ 4 MiB + 84 bytes (chunks carry ≤ 1 MiB of data) |
| Manifest plaintext | ≤ 64 MiB |
| String | ≤ 1 MiB (Notes), ≤ 64 KiB (any other) |
| `Binary` / `Field` Bytes | ≤ 64 KiB |
| `PgpPublicKey` | ≤ 256 KiB |
| `Certificate` | ≤ 64 KiB |
| `PgpMessage` | ≤ 16 KiB |
| Chunk `Data` | ≤ 1,047,552 bytes |
| Attachment `Size` | ≤ 256 MiB |
| `Padding` | up to the object limit |
| Fields per record | ≤ 256; per `HistoryItem` ≤ 32; `HistoryItem`s ≤ 1,000 |
| `KeyChange`s per record | ≤ 64 |
| `Group` | ≤ 16 parts; each part's value within the `Field` limits; ≤ 256 KiB per group |
| Unknown bytes per object | ≤ 64 KiB (§4) |
| Review lists (device-local) | ≤ 1,000 items; deduplicated; items older than 90 days expire |
| Container nesting | ≤ 8 |
| Folder depth | ≤ 64 (repaired, not rejected) |

### 11.2 Errors and quarantine

| Category | Meaning |
|---|---|
| `UnsupportedVersion` | Unknown major version or critical header flag |
| `WrongCredentials` | **Every** failure before a VDK is obtained |
| `Tampered` | An invalid lineage, epoch-key mismatch, manifest tag, digest or recipient-binding failure |
| `Corrupt` | A structural failure of the header, key block or manifest. An **unknown critical tag** in the key block or the manifest is `UnsupportedVersion` instead when the header's `format_minor` is higher than the highest minor version the reader knows, because a newer app wrote it; otherwise it is `Corrupt`. |
| `PolicyRefused` | A trust rule (§9.3) |

**Quarantine** applies to objects that authenticate but then fail TLV, limit, type, Kind or Lamport checks, and, in files only, to an object whose digest matches but whose tag fails (§8.7 rule 4). A quarantined version:
- is kept verbatim and listed in a "problems" view;
- **never replaces a valid version of the same object** (§10.3 row 1);
- is hidden only if the object has no valid version;
- at ChangeProtection, is resealed with its plaintext unchanged, deleted with the user's consent, or, at a derived ID, dropped (§9.4);
- when it is a **content** object deleted with the user's consent, at any time, is removed from the file and recorded in its deleted-set shard as (object_id, its change_id, now), as chunks are (§8.2), because a tombstone would need a `PreviousKind` that may be unknowable. The app tells the user that other devices holding a valid version will be asked whether to keep it. Children aren't cascaded: folders and records under it stay as orphans (§8.7 rule 5), and the chunks of a deleted attachment go into the deleted set (§8.2). A quarantined object is **at a derived ID** when its `object_id` equals a derived ID of the current epoch that the reader can compute: the 256 shard IDs, the Kind 8 and Kind 9 IDs, and the state IDs of every device ID it knows (its own, `Merged` entries, and states seen). Its Kind doesn't need to be readable. **Derived-ID objects are never entered in the deleted set**: the writer's own state and its shards are repaired (§9.2a), and other derived-ID objects stay quarantined until the next ChangeProtection drops their old IDs;
- if it is the writer's own device state or a deleted-set shard, is repaired automatically at the next save (§9.2a).

**Bounds.** The bound of 1,000 objects or 64 MiB applies only to quarantined **side versions received through sync**; beyond it they are dropped and counted. Quarantined objects that are **in the file** are never dropped by a bound: they are carried verbatim, with a warning, and removed only with the user's consent.

Sync units that fail AEAD are never stored (§10.1). Internal error details are never shown.

### 11.3 Metadata visible without credentials

- `vault_id`, which links all copies, backups and sync traffic for the vault's lifetime.
- Key-block epoch, `Created` time and link count, which reveal when and how often protection changed.
- Slot count, slot types, certificate and SPKI hashes and OpenPGP fingerprints (O2: identifiers stay). These can identify people through directories and key servers.
- Passphrase hints, if any.
- Object count, size buckets (and therefore attachment sizes to about 1 MiB), `change_id` values, and recognisable bursts such as subtree deletions.
- Which objects are device states, from their update pattern (§10.7).
- Whether an epoch re-IDed the vault (the core's `ReId` flag).
- After a removal, all `object_id`s change at once (§9.4). That reveals the removal, but not which old ID maps to which new one.

### 11.4 Secret handling and randomness (normative)

**Randomness**
- Every key, salt, nonce and ID MUST come from `RandomNumberGenerator`. UUIDs are v4, built from those bytes. `Guid.NewGuid` and `Guid.CreateVersion7` MUST NOT be used.
- BouncyCastle gets `new SecureRandom(new CryptoApiRandomGenerator())`.

**Passphrase text**
- The format library MUST refuse to derive keys when globalization runs in invariant mode. It checks at startup that `"e\u0301".Normalize() == "\u00e9"`. The test is written with escapes, because the two strings look identical on screen.
- Passphrases containing unassigned code points are rejected.
- Encoding uses strict UTF-8.

**Memory**
- Credentials, S, KEKs, VDKs and epoch seeds live in pinned arrays (`GC.AllocateArray(…, pinned: true)`) and are wiped with `CryptographicOperations.ZeroMemory` in `finally` blocks.
- BouncyCastle's Argon2 buffers are wiped where reachable. Plaintext buffers are wiped after parsing and serialization.
- Crash dumps (WER, `ulimit -c`, macOS crash reports for the process) are disabled or exclude memory.
- Residual exposure through `string` passphrases from UI controls, swap and hibernation is documented (§15, R11).

**Persistence and logging**
- S, KEKs, VDKs and passphrases are never persisted.
- Secrets are never logged. **No vault content, secret or not, is written to logs or crash reports**: not titles, usernames, URLs, certificate subjects or key comments.
- **Derived plaintext** (search indexes, search history, previews, titles in recently-used lists, thumbnails, temporary files, the key-derivation cache of §11.5) is kept **in memory only** and discarded on lock or close. If an implementation persists any of it:
  - it is sealed like the local pending change set (§9.4a): a device-local keystore key, plus a wrap under the current head's key that is replaced at every head change;
  - it never contains secret fields or secret parts;
  - it is rebuilt after re-ID.

  Only object IDs may be persisted in plaintext. Search history is off by default. Plaintext is never written to temporary files or placed where OS indexers can read it. Exports are written only where the user chooses. The one exception is opening an attachment with its default application (§11.5).
- **Clipboard.** Values copied to the clipboard carry the OS markers that keep them out of clipboard history and cloud clipboard sync:
  - Windows: `ExcludeClipboardContentFromMonitorProcessing`, plus `CanIncludeInClipboardHistory` = 0 and `CanUploadToCloudClipboard` = 0;
  - macOS: contents written with `NSPasteboard.ContentsOptions.currentHostOnly` (macOS 12 and later), which keeps them out of Universal Clipboard sync to the user's other Apple devices, plus the `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType` markers for clipboard managers;
  - KDE: `x-kde-passwordManagerHint`.

  GNOME and most other Linux desktops have no such convention, so there only the automatic clearing protects copied values; the app MAY use a shorter clearing time there. The UI toolkit's clipboard API may not expose these options, so platform-specific code may be needed.

  Secret values are also cleared automatically after a short time. Clipboard managers that ignore these markers remain a residual risk (§15, R11).

**Device-key slots**
- They are opt-in, with a warning that any process running as the user may use them.
- They use user-presence protection where the platform offers it (Windows Hello or a CNG UI policy; Keychain access control).
- For WrapAlg 3, the device's ML-KEM-768 decapsulation key (its 64-byte seed) is stored only encrypted under a key held in the OS keystore, next to the hardware or keystore-held classical key. It is never written in plaintext. Where the platform allows, that wrapping key has the same user-presence policy as the classical key.
- Devices use a P-384 hardware key where the platform supports one, and P-256 only where it doesn't.

### 11.5 Acting on vault content

Any writer can plant values (§15, R1), so the app treats all content as untrusted when it acts on it:
- **Opening URLs:** only `http` and `https` open directly. Any other scheme (including `file:`, UNC paths, `javascript:`, and OS protocol handlers such as `ms-msdt:` and `search-ms:`) shows the full URI and needs confirmation.
- **Saving attachments:** keep only the final file name; strip path separators, `..`, drive prefixes, `:` streams, reserved device names (`CON`, `NUL`, `COM1`…), and Cc, Cf and bidi characters; never write outside the chosen folder.
- **Launching:** attachments are never launched directly when they are executable or script types. `MediaType` is ignored when launching.
- **Opening an attachment with its default application** is an export to an **app-managed folder**, with a one-time warning that the opened copy leaves the vault's protection while it is open. The folder:
  - is per user, with owner-only permissions, in a location that doesn't roam or sync: `%LOCALAPPDATA%` (never the Roaming profile) on Windows; `~/Library/Caches` (never iCloud-synced folders) on macOS; `$XDG_RUNTIME_DIR`, which is RAM-backed and cleared at logout, on Linux. If `$XDG_RUNTIME_DIR` is unset or lacks space for the file, a mode-0700 folder under `$XDG_CACHE_HOME` (default `~/.cache`) with the same rules, or the app refuses with a message. Never a shared temporary folder such as `/tmp`;
  - uses a new random subfolder for each opened file, and the same file-name sanitizing as saving;
  - is excluded from OS indexing where the OS allows (for example the `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` attribute on Windows, or a `.metadata_never_index` file on macOS);
  - is emptied on lock, on close and at startup. A file another application still holds open is retried until it can be deleted.

  Copies the other application makes on its own (recent-file lists, autosave, thumbnails and previews) are outside the app's control (§15, R11).
- **Labels, titles and hints** are displayed as plain text only.
- **Key material in group values** (`ssh_key`, `x509_certificate`, `pkcs12`) is parsed **in memory** by the format library's own parsers (for example BouncyCastle's PKCS#12, PKCS#8 and OpenSSH support, or `Pkcs12Info` without loading keys), with explicit limits on KDF work, checked on the parameters **before** any derivation. BouncyCastle 2.7.0 caps PKCS#12 and PBKDF2 iteration counts only at 5,000,000 per derivation by default, far above these limits, and doesn't cap the total. Parameters are compared as **exact integers**: a value that doesn't fit the comparison type is over the limit, and code must never compare a truncated value. scrypt's N must be a power of two above 1. The limits:
  - PBKDF2 and the PKCS#12 KDF: at most 300,000 iterations per step, and 1,000,000 in total for one value;
  - bcrypt_pbkdf (OpenSSH): at most 1,000 rounds;
  - scrypt: only with p = 1 and 128 · r · N ≤ 128 MiB (for example N ≤ 2¹⁷ at r = 8, or N ≤ 2²⁰ at r = 1);
  - Argon2 (PuTTY `.ppk` format version 3, only when converting with a passphrase the user supplied): at most 1 GiB of memory, 10 passes and 4 lanes; the app asks before a run that exceeds the available memory, as for passphrase slots (§9.1);
  - PuTTY `.ppk` format version 2: its fixed SHA-1 derivation, which has no work factor;
  - any other KDF: not supported.

  A value over a limit, or with an unsupported KDF, is shown as unreadable. Its bytes stay stored unchanged and can still be exported byte for byte.

  Key derivations, and deriving public keys from encrypted private keys, happen **lazily**, when the user views the field or starts an action, never while listing or searching records. The results are cached in memory, so many planted expensive keys can't cause repeated work. The cache is keyed by its **exact inputs** (for example an HMAC under a per-session random key over the key-material bytes and the passphrase bytes), never by `change_id` alone, which a member can reuse. It holds only the derivation result (the derived public key, or "unverified" or "unreadable"), never decrypted private keys or derived keys, which are wiped after use. The comparison with the stored `public_key` part (mismatch or match) is made when the field is viewed, not cached, because two records can share a key while their stored parts differ. It is discarded on lock or close. Key material is **never imported into an OS key store or keychain**, not even temporarily. On macOS every .NET PFX import creates a keychain file on disk, and on Windows the default import flags create key containers on disk. Listing a PKCS#12 file's certificates reads only its certificate bags.
- **Acting on public keys.** Actions that use a public key derive it from the **private key material itself**. For an encrypted key, that means decrypting it with the stored passphrase, within the KDF limits above.
  - The public key in an OpenSSH container's unencrypted header is **never evidence on its own**: it is not bound to the encrypted private section, so a member can replace it together with the `public_key` part. Neither is the `public_key` part.
  - If the private key can't be decrypted (no stored passphrase, or over a limit), the public key is shown as **unverified**, and actions that use it ask for the key's passphrase or for explicit confirmation.
  - If the derived public key differs from the stored `public_key` part, the view flags the mismatch and the action warns before using it.
  - Exports of a certificate together with a private key check that the certificate's public key matches the key. If the key can't be decrypted, the export says that the pair is unchecked.
  - BouncyCastle 2.7.0 can't read encrypted OpenSSH keys, so implementations need their own decryption (bcrypt_pbkdf with the key's cipher) to follow this rule.
- **Changed keys.** When a device takes a newer version of a record, either a descendant (§10.3 row 7) or the winner of a conflict, and the **fingerprints** (§8.1) of its key-bearing parts differ from those of its own version, it marks the record as having a **changed key** until the user views it. Byte differences with equal fingerprints, such as a comment-only edit or a re-encoded certificate, mark nothing. **For a descendant only**, continuity is checked per field and part as a **multiset replay**, with no pairing of values: the pairs checked are every (`FieldId`, `PartId`) named by an appended entry and every key-bearing pair whose multiset differs between the two versions; an entry whose `PartId` isn't a key-bearing part of its field's format can't be applied. For each pair, start from the multiset of fingerprints of that part over all values of that field in the device's own version; apply the `KeyChange` entries appended since that version, for that field and part, in appended order, each exactly once: an entry whose `OldFingerprint` is "absent" adds its `NewFingerprint`; any other entry removes one occurrence of its `OldFingerprint` (which must be present) and, unless its `NewFingerprint` is "absent", adds that. Fingerprints are interchangeable, so the replay has no choices: every device gets the same result in linear time, whatever order the writers paired values in. Continuity holds if every entry applies and the final multiset equals the newer version's. The entries **appended since** the device's version are those of the newer list that follow the longest suffix of the device's own list that is also a prefix of the newer list (the oldest entries may have been dropped at the cap); when the device's list is empty, every entry of the newer list is appended. The replay is linear, so every field is checked, however many values it holds. If an entry can't be applied, the final multiset differs, or entries the device had are missing (other than the oldest, dropped at the cap), it raises an integrity alert. When the newer list holds 64 entries and no entry of the device's own list remains in it (the matched suffix is empty, which includes a device whose own list is empty), appended entries may themselves have been dropped at the cap, so continuity can't be judged: the device only marks the record. A partial overlap is still checked, because then only entries the device already had were dropped. A member can reach this case by padding the log to 64 entries, but the marking still follows the fingerprints, so a changed key is never hidden. After a conflict, the losing side's entries live in the conflict copy, so no alert is raised. Only the object IDs of marked records are persisted (§11.4); after a re-ID they are mapped with `MapId` or dropped. A change to a `key_text` field, found by comparing the two versions' bytes in memory, also marks the record as having a changed key; no fingerprint of it is ever stored. A `.ppk`'s clear public key is never evidence on its own. If the derived public keys are equal and only the stored form changed (for example a new passphrase on the same private key), the UI may say "stored form changed" instead of "changed key".
- **Exports** write a file only where the user chooses, keep the key's own encryption, and never put the key's passphrase or password into the same file (§15, R22).

## 12. Versioning

- **Major version** for incompatible changes.
- **Minor version** for additive changes only:
  - new ignorable tags;
  - new `SlotType`, `WrapAlg`, `KdfId` or `SigAlg` values;
  - new object Kinds.

  New TLV **types** (§4) need a new major version, because a reader must know every value's type to parse it and to remap `ObjectRef`s.

  New **derived-ID** Kinds (singletons that are re-derived every epoch and never copied or tombstoned) need a new major version, because a 4.0 app would rename, copy and cascade them like content.

  New ignorable elements anywhere in the key block stay within the 64 KiB key-block limit in total (§4).

  A minor version never adds, drops or changes `ObjectInfo` elements in deterministic changes (unions, rebuilt shards, Kind 8 merges, conflict copies); elements carried from an input, such as the loser's `ObjectInfo` in a conflict copy, are kept unchanged. Devices on different minor versions therefore build them identically.

  New elements in the manifest or in device states MUST be values a writer can recompute, because those containers are regenerated on every save and older writers don't preserve their unknown elements (§4).

  Readers that meet an unknown slot type cannot use that slot. Readers that meet an unknown Kind keep the object, cascade it along `Parent`, and don't show it.

## 13. Converter (`.ek6`/`.ek3` → v4)

The converter is a separate .NET tool. It reads legacy files with SecureBlackbox .NET and writes v4 through the shared format library.

**Recipients**
- Preselect **only the credential used to open the file**.
- List the other legacy recipients with fingerprints. Each needs explicit opt-in, with a warning that legacy recipient lists were unauthenticated and may contain injected entries.
- Passphrases are entered again.
- Advise new passphrases, because every legacy co-recipient could read them.
- Any OpenPGP secret key found inside the legacy file is reported as exposed.

**Legacy-input hygiene**
- Require integrity protection when reading legacy OpenPGP data, via SecureBlackbox's `IntegrityProtected` flag, and warn if it is absent.
- Apply size and count limits to the legacy parser.
- Wipe legacy secrets: passphrases, `SyncPassphrase`, keys. Never log them.
- After conversion, offer to delete the legacy file.

**Identity:** a new `vault_id` and genesis epoch. **Every object gets a fresh `object_id`**; legacy IDs are not reused.

**Field mapping**

| `.ek6` | v4 |
|---|---|
| folder / record | Kind 1 / Kind 2, `Parent` from the legacy tree |
| `Name`, `Label` | `Title`, `Label` |
| `Added`, `Modified` | `Created`, `Modified` (local → UTC) |
| record | `CardType = kl.classic`; `Field`s `location`, `location2`, `username`, `account`, `password` |
| `Notes` | `Notes` |
| `Expires` / `ExpiresOn` / `ExpirationWarnInDays` | `Expiry`, only when `Expires` is true. Warned and notified states are dropped (local state). |
| `Expanded` | dropped (local UI state) |
| `Attachment`, `AttachmentName` | an Attachment object plus chunk objects |
| `History[]` | `HistoryItem`s with `username` and `password` `Field`s |
| `Keysets`, `IV`, `Encrypted`, legacy `ID` | dropped |

## 14. Decisions

| # | Topic | Decision |
|---|---|---|
| O1 | Converter | A .NET tool, SecureBlackbox .NET for reading, the KeyLord format library for writing |
| O2 | Anonymous slots | Not done. Identifiers stay in the clear. |
| O3 | Hardware keys | Windows in 1.0; macOS after testing; Linux (PKCS#11) later |
| O4 | Passphrase hints | Optional, in the core, hardened as in §6.3 |
| O5 | Extension | `.klv` |
| O6 | Tombstones | Kept indefinitely; compaction into deleted-set shards after 365 days (§8.3, §8.4) |
| O7 | FIPS | `KdfId = 1` reserved, not implemented |
| O8 | Conflicts | Both copies kept (deterministic copy IDs); field-level merge possible later |
| O10 | 256-bit elliptic curves | Not trusted for the chain or for ECDH alone. Epoch keys are composite ML-DSA-65 + ECDSA P-384; ECDH uses P-384/P-521, or P-256 only inside the ML-KEM hybrid; OpenPGP needs RSA ≥ 3,072 or P-384/P-521 (§5, §6.2, §6.4, §15 R21). Not CNSA 2.0; see R21. |
| O9 | Argon2 defaults (new) | m = 262,144 KiB (256 MiB), t = 3, p = 1 for new slots. Writers MUST NOT go below m = 65,536 KiB or t = 3. |

## 15. Accepted residual risks

These remain by design. User documentation and the UI must not suggest otherwise.

| # | Risk |
|---|---|
| R1 | **Every VDK holder is all-powerful.** Any current recipient or device can read everything and rewrite any record, history entry, key-change entry, tombstone, Lamport value or conflict outcome. It can also forge device states, add deleted-set entries (which other devices then prompt about), and produce quarantined versions (which never replace valid ones). It can roll back stored recipient key material on devices that have **not yet seen** the newer material; devices that have seen it raise an alert (§8.6). `DeviceId`, Lamport and `SavedAt` are claims. There is no per-author authentication of content. Device states and the deleted set protect against the provider, not against members. A member can add up to 64 KiB of unsigned data to the key block, which is plaintext; other devices carry it until a ChangeProtection purges it. A member can plant quarantined objects; cleaning them up never affects derived-ID objects. A member who runs ChangeProtection can add slots of unknown type holding plaintext data up to the key-block limit; the next ChangeProtection removes them, with the user's explicit consent. |
| R2 | **Revocation works forward only.** A removed member keeps everything they could already read. Rotate the secrets they saw; §9.4 lists them. |
| R3 | **Old copies stay as weak as they were.** Provider version history and other old copies keep old key blocks, Argon2 parameters, hints and deleted records. **Forward consequence:** an old VDK recovered from a weak old slot can sign forks for devices that are behind (R4). After a suspected passphrase exposure, run ChangeProtection and keep all devices current. |
| R4 | **Anyone who holds an old VDK can race a fork** to devices that missed the epochs after it. That includes a removed member and anyone who cracked an old slot. The blocking rules in §9.3 catch added or re-added identities, a changed passphrase on this device's own slot, jumps of more than 3 epochs, more than 10 epochs in 30 days, more than 30 days since the last current sync, and stale trust stores. A fork that keeps the same membership (for example, one that simply undoes a removal, or that changes **another** member's passphrase slot, which shows only in the notice) and reaches a device that is only slightly behind is accepted until the real head arrives and raises a fork alert. A provider that withholds the real head can delay that alert. Mitigations: revoke the removed person's access to the sync location, and keep devices current. |
| R5 | **TOFU** on first contact, unless the user compares the whole vault fingerprint (§6.6). The fingerprint is stretched, but a user who compares only part of it remains at risk. **Re-founding is always a TOFU event** in 4.0, because there is no successor announcement. It happens only at the 1,024-epoch cap or after a suspected compromise; busy shared vaults with frequent protection changes reach the cap, and so re-founding, sooner than with the earlier 4,096 cap. |
| R6 | **Anyone can create a vault encrypted to you.** It is harmless because unpinned vaults are never merged into pinned ones (§9.3, §10.5). |
| R7 | **Offline guessing** against passphrase slots is limited only by Argon2, and a hint narrows it. |
| R8 | **Metadata** as listed in §11.3. |
| R9 | **The sync provider controls availability.** It can delay, withhold or replay. §10.6 detects regression, divergence and freezing (eventually), but cannot prevent them. It can also keep a device waiting for the re-ID history indefinitely. No data is lost, but the device's edits stay local, under a visible "not syncing" state, until the user acts. A provider that withholds or keeps altering the remote copy can also hold a device's merges, and so its saves in synced-folder mode, in the "not syncing" state; the edits stay in the pending change set. |
| R10 | **Device-key slots** can be used by any code running as the user unless the OS requires user presence. For WrapAlg 3, the ML-KEM key is a software key protected by the OS keystore, so code running as the user can copy it. |
| R11 | **Managed memory** cannot guarantee erasure. Copies may reach swap, hibernation files or dumps. Derived plaintext such as search indexes is memory-only or sealed (§11.4), and key material is never routed through OS key stores (§11.5), but in-memory copies still follow this risk. Clipboard managers that ignore the OS markers for concealed content (§11.4), and copies of attachments while they are open in another application (§11.5), are outside the vault's control. On desktops without a convention for concealed clipboard content (GNOME and most other Linux desktops), only automatic clearing protects copied values; on macOS, Universal Clipboard sync is prevented only by `currentHostOnly`. Copies that other applications make of opened attachments (recent-file lists, autosave, thumbnails and previews) are outside the vault's control. |
| R12 | **OpenPGP slots are legacy-grade:** v4 keys, SEIPD v1, PKCS#1 v1.5 PKESK. |
| R13 | **Quantum.** A vault is quantum-resistant, for its content **and** its chain, only if **every** slot is a passphrase slot or a hybrid device slot (WrapAlg 3). The epoch keys are derived from the VDK, so any RSA, plain ECDH (WrapAlg 2), X.509 or OpenPGP slot lets a future quantum computer recover that epoch's VDK from a captured file, and with it read the content and sign the chain; the ML-DSA half then adds nothing. Captured files already exist, for example in provider version history. The app shows per vault whether it is quantum-resistant, warns when a classical recipient is added, and MAY offer a vault policy that refuses classical recipients. Passphrase slots and AES-256 are not affected. Slot type 5 is reserved for a future post-quantum slot type, such as post-quantum certificates. |
| R14 | **AES-GCM is not key-committing.** That is harmless while all recipients share one VDK. Revisit for any per-recipient key design. |
| R15 | **Re-ID hides the mapping, not every link.** After a removal, re-ID (§9.4a) hides which new `object_id` corresponds to which old one. Object count, size buckets, chunk-group sizes and edit timing can still let a removed member re-identify distinctive objects. They also see that a re-ID happened (the `ReId` flag, and all IDs changing at once). **Members who join after a re-ID** can read `IdKey(e)` and map old cleartext IDs from version history to current ones, which reveals edit timing from before they joined. |
| R16 | **Trust-store freshness and integrity** depend on the OS. The stale check (§9.3) catches a restore older than this device's own last save, but not one that is merely older than *other* devices' saves. Without a keystore, the trust store has no integrity protection against local malware; pinning still works against providers and public-key holders. Recovery from a lost HMAC key can't tell loss from deletion, so against local malware HMAC mode protects little more than no-keystore mode; recovery therefore re-adopts only fingerprints, after the user confirms them. **Without pairing, the first open after recovery is pinned by the user's confirmation alone.** If the provider is the only sync source and the local cache is gone, a rollback or fork it serves at that moment can be accepted; the dates shown in the confirmation are the only clue. |
| R17 | **The epoch key authenticates a group, not a person.** The chain proves "some holder of the previous VDK". Any member can re-key; the notices and blocking rules in §9.3 are the only control. |
| R18 | **Deterministic merging depends on correct encoders.** Copies, unions, Kind 8 merges and re-ID converge only if every implementation follows the canonical encoding (§4), which is now independent of app version. An implementation bug shows up as equivocation alerts, not as data loss. |
| R19 | **Inverse re-ID mappings are kept for fork switching** (`reid_undo`) back to the last settled epoch (§9.4a). They are encrypted under the current head's key, so they are exposed only to members, who could compute the mappings anyway. |
| R20 | **Rules that depend on the local clock**: key expiry, the 24-hour future-signature tolerance, `last_current`, `epoch_log`, `reid_undo` settlement, and the 14-day and 180-day device-state checks. A badly wrong clock (a dead CMOS battery, a manual change, unauthenticated NTP) mis-evaluates them. The app warns when the local clock is clearly behind timestamps seen in the vault, for example a head `Created` or a newest `ChangedAt` days in the future. |
| R21 | **256-bit elliptic curves are treated as weakened.** Public guidance in December 2026 told national-security users to move off every elliptic curve except P-384 and P-521, for reasons it did not state; no break has been published. The format therefore uses P-256 only inside the ML-KEM hybrid, and Ed25519 and X25519 nowhere. P-384, P-521 and RSA ≥ 3,072 are a stopgap: if attacks on them improve, X.509 and OpenPGP slots must move to post-quantum keys as soon as those exist. **Excluded keys:** smart cards and certificates that only support P-256; OpenPGP keys whose primary key is RSA below 3,072 bits or EdDSA (Ed25519, the GnuPG default), even when their encryption subkey would qualify, and OpenPGP keys that only have Curve25519 or P-256 encryption subkeys. **Hardware binding:** with a P-256 hardware key in the hybrid, protection against offline use of the slot rests on the OS keystore's protection of the ML-KEM key, because the P-256 half is considered weak. **Parameters:** the post-quantum algorithms are ML-KEM-768 and ML-DSA-65 (NIST level 3). The format does not claim CNSA 2.0 compliance, which would need ML-KEM-1024 and ML-DSA-87. |
| R22 | **Exported keys leave the vault's protection.** Exporting a private key, PKCS#12 file or certificate writes a file outside the vault's encryption. The app warns, keeps the key's own encryption, and never writes the key's passphrase or password into the same file. SSH keys stored as content may use any algorithm, including Ed25519; R21 governs only the format's own cryptography, and the app MAY hint that a stored key uses a weakened curve. |

## 16. Test vectors (to be produced with the reference implementation)

| # | Content |
|---|---|
| T0 | Composite epoch keys: EpochSeed and EpochEcSeed → ML-DSA-65 and P-384 key pairs → `EpochVerifyKey`; a link signed and verified, with **deterministic** ML-DSA and RFC 6979 ECDSA so the bytes are reproducible, plus a check that a hedged ML-DSA signature also verifies; a link whose ML-DSA part verifies but whose ECDSA part doesn't (and the other way round) is invalid. Every other vector that contains a key block, `SlotContext`, `keyblock_id` or the fingerprint is regenerated after the change to composite epoch keys. |
| T1 | Argon2id → S → KEK → WrappedVdk for a fixed passphrase (NFC/NFD pair, non-ASCII), salt and parameters; a hint present and absent (`lp("")` = `u32(0)`); **a passphrase slot copied from epoch N into a fork core N+1′ must not unwrap** |
| T2 | (Produced together with the X.509, device-key and OpenPGP slot mechanisms; not before.) RSA-OAEP-SHA256, ECDH-ES P-384 and hybrid ML-KEM-768 + ECDH (P-256 and P-384) slots. Negative cases: explicit curve parameters, an off-curve point, a point on another curve, a compressed point, a P-256 point in a WrapAlg 2 slot, a wrong `EncryptedSecret` length, a 31-byte S, a wrong `MlKemCiphertext` length, an `MlKemPublicKey` whose hash differs from `MlKemKeySha256`, an invalid encapsulation key. |
| T3 | (Produced together with the OpenPGP slot mechanism.) OpenPGP slot (RSA-3072 and ECDH P-384). Negative cases: session-key algorithm ≠ 9, a compressed packet, SED, an extra Literal packet, an unbound encryption subkey **with no expiry**, a subkey whose binding has expired, a revocation that verifies, a revocation that does not verify, a Curve25519 or P-256 ECDH subkey, and an Ed25519 primary key. |
| T4 | Object sealing, with every input fixed |
| T5 | A small vault: 2 folders, 3 records (one with a CustomField), an attachment of 2.5 MiB (3 chunks), a tombstone, a deleted-set shard, 2 device states, and a manifest |
| T5a | Card handling: an unknown card, an unknown field, a kind mismatch, a duplicated non-repeatable field, a restriction violation, a card change. Groups: an SSH key group with a secret part; an unknown part and a part with the wrong storage kind (masked, read-only, preserved); a duplicate `PartId`, parts out of order, a nested group, 17 parts, a part with two values, and a group in a `CustomField` (each makes that field unknown, and the record stays valid); a group in a `HistoryItem`; a record that would exceed 4 MiB through group history (oldest group history dropped); key changes: a swapped SSH public key recorded in `KeyChanges` and still visible after history trimming, a deleted and re-added key field recorded part by part, a comment-only edit recorded as no key change, a record whose newer version lacks a `KeyChange` raising an alert, and 65 entries quarantining the record; a comment-only `public_key` edit received by another device marks nothing; concurrent key edits on two devices produce a conflict copy and no alert; a descendant whose key fingerprint changed without a `KeyChange` raises an alert; an undecodable `public_key` fingerprinted over its stored bytes identically on two devices; changed-key replay on a repeatable field: held [A, B], entries "A → absent" then "B → C", newer [C] (continuity holds); held [A], entries "A → B" then "absent → A", newer [B, A] (continuity holds); held [A], no entries, newer [B] (alert); a junk `KeyChange` for a field absent from both versions (alert); held list empty and newer list at 64 entries after a bulk edit (marked, no alert). |
| T6 | Merges: descendant; replay inside and beyond 32 ancestors; tombstone vs concurrent edit (resolution converges on both devices); tombstone vs replayed edit; equal change_id with different bytes; deterministic conflict copy made by two encoders; a far-behind loser flagged as "probably an old version" identically on both sides; a shard more than 32 Lamport behind is still unioned; concurrent Kind 8 label edits give exactly one Kind 8 object; Lamport overflow; an old-epoch descendant claim; a fork from concurrent ChangeProtection; two devices merging the same conflict concurrently converge; the same change_id under old and new key blocks is Equal; a restore after compaction survives the next sync; a malformed member version does not replace a valid record; a forged device state with an extreme Counter; **re-ID:** two devices re-ID independently and converge with no conflicts and no chunk alerts; a device behind by 2 epochs with a removal in the first maps its store and pending edits without duplicates; a device with a missing Kind 9 waits, then takes the remote as its base without losing local-only objects; an ObjectRef and a ChangeRef inside an unknown ignorable element are remapped; a 4.0 and a 4.1 encoder build the same copy; re-ID of a non-canonically written object; Kind 8 label merges identical on two devices; shards rebuilt after re-ID; device-state vectors keep advancing after a re-ID; a copy made before a re-ID is not duplicated after it; switching fork branches after applying the other branch's re-ID; a re-ID of a vault with deleted-set entries in all 256 shards (rebuilt shards keep at most 32 ancestors and converge on two devices).; a re-ID with a damaged shard on two devices with different Lamport histories (different change IDs, never one change ID with two plaintexts); two devices with identical shard entries under different change IDs converge on one; a device catching up across two re-ID epochs, with a damaged shard and no valid version held, converges with the head file's shard. |
| T7 | Negative file cases: a flipped bit in each header, core, link, slot, object-header and manifest field; a reordered, missing or extra object; `object_id` 0 in `Objects`; a recipient hash mismatch; Epoch ≥ 2³²; a hint with bidi or control characters; a `url` with `file:` or `ms-msdt:`; an attachment Name `..\x` or `CON` |
| T8 | Trust store: Known, Extended (with added and removed identities), Unknown/TOFU, Fork, Rollback (an old signed or linked key block), a removed signer re-keying, a forged slot with a copied SlotId, a trust store with a bad HMAC; Extended blocks: an added or re-added identity, a 4-epoch jump (and a 3-epoch jump that doesn't block), 11 epochs in 30 days, more than 30 days since the last current sync, a changed passphrase on `last_slot`; raised Argon2 parameters on `last_slot` (a blocking notice that names the raised parameters); a stale trust store; a trust store without a keystore still pins; fork default by strict subset; a stripped verified revocation in Kind 8 raises an alert and is repaired, without blocking ChangeProtection; a Kind 9 IdKey that doesn't match its link's `IdKeyCommit` is `Tampered`; a passphrase `SlotId` with a changed salt counts as a new identity; a link and core `ReId` mismatch is `Tampered`; ChangeProtection with quarantined objects, both decryptable and not; a genesis mismatch with an equal head |

---

## Appendix A. BouncyCastle .NET and .NET 10 notes

**BouncyCastle** was checked against `release-2.7.0` and `master` of [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp). The latest stable NuGet release is **2.7.0**. **KeyLord requires ≥ 2.7.0**, which includes fixes for hostile-input bounds and CVE-2024-29857 / CVE-2024-30172.

| Feature | Status | Used by v4 |
|---|---|---|
| SEIPD v1 + MDC; `IsIntegrityProtected()`, `Verify()`; `GetSymmetricAlgorithm` before `GetDataStream` | Supported | OpenPGP slot (§6.4) |
| PKESK v3 to RSA, ECDH (NIST, Curve25519), ElGamal | Supported | OpenPGP slot: RSA ≥ 3,072 and ECDH P-384/P-521 only. ElGamal: read only. |
| `PgpPublicKey.GetValidSeconds(masterKey)` | Returns 0 both for "never expires" and for "no verified binding" | **Not** an eligibility test (§6.4) |
| `PgpPublicKey.HasRevocation()` | Reports that a revocation packet is present, without verifying it | **Not** an eligibility test (§6.4) |
| `PgpSignature.VerifyCertification(masterKey, subkey)` | Verifies a subkey binding | Eligibility check (§6.4) |
| `MLDsaPrivateKeyParameters.FromSeed`, `MLDsaSigner` (ML-DSA-65, FIPS 204) | Supported in 2.7.0 | Epoch keys and lineage (§5, §6.5) |
| `MLKemKeyPairGenerator`, `MLKemEncapsulator` / decapsulator (ML-KEM-768, FIPS 203) | Supported in 2.7.0 | Hybrid device slots (§6.2, WrapAlg 3) |
| Key-binding verification: `GetValidSeconds(masterKey)` (2.7.0). Parsing alone verifies nothing. | Supported | §6.4, §8.6 |
| `Argon2BytesGenerator` | Supported. Lanes run sequentially without a `TaskFactory`; it is not wiped in `finally`. | Passphrase slots |
| `ECDsaSigner` on P-384 | Supported | The classical half of epoch signatures (§5) |
| Argon2 S2K for message SKESK; SEIPD v2/AEAD; v6 keys (RFC 9580) | Not usable in 2.7.0. The full implementation is in open, unmerged [PR #715](https://github.com/bcgit/bc-csharp/pull/715). | No |
| `PgpCompressedData.GetDataStream()` | Unbounded | Compressed packets are rejected before any stream is opened |
| Default `SecureRandom()` | A DRBG seeded once | Use `new SecureRandom(new CryptoApiRandomGenerator())` |

**.NET 10 notes**:
- OAEP has no label.
- `DeriveKeyFromHash` gives the §6.2 ECDH formula.
- Point validation on import is confirmed only on Linux, hence §6.2's own checks.
- `AesGcm` is one-shot; always use `new AesGcm(key, 16)`.
- `HKDF` is available.
- `ZeroMemory` and pinned arrays are available.
- `UnixCreateMode` exists; fsync of a directory needs P/Invoke.
- `Normalize` does nothing in invariant globalization mode.
- Use the `Guid` `bigEndian` overloads.
- .NET 10 also has `MLDsa` and `MLKem`, but their availability depends on the OS crypto library; KeyLord uses BouncyCastle's implementations so behaviour is the same on every platform.

## Changes after freeze

### 2026-12-06: clarifications found while preparing the reference implementation

These answer questions the text left open. None of them changes the format's security model.

| Topic | Clarification | Section |
|---|---|---|
| Object root | The Body element is `0x0002 Body` (Container). | §7.2 |
| Manifest | Sub-tags of an `Objects/ObjectRef` entry (`0x0001 ObjectId` Uuid, `0x0002 ChangeId` Bytes 16, `0x0003 SealedDigest` Bytes 32); `SavedAt` is a Timestamp; which `VaultInfo` elements are required; why the manifest uses `Uuid` and `Bytes` rather than the reference types. | §8.6 |
| Padding | The exact bucket rule at bucket edges, and that the manifest is padded by the same rule up to 64 MiB. | §4 |
| Unusable slots | Slots of unknown types are kept opaquely and are unusable; in known types, an unknown critical tag makes only that slot unusable. | §6.1 |
| Reader order | Readers accept any element order everywhere; "in this order" describes writer output. | §4 |
| Semantic order | The order of every repeated element. | §4 |
| Device-state counts | `ObjectCount` and `Introduced` exclude device states and the manifest. | §8.5 |
| Attribution flag | Header flag bit 0 disagreeing with the presence of `Attribution` is `Corrupt`. | §3.1 |
| Unknown critical tags | In the key block or the manifest: `UnsupportedVersion` when the header's `format_minor` is newer than the reader knows, otherwise `Corrupt`. | §11.2 |
| Chunks | Chunks are never tombstoned. Deleting an attachment moves its chunks directly into the deleted set, as changing its content already did. | §7.2, §8.3 |
| Passphrase change | Doesn't re-ID by default. The user can mark it as a removal ("someone else may know the old passphrase"), which re-IDs. A recipient counts as removed when its `SlotId` is missing from the new core. | §9.4 |
| Invalid object IDs | Missing version-4 bits, or a derived-ID Kind with the wrong ID, means quarantine. | §7.1 |
| Hint rules | The exact .NET reading of NFKC and case-folding, character counting, edit distance and the bidi character set. | §6.3 |
| OpenPGP-less readers | They treat type-4 slots as unusable, with unverified identities, and refuse ChangeProtection while such slots exist. | §8.6 |
| Tree repair on open | Applied in the view; written at the next save by writers that implement merging. | §8.7 |
| Writer limits | Writers stay within the reader bounds and write 32-byte salts. | §6.2 |
| Empty passphrase | Writers reject an empty passphrase (zero characters). A whitespace-only passphrase is accepted. | §6.2 |
| Highest Lamport seen | Defined as device-local state, defaulting to the stored version's Lamport. | §10.2 |
| Catalog registry | The JSON carries a top-level `registry` array. | Catalog §4 |
| Catalog tests | Which component runs which catalog test. | Catalog §7 |

### 2026-12-07: clarifications found while implementing open and save

These answer questions the text left open. None of them changes the format's security model.

| Topic | Clarification | Section |
|---|---|---|
| Tree repair, depth | On each path, only the topmost folder deeper than 64 levels moves to the root; the depths below it are recounted. This makes the result deterministic. | §10.4 |
| Bad tombstone | A tombstone whose `PreviousKind` is zero or negative is malformed, and the object is quarantined. | §8.3 |
| Unknown Kinds in the tree | Objects of unknown Kinds keep their place in the folder tree by `Parent`; an orphaned one is shown at the root and reported like other objects moved to the root by repair. Cascade delete of a folder tombstones unknown-Kind descendants too. | §8.3, §10.4 |
| Device-state pruning | The time at which another device's state disappeared from the file is device-local state. A writer that has no such time does not prune that device's `Merged` entry. | §8.5 |
| Hint line breaks | Writers treat U+2028 and U+2029 as line breaks, so a hint containing them is rejected as multi-line. Readers are unchanged. | §6.3 |
| Empty elements | A writer omits an empty element only when it carries no unknown elements; otherwise it keeps the element so newer-writer data is not lost. | §4 |
| Quarantined objects and save | A save that would have to write a new version of a quarantined object (for example the writer's own device state, or a deleted-set shard it must extend) is refused. The quarantined object is replaced only with the user's consent. | §9.2, §11.2 |

### 2026-12-07: rulings on questions found while implementing open and save

These settle questions the text left open, and correct three entries of the previous table: the valid `PreviousKind` values, pruning `Merged` entries, and refusing saves over quarantined objects (now limited to content objects). None of them weakens the format's security model. The repair rule removes a way for a member to stop another device from saving.

| Topic | Ruling | Section |
|---|---|---|
| Repairing own state and shards | A writer never refuses to save because of its own device state or a deleted-set shard. It repairs them automatically, without consent, with an integrity alert. Only quarantined **content** objects need consent. | §9.2 step 0, §9.2a, §11.2 |
| Squatting at own state ID | An object of another Kind at the writer's own device-state ID is quarantined and repaired the same way. | §7.1, §9.2a |
| Device-state ID check | A Kind 6 object is valid only if its ID is derived from the `DeviceId` in its own `ObjectInfo`. Readers check this on open. | §7.1 |
| Heads digest and object count | They cover every object the device writes into the file, quarantined ones included, but not device-local side versions. | §8.5 |
| Shards on ordinary saves | A shard to which nothing is added is copied verbatim, never resealed. | §8.4 |
| Regenerated containers | The manifest and the writer's own device state are regenerated every save and don't preserve unknown elements. Future additions to them must be recomputable. | §4, §12 |
| Pinned slot context | The trust store pins `SlotContext` itself, not a hash of it. | §9.3 |
| Sorted repeated elements | Out-of-order or duplicate keys: `Corrupt` in the key block and manifest, `Tampered` in Kind 9, quarantine elsewhere. A deleted-set entry in the wrong shard counts the same. A second Kind 8 at another ID is quarantined, and the file opens. | §4, §7.1 |
| Unknown-data limit on shards | Applies to shards too; a shard over the limit is repaired, never a reason to refuse. | §4 |
| Trust-store update | It may be done by a different component than the file writer, after the atomic write succeeds. | §9.2 |
| Tombstone `PreviousKind` (correction) | Valid values are 1, 2, 3 or an unknown Kind (10 and above). Zero, negative and 4–9 are malformed. A mismatch with the previous version's Kind is a Kind change. | §8.3 |
| `Merged` pruning (correction) | A writer with no recorded disappearance time records one when it first notices the absence, and prunes 180 days later. | §8.5 |
| Orphans of unknown Kinds (wording) | Shown at the root without being changed, like other orphans. | §10.4 |

### 2026-12-07: moving off 256-bit elliptic curves (normative change)

This is a **normative change**, not a clarification. Format 4.0 had not been released, so no files need migrating, and the format stays 4.0.

Reason: in December 2026, public guidance told national-security users to move off every elliptic curve except P-384 and P-521, after undisclosed classical discoveries. No break has been published, but the format can't depend on Ed25519, X25519 or P-256 alone.

| Topic | Change | Section |
|---|---|---|
| Epoch keys and the key-block chain | Ed25519 is replaced by a composite of ML-DSA-65 and ECDSA P-384; both signatures must verify. `EpochVerifyKey` is 2,049 bytes, `LinkSignature` 3,405 bytes. Both keys are derived from the VDK. | §2, §5, §6.1, §6.5 |
| Chain cap and key-block size | At most 1,024 links (warning from 950); key block up to 8 MiB. | §3.1, §6.5, §9.4, §11.1 |
| ECDH slots | WrapAlg 2 allows only P-384 and P-521. | §6.2 |
| Hybrid device slots | New WrapAlg 3: ML-KEM-768 + ECDH (P-256 or P-384), secure while either holds. New device keys use it; P-256 hardware keys are allowed only here. The ML-KEM decapsulation key is stored encrypted under the OS keystore. | §6.2, §6.2a, §8.6, §9.4, §11.4 |
| X.509 recipients | RSA ≥ 3,072 or P-384/P-521; P-256 certificates are refused. | §9.4 |
| OpenPGP recipients | Encryption to RSA ≥ 3,072 or ECDH P-384/P-521 only; verified signatures need RSA ≥ 3,072 or ECDSA P-384/P-521, so Ed25519 and Curve25519 keys can't be recipients. | §6.4 |
| Attribution | SigAlg 2 (ECDSA P-256) retired; RSA signers need ≥ 3,072 bits. | §6.7 |
| Slot type 5 | Now reserved for a future post-quantum slot type. | §6.1 |
| Residual risks | R13 updated; new R21. | §15 |
| Decisions and tests | New decision O10; new T0, and T2/T3 updated. | §14, §16 |

### 2026-12-07: precision items for the move off 256-bit elliptic curves

These complete the previous entry. They add detail and correct claims; they don't change the construction.

| Topic | Change | Section |
|---|---|---|
| Post-quantum claim | A vault is quantum-resistant only if every slot is a passphrase or WrapAlg 3 slot, because epoch keys are derived from the VDK. The app shows this per vault and warns on classical recipients. | §15 R13 |
| Composite signature details | ML-DSA context string `"KeyLord v4 epoch link"`; ECDSA nonces per RFC 6979; ML-DSA and ML-KEM use the app's random source; `OS2IP` is big-endian. | §2, §5 |
| Lineage verification cost | Pin a lineage digest; verify only links after the pinned head; rate-limit re-validation. | §9.1, §9.3 |
| WrapAlg 3 in ECDH rules | Point validation applies to the ECDH part; automatic unlock allows WrapAlg 3; the `DeriveKeyFromHash` recipe for the hybrid; the device identity includes the ML-KEM key hash. | §6.2, §9.1, §9.3 |
| Hardware binding | P-384 hardware keys preferred; the ML-KEM wrapping key gets the same user-presence policy; the caveat is stated. | §11.4, §15 R10, R21 |
| Wording | Guidance reason not stated by the advisory; not CNSA 2.0; excluded OpenPGP key types listed; the cap's effect on re-founding. | §15 R5, R21, §14 O10 |
| Test vectors | T0 uses deterministic signatures; all key-block-dependent vectors are regenerated. | §16 |

### 2026-12-09: structured field values (normative change)

This is a **normative change**: a new field value kind. Format 4.0 had not been released, so it stays 4.0.

Reason: some entities consist of several values that belong together and differ in secrecy, such as an SSH key and its passphrase. This can't be added in a later 4.x version, because elements added there must be ignorable by older apps (§4), and ignorable elements may not carry secrets.

| Topic | Change | Section |
|---|---|---|
| Field values | New value kind `0x0015 Group`: 1–16 named parts, each holding one value of the existing kinds, with per-part secrecy defined by the catalog format | §8.1 |
| Order and limits | Parts sorted by raw `PartId` bytes; ≤ 16 parts and ≤ 256 KiB per group | §4, §11.1 |
| Test vectors | T5a covers groups | §16 |

### 2026-12-09: handling key material and derived plaintext

These add rules for how implementations handle the content that group values introduced, and settle related details. None of them changes the encrypted format.

| Topic | Change | Section |
|---|---|---|
| Derived plaintext | Search indexes, search history, previews and similar data are memory-only, or sealed like the pending change set and free of secrets. No vault content in logs or crash reports. | §11.4 |
| Key material | Parsed in memory with KDF limits; never imported into OS key stores; certificate listing reads certificate bags only. | §11.5 |
| Public keys | Derived from the private key, or checked against it, before use; mismatches flagged. Certificate/key exports check the pair. | §11.5 |
| Exports | Keep the key's own encryption; no passphrase in the same file. New residual risk R22. | §11.5, §15 |
| Malformed groups | Make the field unknown, not the record quarantined. | §8.1 |
| Group history and size | History entries only when a secret part changes; oldest group history dropped before exceeding the object limit. | §8.1 |
| Lineage digest | Computed over the link equality fields, not signatures; a mismatch triggers full verification, not a fork verdict. | §9.1, §9.3 |
| Wording | R11 updated; design constraint on references in groups; O10 punctuation. | §8.1, §14, §15 |

### 2026-12-09: public keys of encrypted keys, KDF limits per KDF, clipboard and attachments

| Topic | Change | Section |
|---|---|---|
| Public keys | Derived from the decrypted private key; the OpenSSH container's clear public key is never evidence on its own; if the key can't be decrypted, the public key is shown as unverified and actions ask first. | §11.5 |
| KDF limits | Limits per KDF (PBKDF2 and PKCS#12, bcrypt_pbkdf, scrypt), checked before derivation; other KDFs unsupported; unreadable values stay intact and exportable. | §11.5 |
| Attachments and clipboard | Opening an attachment uses an app-managed folder, emptied on lock, close and startup. Clipboard copies carry the OS markers that exclude them from history and cloud sync. R11 updated. | §11.4, §11.5, §15 |
| Lineage | Full verifications rate-limited per vault; a device never writes a key block whose lineage it hasn't fully verified at least once. | §9.1 |
| Group history | Public-key and certificate changes are kept in history; conflict copies trim history deterministically. | §8.1 |

### 2026-12-09: scrypt bound, clipboard, attachment folder, saves during verification, key-change log

| Topic | Change | Section |
|---|---|---|
| scrypt limit | Bounded by memory directly: p = 1 and 128 · r · N ≤ 128 MiB. The earlier bound allowed 1 GiB. | §11.5 |
| Lazy key derivation | Derivations happen on view or action only, cached per `change_id`. | §11.5 |
| Clipboard | macOS writes with `currentHostOnly` plus the concealed and transient markers; on desktops without a convention only auto-clear protects. R11 updated. | §11.4, §15 |
| Attachment folder | Per user, owner-only, non-roaming and non-synced location, random subfolders, sanitized names, indexing excluded, retried deletion. R11 updated. | §11.5, §15 |
| Saves during background verification | Saves wait until the key block's lineage is verified; that verification is never deferred by the rate limit; its result is cached per key-block digest, never per `LineageDigest`. | §9.1 |
| Key-change log | New record element `KeyChanges` (`0x0029`): compact old and new fingerprints of public-key and certificate changes, never trimmed. "A certificate" means the `certificate` and `chain` parts. | §8.1 |

### 2026-12-09: key-change log tightened (normative change)

**Normative change.** Format 4.0 had not been released, so it stays 4.0. `KeyChanges` (`0x0029`) is a critical element because its meaning is security-relevant (§4), so it can't be added in a 4.x minor version; earlier code that treats `0x0029` as an unknown critical tag must be updated.

| Topic | Change | Section |
|---|---|---|
| What is recorded | One `KeyChange` per key-bearing part that changes, is added or is removed, including whole fields added or deleted; `PartId` added; fingerprints optional for additions and removals | §8.1 |
| Fingerprints | Defined per part: the decoded SSH public-key blob, the DER certificate, the concatenated DER chain, or the stored bytes; never over passphrases | §8.1 |
| Order and limits | Appended order, never re-sorted; at most 64; copies never change the list; malformed entries quarantine the record | §4, §8.1, §11.1 |
| Trust | `KeyChanges` is a claim (R1); devices mark records whose key parts changed, and alert when the log doesn't match | §8.1, §11.5, §15 |
| Derivation cache | Keyed by exact inputs, never by `change_id`; public keys and outcomes only; discarded on lock | §11.4, §11.5 |
| KDF limits | BouncyCastle's own caps stated correctly; exact-integer comparison; scrypt N a power of two | §11.5 |
| Saves during verification | Edits reach the pending set before lock or close; failure options; "not syncing" state | §9.1, §15 R9 |
| Attachment folder | Fallback when `$XDG_RUNTIME_DIR` is unavailable | §11.5 |

### 2026-12-09: changed-key check by fingerprint

| Topic | Change | Section |
|---|---|---|
| Changed-key check | Compares fingerprints, not bytes; checks the log's continuity only for descendants, not for conflict winners; marked IDs mapped or dropped after re-ID; "stored form changed" wording allowed | §11.5 |
| Undecodable values | Fingerprinted over their stored bytes | §8.1 |
| Derivation cache | Caches only the derivation result; the comparison with the stored public key is made at view time | §11.5 |
| Saves during verification | Edits reach the pending set when the wait begins | §9.1 |
| Cross-reference and tests | §8.1 points to §11.5; T5a gains the matching cases | §8.1, §16 |

### 2026-12-09: rulings for implementing ChangeProtection and re-ID

These settle questions the text left open while planning the implementation. None of them weakens the security model; two prevent member-controlled values from leaking into repairs and history.

| Topic | Ruling | Section |
|---|---|---|
| Lineage digest layout | `"KLLDG4"` ‖ format_major ‖ vault_id ‖ the equality fields of each link, in order | §9.3 |
| T2 and T3 vectors | Produced with the X.509, device-key and OpenPGP slot mechanisms | §16 |
| `Introduced` | Omits all derived-ID objects (Kinds 5, 6, 8, 9) | §8.5 |
| "Canonical result Body" | The complete encoded `0x0002 Body` element, TLV header included | §10.3 |
| Rebuilt shards | Inputs are the old shards that contribute entries; only receiving numbers are rebuilt | §9.4a |
| Group rules | Out-of-order parts and over-limit part values make the field unknown; malformed groups don't count as unknown data | §8.1 |
| `KeyChange` | `ChangedAt`, `FieldId` and `PartId` are required | §8.1 |
| Repeatable group values | Matched as the same entity by any equal key-bearing fingerprint, then by order; the rest are added or removed | §8.1 |
| History and key changes | Written by the editing device from the stored version; History may be purged, `KeyChanges` only appended; history only for `history: true` fields | §8.1 |
| Repaired own state | `Counter` and `Lamport` never taken from the damaged version | §9.2a |
| Deleting quarantined objects | Removed and recorded in the deleted set, like chunks | §11.2 |
| ChangeProtection details | New core drops the old core's unknown elements; root and link unknown elements carried; header minor and flags kept; versions of Kinds 8 and 9 defined | §9.4 |
| Epoch warning | From the epoch about to be written ≥ 950 | §6.5 |
| Other devices' states under re-ID | New derived ID, mapped `change_id`, plaintext mapped in place | §9.4a |
| OpenSSH public-key parse | Exact tokenization and checks; anything else is undecodable | §8.1 |

### 2026-12-09: corrections to the implementation rulings

| Topic | Change | Section |
|---|---|---|
| Unsigned key-block data | Unknown elements at the key-block root and in links are capped at 64 KiB in total; ChangeProtection carries them only within that cap and never fails because of them; the hidden-data view lists them and ChangeProtection offers to purge them. R1 updated. | §4, §9.4, §15 |
| Rebuilt shards | `Ancestors` newest first by the total order, at most 32; "newest first" defined for every deterministic change with several inputs | §9.4a, §10.3 |
| Repaired own state | `Counter` uses the maximum of the trust store and every valid own version, including one over the unknown-data limit | §9.2a |
| Deleting quarantined objects | Content objects only; never derived-ID objects; no cascade to children; other devices are asked | §11.2 |
| Malformed groups | Re-emitted byte for byte, never re-sorted, including in copies | §8.1 |
| Matching repeatable group values | One to one by identity part (not `chain`); every pair compared part by part; same algorithm for the changed-key check; unknown fields have no key-bearing parts | §8.1, §11.5 |
| OpenSSH parse | Exact trimming, tokenization and strict base64 rules | §8.1 |
| Key values when editing | Only decodable key values are accepted, so pasted passwords never reach `KeyChanges` | §8.1 |
| Wording | Link equality covers the six fields of `LineageDigest`; `Introduced` coverage; history only for `history: true`, `KeyChanges` for all; T5a typo; T6 case added | §6.5, §8.1, §8.5, §16 |

### 2026-12-09: quarantined derived IDs at ChangeProtection, key-change chains, key-block cap

| Topic | Change | Section |
|---|---|---|
| Quarantined derived-ID objects | Dropped with the old derived IDs at ChangeProtection, without consent and without blocking; "at a derived ID" defined by the IDs the reader can compute | §9.4, §11.2 |
| Changed-key continuity | Followed as a chain of entries from the device's fingerprint to the newer one; only marked when the cap removed all of the device's entries | §11.5 |
| Key-block cap | Counts every ignorable root and link element with headers; `UnsupportedVersion` for a newer minor; future minors bound | §4, §12 |
| OpenSSH parse | Only the first SSH string is parsed; padding required | §8.1 |
| Key inputs | Editor and imports convert PuTTY, RFC 4716, `authorized_keys` options, PEM and PKCS#7; undecodable values go to a plain secret text field | §8.1; catalog §4.1 |

### 2026-12-09: shards at ChangeProtection, key-change paths, undecodable keys

| Topic | Change | Section |
|---|---|---|
| Quarantined shards at ChangeProtection | Repaired, then moved; other quarantined derived-ID objects dropped with an alert | §9.4 |
| Changed-key continuity | A path through the appended entries, each used at most once, instead of a greedy chain | §11.5 |
| Undecodable key values | Stored in the card's new `key_text` field (secret, with history); a change to it marks the record by in-memory comparison, never fingerprinted | §8.1, §11.5; catalog §5 |
| PuTTY keys | Converted only with the user's passphrase, within new Argon2 limits; never stored as `.ppk`; their clear public key is not evidence | §8.1, §11.5 |
| Deleted set and derived IDs | Row 5 never applies to derived IDs; quarantine options list "dropped" for derived IDs | §10.3, §11.2 |

### 2026-12-09: key-change procedure, salvaged entries, PuTTY details

| Topic | Change | Section |
|---|---|---|
| Changed-key continuity | One fixed, polynomial path procedure (latest-appended reachable entry first); fields over `maxCount` only marked | §11.5 |
| Salvaged deleted-set entries | Treated like merged entries: prompt, never silent; kept live and carried at ChangeProtection until decided | §8.4 |
| PuTTY keys | Unencrypted keys converted directly; passphrase interactive or in the user's import file; `Private-MAC` checked; PKCS#8 fallback; v2 derivation listed; ask before an Argon2 run over available memory | §8.1, §11.5 |
| Undecodable key values | Editor rejects (may offer `key_text`); imports move them to `key_text` | §8.1 |
| History trimming | Also drops oldest `key_text` history | §8.1 |

### 2026-12-09: key-field bound and PuTTY fallback strength

| Topic | Change | Section |
|---|---|---|
| Changed-key continuity | A field that isn't repeatable counts as `maxCount` 1 | §11.5 |
| PuTTY PKCS#8 fallback | Fixed at PBKDF2-HMAC-SHA256, 300,000 iterations, AES-256-CBC; the user is told the key's encryption changed | §8.1 |

### 2026-12-09: damaged shards and new entries under re-ID

| Topic | Change | Section |
|---|---|---|
| Re-ID inputs | A damaged shard is one input (damaged change ID; Lamport from valid versions; entries from the last valid version plus salvage); no intermediate repaired version; entries added at ChangeProtection contribute no inputs; a rebuilt shard with no inputs has Lamport 1 and no `Ancestors` | §9.4a |

### 2026-12-09: determinism of rebuilt and repaired shards

| Topic | Change | Section |
|---|---|---|
| Damaged re-ID inputs | Lamport and ChangedAt from the last valid version held, DeviceId nil; a damaged shard whose salvage adds nothing is replaced by the valid version as input | §9.4a |
| Rebuilt shard change ID | Also covers Lamport and ChangedAt | §9.4a |
| Identical shard entries | Converge on the greater version by the total order; no new change | §8.4, §10.3 |
| Repaired shard header | Random change ID, Lamport from valid versions + 1, the writer, now; `Ancestors` = damaged, then last valid | §9.2a |

### 2026-12-09: rebuilt shard change ID covers the whole header

| Topic | Change | Section |
|---|---|---|
| Rebuilt shard change ID | Covers SHA-256 of the canonical result `ObjectInfo` (Lamport, DeviceId, ChangedAt and `Ancestors` order) instead of Lamport and ChangedAt alone | §9.4a |

### 2026-12-09: closed header of rebuilt shards

| Topic | Change | Section |
|---|---|---|
| Rebuilt shard `ObjectInfo` | Exactly `Kind`, `Lamport`, `DeviceId`, `ChangedAt`, `Ancestors`; no `WriterVersion`; hashed as the complete element | §7.2, §9.4a |
| Minor versions | Deterministic changes never gain new `ObjectInfo` elements | §12 |

### 2026-12-09: closed header of unions and Kind 8 merges

| Topic | Change | Section |
|---|---|---|
| Deterministic merges | Unions and Kind 8 merges have the same closed `ObjectInfo` as rebuilt shards; no `WriterVersion` | §7.2, §10.3 |
| Minor versions | Never add, drop or change `ObjectInfo` elements in deterministic changes; carried elements stay unchanged | §12 |

### 2026-12-09: prompt resolutions

| Topic | Change | Section |
|---|---|---|
| Prompt resolutions | Not deterministic changes: random change IDs, no closed header; concurrent restores create two copies; an overridden "keep deleted" is reported | §10.3 |

### 2026-12-09: link from a restored object to its source

| Topic | Change | Section |
|---|---|---|
| Restores | A re-created object's first `Ancestors` entry names the restored version, so an overridden "keep deleted" and duplicate restores can be reported | §8.3, §10.3 |

### 2026-12-09: `RestoredFrom`

| Topic | Change | Section |
|---|---|---|
| Restores | New ignorable `ObjectInfo` element `0x8009 RestoredFrom` (ChangeRef) on every re-created object, carried unchanged by later versions; replaces the first-`Ancestors` link; re-created objects carry no `ConflictOf` | §7.2, §8.3, §10.3 |

### 2026-12-09: `RestoredFrom` wording

| Topic | Change | Section |
|---|---|---|
| `RestoredFrom` | Set only by a restore; covers deleted descendants; conflict copies and chunks never raise the notice or the duplicate flag | §7.2, §10.3 |

### 2026-12-09: restore wording

| Topic | Change | Section |
|---|---|---|
| Restores | §8.3 matches §10.3: deleted descendants are re-created, each with its own `RestoredFrom`; live children are re-parented | §8.3 |

### 2026-12-09: scope of the key-block unknown-data limit

| Topic | Change | Section |
|---|---|---|
| Key-block limit | The 64 KiB limit counts ignorable elements anywhere in the key block (root, `Core`, slots, the `Lineage` container, links, `Attribution`), outermost element only; opaque elements of unknown slot types don't count. ChangeProtection carries those outside `Core` within the limit | §4, §9.4, §12 |

### 2026-12-09: key-block limit and slots of unknown type

| Topic | Change | Section |
|---|---|---|
| Key-block limit | Ignorable elements inside slots of unknown type count too, so every version computes the same total; the rest of their payload is bounded by the key-block limit. R1 updated | §4, §15 |
| ChangeProtection | Unknown elements of the old `Attribution` are not carried over | §9.4 |

### 2026-12-09: device-state counter bounds

| Topic | Change | Section |
|---|---|---|
| `Counter` range | 0 … 2⁶²; out of range or a jump over 2²⁰ above the recorded value is quarantined; a writer at the cap stays there with an alert; equal at the cap is not a regression | §8.5, §10.6 |
| Missing own state | Written from the trust store and valid own versions, never restarted at 1 when either exists | §9.2a |

### 2026-12-09: faults inside groups

| Topic | Change | Section |
|---|---|---|
| Malformed groups | Unknown critical tags, wrong TLV types and §4 value-rule failures inside a `Group` make only that field unknown; the `Group` header itself must be valid | §8.1 |
| Unknown-data limit | Ignorable unknown elements inside a well-formed `Group` or `Part` count; a malformed group's bytes don't | §8.1 |

### 2026-12-09: logs of new records

| Topic | Change | Section |
|---|---|---|
| New records | Start with empty `KeyChanges` and `History`; caller-supplied logs ignored; the first version is the chain origin; conflict copies and re-created objects keep their source's logs; imports may fill `History` only | §8.1 |

### 2026-12-10: changed-key continuity as a multiset replay

| Topic | Change | Section |
|---|---|---|
| Changed-key continuity | Replaces the per-value path procedure: the appended entries are replayed in order over the multiset of the held version's fingerprints, each exactly once, and the result must equal the newer version's multiset. No pairing, no search; honest multi-edit histories of repeatable fields pass | §11.5, §16 |

### 2026-12-10: `ChangedAt` of rebuilt shards

| Topic | Change | Section |
|---|---|---|
| `ChangedAt` | Required in every `ObjectInfo`. A rebuilt shard whose inputs have none takes the new core's `Created` time, so it stays byte-identical on every device | §7.2, §9.4a, §10.3 |

### 2026-12-10: re-ID of unparseable plaintext; duplicate deleted-set entries

| Topic | Change | Section |
|---|---|---|
| Re-ID walk | Refs found by type in walked containers only; a container whose direct children don't parse structurally is left unchanged as a whole; value faults aren't structural; refs not 16 bytes long are left unchanged | §9.4a |
| Deleted-set entries | At most one per `ObjectId`; on conflict the greatest (`DeletedAt`, `FinalChangeId`) wins in merges, salvage and rebuilds; "adds entries" includes a replaced entry | §8.4 |

### 2026-12-10: weak Argon2 parameters at ChangeProtection

| Topic | Change | Section |
|---|---|---|
| Weak passphrase slots | A changed passphrase never keeps parameters below the writer minimum; a kept slot is raised when its passphrase is available, otherwise kept with a warning and an upgrade offer; never blocks | §9.4 |

### 2026-12-10: manifest `Revision`; terms

| Topic | Change | Section |
|---|---|---|
| Manifest `Revision` | Readers accept any value; a writer saturates at 2⁶³ − 1 and never refuses to save | §8.6 |
| Deleted-set tie-break under re-ID | Compares the mapped `FinalChangeId` | §8.4 |
| Terms | "Rebuilt shard" means a re-ID rebuild only; §9.2a "repairs" shards, and repaired shards carry `WriterVersion`. Pairing in §8.1 only produces `KeyChange` entries | §7.2, §8.1, §9.2a |

### 2026-12-10: re-ID catch-up, weak slots, changed-key replay

| Topic | Change | Section |
|---|---|---|
| Missed epochs | A device several epochs behind rebuilds its shards once, for the head epoch, with the head core's `Created` as the `ChangedAt` fallback; never for intermediate epochs | §9.4a |
| Weak passphrase slots | Every kept slot has its passphrase entered, so every weak slot is raised at ChangeProtection; the trust notice says the parameters were raised, never that the passphrase is unchanged | §9.3, §9.4 |
| Tests | T5a junk entry; T6 catch-up across two re-ID epochs; T8 raised parameters on `last_slot` | §16 |
| Changed-key replay | Pairs checked: every pair named by an entry and every key-bearing pair whose multiset differs; entries for non-key parts fail; "appended since" defined by the longest suffix that is a prefix; the `maxCount` exception is dropped | §11.5 |
| Wording | A structural fault at a group's header quarantines the record; `device_id` regeneration (§10.2) applies before the own-state maximum | §8.1, §9.2a |

### 2026-12-10: detecting another writer; catch-up `IdKey`

| Topic | Change | Section |
|---|---|---|
| Another writer | Detected when a valid own-state version is neither the last known own state nor a descendant of it; an unaccounted descendant is counted within the jump bound | §10.2 |
| Catch-up rebuild | KLRESH4 uses `IdKey` of the head epoch, whether or not the head re-IDed | §9.4a |

### 2026-12-10: replays are never another writer

| Topic | Change | Section |
|---|---|---|
| Another writer | Replays, older versions and versions whose `Counter` isn't above the device's recorded one are ignored, never taken as another writer | §10.2 |

### 2026-12-10: changed-key replay at the cap

| Topic | Change | Section |
|---|---|---|
| Changed-key replay | A newer list at 64 entries that keeps none of the device's own entries, including when the device's list is empty, is only marked, never alerted; partial overlaps are still checked | §11.5, §16 |

### 2026-12-10: T8 epoch jump

| Topic | Change | Section |
|---|---|---|
| Test vectors | T8's epoch-jump case is a 4-epoch jump (blocks) and a 3-epoch jump (doesn't), because a 4,000-epoch jump can't be built under the 1,024-epoch cap | §16 |
