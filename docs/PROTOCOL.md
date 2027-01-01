# ChronoHash protocol v1

## Canonical statement and signature

The signed bytes are ASCII, with a trailing LF and no CR or BOM:

```text
chronohash:v1\nalg:<alg>\nhash:<h>\n
```

`alg` is `sha256` or `sha512`; `h` is the lowercase hex digest of the content. The signature is a binary detached OpenPGP signature made by a signing-enabled v4/v6 primary key. `fpr` is that actual key's uppercase hex fingerprint (40 or 64 hex characters); `ka` is the ChronoHash label for its public key algorithm. `sh` is the lowercase hex SHA-256 of the serialized binary signature packet. The OpenPGP packet authenticates the claimed creation time. The proof supplies the packet, and the verifier checks those bytes against `sh` before verifying the signature.

## SPL Memo and proof

An SPL Memo v2 instruction writes compact UTF-8 JSON; no field has changed from v1. Example shown with symbolic values:

```json
{"v":1,"p":"chronohash","alg":"sha256","h":"<h>","fpr":"<fpr>","ka":"ml-dsa65-ed25519","sh":"<sh>"}
```

The verifier recognizes the official v1 and v2 SPL Memo program IDs. It requires a successful, finalized transaction and exactly one Memo instruction across the top level and recorded inner instructions. Missing inner instruction metadata, a second memo, or differing RPC results are verification failures.

The portable JSON proof uses the existing fields:

| Field | Meaning |
| --- | --- |
| `version`, `memo` | Proof version `1`; the expected memo object (also present in state-only proofs). |
| `cluster`, `rpc_url` | Claimed cluster; RPC URL hint (may be empty). A trusted endpoint and expected genesis are supplied independently. |
| `tx_signature`, `slot`, `block_time` | Base58 transaction locator, finalized slot, and epoch seconds or null. For memo-only proofs `block_time` is RPC `blockTime`; for PDA proofs it is the stored `Clock::unix_timestamp`. In state-only mode the transaction locator is not authenticated by the PDA. |
| `pgp_signature_b64` | Standard base64 of the binary signature; the authoritative packet. |
| `pgp_signature_armored`, `pgp_public_key_armored` | Optional human-readable signature and optional public certificate. Use an independently trusted, current certificate for identity and revocation checks. |
| `persistence` | `memo_only` (including omission), `state_account`, or `hybrid`. |
| `state_anchor` | Required for `state_account`/`hybrid`: `program_id`, `account_pubkey`, `bump`, `seed_hash_hex`. Omitted for `memo_only`. |
| `archive_rpcs`, `external_anchors` | Optional archive URL hints and reserved `{kind, locator}` objects. The verifier never contacts these automatically. |

For hybrid verification, the memo transaction must include the exact top-level `create_record` instruction and share the PDA's creation slot. RPC `blockTime` and the on-chain `Clock` estimate are reported separately. Memo-only and hybrid verification may need an archive RPC when transaction history is pruned.

## PDA and create instruction

```text
seed_hash = SHA256(ASCII("chronohash:pda:v1:" || alg || ":" || h || ":" || fpr || ":" || sh))
seeds     = [ASCII("chronohash"), seed_hash]
address, bump = Solana find_program_address(seeds, trusted_program_id)
```

`seed_hash_hex` is lowercase hex of the 32 seed bytes. This intentionally replaces the old **reserved, undeployed** derivation, which omitted `sh`. Distinct detached signature packets over the same content now produce distinct records. No memo-only migration is needed. A proof containing an address derived from the old reservation is rejected; re-stamp it with a supported deployment. Re-stamping records a new slot and timestamp.

The sole instruction data is `0x00 | alg_id | hash_len | fpr_len | raw_h | raw_fpr | raw_sh[32]`. The three accounts, in order, are the writable signing payer, writable record PDA, and read-only System Program. The native program validates the data and PDA, creates the rent-exempt account with a signed System Program CPI, and writes the record with the current `Clock`. It rejects an existing account. The program is not an OpenPGP verifier: anyone can pay to register a commitment, and off-chain verification establishes whether the signature matches.

## StateRecord binary layout

| Offset | Bytes | Field |
| --- | ---: | --- |
| 0 | 4 | ASCII `CHSH` |
| 4 | 1 | Version `1` |
| 5 | 1 | Algorithm `1` = SHA-256, `2` = SHA-512 |
| 6 | 1 | Hash length (`32` or `64`, matching algorithm) |
| 7 | 1 | Fingerprint length (`20` or `32`) |
| 8 | 8 | Clock slot, unsigned little endian |
| 16 | 8 | Clock Unix seconds, signed little endian |
| 24 | 32 | Raw `sh` |
| 56 | 32 or 64 | Raw `h` |
| 56 + hash length | 20 or 32 | Raw `fpr` |

No trailing bytes are allowed. The verifier requires the derived address, bump, seed hash, owner, commitment fields, slot and timestamp to match. A writable program upgrade authority can still replace the program's behavior.

## Versioning

A wire change to the memo, canonical statement, proof schema or deployed account semantics needs a new version/domain as applicable, separate decoding rules and explicit migration guidance. Old evidence is interpreted under its original version. A new stamp cannot preserve the old stamp's timestamp.
