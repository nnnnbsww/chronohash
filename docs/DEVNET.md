# Devnet acceptance — January 1, 2027 (UTC)

Only Solana devnet and disposable keys were used. The deployment and reads used `finalized`.

| Deployment | Result |
| --- | --- |
| Program ID | `CjCo7JNP2ZJ24fqdrNGyMtVBXoFNuKQ4ZP8fY2J4kopq` |
| Deployment transaction | `4ybA1djoGy3FRVxHoqTJ71yY5cujaYKBNWPEPYkzxDsCQYE2CocriScTiQaoSSbifingFLicaeTWt5B5SmGVpLe6` |
| Deployment slot | `539451100` |
| Upgrade authority | `none` |
| CLI / build | Solana CLI `4.5.2`; `cargo-build-sbf` `4.6.0`; `--arch v3` |
| Binary | 67,824 bytes; local build and finalized program dump were byte-identical, SHA-256 `1599361691ff84408db6a76258de4e0c34ba5058e0edc782e719d0a62b6d0116` |

## Hybrid: `examples/sample.txt`, ML-DSA-65 + Ed25519

```text
Notarization FINALIZED
Solana tx: 3Vaz5zgapinehCWAYsE2WFmy7mUw2BuBaizdNRMTr54DmD6Q1pehhpdHN62NYqbCgLp5mSr5eXow7UcDpx4AUgja
PDA account: DiSPXgUv8aXZGzNCQbTYbGTiUVrJdAZMFTfmrAFMDwM2
Slot: 539451299
Transaction fee: 5000 lamports (0.000005000 SOL)
Rent deposit: 638600 lamports (0.000638600 SOL)
Total cost: 643600 lamports (0.000643600 SOL)

ON-CHAIN VERIFICATION: VALID (finalized)
Trusted primary RPCs checked: 1
SPL Memo checked on 1 RPC(s)
Block time: 2027-01-01T11:13:03+00:00
Clock time: 2027-01-01T11:13:03+00:00
Signature time: 2027-01-01T11:13:02+00:00
Signature creation claim: before chain time
```

After changing only `state_anchor.bump` in a copy of the proof:

```text
Error: Verification failed: proof state_anchor PDA, bump or seed hash mismatch
Tampered verify exit: 1
```

## State-only and historical Memo

- State-only verification: `VALID (finalized)` from PDA `AZQpr8rgwuYkbNKGwzYNmpebAShRxawiiGyQJowTAnen`, slot `539451453`, Clock `2027-01-01T11:13:40Z`. The transaction locator is not checked in this mode.
- Historical Memo fixture in `examples/`: finalized verification succeeded at slot `529795371`, `2026-12-05T15:56:11Z`, without reusing the old secret keys.

The network rejected older sBPF v0/v2 program deployments. LiteSVM passed the sBPF v2 runtime test from the same source; that pinned simulator did not load the v3 deployable. Live devnet hybrid and state-only checks used v3. Archival fallback and RPC disagreement were exercised with local mocked endpoints; this run did not wait for devnet ledger history to be pruned.
