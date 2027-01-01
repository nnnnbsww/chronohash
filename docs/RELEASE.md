# v0.1.0 release preparation

**Status:** experimental, unaudited for mainnet. Memo-only, hybrid, and state-account verification ran on devnet. The PDA deployment, upgrade authority status, and hybrid acceptance evidence are recorded in [DEVNET.md](DEVNET.md).

- Project license: MIT (`LICENSE-MIT`).
- Run release preparation from WSL.
- Suggested repository description: “Post-quantum OpenPGP hash notarization and timestamp verification on Solana.”
- Suggested topics: `solana`, `openpgp`, `post-quantum`, `notarization`, `timestamping`, `rust`.
- After repository name and owner are confirmed, start a fresh repository from the cleaned working tree. Do not import the old history. If an existing repository or backup contains committed secrets, report and rotate them before any push.
- Enable secret scanning and push protection, Dependabot alerts, private vulnerability reporting, and main branch protection (require a PR and passing CI).
- Tag the first release `v0.1.0`. Disclose exactly which devnet modes were verified, and that mainnet is unaudited.
- Recheck package availability on crates.io before publishing. The binary is named `chronohash`; the workspace package names are `chronohash-anchor`, `chronohash-core`, and `chronohash-cli`.
