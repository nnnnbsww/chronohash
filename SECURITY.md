# Security policy

ChronoHash is experimental and unaudited. Use devnet and disposable keys for testing. Do not rely on this release as your sole source of legal, financial or archival evidence.

Report vulnerabilities privately using **Security → Report a vulnerability** in this project's GitHub repository once private reporting is enabled. If it is not yet available, ask a maintainer privately for a reporting channel before sharing details. Include affected versions, the steps to reproduce, and the impact. Do not open a public issue for an unfixed vulnerability or send any private key or passphrase.

Never commit secret OpenPGP exports, Solana keypairs, wallet files, passphrases, credentials or `.env` files. Prefer a protected directory outside the repository. If a key was ever committed or shared, treat it as exposed and rotate it; deleting a working-tree copy does not erase it from history. The historical devnet demo signing and wallet keys must not be reused.

Verifiers should obtain the public certificate, RPC URLs and program ID through trusted channels. Fetch a current certificate to learn about revocations. Keep program upgrade keys separate from test fee payers; an upgrade authority can change program behavior and must be part of the verifier's trust decision.
