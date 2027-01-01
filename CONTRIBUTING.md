# Contributing

Use disposable test keys and Solana devnet for network smoke tests. Keep secrets out of patches, fixtures and issue descriptions. Use the private process in [SECURITY.md](SECURITY.md) for vulnerability reports.

Before opening a pull request, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python scripts/scan-secrets.py
```

On Linux or WSL, also build the native program and run the LiteSVM suite via the commands in the [README](README.md) for program changes. Keep the public demo proof compatible. Describe any proposed wire change in [docs/PROTOCOL.md](docs/PROTOCOL.md), including versioning and migration. Include the checks you ran and note any validation that still needs to happen.
