use std::cmp::Ordering;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::{DateTime, Local, Utc};
use clap::{Parser, Subcommand};
use solana_sdk::native_token::LAMPORTS_PER_SOL;
use solana_sdk::signature::{Keypair, Signer, read_keypair_file};
use zeroize::Zeroizing;

use chronohash_core::hash::{HashAlg, hash_file, normalize_hex_hash};
use chronohash_core::pgp_signer::{
    KeyProfile, generate_signing_key, parse_secret_key, sign_statement,
};
use chronohash_core::protocol::{
    ExternalAnchor, MemoPayload, PROTOCOL_VERSION, PersistenceMode, ProofFile,
    build_canonical_statement,
};
use chronohash_core::solana_client::{
    ClusterConfig, fetch_memo_transaction, get_balance, request_airdrop, send_stamp,
};
use chronohash_core::verify::{VerificationOptions, verify_notarization, verify_offline_proof};

#[derive(Parser)]
#[command(
    name = "chronohash",
    version,
    about = "Notarize OpenPGP-signed hashes on Solana via SPL Memo (with PQC support)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage Solana fee-payer wallet keypairs
    Wallet {
        #[command(subcommand)]
        action: WalletCommands,
    },
    /// Manage OpenPGP (rPGP) signing keys (classical & post-quantum hybrid)
    Pgp {
        #[command(subcommand)]
        action: PgpCommands,
    },
    /// Sign a file or hash with OpenPGP and notarize the commitment on Solana
    Stamp {
        /// File to hash and notarize (mutually exclusive with --hash)
        #[arg(long, conflicts_with = "hash")]
        file: Option<PathBuf>,
        /// Pre-computed hex hash to notarize (mutually exclusive with --file)
        #[arg(long, conflicts_with = "file")]
        hash: Option<String>,
        /// Hash algorithm (sha256 or sha512)
        #[arg(long, default_value = "sha256")]
        alg: String,
        /// Path to OpenPGP secret key (.asc or .gpg)
        #[arg(long)]
        pgp_key: PathBuf,
        /// Environment variable holding the OpenPGP passphrase; encrypted keys otherwise prompt
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Path to Solana payer keypair JSON file
        #[arg(long)]
        keypair: PathBuf,
        /// Solana cluster (devnet, testnet, mainnet-beta, localnet, or custom RPC URL)
        #[arg(long, default_value = "devnet")]
        cluster: String,
        /// Override the stamping RPC URL while keeping the selected cluster
        #[arg(long)]
        rpc_url: Option<String>,
        /// Expected genesis hash (required on custom/local clusters)
        #[arg(long)]
        genesis_hash: Option<String>,
        /// Deployed ChronoHash program ID (required for state-account or hybrid)
        #[arg(long)]
        program_id: Option<String>,
        /// Output path for the notarization proof JSON file
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Embed the ASCII-armored public key into the proof file
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        embed_pubkey: bool,
        /// Persistence strategy (memo-only | state-account | hybrid).
        /// state-account/hybrid require a deployed ChronoHash PDA program (anti-pruning AccountsDB).
        #[arg(long, default_value = "memo-only")]
        persistence: String,
        /// Optional public archival RPC hints to include in the proof
        #[arg(long = "archive-rpc")]
        archive_rpcs: Vec<String>,
        /// Optional external anchor pointer in `<kind>:<locator>` form (e.g. `arweave:<tx>` or `old-faithful:<cid>`)
        #[arg(long = "external-anchor")]
        external_anchors: Vec<String>,
    },
    /// Verify a notarization proof against the target file/hash, OpenPGP public key, and Solana chain
    Verify {
        /// File to verify (mutually exclusive with --hash)
        #[arg(long, conflicts_with = "hash")]
        file: Option<PathBuf>,
        /// Pre-computed hex hash to verify (mutually exclusive with --file)
        #[arg(long, conflicts_with = "file")]
        hash: Option<String>,
        /// Path to the `.chronohash.json` proof file
        #[arg(long)]
        proof: PathBuf,
        /// Path to OpenPGP public key (.asc or .gpg). If omitted, uses the embedded key in proof (less trusted).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Expected cluster (defaults to the proof's cluster claim)
        #[arg(long)]
        cluster: Option<String>,
        /// Trusted Solana RPC URL (repeat to cross-check independent endpoints)
        #[arg(long, required_unless_present = "offline", conflicts_with = "offline")]
        rpc_url: Vec<String>,
        /// Expected genesis hash for custom/local clusters
        #[arg(long, conflicts_with = "offline")]
        genesis_hash: Option<String>,
        /// Independently trusted ChronoHash program ID for PDA verification
        #[arg(long, conflicts_with = "offline")]
        program_id: Option<String>,
        /// Additional archival RPC URLs to try if the primary RPC has pruned this transaction
        #[arg(long = "archive-rpc", conflicts_with = "offline")]
        archive_rpcs: Vec<String>,
        /// Skip Solana RPC check and only verify local cryptographic proof
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
    /// Inspect an on-chain ChronoHash Solana Memo transaction
    Inspect {
        /// Solana transaction signature (base58)
        #[arg(long)]
        tx: String,
        /// Solana cluster (devnet, testnet, mainnet-beta, localnet, or custom RPC URL)
        #[arg(long, default_value = "devnet")]
        cluster: String,
    },
}

#[derive(Subcommand)]
enum WalletCommands {
    /// Generate a new Solana keypair JSON file
    Init {
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Replace an existing wallet file
        #[arg(long)]
        force: bool,
    },
    /// Show Solana wallet public key and balance
    Balance {
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long, default_value = "devnet")]
        cluster: String,
    },
    /// Request SOL airdrop on devnet/testnet/localnet
    Airdrop {
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long, default_value = "devnet")]
        cluster: String,
        /// Amount of SOL to request
        #[arg(long, default_value_t = 1.0)]
        sol: f64,
    },
}

#[derive(Subcommand)]
enum PgpCommands {
    /// Generate an OpenPGP signing keypair (ed25519-v4, ed25519-v6, ml-dsa65-ed25519, ml-dsa87-ed448, slh-dsa-128s)
    Keygen {
        /// User ID, e.g. "Alice <alice@example.com>"
        #[arg(long)]
        uid: String,
        /// Key profile: ed25519-v4 | ed25519-v6 | ml-dsa65-ed25519 (pqc) | ml-dsa87-ed448 | slh-dsa-128s
        #[arg(long, default_value = "ml-dsa65-ed25519")]
        profile: String,
        /// Environment variable holding the passphrase
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Read a new passphrase from the terminal without echoing it
        #[arg(long, conflicts_with = "passphrase_env")]
        prompt_passphrase: bool,
        /// Output path for secret key (.asc)
        #[arg(long)]
        secret_out: PathBuf,
        /// Output path for public key (.asc)
        #[arg(long)]
        public_out: PathBuf,
        /// Replace an existing secret key file
        #[arg(long)]
        force: bool,
    },
}

fn format_block_time(ts: Option<i64>) -> String {
    match ts.and_then(|s| DateTime::<Utc>::from_timestamp(s, 0)) {
        Some(utc) => {
            let local: DateTime<Local> = utc.with_timezone(&Local);
            format!("{} (local: {})", utc.to_rfc3339(), local.to_rfc3339())
        }
        None => "unavailable".to_string(),
    }
}

fn resolve_target_hash(alg: HashAlg, file: Option<&Path>, hash: Option<&str>) -> Result<String> {
    match (file, hash) {
        (Some(p), None) => hash_file(alg, p).with_context(|| format!("hash file {}", p.display())),
        (None, Some(h)) => normalize_hex_hash(alg, h).map_err(Into::into),
        _ => bail!("exactly one of --file or --hash must be provided"),
    }
}

fn passphrase(variable: Option<&str>, prompt: Option<&str>) -> Result<Option<Zeroizing<String>>> {
    let value = if let Some(variable) = variable {
        std::env::var(variable).context("could not read the passphrase environment variable")?
    } else if let Some(prompt) = prompt {
        rpassword::prompt_password(prompt)?
    } else {
        return Ok(None);
    };
    let value = Zeroizing::new(value);
    if value.is_empty() {
        bail!("an empty passphrase is not allowed when a passphrase is requested");
    }
    Ok(Some(value))
}

fn write_private(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let mut temp = builder
        .prefix(".chronohash-")
        .suffix(".keypair.json")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    let saved = if force {
        temp.persist(path)
    } else {
        temp.persist_noclobber(path)
    };
    saved.with_context(|| {
        format!(
            "save secret file {} (use --force to replace it)",
            path.display()
        )
    })?;
    Ok(())
}

fn print_lamports(label: &str, lamports: u64) {
    println!(
        "  {label}: {lamports} lamports ({}.{:09} SOL)",
        lamports / LAMPORTS_PER_SOL,
        lamports % LAMPORTS_PER_SOL
    );
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Wallet { action } => match action {
            WalletCommands::Init { out, force } => {
                let kp = Keypair::new();
                let key_bytes = Zeroizing::new(kp.to_bytes());
                let json = Zeroizing::new(serde_json::to_vec(key_bytes.as_slice())?);
                write_private(&out, &json, force)?;
                println!("Generated Solana wallet: {}", kp.pubkey());
                println!("Saved keypair to: {}", out.display());
            }
            WalletCommands::Balance { keypair, cluster } => {
                let kp = read_keypair_file(&keypair)
                    .map_err(|e| anyhow::anyhow!("read keypair failed: {e}"))?;
                let cfg = ClusterConfig::from_name_or_url(&cluster);
                let lamports = get_balance(&cfg, &kp.pubkey())?;
                println!("Wallet:  {}", kp.pubkey());
                println!("Cluster: {} ({})", cfg.name, cfg.rpc_url);
                println!(
                    "Balance: {:.9} SOL ({} lamports)",
                    lamports as f64 / LAMPORTS_PER_SOL as f64,
                    lamports
                );
            }
            WalletCommands::Airdrop {
                keypair,
                cluster,
                sol,
            } => {
                let kp = read_keypair_file(&keypair)
                    .map_err(|e| anyhow::anyhow!("read keypair failed: {e}"))?;
                let cfg = ClusterConfig::from_name_or_url(&cluster);
                let lamports = (sol * LAMPORTS_PER_SOL as f64) as u64;
                println!(
                    "Requesting {sol} SOL airdrop on {} for {}...",
                    cfg.name,
                    kp.pubkey()
                );
                let sig = request_airdrop(&cfg, &kp.pubkey(), lamports)?;
                let balance = get_balance(&cfg, &kp.pubkey())?;
                println!("Airdrop tx: {}", sig);
                if let Some(url) = cfg.explorer_tx_url(&sig) {
                    println!("Explorer:   {url}");
                }
                println!(
                    "Balance:    {:.9} SOL",
                    balance as f64 / LAMPORTS_PER_SOL as f64
                );
            }
        },

        Commands::Pgp { action } => match action {
            PgpCommands::Keygen {
                uid,
                profile,
                passphrase_env,
                prompt_passphrase,
                secret_out,
                public_out,
                force,
            } => {
                if secret_out == public_out || public_out.symlink_metadata().is_ok() {
                    bail!("public output must be a distinct path that does not exist");
                }
                let key_profile = KeyProfile::parse(&profile)?;
                let passphrase = passphrase(
                    passphrase_env.as_deref(),
                    prompt_passphrase.then_some("New OpenPGP passphrase: "),
                )?;
                let generated = generate_signing_key(
                    &uid,
                    key_profile,
                    passphrase.as_ref().map(|p| p.as_str()),
                )?;
                let secret = Zeroizing::new(generated.secret_key_armored);
                write_private(&secret_out, secret.as_bytes(), force)?;
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&public_out)?
                    .write_all(generated.public_key_armored.as_bytes())?;
                println!("Generated OpenPGP keypair");
                println!(
                    "  Profile:     {} (PQC: {})",
                    key_profile.as_str(),
                    generated.is_pqc
                );
                println!("  Algorithm:   {}", generated.algorithm);
                println!("  Fingerprint: {}", generated.fingerprint);
                println!("  Secret key:  {}", secret_out.display());
                println!("  Public key:  {}", public_out.display());
            }
        },

        Commands::Stamp {
            file,
            hash,
            alg,
            pgp_key,
            passphrase_env,
            keypair,
            cluster,
            rpc_url,
            genesis_hash,
            program_id,
            out,
            embed_pubkey,
            persistence,
            archive_rpcs,
            external_anchors,
        } => {
            let persistence_mode = PersistenceMode::parse(&persistence)?;
            if persistence_mode != PersistenceMode::MemoOnly && program_id.is_none() {
                bail!("state-account and hybrid persistence require --program-id");
            }
            if out.symlink_metadata().is_ok() {
                bail!("proof output already exists: {}", out.display());
            }

            let parsed_external_anchors: Vec<ExternalAnchor> = external_anchors
                .into_iter()
                .map(|raw| {
                    let (kind, locator) = raw.split_once(':').with_context(|| {
                        format!("invalid --external-anchor '{raw}', expected '<kind>:<locator>'")
                    })?;
                    Ok(ExternalAnchor {
                        kind: kind.to_string(),
                        locator: locator.to_string(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;

            let hash_alg = HashAlg::parse(&alg)?;
            let target_hash = resolve_target_hash(hash_alg, file.as_deref(), hash.as_deref())?;

            let sec_bytes = Zeroizing::new(
                fs::read(&pgp_key)
                    .with_context(|| format!("read pgp secret key {}", pgp_key.display()))?,
            );
            let secret_key = parse_secret_key(&sec_bytes)?;
            let passphrase = passphrase(
                passphrase_env.as_deref(),
                secret_key
                    .primary_key
                    .secret_params()
                    .is_encrypted()
                    .then_some("OpenPGP passphrase: "),
            )?;

            let statement = build_canonical_statement(hash_alg.as_str(), &target_hash);
            let sig_artifact = sign_statement(
                &secret_key,
                passphrase.as_ref().map(|p| p.as_str()),
                &statement,
            )?;

            let memo = MemoPayload::new(
                hash_alg.as_str(),
                &target_hash,
                &sig_artifact.fingerprint,
                &sig_artifact.key_algorithm,
                &sig_artifact.signature_sha256,
            );
            let payer = read_keypair_file(&keypair)
                .map_err(|e| anyhow::anyhow!("read solana keypair failed: {e}"))?;
            let mut cluster_cfg = ClusterConfig::from_name_or_url(&cluster);
            if let Some(url) = rpc_url {
                cluster_cfg.rpc_url = url;
            }

            println!(
                "Submitting ChronoHash {persistence} stamp to {}...",
                cluster_cfg.name
            );
            let record = send_stamp(
                &cluster_cfg,
                &payer,
                &memo,
                persistence_mode,
                program_id.as_deref(),
                genesis_hash.as_deref(),
            )?;

            let proof = ProofFile {
                version: PROTOCOL_VERSION,
                cluster: cluster_cfg.name.clone(),
                rpc_url: if cluster_cfg.name == "custom" {
                    String::new()
                } else {
                    ClusterConfig::from_name_or_url(&cluster_cfg.name).rpc_url
                },
                tx_signature: record.signature.clone(),
                slot: record.slot,
                block_time: record.block_time,
                memo,
                pgp_signature_b64: BASE64_STD.encode(&sig_artifact.raw_signature_bytes),
                pgp_signature_armored: Some(sig_artifact.armored_signature),
                pgp_public_key_armored: if embed_pubkey {
                    Some(sig_artifact.public_key_armored)
                } else {
                    None
                },
                persistence: persistence_mode,
                state_anchor: record.state_anchor,
                archive_rpcs,
                external_anchors: parsed_external_anchors,
            };

            let parent = out
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut pending = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer_pretty(&mut pending, &proof)?;
            pending
                .persist_noclobber(&out)
                .with_context(|| format!("save proof {}", out.display()))?;

            println!("Notarization FINALIZED");
            println!("  Content hash ({}): {}", hash_alg.as_str(), target_hash);
            println!("  PGP fingerprint:  {}", sig_artifact.fingerprint);
            println!("  PGP algorithm:    {}", sig_artifact.key_algorithm);
            println!("  Signature SHA256: {}", sig_artifact.signature_sha256);
            println!("  Solana tx:        {}", record.signature);
            println!("  Slot:             {}", record.slot);
            let time_label = if let Some(anchor) = &proof.state_anchor {
                println!("  PDA account:      {}", anchor.account_pubkey);
                println!("  Program ID:       {}", anchor.program_id);
                "Clock time"
            } else {
                "Block time"
            };
            println!("  {time_label}: {}", format_block_time(record.block_time));
            print_lamports("Transaction fee", record.fee);
            print_lamports("Rent deposit", record.rent);
            print_lamports("Total cost", record.fee + record.rent);
            if let Some(url) = cluster_cfg.explorer_tx_url(&record.signature) {
                println!("  Explorer:         {url}");
            }
            println!("  Proof written to: {}", out.display());
        }

        Commands::Verify {
            file,
            hash,
            proof,
            pubkey,
            cluster,
            rpc_url,
            genesis_hash,
            program_id,
            archive_rpcs,
            offline,
        } => {
            let proof_text = fs::read_to_string(&proof)
                .with_context(|| format!("read proof file {}", proof.display()))?;
            let proof_file: ProofFile = serde_json::from_str(&proof_text)?;

            let hash_alg = HashAlg::parse(&proof_file.memo.alg)?;
            let target_hash = resolve_target_hash(hash_alg, file.as_deref(), hash.as_deref())?;

            let pubkey_bytes = match pubkey {
                Some(path) => fs::read(&path)
                    .with_context(|| format!("read pgp public key {}", path.display()))?,
                None => {
                    if let Some(embedded) = &proof_file.pgp_public_key_armored {
                        eprintln!(
                            "Warning: --pubkey not provided; using public key embedded in proof file. Verify fingerprint against a trusted source!"
                        );
                        embedded.as_bytes().to_vec()
                    } else {
                        bail!(
                            "--pubkey is required because proof file does not embed a public key"
                        );
                    }
                }
            };

            if offline {
                let (fpr, alg) = verify_offline_proof(&target_hash, &proof_file, &pubkey_bytes)?;
                println!("OFFLINE VERIFICATION: VALID (Solana chain not queried)");
                println!("  Content hash ({}): {}", proof_file.memo.alg, target_hash);
                println!("  PGP fingerprint:  {}", fpr);
                println!("  PGP algorithm:    {}", alg);
                println!("  Claimed tx:       {}", proof_file.tx_signature);
            } else {
                if !proof_file.rpc_url.is_empty() || !proof_file.archive_rpcs.is_empty() {
                    eprintln!(
                        "Warning: RPC URLs in the proof are untrusted hints and were ignored."
                    );
                }
                let report = verify_notarization(
                    &target_hash,
                    &proof_file,
                    &pubkey_bytes,
                    &VerificationOptions {
                        rpc_urls: &rpc_url,
                        archive_rpcs: &archive_rpcs,
                        cluster: cluster.as_deref(),
                        genesis_hash: genesis_hash.as_deref(),
                        program_id: program_id.as_deref(),
                    },
                )?;
                println!("ON-CHAIN VERIFICATION: VALID (finalized)");
                if let Some(anchor) = &report.state_anchor {
                    println!("  Program ID:       {}", anchor.program_id);
                    println!("  PDA account:      {}", anchor.account_pubkey);
                }
                println!(
                    "  Trusted primary RPCs checked: {}",
                    report.primary_rpc_count
                );
                if report.memo_verified {
                    println!("  SPL Memo checked on {} RPC(s)", report.memo_rpc_count);
                    println!(
                        "  Block time:       {}",
                        format_block_time(report.memo_block_time)
                    );
                }
                println!(
                    "  Content hash ({}): {}",
                    report.hash_algorithm, report.content_hash
                );
                println!("  PGP fingerprint:  {}", report.signer_fingerprint);
                println!("  PGP algorithm:    {}", report.key_algorithm);
                println!("  Signature SHA256: {}", report.signature_sha256);
                println!("  Cluster:          {}", report.cluster);
                let tx_label = if report.memo_verified {
                    "Solana tx"
                } else {
                    "Claimed tx (not checked)"
                };
                println!("  {tx_label}: {}", report.tx_signature);
                println!("  Slot:             {}", report.slot);
                if report.state_anchor.is_some() {
                    println!(
                        "  Clock time:       {}",
                        format_block_time(report.chain_time)
                    );
                }
                println!(
                    "  Signature time:   {}",
                    format_block_time(Some(report.signature_created_at))
                );
                let order = match report.signature_time_order {
                    Some(Ordering::Less) => "before chain time",
                    Some(Ordering::Equal) => "same second as chain time",
                    Some(Ordering::Greater) => {
                        "after chain time (check clock skew or signer timestamp)"
                    }
                    None => "chain time unavailable",
                };
                println!("  Signature creation claim: {order}");
            }
        }

        Commands::Inspect { tx, cluster } => {
            let cfg = ClusterConfig::from_name_or_url(&cluster);
            let record = fetch_memo_transaction(&cfg, &tx)?;
            println!("On-chain ChronoHash Memo");
            println!("  Cluster:          {} ({})", cfg.name, cfg.rpc_url);
            println!("  Transaction:      {tx}");
            println!("  Slot:             {}", record.slot);
            println!(
                "  Block time:       {}",
                format_block_time(record.block_time)
            );
            if let Some(url) = cfg.explorer_tx_url(&tx) {
                println!("  Explorer:         {url}");
            }
            println!(
                "  Protocol:         {} v{}",
                record.payload.p, record.payload.v
            );
            println!(
                "  Content hash ({}): {}",
                record.payload.alg, record.payload.h
            );
            println!("  PGP fingerprint:  {}", record.payload.fpr);
            println!("  PGP algorithm:    {}", record.payload.ka);
            println!("  Signature SHA256: {}", record.payload.sh);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_output_requires_force_to_replace_existing_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output.sec.asc");
        write_private(&path, b"first fixture", false).unwrap();
        assert!(write_private(&path, b"second fixture", false).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first fixture");
        write_private(&path, b"second fixture", true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
