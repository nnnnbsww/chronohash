use std::{cmp::Ordering, collections::HashSet, str::FromStr};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use solana_sdk::signature::Signature;

use crate::error::{ChronoHashError, Result};
use crate::hash::{HashAlg, hash_bytes, normalize_hex_hash};
use crate::pgp_signer::{VerifiedSignature, parse_public_key, verify_detached_signature};
use crate::protocol::{
    PROTOCOL_VERSION, PersistenceMode, ProofFile, StateAnchorInfo, StateRecord,
    build_canonical_statement,
};
use crate::solana_client::{
    OnChainMemoRecord, anchor_for, check_genesis, expected_genesis, fetch_finalized_transaction,
    fetch_state_record, finalized_client,
};

#[derive(Debug, Default)]
pub struct VerificationOptions<'a> {
    pub rpc_urls: &'a [String],
    pub archive_rpcs: &'a [String],
    pub cluster: Option<&'a str>,
    pub genesis_hash: Option<&'a str>,
    pub program_id: Option<&'a str>,
}

#[derive(Debug)]
pub struct VerificationReport {
    pub content_hash: String,
    pub hash_algorithm: String,
    pub signer_fingerprint: String,
    pub key_algorithm: String,
    pub signature_sha256: String,
    pub tx_signature: String,
    pub slot: u64,
    /// On-chain Clock for PDA proofs, or RPC blockTime for memo-only proofs.
    pub chain_time: Option<i64>,
    pub memo_block_time: Option<i64>,
    pub signature_created_at: i64,
    pub signature_time_order: Option<Ordering>,
    pub cluster: String,
    pub state_anchor: Option<StateAnchorInfo>,
    pub memo_verified: bool,
    pub primary_rpc_count: usize,
    pub memo_rpc_count: usize,
}

/// Verify using endpoints and, for PDA proofs, a program ID chosen by the verifier.
/// URLs and program identity in the proof never select trust roots.
pub fn verify_notarization(
    expected_hash_hex: &str,
    proof: &ProofFile,
    public_key_bytes: &[u8],
    options: &VerificationOptions<'_>,
) -> Result<VerificationReport> {
    if options.rpc_urls.is_empty() {
        return Err(failed("provide at least one trusted --rpc-url"));
    }
    let signature = verify_proof_signature(expected_hash_hex, proof, public_key_bytes)?;
    let cluster = options.cluster.unwrap_or(&proof.cluster);
    if cluster != proof.cluster {
        return Err(failed(
            "proof cluster does not match the verifier's expected cluster",
        ));
    }
    let genesis = expected_genesis(cluster, options.genesis_hash)?;
    Signature::from_str(&proof.tx_signature)
        .map_err(|_| failed("invalid proof transaction signature"))?;
    let anchor = match (proof.persistence, proof.state_anchor.as_ref()) {
        (PersistenceMode::MemoOnly, None) => None,
        (PersistenceMode::StateAccount | PersistenceMode::Hybrid, Some(anchor)) => {
            let program = options
                .program_id
                .ok_or_else(|| failed("PDA verification requires a trusted --program-id"))?;
            if anchor.program_id != program {
                return Err(failed(
                    "proof state_anchor program_id does not match trusted program ID",
                ));
            }
            if anchor_for(program, &proof.memo)? != *anchor {
                return Err(failed("proof state_anchor PDA, bump or seed hash mismatch"));
            }
            Some(anchor)
        }
        _ => {
            return Err(failed(
                "proof persistence and state_anchor are inconsistent",
            ));
        }
    };

    let needs_memo = proof.persistence != PersistenceMode::StateAccount;
    let mut seen = HashSet::new();
    let mut state = None::<StateRecord>;
    let mut memo = None::<OnChainMemoRecord>;
    let mut primary_rpc_count = 0;
    let mut memo_rpc_count = 0;
    let mut memo_missing = false;
    for url in options
        .rpc_urls
        .iter()
        .filter(|url| seen.insert(url.as_str()))
    {
        let client = finalized_client(url);
        check_genesis(&client, &genesis)?;
        primary_rpc_count += 1;
        if let Some(anchor) = anchor {
            let (record, _) = fetch_state_record(&client, anchor)?;
            if !record.matches_memo(&proof.memo) {
                return Err(failed("finalized StateRecord fields do not match proof"));
            }
            if state.as_ref().is_some_and(|first| first != &record) {
                return Err(failed("trusted RPCs disagree on the finalized StateRecord"));
            }
            state = Some(record);
        }
        if needs_memo {
            if let Some(tx) = fetch_finalized_transaction(&client, &proof.tx_signature)? {
                if let Some(anchor) = anchor {
                    tx.check_create_instruction(&proof.memo, anchor)?;
                }
                agree_on_memo(&mut memo, tx.memo()?, proof)?;
                memo_rpc_count += 1;
            } else {
                memo_missing = true;
            }
        }
    }
    if needs_memo && memo_missing {
        let mut archive_result = false;
        for url in options
            .archive_rpcs
            .iter()
            .filter(|url| seen.insert(url.as_str()))
        {
            let client = finalized_client(url);
            check_genesis(&client, &genesis)?;
            if let Some(tx) = fetch_finalized_transaction(&client, &proof.tx_signature)? {
                if let Some(anchor) = anchor {
                    tx.check_create_instruction(&proof.memo, anchor)?;
                }
                agree_on_memo(&mut memo, tx.memo()?, proof)?;
                memo_rpc_count += 1;
                archive_result = true;
            }
        }
        if !archive_result {
            return Err(failed(
                "a trusted RPC did not return the finalized memo transaction; supply a trusted --archive-rpc (history may be pruned)",
            ));
        }
    }
    let memo_block_time = memo.as_ref().and_then(|m| m.block_time);
    let (slot, chain_time) = if let Some(state) = state {
        if memo.as_ref().is_some_and(|m| m.slot != state.slot) {
            return Err(failed(
                "memo transaction and state account disagree on the creation slot",
            ));
        }
        (state.slot, Some(state.unix_timestamp))
    } else {
        let memo = memo
            .as_ref()
            .ok_or_else(|| failed("finalized memo transaction is unavailable"))?;
        (memo.slot, memo.block_time)
    };
    if (proof.slot, proof.block_time) != (slot, chain_time) {
        return Err(failed(
            "proof slot or timestamp does not match finalized chain data",
        ));
    }
    Ok(VerificationReport {
        content_hash: proof.memo.h.clone(),
        hash_algorithm: proof.memo.alg.clone(),
        signer_fingerprint: signature.fingerprint,
        key_algorithm: signature.algorithm,
        signature_sha256: proof.memo.sh.clone(),
        tx_signature: proof.tx_signature.clone(),
        slot,
        chain_time,
        memo_block_time,
        signature_created_at: signature.created_at,
        signature_time_order: chain_time.map(|chain| signature.created_at.cmp(&chain)),
        cluster: cluster.into(),
        state_anchor: anchor.cloned(),
        memo_verified: needs_memo,
        primary_rpc_count,
        memo_rpc_count,
    })
}

fn agree_on_memo(
    first: &mut Option<OnChainMemoRecord>,
    next: OnChainMemoRecord,
    proof: &ProofFile,
) -> Result<()> {
    if first.as_ref().is_some_and(|first| first != &next) {
        return Err(failed(
            "trusted RPCs disagree on the finalized memo, slot or blockTime",
        ));
    }
    if next.payload != proof.memo {
        return Err(failed("finalized SPL Memo payload does not match proof"));
    }
    *first = Some(next);
    Ok(())
}

/// Verify the file/hash, signature and supplied certificate without checking chain evidence.
pub fn verify_offline_proof(
    expected_hash_hex: &str,
    proof: &ProofFile,
    public_key_bytes: &[u8],
) -> Result<(String, String)> {
    let signature = verify_proof_signature(expected_hash_hex, proof, public_key_bytes)?;
    Ok((signature.fingerprint, signature.algorithm))
}

fn verify_proof_signature(
    expected_hash_hex: &str,
    proof: &ProofFile,
    public_key_bytes: &[u8],
) -> Result<VerifiedSignature> {
    if proof.version != PROTOCOL_VERSION {
        return Err(failed("unsupported proof version"));
    }
    proof.memo.validate()?;
    let alg = HashAlg::parse(&proof.memo.alg)?;
    if normalize_hex_hash(alg, expected_hash_hex)? != proof.memo.h {
        return Err(failed("content hash mismatch"));
    }
    let raw_sig_bytes = BASE64_STD
        .decode(&proof.pgp_signature_b64)
        .map_err(|e| failed(&format!("invalid base64 signature: {e}")))?;
    if hash_bytes(HashAlg::Sha256, &raw_sig_bytes) != proof.memo.sh {
        return Err(failed("signature hash mismatch"));
    }
    let statement = build_canonical_statement(&proof.memo.alg, &proof.memo.h);
    let public_key = parse_public_key(public_key_bytes)?;
    let signature = verify_detached_signature(&public_key, &raw_sig_bytes, &statement)?;
    if signature.fingerprint != proof.memo.fpr {
        return Err(failed("signer fingerprint mismatch"));
    }
    if signature.algorithm != proof.memo.ka {
        return Err(failed("signer algorithm mismatch"));
    }
    Ok(signature)
}

fn failed(message: &str) -> ChronoHashError {
    ChronoHashError::VerificationFailed(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pgp_signer::{KeyProfile, generate_signing_key, parse_secret_key, sign_statement};
    use crate::protocol::{MemoPayload, PersistenceMode, StateRecord};
    use crate::solana_client::derive_state_anchor;

    fn run_roundtrip(profile: KeyProfile) {
        let kp = generate_signing_key("ChronoHash Test <test@chronohash.local>", profile, None)
            .expect("keygen should succeed");
        let secret = parse_secret_key(kp.secret_key_armored.as_bytes()).expect("parse secret");

        let content = b"hello chronohash notarization";
        let content_hash = hash_bytes(HashAlg::Sha256, content);
        let statement = build_canonical_statement("sha256", &content_hash);
        let sig = sign_statement(&secret, None, &statement).expect("sign should succeed");

        let memo = MemoPayload::new(
            "sha256",
            &content_hash,
            &sig.fingerprint,
            &sig.key_algorithm,
            &sig.signature_sha256,
        );
        let compact = memo.to_compact_json().expect("memo must fit Solana limit");
        assert!(compact.len() <= crate::protocol::MAX_MEMO_BYTES);

        let proof = ProofFile {
            version: 1,
            cluster: "devnet".into(),
            rpc_url: "https://api.devnet.solana.com".into(),
            tx_signature: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            slot: 123456,
            block_time: Some(1_700_000_000),
            memo,
            pgp_signature_b64: BASE64_STD.encode(&sig.raw_signature_bytes),
            pgp_signature_armored: Some(sig.armored_signature),
            pgp_public_key_armored: Some(sig.public_key_armored.clone()),
            persistence: PersistenceMode::MemoOnly,
            state_anchor: None,
            archive_rpcs: vec![],
            external_anchors: vec![],
        };

        let (fpr, alg) =
            verify_offline_proof(&content_hash, &proof, kp.public_key_armored.as_bytes())
                .expect("offline verification should succeed");
        assert_eq!(fpr, kp.fingerprint);
        assert_eq!(alg, kp.algorithm);

        // Tampered content hash must fail
        let bad_hash = hash_bytes(HashAlg::Sha256, b"tampered");
        assert!(verify_offline_proof(&bad_hash, &proof, kp.public_key_armored.as_bytes()).is_err());
    }

    #[test]
    fn test_roundtrip_ed25519_v4() {
        run_roundtrip(KeyProfile::Ed25519V4);
    }

    #[test]
    fn test_roundtrip_ed25519_v6() {
        run_roundtrip(KeyProfile::Ed25519V6);
    }

    #[cfg(feature = "pqc")]
    #[test]
    fn test_roundtrip_pqc_ml_dsa65_ed25519() {
        run_roundtrip(KeyProfile::MlDsa65Ed25519);
    }

    #[test]
    fn test_state_record_binary_roundtrip_and_pda_derivation() {
        let content_hash = hash_bytes(HashAlg::Sha256, b"anti-pruning payload");
        let sig_hash = hash_bytes(HashAlg::Sha256, b"fake detached pqc signature bytes");
        // 32-byte OpenPGP v6 / PQC fingerprint (64 hex chars)
        let fpr = "BE85A9E2E4E0E8754DC899A36FE880DDAAFAF6CC5BF62D513748F0D06418E112";

        let record = StateRecord {
            version: 1,
            alg: "sha256".into(),
            content_hash_hex: content_hash.clone(),
            fingerprint_hex: fpr.into(),
            sig_hash_hex: sig_hash.clone(),
            slot: 345_678_901,
            unix_timestamp: 1_760_000_000,
        };

        let encoded = record.to_bytes().expect("encode StateRecord");
        assert_eq!(encoded.len(), 56 + 32 + 32); // 120 bytes compact rent-exempt PDA
        let decoded = StateRecord::from_bytes(&encoded).expect("decode StateRecord");
        assert_eq!(decoded, record);

        // Deterministic PDA derivation against SPL Memo program ID as placeholder program
        let pda1 = derive_state_anchor(
            crate::solana_client::SPL_MEMO_V2_PROGRAM_ID,
            "sha256",
            &content_hash,
            fpr,
            &sig_hash,
        )
        .expect("derive PDA");
        let pda2 = derive_state_anchor(
            crate::solana_client::SPL_MEMO_V2_PROGRAM_ID,
            "SHA256",
            &content_hash.to_uppercase(),
            &fpr.to_lowercase(),
            &sig_hash.to_uppercase(),
        )
        .expect("derive PDA normalized");
        assert_eq!(pda1, pda2);
        let documented_input = format!("chronohash:pda:v1:sha256:{content_hash}:{fpr}:{sig_hash}");
        assert_eq!(
            pda1.seed_hash_hex,
            hash_bytes(HashAlg::Sha256, documented_input.as_bytes())
        );
        let pda3 = derive_state_anchor(
            crate::solana_client::SPL_MEMO_V2_PROGRAM_ID,
            "sha256",
            &content_hash,
            fpr,
            &"00".repeat(32),
        )
        .unwrap();
        assert_ne!(pda1.account_pubkey, pda3.account_pubkey);
    }
}
