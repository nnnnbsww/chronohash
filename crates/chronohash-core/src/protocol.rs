use chronohash_anchor::{Commitment, RECORD_HEADER_LEN, record_len};
use serde::{Deserialize, Serialize};

use crate::error::{ChronoHashError, Result};

pub const PROTOCOL_NAME: &str = "chronohash";
pub const PROTOCOL_VERSION: u8 = 1;
/// Conservative UTF-8 memo byte budget leaving ample room inside Solana's 1232-byte tx limit.
pub const MAX_MEMO_BYTES: usize = 566;
/// Magic header for on-chain persistent PDA state accounts (`AccountsDB`, immune to ledger pruning).
pub use chronohash_anchor::RECORD_MAGIC as STATE_RECORD_MAGIC;

/// Persistence strategy controlling resistance against Solana ledger pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceMode {
    /// Only writes an SPL Memo transaction (cheapest, ~0.000005 SOL; old txs require archival RPC).
    #[default]
    MemoOnly,
    /// Writes a rent-exempt on-chain PDA account in AccountsDB (never pruned by validators).
    StateAccount,
    /// Writes both SPL Memo (explorer readability) and a rent-exempt PDA account (anti-pruning).
    Hybrid,
}

impl PersistenceMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "memo" | "memo-only" | "memo_only" => Ok(Self::MemoOnly),
            "state" | "state-account" | "state_account" | "pda" => Ok(Self::StateAccount),
            "hybrid" | "both" => Ok(Self::Hybrid),
            other => Err(ChronoHashError::Memo(format!(
                "unsupported persistence mode '{other}' (expected: memo-only | state-account | hybrid)"
            ))),
        }
    }
}

/// Metadata pointing to a rent-exempt on-chain PDA account that survives ledger pruning forever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateAnchorInfo {
    /// Deployed native ChronoHash program ID.
    pub program_id: String,
    /// Derived PDA account pubkey storing the immutable `StateRecord`.
    pub account_pubkey: String,
    /// PDA bump seed.
    pub bump: u8,
    /// 32-byte seed hash in hex, including the detached signature commitment.
    pub seed_hash_hex: String,
}

/// Optional external archival pointer (e.g. Old Faithful CAR CID, Arweave tx, IPFS CID, OTS proof)
/// to preserve historical transaction proofs independently of any single Solana RPC provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAnchor {
    /// Archive kind, e.g. "old-faithful", "arweave", "ipfs", "opentimestamps".
    pub kind: String,
    /// Identifier / URI / CID.
    pub locator: String,
}

/// Fixed binary on-chain account layout for rent-exempt PDA storage (`AccountsDB`).
/// Shared between off-chain clients and the optional on-chain ChronoHash program.
///
/// Layout (variable length, deterministic, 108–152 bytes):
/// - [0..4]   magic = b"CHSH"
/// - [4]      version (u8)
/// - [5]      alg_id (u8: 1 = sha256, 2 = sha512)
/// - [6]      hash_len (u8: 32 or 64)
/// - [7]      fpr_len (u8: 20 for OpenPGP v4, 32 for OpenPGP v6/PQC)
/// - [8..16]  slot (u64 LE, recorded from Clock sysvar on-chain)
/// - [16..24] unix_timestamp (i64 LE, recorded from Clock sysvar on-chain)
/// - [24..56] sig_hash (32 bytes, SHA-256 of raw binary OpenPGP detached signature)
/// - [56..56+hash_len] content_hash raw bytes
/// - [56+hash_len..56+hash_len+fpr_len] fingerprint raw bytes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateRecord {
    pub version: u8,
    pub alg: String,
    pub content_hash_hex: String,
    pub fingerprint_hex: String,
    pub sig_hash_hex: String,
    pub slot: u64,
    pub unix_timestamp: i64,
}

impl StateRecord {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.version != PROTOCOL_VERSION {
            return Err(ChronoHashError::Memo(
                "unsupported state record version".into(),
            ));
        }
        let fields = DecodedCommitment::new(
            &self.alg,
            &self.content_hash_hex,
            &self.fingerprint_hex,
            &self.sig_hash_hex,
        )?;
        let fields = fields.as_wire();
        let mut out = Vec::with_capacity(RECORD_HEADER_LEN + fields.h.len() + fields.fpr.len());
        out.extend_from_slice(STATE_RECORD_MAGIC);
        out.push(self.version);
        out.push(fields.alg);
        out.push(fields.h.len() as u8);
        out.push(fields.fpr.len() as u8);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.unix_timestamp.to_le_bytes());
        out.extend_from_slice(fields.sh);
        out.extend_from_slice(fields.h);
        out.extend_from_slice(fields.fpr);
        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < RECORD_HEADER_LEN {
            return Err(ChronoHashError::Memo(format!(
                "state account data too short: {} bytes",
                data.len()
            )));
        }
        if &data[0..4] != STATE_RECORD_MAGIC {
            return Err(ChronoHashError::Memo(
                "invalid state account magic header (expected CHSH)".into(),
            ));
        }
        let version = data[4];
        if version != PROTOCOL_VERSION {
            return Err(ChronoHashError::Memo(format!(
                "unsupported state record version {version}"
            )));
        }
        let alg = match data[5] {
            1 => "sha256".to_string(),
            2 => "sha512".to_string(),
            other => {
                return Err(ChronoHashError::UnsupportedHashAlgorithm(format!(
                    "alg_id={other}"
                )));
            }
        };
        let hash_len = data[6] as usize;
        let fpr_len = data[7] as usize;
        if record_len(data[5], hash_len, fpr_len) != Some(data.len()) {
            return Err(ChronoHashError::Memo(format!(
                "invalid state account size or field lengths: {} bytes",
                data.len()
            )));
        }

        let slot = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let unix_timestamp = i64::from_le_bytes(data[16..24].try_into().unwrap());
        let sig_hash_hex = hex::encode(&data[24..56]);
        let content_hash_hex = hex::encode(&data[56..56 + hash_len]);
        let fingerprint_hex = hex::encode_upper(&data[56 + hash_len..]);

        Ok(Self {
            version,
            alg,
            content_hash_hex,
            fingerprint_hex,
            sig_hash_hex,
            slot,
            unix_timestamp,
        })
    }

    pub fn matches_memo(&self, memo: &MemoPayload) -> bool {
        self.version == memo.v
            && self.alg == memo.alg
            && self.content_hash_hex == memo.h
            && self.fingerprint_hex == memo.fpr
            && self.sig_hash_hex == memo.sh
    }
}

pub(crate) struct DecodedCommitment {
    alg: u8,
    h: Vec<u8>,
    fpr: Vec<u8>,
    sh: [u8; 32],
}

impl DecodedCommitment {
    pub(crate) fn new(alg: &str, h: &str, fpr: &str, sh: &str) -> Result<Self> {
        fn decode(field: &str, value: &str) -> Result<Vec<u8>> {
            hex::decode(value).map_err(|e| ChronoHashError::InvalidHex(format!("{field}: {e}")))
        }
        let alg = match alg.to_ascii_lowercase().as_str() {
            "sha256" => 1,
            "sha512" => 2,
            _ => return Err(ChronoHashError::UnsupportedHashAlgorithm(alg.into())),
        };
        let h = decode("h", h)?;
        let fpr = decode("fpr", fpr)?;
        let sh = decode("sh", sh)?
            .try_into()
            .map_err(|_| ChronoHashError::InvalidHex("sh must be 32 bytes".into()))?;
        record_len(alg, h.len(), fpr.len()).ok_or_else(|| {
            ChronoHashError::Memo("invalid content hash or fingerprint length".into())
        })?;
        Ok(Self { alg, h, fpr, sh })
    }

    pub(crate) fn as_wire(&self) -> Commitment<'_> {
        Commitment {
            alg: self.alg,
            h: &self.h,
            fpr: &self.fpr,
            sh: &self.sh,
        }
    }
}

/// Deterministic PDA seed hash binding the algorithm, content hash, fingerprint and signature.
pub fn compute_pda_seed_hash(alg: &str, h: &str, fpr: &str, sh: &str) -> Result<[u8; 32]> {
    Ok(DecodedCommitment::new(alg, h, fpr, sh)?
        .as_wire()
        .seed_hash())
}

/// On-chain Solana SPL Memo payload (compact deterministic JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoPayload {
    /// Protocol version (currently 1).
    pub v: u8,
    /// Protocol identifier ("chronohash").
    pub p: String,
    /// Target content hash algorithm (e.g. "sha256").
    pub alg: String,
    /// Target content hash (lowercase hex).
    pub h: String,
    /// OpenPGP key fingerprint (uppercase hex; 40 chars for v4, 64 chars for v6/PQC).
    pub fpr: String,
    /// Signature algorithm family identifier (e.g. "ed25519", "ml-dsa65-ed25519", "rsa").
    pub ka: String,
    /// SHA-256 hex digest of the raw OpenPGP detached signature binary packet bytes.
    pub sh: String,
}

impl MemoPayload {
    pub fn new(
        alg: impl Into<String>,
        content_hash: impl Into<String>,
        fingerprint: impl Into<String>,
        key_alg: impl Into<String>,
        sig_hash: impl Into<String>,
    ) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            p: PROTOCOL_NAME.to_string(),
            alg: alg.into(),
            h: content_hash.into().to_ascii_lowercase(),
            fpr: fingerprint.into().to_ascii_uppercase(),
            ka: key_alg.into(),
            sh: sig_hash.into().to_ascii_lowercase(),
        }
    }

    pub fn to_compact_json(&self) -> Result<String> {
        let s = serde_json::to_string(self)?;
        if s.len() > MAX_MEMO_BYTES {
            return Err(ChronoHashError::Memo(format!(
                "memo payload size {} exceeds limit {}",
                s.len(),
                MAX_MEMO_BYTES
            )));
        }
        Ok(s)
    }

    pub fn from_json(s: &str) -> Result<Self> {
        let payload: Self = serde_json::from_str(s)?;
        payload.validate()?;
        Ok(payload)
    }

    pub fn validate(&self) -> Result<()> {
        if self.p != PROTOCOL_NAME {
            return Err(ChronoHashError::Memo(format!(
                "unexpected protocol '{}', expected '{}'",
                self.p, PROTOCOL_NAME
            )));
        }
        if self.v != PROTOCOL_VERSION {
            return Err(ChronoHashError::Memo(format!(
                "unsupported protocol version {}",
                self.v
            )));
        }
        DecodedCommitment::new(&self.alg, &self.h, &self.fpr, &self.sh)?;
        if !matches!(self.alg.as_str(), "sha256" | "sha512")
            || self.h != self.h.to_ascii_lowercase()
            || self.fpr != self.fpr.to_ascii_uppercase()
            || self.sh != self.sh.to_ascii_lowercase()
        {
            return Err(ChronoHashError::Memo("noncanonical memo fields".into()));
        }
        Ok(())
    }
}

/// Domain-separated canonical statement signed by OpenPGP.
/// Signing this statement instead of raw file bytes supports streaming large files
/// and prevents cross-protocol signature replay.
pub fn build_canonical_statement(alg: &str, content_hash: &str) -> Vec<u8> {
    format!(
        "{}:v{}\nalg:{}\nhash:{}\n",
        PROTOCOL_NAME,
        PROTOCOL_VERSION,
        alg.to_ascii_lowercase(),
        content_hash.to_ascii_lowercase()
    )
    .into_bytes()
}

/// Offline portable notarization proof file (`*.chronohash.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofFile {
    pub version: u8,
    pub cluster: String,
    pub rpc_url: String,
    pub tx_signature: String,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub memo: MemoPayload,
    /// Base64-encoded raw binary OpenPGP detached signature packet.
    /// SHA-256 of the decoded bytes MUST equal `memo.sh`.
    pub pgp_signature_b64: String,
    /// Optional ASCII-armored detached signature for human/external-tool inspection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pgp_signature_armored: Option<String>,
    /// Optional ASCII-armored OpenPGP public key embedded for self-contained verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pgp_public_key_armored: Option<String>,
    /// Anti-pruning persistence mode used when stamping.
    #[serde(default)]
    pub persistence: PersistenceMode,
    /// Optional rent-exempt on-chain PDA account storing `StateRecord` (immune to ledger pruning).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_anchor: Option<StateAnchorInfo>,
    /// Optional archival RPC endpoints (e.g. Helius/Triton/Old Faithful) for fallback when
    /// standard RPC nodes prune old transaction history.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archive_rpcs: Vec<String>,
    /// Optional external archival pointers (Arweave / IPFS / Old Faithful CAR / OpenTimestamps).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_anchors: Vec<ExternalAnchor>,
}
