use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256, Sha512};

use crate::error::{ChronoHashError, Result};

/// Supported content hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha512,
}

impl HashAlg {
    pub fn as_str(&self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha512 => "sha512",
        }
    }

    pub fn expected_hex_len(&self) -> usize {
        match self {
            HashAlg::Sha256 => 64,
            HashAlg::Sha512 => 128,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Ok(HashAlg::Sha256),
            "sha512" | "sha-512" => Ok(HashAlg::Sha512),
            other => Err(ChronoHashError::UnsupportedHashAlgorithm(other.to_string())),
        }
    }
}

/// Compute lowercase hex digest of a byte slice.
pub fn hash_bytes(alg: HashAlg, data: &[u8]) -> String {
    match alg {
        HashAlg::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hex::encode(hasher.finalize())
        }
        HashAlg::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(data);
            hex::encode(hasher.finalize())
        }
    }
}

/// Stream-hash a file without loading it fully into memory.
pub fn hash_file(alg: HashAlg, path: impl AsRef<Path>) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut buf = [0u8; 64 * 1024];

    match alg {
        HashAlg::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        HashAlg::Sha512 => {
            let mut hasher = Sha512::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
    }
}

/// Validate and normalize a hex digest string to lowercase.
pub fn normalize_hex_hash(alg: HashAlg, raw: &str) -> Result<String> {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if trimmed.len() != alg.expected_hex_len() {
        return Err(ChronoHashError::InvalidHex(format!(
            "expected {} hex chars for {}, got {}",
            alg.expected_hex_len(),
            alg.as_str(),
            trimmed.len()
        )));
    }
    hex::decode(trimmed).map_err(|e| ChronoHashError::InvalidHex(e.to_string()))?;
    Ok(trimmed.to_ascii_lowercase())
}
