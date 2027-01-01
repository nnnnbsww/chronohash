use thiserror::Error;

#[derive(Debug, Error)]
pub enum ChronoHashError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid hex string: {0}")]
    InvalidHex(String),

    #[error("Invalid hash algorithm: {0}")]
    UnsupportedHashAlgorithm(String),

    #[error("Unsupported key profile: {0}")]
    UnsupportedKeyProfile(String),

    #[error("OpenPGP error: {0}")]
    Pgp(String),

    #[error("Solana RPC/transaction error: {0}")]
    Solana(String),

    #[error("Memo payload error: {0}")]
    Memo(String),

    #[error("Verification failed: {0}")]
    VerificationFailed(String),
}

pub type Result<T> = std::result::Result<T, ChronoHashError>;
