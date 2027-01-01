use std::io::Cursor;

use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, KeyType, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password, Tag};

use crate::error::{ChronoHashError, Result};
use crate::hash::{HashAlg, hash_bytes};

/// Key generation profiles supporting both classical OpenPGP and Post-Quantum (PQC) hybrids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProfile {
    /// Classical Ed25519 (OpenPGP v4, widely compatible with GnuPG).
    Ed25519V4,
    /// Modern Ed25519 (RFC 9580 OpenPGP v6, 256-bit fingerprint).
    Ed25519V6,
    /// Post-quantum hybrid ML-DSA-65 + Ed25519 (RFC 9580 OpenPGP v6 + draft-ietf-openpgp-pqc).
    #[cfg(feature = "pqc")]
    MlDsa65Ed25519,
    /// Post-quantum hybrid ML-DSA-87 + Ed448 (OpenPGP v6).
    #[cfg(feature = "pqc")]
    MlDsa87Ed448,
    /// Stateless hash-based post-quantum SLH-DSA-SHAKE-128s (OpenPGP v6).
    #[cfg(feature = "pqc")]
    SlhDsaShake128s,
}

impl KeyProfile {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ed25519" | "ed25519-v4" => Ok(KeyProfile::Ed25519V4),
            "ed25519-v6" => Ok(KeyProfile::Ed25519V6),
            #[cfg(feature = "pqc")]
            "ml-dsa65-ed25519" | "mldsa65-ed25519" | "pqc" => Ok(KeyProfile::MlDsa65Ed25519),
            #[cfg(feature = "pqc")]
            "ml-dsa87-ed448" | "mldsa87-ed448" => Ok(KeyProfile::MlDsa87Ed448),
            #[cfg(feature = "pqc")]
            "slh-dsa-128s" | "slh-dsa-shake-128s" => Ok(KeyProfile::SlhDsaShake128s),
            other => Err(ChronoHashError::UnsupportedKeyProfile(other.to_string())),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            KeyProfile::Ed25519V4 => "ed25519-v4",
            KeyProfile::Ed25519V6 => "ed25519-v6",
            #[cfg(feature = "pqc")]
            KeyProfile::MlDsa65Ed25519 => "ml-dsa65-ed25519",
            #[cfg(feature = "pqc")]
            KeyProfile::MlDsa87Ed448 => "ml-dsa87-ed448",
            #[cfg(feature = "pqc")]
            KeyProfile::SlhDsaShake128s => "slh-dsa-shake-128s",
        }
    }

    pub fn is_pqc(&self) -> bool {
        match self {
            KeyProfile::Ed25519V4 | KeyProfile::Ed25519V6 => false,
            #[cfg(feature = "pqc")]
            KeyProfile::MlDsa65Ed25519 | KeyProfile::MlDsa87Ed448 | KeyProfile::SlhDsaShake128s => {
                true
            }
        }
    }
}

/// Map an OpenPGP PublicKeyAlgorithm to a compact canonical string for MemoPayload::ka.
pub fn key_alg_label(alg: PublicKeyAlgorithm) -> String {
    match alg {
        PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign => "rsa".to_string(),
        PublicKeyAlgorithm::EdDSALegacy => "ed25519-legacy".to_string(),
        PublicKeyAlgorithm::Ed25519 => "ed25519".to_string(),
        PublicKeyAlgorithm::Ed448 => "ed448".to_string(),
        PublicKeyAlgorithm::ECDSA => "ecdsa".to_string(),
        PublicKeyAlgorithm::DSA => "dsa".to_string(),
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlDsa65Ed25519 => "ml-dsa65-ed25519".to_string(),
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlDsa87Ed448 => "ml-dsa87-ed448".to_string(),
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake128s => "slh-dsa-shake-128s".to_string(),
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake128f => "slh-dsa-shake-128f".to_string(),
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake256s => "slh-dsa-shake-256s".to_string(),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

/// Generated OpenPGP keypair bundle (armored secret + public key + metadata).
#[derive(Clone)]
pub struct GeneratedKeypair {
    pub fingerprint: String,
    pub algorithm: String,
    pub is_pqc: bool,
    pub secret_key_armored: String,
    pub public_key_armored: String,
}

/// Output of signing a canonical statement with OpenPGP.
#[derive(Debug, Clone)]
pub struct SignatureArtifact {
    pub fingerprint: String,
    pub key_algorithm: String,
    pub raw_signature_bytes: Vec<u8>,
    pub signature_sha256: String,
    pub armored_signature: String,
    pub public_key_armored: String,
}

/// Generate a new OpenPGP signing keypair using rPGP.
pub fn generate_signing_key(
    user_id: &str,
    profile: KeyProfile,
    passphrase: Option<&str>,
) -> Result<GeneratedKeypair> {
    let mut rng = rand::thread_rng();

    let (version, key_type) = match profile {
        KeyProfile::Ed25519V4 => (KeyVersion::V4, KeyType::Ed25519Legacy),
        KeyProfile::Ed25519V6 => (KeyVersion::V6, KeyType::Ed25519),
        #[cfg(feature = "pqc")]
        KeyProfile::MlDsa65Ed25519 => (KeyVersion::V6, KeyType::MlDsa65Ed25519),
        #[cfg(feature = "pqc")]
        KeyProfile::MlDsa87Ed448 => (KeyVersion::V6, KeyType::MlDsa87Ed448),
        #[cfg(feature = "pqc")]
        KeyProfile::SlhDsaShake128s => (KeyVersion::V6, KeyType::SlhDsaShake128s),
    };

    let mut builder = SecretKeyParamsBuilder::default();
    builder
        .version(version)
        .key_type(key_type)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(user_id.to_string())
        .passphrase(passphrase.map(|s| s.to_string()));

    let params = builder
        .build()
        .map_err(|e| ChronoHashError::Pgp(format!("build key params failed: {e}")))?;

    let signed_secret = params
        .generate(&mut rng)
        .map_err(|e| ChronoHashError::Pgp(format!("generate key failed: {e}")))?;

    let signed_public = signed_secret.to_public_key();
    let fingerprint = hex::encode_upper(signed_secret.fingerprint().as_bytes());
    let algorithm = key_alg_label(signed_secret.algorithm());

    let secret_key_armored = signed_secret
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| ChronoHashError::Pgp(format!("armor secret key failed: {e}")))?;
    let public_key_armored = signed_public
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| ChronoHashError::Pgp(format!("armor public key failed: {e}")))?;

    Ok(GeneratedKeypair {
        fingerprint,
        algorithm,
        is_pqc: profile.is_pqc(),
        secret_key_armored,
        public_key_armored,
    })
}

/// Parse an OpenPGP secret key from ASCII armor or raw binary bytes.
pub fn parse_secret_key(bytes: &[u8]) -> Result<SignedSecretKey> {
    if bytes.starts_with(b"-----BEGIN PGP ") {
        return SignedSecretKey::from_armor_single(Cursor::new(bytes))
            .map(|(key, _)| key)
            .map_err(|e| ChronoHashError::Pgp(format!("parse armored secret key: {e}")));
    }
    SignedSecretKey::from_bytes(Cursor::new(bytes))
        .map_err(|e| ChronoHashError::Pgp(format!("parse binary secret key: {e}")))
}

/// Parse an OpenPGP public key from ASCII armor or raw binary bytes.
pub fn parse_public_key(bytes: &[u8]) -> Result<SignedPublicKey> {
    if bytes.starts_with(b"-----BEGIN PGP ") {
        return SignedPublicKey::from_armor_single(Cursor::new(bytes))
            .map(|(key, _)| key)
            .map_err(|e| ChronoHashError::Pgp(format!("parse armored public key: {e}")));
    }
    SignedPublicKey::from_bytes(Cursor::new(bytes))
        .map_err(|e| ChronoHashError::Pgp(format!("parse binary public key: {e}")))
}

/// Pick the appropriate OpenPGP digest algorithm for a signing key (PQC keys often require SHA3-256/512 or SHA-512).
fn preferred_sig_hash(alg: PublicKeyAlgorithm) -> HashAlgorithm {
    match alg {
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlDsa65Ed25519 => HashAlgorithm::Sha3_256,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::MlDsa87Ed448 => HashAlgorithm::Sha3_512,
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake128s | PublicKeyAlgorithm::SlhDsaShake128f => {
            HashAlgorithm::Sha3_256
        }
        #[cfg(feature = "pqc")]
        PublicKeyAlgorithm::SlhDsaShake256s => HashAlgorithm::Sha3_512,
        PublicKeyAlgorithm::Ed448 => HashAlgorithm::Sha512,
        _ => HashAlgorithm::Sha256,
    }
}

/// Sign canonical payload bytes with a signing-enabled v4 or v6 primary key.
/// ChronoHash does not sign with OpenPGP subkeys.
pub fn sign_statement(
    secret_key: &SignedSecretKey,
    passphrase: Option<&str>,
    statement: &[u8],
) -> Result<SignatureArtifact> {
    let public_key = secret_key.to_public_key();
    check_primary_key_at(&public_key, chrono::Utc::now().timestamp())?;
    let mut rng = rand::thread_rng();
    let pw = match passphrase {
        Some(p) => Password::from(p),
        None => Password::empty(),
    };

    let hash_alg = preferred_sig_hash(secret_key.algorithm());
    let detached = DetachedSignature::sign_binary_data(
        &mut rng,
        &secret_key.primary_key,
        &pw,
        hash_alg,
        Cursor::new(statement),
    )
    .map_err(|e| ChronoHashError::Pgp(format!("sign statement failed: {e}")))?;

    let mut raw_signature_bytes = Vec::new();
    detached
        .to_writer(&mut raw_signature_bytes)
        .map_err(|e| ChronoHashError::Pgp(format!("serialize detached signature: {e}")))?;

    let signature_sha256 = hash_bytes(HashAlg::Sha256, &raw_signature_bytes);
    let armored_signature = detached
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| ChronoHashError::Pgp(format!("armor detached signature: {e}")))?;

    let public_key_armored = public_key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| ChronoHashError::Pgp(format!("armor public key: {e}")))?;

    let fingerprint = hex::encode_upper(secret_key.fingerprint().as_bytes());
    let key_algorithm = key_alg_label(secret_key.algorithm());

    Ok(SignatureArtifact {
        fingerprint,
        key_algorithm,
        raw_signature_bytes,
        signature_sha256,
        armored_signature,
        public_key_armored,
    })
}

#[derive(Debug)]
pub struct VerifiedSignature {
    pub fingerprint: String,
    pub algorithm: String,
    pub created_at: i64,
}

/// Verify a binary detached signature and the actual (primary) signing key.
pub fn verify_detached_signature(
    public_key: &SignedPublicKey,
    raw_signature_bytes: &[u8],
    statement: &[u8],
) -> Result<VerifiedSignature> {
    let detached = DetachedSignature::from_bytes(Cursor::new(raw_signature_bytes))
        .map_err(|e| ChronoHashError::Pgp(format!("parse detached signature: {e}")))?;
    if detached.signature.typ() != Some(SignatureType::Binary) {
        return Err(key_error("expected an OpenPGP binary detached signature"));
    }
    detached.verify(&public_key.primary_key, statement).map_err(|_| {
        key_error("OpenPGP detached signature does not verify with the primary key; signing subkeys are unsupported")
    })?;

    let created_at = signature_time(&detached.signature)
        .ok_or_else(|| key_error("missing authenticated signature creation time"))?;
    let now = chrono::Utc::now().timestamp();
    if created_at > now {
        return Err(key_error(
            "OpenPGP signature creation time is in the future",
        ));
    }
    check_primary_key_at(public_key, created_at)?;
    check_primary_key_at(public_key, now)?;
    Ok(VerifiedSignature {
        fingerprint: hex::encode_upper(public_key.primary_key.fingerprint().as_bytes()),
        algorithm: key_alg_label(public_key.primary_key.algorithm()),
        created_at,
    })
}

fn check_primary_key_at(public_key: &SignedPublicKey, at: i64) -> Result<()> {
    let primary = &public_key.primary_key;
    let key_created = i64::from(primary.created_at().as_secs());
    if !matches!(primary.version(), KeyVersion::V4 | KeyVersion::V6) {
        return Err(key_error(
            "only OpenPGP v4/v6 primary signing keys are supported",
        ));
    }
    if key_created > at {
        return Err(key_error(
            "OpenPGP primary key had not been created at the evaluation time",
        ));
    }
    let details = &public_key.details;
    for revocation in &details.revocation_signatures {
        if revocation.verify_key(primary).is_ok() {
            return Err(key_error("OpenPGP primary key is revoked"));
        }
    }
    if !details.revocation_signatures.is_empty() {
        return Err(key_error(
            "OpenPGP primary key has an unverifiable revocation",
        ));
    }

    let mut candidates: Vec<_> = details
        .direct_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::Key) && sig.verify_key(primary).is_ok())
        .collect();
    if primary.version() == KeyVersion::V4 {
        for user in &details.users {
            let mut revoked_at = None;
            for sig in &user.signatures {
                if sig.typ() == Some(SignatureType::CertRevocation)
                    && sig
                        .verify_certification(primary, Tag::UserId, &user.id)
                        .is_ok()
                    && let Some(time) = signature_time(sig).filter(|time| *time <= at)
                {
                    revoked_at = revoked_at.max(Some(time));
                }
            }
            candidates.extend(user.signatures.iter().filter(|sig| {
                sig.is_certification()
                    && signature_time(sig).is_some_and(|time| Some(time) > revoked_at)
                    && sig
                        .verify_certification(primary, Tag::UserId, &user.id)
                        .is_ok()
            }));
        }
    }
    let mut candidates: Vec<_> = candidates
        .into_iter()
        .filter_map(|sig| {
            let time = signature_time(sig)?;
            (key_created <= time && time <= at).then_some((time, sig))
        })
        .collect();
    candidates.sort_unstable_by_key(|(time, _)| *time);
    let Some(&(latest, _)) = candidates.last() else {
        return Err(key_error(
            "OpenPGP primary key lacks an authenticated self-signature for this time",
        ));
    };
    for (_, sig) in candidates
        .into_iter()
        .rev()
        .take_while(|(time, _)| *time == latest)
    {
        if sig.revocation_key().is_some() {
            return Err(key_error("OpenPGP designated revokers are unsupported"));
        }
        if sig
            .key_expiration_time()
            .is_some_and(|d| d.as_secs() != 0 && key_created + i64::from(d.as_secs()) <= at)
        {
            return Err(key_error("OpenPGP primary key is expired"));
        }
        if sig
            .signature_expiration_time()
            .is_some_and(|d| d.as_secs() != 0 && latest + i64::from(d.as_secs()) <= at)
        {
            return Err(key_error("OpenPGP primary key self-signature is expired"));
        }
        if !sig.key_flags().sign() {
            return Err(key_error(
                "OpenPGP primary key is not authorized for signing; signing subkeys are unsupported",
            ));
        }
    }
    Ok(())
}

fn signature_time(sig: &Signature) -> Option<i64> {
    sig.created().map(|time| i64::from(time.as_secs()))
}

fn key_error(message: &str) -> ChronoHashError {
    ChronoHashError::VerificationFailed(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Duration, Timestamp};

    #[test]
    fn valid_data_signature_fails_with_expired_or_revoked_certificate() {
        let mut rng = rand::thread_rng();
        let created = Timestamp::from_secs(Timestamp::now().as_secs() - 120);
        let secret = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::Ed25519)
            .created_at(created)
            .can_sign(true)
            .can_certify(true)
            .primary_user_id("Key status test".into())
            .build()
            .unwrap()
            .generate(&mut rng)
            .unwrap();
        let statement = b"test statement";
        let signed = sign_statement(&secret, None, statement).unwrap();
        let mut public = secret.to_public_key();
        verify_detached_signature(&public, &signed.raw_signature_bytes, statement).unwrap();
        let mut config = SignatureConfig::v6(
            &mut rng,
            SignatureType::Key,
            PublicKeyAlgorithm::Ed25519,
            HashAlgorithm::Sha256,
        )
        .unwrap();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
            Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(60))).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        public.details.direct_signatures = vec![
            config
                .sign_key(&secret.primary_key, &Password::empty(), &public.primary_key)
                .unwrap(),
        ];
        let expiration =
            verify_detached_signature(&public, &signed.raw_signature_bytes, statement).unwrap_err();
        assert!(expiration.to_string().contains("primary key is expired"));

        let mut revoked = secret.to_public_key();
        let mut config = SignatureConfig::v6(
            &mut rng,
            SignatureType::KeyRevocation,
            PublicKeyAlgorithm::Ed25519,
            HashAlgorithm::Sha256,
        )
        .unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        ];
        let revocation = config
            .sign_key(
                &secret.primary_key,
                &Password::empty(),
                &revoked.primary_key,
            )
            .unwrap();
        revoked.details.revocation_signatures.push(revocation);
        let error = verify_detached_signature(&revoked, &signed.raw_signature_bytes, statement)
            .unwrap_err();
        assert!(error.to_string().contains("primary key is revoked"));
    }

    #[test]
    fn rejects_certification_only_primary_key() {
        let secret = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::Ed25519)
            .can_certify(true)
            .primary_user_id("Certification only".into())
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap();
        let error = sign_statement(&secret, None, b"test statement").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("primary key is not authorized for signing")
        );
    }
}
