//! Unified error types for `pqc-certs`.

use alloc::string::String;
use pqc_sig::error::SigError;
use thiserror::Error;

#[cfg(feature = "ml-kem")]
use pqc_kem::error::KemError;

/// Convenience result alias for `pqc-certs` operations.
pub type CertResult<T> = core::result::Result<T, CertError>;

/// Errors returned by certificate issuance, roster verification, revocation checks,
/// X.509 DER bridging, and the PQ-TAP transport protocol.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CertError {
    /// A classical or classical-hybrid algorithm was rejected by the pure-PQC policy.
    #[error("classical or hybrid algorithm rejected by pure-PQC policy: {0}")]
    ClassicalOrHybridRejected(String),

    /// An algorithm does not meet the configured minimum post-quantum security floor.
    #[error(
        "algorithm {algorithm} ({actual_bits}-bit) is below policy floor ({required_bits}-bit)"
    )]
    SecurityLevelTooLow {
        /// Algorithm name.
        algorithm: String,
        /// Actual security strength in bits.
        actual_bits: u32,
        /// Required security strength in bits.
        required_bits: u32,
    },

    /// A requested cryptographic algorithm feature is not compiled in.
    #[error("algorithm feature not enabled: {0}")]
    AlgorithmFeatureDisabled(&'static str),

    /// Underlying `pqc-sig` signature error.
    #[error("signature error: {0}")]
    Signature(String),

    /// Underlying `pqc-kem` encapsulation/decapsulation error.
    #[error("KEM error: {0}")]
    Kem(String),

    /// Malformed or non-canonical wire encoding.
    #[error("wire codec error: {0}")]
    Codec(String),

    /// PEM or Base64/Hex armor decoding error.
    #[error("armor encoding error: {0}")]
    Armor(String),

    /// Invalid certificate or builder configuration.
    #[error("invalid certificate structure: {0}")]
    InvalidCertificate(String),

    /// Validity window check failed (`now < not_before` or `now > not_after`).
    #[error("certificate or roster outside validity window (now={now}, valid={not_before}..={not_after})")]
    ValidityExpired {
        /// Evaluation timestamp (Unix seconds).
        now: u64,
        /// Start of validity window (Unix seconds).
        not_before: u64,
        /// End of validity window (Unix seconds).
        not_after: u64,
    },

    /// Epoch mismatch or out-of-bounds epoch.
    #[error("epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch {
        /// Expected validator/network epoch.
        expected: u64,
        /// Actual certificate or roster epoch.
        actual: u64,
    },

    /// Certificate chain failed hierarchical CA validation.
    #[error("CA chain verification failed: {0}")]
    ChainVerification(String),

    /// BasicConstraints `is_ca` or `max_path_len` violation.
    #[error("CA basic constraints violation: {0}")]
    BasicConstraintsViolation(String),

    /// Required `KeyUsage` capability bit is missing.
    #[error("missing required key usage: {0}")]
    MissingKeyUsage(&'static str),

    /// Name, SAN, NATS subject, or gossip scope constraint violation.
    #[error("scope or name constraint violation: {0}")]
    ScopeViolation(String),

    /// Dual-signed or threshold validator roster verification failed.
    #[error("roster quorum verification failed: {0}")]
    RosterQuorumFailed(String),

    /// Peer did not match any pinned Sentinel or trust anchor.
    #[error("untrusted peer: no matching trust anchor, roster entry, or Sentinel pin ({0})")]
    UntrustedPeer(String),

    /// Target certificate or an issuing authority in its chain has been revoked.
    #[error("certificate or authority revoked: {0}")]
    Revoked(String),

    /// Fail-closed revocation registry rejected verification due to stale or missing state.
    #[error("revocation check failed closed: {0}")]
    RevocationFailClosed(String),

    /// RFC 9881 / IETF LAMPS X.509 v3 DER conversion or verification error.
    #[error("X.509 DER bridge error: {0}")]
    X509(String),

    /// Witnessed key-transparency log rollback detected (`new.tree_size < pinned.tree_size`).
    #[error(
        "key-transparency log rollback detected: pinned size {pinned_size}, received {new_size}"
    )]
    TransparencyRollback {
        /// Pinned tree size.
        pinned_size: u64,
        /// Received smaller tree size.
        new_size: u64,
    },

    /// Witnessed key-transparency split-view / equivocation detected.
    #[error("key-transparency split-view detected: {0}")]
    TransparencySplitView(String),

    /// Witnessed key-transparency inclusion, consistency, or witness quorum verification failed.
    #[error("key-transparency verification failed: {0}")]
    TransparencyInvalid(String),
}

impl From<SigError> for CertError {
    fn from(err: SigError) -> Self {
        Self::Signature(alloc::format!("{err}"))
    }
}

#[cfg(feature = "ml-kem")]
impl From<KemError> for CertError {
    fn from(err: KemError) -> Self {
        Self::Kem(alloc::format!("{err}"))
    }
}
