//! # `pqc-certs` — 100% Post-Quantum Native Certificates, Roster Trust & RFC 9881/9909 X.509 Bridge
//!
//! Part of the **[0x307](https://0x307.com/crates)** post-quantum cryptography ecosystem.
//!
//! `pqc-certs` eliminates classical RSA/ECDSA/Ed25519 TLS certificate bottlenecks across
//! post-quantum networks, `erand-nats` / `aethel-sentinel` pinned edge tunnels, `witan` blockchain
//! gossip meshes, and native Rust / WebAssembly (`wasm32-wasip2` & `wasm32-unknown-unknown`) services.
//!
//! ## Core Capabilities
//! 1. **100% Pure Post-Quantum Native Certificates ([`PqcCert`], [`PqcCertBuilder`])**:
//!    Deterministic, injective canonical wire format (`PQC1CERT`), PEM armor, and JSON encoding.
//!    Binds subject identity + `pqc-sig` public key (`ML-DSA` FIPS 204 / `SLH-DSA` FIPS 205 /
//!    `FN-DSA` FIPS 206) + static Module-LWE `pqc-kem` public key (`ML-KEM` FIPS 203) +
//!    first-class [`SentinelScope`] (NATS `*` / `>` wildcards & isolated local broker policy) and
//!    [`WitanGossipScope`] (chain/network ID, epoch, validator role, quorum weight).
//! 2. **Unified Quantum-Resistant Trust Anchoring ([`TrustVerifier`])**:
//!    - **Pinned Sentinel / Peer Anchors**: SHA3-256 key and certificate pinning for `erand-nats` -> Sentinel boundaries.
//!    - **Dual-Signed (2-of-2) & $k$-of-$n$ Threshold Validator Rosters ([`ValidatorRoster`])**: Multi-authority quorum bindings without single-CA SPOFs.
//!    - **Hierarchical Post-Quantum CA Chains**: `Root CA -> Intermediates -> Leaf` enforcing `BasicConstraints` (`max_path_len`), `KeyUsage`, and `NameConstraints`.
//!    - **Fail-Closed Revocation ([`RevocationRegistry`], [`SignedRevocationRecord`])**: Refuses stale/uninitialized state and cascades CA key compromises.
//! 3. **RFC 9881 / RFC 9909 / IETF LAMPS Pure-PQC X.509 v3 & PKCS#8 Bridge ([`x509`])**:
//!    Issues, parses, and verifies standards-compliant ASN.1 DER / `-----BEGIN CERTIFICATE-----`
//!    X.509 v3 certificates (`UTCTime` / `GeneralizedTime`, `ExtendedKeyUsage`, binary IPv4/IPv6 SANs,
//!    external `aethel-tap` / OpenSSL 4 interop, and lossless `0x307` ML-KEM & capability extensions)
//!    plus `-----BEGIN PRIVATE KEY-----` PKCS#8 private keys (`[0] IMPLICIT` 32-byte ML-DSA seeds and
//!    raw SLH-DSA secret keys) in 100% `#![no_std]` + `alloc`.
//!
//! ## Safety & Portability
//! - `#![no_std]` + `alloc` across the entire crate (including `x509` and PKCS#8!).
//! - `#![forbid(unsafe_code)]` with zero C FFI dependencies.
//! - Encoding-only mode via `default-features = false`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod audit_cert;
pub mod cert;
pub mod claims;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod profile;
pub mod revocation;
pub mod roster;
pub mod transparency;
pub mod verify;

#[cfg(feature = "x509")]
pub mod x509;

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Ergonomic top-level re-exports matching `pqc-sig` and `pqc-kem` conventions.
pub use audit_cert::{DualPqcCert, TbsDualPqcCert, DUAL_AUDIT_CERT_CONTEXT};
pub use cert::{
    PqcCert, PqcCertBuilder, SerialNumber, StandalonePopProof, TbsPqcCert, ValidityWindow,
    PEM_LABEL_PQC_CERT,
};
pub use claims::{
    dns_matches, nats_subject_matches, BasicConstraints, ComplianceAuditScope, CustomExtension,
    EndpointSan, GossipRole, KeyUsage, NameConstraints, SentinelScope, SubjectIdentity,
    WitanGossipScope,
};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub use crypto::PqcSigner;
#[cfg(feature = "ml-kem")]
pub use crypto::{encapsulate_pure_lwe, is_pure_lwe_kem, PqcKemKeypair};
pub use crypto::{
    shake256_kdf, shake256_mac, verify_shake256_mac, verify_signature_ctx, Fingerprint,
    PurePqcPolicy, SecurityLevel,
};
pub use error::{CertError, CertResult};
pub use profile::{
    kmac256, kmac256_32, kmac256_64, kmac256_kem_kdf, kmac256_xof, sha3_512, verify_kmac256_32,
    verify_kmac256_64, CryptoDigest, DigestPolicy, KemKdfRole, Transcript, DIGEST_TAG_KMAC256_512,
    DIGEST_TAG_LEGACY_SHA256, DIGEST_TAG_SHA3_512,
};
pub use revocation::{
    RevocationReason, RevocationRegistry, SignedRevocationRecord, TbsRevocation,
    PEM_LABEL_PQC_REVOCATION,
};
pub use roster::{
    RosterAttestation, RosterMember, TbsRoster, ValidatorRoster, PEM_LABEL_PQC_ROSTER,
};
pub use transparency::{
    verify_consistency_proof, verify_inclusion_proof, ClientLogVerifier, ConsistencyProof,
    InclusionProof, KeyLogEvent, KeyLogEventKind, KeyTransparencyLog, SignedTreeHead,
    WitnessCosignature,
};
pub use verify::{TrustProvenance, TrustVerifier, VerifiedPeer};
