//! Pure Post-Quantum Cryptographic policy, unified signer/KEM dispatch, SHA3-256 fingerprints,
//! and FIPS 202 SHAKE256 sponge key derivation / MAC primitives.
//!
//! By design, `pqc-certs` enforces **100% pure post-quantum** cryptography from the first line
//! of code: classical and classical-hybrid algorithms are rejected at policy and dispatch
//! boundaries so no elliptic-curve or RSA reduction ever enters the trust path.

use alloc::string::String;
use core::fmt;
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use pqc_sig::types::SigSecretKey;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
#[cfg(any(
    feature = "ml-dsa",
    feature = "slh-dsa",
    feature = "fndsa",
    feature = "ml-kem"
))]
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Shake256,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[cfg(feature = "ml-kem")]
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey, KemSecretKey, SharedSecret};

use crate::codec::{decode_hex, encode_hex, CanonicalReader, CanonicalWriter, MAX_FIELD_BYTES};
use crate::error::{CertError, CertResult};

/// Domain-separation context for `PqcCert` issuance & verification (FIPS 204/205 `ctx`).
pub const CTX_CERT_SIGN: &[u8] = b"0x307:pqc-certs:cert:v1";
/// Domain-separation context for `ValidatorRoster` quorum attestations.
pub const CTX_ROSTER_SIGN: &[u8] = b"0x307:pqc-certs:roster:v1";
/// Domain-separation context for `SignedRevocationRecord` issuance.
pub const CTX_REVOKE_SIGN: &[u8] = b"0x307:pqc-certs:revoke:v1";
/// Domain-separation context for PQ-TAP server handshake proof-of-possession.
pub const CTX_PQTAP_SERVER_POP: &[u8] = b"0x307:pqc-certs:pqtap-server-pop:v1";
/// Domain-separation context for PQ-TAP client handshake proof-of-possession.
pub const CTX_PQTAP_CLIENT_POP: &[u8] = b"0x307:pqc-certs:pqtap-client-pop:v1";
/// Domain-separation context for standalone challenge/transcript proof-of-possession.
pub const CTX_STANDALONE_POP: &[u8] = b"0x307:pqc-certs:pop:v1";

/// NIST Post-Quantum Security Categories (Strength Floors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecurityLevel {
    /// NIST Level 1 (~128-bit classical / AES-128 quantum security: ML-KEM-512, SLH-DSA-128, FN-DSA-512).
    Level1 = 1,
    /// NIST Level 2 (ML-DSA-44).
    Level2 = 2,
    /// NIST Level 3 (~192-bit classical / AES-192 quantum security: ML-DSA-65, ML-KEM-768, SLH-DSA-192) — **Recommended Default**.
    Level3 = 3,
    /// NIST Level 5 (~256-bit classical / AES-256 quantum security: ML-DSA-87, ML-KEM-1024, SLH-DSA-256, FN-DSA-1024).
    Level5 = 5,
}

impl SecurityLevel {
    /// Nominal security strength in bits.
    pub const fn strength_bits(self) -> u32 {
        match self {
            Self::Level1 => 128,
            Self::Level2 => 128,
            Self::Level3 => 192,
            Self::Level5 => 256,
        }
    }
}

/// Returns the NIST post-quantum `SecurityLevel` for a `SigAlgorithm`.
pub const fn sig_security_level(alg: SigAlgorithm) -> SecurityLevel {
    match alg {
        SigAlgorithm::MlDsa44 => SecurityLevel::Level2,
        SigAlgorithm::MlDsa65 => SecurityLevel::Level3,
        SigAlgorithm::MlDsa87 => SecurityLevel::Level5,
        SigAlgorithm::SlhDsaSha2_128s
        | SigAlgorithm::SlhDsaSha2_128f
        | SigAlgorithm::SlhDsaShake128s
        | SigAlgorithm::SlhDsaShake128f
        | SigAlgorithm::FnDsa512 => SecurityLevel::Level1,
        SigAlgorithm::SlhDsaSha2_192s
        | SigAlgorithm::SlhDsaSha2_192f
        | SigAlgorithm::SlhDsaShake192s
        | SigAlgorithm::SlhDsaShake192f => SecurityLevel::Level3,
        SigAlgorithm::SlhDsaSha2_256s
        | SigAlgorithm::SlhDsaSha2_256f
        | SigAlgorithm::SlhDsaShake256s
        | SigAlgorithm::SlhDsaShake256f
        | SigAlgorithm::FnDsa1024 => SecurityLevel::Level5,
    }
}

/// Returns `true` iff `alg` is a 100% pure post-quantum Module-LWE KEM (ML-KEM FIPS 203),
/// rejecting classical-hybrid X25519 constructions and unimplemented/C-FFI variants.
#[cfg(feature = "ml-kem")]
pub const fn is_pure_lwe_kem(alg: KemAlgorithm) -> bool {
    matches!(
        alg,
        KemAlgorithm::MlKem512 | KemAlgorithm::MlKem768 | KemAlgorithm::MlKem1024
    )
}

/// Returns the NIST post-quantum `SecurityLevel` for a pure Module-LWE `KemAlgorithm`.
#[cfg(feature = "ml-kem")]
pub fn kem_security_level(alg: KemAlgorithm) -> CertResult<SecurityLevel> {
    match alg {
        KemAlgorithm::MlKem512 => Ok(SecurityLevel::Level1),
        KemAlgorithm::MlKem768 => Ok(SecurityLevel::Level3),
        KemAlgorithm::MlKem1024 => Ok(SecurityLevel::Level5),
        other => Err(CertError::ClassicalOrHybridRejected(String::from(
            other.as_str(),
        ))),
    }
}

/// Cryptographic policy enforcing 100% post-quantum algorithms and minimum security levels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurePqcPolicy {
    /// Minimum required NIST post-quantum security category.
    pub min_level: SecurityLevel,
    /// Allow stateless hash-based SLH-DSA (FIPS 205) signatures alongside lattice ML-DSA (FIPS 204).
    pub allow_slh_dsa: bool,
    /// Allow lattice FN-DSA (FIPS 206 / Falcon) signatures when compiled with `fndsa`.
    pub allow_fn_dsa: bool,
}

impl Default for PurePqcPolicy {
    fn default() -> Self {
        Self::level3_default()
    }
}

impl PurePqcPolicy {
    /// Recommended production policy: NIST Level 3 floor (`ML-DSA-65`/`87`, `ML-KEM-768`/`1024`, `SLH-DSA-192`/`256`).
    pub const fn level3_default() -> Self {
        Self {
            min_level: SecurityLevel::Level3,
            allow_slh_dsa: true,
            allow_fn_dsa: true,
        }
    }

    /// High-assurance sovereign/root policy: NIST Level 5 floor (`ML-DSA-87`, `ML-KEM-1024`, `SLH-DSA-256`).
    pub const fn level5() -> Self {
        Self {
            min_level: SecurityLevel::Level5,
            allow_slh_dsa: true,
            allow_fn_dsa: true,
        }
    }

    /// Compact lattice/IoT policy: NIST Level 1/2 floor (`ML-DSA-44`+, `ML-KEM-512`+, `SLH-DSA-128`+).
    pub const fn any_pure_pqc() -> Self {
        Self {
            min_level: SecurityLevel::Level1,
            allow_slh_dsa: true,
            allow_fn_dsa: true,
        }
    }

    /// Strictly lattice Module-LWE / Module-SIS only (`ML-DSA` + `ML-KEM` only, Level 3+).
    pub const fn strict_module_lattice_level3() -> Self {
        Self {
            min_level: SecurityLevel::Level3,
            allow_slh_dsa: false,
            allow_fn_dsa: false,
        }
    }

    /// Validates a `SigPublicKey` against this policy and checks exact NIST byte length.
    pub fn check_sig_public_key(&self, pk: &SigPublicKey) -> CertResult<()> {
        self.check_sig_algorithm(pk.algorithm)?;
        let expected = pk.algorithm.public_key_size();
        if pk.bytes.len() != expected {
            return Err(CertError::InvalidCertificate(alloc::format!(
                "{} public key size mismatch: expected {expected}, got {}",
                pk.algorithm.as_str(),
                pk.bytes.len()
            )));
        }
        Ok(())
    }

    /// Validates a `SigAlgorithm` against this policy.
    pub fn check_sig_algorithm(&self, alg: SigAlgorithm) -> CertResult<()> {
        let is_slh = matches!(
            alg,
            SigAlgorithm::SlhDsaSha2_128s
                | SigAlgorithm::SlhDsaSha2_128f
                | SigAlgorithm::SlhDsaSha2_192s
                | SigAlgorithm::SlhDsaSha2_192f
                | SigAlgorithm::SlhDsaSha2_256s
                | SigAlgorithm::SlhDsaSha2_256f
                | SigAlgorithm::SlhDsaShake128s
                | SigAlgorithm::SlhDsaShake128f
                | SigAlgorithm::SlhDsaShake192s
                | SigAlgorithm::SlhDsaShake192f
                | SigAlgorithm::SlhDsaShake256s
                | SigAlgorithm::SlhDsaShake256f
        );
        if is_slh && !self.allow_slh_dsa {
            return Err(CertError::InvalidCertificate(alloc::format!(
                "SLH-DSA algorithm {} disabled by policy",
                alg.as_str()
            )));
        }
        let is_fn = matches!(alg, SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024);
        if is_fn && !self.allow_fn_dsa {
            return Err(CertError::InvalidCertificate(alloc::format!(
                "FN-DSA algorithm {} disabled by policy",
                alg.as_str()
            )));
        }
        let level = sig_security_level(alg);
        if level < self.min_level {
            return Err(CertError::SecurityLevelTooLow {
                algorithm: String::from(alg.as_str()),
                actual_bits: level.strength_bits(),
                required_bits: self.min_level.strength_bits(),
            });
        }
        Ok(())
    }

    /// Validates a `KemPublicKey` ensuring 100% pure Module-LWE (`ML-KEM`) and minimum level.
    #[cfg(feature = "ml-kem")]
    pub fn check_kem_public_key(&self, pk: &KemPublicKey) -> CertResult<()> {
        let level = kem_security_level(pk.algorithm)?;
        if level < self.min_level {
            return Err(CertError::SecurityLevelTooLow {
                algorithm: String::from(pk.algorithm.as_str()),
                actual_bits: level.strength_bits(),
                required_bits: self.min_level.strength_bits(),
            });
        }
        let expected = pk.algorithm.public_key_size();
        if expected > 0 && pk.bytes.len() != expected {
            return Err(CertError::InvalidCertificate(alloc::format!(
                "{} public key size mismatch: expected {expected}, got {}",
                pk.algorithm.as_str(),
                pk.bytes.len()
            )));
        }
        Ok(())
    }
}

/// Domain-separated 32-byte SHA3-256 cryptographic fingerprint for keys, certificates, and rosters.
#[derive(Clone, Copy, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fingerprint(pub [u8; 32]);

impl PartialEq for Fingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Fingerprint {}

impl core::hash::Hash for Fingerprint {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Fingerprint {
    /// Computes a domain-separated SHA3-256 fingerprint over arbitrary bytes.
    pub fn of_domain_bytes(domain: &[u8], payload: &[u8]) -> Self {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, (domain.len() as u32).to_be_bytes());
        Digest::update(&mut h, domain);
        Digest::update(&mut h, (payload.len() as u64).to_be_bytes());
        Digest::update(&mut h, payload);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Self(arr)
    }

    /// Computes the canonical SHA3-256 fingerprint of a `SigPublicKey`.
    pub fn of_sig_public_key(pk: &SigPublicKey) -> Self {
        let alg = pk.algorithm.as_str().as_bytes();
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"0x307:pqc-certs:sig-pk:v1");
        Digest::update(&mut h, (alg.len() as u32).to_be_bytes());
        Digest::update(&mut h, alg);
        Digest::update(&mut h, (pk.bytes.len() as u32).to_be_bytes());
        Digest::update(&mut h, &pk.bytes);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Self(arr)
    }

    /// Computes the canonical SHA3-256 fingerprint of a `KemPublicKey`.
    #[cfg(feature = "ml-kem")]
    pub fn of_kem_public_key(pk: &KemPublicKey) -> Self {
        let alg = pk.algorithm.as_str().as_bytes();
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"0x307:pqc-certs:kem-pk:v1");
        Digest::update(&mut h, (alg.len() as u32).to_be_bytes());
        Digest::update(&mut h, alg);
        Digest::update(&mut h, (pk.bytes.len() as u32).to_be_bytes());
        Digest::update(&mut h, &pk.bytes);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Self(arr)
    }

    /// Returns the raw 32-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes as a 64-character lowercase hex string.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 64-character hex string.
    pub fn from_hex(s: &str) -> CertResult<Self> {
        let v = decode_hex(s)?;
        let arr: [u8; 32] = v
            .try_into()
            .map_err(|_| CertError::Armor(String::from("fingerprint hex must be 32 bytes")))?;
        Ok(Self(arr))
    }
}

/// Canonical wire encoding helpers for `pqc_sig` and `pqc_kem` types.
pub fn write_sig_algorithm(w: &mut CanonicalWriter, alg: SigAlgorithm) -> CertResult<()> {
    w.write_str(alg.as_str())
}

/// Reads a `SigAlgorithm` by its canonical identifier string.
pub fn read_sig_algorithm(r: &mut CanonicalReader<'_>) -> CertResult<SigAlgorithm> {
    let s = r.read_str(64)?;
    parse_sig_algorithm(&s)
}

/// Parses a `SigAlgorithm` from its canonical `as_str()` representation.
pub fn parse_sig_algorithm(s: &str) -> CertResult<SigAlgorithm> {
    const ALL: &[SigAlgorithm] = &[
        SigAlgorithm::MlDsa44,
        SigAlgorithm::MlDsa65,
        SigAlgorithm::MlDsa87,
        SigAlgorithm::SlhDsaSha2_128s,
        SigAlgorithm::SlhDsaSha2_128f,
        SigAlgorithm::SlhDsaSha2_192s,
        SigAlgorithm::SlhDsaSha2_192f,
        SigAlgorithm::SlhDsaSha2_256s,
        SigAlgorithm::SlhDsaSha2_256f,
        SigAlgorithm::SlhDsaShake128s,
        SigAlgorithm::SlhDsaShake128f,
        SigAlgorithm::SlhDsaShake192s,
        SigAlgorithm::SlhDsaShake192f,
        SigAlgorithm::SlhDsaShake256s,
        SigAlgorithm::SlhDsaShake256f,
        SigAlgorithm::FnDsa512,
        SigAlgorithm::FnDsa1024,
    ];
    for &alg in ALL {
        if alg.as_str() == s {
            return Ok(alg);
        }
    }
    Err(CertError::Codec(alloc::format!(
        "unknown PQC signature algorithm: {s}"
    )))
}

/// Writes a `SigPublicKey` in canonical form.
pub fn write_sig_public_key(w: &mut CanonicalWriter, pk: &SigPublicKey) -> CertResult<()> {
    write_sig_algorithm(w, pk.algorithm)?;
    w.write_bytes(&pk.bytes)
}

/// Reads a `SigPublicKey` from canonical form.
pub fn read_sig_public_key(r: &mut CanonicalReader<'_>) -> CertResult<SigPublicKey> {
    let alg = read_sig_algorithm(r)?;
    let bytes = r.read_bytes(MAX_FIELD_BYTES)?;
    if bytes.len() != alg.public_key_size() {
        return Err(CertError::Codec(alloc::format!(
            "invalid {} public key length: {}",
            alg.as_str(),
            bytes.len()
        )));
    }
    Ok(SigPublicKey::new(alg, bytes))
}

/// Writes a `Signature` in canonical form.
pub fn write_signature(w: &mut CanonicalWriter, sig: &Signature) -> CertResult<()> {
    write_sig_algorithm(w, sig.algorithm)?;
    w.write_bytes(&sig.bytes)
}

/// Reads a `Signature` from canonical form.
pub fn read_signature(r: &mut CanonicalReader<'_>) -> CertResult<Signature> {
    let alg = read_sig_algorithm(r)?;
    let bytes = r.read_bytes(MAX_FIELD_BYTES)?;
    if bytes.is_empty() || bytes.len() > alg.signature_size() {
        return Err(CertError::Codec(alloc::format!(
            "invalid {} signature length: {}",
            alg.as_str(),
            bytes.len()
        )));
    }
    Ok(Signature::new(alg, bytes))
}

/// Writes a pure-LWE `KemPublicKey` in canonical form.
#[cfg(feature = "ml-kem")]
pub fn write_kem_public_key(w: &mut CanonicalWriter, pk: &KemPublicKey) -> CertResult<()> {
    if !is_pure_lwe_kem(pk.algorithm) {
        return Err(CertError::ClassicalOrHybridRejected(String::from(
            pk.algorithm.as_str(),
        )));
    }
    w.write_str(pk.algorithm.as_str())?;
    w.write_bytes(&pk.bytes)
}

/// Reads a pure-LWE `KemPublicKey` from canonical form.
#[cfg(feature = "ml-kem")]
pub fn read_kem_public_key(r: &mut CanonicalReader<'_>) -> CertResult<KemPublicKey> {
    let s = r.read_str(64)?;
    let alg = parse_pure_kem_algorithm(&s)?;
    let bytes = r.read_bytes(MAX_FIELD_BYTES)?;
    if bytes.len() != alg.public_key_size() {
        return Err(CertError::Codec(alloc::format!(
            "invalid {} public key length: {}",
            alg.as_str(),
            bytes.len()
        )));
    }
    Ok(KemPublicKey::new(alg, bytes))
}

/// Parses a pure Module-LWE `KemAlgorithm` from its identifier string.
#[cfg(feature = "ml-kem")]
pub fn parse_pure_kem_algorithm(s: &str) -> CertResult<KemAlgorithm> {
    for alg in [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ] {
        if alg.as_str() == s {
            return Ok(alg);
        }
    }
    Err(CertError::ClassicalOrHybridRejected(String::from(s)))
}

/// Unified pure-PQC signing keypair across FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA),
/// and optional FIPS 206 (FN-DSA).
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub enum PqcSigner {
    /// ML-DSA-44 (NIST FIPS 204, Level 2).
    #[cfg(feature = "ml-dsa")]
    MlDsa44(pqc_sig::fips204::MlDsa44Keypair),
    /// ML-DSA-65 (NIST FIPS 204, Level 3 — Recommended Default).
    #[cfg(feature = "ml-dsa")]
    MlDsa65(pqc_sig::fips204::MlDsa65Keypair),
    /// ML-DSA-87 (NIST FIPS 204, Level 5).
    #[cfg(feature = "ml-dsa")]
    MlDsa87(pqc_sig::fips204::MlDsa87Keypair),
    /// SLH-DSA-SHA2-128s (NIST FIPS 205, Level 1).
    #[cfg(feature = "slh-dsa")]
    SlhDsaSha2_128s(pqc_sig::fips205::SlhDsaSha2_128sKeypair),
    /// SLH-DSA-SHA2-128f (NIST FIPS 205, Level 1).
    #[cfg(feature = "slh-dsa")]
    SlhDsaSha2_128f(pqc_sig::fips205::SlhDsaSha2_128fKeypair),
    /// SLH-DSA-SHA2-192s (NIST FIPS 205, Level 3).
    #[cfg(feature = "slh-dsa")]
    SlhDsaSha2_192s(pqc_sig::fips205::SlhDsaSha2_192sKeypair),
    /// SLH-DSA-SHA2-192f (NIST FIPS 205, Level 3).
    #[cfg(feature = "slh-dsa")]
    SlhDsaSha2_192f(pqc_sig::fips205::SlhDsaSha2_192fKeypair),
    /// SLH-DSA-SHA2-256s (NIST FIPS 205, Level 5).
    #[cfg(feature = "slh-dsa")]
    SlhDsaSha2_256s(pqc_sig::fips205::SlhDsaSha2_256sKeypair),
    /// SLH-DSA-SHA2-256f (NIST FIPS 205, Level 5).
    #[cfg(feature = "slh-dsa")]
    SlhDsaSha2_256f(pqc_sig::fips205::SlhDsaSha2_256fKeypair),
    /// SLH-DSA-SHAKE-128s (NIST FIPS 205, Level 1).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128s(pqc_sig::fips205::SlhDsaShake128sKeypair),
    /// SLH-DSA-SHAKE-128f (NIST FIPS 205, Level 1).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake128f(pqc_sig::fips205::SlhDsaShake128fKeypair),
    /// SLH-DSA-SHAKE-192s (NIST FIPS 205, Level 3).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192s(pqc_sig::fips205::SlhDsaShake192sKeypair),
    /// SLH-DSA-SHAKE-192f (NIST FIPS 205, Level 3).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake192f(pqc_sig::fips205::SlhDsaShake192fKeypair),
    /// SLH-DSA-SHAKE-256s (NIST FIPS 205, Level 5).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256s(pqc_sig::fips205::SlhDsaShake256sKeypair),
    /// SLH-DSA-SHAKE-256f (NIST FIPS 205, Level 5).
    #[cfg(feature = "slh-dsa")]
    SlhDsaShake256f(pqc_sig::fips205::SlhDsaShake256fKeypair),
    /// FN-DSA-512 (NIST FIPS 206, Level 1).
    #[cfg(feature = "fndsa")]
    FnDsa512(pqc_sig::fips206::FnDsa512Keypair),
    /// FN-DSA-1024 (NIST FIPS 206, Level 5).
    #[cfg(feature = "fndsa")]
    FnDsa1024(pqc_sig::fips206::FnDsa1024Keypair),
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
impl fmt::Debug for PqcSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PqcSigner([REDACTED])")
    }
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
impl PqcSigner {
    /// Generates a new pure-PQC signing keypair for `alg` using caller-supplied CSPRNG.
    #[allow(unused_variables)]
    pub fn generate<R: CryptoRng + RngCore>(alg: SigAlgorithm, rng: &mut R) -> CertResult<Self> {
        match alg {
            #[cfg(feature = "ml-dsa")]
            SigAlgorithm::MlDsa44 => Ok(Self::MlDsa44(pqc_sig::fips204::MlDsa44Keypair::generate(
                rng,
            )?)),
            #[cfg(feature = "ml-dsa")]
            SigAlgorithm::MlDsa65 => Ok(Self::MlDsa65(pqc_sig::fips204::MlDsa65Keypair::generate(
                rng,
            )?)),
            #[cfg(feature = "ml-dsa")]
            SigAlgorithm::MlDsa87 => Ok(Self::MlDsa87(pqc_sig::fips204::MlDsa87Keypair::generate(
                rng,
            )?)),
            #[cfg(not(feature = "ml-dsa"))]
            SigAlgorithm::MlDsa44 | SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87 => {
                Err(CertError::AlgorithmFeatureDisabled("ml-dsa"))
            }

            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_128s => Ok(Self::SlhDsaSha2_128s(
                pqc_sig::fips205::SlhDsaSha2_128sKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_128f => Ok(Self::SlhDsaSha2_128f(
                pqc_sig::fips205::SlhDsaSha2_128fKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_192s => Ok(Self::SlhDsaSha2_192s(
                pqc_sig::fips205::SlhDsaSha2_192sKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_192f => Ok(Self::SlhDsaSha2_192f(
                pqc_sig::fips205::SlhDsaSha2_192fKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_256s => Ok(Self::SlhDsaSha2_256s(
                pqc_sig::fips205::SlhDsaSha2_256sKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_256f => Ok(Self::SlhDsaSha2_256f(
                pqc_sig::fips205::SlhDsaSha2_256fKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake128s => Ok(Self::SlhDsaShake128s(
                pqc_sig::fips205::SlhDsaShake128sKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake128f => Ok(Self::SlhDsaShake128f(
                pqc_sig::fips205::SlhDsaShake128fKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake192s => Ok(Self::SlhDsaShake192s(
                pqc_sig::fips205::SlhDsaShake192sKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake192f => Ok(Self::SlhDsaShake192f(
                pqc_sig::fips205::SlhDsaShake192fKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake256s => Ok(Self::SlhDsaShake256s(
                pqc_sig::fips205::SlhDsaShake256sKeypair::generate(rng)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake256f => Ok(Self::SlhDsaShake256f(
                pqc_sig::fips205::SlhDsaShake256fKeypair::generate(rng)?,
            )),
            #[cfg(not(feature = "slh-dsa"))]
            SigAlgorithm::SlhDsaSha2_128s
            | SigAlgorithm::SlhDsaSha2_128f
            | SigAlgorithm::SlhDsaSha2_192s
            | SigAlgorithm::SlhDsaSha2_192f
            | SigAlgorithm::SlhDsaSha2_256s
            | SigAlgorithm::SlhDsaSha2_256f
            | SigAlgorithm::SlhDsaShake128s
            | SigAlgorithm::SlhDsaShake128f
            | SigAlgorithm::SlhDsaShake192s
            | SigAlgorithm::SlhDsaShake192f
            | SigAlgorithm::SlhDsaShake256s
            | SigAlgorithm::SlhDsaShake256f => Err(CertError::AlgorithmFeatureDisabled("slh-dsa")),

            #[cfg(feature = "fndsa")]
            SigAlgorithm::FnDsa512 => Ok(Self::FnDsa512(
                pqc_sig::fips206::FnDsa512Keypair::generate(rng)?,
            )),
            #[cfg(feature = "fndsa")]
            SigAlgorithm::FnDsa1024 => Ok(Self::FnDsa1024(
                pqc_sig::fips206::FnDsa1024Keypair::generate(rng)?,
            )),
            #[cfg(not(feature = "fndsa"))]
            SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => {
                Err(CertError::AlgorithmFeatureDisabled("fndsa"))
            }
        }
    }

    /// Generates the recommended default NIST Level 3 ML-DSA-65 keypair.
    #[cfg(feature = "ml-dsa")]
    pub fn generate_ml_dsa_65<R: CryptoRng + RngCore>(rng: &mut R) -> CertResult<Self> {
        Self::generate(SigAlgorithm::MlDsa65, rng)
    }

    /// Restores a `PqcSigner` from a `SigSecretKey`.
    #[allow(unused_variables)]
    pub fn from_secret_key(sk: &SigSecretKey) -> CertResult<Self> {
        let b = sk.as_bytes();
        match sk.algorithm {
            #[cfg(feature = "ml-dsa")]
            SigAlgorithm::MlDsa44 => Ok(Self::MlDsa44(
                pqc_sig::fips204::MlDsa44Keypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "ml-dsa")]
            SigAlgorithm::MlDsa65 => Ok(Self::MlDsa65(
                pqc_sig::fips204::MlDsa65Keypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "ml-dsa")]
            SigAlgorithm::MlDsa87 => Ok(Self::MlDsa87(
                pqc_sig::fips204::MlDsa87Keypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(not(feature = "ml-dsa"))]
            SigAlgorithm::MlDsa44 | SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87 => {
                Err(CertError::AlgorithmFeatureDisabled("ml-dsa"))
            }

            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_128s => Ok(Self::SlhDsaSha2_128s(
                pqc_sig::fips205::SlhDsaSha2_128sKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_128f => Ok(Self::SlhDsaSha2_128f(
                pqc_sig::fips205::SlhDsaSha2_128fKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_192s => Ok(Self::SlhDsaSha2_192s(
                pqc_sig::fips205::SlhDsaSha2_192sKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_192f => Ok(Self::SlhDsaSha2_192f(
                pqc_sig::fips205::SlhDsaSha2_192fKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_256s => Ok(Self::SlhDsaSha2_256s(
                pqc_sig::fips205::SlhDsaSha2_256sKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaSha2_256f => Ok(Self::SlhDsaSha2_256f(
                pqc_sig::fips205::SlhDsaSha2_256fKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake128s => Ok(Self::SlhDsaShake128s(
                pqc_sig::fips205::SlhDsaShake128sKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake128f => Ok(Self::SlhDsaShake128f(
                pqc_sig::fips205::SlhDsaShake128fKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake192s => Ok(Self::SlhDsaShake192s(
                pqc_sig::fips205::SlhDsaShake192sKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake192f => Ok(Self::SlhDsaShake192f(
                pqc_sig::fips205::SlhDsaShake192fKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake256s => Ok(Self::SlhDsaShake256s(
                pqc_sig::fips205::SlhDsaShake256sKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(feature = "slh-dsa")]
            SigAlgorithm::SlhDsaShake256f => Ok(Self::SlhDsaShake256f(
                pqc_sig::fips205::SlhDsaShake256fKeypair::from_secret_key_bytes(b)?,
            )),
            #[cfg(not(feature = "slh-dsa"))]
            SigAlgorithm::SlhDsaSha2_128s
            | SigAlgorithm::SlhDsaSha2_128f
            | SigAlgorithm::SlhDsaSha2_192s
            | SigAlgorithm::SlhDsaSha2_192f
            | SigAlgorithm::SlhDsaSha2_256s
            | SigAlgorithm::SlhDsaSha2_256f
            | SigAlgorithm::SlhDsaShake128s
            | SigAlgorithm::SlhDsaShake128f
            | SigAlgorithm::SlhDsaShake192s
            | SigAlgorithm::SlhDsaShake192f
            | SigAlgorithm::SlhDsaShake256s
            | SigAlgorithm::SlhDsaShake256f => Err(CertError::AlgorithmFeatureDisabled("slh-dsa")),

            #[cfg(feature = "fndsa")]
            SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => Err(CertError::Signature(
                String::from("FN-DSA requires public + secret key bytes; use PqcSigner::from_fn_dsa_key_bytes"),
            )),
            #[cfg(not(feature = "fndsa"))]
            SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => {
                Err(CertError::AlgorithmFeatureDisabled("fndsa"))
            }
        }
    }

    /// Restores an `FN-DSA-512` or `FN-DSA-1024` keypair from `(public_key_bytes, secret_key_bytes)`.
    #[cfg(feature = "fndsa")]
    pub fn from_fn_dsa_key_bytes(
        alg: SigAlgorithm,
        pk_bytes: &[u8],
        sk_bytes: &[u8],
    ) -> CertResult<Self> {
        match alg {
            SigAlgorithm::FnDsa512 => Ok(Self::FnDsa512(
                pqc_sig::fips206::FnDsa512Keypair::from_key_bytes(pk_bytes, sk_bytes)?,
            )),
            SigAlgorithm::FnDsa1024 => Ok(Self::FnDsa1024(
                pqc_sig::fips206::FnDsa1024Keypair::from_key_bytes(pk_bytes, sk_bytes)?,
            )),
            other => Err(CertError::Signature(alloc::format!(
                "expected FN-DSA algorithm, got {}",
                other.as_str()
            ))),
        }
    }

    /// Returns the public verifying key.
    pub fn public_key(&self) -> SigPublicKey {
        match *self {
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(ref kp) => kp.public_key(),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(ref kp) => kp.public_key(),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128s(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128f(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192s(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192f(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256f(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(ref kp) => kp.public_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(ref kp) => kp.public_key(),
            #[cfg(feature = "fndsa")]
            Self::FnDsa512(ref kp) => kp.public_key(),
            #[cfg(feature = "fndsa")]
            Self::FnDsa1024(ref kp) => kp.public_key(),
        }
    }

    /// Exports the zeroizing `SigSecretKey`.
    pub fn secret_key(&self) -> SigSecretKey {
        match *self {
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(ref kp) => kp.secret_key(),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(ref kp) => kp.secret_key(),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128s(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128f(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192s(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192f(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256f(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(ref kp) => kp.secret_key(),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(ref kp) => kp.secret_key(),
            #[cfg(feature = "fndsa")]
            Self::FnDsa512(ref kp) => kp.secret_key(),
            #[cfg(feature = "fndsa")]
            Self::FnDsa1024(ref kp) => kp.secret_key(),
        }
    }

    /// Computes the SHA3-256 fingerprint of this signer's public key.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_sig_public_key(&self.public_key())
    }

    /// Signs `message` with FIPS domain-separation `ctx` using CSPRNG hedging.
    #[allow(unused_variables)]
    pub fn sign_ctx<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        message: &[u8],
    ) -> CertResult<Signature> {
        let sig = match *self {
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128s(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128f(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192s(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192f(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256f(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "fndsa")]
            Self::FnDsa512(ref kp) => kp.sign_ctx(rng, ctx, message)?,
            #[cfg(feature = "fndsa")]
            Self::FnDsa1024(ref kp) => kp.sign_ctx(rng, ctx, message)?,
        };
        Ok(sig)
    }

    /// Signs `message` deterministically with FIPS domain-separation `ctx` (ideal for reproducible certs & rosters).
    #[allow(unused_variables)]
    pub fn sign_ctx_deterministic(&self, ctx: &[u8], message: &[u8]) -> CertResult<Signature> {
        let sig = match *self {
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128s(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_128f(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192s(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_192f(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256f(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128s(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake128f(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192s(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake192f(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256f(ref kp) => kp.sign_ctx_deterministic(ctx, message)?,
            #[cfg(feature = "fndsa")]
            Self::FnDsa512(ref kp) => {
                let sk = kp.secret_key();
                let mut drng = Shake256DetRng::new(sk.as_bytes(), ctx, message);
                kp.sign_ctx(&mut drng, ctx, message)?
            }
            #[cfg(feature = "fndsa")]
            Self::FnDsa1024(ref kp) => {
                let sk = kp.secret_key();
                let mut drng = Shake256DetRng::new(sk.as_bytes(), ctx, message);
                kp.sign_ctx(&mut drng, ctx, message)?
            }
        };
        Ok(sig)
    }
}

#[cfg(feature = "fndsa")]
struct Shake256DetRng {
    reader: sha3::Shake256Reader,
}

#[cfg(feature = "fndsa")]
impl Shake256DetRng {
    fn new(sk_bytes: &[u8], ctx: &[u8], msg: &[u8]) -> Self {
        let mut xof = Shake256::default();
        Update::update(&mut xof, b"0x307:pqc-certs:fndsa-det-rng:v1");
        Update::update(&mut xof, &(sk_bytes.len() as u32).to_be_bytes());
        Update::update(&mut xof, sk_bytes);
        Update::update(&mut xof, &(ctx.len() as u32).to_be_bytes());
        Update::update(&mut xof, ctx);
        Update::update(&mut xof, &(msg.len() as u64).to_be_bytes());
        Update::update(&mut xof, msg);
        Self {
            reader: xof.finalize_xof(),
        }
    }
}

#[cfg(feature = "fndsa")]
impl RngCore for Shake256DetRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.reader.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[cfg(feature = "fndsa")]
impl CryptoRng for Shake256DetRng {}

/// Verifies a pure-PQC signature with domain-separation `ctx` under `policy`.
#[allow(unused_variables)]
pub fn verify_signature_ctx(
    public_key: &SigPublicKey,
    ctx: &[u8],
    message: &[u8],
    signature: &Signature,
    policy: &PurePqcPolicy,
) -> CertResult<()> {
    if public_key.algorithm != signature.algorithm {
        return Err(CertError::Signature(alloc::format!(
            "public key algorithm ({}) does not match signature algorithm ({})",
            public_key.algorithm.as_str(),
            signature.algorithm.as_str()
        )));
    }
    policy.check_sig_public_key(public_key)?;

    match public_key.algorithm {
        #[cfg(feature = "ml-dsa")]
        SigAlgorithm::MlDsa44 => {
            pqc_sig::fips204::MlDsa44Keypair::verify_ctx(public_key, ctx, message, signature)?;
        }
        #[cfg(feature = "ml-dsa")]
        SigAlgorithm::MlDsa65 => {
            pqc_sig::fips204::MlDsa65Keypair::verify_ctx(public_key, ctx, message, signature)?;
        }
        #[cfg(feature = "ml-dsa")]
        SigAlgorithm::MlDsa87 => {
            pqc_sig::fips204::MlDsa87Keypair::verify_ctx(public_key, ctx, message, signature)?;
        }
        #[cfg(not(feature = "ml-dsa"))]
        SigAlgorithm::MlDsa44 | SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87 => {
            return Err(CertError::AlgorithmFeatureDisabled("ml-dsa"));
        }

        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_128s => {
            pqc_sig::fips205::SlhDsaSha2_128sKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_128f => {
            pqc_sig::fips205::SlhDsaSha2_128fKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_192s => {
            pqc_sig::fips205::SlhDsaSha2_192sKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_192f => {
            pqc_sig::fips205::SlhDsaSha2_192fKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_256s => {
            pqc_sig::fips205::SlhDsaSha2_256sKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_256f => {
            pqc_sig::fips205::SlhDsaSha2_256fKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake128s => {
            pqc_sig::fips205::SlhDsaShake128sKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake128f => {
            pqc_sig::fips205::SlhDsaShake128fKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake192s => {
            pqc_sig::fips205::SlhDsaShake192sKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake192f => {
            pqc_sig::fips205::SlhDsaShake192fKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake256s => {
            pqc_sig::fips205::SlhDsaShake256sKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake256f => {
            pqc_sig::fips205::SlhDsaShake256fKeypair::verify_ctx(
                public_key, ctx, message, signature,
            )?;
        }
        #[cfg(not(feature = "slh-dsa"))]
        SigAlgorithm::SlhDsaSha2_128s
        | SigAlgorithm::SlhDsaSha2_128f
        | SigAlgorithm::SlhDsaSha2_192s
        | SigAlgorithm::SlhDsaSha2_192f
        | SigAlgorithm::SlhDsaSha2_256s
        | SigAlgorithm::SlhDsaSha2_256f
        | SigAlgorithm::SlhDsaShake128s
        | SigAlgorithm::SlhDsaShake128f
        | SigAlgorithm::SlhDsaShake192s
        | SigAlgorithm::SlhDsaShake192f
        | SigAlgorithm::SlhDsaShake256s
        | SigAlgorithm::SlhDsaShake256f => {
            return Err(CertError::AlgorithmFeatureDisabled("slh-dsa"));
        }

        #[cfg(feature = "fndsa")]
        SigAlgorithm::FnDsa512 => {
            pqc_sig::fips206::FnDsa512Keypair::verify_ctx(public_key, ctx, message, signature)?;
        }
        #[cfg(feature = "fndsa")]
        SigAlgorithm::FnDsa1024 => {
            pqc_sig::fips206::FnDsa1024Keypair::verify_ctx(public_key, ctx, message, signature)?;
        }
        #[cfg(not(feature = "fndsa"))]
        SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => {
            return Err(CertError::AlgorithmFeatureDisabled("fndsa"));
        }
    }
    #[allow(unreachable_code)]
    Ok(())
}

/// Unified 100% pure Module-LWE KEM keypair (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, FIPS 203).
///
/// Underlying keypairs implement `ZeroizeOnDrop` automatically.
#[cfg(feature = "ml-kem")]
pub enum PqcKemKeypair {
    /// ML-KEM-512 (NIST FIPS 203, Level 1).
    MlKem512(pqc_kem::fips203::ml_kem_512::MlKem512Keypair),
    /// ML-KEM-768 (NIST FIPS 203, Level 3 — Recommended Default).
    MlKem768(pqc_kem::fips203::ml_kem_768::MlKem768Keypair),
    /// ML-KEM-1024 (NIST FIPS 203, Level 5).
    MlKem1024(pqc_kem::fips203::ml_kem_1024::MlKem1024Keypair),
}

#[cfg(feature = "ml-kem")]
impl fmt::Debug for PqcKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PqcKemKeypair([REDACTED])")
    }
}

#[cfg(feature = "ml-kem")]
impl PqcKemKeypair {
    /// Generates a pure Module-LWE KEM keypair, rejecting any hybrid or classical algorithm.
    pub fn generate<R: CryptoRng + RngCore>(alg: KemAlgorithm, rng: &mut R) -> CertResult<Self> {
        match alg {
            KemAlgorithm::MlKem512 => Ok(Self::MlKem512(
                pqc_kem::fips203::ml_kem_512::MlKem512Keypair::generate(rng)?,
            )),
            KemAlgorithm::MlKem768 => Ok(Self::MlKem768(
                pqc_kem::fips203::ml_kem_768::MlKem768Keypair::generate(rng)?,
            )),
            KemAlgorithm::MlKem1024 => Ok(Self::MlKem1024(
                pqc_kem::fips203::ml_kem_1024::MlKem1024Keypair::generate(rng)?,
            )),
            other => Err(CertError::ClassicalOrHybridRejected(String::from(
                other.as_str(),
            ))),
        }
    }

    /// Generates the recommended default NIST Level 3 ML-KEM-768 keypair.
    pub fn generate_ml_kem_768<R: CryptoRng + RngCore>(rng: &mut R) -> CertResult<Self> {
        Self::generate(KemAlgorithm::MlKem768, rng)
    }

    /// Restores a pure Module-LWE KEM keypair from a 64-byte seed.
    pub fn from_secret_key(sk: &KemSecretKey) -> CertResult<Self> {
        match sk.algorithm {
            KemAlgorithm::MlKem512 => Ok(Self::MlKem512(
                pqc_kem::fips203::ml_kem_512::MlKem512Keypair::from_secret_key_bytes(
                    sk.as_bytes(),
                )?,
            )),
            KemAlgorithm::MlKem768 => Ok(Self::MlKem768(
                pqc_kem::fips203::ml_kem_768::MlKem768Keypair::from_secret_key_bytes(
                    sk.as_bytes(),
                )?,
            )),
            KemAlgorithm::MlKem1024 => Ok(Self::MlKem1024(
                pqc_kem::fips203::ml_kem_1024::MlKem1024Keypair::from_secret_key_bytes(
                    sk.as_bytes(),
                )?,
            )),
            other => Err(CertError::ClassicalOrHybridRejected(String::from(
                other.as_str(),
            ))),
        }
    }

    /// Returns the public encapsulation key.
    pub fn public_key(&self) -> KemPublicKey {
        match self {
            Self::MlKem512(kp) => kp.public_key(),
            Self::MlKem768(kp) => kp.public_key(),
            Self::MlKem1024(kp) => kp.public_key(),
        }
    }

    /// Exports the zeroizing 64-byte `KemSecretKey` seed.
    pub fn try_secret_key(&self) -> CertResult<KemSecretKey> {
        match self {
            Self::MlKem512(kp) => Ok(kp.try_secret_key()?),
            Self::MlKem768(kp) => Ok(kp.try_secret_key()?),
            Self::MlKem1024(kp) => Ok(kp.try_secret_key()?),
        }
    }

    /// Computes the SHA3-256 fingerprint of this KEM public key.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_kem_public_key(&self.public_key())
    }

    /// Decapsulates a pure Module-LWE ciphertext to recover the 32-byte `SharedSecret`.
    pub fn decapsulate(&self, ct: &KemCiphertext) -> CertResult<SharedSecret> {
        match self {
            Self::MlKem512(kp) => Ok(kp.decapsulate(ct)?),
            Self::MlKem768(kp) => Ok(kp.decapsulate(ct)?),
            Self::MlKem1024(kp) => Ok(kp.decapsulate(ct)?),
        }
    }
}

/// Encapsulates a shared secret to a recipient's pure Module-LWE `KemPublicKey` under `policy`.
#[cfg(feature = "ml-kem")]
pub fn encapsulate_pure_lwe<R: CryptoRng + RngCore>(
    rng: &mut R,
    recipient_pk: &KemPublicKey,
    policy: &PurePqcPolicy,
) -> CertResult<(KemCiphertext, SharedSecret)> {
    policy.check_kem_public_key(recipient_pk)?;
    match recipient_pk.algorithm {
        KemAlgorithm::MlKem512 => Ok(pqc_kem::fips203::ml_kem_512::MlKem512Keypair::encapsulate(
            rng,
            recipient_pk,
        )?),
        KemAlgorithm::MlKem768 => Ok(pqc_kem::fips203::ml_kem_768::MlKem768Keypair::encapsulate(
            rng,
            recipient_pk,
        )?),
        KemAlgorithm::MlKem1024 => {
            Ok(pqc_kem::fips203::ml_kem_1024::MlKem1024Keypair::encapsulate(rng, recipient_pk)?)
        }
        other => Err(CertError::ClassicalOrHybridRejected(String::from(
            other.as_str(),
        ))),
    }
}

/// Pure FIPS 202 `SHAKE256` sponge KDF with length-framed domain separation.
pub fn shake256_kdf<const N: usize>(domain: &[u8], inputs: &[&[u8]]) -> [u8; N] {
    let mut xof = Shake256::default();
    Update::update(&mut xof, b"0x307:shake256-kdf:v1");
    Update::update(&mut xof, &(domain.len() as u32).to_be_bytes());
    Update::update(&mut xof, domain);
    Update::update(&mut xof, &(inputs.len() as u32).to_be_bytes());
    for part in inputs {
        Update::update(&mut xof, &(part.len() as u64).to_be_bytes());
        Update::update(&mut xof, part);
    }
    let mut out = [0u8; N];
    xof.finalize_xof().read(&mut out);
    out
}

/// Computes a 32-byte FIPS 202 `SHAKE256` keyed MAC (`KMAC`-style length-framed sponge MAC).
pub fn shake256_mac(key: &[u8; 32], domain: &[u8], transcript: &[u8]) -> [u8; 32] {
    shake256_kdf::<32>(domain, &[key.as_slice(), transcript])
}

/// Constant-time verification of a 32-byte `SHAKE256` MAC tag.
pub fn verify_shake256_mac(
    key: &[u8; 32],
    domain: &[u8],
    transcript: &[u8],
    expected_tag: &[u8; 32],
) -> CertResult<()> {
    let mut computed = shake256_mac(key, domain, transcript);
    let ok: bool = computed.ct_eq(expected_tag).into();
    computed.zeroize();
    if !ok {
        return Err(CertError::Signature(String::from(
            "SHAKE256 confirmation MAC mismatch",
        )));
    }
    #[allow(unreachable_code)]
    Ok(())
}
