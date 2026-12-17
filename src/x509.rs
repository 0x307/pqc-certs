//! Pure-Rust, 100% Post-Quantum RFC 9881 / RFC 9909 / IETF LAMPS X.509 v3 & PKCS#8 Bridge.
//!
//! Enables issuing, parsing, and verifying standards-compliant ASN.1 DER and PEM
//! (`-----BEGIN CERTIFICATE-----` and `-----BEGIN PRIVATE KEY-----`) X.509 v3 certificates and
//! PKCS#8 private keys using official NIST CSOR / IETF LAMPS Post-Quantum OIDs
//! (`id-ml-dsa-44/65/87` from RFC 9881 and `id-slh-dsa-*` from RFC 9909 / FIPS 205),
//! with zero classical crypto and zero C FFI (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! ### Standards & Interoperability
//! - **RFC 9881 (`ML-DSA`) & RFC 9909 (`SLH-DSA`) PKCS#8**: Encodes/decodes `[0] IMPLICIT` 32-byte
//!   seed (`0x80 0x20 || seed`) for `ML-DSA-44/65/87` and raw secret key octets for all 12
//!   `SLH-DSA` parameter sets, with `AlgorithmIdentifier.parameters` strictly `ABSENT`.
//! - **RFC 5280 §4.1.2.5 `Time` Choice**: Emits `UTCTime` for validity dates prior to `2050` and
//!   `GeneralizedTime` for `2050` and later (accepting either on decode).
//! - **RFC 5280 `ExtendedKeyUsage` (`2.5.29.37`) & Binary IP SANs (`iPAddress [7]`)**: Emits and
//!   parses `id-kp-serverAuth` / `id-kp-clientAuth` EKUs and 4-byte IPv4 / 16-byte IPv6 binary
//!   `OCTET STRING` SANs via `core::net::IpAddr`.
//! - **Lossless `0x307` Capabilities + External PKI Interop**: Embeds `OID_0X307_PQC_CAPABILITIES`
//!   (`1.3.6.1.4.1.68082.1.1`) for static `ML-KEM` public keys, `SentinelScope`, and
//!   `WitanGossipScope`, while seamlessly parsing external pure-PQC X.509 certificates issued by
//!   `aethel-tap` or OpenSSL 4 when the `0x307` extension is absent.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use const_oid::ObjectIdentifier;
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use core::net::IpAddr;
use core::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use der::{asn1::OctetStringRef, DateTime};
use der::{
    asn1::{
        BitString, GeneralizedTime, Ia5String, OctetString, PrintableString, SetOfVec, Uint,
        UtcTime,
    },
    Choice, Decode, DerOrd, Encode, Sequence,
};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use pqc_sig::types::SigSecretKey;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use zeroize::Zeroizing;

#[cfg(feature = "ml-kem")]
use pqc_kem::types::KemPublicKey;

use crate::cert::{SerialNumber, TbsPqcCert, ValidityWindow, PQC_CERT_VERSION_V1};
use crate::claims::{
    BasicConstraints, EndpointSan, KeyUsage, NameConstraints, SentinelScope, SubjectIdentity,
    WitanGossipScope,
};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::codec::CanonicalWriter;
use crate::codec::{decode_pem, encode_pem, CanonicalReader};
#[cfg(feature = "ml-kem")]
use crate::crypto::read_kem_public_key;
#[cfg(all(
    feature = "ml-kem",
    any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa")
))]
use crate::crypto::write_kem_public_key;
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::crypto::PqcSigner;
use crate::crypto::{verify_signature_ctx, Fingerprint, PurePqcPolicy};
use crate::error::{CertError, CertResult};

/// Standard X.509 certificate PEM label (`-----BEGIN CERTIFICATE-----`).
pub const PEM_LABEL_X509_CERT: &str = "CERTIFICATE";

/// Standard PKCS#8 private key PEM label (`-----BEGIN PRIVATE KEY-----`).
pub const PEM_LABEL_PKCS8_PRIVATE_KEY: &str = "PRIVATE KEY";

// --- NIST CSOR / IETF LAMPS RFC 9881 & RFC 9909 Post-Quantum Signature OIDs (2.16.840.1.101.3.4.3.*) ---

/// `id-ml-dsa-44` (`2.16.840.1.101.3.4.3.17`, RFC 9881).
pub const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
/// `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`, RFC 9881).
pub const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`, RFC 9881).
pub const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// `id-slh-dsa-sha2-128s` (`2.16.840.1.101.3.4.3.20`, RFC 9909).
pub const OID_SLH_DSA_SHA2_128S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.20");
/// `id-slh-dsa-sha2-128f` (`2.16.840.1.101.3.4.3.21`, RFC 9909).
pub const OID_SLH_DSA_SHA2_128F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.21");
/// `id-slh-dsa-sha2-192s` (`2.16.840.1.101.3.4.3.22`, RFC 9909).
pub const OID_SLH_DSA_SHA2_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22");
/// `id-slh-dsa-sha2-192f` (`2.16.840.1.101.3.4.3.23`, RFC 9909).
pub const OID_SLH_DSA_SHA2_192F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.23");
/// `id-slh-dsa-sha2-256s` (`2.16.840.1.101.3.4.3.24`, RFC 9909).
pub const OID_SLH_DSA_SHA2_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.24");
/// `id-slh-dsa-sha2-256f` (`2.16.840.1.101.3.4.3.25`, RFC 9909).
pub const OID_SLH_DSA_SHA2_256F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.25");
/// `id-slh-dsa-shake-128s` (`2.16.840.1.101.3.4.3.26`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_128S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.26");
/// `id-slh-dsa-shake-128f` (`2.16.840.1.101.3.4.3.27`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_128F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.27");
/// `id-slh-dsa-shake-192s` (`2.16.840.1.101.3.4.3.28`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.28");
/// `id-slh-dsa-shake-192f` (`2.16.840.1.101.3.4.3.29`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_192F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.29");
/// `id-slh-dsa-shake-256s` (`2.16.840.1.101.3.4.3.30`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.30");
/// `id-slh-dsa-shake-256f` (`2.16.840.1.101.3.4.3.31`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_256F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.31");

/// Draft / provisional OID for `FN-DSA-512` (`1.3.9999.3.6`).
pub const OID_FN_DSA_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.9999.3.6");
/// Draft / provisional OID for `FN-DSA-1024` (`1.3.9999.3.9`).
pub const OID_FN_DSA_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.9999.3.9");

// --- Standard X.500 Attribute, X.509 v3 Extension & KeyPurposeId OIDs ---
const OID_AT_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_AT_ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const OID_AT_SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
const OID_EXT_SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_EXT_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_EXT_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_EXT_AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// RFC 5280 `extKeyUsage` extension OID (`2.5.29.37`).
pub const OID_EXT_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// RFC 5280 `id-kp-serverAuth` Extended Key Usage purpose OID (`1.3.6.1.5.5.7.3.1`).
pub const OID_KP_SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
/// RFC 5280 `id-kp-clientAuth` Extended Key Usage purpose OID (`1.3.6.1.5.5.7.3.2`).
pub const OID_KP_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

/// `0x307` X.509 v3 Non-Critical Extension carrying static `ML-KEM` public key,
/// `SentinelScope`, `WitanGossipScope`, and full `KeyUsage` flags (`1.3.6.1.4.1.68082.1.1`).
// 68082 is 0x307's IANA Private Enterprise Number.
pub const OID_0X307_PQC_CAPABILITIES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.68082.1.1");

/// The capabilities OID written by 0.2.0, under IANA's documentation number (RFC 5612).
/// Rejected on decode: skipping it as an unknown non-critical extension would accept the
/// certificate without its name constraints, scopes and KEM key.
const OID_RETIRED_PLACEHOLDER_CAPABILITIES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1.1");

/// Maps a `SigAlgorithm` to its official NIST CSOR / RFC 9881 / RFC 9909 `ObjectIdentifier`.
pub const fn sig_algorithm_to_oid(alg: SigAlgorithm) -> ObjectIdentifier {
    match alg {
        SigAlgorithm::MlDsa44 => OID_ML_DSA_44,
        SigAlgorithm::MlDsa65 => OID_ML_DSA_65,
        SigAlgorithm::MlDsa87 => OID_ML_DSA_87,
        SigAlgorithm::SlhDsaSha2_128s => OID_SLH_DSA_SHA2_128S,
        SigAlgorithm::SlhDsaSha2_128f => OID_SLH_DSA_SHA2_128F,
        SigAlgorithm::SlhDsaSha2_192s => OID_SLH_DSA_SHA2_192S,
        SigAlgorithm::SlhDsaSha2_192f => OID_SLH_DSA_SHA2_192F,
        SigAlgorithm::SlhDsaSha2_256s => OID_SLH_DSA_SHA2_256S,
        SigAlgorithm::SlhDsaSha2_256f => OID_SLH_DSA_SHA2_256F,
        SigAlgorithm::SlhDsaShake128s => OID_SLH_DSA_SHAKE_128S,
        SigAlgorithm::SlhDsaShake128f => OID_SLH_DSA_SHAKE_128F,
        SigAlgorithm::SlhDsaShake192s => OID_SLH_DSA_SHAKE_192S,
        SigAlgorithm::SlhDsaShake192f => OID_SLH_DSA_SHAKE_192F,
        SigAlgorithm::SlhDsaShake256s => OID_SLH_DSA_SHAKE_256S,
        SigAlgorithm::SlhDsaShake256f => OID_SLH_DSA_SHAKE_256F,
        SigAlgorithm::FnDsa512 => OID_FN_DSA_512,
        SigAlgorithm::FnDsa1024 => OID_FN_DSA_1024,
    }
}

/// Maps an X.509 / PKCS#8 `ObjectIdentifier` to a pure-PQC `SigAlgorithm`, rejecting classical RSA/ECDSA/Ed25519 OIDs.
pub fn oid_to_sig_algorithm(oid: ObjectIdentifier) -> CertResult<SigAlgorithm> {
    if oid == OID_ML_DSA_44 {
        Ok(SigAlgorithm::MlDsa44)
    } else if oid == OID_ML_DSA_65 {
        Ok(SigAlgorithm::MlDsa65)
    } else if oid == OID_ML_DSA_87 {
        Ok(SigAlgorithm::MlDsa87)
    } else if oid == OID_SLH_DSA_SHA2_128S {
        Ok(SigAlgorithm::SlhDsaSha2_128s)
    } else if oid == OID_SLH_DSA_SHA2_128F {
        Ok(SigAlgorithm::SlhDsaSha2_128f)
    } else if oid == OID_SLH_DSA_SHA2_192S {
        Ok(SigAlgorithm::SlhDsaSha2_192s)
    } else if oid == OID_SLH_DSA_SHA2_192F {
        Ok(SigAlgorithm::SlhDsaSha2_192f)
    } else if oid == OID_SLH_DSA_SHA2_256S {
        Ok(SigAlgorithm::SlhDsaSha2_256s)
    } else if oid == OID_SLH_DSA_SHA2_256F {
        Ok(SigAlgorithm::SlhDsaSha2_256f)
    } else if oid == OID_SLH_DSA_SHAKE_128S {
        Ok(SigAlgorithm::SlhDsaShake128s)
    } else if oid == OID_SLH_DSA_SHAKE_128F {
        Ok(SigAlgorithm::SlhDsaShake128f)
    } else if oid == OID_SLH_DSA_SHAKE_192S {
        Ok(SigAlgorithm::SlhDsaShake192s)
    } else if oid == OID_SLH_DSA_SHAKE_192F {
        Ok(SigAlgorithm::SlhDsaShake192f)
    } else if oid == OID_SLH_DSA_SHAKE_256S {
        Ok(SigAlgorithm::SlhDsaShake256s)
    } else if oid == OID_SLH_DSA_SHAKE_256F {
        Ok(SigAlgorithm::SlhDsaShake256f)
    } else if oid == OID_FN_DSA_512 {
        Ok(SigAlgorithm::FnDsa512)
    } else if oid == OID_FN_DSA_1024 {
        Ok(SigAlgorithm::FnDsa1024)
    } else {
        Err(CertError::ClassicalOrHybridRejected(alloc::format!(
            "non-PQC or unsupported X.509/PKCS#8 OID: {oid}"
        )))
    }
}

/// RFC 9881 §2 / RFC 9909 `AlgorithmIdentifier` — parameters MUST be ABSENT for ML-DSA and SLH-DSA.
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct PqcAlgorithmIdentifier {
    algorithm: ObjectIdentifier,
}

/// RFC 5958 / RFC 9881 §6 / RFC 9909 zero-copy `PrivateKeyInfo` (`OneAsymmetricKey` v1).
/// Trailing `[0]` attributes or `[1]` v2 `publicKey` fields are rejected automatically by strict DER `Sequence` decoding.
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct RawPrivateKeyInfoRef<'a> {
    version: u8,
    private_key_algorithm: PqcAlgorithmIdentifier,
    private_key: &'a OctetStringRef,
}

/// Encodes a `PqcSigner` private key into RFC 9881 (`ML-DSA` `[0] IMPLICIT` 32-byte seed) or
/// RFC 9909 (`SLH-DSA` raw secret key) PKCS#8 ASN.1 DER bytes (`Zeroizing<Vec<u8>>`).
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub fn signer_to_pkcs8_der(signer: &PqcSigner) -> CertResult<Zeroizing<Vec<u8>>> {
    let alg = signer.public_key().algorithm;
    let oid = sig_algorithm_to_oid(alg);
    let sk = signer.secret_key();
    let sk_bytes = sk.as_bytes();

    let inner = match alg {
        SigAlgorithm::MlDsa44 | SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87 => {
            if sk_bytes.len() != 32 {
                return Err(CertError::X509(alloc::format!(
                    "expected 32-byte ML-DSA seed for PKCS#8, got {} bytes",
                    sk_bytes.len()
                )));
            }
            // RFC 9881 §6: Seed ::= [0] IMPLICIT OCTET STRING (SIZE (32)) -> 0x80 0x20 || seed
            let mut buf = Zeroizing::new(Vec::with_capacity(34));
            buf.push(0x80);
            buf.push(0x20);
            buf.extend_from_slice(sk_bytes);
            buf
        }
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
            if sk_bytes.len() != alg.secret_key_size() {
                return Err(CertError::X509(alloc::format!(
                    "unexpected SLH-DSA secret key length {} for {}",
                    sk_bytes.len(),
                    alg.as_str()
                )));
            }
            let mut buf = Zeroizing::new(Vec::with_capacity(sk_bytes.len()));
            buf.extend_from_slice(sk_bytes);
            buf
        }
        SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => {
            return Err(CertError::X509(String::from(
                "PKCS#8 encoding is only standardized for RFC 9881 ML-DSA and RFC 9909 SLH-DSA",
            )));
        }
    };

    let pki = RawPrivateKeyInfoRef {
        version: 0,
        private_key_algorithm: PqcAlgorithmIdentifier { algorithm: oid },
        private_key: OctetStringRef::new(&inner)
            .map_err(|e| CertError::X509(alloc::format!("PKCS#8 OctetString error: {e}")))?,
    };
    let der = pki
        .to_der()
        .map_err(|e| CertError::X509(alloc::format!("PKCS#8 DER encode failed: {e}")))?;
    Ok(Zeroizing::new(der))
}

/// Encodes a `PqcSigner` private key into `-----BEGIN PRIVATE KEY-----` PKCS#8 PEM (`Zeroizing<String>`).
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub fn signer_to_pkcs8_pem(signer: &PqcSigner) -> CertResult<Zeroizing<String>> {
    let der = signer_to_pkcs8_der(signer)?;
    Ok(Zeroizing::new(encode_pem(
        PEM_LABEL_PKCS8_PRIVATE_KEY,
        &der,
    )))
}

/// Parses a `PqcSigner` from RFC 9881 (`ML-DSA` `[0] IMPLICIT` 32-byte seed) or RFC 9909
/// (`SLH-DSA` raw secret key) PKCS#8 ASN.1 DER bytes, rejecting classical OIDs and non-absent parameters.
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub fn signer_from_pkcs8_der(der_bytes: &[u8]) -> CertResult<PqcSigner> {
    let pki = RawPrivateKeyInfoRef::from_der(der_bytes)
        .map_err(|e| CertError::X509(alloc::format!("invalid PKCS#8 PrivateKeyInfo DER: {e}")))?;
    if pki.version != 0 {
        return Err(CertError::X509(String::from(
            "RFC 9881/9909 PKCS#8 v1 requires version=0",
        )));
    }
    let alg = oid_to_sig_algorithm(pki.private_key_algorithm.algorithm)?;
    let raw = pki.private_key.as_bytes();

    match alg {
        SigAlgorithm::MlDsa44 | SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87 => {
            let [0x80, 0x20, seed @ ..] = raw else {
                return Err(CertError::X509(String::from(
                    "RFC 9881 ML-DSA PKCS#8 privateKey must encode [0] IMPLICIT 32-byte seed (0x80 0x20 || seed)",
                )));
            };
            if seed.len() != 32 {
                return Err(CertError::X509(String::from(
                    "RFC 9881 ML-DSA PKCS#8 seed must be exactly 32 bytes",
                )));
            }
            let sk = SigSecretKey::new(alg, seed.to_vec());
            PqcSigner::from_secret_key(&sk)
        }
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
            if raw.len() != alg.secret_key_size() {
                return Err(CertError::X509(alloc::format!(
                    "RFC 9909 {} PKCS#8 secret key must be {} bytes, got {}",
                    alg.as_str(),
                    alg.secret_key_size(),
                    raw.len()
                )));
            }
            let sk = SigSecretKey::new(alg, raw.to_vec());
            PqcSigner::from_secret_key(&sk)
        }
        SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => Err(CertError::X509(String::from(
            "PKCS#8 decoding is only standardized for RFC 9881 ML-DSA and RFC 9909 SLH-DSA",
        ))),
    }
}

/// Parses a `PqcSigner` from `-----BEGIN PRIVATE KEY-----` PKCS#8 PEM text.
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub fn signer_from_pkcs8_pem(pem_str: &str) -> CertResult<PqcSigner> {
    let der = Zeroizing::new(decode_pem(pem_str, PEM_LABEL_PKCS8_PRIVATE_KEY)?);
    signer_from_pkcs8_der(&der)
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
impl PqcSigner {
    /// Serializes this signing key as RFC 9881 (`ML-DSA`) or RFC 9909 (`SLH-DSA`) PKCS#8 DER.
    pub fn to_pkcs8_der(&self) -> CertResult<Zeroizing<Vec<u8>>> {
        signer_to_pkcs8_der(self)
    }

    /// Serializes this signing key as `-----BEGIN PRIVATE KEY-----` PKCS#8 PEM, interoperable with
    /// OpenSSL 4, Go 1.27 `crypto/tls`, `aethel-tap`, and `aethel-tls`.
    pub fn to_pkcs8_pem(&self) -> CertResult<Zeroizing<String>> {
        signer_to_pkcs8_pem(self)
    }

    /// Parses an RFC 9881 (`ML-DSA`) or RFC 9909 (`SLH-DSA`) PKCS#8 DER private key.
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> CertResult<Self> {
        signer_from_pkcs8_der(der_bytes)
    }

    /// Parses a `-----BEGIN PRIVATE KEY-----` PKCS#8 PEM private key.
    pub fn from_pkcs8_pem(pem_str: &str) -> CertResult<Self> {
        signer_from_pkcs8_pem(pem_str)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct AuthorityKeyIdentifierSyntax {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    key_identifier: Option<OctetString>,
}

#[derive(Clone, Debug, PartialEq, Eq, Choice)]
enum GeneralName {
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT")]
    DnsName(Ia5String),
    #[asn1(context_specific = "6", tag_mode = "IMPLICIT")]
    UniformResourceIdentifier(Ia5String),
    #[asn1(context_specific = "7", tag_mode = "IMPLICIT")]
    IpAddress(OctetString),
}

#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct SubjectPublicKeyInfo {
    algorithm: PqcAlgorithmIdentifier,
    subject_public_key: BitString,
}

/// RFC 5280 §4.1.2.5 `Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Choice)]
enum X509Time {
    UtcTime(UtcTime),
    GeneralTime(GeneralizedTime),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Sequence)]
struct X509Validity {
    not_before: X509Time,
    not_after: X509Time,
}

#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct X509Extension {
    extn_id: ObjectIdentifier,
    #[asn1(default = "default_false")]
    critical: bool,
    extn_value: OctetString,
}

fn default_false() -> bool {
    false
}

#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct BasicConstraintsSyntax {
    #[asn1(default = "default_false")]
    c_a: bool,
    path_len_constraint: Option<u8>,
}

/// RFC 5280 `DirectoryString` subset supporting UTF-8 (emitted for all issued certs) and
/// `PrintableString` / `IA5String` (accepted when parsing external OpenSSL 4 / `aethel-tap` certs).
#[derive(Clone, Debug, PartialEq, Eq, Choice)]
enum DirectoryString {
    Printable(PrintableString),
    Utf8(String),
    Ia5(Ia5String),
}

impl DirectoryString {
    fn as_str(&self) -> &str {
        match self {
            Self::Printable(s) => s.as_str(),
            Self::Utf8(s) => s.as_str(),
            Self::Ia5(s) => s.as_str(),
        }
    }
}

/// RFC 5280 / RFC 9881 `TBSCertificate` (v3 = explicit tag `[0] INTEGER 2`).
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct RawTbsCertificate {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: u8,
    serial_number: Uint,
    signature: PqcAlgorithmIdentifier,
    issuer: Vec<SetOfVec<OwnedAtv>>,
    validity: X509Validity,
    subject: Vec<SetOfVec<OwnedAtv>>,
    subject_public_key_info: SubjectPublicKeyInfo,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<X509Extension>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct OwnedAtv {
    oid: ObjectIdentifier,
    value: DirectoryString,
}

impl der::ValueOrd for OwnedAtv {
    fn value_cmp(&self, other: &Self) -> der::Result<core::cmp::Ordering> {
        match self.oid.der_cmp(&other.oid)? {
            core::cmp::Ordering::Equal => Ok(self.value.to_der()?.cmp(&other.value.to_der()?)),
            ord => Ok(ord),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct RawX509Certificate {
    tbs_certificate: RawTbsCertificate,
    signature_algorithm: PqcAlgorithmIdentifier,
    signature_value: BitString,
}

/// Standards-compliant RFC 9881 / RFC 9909 Post-Quantum X.509 v3 Certificate (`DER` / `PEM`).
#[derive(Debug, Clone, PartialEq)]
pub struct X509PqcCert {
    /// Exact DER-encoded `TBSCertificate` bytes authenticated by `signature`.
    pub tbs_der: Vec<u8>,
    /// Extracted native `TbsPqcCert` claims (including `0x307` ML-KEM & Sentinel/Witan capabilities).
    pub claims: TbsPqcCert,
    /// Pure-PQC signature over `tbs_der` (empty FIPS context `&[]` per RFC 9881 §5 / RFC 9909).
    pub signature: Signature,
}

impl X509PqcCert {
    /// Issues a standards-compliant RFC 9881 / RFC 9909 X.509 v3 certificate from a `TbsPqcCert` signed by `issuer_signer`.
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn issue(
        tbs_claims: &TbsPqcCert,
        issuer_signer: &PqcSigner,
        policy: &PurePqcPolicy,
    ) -> CertResult<Self> {
        let issuer_pk = issuer_signer.public_key();
        policy.check_sig_public_key(&issuer_pk)?;
        policy.check_sig_public_key(&tbs_claims.subject_sig_key)?;
        #[cfg(feature = "ml-kem")]
        if let Some(ref kem_pk) = tbs_claims.subject_kem_key {
            policy.check_kem_public_key(kem_pk)?;
        }

        let sig_alg_id = PqcAlgorithmIdentifier {
            algorithm: sig_algorithm_to_oid(issuer_pk.algorithm),
        };
        let spki = SubjectPublicKeyInfo {
            algorithm: PqcAlgorithmIdentifier {
                algorithm: sig_algorithm_to_oid(tbs_claims.subject_sig_key.algorithm),
            },
            subject_public_key: BitString::from_bytes(&tbs_claims.subject_sig_key.bytes)
                .map_err(|e| CertError::X509(alloc::format!("SPKI BitString error: {e}")))?,
        };

        let serial_uint = Uint::new(&tbs_claims.serial.0)
            .map_err(|e| CertError::X509(alloc::format!("X.509 serial Uint error: {e}")))?;

        let not_before = unix_to_x509_time(tbs_claims.validity.not_before_unix)?;
        let not_after = unix_to_x509_time(tbs_claims.validity.not_after_unix)?;

        let mut extensions = Vec::with_capacity(7);

        // 1. BasicConstraints (2.5.29.19, critical = true)
        let bc_der = BasicConstraintsSyntax {
            c_a: tbs_claims.basic_constraints.is_ca,
            path_len_constraint: tbs_claims.basic_constraints.max_path_len,
        }
        .to_der()
        .map_err(|e| CertError::X509(alloc::format!("BasicConstraints DER error: {e}")))?;
        extensions.push(X509Extension {
            extn_id: OID_EXT_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der)
                .map_err(|e| CertError::X509(alloc::format!("OctetString error: {e}")))?,
        });

        // 2. SubjectKeyIdentifier (2.5.29.14) = 32-byte SHA3-256 fingerprint OCTET STRING
        let ski_fp = Fingerprint::of_sig_public_key(&tbs_claims.subject_sig_key);
        let ski_inner = OctetString::new(ski_fp.0.to_vec())
            .map_err(|e| CertError::X509(alloc::format!("SKI error: {e}")))?
            .to_der()
            .map_err(|e| CertError::X509(alloc::format!("SKI DER error: {e}")))?;
        extensions.push(X509Extension {
            extn_id: OID_EXT_SUBJECT_KEY_ID,
            critical: false,
            extn_value: OctetString::new(ski_inner)
                .map_err(|e| CertError::X509(alloc::format!("SKI wrap error: {e}")))?,
        });

        // 3. AuthorityKeyIdentifier (2.5.29.35) = SEQUENCE { [0] IMPLICIT KeyIdentifier }
        let aki_fp = Fingerprint::of_sig_public_key(&issuer_pk);
        let aki_seq_der = AuthorityKeyIdentifierSyntax {
            key_identifier: Some(
                OctetString::new(aki_fp.0.to_vec())
                    .map_err(|e| CertError::X509(alloc::format!("AKI error: {e}")))?,
            ),
        }
        .to_der()
        .map_err(|e| CertError::X509(alloc::format!("AKI seq DER error: {e}")))?;
        extensions.push(X509Extension {
            extn_id: OID_EXT_AUTHORITY_KEY_ID,
            critical: false,
            extn_value: OctetString::new(aki_seq_der)
                .map_err(|e| CertError::X509(alloc::format!("AKI wrap error: {e}")))?,
        });

        // 4. KeyUsage (2.5.29.15, critical = true)
        let ku_bits = encode_rfc5280_key_usage(tbs_claims.key_usage)?;
        extensions.push(X509Extension {
            extn_id: OID_EXT_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_bits)
                .map_err(|e| CertError::X509(alloc::format!("KeyUsage wrap error: {e}")))?,
        });

        // 5. ExtendedKeyUsage (2.5.29.37) for end-entity serverAuth / clientAuth roles
        if !tbs_claims.basic_constraints.is_ca {
            let mut eku_oids: Vec<ObjectIdentifier> = Vec::with_capacity(2);
            if tbs_claims.key_usage.contains(KeyUsage::SERVER_AUTH) {
                eku_oids.push(OID_KP_SERVER_AUTH);
            }
            if tbs_claims.key_usage.contains(KeyUsage::CLIENT_AUTH) {
                eku_oids.push(OID_KP_CLIENT_AUTH);
            }
            if !eku_oids.is_empty() {
                let eku_der = eku_oids
                    .to_der()
                    .map_err(|e| CertError::X509(alloc::format!("EKU DER error: {e}")))?;
                extensions.push(X509Extension {
                    extn_id: OID_EXT_EXTENDED_KEY_USAGE,
                    critical: false,
                    extn_value: OctetString::new(eku_der)
                        .map_err(|e| CertError::X509(alloc::format!("EKU wrap error: {e}")))?,
                });
            }
        }

        // 6. SubjectAltName (2.5.29.17) for DNS, URI, and binary IPv4/IPv6 entries when present
        if !tbs_claims.subject_alt_names.is_empty() {
            let san_der = encode_san_extension(&tbs_claims.subject_alt_names)?;
            if !san_der.is_empty() {
                extensions.push(X509Extension {
                    extn_id: OID_EXT_SUBJECT_ALT_NAME,
                    critical: false,
                    extn_value: OctetString::new(san_der)
                        .map_err(|e| CertError::X509(alloc::format!("SAN wrap error: {e}")))?,
                });
            }
        }

        // 7. 0x307 PQC Capabilities Envelope (1.3.6.1.4.1.68082.1.1) — preserves ML-KEM key,
        //    SentinelScope, WitanGossipScope, NameConstraints, epoch, and full KeyUsage losslessly!
        let cap_payload = encode_0x307_capabilities_ext(tbs_claims)?;
        extensions.push(X509Extension {
            extn_id: OID_0X307_PQC_CAPABILITIES,
            critical: false,
            extn_value: OctetString::new(cap_payload)
                .map_err(|e| CertError::X509(alloc::format!("0x307 ext error: {e}")))?,
        });

        let raw_tbs = RawTbsCertificate {
            version: 2, // X.509 v3 = integer 2
            serial_number: serial_uint,
            signature: sig_alg_id,
            issuer: encode_rdn_name(&tbs_claims.issuer)?,
            validity: X509Validity {
                not_before,
                not_after,
            },
            subject: encode_rdn_name(&tbs_claims.subject)?,
            subject_public_key_info: spki,
            extensions: Some(extensions),
        };

        let tbs_der = raw_tbs.to_der().map_err(|e| {
            CertError::X509(alloc::format!("TBSCertificate DER encode failed: {e}"))
        })?;

        // Per RFC 9881 §5 / RFC 9909, X.509 ML-DSA / SLH-DSA signs raw DER `tbsCertificate` in pure mode (`ctx = &[]`).
        let signature = issuer_signer.sign_ctx_deterministic(&[], &tbs_der)?;

        let mut normalized_claims = tbs_claims.clone();
        normalized_claims.issuer_key_fingerprint = aki_fp;

        Ok(Self {
            tbs_der,
            claims: normalized_claims,
            signature,
        })
    }

    /// Encodes to standard ASN.1 DER bytes.
    pub fn to_der(&self) -> CertResult<Vec<u8>> {
        let raw_tbs = RawTbsCertificate::from_der(&self.tbs_der).map_err(|e| {
            CertError::X509(alloc::format!("TBSCertificate DER decode failed: {e}"))
        })?;
        let sig_bits = BitString::from_bytes(&self.signature.bytes)
            .map_err(|e| CertError::X509(alloc::format!("signature BitString error: {e}")))?;
        let cert = RawX509Certificate {
            tbs_certificate: raw_tbs,
            signature_algorithm: PqcAlgorithmIdentifier {
                algorithm: sig_algorithm_to_oid(self.signature.algorithm),
            },
            signature_value: sig_bits,
        };
        cert.to_der().map_err(|e| {
            CertError::X509(alloc::format!("X.509 Certificate DER encode failed: {e}"))
        })
    }

    /// Encodes as standard `-----BEGIN CERTIFICATE-----` PEM armor.
    pub fn to_pem(&self) -> CertResult<String> {
        Ok(encode_pem(PEM_LABEL_X509_CERT, &self.to_der()?))
    }

    /// Parses an RFC 9881 / RFC 9909 pure-PQC X.509 v3 certificate from ASN.1 DER bytes
    /// (including external certificates issued by `aethel-tap` or OpenSSL 4), rejecting any
    /// classical (RSA / ECDSA / Ed25519) algorithm OIDs.
    pub fn from_der(der_bytes: &[u8]) -> CertResult<Self> {
        let raw = RawX509Certificate::from_der(der_bytes)
            .map_err(|e| CertError::X509(alloc::format!("X.509 DER parse failed: {e}")))?;

        if raw.tbs_certificate.version != 2 {
            return Err(CertError::X509(alloc::format!(
                "expected X.509 v3 (2), got {}",
                raw.tbs_certificate.version
            )));
        }
        if raw.tbs_certificate.signature != raw.signature_algorithm {
            return Err(CertError::X509(String::from(
                "X.509 tbsCertificate.signature OID does not match outer signatureAlgorithm OID",
            )));
        }

        let outer_sig_alg = oid_to_sig_algorithm(raw.signature_algorithm.algorithm)?;
        let spki_alg = oid_to_sig_algorithm(
            raw.tbs_certificate
                .subject_public_key_info
                .algorithm
                .algorithm,
        )?;

        let spki_bytes = raw
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| CertError::X509(String::from("SPKI BIT STRING has unused bits")))?
            .to_vec();
        if spki_bytes.len() != spki_alg.public_key_size() {
            return Err(CertError::X509(alloc::format!(
                "X.509 SPKI key size mismatch for {}",
                spki_alg.as_str()
            )));
        }
        let subject_sig_key = SigPublicKey::new(spki_alg, spki_bytes);

        let sig_bytes = raw
            .signature_value
            .as_bytes()
            .ok_or_else(|| CertError::X509(String::from("signature BIT STRING has unused bits")))?
            .to_vec();
        let signature = Signature::new(outer_sig_alg, sig_bytes);

        // Preserve exact TBSCertificate DER slice semantics via canonical DER re-encoding
        let tbs_der = raw
            .tbs_certificate
            .to_der()
            .map_err(|e| CertError::X509(alloc::format!("TBS re-encode failed: {e}")))?;

        let serial_raw = raw.tbs_certificate.serial_number.as_bytes();
        if serial_raw.len() > 20 {
            return Err(CertError::X509(String::from("serial > 20 bytes")));
        }
        let mut serial_arr = [0u8; 20];
        serial_arr[20 - serial_raw.len()..].copy_from_slice(serial_raw);

        let issuer = decode_rdn_name(&raw.tbs_certificate.issuer)?;
        let subject = decode_rdn_name(&raw.tbs_certificate.subject)?;

        let not_before_unix = x509_time_to_unix(raw.tbs_certificate.validity.not_before);
        let not_after_unix = x509_time_to_unix(raw.tbs_certificate.validity.not_after);

        let mut basic_constraints = BasicConstraints::leaf();
        let mut issuer_key_fingerprint = Fingerprint([0u8; 32]);
        let mut key_usage = KeyUsage::mutual_transport_leaf();
        let mut name_constraints = NameConstraints::default();
        let mut subject_alt_names = Vec::new();
        let mut sentinel_scope = None;
        let mut witan_gossip_scope = None;
        let mut epoch = None;
        #[cfg(feature = "ml-kem")]
        let mut subject_kem_key = None;

        let mut has_0x307_ext = false;
        let mut rfc5280_ku_bits: u16 = 0;
        let mut saw_rfc5280_ku_or_eku = false;
        let mut rfc5280_sans: Vec<EndpointSan> = Vec::new();

        if let Some(ref exts) = raw.tbs_certificate.extensions {
            for ext in exts {
                if ext.extn_id == OID_EXT_BASIC_CONSTRAINTS {
                    let bc = BasicConstraintsSyntax::from_der(ext.extn_value.as_bytes()).map_err(
                        |e| CertError::X509(alloc::format!("bad BasicConstraints: {e}")),
                    )?;
                    basic_constraints = BasicConstraints {
                        is_ca: bc.c_a,
                        max_path_len: bc.path_len_constraint,
                    };
                } else if ext.extn_id == OID_EXT_AUTHORITY_KEY_ID {
                    let aki = AuthorityKeyIdentifierSyntax::from_der(ext.extn_value.as_bytes())
                        .map_err(|e| CertError::X509(alloc::format!("bad AKI seq: {e}")))?;
                    if let Some(kid) = aki.key_identifier {
                        if let Ok(arr) = <[u8; 32]>::try_from(kid.as_bytes()) {
                            issuer_key_fingerprint = Fingerprint(arr);
                        }
                    }
                } else if ext.extn_id == OID_EXT_KEY_USAGE {
                    saw_rfc5280_ku_or_eku = true;
                    rfc5280_ku_bits |= decode_rfc5280_key_usage(ext.extn_value.as_bytes())?;
                } else if ext.extn_id == OID_EXT_EXTENDED_KEY_USAGE {
                    saw_rfc5280_ku_or_eku = true;
                    rfc5280_ku_bits |=
                        decode_rfc5280_extended_key_usage(ext.extn_value.as_bytes())?;
                } else if ext.extn_id == OID_EXT_SUBJECT_ALT_NAME {
                    rfc5280_sans = decode_san_extension(ext.extn_value.as_bytes())?;
                } else if ext.extn_id == OID_0X307_PQC_CAPABILITIES {
                    has_0x307_ext = true;
                    let decoded = decode_0x307_capabilities_ext(ext.extn_value.as_bytes())?;
                    key_usage = decoded.key_usage;
                    name_constraints = decoded.name_constraints;
                    subject_alt_names = decoded.subject_alt_names;
                    sentinel_scope = decoded.sentinel_scope;
                    witan_gossip_scope = decoded.witan_gossip_scope;
                    epoch = decoded.epoch;
                    #[cfg(feature = "ml-kem")]
                    {
                        subject_kem_key = decoded.subject_kem_key;
                    }
                } else if ext.extn_id == OID_RETIRED_PLACEHOLDER_CAPABILITIES {
                    return Err(CertError::X509(String::from(
                        "certificate uses the placeholder capabilities OID from pqc-certs 0.2.0; reissue it",
                    )));
                } else if ext.critical && ext.extn_id != OID_EXT_SUBJECT_KEY_ID {
                    return Err(CertError::X509(alloc::format!(
                        "unrecognized critical X.509 extension OID: {}",
                        ext.extn_id
                    )));
                }
            }
        }

        if !has_0x307_ext {
            subject_alt_names = rfc5280_sans;
            if saw_rfc5280_ku_or_eku {
                key_usage = KeyUsage(rfc5280_ku_bits);
            } else if basic_constraints.is_ca {
                key_usage = KeyUsage::ca_default();
            }
        }

        let mut validity = ValidityWindow::new(not_before_unix, not_after_unix)?;
        validity.epoch = epoch;

        let claims = TbsPqcCert {
            version: PQC_CERT_VERSION_V1,
            serial: SerialNumber(serial_arr),
            issuer,
            issuer_key_fingerprint,
            subject,
            subject_sig_key,
            #[cfg(feature = "ml-kem")]
            subject_kem_key,
            validity,
            basic_constraints,
            key_usage,
            name_constraints,
            subject_alt_names,
            sentinel_scope,
            witan_gossip_scope,
            custom_extensions: Vec::new(),
        };

        Ok(Self {
            tbs_der,
            claims,
            signature,
        })
    }

    /// Parses from `-----BEGIN CERTIFICATE-----` PEM armor.
    pub fn from_pem(pem: &str) -> CertResult<Self> {
        let der = decode_pem(pem, PEM_LABEL_X509_CERT)?;
        Self::from_der(&der)
    }

    /// Verifies this X.509 v3 certificate's pure-PQC signature using `issuer_pk` (RFC 9881 / RFC 9909 pure mode `ctx = &[]`).
    pub fn verify_signed_by(
        &self,
        issuer_pk: &SigPublicKey,
        now_unix: u64,
        policy: &PurePqcPolicy,
    ) -> CertResult<()> {
        self.claims.validity.check(now_unix, None)?;
        policy.check_sig_public_key(&self.claims.subject_sig_key)?;
        #[cfg(feature = "ml-kem")]
        if let Some(ref kem_pk) = self.claims.subject_kem_key {
            policy.check_kem_public_key(kem_pk)?;
        }
        verify_signature_ctx(issuer_pk, &[], &self.tbs_der, &self.signature, policy)
    }

    /// Verifies a full pure-PQC X.509 v3 chain (`leaf`, `intermediates` ordered `[IssuingCA, ...]`, `trusted_root`).
    pub fn verify_chain(
        leaf: &Self,
        intermediates: &[Self],
        trusted_root: &Self,
        now_unix: u64,
        policy: &PurePqcPolicy,
    ) -> CertResult<()> {
        if !trusted_root.claims.basic_constraints.is_ca {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "X.509 root is not a CA",
            )));
        }
        if !trusted_root.claims.key_usage.contains(KeyUsage::CERT_SIGN) {
            return Err(CertError::MissingKeyUsage("CERT_SIGN on X.509 root CA"));
        }
        trusted_root.verify_signed_by(&trusted_root.claims.subject_sig_key, now_unix, policy)?;

        if leaf.claims.basic_constraints.is_ca {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "X.509 leaf must have cA=false",
            )));
        }

        let mut current = leaf;
        for (idx, ca) in intermediates.iter().enumerate() {
            if !ca.claims.basic_constraints.is_ca {
                return Err(CertError::BasicConstraintsViolation(String::from(
                    "X.509 intermediate is not a CA",
                )));
            }
            if !ca.claims.key_usage.contains(KeyUsage::CERT_SIGN) {
                return Err(CertError::MissingKeyUsage(
                    "CERT_SIGN on X.509 intermediate",
                ));
            }
            if let Some(max_len) = ca.claims.basic_constraints.max_path_len {
                if idx > usize::from(max_len) {
                    return Err(CertError::BasicConstraintsViolation(String::from(
                        "X.509 intermediate pathLenConstraint exceeded",
                    )));
                }
            }
            current.verify_signed_by(&ca.claims.subject_sig_key, now_unix, policy)?;
            ca.claims.name_constraints.validate_subordinate(
                &leaf.claims.subject_alt_names,
                leaf.claims.witan_gossip_scope.as_ref(),
            )?;
            current = ca;
        }

        if let Some(max_len) = trusted_root.claims.basic_constraints.max_path_len {
            if intermediates.len() > usize::from(max_len) {
                return Err(CertError::BasicConstraintsViolation(String::from(
                    "X.509 root pathLenConstraint exceeded",
                )));
            }
        }
        current.verify_signed_by(&trusted_root.claims.subject_sig_key, now_unix, policy)?;
        trusted_root.claims.name_constraints.validate_subordinate(
            &leaf.claims.subject_alt_names,
            leaf.claims.witan_gossip_scope.as_ref(),
        )
    }
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
fn encode_rdn_name(id: &SubjectIdentity) -> CertResult<Vec<SetOfVec<OwnedAtv>>> {
    let mut rdns = Vec::with_capacity(3);
    let mut cn_set = SetOfVec::new();
    cn_set
        .insert(OwnedAtv {
            oid: OID_AT_COMMON_NAME,
            value: DirectoryString::Utf8(id.common_name.clone()),
        })
        .map_err(|e| CertError::X509(alloc::format!("RDN CN error: {e}")))?;
    rdns.push(cn_set);

    if let Some(ref org) = id.organization {
        let mut org_set = SetOfVec::new();
        org_set
            .insert(OwnedAtv {
                oid: OID_AT_ORGANIZATION,
                value: DirectoryString::Utf8(org.clone()),
            })
            .map_err(|e| CertError::X509(alloc::format!("RDN O error: {e}")))?;
        rdns.push(org_set);
    }
    if let Some(ref node_id) = id.node_id {
        let mut sn_set = SetOfVec::new();
        sn_set
            .insert(OwnedAtv {
                oid: OID_AT_SERIAL_NUMBER,
                value: DirectoryString::Utf8(node_id.clone()),
            })
            .map_err(|e| CertError::X509(alloc::format!("RDN SN error: {e}")))?;
        rdns.push(sn_set);
    }
    Ok(rdns)
}

fn decode_rdn_name(rdns: &[SetOfVec<OwnedAtv>]) -> CertResult<SubjectIdentity> {
    let mut common_name = None;
    let mut organization = None;
    let mut node_id = None;
    for set in rdns {
        for atv in set.iter() {
            if atv.oid == OID_AT_COMMON_NAME {
                common_name = Some(String::from(atv.value.as_str()));
            } else if atv.oid == OID_AT_ORGANIZATION {
                organization = Some(String::from(atv.value.as_str()));
            } else if atv.oid == OID_AT_SERIAL_NUMBER {
                node_id = Some(String::from(atv.value.as_str()));
            }
        }
    }
    Ok(SubjectIdentity {
        common_name: common_name
            .ok_or_else(|| CertError::X509(String::from("X.509 Name missing CommonName")))?,
        node_id,
        did: None,
        organization,
    })
}

/// RFC 5280 §4.1.2.5: dates through 2049 MUST use `UTCTime`; dates in 2050 or later MUST use `GeneralizedTime`.
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
fn unix_to_x509_time(unix_secs: u64) -> CertResult<X509Time> {
    let dt = DateTime::from_unix_duration(core::time::Duration::from_secs(unix_secs))
        .map_err(|e| CertError::X509(alloc::format!("invalid X.509 timestamp {unix_secs}: {e}")))?;
    if dt.year() < 2050 {
        let utc = UtcTime::from_date_time(dt)
            .map_err(|e| CertError::X509(alloc::format!("invalid UTCTime {unix_secs}: {e}")))?;
        Ok(X509Time::UtcTime(utc))
    } else {
        Ok(X509Time::GeneralTime(GeneralizedTime::from_date_time(dt)))
    }
}

fn x509_time_to_unix(t: X509Time) -> u64 {
    match t {
        X509Time::UtcTime(u) => u.to_unix_duration().as_secs(),
        X509Time::GeneralTime(g) => g.to_unix_duration().as_secs(),
    }
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
fn encode_rfc5280_key_usage(ku: KeyUsage) -> CertResult<Vec<u8>> {
    // Bit 0 (0x80): digitalSignature, Bit 2 (0x20): keyEncipherment, Bit 5 (0x04): keyCertSign, Bit 6 (0x02): cRLSign
    let mut b = 0u8;
    if ku.contains(KeyUsage::HANDSHAKE_SIGN) || ku.contains(KeyUsage::GOSSIP_AUTH) {
        b |= 0x80;
    }
    if ku.contains(KeyUsage::KEM_ENCAPSULATE) {
        b |= 0x20;
    }
    if ku.contains(KeyUsage::CERT_SIGN) {
        b |= 0x04;
    }
    if ku.contains(KeyUsage::CRL_SIGN) {
        b |= 0x02;
    }
    let unused = if b == 0 { 0 } else { b.trailing_zeros() as u8 };
    let slice: &[u8] = if b == 0 {
        &[]
    } else {
        core::slice::from_ref(&b)
    };
    let bs = BitString::new(unused, slice)
        .map_err(|e| CertError::X509(alloc::format!("KeyUsage BitString error: {e}")))?;
    bs.to_der()
        .map_err(|e| CertError::X509(alloc::format!("KeyUsage DER error: {e}")))
}

fn decode_rfc5280_key_usage(der_bytes: &[u8]) -> CertResult<u16> {
    let bs = BitString::from_der(der_bytes)
        .map_err(|e| CertError::X509(alloc::format!("bad KeyUsage BitString: {e}")))?;
    let raw = bs.raw_bytes();
    let b0 = raw.first().copied().unwrap_or(0);
    let mut flags = 0u16;
    if (b0 & 0x80) != 0 {
        flags |= KeyUsage::HANDSHAKE_SIGN;
    }
    if (b0 & 0x20) != 0 {
        flags |= KeyUsage::KEM_ENCAPSULATE;
    }
    if (b0 & 0x04) != 0 {
        flags |= KeyUsage::CERT_SIGN;
    }
    if (b0 & 0x02) != 0 {
        flags |= KeyUsage::CRL_SIGN;
    }
    Ok(flags)
}

fn decode_rfc5280_extended_key_usage(der_bytes: &[u8]) -> CertResult<u16> {
    let oids = Vec::<ObjectIdentifier>::from_der(der_bytes)
        .map_err(|e| CertError::X509(alloc::format!("bad ExtendedKeyUsage: {e}")))?;
    let mut flags = 0u16;
    for oid in oids {
        if oid == OID_KP_SERVER_AUTH {
            flags |= KeyUsage::SERVER_AUTH;
        } else if oid == OID_KP_CLIENT_AUTH {
            flags |= KeyUsage::CLIENT_AUTH;
        }
    }
    Ok(flags)
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
fn encode_san_extension(sans: &[EndpointSan]) -> CertResult<Vec<u8>> {
    let mut names: Vec<GeneralName> = Vec::new();
    for san in sans {
        match san {
            EndpointSan::Dns(host) => {
                let ia5 = Ia5String::new(host)
                    .map_err(|e| CertError::X509(alloc::format!("SAN DNS IA5 error: {e}")))?;
                names.push(GeneralName::DnsName(ia5));
            }
            EndpointSan::Uri(uri) => {
                let ia5 = Ia5String::new(uri)
                    .map_err(|e| CertError::X509(alloc::format!("SAN URI IA5 error: {e}")))?;
                names.push(GeneralName::UniformResourceIdentifier(ia5));
            }
            EndpointSan::IpAddress(ip_text) => {
                let ip: IpAddr = ip_text.parse().map_err(|e| {
                    CertError::X509(alloc::format!("invalid SAN IP address '{ip_text}': {e}"))
                })?;
                let octets = match ip {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                let os = OctetString::new(octets).map_err(|e| {
                    CertError::X509(alloc::format!("SAN IP OctetString error: {e}"))
                })?;
                names.push(GeneralName::IpAddress(os));
            }
            EndpointSan::ValidatorId(_) => {}
        }
    }
    if names.is_empty() {
        return Ok(Vec::new());
    }
    names
        .to_der()
        .map_err(|e| CertError::X509(alloc::format!("SAN Sequence DER error: {e}")))
}

fn decode_san_extension(der_bytes: &[u8]) -> CertResult<Vec<EndpointSan>> {
    let names = Vec::<GeneralName>::from_der(der_bytes)
        .map_err(|e| CertError::X509(alloc::format!("bad SubjectAltName: {e}")))?;
    let mut out = Vec::with_capacity(names.len());
    for gn in names {
        match gn {
            GeneralName::DnsName(s) => out.push(EndpointSan::Dns(String::from(s.as_str()))),
            GeneralName::UniformResourceIdentifier(s) => {
                out.push(EndpointSan::Uri(String::from(s.as_str())))
            }
            GeneralName::IpAddress(os) => {
                let b = os.as_bytes();
                if let Ok(v4) = <[u8; 4]>::try_from(b) {
                    out.push(EndpointSan::IpAddress(Ipv4Addr::from(v4).to_string()));
                } else if let Ok(v6) = <[u8; 16]>::try_from(b) {
                    out.push(EndpointSan::IpAddress(Ipv6Addr::from(v6).to_string()));
                } else {
                    return Err(CertError::X509(alloc::format!(
                        "invalid RFC 5280 iPAddress SAN length: {} (expected 4 or 16)",
                        b.len()
                    )));
                }
            }
        }
    }
    Ok(out)
}

struct Decoded0x307Ext {
    #[cfg(feature = "ml-kem")]
    subject_kem_key: Option<KemPublicKey>,
    key_usage: KeyUsage,
    name_constraints: NameConstraints,
    subject_alt_names: Vec<EndpointSan>,
    sentinel_scope: Option<SentinelScope>,
    witan_gossip_scope: Option<WitanGossipScope>,
    epoch: Option<u64>,
}

#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
fn encode_0x307_capabilities_ext(tbs: &TbsPqcCert) -> CertResult<Vec<u8>> {
    let mut w = CanonicalWriter::with_capacity(512);
    w.write_fixed(b"0X307EXT");
    #[cfg(feature = "ml-kem")]
    w.write_opt(tbs.subject_kem_key.as_ref(), write_kem_public_key)?;
    #[cfg(not(feature = "ml-kem"))]
    w.write_u8(0x00);
    w.write_u16(tbs.key_usage.0);
    tbs.name_constraints.encode(&mut w)?;
    w.write_vec(&tbs.subject_alt_names, |w, s| s.encode(w))?;
    w.write_opt(tbs.sentinel_scope.as_ref(), |w, s| s.encode(w))?;
    w.write_opt(tbs.witan_gossip_scope.as_ref(), |w, g| g.encode(w))?;
    w.write_opt(tbs.validity.epoch.as_ref(), |w, &e| {
        w.write_u64(e);
        Ok(())
    })?;
    Ok(w.into_vec())
}

fn decode_0x307_capabilities_ext(bytes: &[u8]) -> CertResult<Decoded0x307Ext> {
    let mut r = CanonicalReader::new(bytes);
    r.expect_magic(b"0X307EXT")?;
    #[cfg(feature = "ml-kem")]
    let subject_kem_key = r.read_opt(read_kem_public_key)?;
    #[cfg(not(feature = "ml-kem"))]
    {
        if r.read_bool()? {
            let _ = r.read_str(64)?;
            let _ = r.read_bytes(crate::codec::MAX_FIELD_BYTES)?;
        }
    }
    let key_usage = KeyUsage(r.read_u16()?);
    let name_constraints = NameConstraints::decode(&mut r)?;
    let subject_alt_names = r.read_vec(crate::codec::MAX_COLLECTION_ITEMS, EndpointSan::decode)?;
    let sentinel_scope = r.read_opt(SentinelScope::decode)?;
    let witan_gossip_scope = r.read_opt(WitanGossipScope::decode)?;
    let epoch = r.read_opt(|r| r.read_u64())?;
    r.finish()?;
    Ok(Decoded0x307Ext {
        #[cfg(feature = "ml-kem")]
        subject_kem_key,
        key_usage,
        name_constraints,
        subject_alt_names,
        sentinel_scope,
        witan_gossip_scope,
        epoch,
    })
}

#[cfg(all(test, feature = "ml-dsa"))]
mod tests {
    use super::*;

    struct TestDeterministicRng(u64);
    impl rand_core::RngCore for TestDeterministicRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for TestDeterministicRng {}

    #[test]
    fn external_aethel_tap_style_x509_without_0x307_ext_and_printable_string_parses_and_verifies() {
        let mut rng = TestDeterministicRng(0x307_A374E1);
        let policy = PurePqcPolicy::level3_default();
        let now = 1_796_800_000u64;

        let ca_signer = PqcSigner::generate(SigAlgorithm::MlDsa65, &mut rng).unwrap();
        let leaf_signer = PqcSigner::generate(SigAlgorithm::MlDsa65, &mut rng).unwrap();

        let mut ca_cn = SetOfVec::new();
        ca_cn
            .insert(OwnedAtv {
                oid: OID_AT_COMMON_NAME,
                value: DirectoryString::Printable(
                    PrintableString::new("aethel-external-ca").unwrap(),
                ),
            })
            .unwrap();
        let ca_name = alloc::vec![ca_cn];

        let mut leaf_cn = SetOfVec::new();
        leaf_cn
            .insert(OwnedAtv {
                oid: OID_AT_COMMON_NAME,
                value: DirectoryString::Printable(
                    PrintableString::new("aethel-route-node").unwrap(),
                ),
            })
            .unwrap();
        let leaf_name = alloc::vec![leaf_cn];

        let validity = X509Validity {
            not_before: unix_to_x509_time(now - 60).unwrap(),
            not_after: unix_to_x509_time(now + 3600).unwrap(),
        };

        // External CA TBS (no 0x307 extension)
        let ca_tbs = RawTbsCertificate {
            version: 2,
            serial_number: Uint::new(&[0x41, 0x01]).unwrap(),
            signature: PqcAlgorithmIdentifier {
                algorithm: OID_ML_DSA_65,
            },
            issuer: ca_name.clone(),
            validity,
            subject: ca_name.clone(),
            subject_public_key_info: SubjectPublicKeyInfo {
                algorithm: PqcAlgorithmIdentifier {
                    algorithm: OID_ML_DSA_65,
                },
                subject_public_key: BitString::from_bytes(&ca_signer.public_key().bytes).unwrap(),
            },
            extensions: Some(alloc::vec![
                X509Extension {
                    extn_id: OID_EXT_BASIC_CONSTRAINTS,
                    critical: true,
                    extn_value: OctetString::new(
                        BasicConstraintsSyntax {
                            c_a: true,
                            path_len_constraint: Some(0),
                        }
                        .to_der()
                        .unwrap()
                    )
                    .unwrap(),
                },
                X509Extension {
                    extn_id: OID_EXT_KEY_USAGE,
                    critical: true,
                    extn_value: OctetString::new(
                        encode_rfc5280_key_usage(KeyUsage::ca_default()).unwrap()
                    )
                    .unwrap(),
                },
            ]),
        };
        let ca_tbs_der = ca_tbs.to_der().unwrap();
        let ca_sig = ca_signer.sign_ctx_deterministic(&[], &ca_tbs_der).unwrap();
        let ca_der = RawX509Certificate {
            tbs_certificate: ca_tbs,
            signature_algorithm: PqcAlgorithmIdentifier {
                algorithm: OID_ML_DSA_65,
            },
            signature_value: BitString::from_bytes(&ca_sig.bytes).unwrap(),
        }
        .to_der()
        .unwrap();

        // External Leaf TBS (no 0x307 extension; standard EKU + binary IP/DNS SANs)
        let san_bytes = encode_san_extension(&[
            EndpointSan::Dns(String::from("localhost")),
            EndpointSan::IpAddress(String::from("127.0.0.1")),
            EndpointSan::IpAddress(String::from("::1")),
        ])
        .unwrap();
        let eku_bytes = alloc::vec![OID_KP_SERVER_AUTH, OID_KP_CLIENT_AUTH]
            .to_der()
            .unwrap();

        let leaf_tbs = RawTbsCertificate {
            version: 2,
            serial_number: Uint::new(&[0x41, 0x02]).unwrap(),
            signature: PqcAlgorithmIdentifier {
                algorithm: OID_ML_DSA_65,
            },
            issuer: ca_name,
            validity,
            subject: leaf_name,
            subject_public_key_info: SubjectPublicKeyInfo {
                algorithm: PqcAlgorithmIdentifier {
                    algorithm: OID_ML_DSA_65,
                },
                subject_public_key: BitString::from_bytes(&leaf_signer.public_key().bytes).unwrap(),
            },
            extensions: Some(alloc::vec![
                X509Extension {
                    extn_id: OID_EXT_BASIC_CONSTRAINTS,
                    critical: true,
                    extn_value: OctetString::new(
                        BasicConstraintsSyntax {
                            c_a: false,
                            path_len_constraint: None,
                        }
                        .to_der()
                        .unwrap()
                    )
                    .unwrap(),
                },
                X509Extension {
                    extn_id: OID_EXT_KEY_USAGE,
                    critical: true,
                    extn_value: OctetString::new(
                        encode_rfc5280_key_usage(KeyUsage(KeyUsage::HANDSHAKE_SIGN)).unwrap()
                    )
                    .unwrap(),
                },
                X509Extension {
                    extn_id: OID_EXT_EXTENDED_KEY_USAGE,
                    critical: false,
                    extn_value: OctetString::new(eku_bytes).unwrap(),
                },
                X509Extension {
                    extn_id: OID_EXT_SUBJECT_ALT_NAME,
                    critical: false,
                    extn_value: OctetString::new(san_bytes).unwrap(),
                },
            ]),
        };
        let leaf_tbs_der = leaf_tbs.to_der().unwrap();
        let leaf_sig = ca_signer
            .sign_ctx_deterministic(&[], &leaf_tbs_der)
            .unwrap();
        let leaf_der = RawX509Certificate {
            tbs_certificate: leaf_tbs,
            signature_algorithm: PqcAlgorithmIdentifier {
                algorithm: OID_ML_DSA_65,
            },
            signature_value: BitString::from_bytes(&leaf_sig.bytes).unwrap(),
        }
        .to_der()
        .unwrap();

        let parsed_ca = X509PqcCert::from_der(&ca_der).unwrap();
        let parsed_leaf = X509PqcCert::from_der(&leaf_der).unwrap();

        assert_eq!(parsed_ca.claims.subject.common_name, "aethel-external-ca");
        assert_eq!(parsed_leaf.claims.subject.common_name, "aethel-route-node");
        assert!(parsed_leaf
            .claims
            .key_usage
            .contains(KeyUsage::HANDSHAKE_SIGN));
        assert!(parsed_leaf.claims.key_usage.contains(KeyUsage::SERVER_AUTH));
        assert!(parsed_leaf.claims.key_usage.contains(KeyUsage::CLIENT_AUTH));
        assert_eq!(
            parsed_leaf.claims.subject_alt_names,
            alloc::vec![
                EndpointSan::Dns(String::from("localhost")),
                EndpointSan::IpAddress(String::from("127.0.0.1")),
                EndpointSan::IpAddress(String::from("::1")),
            ]
        );

        X509PqcCert::verify_chain(&parsed_leaf, &[], &parsed_ca, now, &policy).unwrap();
    }
}
