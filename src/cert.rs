//! Native 100% Post-Quantum Certificate (`PqcCert`), fluent `PqcCertBuilder`, and
//! standalone Proof-of-Possession (`StandalonePop`) primitives.

use alloc::string::String;
use alloc::vec::Vec;
use pqc_sig::types::{SigPublicKey, Signature};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

#[cfg(feature = "ml-kem")]
use pqc_kem::types::KemPublicKey;

use crate::claims::{
    BasicConstraints, CustomExtension, EndpointSan, KeyUsage, NameConstraints, SentinelScope,
    SubjectIdentity, WitanGossipScope,
};
use crate::codec::{
    decode_pem, encode_hex, encode_pem, CanonicalReader, CanonicalWriter, MAGIC_PQC_CERT,
    MAGIC_TBS_CERT, MAX_COLLECTION_ITEMS,
};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::crypto::PqcSigner;
#[cfg(feature = "ml-kem")]
use crate::crypto::{read_kem_public_key, write_kem_public_key};
use crate::crypto::{
    read_sig_public_key, read_signature, verify_signature_ctx, write_sig_public_key,
    write_signature, Fingerprint, PurePqcPolicy, CTX_CERT_SIGN, CTX_STANDALONE_POP,
};
use crate::error::{CertError, CertResult};

/// PEM armor label for native post-quantum certificates.
pub const PEM_LABEL_PQC_CERT: &str = "PQC CERTIFICATE";

/// Protocol wire format version (`1`).
pub const PQC_CERT_VERSION_V1: u8 = 1;

/// 160-bit (20-byte) collision-resistant certificate serial number (RFC 5280 §4.1.2.2 width).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SerialNumber(pub [u8; 20]);

impl SerialNumber {
    /// Generates a fresh CSPRNG 20-byte positive non-zero serial number.
    pub fn random<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 20];
        rng.fill_bytes(&mut bytes);
        // Clear top sign bit for seamless X.509 ASN.1 positive INTEGER compatibility
        // and force at least one bit set so serial is never all-zero.
        bytes[0] &= 0x7f;
        if bytes.iter().all(|&b| b == 0) {
            bytes[19] = 1;
        }
        Self(bytes)
    }

    /// Creates a `SerialNumber` from fixed bytes, clearing the top sign bit for ASN.1 safety.
    pub const fn from_bytes(mut bytes: [u8; 20]) -> Self {
        bytes[0] &= 0x7f;
        Self(bytes)
    }

    /// Lowercase 40-char hex representation.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

/// Validity time window (Unix timestamps in seconds) and optional consensus epoch bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidityWindow {
    /// Inclusive start timestamp (Unix seconds).
    pub not_before_unix: u64,
    /// Inclusive expiration timestamp (Unix seconds).
    pub not_after_unix: u64,
    /// Optional consensus / validator set epoch bound.
    pub epoch: Option<u64>,
}

impl ValidityWindow {
    /// Creates a validity window `[not_before_unix, not_after_unix]`.
    pub fn new(not_before_unix: u64, not_after_unix: u64) -> CertResult<Self> {
        if not_after_unix < not_before_unix {
            return Err(CertError::InvalidCertificate(String::from(
                "not_after_unix must be >= not_before_unix",
            )));
        }
        Ok(Self {
            not_before_unix,
            not_after_unix,
            epoch: None,
        })
    }

    /// Attaches an optional consensus epoch bound.
    pub const fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = Some(epoch);
        self
    }

    /// Checks that `now_unix` falls within `[not_before_unix, not_after_unix]` and optional `expected_epoch`.
    pub fn check(&self, now_unix: u64, expected_epoch: Option<u64>) -> CertResult<()> {
        if now_unix < self.not_before_unix || now_unix > self.not_after_unix {
            return Err(CertError::ValidityExpired {
                now: now_unix,
                not_before: self.not_before_unix,
                not_after: self.not_after_unix,
            });
        }
        if let (Some(exp), Some(act)) = (expected_epoch, self.epoch) {
            if exp != act {
                return Err(CertError::EpochMismatch {
                    expected: exp,
                    actual: act,
                });
            }
        }
        Ok(())
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_u64(self.not_before_unix);
        w.write_u64(self.not_after_unix);
        w.write_opt(self.epoch.as_ref(), |w, &e| {
            w.write_u64(e);
            Ok(())
        })
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        let not_before_unix = r.read_u64()?;
        let not_after_unix = r.read_u64()?;
        if not_after_unix < not_before_unix {
            return Err(CertError::Codec(String::from(
                "decoded ValidityWindow has not_after < not_before",
            )));
        }
        let epoch = r.read_opt(|r| r.read_u64())?;
        Ok(Self {
            not_before_unix,
            not_after_unix,
            epoch,
        })
    }
}

/// Canonical To-Be-Signed body of a `PqcCert`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TbsPqcCert {
    /// Format version (`PQC_CERT_VERSION_V1`).
    pub version: u8,
    /// Unique 160-bit certificate serial number.
    pub serial: SerialNumber,
    /// Issuing authority identity.
    pub issuer: SubjectIdentity,
    /// SHA3-256 fingerprint of the issuer's `SigPublicKey` (Authority Key Identifier).
    pub issuer_key_fingerprint: Fingerprint,
    /// Subject identity bound to the public keys below.
    pub subject: SubjectIdentity,
    /// Subject's primary post-quantum verifying key (`ML-DSA`, `SLH-DSA`, or `FN-DSA`).
    pub subject_sig_key: SigPublicKey,
    /// Optional subject Module-LWE encapsulation key (`ML-KEM-512/768/1024`) for KEMTLS
    /// static LWE handshake binding and sealed-box delivery.
    #[cfg(feature = "ml-kem")]
    pub subject_kem_key: Option<KemPublicKey>,
    /// Validity window and optional epoch bound.
    pub validity: ValidityWindow,
    /// CA vs. end-entity leaf constraints.
    pub basic_constraints: BasicConstraints,
    /// Authorized cryptographic and protocol capabilities.
    pub key_usage: KeyUsage,
    /// Hierarchical CA name and network constraints (meaningful when `basic_constraints.is_ca` is true).
    pub name_constraints: NameConstraints,
    /// Subject Alternative Name (SAN) endpoint bindings.
    pub subject_alt_names: Vec<EndpointSan>,
    /// Optional `erand-nats` Sentinel tunnel & local NATS wildcard permission scope.
    pub sentinel_scope: Option<SentinelScope>,
    /// Optional `witan` post-quantum blockchain gossip scope.
    pub witan_gossip_scope: Option<WitanGossipScope>,
    /// Optional custom extensions.
    pub custom_extensions: Vec<CustomExtension>,
}

impl TbsPqcCert {
    /// Encodes this `TbsPqcCert` into its injective, deterministic canonical byte stream (`PQC1TBSC`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(2048);
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }

    /// Encodes into an existing `CanonicalWriter`.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        if self.version != PQC_CERT_VERSION_V1 {
            return Err(CertError::InvalidCertificate(alloc::format!(
                "unsupported TbsPqcCert version: {}",
                self.version
            )));
        }
        w.write_magic(&MAGIC_TBS_CERT);
        w.write_u8(self.version);
        w.write_fixed(&self.serial.0);
        self.issuer.encode(w)?;
        w.write_fixed(&self.issuer_key_fingerprint.0);
        self.subject.encode(w)?;
        write_sig_public_key(w, &self.subject_sig_key)?;

        #[cfg(feature = "ml-kem")]
        w.write_opt(self.subject_kem_key.as_ref(), write_kem_public_key)?;
        #[cfg(not(feature = "ml-kem"))]
        w.write_u8(0x00);

        self.validity.encode(w)?;
        self.basic_constraints.encode(w)?;
        w.write_u16(self.key_usage.0);
        self.name_constraints.encode(w)?;
        w.write_vec(&self.subject_alt_names, |w, san| san.encode(w))?;
        w.write_opt(self.sentinel_scope.as_ref(), |w, s| s.encode(w))?;
        w.write_opt(self.witan_gossip_scope.as_ref(), |w, g| g.encode(w))?;
        w.write_vec(&self.custom_extensions, |w, ext| ext.encode(w))
    }

    /// Decodes a `TbsPqcCert` from a `CanonicalReader`.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        r.expect_magic(&MAGIC_TBS_CERT)?;
        let version = r.read_u8()?;
        if version != PQC_CERT_VERSION_V1 {
            return Err(CertError::Codec(alloc::format!(
                "unsupported TbsPqcCert version: {version}"
            )));
        }
        let serial = SerialNumber(r.read_fixed::<20>()?);
        let issuer = SubjectIdentity::decode(r)?;
        let issuer_key_fingerprint = Fingerprint(r.read_fixed::<32>()?);
        let subject = SubjectIdentity::decode(r)?;
        let subject_sig_key = read_sig_public_key(r)?;

        #[cfg(feature = "ml-kem")]
        let subject_kem_key = r.read_opt(read_kem_public_key)?;
        #[cfg(not(feature = "ml-kem"))]
        {
            let has_kem = r.read_bool()?;
            if has_kem {
                let _alg = r.read_str(64)?;
                let _bytes = r.read_bytes(crate::codec::MAX_FIELD_BYTES)?;
            }
        }

        let validity = ValidityWindow::decode(r)?;
        let basic_constraints = BasicConstraints::decode(r)?;
        let key_usage = KeyUsage(r.read_u16()?);
        let name_constraints = NameConstraints::decode(r)?;
        let subject_alt_names = r.read_vec(MAX_COLLECTION_ITEMS, EndpointSan::decode)?;
        let sentinel_scope = r.read_opt(SentinelScope::decode)?;
        let witan_gossip_scope = r.read_opt(WitanGossipScope::decode)?;
        let custom_extensions = r.read_vec(MAX_COLLECTION_ITEMS, CustomExtension::decode)?;

        Ok(Self {
            version,
            serial,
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
            custom_extensions,
        })
    }
}

/// Signed 100% Post-Quantum Certificate (`PqcCert`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PqcCert {
    /// Authenticated To-Be-Signed certificate body.
    pub tbs: TbsPqcCert,
    /// Public key of the issuing authority (must hash to `tbs.issuer_key_fingerprint`).
    pub issuer_public_key: SigPublicKey,
    /// Domain-separated PQC signature over `tbs.to_canonical_bytes()` under `CTX_CERT_SIGN`.
    pub signature: Signature,
}

impl PqcCert {
    /// Computes the SHA3-256 fingerprint of this entire certificate (`PQC1CERT` canonical bytes).
    pub fn cert_fingerprint(&self) -> CertResult<Fingerprint> {
        let bytes = self.to_canonical_bytes()?;
        Ok(Fingerprint::of_domain_bytes(
            b"0x307:pqc-certs:cert-fp:v1",
            &bytes,
        ))
    }

    /// Computes the SHA3-256 fingerprint of the subject's `SigPublicKey` (Subject Key Identifier).
    pub fn subject_key_fingerprint(&self) -> Fingerprint {
        Fingerprint::of_sig_public_key(&self.tbs.subject_sig_key)
    }

    /// Returns `true` if the certificate is self-issued (subject key == issuer key).
    pub fn is_self_issued(&self) -> bool {
        self.subject_key_fingerprint() == self.tbs.issuer_key_fingerprint
            && self.tbs.subject == self.tbs.issuer
    }

    /// Verifies the issuer's cryptographic signature and structural invariants on this certificate alone
    /// (does not establish trust anchoring—use `TrustVerifier` for full chain/roster/pin verification).
    pub fn verify_signature_only(&self, policy: &PurePqcPolicy) -> CertResult<()> {
        policy.check_sig_public_key(&self.tbs.subject_sig_key)?;
        #[cfg(feature = "ml-kem")]
        if let Some(ref kem_pk) = self.tbs.subject_kem_key {
            policy.check_kem_public_key(kem_pk)?;
        }

        let actual_issuer_fp = Fingerprint::of_sig_public_key(&self.issuer_public_key);
        if actual_issuer_fp != self.tbs.issuer_key_fingerprint {
            return Err(CertError::InvalidCertificate(String::from(
                "issuer_public_key fingerprint does not match tbs.issuer_key_fingerprint",
            )));
        }

        let tbs_bytes = self.tbs.to_canonical_bytes()?;
        verify_signature_ctx(
            &self.issuer_public_key,
            CTX_CERT_SIGN,
            &tbs_bytes,
            &self.signature,
            policy,
        )
    }

    /// Rejects the certificate if any `CustomExtension` is marked `critical` and not in `recognized_ids`.
    pub fn check_critical_extensions(&self, recognized_ids: &[&str]) -> CertResult<()> {
        for ext in &self.tbs.custom_extensions {
            if ext.critical && !recognized_ids.iter().any(|&r| r == ext.id) {
                return Err(CertError::InvalidCertificate(alloc::format!(
                    "unrecognized critical extension: {}",
                    ext.id
                )));
            }
        }
        Ok(())
    }

    /// Checks whether the certificate binds `dns_name` via `EndpointSan::Dns`.
    pub fn matches_dns_name(&self, dns_name: &str) -> bool {
        self.tbs
            .subject_alt_names
            .iter()
            .any(|san| san.matches_dns(dns_name))
    }

    /// Serializes to deterministic canonical binary wire format (`PQC1CERT`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(4096);
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }

    /// Encodes into an existing `CanonicalWriter`.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_magic(&MAGIC_PQC_CERT);
        self.tbs.encode(w)?;
        write_sig_public_key(w, &self.issuer_public_key)?;
        write_signature(w, &self.signature)
    }

    /// Deserializes from deterministic canonical binary wire format (`PQC1CERT`), rejecting trailing bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> CertResult<Self> {
        let mut r = CanonicalReader::new(bytes);
        let cert = Self::decode(&mut r)?;
        r.finish()?;
        Ok(cert)
    }

    /// Decodes from an existing `CanonicalReader`.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        r.expect_magic(&MAGIC_PQC_CERT)?;
        let tbs = TbsPqcCert::decode(r)?;
        let issuer_public_key = read_sig_public_key(r)?;
        let signature = read_signature(r)?;
        Ok(Self {
            tbs,
            issuer_public_key,
            signature,
        })
    }

    /// Encodes as `-----BEGIN PQC CERTIFICATE-----` PEM armor.
    pub fn to_pem(&self) -> CertResult<String> {
        let bytes = self.to_canonical_bytes()?;
        Ok(encode_pem(PEM_LABEL_PQC_CERT, &bytes))
    }

    /// Decodes from `-----BEGIN PQC CERTIFICATE-----` PEM armor.
    pub fn from_pem(pem: &str) -> CertResult<Self> {
        let bytes = decode_pem(pem, PEM_LABEL_PQC_CERT)?;
        Self::from_canonical_bytes(&bytes)
    }

    /// Serializes to JSON (convenient for WASM Component Model & REST control planes).
    pub fn to_json(&self) -> CertResult<String> {
        serde_json::to_string(self)
            .map_err(|e| CertError::Codec(alloc::format!("JSON serialize failed: {e}")))
    }

    /// Deserializes from JSON.
    pub fn from_json(json: &str) -> CertResult<Self> {
        serde_json::from_str(json)
            .map_err(|e| CertError::Codec(alloc::format!("JSON deserialize failed: {e}")))
    }
}

/// Ergonomic builder for issuing Root CA, Intermediate CA, Validator, Sentinel, and Service `PqcCert`s.
pub struct PqcCertBuilder {
    serial: SerialNumber,
    subject: SubjectIdentity,
    subject_sig_key: SigPublicKey,
    #[cfg(feature = "ml-kem")]
    subject_kem_key: Option<KemPublicKey>,
    validity: ValidityWindow,
    basic_constraints: BasicConstraints,
    key_usage: KeyUsage,
    name_constraints: NameConstraints,
    subject_alt_names: Vec<EndpointSan>,
    sentinel_scope: Option<SentinelScope>,
    witan_gossip_scope: Option<WitanGossipScope>,
    custom_extensions: Vec<CustomExtension>,
}

impl PqcCertBuilder {
    /// Begins building a certificate for `subject` and `subject_sig_key`.
    pub fn new(
        serial: SerialNumber,
        subject: SubjectIdentity,
        subject_sig_key: SigPublicKey,
        validity: ValidityWindow,
    ) -> Self {
        Self {
            serial,
            subject,
            subject_sig_key,
            #[cfg(feature = "ml-kem")]
            subject_kem_key: None,
            validity,
            basic_constraints: BasicConstraints::leaf(),
            key_usage: KeyUsage::mutual_transport_leaf(),
            name_constraints: NameConstraints::default(),
            subject_alt_names: Vec::new(),
            sentinel_scope: None,
            witan_gossip_scope: None,
            custom_extensions: Vec::new(),
        }
    }

    /// Configures this certificate as a CA (`BasicConstraints::ca(max_path_len)`) with default CA key usages.
    pub fn as_ca(mut self, max_path_len: Option<u8>) -> Self {
        self.basic_constraints = BasicConstraints::ca(max_path_len);
        self.key_usage = KeyUsage::ca_default();
        self
    }

    /// Binds a pure Module-LWE `KemPublicKey` (`ML-KEM-512/768/1024`) to this certificate for KEMTLS static LWE auth.
    #[cfg(feature = "ml-kem")]
    pub fn with_kem_public_key(mut self, kem_pk: KemPublicKey) -> Self {
        self.subject_kem_key = Some(kem_pk);
        self
    }

    /// Overrides `KeyUsage`.
    pub fn with_key_usage(mut self, usage: KeyUsage) -> Self {
        self.key_usage = usage;
        self
    }

    /// Attaches hierarchical CA `NameConstraints`.
    pub fn with_name_constraints(mut self, nc: NameConstraints) -> Self {
        self.name_constraints = nc;
        self
    }

    /// Appends a Subject Alternative Name (`EndpointSan`).
    pub fn add_san(mut self, san: EndpointSan) -> Self {
        self.subject_alt_names.push(san);
        self
    }

    /// Attaches an `erand-nats` Sentinel tunnel & NATS wildcard scope.
    pub fn with_sentinel_scope(mut self, scope: SentinelScope) -> Self {
        self.sentinel_scope = Some(scope);
        self.key_usage = KeyUsage(self.key_usage.0 | KeyUsage::SENTINEL_TERMINATE);
        self
    }

    /// Attaches a `witan` PQC blockchain gossip scope.
    pub fn with_witan_gossip_scope(mut self, scope: WitanGossipScope) -> Self {
        self.witan_gossip_scope = Some(scope);
        self.key_usage = KeyUsage(self.key_usage.0 | KeyUsage::GOSSIP_AUTH);
        self
    }

    /// Appends a custom extension.
    pub fn add_custom_extension(mut self, ext: CustomExtension) -> Self {
        self.custom_extensions.push(ext);
        self
    }

    /// Assembles the unsigned `TbsPqcCert` (for external HSM / `aethel-vault` remote signing).
    pub fn build_unsigned_tbs(
        self,
        issuer_identity: SubjectIdentity,
        issuer_key_fingerprint: Fingerprint,
    ) -> TbsPqcCert {
        TbsPqcCert {
            version: PQC_CERT_VERSION_V1,
            serial: self.serial,
            issuer: issuer_identity,
            issuer_key_fingerprint,
            subject: self.subject,
            subject_sig_key: self.subject_sig_key,
            #[cfg(feature = "ml-kem")]
            subject_kem_key: self.subject_kem_key,
            validity: self.validity,
            basic_constraints: self.basic_constraints,
            key_usage: self.key_usage,
            name_constraints: self.name_constraints,
            subject_alt_names: self.subject_alt_names,
            sentinel_scope: self.sentinel_scope,
            witan_gossip_scope: self.witan_gossip_scope,
            custom_extensions: self.custom_extensions,
        }
    }

    /// Self-signs this certificate as a Root Trust Anchor (or self-issued peer certificate).
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn build_self_signed(
        self,
        signer: &PqcSigner,
        policy: &PurePqcPolicy,
    ) -> CertResult<PqcCert> {
        let issuer = self.subject.clone();
        self.build_signed_by(&issuer, None, signer, policy)
    }

    /// Signs this certificate using `issuer_signer` (and optional `issuer_cert` to enforce CA constraints at issuance time!).
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn build_signed_by(
        self,
        issuer_identity: &SubjectIdentity,
        issuer_cert: Option<&PqcCert>,
        issuer_signer: &PqcSigner,
        policy: &PurePqcPolicy,
    ) -> CertResult<PqcCert> {
        let issuer_pk = issuer_signer.public_key();
        policy.check_sig_public_key(&issuer_pk)?;
        policy.check_sig_public_key(&self.subject_sig_key)?;

        #[cfg(feature = "ml-kem")]
        if let Some(ref kem_pk) = self.subject_kem_key {
            policy.check_kem_public_key(kem_pk)?;
        }

        if let Some(parent) = issuer_cert {
            if !parent.tbs.basic_constraints.is_ca {
                return Err(CertError::BasicConstraintsViolation(String::from(
                    "issuer certificate is not a CA (is_ca = false)",
                )));
            }
            if !parent.tbs.key_usage.contains(KeyUsage::CERT_SIGN) {
                return Err(CertError::MissingKeyUsage("CERT_SIGN on issuer CA"));
            }
            if parent.subject_key_fingerprint() != Fingerprint::of_sig_public_key(&issuer_pk) {
                return Err(CertError::InvalidCertificate(String::from(
                    "issuer_signer key does not match issuer_cert.subject_sig_key",
                )));
            }
            if self.basic_constraints.is_ca {
                if let Some(0) = parent.tbs.basic_constraints.max_path_len {
                    return Err(CertError::BasicConstraintsViolation(String::from(
                        "issuer CA has max_path_len=0 and cannot issue intermediate CAs",
                    )));
                }
            }
            parent
                .tbs
                .name_constraints
                .validate_subordinate(&self.subject_alt_names, self.witan_gossip_scope.as_ref())?;
        }

        let tbs = TbsPqcCert {
            version: PQC_CERT_VERSION_V1,
            serial: self.serial,
            issuer: issuer_identity.clone(),
            issuer_key_fingerprint: Fingerprint::of_sig_public_key(&issuer_pk),
            subject: self.subject,
            subject_sig_key: self.subject_sig_key,
            #[cfg(feature = "ml-kem")]
            subject_kem_key: self.subject_kem_key,
            validity: self.validity,
            basic_constraints: self.basic_constraints,
            key_usage: self.key_usage,
            name_constraints: self.name_constraints,
            subject_alt_names: self.subject_alt_names,
            sentinel_scope: self.sentinel_scope,
            witan_gossip_scope: self.witan_gossip_scope,
            custom_extensions: self.custom_extensions,
        };

        let tbs_bytes = tbs.to_canonical_bytes()?;
        let signature = issuer_signer.sign_ctx_deterministic(CTX_CERT_SIGN, &tbs_bytes)?;
        Ok(PqcCert {
            tbs,
            issuer_public_key: issuer_pk,
            signature,
        })
    }
}

/// Standalone Proof-of-Possession (`PoP`) envelope proving live control of a `PqcCert`'s private
/// signing key over an application-specific challenge or handshake transcript hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandalonePopProof {
    /// SHA3-256 fingerprint of the proving `PqcCert`.
    pub cert_fingerprint: Fingerprint,
    /// Protocol or channel context tag (e.g., `"erand.sentinel.connect.v1"`).
    pub protocol_label: String,
    /// Peer-supplied random challenge or transcript hash (at least 16 bytes recommended).
    pub challenge_or_transcript: Vec<u8>,
    /// Domain-separated `pqc-sig` signature over the canonical binding payload.
    pub signature: Signature,
}

impl StandalonePopProof {
    fn canonical_message(
        cert_fp: &Fingerprint,
        protocol_label: &str,
        challenge: &[u8],
    ) -> CertResult<Vec<u8>> {
        if challenge.len() < 16 {
            return Err(CertError::Signature(String::from(
                "PoP challenge/transcript must be at least 16 bytes",
            )));
        }
        let mut w = CanonicalWriter::with_capacity(128 + challenge.len());
        w.write_fixed(b"PQCPOP01");
        w.write_fixed(&cert_fp.0);
        w.write_str(protocol_label)?;
        w.write_bytes(challenge)?;
        Ok(w.into_vec())
    }

    /// Produces a standalone domain-separated Proof-of-Possession signature for `cert`.
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn prove<R: CryptoRng + RngCore>(
        rng: &mut R,
        cert: &PqcCert,
        signer: &PqcSigner,
        protocol_label: impl Into<String>,
        challenge_or_transcript: Vec<u8>,
    ) -> CertResult<Self> {
        if cert.subject_key_fingerprint() != signer.fingerprint() {
            return Err(CertError::InvalidCertificate(String::from(
                "signer key does not match cert.subject_sig_key",
            )));
        }
        let cert_fingerprint = cert.cert_fingerprint()?;
        let protocol_label = protocol_label.into();
        let msg =
            Self::canonical_message(&cert_fingerprint, &protocol_label, &challenge_or_transcript)?;
        let signature = signer.sign_ctx(rng, CTX_STANDALONE_POP, &msg)?;
        Ok(Self {
            cert_fingerprint,
            protocol_label,
            challenge_or_transcript,
            signature,
        })
    }

    /// Verifies this Proof-of-Possession against `cert`, `expected_protocol_label`, and `expected_challenge`.
    pub fn verify(
        &self,
        cert: &PqcCert,
        expected_protocol_label: &str,
        expected_challenge: &[u8],
        policy: &PurePqcPolicy,
    ) -> CertResult<()> {
        if !cert.tbs.key_usage.contains(KeyUsage::HANDSHAKE_SIGN) {
            return Err(CertError::MissingKeyUsage("HANDSHAKE_SIGN"));
        }
        let actual_fp = cert.cert_fingerprint()?;
        if actual_fp != self.cert_fingerprint {
            return Err(CertError::Signature(String::from(
                "PoP cert_fingerprint does not match presented PqcCert",
            )));
        }
        if self.protocol_label != expected_protocol_label {
            return Err(CertError::Signature(alloc::format!(
                "PoP protocol_label mismatch: expected '{expected_protocol_label}', got '{}'",
                self.protocol_label
            )));
        }
        if self.challenge_or_transcript.as_slice() != expected_challenge {
            return Err(CertError::Signature(String::from(
                "PoP challenge/transcript mismatch",
            )));
        }
        let msg = Self::canonical_message(
            &self.cert_fingerprint,
            &self.protocol_label,
            &self.challenge_or_transcript,
        )?;
        verify_signature_ctx(
            &cert.tbs.subject_sig_key,
            CTX_STANDALONE_POP,
            &msg,
            &self.signature,
            policy,
        )
    }
}
