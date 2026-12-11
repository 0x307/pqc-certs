//! Dual-Algorithm Pure Post-Quantum Compliance & Identity Certificates (`DualPqcCert`).
//!
//! Binds a disjoint **`pqc-sig::DualPublicKey`** (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`,
//! `DualPolicy::PureShakeLevel3`) together with a pure Module-LWE **`pqc-kem::KemPublicKey`**
//! (`ML-KEM-1024`) and a [`ComplianceAuditScope`] inside one canonical signed certificate,
//! verified fail-closed against `PurePqcPolicy` and [`RevocationRegistry`].

use alloc::string::String;
use alloc::vec::Vec;
use pqc_sig::{DualPolicy, DualPublicKey, DualSignature, SignerRole, SigningContext};
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use pqc_sig::DualSigner;
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

#[cfg(feature = "ml-kem")]
use pqc_kem::types::KemPublicKey;

use crate::cert::{SerialNumber, ValidityWindow};
use crate::claims::{ComplianceAuditScope, SubjectIdentity};
use crate::crypto::{Fingerprint, PurePqcPolicy};
use crate::error::{CertError, CertResult};
use crate::profile::Transcript;
use crate::revocation::RevocationRegistry;

/// Canonical signing context for self-signed or CA-issued [`DualPqcCert`] compliance certificates.
pub const DUAL_AUDIT_CERT_CONTEXT: SigningContext<'static> = SigningContext::new(
    "pqc-certs",
    1,
    "aethel",
    SignerRole::AuditLogger,
    "dual-pqc-audit-cert-v1",
);

/// To-Be-Signed body of a [`DualPqcCert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TbsDualPqcCert {
    /// Wire format version (`1`).
    pub version: u8,
    /// Unique positive 20-byte certificate serial number.
    pub serial: SerialNumber,
    /// Subject identity (app instance, node, or regulator auditor).
    pub subject: SubjectIdentity,
    /// Issuing authority identity (equals `subject` when self-signed).
    pub issuer: SubjectIdentity,
    /// Subject's disjoint FIPS 204 + FIPS 205 dual public key.
    pub subject_dual_pk: DualPublicKey,
    /// Optional subject pure Module-LWE KEM public key (e.g. `ML-KEM-1024`).
    #[cfg(feature = "ml-kem")]
    pub subject_kem_pk: Option<KemPublicKey>,
    /// Inclusive Unix validity window.
    pub validity: ValidityWindow,
    /// Bound regulatory/compliance audit capability scope.
    pub audit_scope: ComplianceAuditScope,
    /// Enforced disjoint dual-signature policy (`DualPolicy::PureShakeLevel3`).
    pub dual_policy: DualPolicy,
}

impl TbsDualPqcCert {
    /// Canonical domain-separated transcript bytes signed by the issuer's `DualSigner`.
    pub fn canonical_transcript_bytes(&self) -> Vec<u8> {
        let mut tr = Transcript::new(b"0x307:pqc-certs:tbs-dual-cert:v1");
        tr.append_u64(b"version", self.version as u64);
        tr.append_bytes(b"serial", &self.serial.0);
        tr.append_bytes(b"subj_cn", self.subject.common_name.as_bytes());
        tr.append_bytes(b"iss_cn", self.issuer.common_name.as_bytes());
        tr.append_bytes(b"dual_pk", &self.subject_dual_pk.to_bytes());
        #[cfg(feature = "ml-kem")]
        if let Some(ref kem) = self.subject_kem_pk {
            tr.append_bytes(b"kem_alg", kem.algorithm.as_str().as_bytes());
            tr.append_bytes(b"kem_pk", &kem.bytes);
        }
        tr.append_u64(b"not_before", self.validity.not_before_unix);
        tr.append_u64(b"not_after", self.validity.not_after_unix);
        tr.append_bytes(b"app_id", self.audit_scope.app_id.as_bytes());
        tr.append_bytes(b"chain_net", self.audit_scope.chain_network.as_bytes());
        tr.append_u64(b"escrow", u64::from(self.audit_scope.regulator_escrow));
        tr.append_bytes(b"route", self.audit_scope.allowed_route.as_bytes());
        tr.as_bytes().to_vec()
    }
}

/// Complete Dual-Signed Pure-PQ Certificate carrying a disjoint `DualPublicKey` + `KemPublicKey`
/// + `ComplianceAuditScope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPqcCert {
    /// Authenticated certificate body.
    pub tbs: TbsDualPqcCert,
    /// Disjoint FIPS 204 + FIPS 205 signature over `tbs.canonical_transcript_bytes()`.
    pub dual_signature: DualSignature,
}

impl DualPqcCert {
    /// Issue a self-signed [`DualPqcCert`] for an app's compliance audit logger or regulator key.
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    pub fn issue_self_signed<R: CryptoRng + RngCore>(
        rng: &mut R,
        subject: SubjectIdentity,
        dual_signer: &DualSigner,
        #[cfg(feature = "ml-kem")] subject_kem_pk: Option<KemPublicKey>,
        validity: ValidityWindow,
        audit_scope: ComplianceAuditScope,
    ) -> CertResult<Self> {
        let issuer = subject.clone();
        let subject_dual_pk = dual_signer.public_key();
        Self::issue_by_ca(
            rng,
            subject,
            issuer,
            dual_signer,
            subject_dual_pk,
            #[cfg(feature = "ml-kem")]
            subject_kem_pk,
            validity,
            audit_scope,
        )
    }

    /// Issue a CA-signed [`DualPqcCert`] binding `subject_dual_pk` + optional `subject_kem_pk` +
    /// `audit_scope` under `ca_dual_signer`.
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    #[allow(clippy::too_many_arguments)]
    pub fn issue_by_ca<R: CryptoRng + RngCore>(
        rng: &mut R,
        subject: SubjectIdentity,
        issuer: SubjectIdentity,
        ca_dual_signer: &DualSigner,
        subject_dual_pk: DualPublicKey,
        #[cfg(feature = "ml-kem")] subject_kem_pk: Option<KemPublicKey>,
        validity: ValidityWindow,
        audit_scope: ComplianceAuditScope,
    ) -> CertResult<Self> {
        if subject.common_name.is_empty() || audit_scope.app_id.is_empty() {
            return Err(CertError::InvalidCertificate(String::from(
                "DualPqcCert subject and audit_scope.app_id must be non-empty",
            )));
        }
        let policy = ca_dual_signer.policy();
        subject_dual_pk
            .validate(policy)
            .map_err(|e| CertError::InvalidCertificate(alloc::format!("dual pk invalid: {e}")))?;
        #[cfg(feature = "ml-kem")]
        if let Some(ref kem) = subject_kem_pk {
            PurePqcPolicy::level3_default().check_kem_public_key(kem)?;
        }
        let tbs = TbsDualPqcCert {
            version: 1,
            serial: SerialNumber::random(rng),
            subject,
            issuer,
            subject_dual_pk,
            #[cfg(feature = "ml-kem")]
            subject_kem_pk,
            validity,
            audit_scope,
            dual_policy: policy,
        };
        let transcript = tbs.canonical_transcript_bytes();
        let dual_signature = ca_dual_signer
            .sign_for_role(rng, &DUAL_AUDIT_CERT_CONTEXT, &transcript)
            .map_err(|e| CertError::Signature(alloc::format!("DualPqcCert sign: {e}")))?;
        Ok(Self {
            tbs,
            dual_signature,
        })
    }

    /// Canonical SHA3-256 fingerprint of this certificate's To-Be-Signed body.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_domain_bytes(
            b"0x307:pqc-certs:dual-cert-fp:v1",
            &self.tbs.canonical_transcript_bytes(),
        )
    }

    /// Lattice half public key fingerprint (used for `RevocationRegistry` checks).
    pub fn lattice_key_fingerprint(&self) -> Fingerprint {
        Fingerprint::of_sig_public_key(&self.tbs.subject_dual_pk.lattice)
    }

    /// Hash-based half public key fingerprint (used for `RevocationRegistry` checks).
    pub fn hash_key_fingerprint(&self) -> Fingerprint {
        Fingerprint::of_sig_public_key(&self.tbs.subject_dual_pk.hash_based)
    }

    /// Verify a self-signed [`DualPqcCert`] fail-closed at `now_unix`.
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    pub fn verify_self(&self, now_unix: u64) -> CertResult<()> {
        self.verify_signed_by(&self.tbs.subject_dual_pk, now_unix)
    }

    /// Verify this [`DualPqcCert`] against `issuer_dual_pk` fail-closed at `now_unix`.
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    pub fn verify_signed_by(
        &self,
        issuer_dual_pk: &DualPublicKey,
        now_unix: u64,
    ) -> CertResult<()> {
        if self.tbs.version != 1 {
            return Err(CertError::InvalidCertificate(alloc::format!(
                "unsupported DualPqcCert version {}",
                self.tbs.version
            )));
        }
        if now_unix < self.tbs.validity.not_before_unix || now_unix > self.tbs.validity.not_after_unix {
            return Err(CertError::ValidityExpired {
                now: now_unix,
                not_before: self.tbs.validity.not_before_unix,
                not_after: self.tbs.validity.not_after_unix,
            });
        }
        self.tbs
            .subject_dual_pk
            .validate(self.tbs.dual_policy)
            .map_err(|e| CertError::InvalidCertificate(alloc::format!("subject dual pk: {e}")))?;
        #[cfg(feature = "ml-kem")]
        if let Some(ref kem) = self.tbs.subject_kem_pk {
            PurePqcPolicy::level3_default().check_kem_public_key(kem)?;
        }
        let transcript = self.tbs.canonical_transcript_bytes();
        issuer_dual_pk
            .verify_for_role(
                self.tbs.dual_policy,
                &DUAL_AUDIT_CERT_CONTEXT,
                &transcript,
                &self.dual_signature,
            )
            .map_err(|e| CertError::Signature(alloc::format!("DualPqcCert verify: {e}")))?;
        Ok(())
    }

    /// Fail-closed revocation check against a fresh [`RevocationRegistry`] for BOTH halves of the
    /// subject's `DualPublicKey`.
    pub fn verify_not_revoked(
        &self,
        registry: &RevocationRegistry,
        now_unix: u64,
    ) -> CertResult<()> {
        registry.check_key(&self.lattice_key_fingerprint(), now_unix)?;
        registry.check_key(&self.hash_key_fingerprint(), now_unix)?;
        Ok(())
    }
}
