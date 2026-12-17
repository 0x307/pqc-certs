//! Fail-Closed Post-Quantum Revocation Records & Registry (`RevocationRegistry`).
//!
//! Matches the `erand-nats` fail-closed design: when revocation enforcement is enabled,
//! verification refuses to proceed if the registry has not been initialized with a fresh
//! watermark (`valid_until_unix >= now_unix`) or if any certificate / authority key in the
//! path appears in a signed revocation record.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use pqc_sig::types::{SigPublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::cert::{PqcCert, SerialNumber};
use crate::claims::KeyUsage;
use crate::codec::{
    decode_pem, encode_pem, CanonicalReader, CanonicalWriter, MAGIC_PQC_REVOKE, MAGIC_TBS_REVOKE,
};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::crypto::PqcSigner;
use crate::crypto::{
    read_sig_public_key, read_signature, verify_signature_ctx, write_sig_public_key,
    write_signature, Fingerprint, PurePqcPolicy, CTX_REVOKE_SIGN,
};
use crate::error::{CertError, CertResult};

/// PEM armor label for signed post-quantum revocation records.
pub const PEM_LABEL_PQC_REVOCATION: &str = "PQC REVOCATION RECORD";

/// Reason code for revoking a `PqcCert` or node key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RevocationReason {
    /// Leaf private signing or KEM key suspected or confirmed compromised.
    KeyCompromise = 1,
    /// Issuing CA key compromised (cascades to all subordinate certs).
    CaCompromise = 2,
    /// Certificate replaced by a newer rotation / epoch certificate.
    Superseded = 3,
    /// Node or validator decommissioned cleanly.
    CessationOfOperation = 4,
    /// Validator slashed or Sentinel/gossip privileges withdrawn.
    PrivilegeWithdrawn = 5,
}

impl RevocationReason {
    fn from_u8(v: u8) -> CertResult<Self> {
        match v {
            1 => Ok(Self::KeyCompromise),
            2 => Ok(Self::CaCompromise),
            3 => Ok(Self::Superseded),
            4 => Ok(Self::CessationOfOperation),
            5 => Ok(Self::PrivilegeWithdrawn),
            _ => Err(CertError::Codec(alloc::format!(
                "unknown RevocationReason code: {v}"
            ))),
        }
    }
}

/// Canonical To-Be-Signed body of a `SignedRevocationRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TbsRevocation {
    /// Optional revoked certificate serial number.
    pub target_serial: Option<SerialNumber>,
    /// Revoked subject `SigPublicKey` fingerprint (revokes all certs sharing this key).
    pub target_key_fingerprint: Fingerprint,
    /// Reason for revocation.
    pub reason: RevocationReason,
    /// Unix timestamp (seconds) when revocation took effect.
    pub revoked_at_unix: u64,
    /// Monotonic revocation sequence / epoch watermark.
    pub sequence: u64,
    /// Fingerprint of the authorized authority signing this revocation.
    pub authority_fingerprint: Fingerprint,
}

impl TbsRevocation {
    /// Encodes to canonical bytes (`PQC1TBSV`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(160);
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }

    fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_magic(&MAGIC_TBS_REVOKE);
        w.write_opt(self.target_serial.as_ref(), |w, s| {
            w.write_fixed(&s.0);
            Ok(())
        })?;
        w.write_fixed(&self.target_key_fingerprint.0);
        w.write_u8(self.reason as u8);
        w.write_u64(self.revoked_at_unix);
        w.write_u64(self.sequence);
        w.write_fixed(&self.authority_fingerprint.0);
        Ok(())
    }

    fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        r.expect_magic(&MAGIC_TBS_REVOKE)?;
        let target_serial = r.read_opt(|r| Ok(SerialNumber(r.read_fixed::<20>()?)))?;
        let target_key_fingerprint = Fingerprint(r.read_fixed::<32>()?);
        let reason = RevocationReason::from_u8(r.read_u8()?)?;
        let revoked_at_unix = r.read_u64()?;
        let sequence = r.read_u64()?;
        let authority_fingerprint = Fingerprint(r.read_fixed::<32>()?);
        Ok(Self {
            target_serial,
            target_key_fingerprint,
            reason,
            revoked_at_unix,
            sequence,
            authority_fingerprint,
        })
    }
}

/// Cryptographically signed post-quantum revocation record (`PQC1REVK`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedRevocationRecord {
    /// To-Be-Signed revocation body.
    pub tbs: TbsRevocation,
    /// Authority public key.
    pub authority_public_key: SigPublicKey,
    /// Domain-separated `pqc-sig` signature under `CTX_REVOKE_SIGN`.
    pub signature: Signature,
}

impl SignedRevocationRecord {
    /// Issues a signed revocation record for `target_cert`.
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn issue_for_cert(
        target_cert: &PqcCert,
        reason: RevocationReason,
        revoked_at_unix: u64,
        sequence: u64,
        authority_signer: &PqcSigner,
    ) -> CertResult<Self> {
        Self::issue(
            Some(target_cert.tbs.serial),
            target_cert.subject_key_fingerprint(),
            reason,
            revoked_at_unix,
            sequence,
            authority_signer,
        )
    }

    /// Issues a signed revocation record for a serial and/or key fingerprint.
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn issue(
        target_serial: Option<SerialNumber>,
        target_key_fingerprint: Fingerprint,
        reason: RevocationReason,
        revoked_at_unix: u64,
        sequence: u64,
        authority_signer: &PqcSigner,
    ) -> CertResult<Self> {
        let authority_public_key = authority_signer.public_key();
        let authority_fingerprint = Fingerprint::of_sig_public_key(&authority_public_key);
        let tbs = TbsRevocation {
            target_serial,
            target_key_fingerprint,
            reason,
            revoked_at_unix,
            sequence,
            authority_fingerprint,
        };
        let tbs_bytes = tbs.to_canonical_bytes()?;
        let signature = authority_signer.sign_ctx_deterministic(CTX_REVOKE_SIGN, &tbs_bytes)?;
        Ok(Self {
            tbs,
            authority_public_key,
            signature,
        })
    }

    /// Verifies the signature on this revocation record against `policy`.
    pub fn verify_signature(&self, policy: &PurePqcPolicy) -> CertResult<()> {
        let actual_fp = Fingerprint::of_sig_public_key(&self.authority_public_key);
        if actual_fp != self.tbs.authority_fingerprint {
            return Err(CertError::InvalidCertificate(String::from(
                "revocation authority_public_key does not match tbs.authority_fingerprint",
            )));
        }
        let tbs_bytes = self.tbs.to_canonical_bytes()?;
        verify_signature_ctx(
            &self.authority_public_key,
            CTX_REVOKE_SIGN,
            &tbs_bytes,
            &self.signature,
            policy,
        )
    }

    /// Serializes to canonical wire bytes (`PQC1REVK`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(2048);
        w.write_magic(&MAGIC_PQC_REVOKE);
        self.tbs.encode(&mut w)?;
        write_sig_public_key(&mut w, &self.authority_public_key)?;
        write_signature(&mut w, &self.signature)?;
        Ok(w.into_vec())
    }

    /// Deserializes from canonical wire bytes (`PQC1REVK`).
    pub fn from_canonical_bytes(bytes: &[u8]) -> CertResult<Self> {
        let mut r = CanonicalReader::new(bytes);
        r.expect_magic(&MAGIC_PQC_REVOKE)?;
        let tbs = TbsRevocation::decode(&mut r)?;
        let authority_public_key = read_sig_public_key(&mut r)?;
        let signature = read_signature(&mut r)?;
        r.finish()?;
        Ok(Self {
            tbs,
            authority_public_key,
            signature,
        })
    }

    /// Encodes as `-----BEGIN PQC REVOCATION RECORD-----` PEM armor.
    pub fn to_pem(&self) -> CertResult<String> {
        Ok(encode_pem(
            PEM_LABEL_PQC_REVOCATION,
            &self.to_canonical_bytes()?,
        ))
    }

    /// Decodes from `-----BEGIN PQC REVOCATION RECORD-----` PEM armor.
    pub fn from_pem(pem: &str) -> CertResult<Self> {
        let bytes = decode_pem(pem, PEM_LABEL_PQC_REVOCATION)?;
        Self::from_canonical_bytes(&bytes)
    }
}

/// Fail-closed Post-Quantum Revocation Registry.
///
/// Unless initialized and refreshed (`valid_until_unix >= now_unix`), `check_cert` and
/// `check_key` fail closed with `CertError::RevocationFailClosed` so stale nodes never
/// silently accept a revoked validator or Sentinel key.
#[derive(Debug, Clone, Default)]
pub struct RevocationRegistry {
    initialized: bool,
    valid_until_unix: u64,
    authorized_authorities: BTreeSet<Fingerprint>,
    revoked_serials: BTreeMap<SerialNumber, RevocationReason>,
    revoked_keys: BTreeMap<Fingerprint, RevocationReason>,
}

impl RevocationRegistry {
    /// Creates an uninitialized registry (fails closed until `initialize` is called).
    pub fn new_uninitialized() -> Self {
        Self::default()
    }

    /// Creates an initialized, fresh fail-closed registry trusting `authorities` up to `valid_until_unix`.
    pub fn new_initialized(
        authorities: impl IntoIterator<Item = Fingerprint>,
        valid_until_unix: u64,
    ) -> Self {
        Self {
            initialized: true,
            valid_until_unix,
            authorized_authorities: authorities.into_iter().collect(),
            revoked_serials: BTreeMap::new(),
            revoked_keys: BTreeMap::new(),
        }
    }

    /// Authorizes a CA certificate (requiring `is_ca` and `KeyUsage::CRL_SIGN`) to sign revocation records.
    pub fn authorize_ca(&mut self, ca_cert: &PqcCert) -> CertResult<()> {
        if !ca_cert.tbs.basic_constraints.is_ca {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "cannot authorize non-CA cert for CRL_SIGN",
            )));
        }
        if !ca_cert.tbs.key_usage.contains(KeyUsage::CRL_SIGN) {
            return Err(CertError::MissingKeyUsage("CRL_SIGN"));
        }
        self.authorized_authorities
            .insert(ca_cert.subject_key_fingerprint());
        Ok(())
    }

    /// Advances the freshness watermark after syncing revocation state from peers/gossip.
    pub fn refresh_watermark(&mut self, valid_until_unix: u64) {
        self.initialized = true;
        if valid_until_unix > self.valid_until_unix {
            self.valid_until_unix = valid_until_unix;
        }
    }

    /// Verifies and ingests a `SignedRevocationRecord` from an authorized revocation authority.
    pub fn ingest(
        &mut self,
        record: &SignedRevocationRecord,
        policy: &PurePqcPolicy,
    ) -> CertResult<()> {
        if !self
            .authorized_authorities
            .contains(&record.tbs.authority_fingerprint)
        {
            return Err(CertError::RevocationFailClosed(alloc::format!(
                "revocation signer {} is not an authorized CRL/revocation authority",
                record.tbs.authority_fingerprint
            )));
        }
        record.verify_signature(policy)?;
        if let Some(serial) = record.tbs.target_serial {
            self.revoked_serials.insert(serial, record.tbs.reason);
        }
        self.revoked_keys
            .insert(record.tbs.target_key_fingerprint, record.tbs.reason);
        Ok(())
    }

    /// Ensures the registry is initialized and fresh at `now_unix` (fail-closed check).
    pub fn ensure_fresh(&self, now_unix: u64) -> CertResult<()> {
        if !self.initialized {
            return Err(CertError::RevocationFailClosed(String::from(
                "revocation registry is uninitialized",
            )));
        }
        if now_unix > self.valid_until_unix {
            return Err(CertError::RevocationFailClosed(alloc::format!(
                "revocation registry stale (now={now_unix} > valid_until={})",
                self.valid_until_unix
            )));
        }
        Ok(())
    }

    /// Checks a `PqcCert` (serial, subject key, AND issuer key) against the fail-closed registry.
    pub fn check_cert(&self, cert: &PqcCert, now_unix: u64) -> CertResult<()> {
        self.ensure_fresh(now_unix)?;

        if let Some(reason) = self.revoked_serials.get(&cert.tbs.serial) {
            return Err(CertError::Revoked(alloc::format!(
                "certificate serial {} revoked ({reason:?})",
                cert.tbs.serial.to_hex()
            )));
        }
        let subj_fp = cert.subject_key_fingerprint();
        if let Some(reason) = self.revoked_keys.get(&subj_fp) {
            return Err(CertError::Revoked(alloc::format!(
                "subject key {subj_fp} revoked ({reason:?})"
            )));
        }
        if let Some(reason) = self.revoked_keys.get(&cert.tbs.issuer_key_fingerprint) {
            return Err(CertError::Revoked(alloc::format!(
                "issuing authority key {} revoked ({reason:?})",
                cert.tbs.issuer_key_fingerprint
            )));
        }
        Ok(())
    }

    /// Checks an arbitrary `SigPublicKey` fingerprint against the fail-closed registry.
    pub fn check_key(&self, key_fp: &Fingerprint, now_unix: u64) -> CertResult<()> {
        self.ensure_fresh(now_unix)?;
        if let Some(reason) = self.revoked_keys.get(key_fp) {
            return Err(CertError::Revoked(alloc::format!(
                "key {key_fp} revoked ({reason:?})"
            )));
        }
        Ok(())
    }
}
