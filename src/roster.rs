//! Dual-Signed & $k$-of-$n$ Threshold Validator Roster Trust (`ValidatorRoster`).
//!
//! Replaces centralized CA bottlenecks in blockchain gossip meshes (`witan`) and
//! `erand-nats` Sentinel tunnels with deterministic, multi-party post-quantum trust
//! rosters. Supports both:
//! - **Dual-Signed Rosters (2-of-2)**: e.g., Sentinel authority + Validator governance co-signing,
//!   or dual-validator mutual link binding.
//! - **Threshold Quorum Rosters ($k$-of-$n$)**: e.g., $2f+1$ BFT validator committee attestations.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use pqc_sig::types::{SigPublicKey, Signature};
use serde::{Deserialize, Serialize};

#[cfg(feature = "ml-kem")]
use pqc_kem::types::KemPublicKey;

use crate::cert::{PqcCert, ValidityWindow};
use crate::claims::{EndpointSan, SentinelScope, WitanGossipScope, MAX_CLAIM_STR_LEN};
use crate::codec::{
    decode_pem, encode_pem, CanonicalReader, CanonicalWriter, MAGIC_PQC_ROSTER, MAGIC_TBS_ROSTER,
    MAX_COLLECTION_ITEMS,
};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::crypto::PqcSigner;
#[cfg(feature = "ml-kem")]
use crate::crypto::{read_kem_public_key, write_kem_public_key};
use crate::crypto::{
    read_sig_public_key, read_signature, verify_signature_ctx, write_sig_public_key,
    write_signature, Fingerprint, PurePqcPolicy, CTX_ROSTER_SIGN,
};
use crate::error::{CertError, CertResult};

/// PEM armor label for signed post-quantum validator rosters.
pub const PEM_LABEL_PQC_ROSTER: &str = "PQC VALIDATOR ROSTER";

/// Roster wire version (`1`).
pub const ROSTER_VERSION_V1: u8 = 1;

/// An authenticated node/validator/Sentinel entry bound inside a `ValidatorRoster`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RosterMember {
    /// Canonical unique node / validator identifier (e.g., `"val-01"` or `"sentinel-east-1"`).
    pub node_id: String,
    /// Member's primary post-quantum verifying key.
    pub sig_public_key: SigPublicKey,
    /// Optional pure Module-LWE encapsulation key (`ML-KEM`) for KEMTLS static LWE binding.
    #[cfg(feature = "ml-kem")]
    pub kem_public_key: Option<KemPublicKey>,
    /// Permitted network endpoints / SANs for this member.
    pub endpoints: Vec<EndpointSan>,
    /// Optional `erand-nats` Sentinel tunnel & NATS subject permissions.
    pub sentinel_scope: Option<SentinelScope>,
    /// Optional `witan` blockchain gossip permissions.
    pub witan_gossip_scope: Option<WitanGossipScope>,
}

impl RosterMember {
    /// Creates a new `RosterMember`.
    pub fn new(node_id: impl Into<String>, sig_public_key: SigPublicKey) -> Self {
        Self {
            node_id: node_id.into(),
            sig_public_key,
            #[cfg(feature = "ml-kem")]
            kem_public_key: None,
            endpoints: Vec::new(),
            sentinel_scope: None,
            witan_gossip_scope: None,
        }
    }

    /// Attaches a static pure-LWE `KemPublicKey`.
    #[cfg(feature = "ml-kem")]
    pub fn with_kem_public_key(mut self, kem_pk: KemPublicKey) -> Self {
        self.kem_public_key = Some(kem_pk);
        self
    }

    /// Appends an endpoint SAN.
    pub fn add_endpoint(mut self, ep: EndpointSan) -> Self {
        self.endpoints.push(ep);
        self
    }

    /// Attaches an `erand-nats` `SentinelScope`.
    pub fn with_sentinel_scope(mut self, scope: SentinelScope) -> Self {
        self.sentinel_scope = Some(scope);
        self
    }

    /// Attaches a `witan` `WitanGossipScope`.
    pub fn with_witan_gossip_scope(mut self, scope: WitanGossipScope) -> Self {
        self.witan_gossip_scope = Some(scope);
        self
    }

    /// Computes the SHA3-256 fingerprint of this member's `sig_public_key`.
    pub fn sig_key_fingerprint(&self) -> Fingerprint {
        Fingerprint::of_sig_public_key(&self.sig_public_key)
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        if self.node_id.is_empty() {
            return Err(CertError::RosterQuorumFailed(String::from(
                "RosterMember.node_id cannot be empty",
            )));
        }
        w.write_str(&self.node_id)?;
        write_sig_public_key(w, &self.sig_public_key)?;
        #[cfg(feature = "ml-kem")]
        w.write_opt(self.kem_public_key.as_ref(), write_kem_public_key)?;
        #[cfg(not(feature = "ml-kem"))]
        w.write_u8(0x00);
        w.write_vec(&self.endpoints, |w, ep| ep.encode(w))?;
        w.write_opt(self.sentinel_scope.as_ref(), |w, s| s.encode(w))?;
        w.write_opt(self.witan_gossip_scope.as_ref(), |w, g| g.encode(w))
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        let node_id = r.read_str(MAX_CLAIM_STR_LEN)?;
        if node_id.is_empty() {
            return Err(CertError::Codec(String::from(
                "decoded RosterMember with empty node_id",
            )));
        }
        let sig_public_key = read_sig_public_key(r)?;
        #[cfg(feature = "ml-kem")]
        let kem_public_key = r.read_opt(read_kem_public_key)?;
        #[cfg(not(feature = "ml-kem"))]
        {
            if r.read_bool()? {
                let _ = r.read_str(64)?;
                let _ = r.read_bytes(crate::codec::MAX_FIELD_BYTES)?;
            }
        }
        let endpoints = r.read_vec(MAX_COLLECTION_ITEMS, EndpointSan::decode)?;
        let sentinel_scope = r.read_opt(SentinelScope::decode)?;
        let witan_gossip_scope = r.read_opt(WitanGossipScope::decode)?;
        Ok(Self {
            node_id,
            sig_public_key,
            #[cfg(feature = "ml-kem")]
            kem_public_key,
            endpoints,
            sentinel_scope,
            witan_gossip_scope,
        })
    }
}

/// Canonical To-Be-Signed body of a `ValidatorRoster`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TbsRoster {
    /// Format version (`ROSTER_VERSION_V1`).
    pub version: u8,
    /// Network / mesh / cluster identifier (e.g., `"0x307-mainnet"`).
    pub network_id: String,
    /// Monotonic roster epoch.
    pub epoch: u64,
    /// Validity time window (with matching epoch).
    pub validity: ValidityWindow,
    /// Required number of distinct authority signatures ($1 \le k \le n$).
    pub threshold: u16,
    /// Authorized roster-signing authority public keys (deduplicated & canonically sorted by fingerprint).
    pub authorities: Vec<SigPublicKey>,
    /// Active members bound by this roster (canonically sorted by `node_id`).
    pub members: Vec<RosterMember>,
}

impl TbsRoster {
    /// Constructs a canonicalized `TbsRoster` (sorting authorities by fingerprint and members by `node_id`,
    /// rejecting duplicate `node_id`s or invalid thresholds).
    pub fn new(
        network_id: impl Into<String>,
        epoch: u64,
        validity: ValidityWindow,
        threshold: u16,
        mut authorities: Vec<SigPublicKey>,
        mut members: Vec<RosterMember>,
    ) -> CertResult<Self> {
        let network_id = network_id.into();
        if network_id.is_empty() {
            return Err(CertError::RosterQuorumFailed(String::from(
                "roster network_id cannot be empty",
            )));
        }
        authorities.sort_by_key(Fingerprint::of_sig_public_key);
        authorities.dedup_by(|a, b| {
            Fingerprint::of_sig_public_key(a) == Fingerprint::of_sig_public_key(b)
        });

        if authorities.is_empty() || threshold == 0 || usize::from(threshold) > authorities.len() {
            return Err(CertError::RosterQuorumFailed(alloc::format!(
                "invalid roster threshold {threshold} for {} unique authorities",
                authorities.len()
            )));
        }

        members.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        for pair in members.windows(2) {
            if pair[0].node_id == pair[1].node_id {
                return Err(CertError::RosterQuorumFailed(alloc::format!(
                    "duplicate member node_id '{}' in roster",
                    pair[0].node_id
                )));
            }
        }

        Ok(Self {
            version: ROSTER_VERSION_V1,
            network_id,
            epoch,
            validity: validity.with_epoch(epoch),
            threshold,
            authorities,
            members,
        })
    }

    /// Serializes to canonical bytes (`PQC1TBSR`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(4096);
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }

    /// Encodes into an existing `CanonicalWriter`.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_magic(&MAGIC_TBS_ROSTER);
        w.write_u8(self.version);
        w.write_str(&self.network_id)?;
        w.write_u64(self.epoch);
        self.validity.encode(w)?;
        w.write_u16(self.threshold);
        w.write_vec(&self.authorities, write_sig_public_key)?;
        w.write_vec(&self.members, |w, m| m.encode(w))
    }

    /// Decodes from a `CanonicalReader`.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        r.expect_magic(&MAGIC_TBS_ROSTER)?;
        let version = r.read_u8()?;
        if version != ROSTER_VERSION_V1 {
            return Err(CertError::Codec(alloc::format!(
                "unsupported TbsRoster version: {version}"
            )));
        }
        let network_id = r.read_str(MAX_CLAIM_STR_LEN)?;
        let epoch = r.read_u64()?;
        let validity = ValidityWindow::decode(r)?;
        let threshold = r.read_u16()?;
        let authorities = r.read_vec(MAX_COLLECTION_ITEMS, read_sig_public_key)?;
        let members = r.read_vec(MAX_COLLECTION_ITEMS, RosterMember::decode)?;

        // Verify strict canonical ordering & threshold invariants on wire input
        if authorities.is_empty() || threshold == 0 || usize::from(threshold) > authorities.len() {
            return Err(CertError::Codec(String::from(
                "decoded TbsRoster has invalid threshold",
            )));
        }
        for pair in authorities.windows(2) {
            if Fingerprint::of_sig_public_key(&pair[0]) >= Fingerprint::of_sig_public_key(&pair[1])
            {
                return Err(CertError::Codec(String::from(
                    "decoded TbsRoster authorities are not strictly sorted/deduplicated",
                )));
            }
        }
        for pair in members.windows(2) {
            if pair[0].node_id >= pair[1].node_id {
                return Err(CertError::Codec(String::from(
                    "decoded TbsRoster members are not strictly sorted/deduplicated",
                )));
            }
        }

        Ok(Self {
            version,
            network_id,
            epoch,
            validity,
            threshold,
            authorities,
            members,
        })
    }
}

/// Individual authority signature over `TbsRoster`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RosterAttestation {
    /// SHA3-256 fingerprint of the signing authority's public key.
    pub signer_fingerprint: Fingerprint,
    /// Signing authority's `SigPublicKey`.
    pub signer_public_key: SigPublicKey,
    /// Domain-separated `pqc-sig` signature under `CTX_ROSTER_SIGN`.
    pub signature: Signature,
}

impl RosterAttestation {
    fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_fixed(&self.signer_fingerprint.0);
        write_sig_public_key(w, &self.signer_public_key)?;
        write_signature(w, &self.signature)
    }

    fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        Ok(Self {
            signer_fingerprint: Fingerprint(r.read_fixed::<32>()?),
            signer_public_key: read_sig_public_key(r)?,
            signature: read_signature(r)?,
        })
    }
}

/// Multi-signed or Dual-Signed Post-Quantum Validator Roster (`PQC1ROST`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatorRoster {
    /// Canonical roster payload.
    pub tbs: TbsRoster,
    /// Collected authority attestations.
    pub attestations: Vec<RosterAttestation>,
}

impl ValidatorRoster {
    /// Creates an unsigned `ValidatorRoster` ready to collect quorum signatures.
    pub fn new_unsigned(tbs: TbsRoster) -> Self {
        Self {
            tbs,
            attestations: Vec::new(),
        }
    }

    /// Convenience constructor for a **Dual-Signed Roster (2-of-2)** — e.g., co-signed by
    /// two validator authorities or a Sentinel operator + Validator governance key!
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn new_dual_signed(
        network_id: impl Into<String>,
        epoch: u64,
        validity: ValidityWindow,
        signer_a: &PqcSigner,
        signer_b: &PqcSigner,
        members: Vec<RosterMember>,
    ) -> CertResult<Self> {
        if signer_a.fingerprint() == signer_b.fingerprint() {
            return Err(CertError::RosterQuorumFailed(String::from(
                "dual-signed roster requires two distinct authority keys",
            )));
        }
        let tbs = TbsRoster::new(
            network_id,
            epoch,
            validity,
            2,
            alloc::vec![signer_a.public_key(), signer_b.public_key()],
            members,
        )?;
        let mut roster = Self::new_unsigned(tbs);
        roster.add_signature(signer_a)?;
        roster.add_signature(signer_b)?;
        Ok(roster)
    }

    /// Adds a deterministic domain-separated signature from `authority_signer`.
    /// Rejects signers that are not in `tbs.authorities` or duplicate signatures from the same key.
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn add_signature(&mut self, authority_signer: &PqcSigner) -> CertResult<()> {
        let pk = authority_signer.public_key();
        let fp = Fingerprint::of_sig_public_key(&pk);

        if !self
            .tbs
            .authorities
            .iter()
            .any(|auth| Fingerprint::of_sig_public_key(auth) == fp)
        {
            return Err(CertError::RosterQuorumFailed(alloc::format!(
                "signer {fp} is not an authorized authority in TbsRoster"
            )));
        }
        if self.attestations.iter().any(|a| a.signer_fingerprint == fp) {
            return Err(CertError::RosterQuorumFailed(alloc::format!(
                "duplicate signature from authority {fp}"
            )));
        }

        let tbs_bytes = self.tbs.to_canonical_bytes()?;
        let signature = authority_signer.sign_ctx_deterministic(CTX_ROSTER_SIGN, &tbs_bytes)?;
        self.attestations.push(RosterAttestation {
            signer_fingerprint: fp,
            signer_public_key: pk,
            signature,
        });
        self.attestations.sort_by_key(|att| att.signer_fingerprint);
        Ok(())
    }

    /// Computes the SHA3-256 fingerprint of this entire signed roster.
    pub fn roster_fingerprint(&self) -> CertResult<Fingerprint> {
        let bytes = self.to_canonical_bytes()?;
        Ok(Fingerprint::of_domain_bytes(
            b"0x307:pqc-certs:roster-fp:v1",
            &bytes,
        ))
    }

    /// Verifies that:
    /// 1. The supplied authority pins (if any) match `tbs.authorities` exactly, neither more nor fewer,
    /// 2. `now_unix` and optional `expected_epoch` satisfy `tbs.validity`,
    /// 3. All member keys satisfy `policy`, and
    /// 4. At least `tbs.threshold` **distinct** authorized authority keys validly signed `tbs` under `CTX_ROSTER_SIGN`.
    pub fn verify_quorum(
        &self,
        now_unix: u64,
        expected_epoch: Option<u64>,
        trusted_authority_pins: Option<&[Fingerprint]>,
        policy: &PurePqcPolicy,
    ) -> CertResult<()> {
        self.tbs.validity.check(now_unix, expected_epoch)?;

        if self.tbs.threshold == 0 || usize::from(self.tbs.threshold) > self.tbs.authorities.len() {
            return Err(CertError::RosterQuorumFailed(String::from(
                "invalid threshold in roster",
            )));
        }

        for member in &self.tbs.members {
            policy.check_sig_public_key(&member.sig_public_key)?;
            #[cfg(feature = "ml-kem")]
            if let Some(ref kem_pk) = member.kem_public_key {
                policy.check_kem_public_key(kem_pk)?;
            }
        }

        let authorized_fps: BTreeSet<Fingerprint> = self
            .tbs
            .authorities
            .iter()
            .map(Fingerprint::of_sig_public_key)
            .collect();

        if let Some(pins) = trusted_authority_pins {
            let pin_set: BTreeSet<Fingerprint> = pins.iter().copied().collect();
            for fp in &authorized_fps {
                if !pin_set.contains(fp) {
                    return Err(CertError::RosterQuorumFailed(alloc::format!(
                        "roster contains unpinned authority key {fp}"
                    )));
                }
            }
            // The pins are the authorities the caller trusts. A roster that names fewer of them
            // could be signed by a subset, so it must name every one.
            for fp in &pin_set {
                if !authorized_fps.contains(fp) {
                    return Err(CertError::RosterQuorumFailed(alloc::format!(
                        "roster omits pinned authority key {fp}"
                    )));
                }
            }
        }

        let tbs_bytes = self.tbs.to_canonical_bytes()?;
        let mut verified_signers = BTreeSet::new();

        for att in &self.attestations {
            let actual_fp = Fingerprint::of_sig_public_key(&att.signer_public_key);
            if actual_fp != att.signer_fingerprint {
                return Err(CertError::RosterQuorumFailed(String::from(
                    "attestation signer_fingerprint mismatch",
                )));
            }
            if !authorized_fps.contains(&actual_fp) {
                return Err(CertError::RosterQuorumFailed(alloc::format!(
                    "attestation from unauthorized key {actual_fp}"
                )));
            }
            if !verified_signers.insert(actual_fp) {
                return Err(CertError::RosterQuorumFailed(alloc::format!(
                    "duplicate attestation from authority {actual_fp}"
                )));
            }
            verify_signature_ctx(
                &att.signer_public_key,
                CTX_ROSTER_SIGN,
                &tbs_bytes,
                &att.signature,
                policy,
            )?;
        }

        if verified_signers.len() < usize::from(self.tbs.threshold) {
            return Err(CertError::RosterQuorumFailed(alloc::format!(
                "quorum unmet: verified {} of {} required signatures",
                verified_signers.len(),
                self.tbs.threshold
            )));
        }

        Ok(())
    }

    /// Strict convenience check requiring a **Dual-Signed (2-of-2)** roster pinned to exact pair `(pin_a, pin_b)`.
    pub fn verify_dual_signed(
        &self,
        now_unix: u64,
        expected_epoch: Option<u64>,
        pin_a: Fingerprint,
        pin_b: Fingerprint,
        policy: &PurePqcPolicy,
    ) -> CertResult<()> {
        if pin_a == pin_b {
            return Err(CertError::RosterQuorumFailed(String::from(
                "dual-signed verification requires two distinct authority pins",
            )));
        }
        if self.tbs.threshold != 2 || self.tbs.authorities.len() != 2 {
            return Err(CertError::RosterQuorumFailed(String::from(
                "roster is not a strict 2-of-2 dual-signed roster",
            )));
        }
        self.verify_quorum(now_unix, expected_epoch, Some(&[pin_a, pin_b]), policy)
    }

    /// Looks up a member by `node_id`.
    pub fn find_by_node_id(&self, node_id: &str) -> Option<&RosterMember> {
        self.tbs
            .members
            .binary_search_by(|m| m.node_id.as_str().cmp(node_id))
            .ok()
            .map(|idx| &self.tbs.members[idx])
    }

    /// Looks up a member by `SigPublicKey` SHA3-256 fingerprint.
    pub fn find_by_sig_key(&self, fp: &Fingerprint) -> Option<&RosterMember> {
        self.tbs
            .members
            .iter()
            .find(|m| &m.sig_key_fingerprint() == fp)
    }

    /// Verifies that a peer's `PqcCert` is signed by the member's own key AND matches an active `RosterMember`.
    pub fn verify_member_cert<'a>(
        &'a self,
        cert: &PqcCert,
        now_unix: u64,
        policy: &PurePqcPolicy,
    ) -> CertResult<&'a RosterMember> {
        cert.tbs.validity.check(now_unix, Some(self.tbs.epoch))?;
        cert.verify_signature_only(policy)?;
        // The roster lists member keys, not issuers. Only the member's own signature proves
        // it holds the key; a certificate signed by anyone else for that key proves nothing.
        if !cert.is_self_issued() {
            return Err(CertError::UntrustedPeer(String::from(
                "roster members must present a certificate signed by their own key",
            )));
        }

        let fp = cert.subject_key_fingerprint();
        let member = self.find_by_sig_key(&fp).ok_or_else(|| {
            CertError::UntrustedPeer(alloc::format!(
                "subject key {fp} not present in verified ValidatorRoster"
            ))
        })?;

        if let Some(ref cert_node_id) = cert.tbs.subject.node_id {
            if cert_node_id != &member.node_id {
                return Err(CertError::ScopeViolation(alloc::format!(
                    "cert node_id '{}' does not match roster node_id '{}'",
                    cert_node_id,
                    member.node_id
                )));
            }
        }

        #[cfg(feature = "ml-kem")]
        if let (Some(ref roster_kem), Some(ref cert_kem)) =
            (&member.kem_public_key, &cert.tbs.subject_kem_key)
        {
            if roster_kem != cert_kem {
                return Err(CertError::UntrustedPeer(String::from(
                    "cert subject_kem_key does not match roster kem_public_key",
                )));
            }
        }

        Ok(member)
    }

    /// Serializes to canonical wire bytes (`PQC1ROST`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(4096);
        w.write_magic(&MAGIC_PQC_ROSTER);
        self.tbs.encode(&mut w)?;
        w.write_vec(&self.attestations, |w, att| att.encode(w))?;
        Ok(w.into_vec())
    }

    /// Deserializes from canonical wire bytes (`PQC1ROST`).
    pub fn from_canonical_bytes(bytes: &[u8]) -> CertResult<Self> {
        let mut r = CanonicalReader::new(bytes);
        r.expect_magic(&MAGIC_PQC_ROSTER)?;
        let tbs = TbsRoster::decode(&mut r)?;
        let attestations = r.read_vec(MAX_COLLECTION_ITEMS, RosterAttestation::decode)?;
        r.finish()?;
        Ok(Self { tbs, attestations })
    }

    /// Encodes as `-----BEGIN PQC VALIDATOR ROSTER-----` PEM armor.
    pub fn to_pem(&self) -> CertResult<String> {
        Ok(encode_pem(
            PEM_LABEL_PQC_ROSTER,
            &self.to_canonical_bytes()?,
        ))
    }

    /// Decodes from `-----BEGIN PQC VALIDATOR ROSTER-----` PEM armor.
    pub fn from_pem(pem: &str) -> CertResult<Self> {
        let bytes = decode_pem(pem, PEM_LABEL_PQC_ROSTER)?;
        Self::from_canonical_bytes(&bytes)
    }
}
