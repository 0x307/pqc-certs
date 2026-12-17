//! Unified Post-Quantum Trust Verification Engine (`TrustVerifier`).
//!
//! Unifies all three quantum-resistant trust anchoring models into one deterministic verifier:
//! 1. **Pinned Sentinel / Peer Anchors** (`erand-nats` -> pinned Sentinel boundary with primary + rotation pins),
//! 2. **Dual-Signed & $k$-of-$n$ Threshold Validator Rosters** (`witan` blockchain gossip & validator meshes),
//! 3. **Hierarchical Post-Quantum CA Chains** (`Root CA -> Intermediates -> Leaf` with `max_path_len` & `NameConstraints`).
//!
//! Optionally enforces a fail-closed `RevocationRegistry` across every model.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use pqc_sig::types::SigPublicKey;

#[cfg(feature = "ml-kem")]
use pqc_kem::types::KemPublicKey;

use crate::cert::PqcCert;
use crate::claims::{EndpointSan, KeyUsage, SentinelScope, SubjectIdentity, WitanGossipScope};
use crate::crypto::{Fingerprint, PurePqcPolicy};
use crate::error::{CertError, CertResult};
use crate::revocation::RevocationRegistry;
use crate::roster::ValidatorRoster;

/// Maximum intermediate CA chain depth accepted to prevent pathological chain DoS.
pub const MAX_CA_CHAIN_DEPTH: usize = 8;

/// Provenance describing *how* a `VerifiedPeer` established post-quantum trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustProvenance {
    /// Matched a pinned Sentinel or peer key/certificate SHA3-256 anchor directly.
    PinnedAnchor {
        /// Matched key or certificate fingerprint.
        pin: Fingerprint,
    },
    /// Bound by a verified Dual-Signed (2-of-2) or $k$-of-$n$ `ValidatorRoster`.
    Roster {
        /// Roster network identifier.
        network_id: String,
        /// Roster epoch.
        epoch: u64,
        /// Quorum threshold ($k$) that verified the roster.
        threshold: u16,
    },
    /// Anchored to a trusted Root PQC CA through `chain_len` intermediates.
    CaChain {
        /// Root CA key fingerprint.
        root_key_fingerprint: Fingerprint,
        /// Number of intermediate CA certificates traversed (`0` = issued directly by Root CA).
        intermediate_count: usize,
    },
}

/// Strongly-typed result of successfully verifying a peer's post-quantum certificate & chain.
#[derive(Debug, Clone)]
pub struct VerifiedPeer {
    /// Verified subject identity.
    pub subject: SubjectIdentity,
    /// Verified leaf certificate fingerprint.
    pub cert_fingerprint: Fingerprint,
    /// Verified subject post-quantum signing key.
    pub sig_public_key: SigPublicKey,
    /// Verified optional pure Module-LWE encapsulation key (`ML-KEM`).
    #[cfg(feature = "ml-kem")]
    pub kem_public_key: Option<KemPublicKey>,
    /// Verified key usage bitmask.
    pub key_usage: KeyUsage,
    /// Verified Subject Alternative Names.
    pub subject_alt_names: Vec<EndpointSan>,
    /// Verified `erand-nats` Sentinel tunnel & NATS subject permissions (merged with roster if roster-anchored).
    pub sentinel_scope: Option<SentinelScope>,
    /// Verified `witan` blockchain gossip scope (merged with roster if roster-anchored).
    pub witan_gossip_scope: Option<WitanGossipScope>,
    /// Trust anchor provenance.
    pub provenance: TrustProvenance,
}

impl VerifiedPeer {
    /// Asserts that the peer holds all `required` `KeyUsage` bits.
    pub fn require_key_usage(&self, required: u16, label: &'static str) -> CertResult<()> {
        if !self.key_usage.contains(required) {
            return Err(CertError::MissingKeyUsage(label));
        }
        Ok(())
    }

    /// Asserts that the peer certificate binds `hostname` in `EndpointSan::Dns`.
    pub fn require_dns_name(&self, hostname: &str) -> CertResult<()> {
        let ok = self
            .subject_alt_names
            .iter()
            .any(|san| san.matches_dns(hostname));
        if !ok {
            return Err(CertError::ScopeViolation(alloc::format!(
                "peer '{}' is not authorized for DNS hostname '{hostname}'",
                self.subject.common_name
            )));
        }
        Ok(())
    }

    /// Asserts that this peer is a Sentinel authorized to terminate traffic for `validator_id`
    /// and publish to `nats_subject` on an isolated local NATS broker.
    pub fn require_sentinel_publish(
        &self,
        validator_id: &str,
        nats_subject: &str,
    ) -> CertResult<&SentinelScope> {
        self.require_key_usage(KeyUsage::SENTINEL_TERMINATE, "SENTINEL_TERMINATE")?;
        let scope = self.sentinel_scope.as_ref().ok_or_else(|| {
            CertError::ScopeViolation(String::from("peer lacks SentinelScope capability"))
        })?;
        if !scope.allows_validator(validator_id) {
            return Err(CertError::ScopeViolation(alloc::format!(
                "Sentinel '{}' does not allow validator '{validator_id}'",
                scope.sentinel_id
            )));
        }
        if !scope.can_publish(nats_subject) {
            return Err(CertError::ScopeViolation(alloc::format!(
                "Sentinel '{}' denies NATS publish on '{nats_subject}'",
                scope.sentinel_id
            )));
        }
        Ok(scope)
    }

    /// Asserts that this peer is authorized on `network_id` and `topic` in a `witan` gossip mesh.
    pub fn require_witan_topic(
        &self,
        network_id: &str,
        topic: &str,
    ) -> CertResult<&WitanGossipScope> {
        self.require_key_usage(KeyUsage::GOSSIP_AUTH, "GOSSIP_AUTH")?;
        let scope = self.witan_gossip_scope.as_ref().ok_or_else(|| {
            CertError::ScopeViolation(String::from("peer lacks WitanGossipScope capability"))
        })?;
        if !scope.allows_topic(network_id, topic) {
            return Err(CertError::ScopeViolation(alloc::format!(
                "peer denied witan gossip on network='{network_id}' topic='{topic}'"
            )));
        }
        Ok(scope)
    }
}

/// Unified post-quantum trust store and verification engine.
#[derive(Debug, Clone)]
pub struct TrustVerifier {
    /// Cryptographic policy (100% pure PQC + minimum NIST security level).
    pub policy: PurePqcPolicy,
    /// Trusted Root PQC CA certificates keyed by subject key `Fingerprint`.
    root_cas: BTreeMap<Fingerprint, PqcCert>,
    /// Pinned peer / Sentinel subject key `Fingerprint`s (supports primary + rotation pins).
    pinned_keys: BTreeSet<Fingerprint>,
    /// Pinned exact `PqcCert` SHA3-256 `Fingerprint`s.
    pinned_certs: BTreeSet<Fingerprint>,
    /// Verified active `ValidatorRoster` (Dual-Signed or $k$-of-$n$ quorum).
    active_roster: Option<ValidatorRoster>,
    /// Optional fail-closed revocation registry (when `Some`, revocation checks are mandatory and fail-closed).
    revocation: Option<RevocationRegistry>,
    /// Recognized critical custom extension IDs.
    recognized_critical_extensions: Vec<String>,
}

impl TrustVerifier {
    /// Creates a new `TrustVerifier` enforcing `policy` (e.g., `PurePqcPolicy::level3_default()`).
    pub fn new(policy: PurePqcPolicy) -> Self {
        Self {
            policy,
            root_cas: BTreeMap::new(),
            pinned_keys: BTreeSet::new(),
            pinned_certs: BTreeSet::new(),
            active_roster: None,
            revocation: None,
            recognized_critical_extensions: Vec::new(),
        }
    }

    /// Attaches a mandatory fail-closed `RevocationRegistry`.
    pub fn with_fail_closed_revocation(mut self, registry: RevocationRegistry) -> Self {
        self.revocation = Some(registry);
        self
    }

    /// Registers a recognized critical custom extension ID.
    pub fn allow_critical_extension(mut self, ext_id: impl Into<String>) -> Self {
        self.recognized_critical_extensions.push(ext_id.into());
        self
    }

    /// Adds a self-signed Root PQC CA anchor after verifying its signature, CA flag, and `CERT_SIGN` usage.
    pub fn add_root_ca(&mut self, root_cert: PqcCert) -> CertResult<Fingerprint> {
        if !root_cert.is_self_issued() {
            return Err(CertError::ChainVerification(String::from(
                "root CA must be self-issued",
            )));
        }
        if !root_cert.tbs.basic_constraints.is_ca {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "root CA must have BasicConstraints.is_ca = true",
            )));
        }
        if !root_cert.tbs.key_usage.contains(KeyUsage::CERT_SIGN) {
            return Err(CertError::MissingKeyUsage("CERT_SIGN on root CA"));
        }
        root_cert.verify_signature_only(&self.policy)?;
        let fp = root_cert.subject_key_fingerprint();
        self.root_cas.insert(fp, root_cert);
        Ok(fp)
    }

    /// Pins a peer or Sentinel `SigPublicKey` fingerprint (survives routine cert renewal using the same key,
    /// or add both primary + backup rotation pins).
    pub fn add_pinned_key(&mut self, key_fp: Fingerprint) {
        self.pinned_keys.insert(key_fp);
    }

    /// Pins an exact `PqcCert` SHA3-256 fingerprint.
    pub fn add_pinned_cert(&mut self, cert_fp: Fingerprint) {
        self.pinned_certs.insert(cert_fp);
    }

    /// Verifies and installs a Dual-Signed or $k$-of-$n$ `ValidatorRoster` as a trust source.
    pub fn set_verified_roster(
        &mut self,
        roster: ValidatorRoster,
        now_unix: u64,
        expected_epoch: Option<u64>,
        authority_pins: Option<&[Fingerprint]>,
    ) -> CertResult<()> {
        roster.verify_quorum(now_unix, expected_epoch, authority_pins, &self.policy)?;
        if let Some(ref rev) = self.revocation {
            for auth in &roster.tbs.authorities {
                let fp = Fingerprint::of_sig_public_key(auth);
                rev.check_key(&fp, now_unix)?;
            }
        }
        self.active_roster = Some(roster);
        Ok(())
    }

    /// Verifies a leaf `PqcCert` (and optional `intermediates` ordered `[IssuingCA, ..., SubRootCA]`)
    /// at `now_unix` against configured pins, verified roster, or hierarchical PQC CA roots.
    pub fn verify_peer(
        &self,
        leaf: &PqcCert,
        intermediates: &[PqcCert],
        now_unix: u64,
        expected_epoch: Option<u64>,
    ) -> CertResult<VerifiedPeer> {
        // 1. Fail-closed revocation check on leaf first (if configured).
        if let Some(ref rev) = self.revocation {
            rev.check_cert(leaf, now_unix)?;
        }

        // 2. Structural, critical-extension, policy, validity, and cryptographic signature check on leaf.
        let rec_refs: Vec<&str> = self
            .recognized_critical_extensions
            .iter()
            .map(String::as_str)
            .collect();
        leaf.check_critical_extensions(&rec_refs)?;
        leaf.tbs.validity.check(now_unix, expected_epoch)?;
        leaf.verify_signature_only(&self.policy)?;

        if leaf.tbs.basic_constraints.is_ca {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "CA certificate cannot authenticate as an end-entity transport peer",
            )));
        }

        let cert_fp = leaf.cert_fingerprint()?;
        let key_fp = leaf.subject_key_fingerprint();

        // 3. Path A: Pinned Sentinel / Peer Anchor (exact cert pin or subject key pin).
        if self.pinned_certs.contains(&cert_fp) {
            return Ok(self.build_verified_peer(
                leaf,
                cert_fp,
                None,
                None,
                TrustProvenance::PinnedAnchor { pin: cert_fp },
            ));
        }
        if self.pinned_keys.contains(&key_fp) && leaf.is_self_issued() {
            return Ok(self.build_verified_peer(
                leaf,
                cert_fp,
                None,
                None,
                TrustProvenance::PinnedAnchor { pin: key_fp },
            ));
        }

        // 4. Path B: Verified Dual-Signed or k-of-n ValidatorRoster binding.
        if let Some(ref roster) = self.active_roster {
            roster.tbs.validity.check(now_unix, expected_epoch)?;
            if let Ok(member) = roster.verify_member_cert(leaf, now_unix, &self.policy) {
                return Ok(self.build_verified_peer(
                    leaf,
                    cert_fp,
                    member.sentinel_scope.clone(),
                    member.witan_gossip_scope.clone(),
                    TrustProvenance::Roster {
                        network_id: roster.tbs.network_id.clone(),
                        epoch: roster.tbs.epoch,
                        threshold: roster.tbs.threshold,
                    },
                ));
            }
        }

        // 5. Path C: Hierarchical PQC CA Chain (`Leaf -> Intermediates -> Root CA`).
        if !self.root_cas.is_empty() {
            let provenance = self.verify_ca_chain(leaf, intermediates, now_unix, &rec_refs)?;
            // If leaf key was ALSO pinned (pinning a CA-issued leaf!), that's doubly valid.
            return Ok(self.build_verified_peer(leaf, cert_fp, None, None, provenance));
        }

        Err(CertError::UntrustedPeer(alloc::format!(
            "subject '{}' (key={key_fp}) did not match any Sentinel pin, ValidatorRoster, or PQC Root CA",
            leaf.tbs.subject.common_name
        )))
    }

    fn verify_ca_chain(
        &self,
        leaf: &PqcCert,
        intermediates: &[PqcCert],
        now_unix: u64,
        recognized_exts: &[&str],
    ) -> CertResult<TrustProvenance> {
        if intermediates.len() > MAX_CA_CHAIN_DEPTH {
            return Err(CertError::ChainVerification(alloc::format!(
                "intermediate chain length {} exceeds maximum {MAX_CA_CHAIN_DEPTH}",
                intermediates.len()
            )));
        }

        // Walk upward from leaf (`depth = 0` intermediates below the immediate issuer)
        let mut current = leaf;
        for (idx, ca) in intermediates.iter().enumerate() {
            if let Some(ref rev) = self.revocation {
                rev.check_cert(ca, now_unix)?;
            }
            ca.check_critical_extensions(recognized_exts)?;
            ca.tbs.validity.check(now_unix, None)?;
            ca.verify_signature_only(&self.policy)?;

            if !ca.tbs.basic_constraints.is_ca {
                return Err(CertError::BasicConstraintsViolation(alloc::format!(
                    "intermediate certificate '{}' is not a CA",
                    ca.tbs.subject.common_name
                )));
            }
            if !ca.tbs.key_usage.contains(KeyUsage::CERT_SIGN) {
                return Err(CertError::MissingKeyUsage("CERT_SIGN on intermediate CA"));
            }

            // Verify cryptographic chaining (`current` was signed by `ca`)
            Self::verify_parent_signed_child(current, ca)?;

            // Enforce `max_path_len`: `idx` is the number of non-leaf intermediate CAs below `ca`!
            if let Some(max_depth) = ca.tbs.basic_constraints.max_path_len {
                if idx > usize::from(max_depth) {
                    return Err(CertError::BasicConstraintsViolation(alloc::format!(
                        "intermediate CA '{}' max_path_len={max_depth} exceeded by depth {idx}",
                        ca.tbs.subject.common_name
                    )));
                }
            }

            // Enforce NameConstraints of `ca` on the end-entity `leaf`!
            ca.tbs.name_constraints.validate_subordinate(
                &leaf.tbs.subject_alt_names,
                leaf.tbs.witan_gossip_scope.as_ref(),
            )?;

            current = ca;
        }

        // Now `current` must be directly issued by a trusted Root CA in `self.root_cas`
        let root_fp = current.tbs.issuer_key_fingerprint;
        let root = self.root_cas.get(&root_fp).ok_or_else(|| {
            CertError::UntrustedPeer(alloc::format!(
                "unknown Root CA issuer fingerprint {root_fp}"
            ))
        })?;

        if let Some(ref rev) = self.revocation {
            rev.check_cert(root, now_unix)?;
        }
        root.tbs.validity.check(now_unix, None)?;
        Self::verify_parent_signed_child(current, root)?;

        if let Some(max_depth) = root.tbs.basic_constraints.max_path_len {
            if intermediates.len() > usize::from(max_depth) {
                return Err(CertError::BasicConstraintsViolation(alloc::format!(
                    "root CA '{}' max_path_len={max_depth} exceeded by {} intermediate(s)",
                    root.tbs.subject.common_name,
                    intermediates.len()
                )));
            }
        }

        root.tbs.name_constraints.validate_subordinate(
            &leaf.tbs.subject_alt_names,
            leaf.tbs.witan_gossip_scope.as_ref(),
        )?;

        Ok(TrustProvenance::CaChain {
            root_key_fingerprint: root_fp,
            intermediate_count: intermediates.len(),
        })
    }

    fn verify_parent_signed_child(child: &PqcCert, parent: &PqcCert) -> CertResult<()> {
        if child.tbs.issuer_key_fingerprint != parent.subject_key_fingerprint() {
            return Err(CertError::ChainVerification(alloc::format!(
                "issuer key fingerprint mismatch between child '{}' and parent '{}'",
                child.tbs.subject.common_name,
                parent.tbs.subject.common_name
            )));
        }
        if child.tbs.issuer != parent.tbs.subject {
            return Err(CertError::ChainVerification(alloc::format!(
                "issuer identity mismatch between child '{}' and parent '{}'",
                child.tbs.subject.common_name,
                parent.tbs.subject.common_name
            )));
        }
        if child.issuer_public_key != parent.tbs.subject_sig_key {
            return Err(CertError::ChainVerification(String::from(
                "child.issuer_public_key does not match parent.tbs.subject_sig_key",
            )));
        }
        Ok(())
    }

    fn build_verified_peer(
        &self,
        leaf: &PqcCert,
        cert_fingerprint: Fingerprint,
        roster_sentinel_override: Option<SentinelScope>,
        roster_witan_override: Option<WitanGossipScope>,
        provenance: TrustProvenance,
    ) -> VerifiedPeer {
        VerifiedPeer {
            subject: leaf.tbs.subject.clone(),
            cert_fingerprint,
            sig_public_key: leaf.tbs.subject_sig_key.clone(),
            #[cfg(feature = "ml-kem")]
            kem_public_key: leaf.tbs.subject_kem_key.clone(),
            key_usage: leaf.tbs.key_usage,
            subject_alt_names: leaf.tbs.subject_alt_names.clone(),
            // Roster-assigned scope takes precedence over self-asserted leaf scope when present
            sentinel_scope: roster_sentinel_override.or_else(|| leaf.tbs.sentinel_scope.clone()),
            witan_gossip_scope: roster_witan_override
                .or_else(|| leaf.tbs.witan_gossip_scope.clone()),
            provenance,
        }
    }
}
