//! Witnessed Append-Only Post-Quantum Key Transparency Log (`SHA3-512` Merkle History).
//!
//! Provides independently verifiable enrollment, rotation, recovery, revocation, and Sentinel
//! pinning records backed by an RFC 9162-structured Merkle binary hash tree upgraded from
//! SHA-256 to 512-bit FIPS 202 `SHA3-512`, dual-signed (`ML-DSA-65` + `SLH-DSA-SHAKE-192f/s`)
//! authority tree heads (`SignedTreeHead`), $t$-of-$n$ independent witness cosignatures, and a
//! fail-closed stateful [`ClientLogVerifier`] that detects and rejects rollback or split-view
//! equivocation attacks.

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use pqc_sig::dual::DualSigner;
use pqc_sig::dual::{DualPolicy, DualPublicKey, DualSignature};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use pqc_sig::role::{verify_for_role, SignerRole, SigningContext};
use pqc_sig::types::{SigPublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use subtle::ConstantTimeEq;

use crate::codec::{CanonicalReader, CanonicalWriter, MAX_FIELD_BYTES};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::crypto::PqcSigner;
use crate::crypto::{read_sig_public_key, read_signature, write_sig_public_key, write_signature};
use crate::error::{CertError, CertResult};
use crate::profile::{CryptoDigest, DigestPolicy};

/// Wire magic for canonical [`KeyLogEvent`] records.
pub const KEY_LOG_EVENT_MAGIC: &[u8; 4] = b"KLE1";

/// Wire magic for canonical [`SignedTreeHead`] TBS statements.
pub const SIGNED_TREE_HEAD_MAGIC: &[u8; 4] = b"STH1";

/// Protocol label used in [`SigningContext`] for Key Transparency authority & witness signatures.
pub const TRANSPARENCY_PROTOCOL: &str = "0x307-key-transparency";

/// Protocol version used in [`SigningContext`] for Key Transparency signatures.
pub const TRANSPARENCY_VERSION: u16 = 1;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Returns the deterministic 64-byte `SHA3-512` root hash of an empty tree (`tree_size == 0`).
pub fn empty_tree_root() -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, b"0x307:transparency:empty-root:v1");
    let d = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&d);
    out
}

/// Computes an RFC 9162 domain-separated 64-byte `SHA3-512` Merkle leaf hash (`SHA3-512(0x00 ‖ data)`).
pub fn merkle_leaf_hash(leaf_bytes: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, [LEAF_PREFIX]);
    Digest::update(&mut h, leaf_bytes);
    let d = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&d);
    out
}

/// Computes an RFC 9162 domain-separated 64-byte `SHA3-512` Merkle interior node hash (`SHA3-512(0x01 ‖ left ‖ right)`).
pub fn merkle_node_hash(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, [NODE_PREFIX]);
    Digest::update(&mut h, left);
    Digest::update(&mut h, right);
    let d = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&d);
    out
}

/// Largest power of two strictly less than `n` (requires `n >= 2`).
#[inline]
fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

fn compute_subtree_root(leaves: &[[u8; 64]]) -> [u8; 64] {
    match leaves.len() {
        0 => empty_tree_root(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_subtree_root(&leaves[..k]);
            let right = compute_subtree_root(&leaves[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

/// Payload variant of an append-only [`KeyLogEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyLogEventKind {
    /// Initial enrollment of a validator's dual (`ML-DSA` + `SLH-DSA`) identity and KEM public key.
    ValidatorEnroll {
        /// Canonical validator identifier.
        validator_id: String,
        /// Dual post-quantum signing public key (`ML-DSA-65` + `SLH-DSA-SHAKE-192f/s`).
        dual_public_key: DualPublicKey,
        /// Optional `ML-KEM-768` public encapsulation key bytes.
        kem_public_key: Vec<u8>,
        /// Validity start (Unix seconds).
        not_before: u64,
        /// Validity end (Unix seconds).
        not_after: u64,
    },
    /// Key rotation advancing a validator's key generation monotonically.
    ValidatorRotate {
        /// Canonical validator identifier.
        validator_id: String,
        /// Monotonic per-validator key generation counter (`>= 1`).
        key_generation: u64,
        /// Tagged digest of the outgoing [`DualPublicKey`] (`DualPublicKey::to_bytes()`).
        previous_key_digest: CryptoDigest,
        /// Newly activated dual signing public key.
        new_dual_public_key: DualPublicKey,
        /// Newly activated `ML-KEM-768` public key bytes.
        new_kem_public_key: Vec<u8>,
    },
    /// Quorum-authorized emergency key recovery replacing a compromised or lost validator key.
    ValidatorRecover {
        /// Canonical validator identifier.
        validator_id: String,
        /// Monotonic per-validator key generation counter (`>= 1`).
        key_generation: u64,
        /// Tagged digest of the signed governance quorum recovery approval bundle.
        recovery_quorum_digest: CryptoDigest,
        /// Replacement dual signing public key.
        new_dual_public_key: DualPublicKey,
    },
    /// Permanent revocation of a validator or credential digest.
    ValidatorRevoke {
        /// Canonical validator identifier.
        validator_id: String,
        /// Tagged digest of the revoked key or credential.
        revoked_digest: CryptoDigest,
        /// Numeric revocation reason code.
        reason_code: u8,
    },
    /// Enrollment / pinning of a dual-signed `aethel-sentinel` edge gateway identity.
    SentinelPin {
        /// Canonical Sentinel gateway identifier.
        sentinel_id: String,
        /// Audience URI / NATS cluster boundary served by this Sentinel.
        audience: String,
        /// Sentinel's dual post-quantum public key (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`).
        dual_public_key: DualPublicKey,
        /// Sentinel's static `ML-KEM-768` encapsulation public key bytes.
        kem_public_key: Vec<u8>,
        /// Pin expiration timestamp (Unix seconds).
        valid_until: u64,
    },
}

/// One immutable entry recorded in a [`KeyTransparencyLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLogEvent {
    /// Zero-based sequential log index expectation / event sequence.
    pub sequence: u64,
    /// Event issuance timestamp (Unix seconds).
    pub timestamp: u64,
    /// Target network identifier (e.g. `"aethel-mainnet-1"`).
    pub network: String,
    /// Specific key-lifecycle event body.
    pub kind: KeyLogEventKind,
}

impl KeyLogEvent {
    /// Serializes this event into deterministic, injective canonical binary form (`KLE1`).
    pub fn to_canonical_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(512);
        w.write_fixed(KEY_LOG_EVENT_MAGIC);
        w.write_u64(self.sequence);
        w.write_u64(self.timestamp);
        w.write_str(&self.network)?;
        match &self.kind {
            KeyLogEventKind::ValidatorEnroll {
                validator_id,
                dual_public_key,
                kem_public_key,
                not_before,
                not_after,
            } => {
                w.write_u8(0x01);
                w.write_str(validator_id)?;
                w.write_bytes(&dual_public_key.to_bytes())?;
                w.write_bytes(kem_public_key)?;
                w.write_u64(*not_before);
                w.write_u64(*not_after);
            }
            KeyLogEventKind::ValidatorRotate {
                validator_id,
                key_generation,
                previous_key_digest,
                new_dual_public_key,
                new_kem_public_key,
            } => {
                w.write_u8(0x02);
                w.write_str(validator_id)?;
                w.write_u64(*key_generation);
                w.write_bytes(&previous_key_digest.to_wire_bytes())?;
                w.write_bytes(&new_dual_public_key.to_bytes())?;
                w.write_bytes(new_kem_public_key)?;
            }
            KeyLogEventKind::ValidatorRecover {
                validator_id,
                key_generation,
                recovery_quorum_digest,
                new_dual_public_key,
            } => {
                w.write_u8(0x03);
                w.write_str(validator_id)?;
                w.write_u64(*key_generation);
                w.write_bytes(&recovery_quorum_digest.to_wire_bytes())?;
                w.write_bytes(&new_dual_public_key.to_bytes())?;
            }
            KeyLogEventKind::ValidatorRevoke {
                validator_id,
                revoked_digest,
                reason_code,
            } => {
                w.write_u8(0x04);
                w.write_str(validator_id)?;
                w.write_bytes(&revoked_digest.to_wire_bytes())?;
                w.write_u8(*reason_code);
            }
            KeyLogEventKind::SentinelPin {
                sentinel_id,
                audience,
                dual_public_key,
                kem_public_key,
                valid_until,
            } => {
                w.write_u8(0x05);
                w.write_str(sentinel_id)?;
                w.write_str(audience)?;
                w.write_bytes(&dual_public_key.to_bytes())?;
                w.write_bytes(kem_public_key)?;
                w.write_u64(*valid_until);
            }
        }
        Ok(w.into_vec())
    }

    /// Parses a [`KeyLogEvent`] from canonical `KLE1` bytes under [`DualPolicy::PureShakeLevel3`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> CertResult<Self> {
        Self::from_canonical_bytes_with_policy(bytes, DualPolicy::PureShakeLevel3)
    }

    /// Parses a [`KeyLogEvent`] from canonical `KLE1` bytes under an explicit [`DualPolicy`].
    pub fn from_canonical_bytes_with_policy(
        bytes: &[u8],
        dual_policy: DualPolicy,
    ) -> CertResult<Self> {
        let mut r = CanonicalReader::new(bytes);
        let magic = r.read_fixed::<4>()?;
        if &magic != KEY_LOG_EVENT_MAGIC {
            return Err(CertError::Codec(String::from("invalid KeyLogEvent magic")));
        }
        let sequence = r.read_u64()?;
        let timestamp = r.read_u64()?;
        let network = r.read_str(128)?;
        let tag = r.read_u8()?;
        let kind = match tag {
            0x01 => {
                let validator_id = r.read_str(256)?;
                let dpk_bytes = r.read_bytes(MAX_FIELD_BYTES)?;
                let dual_public_key = DualPublicKey::from_bytes(&dpk_bytes, dual_policy)?;
                let kem_public_key = r.read_bytes(MAX_FIELD_BYTES)?;
                let not_before = r.read_u64()?;
                let not_after = r.read_u64()?;
                KeyLogEventKind::ValidatorEnroll {
                    validator_id,
                    dual_public_key,
                    kem_public_key,
                    not_before,
                    not_after,
                }
            }
            0x02 => {
                let validator_id = r.read_str(256)?;
                let key_generation = r.read_u64()?;
                let prev_bytes = r.read_bytes(128)?;
                let previous_key_digest =
                    CryptoDigest::from_wire_bytes(&prev_bytes, DigestPolicy::PurePqcOnly)?;
                let dpk_bytes = r.read_bytes(MAX_FIELD_BYTES)?;
                let new_dual_public_key = DualPublicKey::from_bytes(&dpk_bytes, dual_policy)?;
                let new_kem_public_key = r.read_bytes(MAX_FIELD_BYTES)?;
                KeyLogEventKind::ValidatorRotate {
                    validator_id,
                    key_generation,
                    previous_key_digest,
                    new_dual_public_key,
                    new_kem_public_key,
                }
            }
            0x03 => {
                let validator_id = r.read_str(256)?;
                let key_generation = r.read_u64()?;
                let q_bytes = r.read_bytes(128)?;
                let recovery_quorum_digest =
                    CryptoDigest::from_wire_bytes(&q_bytes, DigestPolicy::PurePqcOnly)?;
                let dpk_bytes = r.read_bytes(MAX_FIELD_BYTES)?;
                let new_dual_public_key = DualPublicKey::from_bytes(&dpk_bytes, dual_policy)?;
                KeyLogEventKind::ValidatorRecover {
                    validator_id,
                    key_generation,
                    recovery_quorum_digest,
                    new_dual_public_key,
                }
            }
            0x04 => {
                let validator_id = r.read_str(256)?;
                let rev_bytes = r.read_bytes(128)?;
                let revoked_digest =
                    CryptoDigest::from_wire_bytes(&rev_bytes, DigestPolicy::PurePqcOnly)?;
                let reason_code = r.read_u8()?;
                KeyLogEventKind::ValidatorRevoke {
                    validator_id,
                    revoked_digest,
                    reason_code,
                }
            }
            0x05 => {
                let sentinel_id = r.read_str(256)?;
                let audience = r.read_str(256)?;
                let dpk_bytes = r.read_bytes(MAX_FIELD_BYTES)?;
                let dual_public_key = DualPublicKey::from_bytes(&dpk_bytes, dual_policy)?;
                let kem_public_key = r.read_bytes(MAX_FIELD_BYTES)?;
                let valid_until = r.read_u64()?;
                KeyLogEventKind::SentinelPin {
                    sentinel_id,
                    audience,
                    dual_public_key,
                    kem_public_key,
                    valid_until,
                }
            }
            other => {
                return Err(CertError::Codec(alloc::format!(
                    "unknown KeyLogEventKind tag 0x{other:02x}"
                )));
            }
        };
        r.finish()?;
        Ok(Self {
            sequence,
            timestamp,
            network,
            kind,
        })
    }

    /// Computes the 64-byte `SHA3-512` Merkle leaf hash (`SHA3-512(0x00 ‖ canonical_bytes)`).
    pub fn leaf_hash(&self) -> CertResult<[u8; 64]> {
        let canonical = self.to_canonical_bytes()?;
        Ok(merkle_leaf_hash(&canonical))
    }
}

/// RFC 9162 §2.1.3 Merkle inclusion proof for a leaf at `leaf_index` in a tree of `tree_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Zero-based leaf index (`leaf_index < tree_size`).
    pub leaf_index: u64,
    /// Tree size against which this proof was generated.
    pub tree_size: u64,
    /// Bottom-up sibling hashes (`SHA3-512`, 64 bytes each).
    #[serde(with = "vec_hash64_serde")]
    pub audit_path: Vec<[u8; 64]>,
}

/// RFC 9162 §2.1.4 Merkle consistency proof proving that `first_size` is an
/// exact append-only prefix of `second_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// Earlier tree size (`first_size <= second_size`).
    pub first_size: u64,
    /// Newer tree size.
    pub second_size: u64,
    /// Consistency proof hashes (`SHA3-512`, 64 bytes each).
    #[serde(with = "vec_hash64_serde")]
    pub consistency_path: Vec<[u8; 64]>,
}

mod hash64_serde {
    use crate::codec::{decode_hex, encode_hex};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        encode_hex(val).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let hex_str = alloc::string::String::deserialize(d)?;
        let bytes = decode_hex(&hex_str).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 64-byte SHA3-512 hex"))
    }
}

mod vec_hash64_serde {
    use crate::codec::{decode_hex, encode_hex};
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(items: &[[u8; 64]], s: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = items.iter().map(|h| encode_hex(h)).collect();
        hexes.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 64]>, D::Error> {
        let hexes = Vec::<String>::deserialize(d)?;
        let mut out = Vec::with_capacity(hexes.len());
        for h in hexes {
            let bytes = decode_hex(&h).map_err(serde::de::Error::custom)?;
            let arr: [u8; 64] = bytes
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 64-byte SHA3-512 hex"))?;
            out.push(arr);
        }
        Ok(out)
    }
}

fn build_inclusion_path(leaves: &[[u8; 64]], m: usize, out: &mut Vec<[u8; 64]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        build_inclusion_path(&leaves[..k], m, out);
        out.push(compute_subtree_root(&leaves[k..]));
    } else {
        build_inclusion_path(&leaves[k..], m - k, out);
        out.push(compute_subtree_root(&leaves[..k]));
    }
}

/// RFC 9162 §2.1.4 `SUBPROOF(m, D_n, b)` recursion.
fn build_consistency_subproof(
    m: usize,
    leaves: &[[u8; 64]],
    start_from_old_root: bool,
    out: &mut Vec<[u8; 64]>,
) {
    let n = leaves.len();
    if m == n {
        if !start_from_old_root {
            out.push(compute_subtree_root(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        build_consistency_subproof(m, &leaves[..k], start_from_old_root, out);
        out.push(compute_subtree_root(&leaves[k..]));
    } else {
        build_consistency_subproof(m - k, &leaves[k..], false, out);
        out.push(compute_subtree_root(&leaves[..k]));
    }
}

/// Verifies an [`InclusionProof`] for `leaf_hash` against `expected_root` (RFC 9162 §2.1.3.2).
pub fn verify_inclusion_proof(
    proof: &InclusionProof,
    leaf_hash: &[u8; 64],
    expected_root: &[u8; 64],
) -> CertResult<()> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Err(CertError::TransparencyInvalid(String::from(
            "inclusion proof leaf_index out of bounds for tree_size",
        )));
    }
    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut r = *leaf_hash;

    for sibling in &proof.audit_path {
        if sn == 0 {
            return Err(CertError::TransparencyInvalid(String::from(
                "inclusion proof contains excess audit path nodes",
            )));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = merkle_node_hash(sibling, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = merkle_node_hash(&r, sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(CertError::TransparencyInvalid(String::from(
            "inclusion proof audit path truncated before root",
        )));
    }
    if !bool::from(r.ct_eq(expected_root)) {
        return Err(CertError::TransparencyInvalid(String::from(
            "inclusion proof root hash mismatch",
        )));
    }
    Ok(())
}

/// Verifies an RFC 9162 §2.1.4.2 [`ConsistencyProof`] between `(first_size, first_root)`
/// and `(second_size, second_root)`.
pub fn verify_consistency_proof(
    proof: &ConsistencyProof,
    first_root: &[u8; 64],
    second_root: &[u8; 64],
) -> CertResult<()> {
    let first = proof.first_size;
    let second = proof.second_size;

    if first > second {
        return Err(CertError::TransparencyRollback {
            pinned_size: first,
            new_size: second,
        });
    }
    if first == 0 {
        if !proof.consistency_path.is_empty() {
            return Err(CertError::TransparencyInvalid(String::from(
                "consistency proof from empty tree must have empty path",
            )));
        }
        if !bool::from(first_root.ct_eq(&empty_tree_root())) {
            return Err(CertError::TransparencyInvalid(String::from(
                "empty tree first_root does not match canonical empty_tree_root",
            )));
        }
        return Ok(());
    }
    if first == second {
        if !proof.consistency_path.is_empty() {
            return Err(CertError::TransparencyInvalid(String::from(
                "equal-size consistency proof must have empty path",
            )));
        }
        if !bool::from(first_root.ct_eq(second_root)) {
            return Err(CertError::TransparencySplitView(String::from(
                "equal tree_size with differing root hashes",
            )));
        }
        return Ok(());
    }

    let mut path_iter = proof.consistency_path.iter();
    let mut fn_idx = first - 1;
    let mut sn = second - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    let (mut fr, mut sr) = if first.is_power_of_two() {
        (*first_root, *first_root)
    } else {
        let first_node = path_iter.next().ok_or_else(|| {
            CertError::TransparencyInvalid(String::from(
                "empty consistency path for non-power-of-two prefix",
            ))
        })?;
        (*first_node, *first_node)
    };

    for c in path_iter {
        if sn == 0 {
            return Err(CertError::TransparencyInvalid(String::from(
                "consistency proof contains excess nodes",
            )));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = merkle_node_hash(c, &fr);
            sr = merkle_node_hash(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = merkle_node_hash(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(CertError::TransparencyInvalid(String::from(
            "consistency proof truncated before reaching root",
        )));
    }
    if !bool::from(fr.ct_eq(first_root)) {
        return Err(CertError::TransparencySplitView(String::from(
            "consistency proof failed to reconstruct pinned first_root",
        )));
    }
    if !bool::from(sr.ct_eq(second_root)) {
        return Err(CertError::TransparencyInvalid(String::from(
            "consistency proof failed to reconstruct new second_root",
        )));
    }
    Ok(())
}

/// Independent witness cosignature attesting to a [`SignedTreeHead`]'s canonical `STH1` TBS bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCosignature {
    /// Unique witness identifier.
    pub witness_id: String,
    /// Witness post-quantum public key (`ML-DSA` or `SLH-DSA`).
    pub public_key: SigPublicKey,
    /// Witness role-bound signature over `SignedTreeHead::tbs_bytes()` under `SignerRole::KeyLogWitness`.
    pub signature: Signature,
}

/// Dual-signed (`ML-DSA-65` + `SLH-DSA-SHAKE-192f/s`) and witness-quorum-attested
/// Key Transparency checkpoint (`STH1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    /// Stable log identifier.
    pub log_id: String,
    /// Network identifier (must match [`KeyLogEvent::network`]).
    pub network: String,
    /// Monotonic governance epoch.
    pub epoch: u64,
    /// Number of leaves in the log at this checkpoint.
    pub tree_size: u64,
    /// Checkpoint issuance timestamp (Unix seconds).
    pub timestamp: u64,
    /// 64-byte `SHA3-512` Merkle root hash.
    #[serde(with = "hash64_serde")]
    pub root_hash: [u8; 64],
    /// Log authority's dual public key (`ML-DSA` + `SLH-DSA`).
    pub authority_public_key: DualPublicKey,
    /// Log authority's dual signature over [`Self::tbs_bytes`] under [`SignerRole::KeyLogAuthority`].
    pub authority_signature: DualSignature,
    /// Independent witness cosignatures over [`Self::tbs_bytes`] under [`SignerRole::KeyLogWitness`].
    pub witnesses: Vec<WitnessCosignature>,
}

impl SignedTreeHead {
    /// Canonical `STH1` to-be-signed bytes shared identically by both halves of
    /// `authority_signature` and every witness cosignature.
    pub fn tbs_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(256);
        w.write_fixed(SIGNED_TREE_HEAD_MAGIC);
        w.write_str(&self.log_id)?;
        w.write_str(&self.network)?;
        w.write_u64(self.epoch);
        w.write_u64(self.tree_size);
        w.write_u64(self.timestamp);
        w.write_fixed(&self.root_hash);
        w.write_bytes(&self.authority_public_key.to_bytes())?;
        Ok(w.into_vec())
    }

    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    fn authority_signing_context(&self) -> SigningContext<'_> {
        SigningContext {
            protocol: TRANSPARENCY_PROTOCOL,
            version: TRANSPARENCY_VERSION,
            network: &self.network,
            role: SignerRole::KeyLogAuthority,
            object_type: "sth-v1",
        }
    }

    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    fn witness_signing_context(&self) -> SigningContext<'_> {
        SigningContext {
            protocol: TRANSPARENCY_PROTOCOL,
            version: TRANSPARENCY_VERSION,
            network: &self.network,
            role: SignerRole::KeyLogWitness,
            object_type: "sth-v1",
        }
    }

    /// Appends a witness cosignature produced by `witness_signer` over [`Self::tbs_bytes`].
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
    pub fn add_witness_cosignature(
        &mut self,
        witness_id: impl Into<String>,
        witness_signer: &PqcSigner,
    ) -> CertResult<()> {
        let witness_id = witness_id.into();
        if self.witnesses.iter().any(|w| w.witness_id == witness_id) {
            return Err(CertError::TransparencyInvalid(alloc::format!(
                "duplicate witness_id {witness_id}"
            )));
        }
        let tbs = self.tbs_bytes()?;
        let fips_ctx = self.witness_signing_context().to_fips_context()?;
        let signature = witness_signer.sign_ctx_deterministic(&fips_ctx, &tbs)?;
        self.witnesses.push(WitnessCosignature {
            witness_id,
            public_key: witness_signer.public_key(),
            signature,
        });
        Ok(())
    }

    /// Serializes this [`SignedTreeHead`] into canonical binary bytes.
    pub fn to_bytes(&self) -> CertResult<Vec<u8>> {
        let mut w = CanonicalWriter::with_capacity(4096);
        w.write_fixed(SIGNED_TREE_HEAD_MAGIC);
        w.write_str(&self.log_id)?;
        w.write_str(&self.network)?;
        w.write_u64(self.epoch);
        w.write_u64(self.tree_size);
        w.write_u64(self.timestamp);
        w.write_fixed(&self.root_hash);
        w.write_bytes(&self.authority_public_key.to_bytes())?;
        w.write_bytes(&self.authority_signature.to_bytes())?;
        w.write_u32(self.witnesses.len() as u32);
        for wit in &self.witnesses {
            w.write_str(&wit.witness_id)?;
            write_sig_public_key(&mut w, &wit.public_key)?;
            write_signature(&mut w, &wit.signature)?;
        }
        Ok(w.into_vec())
    }

    /// Parses a [`SignedTreeHead`] from canonical binary bytes under [`DualPolicy::PureShakeLevel3`].
    pub fn from_bytes(bytes: &[u8]) -> CertResult<Self> {
        Self::from_bytes_with_policy(bytes, DualPolicy::PureShakeLevel3)
    }

    /// Parses a [`SignedTreeHead`] from canonical binary bytes under an explicit [`DualPolicy`].
    pub fn from_bytes_with_policy(bytes: &[u8], dual_policy: DualPolicy) -> CertResult<Self> {
        let mut r = CanonicalReader::new(bytes);
        let magic = r.read_fixed::<4>()?;
        if &magic != SIGNED_TREE_HEAD_MAGIC {
            return Err(CertError::Codec(String::from(
                "invalid SignedTreeHead magic",
            )));
        }
        let log_id = r.read_str(128)?;
        let network = r.read_str(128)?;
        let epoch = r.read_u64()?;
        let tree_size = r.read_u64()?;
        let timestamp = r.read_u64()?;
        let root_hash = r.read_fixed::<64>()?;
        let auth_pk_bytes = r.read_bytes(MAX_FIELD_BYTES)?;
        let authority_public_key = DualPublicKey::from_bytes(&auth_pk_bytes, dual_policy)?;
        let auth_sig_bytes = r.read_bytes(MAX_FIELD_BYTES)?;
        let authority_signature = DualSignature::from_bytes(&auth_sig_bytes)?;
        let wit_count = r.read_u32()? as usize;
        if wit_count > 128 {
            return Err(CertError::Codec(String::from(
                "excessive witness count in STH",
            )));
        }
        let mut witnesses = Vec::with_capacity(wit_count);
        for _ in 0..wit_count {
            let witness_id = r.read_str(128)?;
            let public_key = read_sig_public_key(&mut r)?;
            let signature = read_signature(&mut r)?;
            witnesses.push(WitnessCosignature {
                witness_id,
                public_key,
                signature,
            });
        }
        r.finish()?;
        Ok(Self {
            log_id,
            network,
            epoch,
            tree_size,
            timestamp,
            root_hash,
            authority_public_key,
            authority_signature,
            witnesses,
        })
    }

    /// Verifies the authority's dual (`ML-DSA` + `SLH-DSA`) signature and at least
    /// `min_witness_quorum` distinct trusted witness cosignatures over [`Self::tbs_bytes`].
    pub fn verify_quorum(
        &self,
        expected_authority_pk: &DualPublicKey,
        expected_network: &str,
        trusted_witnesses: &[(String, SigPublicKey)],
        min_witness_quorum: usize,
        dual_policy: DualPolicy,
    ) -> CertResult<()> {
        if self.network != expected_network {
            return Err(CertError::ScopeViolation(alloc::format!(
                "STH network mismatch: expected {expected_network}, got {}",
                self.network
            )));
        }
        if self.authority_public_key != *expected_authority_pk {
            return Err(CertError::UntrustedPeer(String::from(
                "STH authority DualPublicKey does not match pinned log authority",
            )));
        }
        if self.tree_size == 0 && !bool::from(self.root_hash.ct_eq(&empty_tree_root())) {
            return Err(CertError::TransparencyInvalid(String::from(
                "STH with tree_size == 0 does not carry canonical empty_tree_root",
            )));
        }

        #[cfg(not(all(feature = "ml-dsa", feature = "slh-dsa")))]
        {
            let _ = (trusted_witnesses, min_witness_quorum, dual_policy);
            Err(CertError::AlgorithmFeatureDisabled("ml-dsa + slh-dsa"))
        }

        #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
        {
            let tbs = self.tbs_bytes()?;
            let auth_ctx = self.authority_signing_context();
            expected_authority_pk.verify_for_role(
                dual_policy,
                &auth_ctx,
                &tbs,
                &self.authority_signature,
            )?;

            let wit_ctx = self.witness_signing_context();
            let mut verified_witness_ids = BTreeSet::new();
            for cosig in &self.witnesses {
                if verified_witness_ids.contains(&cosig.witness_id) {
                    continue;
                }
                if let Some((_, pinned_pk)) = trusted_witnesses
                    .iter()
                    .find(|(id, _)| id == &cosig.witness_id)
                {
                    if pinned_pk == &cosig.public_key
                        && verify_for_role(pinned_pk, &wit_ctx, &tbs, &cosig.signature).is_ok()
                    {
                        verified_witness_ids.insert(cosig.witness_id.clone());
                    }
                }
            }

            if verified_witness_ids.len() < min_witness_quorum {
                return Err(CertError::TransparencyInvalid(alloc::format!(
                    "STH witness quorum not met: verified {}, required {min_witness_quorum}",
                    verified_witness_ids.len()
                )));
            }
            Ok(())
        }
    }
}

/// Append-only `SHA3-512` Key Transparency log producer.
#[derive(Debug, Clone)]
pub struct KeyTransparencyLog {
    log_id: String,
    network: String,
    events: Vec<KeyLogEvent>,
    leaf_hashes: Vec<[u8; 64]>,
}

impl KeyTransparencyLog {
    /// Creates an empty Key Transparency log for `(log_id, network)`.
    pub fn new(log_id: impl Into<String>, network: impl Into<String>) -> Self {
        Self {
            log_id: log_id.into(),
            network: network.into(),
            events: Vec::new(),
            leaf_hashes: Vec::new(),
        }
    }

    /// Log identifier.
    pub fn log_id(&self) -> &str {
        &self.log_id
    }

    /// Network identifier.
    pub fn network(&self) -> &str {
        &self.network
    }

    /// Current number of leaves in the log.
    pub fn len(&self) -> u64 {
        self.leaf_hashes.len() as u64
    }

    /// Whether the log currently holds zero leaves.
    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    /// Immutable view of all appended events.
    pub fn events(&self) -> &[KeyLogEvent] {
        &self.events
    }

    /// Appends a [`KeyLogEvent`], enforcing strict sequential `sequence == self.len()`
    /// and matching `network`, returning `(leaf_index, leaf_hash)`.
    pub fn append(&mut self, event: KeyLogEvent) -> CertResult<(u64, [u8; 64])> {
        let expected_seq = self.len();
        if event.sequence != expected_seq {
            return Err(CertError::TransparencyInvalid(alloc::format!(
                "KeyLogEvent sequence mismatch: expected {expected_seq}, got {}",
                event.sequence
            )));
        }
        if event.network != self.network {
            return Err(CertError::ScopeViolation(alloc::format!(
                "KeyLogEvent network mismatch: expected {}, got {}",
                self.network,
                event.network
            )));
        }
        let hash = event.leaf_hash()?;
        self.events.push(event);
        self.leaf_hashes.push(hash);
        Ok((expected_seq, hash))
    }

    /// Computes the 64-byte `SHA3-512` Merkle root at `tree_size` (`0 <= tree_size <= self.len()`).
    pub fn root_at(&self, tree_size: u64) -> CertResult<[u8; 64]> {
        if tree_size > self.len() {
            return Err(CertError::TransparencyInvalid(String::from(
                "requested tree_size exceeds log length",
            )));
        }
        Ok(compute_subtree_root(
            &self.leaf_hashes[..tree_size as usize],
        ))
    }

    /// Generates an [`InclusionProof`] for `leaf_index` at `tree_size`.
    pub fn prove_inclusion(&self, leaf_index: u64, tree_size: u64) -> CertResult<InclusionProof> {
        if tree_size == 0 || tree_size > self.len() || leaf_index >= tree_size {
            return Err(CertError::TransparencyInvalid(String::from(
                "invalid (leaf_index, tree_size) for inclusion proof",
            )));
        }
        let mut audit_path = Vec::new();
        build_inclusion_path(
            &self.leaf_hashes[..tree_size as usize],
            leaf_index as usize,
            &mut audit_path,
        );
        Ok(InclusionProof {
            leaf_index,
            tree_size,
            audit_path,
        })
    }

    /// Generates an RFC 9162 [`ConsistencyProof`] between `first_size` and `second_size`.
    pub fn prove_consistency(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> CertResult<ConsistencyProof> {
        if first_size > second_size || second_size > self.len() {
            return Err(CertError::TransparencyInvalid(String::from(
                "invalid (first_size, second_size) for consistency proof",
            )));
        }
        let mut consistency_path = Vec::new();
        if first_size > 0 && first_size < second_size {
            build_consistency_subproof(
                first_size as usize,
                &self.leaf_hashes[..second_size as usize],
                true,
                &mut consistency_path,
            );
        }
        Ok(ConsistencyProof {
            first_size,
            second_size,
            consistency_path,
        })
    }

    /// Signs a [`SignedTreeHead`] for `tree_size` using the authority's [`DualSigner`].
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    pub fn sign_tree_head(
        &self,
        authority: &DualSigner,
        epoch: u64,
        tree_size: u64,
        timestamp: u64,
    ) -> CertResult<SignedTreeHead> {
        let root_hash = self.root_at(tree_size)?;
        let placeholder_sig = DualSignature {
            lattice: Signature {
                algorithm: authority.public_key().lattice.algorithm,
                bytes: Vec::new(),
            },
            hash_based: Signature {
                algorithm: authority.public_key().hash_based.algorithm,
                bytes: Vec::new(),
            },
        };
        let mut sth = SignedTreeHead {
            log_id: self.log_id.clone(),
            network: self.network.clone(),
            epoch,
            tree_size,
            timestamp,
            root_hash,
            authority_public_key: authority.public_key(),
            authority_signature: placeholder_sig,
            witnesses: Vec::new(),
        };
        let tbs = sth.tbs_bytes()?;
        let ctx = sth.authority_signing_context();
        sth.authority_signature = authority.sign_for_role_deterministic(&ctx, &tbs)?;
        Ok(sth)
    }
}

/// Fail-closed client checkpoint & inclusion verifier preventing rollback,
/// split-view equivocation, and unwitnessed identity mutations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientLogVerifier {
    expected_log_id: String,
    expected_network: String,
    pinned_authority_pk: DualPublicKey,
    trusted_witnesses: Vec<(String, SigPublicKey)>,
    min_witness_quorum: usize,
    dual_policy: DualPolicy,
    pinned_sth: Option<SignedTreeHead>,
}

impl ClientLogVerifier {
    /// Creates a new fail-closed Key Transparency client verifier.
    pub fn new(
        expected_log_id: impl Into<String>,
        expected_network: impl Into<String>,
        pinned_authority_pk: DualPublicKey,
        trusted_witnesses: Vec<(String, SigPublicKey)>,
        min_witness_quorum: usize,
        dual_policy: DualPolicy,
    ) -> CertResult<Self> {
        if min_witness_quorum > trusted_witnesses.len() {
            return Err(CertError::TransparencyInvalid(String::from(
                "min_witness_quorum exceeds configured trusted_witnesses count",
            )));
        }
        Ok(Self {
            expected_log_id: expected_log_id.into(),
            expected_network: expected_network.into(),
            pinned_authority_pk,
            trusted_witnesses,
            min_witness_quorum,
            dual_policy,
            pinned_sth: None,
        })
    }

    /// Currently pinned [`SignedTreeHead`], if at least one checkpoint has been verified.
    pub fn pinned_sth(&self) -> Option<&SignedTreeHead> {
        self.pinned_sth.as_ref()
    }

    /// Verifies and advances the client's pinned [`SignedTreeHead`].
    ///
    /// - Always verifies `new_sth.verify_quorum(...)` (authority `ML-DSA + SLH-DSA` dual signature
    ///   plus `min_witness_quorum` distinct trusted witness cosignatures).
    /// - If a checkpoint is already pinned:
    ///   - Rejects `new_sth.tree_size < pinned.tree_size` with [`CertError::TransparencyRollback`];
    ///   - Rejects `new_sth.epoch < pinned.epoch` with [`CertError::TransparencyRollback`];
    ///   - Rejects `new_sth.tree_size == pinned.tree_size && new_sth.root_hash != pinned.root_hash`
    ///     with [`CertError::TransparencySplitView`];
    ///   - Requires and verifies `consistency_from_pinned` whenever `new_sth.tree_size > pinned.tree_size > 0`.
    pub fn update_checkpoint(
        &mut self,
        new_sth: SignedTreeHead,
        consistency_from_pinned: Option<&ConsistencyProof>,
    ) -> CertResult<()> {
        if new_sth.log_id != self.expected_log_id {
            return Err(CertError::ScopeViolation(alloc::format!(
                "STH log_id mismatch: expected {}, got {}",
                self.expected_log_id,
                new_sth.log_id
            )));
        }
        new_sth.verify_quorum(
            &self.pinned_authority_pk,
            &self.expected_network,
            &self.trusted_witnesses,
            self.min_witness_quorum,
            self.dual_policy,
        )?;

        if let Some(pinned) = &self.pinned_sth {
            if new_sth.tree_size < pinned.tree_size || new_sth.epoch < pinned.epoch {
                return Err(CertError::TransparencyRollback {
                    pinned_size: pinned.tree_size,
                    new_size: new_sth.tree_size,
                });
            }
            if new_sth.tree_size == pinned.tree_size {
                if !bool::from(new_sth.root_hash.ct_eq(&pinned.root_hash)) {
                    return Err(CertError::TransparencySplitView(String::from(
                        "conflicting SignedTreeHead root_hash at identical tree_size",
                    )));
                }
            } else if pinned.tree_size > 0 {
                let proof = consistency_from_pinned.ok_or_else(|| {
                    CertError::TransparencyInvalid(String::from(
                        "missing ConsistencyProof for advancing non-empty pinned checkpoint",
                    ))
                })?;
                if proof.first_size != pinned.tree_size || proof.second_size != new_sth.tree_size {
                    return Err(CertError::TransparencyInvalid(String::from(
                        "ConsistencyProof (first_size, second_size) does not match (pinned, new) STH",
                    )));
                }
                verify_consistency_proof(proof, &pinned.root_hash, &new_sth.root_hash)?;
            }
        }

        self.pinned_sth = Some(new_sth);
        Ok(())
    }

    /// Verifies that `event` is provably included in the currently pinned [`SignedTreeHead`].
    pub fn verify_event_inclusion(
        &self,
        event: &KeyLogEvent,
        proof: &InclusionProof,
    ) -> CertResult<()> {
        let pinned = self.pinned_sth.as_ref().ok_or_else(|| {
            CertError::TransparencyInvalid(String::from(
                "ClientLogVerifier has no pinned SignedTreeHead",
            ))
        })?;
        if event.network != self.expected_network {
            return Err(CertError::ScopeViolation(String::from(
                "KeyLogEvent network does not match ClientLogVerifier network",
            )));
        }
        if proof.tree_size != pinned.tree_size || event.sequence != proof.leaf_index {
            return Err(CertError::TransparencyInvalid(String::from(
                "InclusionProof (leaf_index, tree_size) does not match event.sequence or pinned STH",
            )));
        }
        let leaf_hash = event.leaf_hash()?;
        verify_inclusion_proof(proof, &leaf_hash, &pinned.root_hash)
    }
}

#[cfg(all(test, feature = "ml-dsa", feature = "slh-dsa"))]
mod tests {
    use super::*;
    use pqc_sig::types::SigAlgorithm;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn make_dual_signer(seed_a: u64, _seed_b: u64) -> DualSigner {
        let mut rng = StdRng::seed_from_u64(seed_a);
        DualSigner::generate_ml_dsa_65_shake_192f(&mut rng, "hsm-slot-lattice", "hsm-slot-hash")
            .expect("generate dual signer")
    }

    fn sample_event(seq: u64, dual_pk: &DualPublicKey) -> KeyLogEvent {
        KeyLogEvent {
            sequence: seq,
            timestamp: 1_760_000_000 + seq,
            network: String::from("aethel-mainnet-1"),
            kind: KeyLogEventKind::ValidatorEnroll {
                validator_id: alloc::format!("val-{seq:02}"),
                dual_public_key: dual_pk.clone(),
                kem_public_key: alloc::vec![0x42; 1184],
                not_before: 1_760_000_000,
                not_after: 1_790_000_000,
            },
        }
    }

    #[test]
    fn exhaustive_inclusion_and_consistency_proofs_across_tree_sizes_1_to_13() {
        let subj = make_dual_signer(10, 20);
        let mut log = KeyTransparencyLog::new("aethel-kt-log-1", "aethel-mainnet-1");

        for seq in 0..13u64 {
            let ev = sample_event(seq, &subj.public_key());
            let bytes = ev.to_canonical_bytes().unwrap();
            assert_eq!(KeyLogEvent::from_canonical_bytes(&bytes).unwrap(), ev);
            log.append(ev).unwrap();
        }

        for size in 1..=13u64 {
            let root = log.root_at(size).unwrap();
            for idx in 0..size {
                let inc = log.prove_inclusion(idx, size).unwrap();
                let leaf = log.events()[idx as usize].leaf_hash().unwrap();
                verify_inclusion_proof(&inc, &leaf, &root).expect("inclusion verifies");

                let mut tampered_leaf = leaf;
                tampered_leaf[0] ^= 0xFF;
                assert!(verify_inclusion_proof(&inc, &tampered_leaf, &root).is_err());
            }
        }

        for first in 0..=13u64 {
            let first_root = log.root_at(first).unwrap();
            for second in first..=13u64 {
                let second_root = log.root_at(second).unwrap();
                let cons = log.prove_consistency(first, second).unwrap();
                verify_consistency_proof(&cons, &first_root, &second_root)
                    .expect("consistency verifies");
            }
        }
    }

    #[test]
    fn witnessed_sth_and_client_verifier_reject_rollback_split_view_and_quorum_shortfall() {
        let authority = make_dual_signer(101, 202);
        let subject = make_dual_signer(303, 404);
        let mut rng_w1 = StdRng::seed_from_u64(505);
        let mut rng_w2 = StdRng::seed_from_u64(606);
        let witness_1 = PqcSigner::generate(SigAlgorithm::MlDsa65, &mut rng_w1).unwrap();
        let witness_2 = PqcSigner::generate(SigAlgorithm::SlhDsaShake192f, &mut rng_w2).unwrap();

        let mut log = KeyTransparencyLog::new("aethel-kt-1", "aethel-mainnet-1");
        for seq in 0..3u64 {
            log.append(sample_event(seq, &subject.public_key()))
                .unwrap();
        }

        // STH at size 3 with 2-of-2 witness quorum
        let mut sth_3 = log
            .sign_tree_head(&authority, 1, 3, 1_760_000_100)
            .expect("sign STH 3");
        sth_3
            .add_witness_cosignature("witness-1", &witness_1)
            .unwrap();

        let mut client = ClientLogVerifier::new(
            "aethel-kt-1",
            "aethel-mainnet-1",
            authority.public_key(),
            alloc::vec![
                (String::from("witness-1"), witness_1.public_key()),
                (String::from("witness-2"), witness_2.public_key()),
            ],
            2,
            DualPolicy::PureShakeLevel3,
        )
        .unwrap();

        // Only 1 witness cosignature when 2 are required -> rejected!
        assert!(client.update_checkpoint(sth_3.clone(), None).is_err());

        // Add 2nd independent witness cosignature -> accepted!
        sth_3
            .add_witness_cosignature("witness-2", &witness_2)
            .unwrap();
        let sth_bytes = sth_3.to_bytes().unwrap();
        let decoded_sth_3 = SignedTreeHead::from_bytes(&sth_bytes).unwrap();
        client.update_checkpoint(decoded_sth_3, None).unwrap();

        // Verify inclusion of event #1
        let inc_1 = log.prove_inclusion(1, 3).unwrap();
        client
            .verify_event_inclusion(&log.events()[1], &inc_1)
            .expect("event #1 verified");

        // Rollback attack (STH at size 2) -> rejected with TransparencyRollback!
        let mut sth_2 = log.sign_tree_head(&authority, 1, 2, 1_760_000_101).unwrap();
        sth_2
            .add_witness_cosignature("witness-1", &witness_1)
            .unwrap();
        sth_2
            .add_witness_cosignature("witness-2", &witness_2)
            .unwrap();
        assert!(matches!(
            client.update_checkpoint(sth_2, None),
            Err(CertError::TransparencyRollback { .. })
        ));

        // Split-view / equivocation attack (divergent log at size 3, or divergent log advancing to size 5)
        let mut forked_log = KeyTransparencyLog::new("aethel-kt-1", "aethel-mainnet-1");
        forked_log
            .append(sample_event(0, &subject.public_key()))
            .unwrap();
        forked_log
            .append(sample_event(1, &subject.public_key()))
            .unwrap();
        // Diverge at index 2!
        let mut alt_ev2 = sample_event(2, &subject.public_key());
        alt_ev2.timestamp += 999;
        forked_log.append(alt_ev2).unwrap();

        let mut forked_sth_3 = forked_log
            .sign_tree_head(&authority, 1, 3, 1_760_000_200)
            .unwrap();
        forked_sth_3
            .add_witness_cosignature("witness-1", &witness_1)
            .unwrap();
        forked_sth_3
            .add_witness_cosignature("witness-2", &witness_2)
            .unwrap();
        assert!(matches!(
            client.update_checkpoint(forked_sth_3, None),
            Err(CertError::TransparencySplitView(_))
        ));

        // Honest append to size 5 with consistency proof -> accepted!
        log.append(sample_event(3, &subject.public_key())).unwrap();
        log.append(sample_event(4, &subject.public_key())).unwrap();
        let mut sth_5 = log.sign_tree_head(&authority, 2, 5, 1_760_000_300).unwrap();
        sth_5
            .add_witness_cosignature("witness-1", &witness_1)
            .unwrap();
        sth_5
            .add_witness_cosignature("witness-2", &witness_2)
            .unwrap();
        let cons_3_to_5 = log.prove_consistency(3, 5).unwrap();
        client
            .update_checkpoint(sth_5, Some(&cons_3_to_5))
            .expect("honest append with consistency proof succeeds");
    }
}
