//! Certificate identity claims, key usages, CA constraints, and native `0x307` ecosystem
//! capability scopes (`erand-nats` Sentinel tunnels and `witan` validator gossip meshes).

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{CanonicalReader, CanonicalWriter, MAX_COLLECTION_ITEMS};
use crate::error::{CertError, CertResult};

/// Maximum length in bytes of a single identity or SAN string field.
pub const MAX_CLAIM_STR_LEN: usize = 1_024;

/// Subject or Issuer identity record inside a `PqcCert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectIdentity {
    /// Human/service common name (e.g., `"validator-01.mainnet.0x307"` or `"0x307 Root PQC CA"`).
    pub common_name: String,
    /// Optional logical node / validator / Sentinel identifier (e.g., `"val-alpha-01"`).
    pub node_id: Option<String>,
    /// Optional W3C DID or Multikey URI (e.g., `"did:key:z..."`).
    pub did: Option<String>,
    /// Optional organization / network operator label.
    pub organization: Option<String>,
}

impl SubjectIdentity {
    /// Creates a minimal `SubjectIdentity` with a `common_name`.
    pub fn new(common_name: impl Into<String>) -> Self {
        Self {
            common_name: common_name.into(),
            node_id: None,
            did: None,
            organization: None,
        }
    }

    /// Builder: sets `node_id`.
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = Some(node_id.into());
        self
    }

    /// Builder: sets `did`.
    pub fn with_did(mut self, did: impl Into<String>) -> Self {
        self.did = Some(did.into());
        self
    }

    /// Builder: sets `organization`.
    pub fn with_organization(mut self, org: impl Into<String>) -> Self {
        self.organization = Some(org.into());
        self
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        if self.common_name.is_empty() {
            return Err(CertError::InvalidCertificate(String::from(
                "SubjectIdentity.common_name must not be empty",
            )));
        }
        w.write_str(&self.common_name)?;
        w.write_opt(self.node_id.as_ref(), |w, s| w.write_str(s))?;
        w.write_opt(self.did.as_ref(), |w, s| w.write_str(s))?;
        w.write_opt(self.organization.as_ref(), |w, s| w.write_str(s))
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        let common_name = r.read_str(MAX_CLAIM_STR_LEN)?;
        if common_name.is_empty() {
            return Err(CertError::Codec(String::from(
                "SubjectIdentity.common_name cannot be empty",
            )));
        }
        let node_id = r.read_opt(|r| r.read_str(MAX_CLAIM_STR_LEN))?;
        let did = r.read_opt(|r| r.read_str(MAX_CLAIM_STR_LEN))?;
        let organization = r.read_opt(|r| r.read_str(MAX_CLAIM_STR_LEN))?;
        Ok(Self {
            common_name,
            node_id,
            did,
            organization,
        })
    }
}

/// Subject Alternative Name (SAN) endpoint bindings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EndpointSan {
    /// DNS hostname or single-label wildcard (e.g., `"sentinel-1.mesh.0x307"` or `"*.mesh.0x307"`).
    Dns(String),
    /// IPv4 or IPv6 literal string (e.g., `"127.0.0.1"` or `"::1"`).
    IpAddress(String),
    /// Service / workload URI (e.g., `"pqc://0x307/mainnet/sentinel/us-west-1"`).
    Uri(String),
    /// Blockchain validator or mesh peer identifier.
    ValidatorId(String),
}

impl EndpointSan {
    /// Checks whether a DNS hostname matches a `Dns` SAN entry (supporting single-level `*.example.com`).
    pub fn matches_dns(&self, target_host: &str) -> bool {
        match self {
            Self::Dns(pattern) => dns_matches(pattern, target_host),
            _ => false,
        }
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        match self {
            Self::Dns(s) => {
                w.write_u8(0x01);
                w.write_str(s)
            }
            Self::IpAddress(s) => {
                w.write_u8(0x02);
                w.write_str(s)
            }
            Self::Uri(s) => {
                w.write_u8(0x03);
                w.write_str(s)
            }
            Self::ValidatorId(s) => {
                w.write_u8(0x04);
                w.write_str(s)
            }
        }
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        match r.read_u8()? {
            0x01 => Ok(Self::Dns(r.read_str(MAX_CLAIM_STR_LEN)?)),
            0x02 => Ok(Self::IpAddress(r.read_str(MAX_CLAIM_STR_LEN)?)),
            0x03 => Ok(Self::Uri(r.read_str(MAX_CLAIM_STR_LEN)?)),
            0x04 => Ok(Self::ValidatorId(r.read_str(MAX_CLAIM_STR_LEN)?)),
            tag => Err(CertError::Codec(alloc::format!(
                "unknown EndpointSan tag: 0x{tag:02x}"
            ))),
        }
    }
}

/// Matches a DNS hostname against an exact name or a single-leftmost-label wildcard (`*.suffix`).
pub fn dns_matches(pattern: &str, hostname: &str) -> bool {
    let pat = pattern.trim_end_matches('.');
    let host = hostname.trim_end_matches('.');
    if pat.is_empty() || host.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() || !suffix.contains('.') {
            return false;
        }
        if let Some((left, rest)) = host.split_once('.') {
            return !left.is_empty() && rest.eq_ignore_ascii_case(suffix);
        }
        false
    } else {
        pat.eq_ignore_ascii_case(host)
    }
}

/// Bitmask of authorized cryptographic and protocol operations for a `PqcCert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyUsage(pub u16);

impl KeyUsage {
    /// Authorized to sign subordinate certificates (`is_ca` required).
    pub const CERT_SIGN: u16 = 1 << 0;
    /// Authorized to sign `SignedRevocationRecord`s / CRLs.
    pub const CRL_SIGN: u16 = 1 << 1;
    /// Authorized to prove possession in transport handshakes (PQ-TAP / TLS).
    pub const HANDSHAKE_SIGN: u16 = 1 << 2;
    /// Authorized to receive static ML-KEM encapsulations (KEMTLS / sealed boxes).
    pub const KEM_ENCAPSULATE: u16 = 1 << 3;
    /// Authorized to act as a server / listener endpoint.
    pub const SERVER_AUTH: u16 = 1 << 4;
    /// Authorized to act as a client / initiator endpoint.
    pub const CLIENT_AUTH: u16 = 1 << 5;
    /// Authorized to terminate `erand-nats` Sentinel tunnels.
    pub const SENTINEL_TERMINATE: u16 = 1 << 6;
    /// Authorized to sign & relay `witan` gossip protocol envelopes.
    pub const GOSSIP_AUTH: u16 = 1 << 7;
    /// Authorized to co-sign `ValidatorRoster` bundles.
    pub const ROSTER_SIGN: u16 = 1 << 8;

    /// Standard CA key usage (`CERT_SIGN | CRL_SIGN | ROSTER_SIGN`).
    pub const fn ca_default() -> Self {
        Self(Self::CERT_SIGN | Self::CRL_SIGN | Self::ROSTER_SIGN)
    }

    /// Standard mutual-auth transport + KEM leaf usage.
    pub const fn mutual_transport_leaf() -> Self {
        Self(Self::HANDSHAKE_SIGN | Self::KEM_ENCAPSULATE | Self::SERVER_AUTH | Self::CLIENT_AUTH)
    }

    /// Full validator & gossip node leaf usage.
    pub const fn validator_leaf() -> Self {
        Self(
            Self::HANDSHAKE_SIGN
                | Self::KEM_ENCAPSULATE
                | Self::SERVER_AUTH
                | Self::CLIENT_AUTH
                | Self::GOSSIP_AUTH,
        )
    }

    /// Pinned Sentinel tunnel boundary leaf usage.
    pub const fn sentinel_leaf() -> Self {
        Self(
            Self::HANDSHAKE_SIGN
                | Self::KEM_ENCAPSULATE
                | Self::SERVER_AUTH
                | Self::CLIENT_AUTH
                | Self::SENTINEL_TERMINATE,
        )
    }

    /// Checks if all flag bits in `mask` are present.
    pub const fn contains(self, mask: u16) -> bool {
        (self.0 & mask) == mask
    }
}

/// CA hierarchy constraints (`is_ca` and optional maximum intermediate path depth).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicConstraints {
    /// Whether this certificate may issue child certificates.
    pub is_ca: bool,
    /// Maximum number of non-self-issued intermediate CA certificates that may follow
    /// this certificate in a valid certification path (`0` = may only issue end-entity leaves).
    pub max_path_len: Option<u8>,
}

impl BasicConstraints {
    /// End-entity leaf certificate (`is_ca = false`).
    pub const fn leaf() -> Self {
        Self {
            is_ca: false,
            max_path_len: None,
        }
    }

    /// CA certificate with an optional path length bound.
    pub const fn ca(max_path_len: Option<u8>) -> Self {
        Self {
            is_ca: true,
            max_path_len,
        }
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        if !self.is_ca && self.max_path_len.is_some() {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "non-CA leaf certificate cannot set max_path_len",
            )));
        }
        w.write_bool(self.is_ca);
        w.write_opt(self.max_path_len.as_ref(), |w, &d| {
            w.write_u8(d);
            Ok(())
        })
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        let is_ca = r.read_bool()?;
        let max_path_len = r.read_opt(|r| r.read_u8())?;
        if !is_ca && max_path_len.is_some() {
            return Err(CertError::BasicConstraintsViolation(String::from(
                "decoded leaf certificate with max_path_len",
            )));
        }
        Ok(Self {
            is_ca,
            max_path_len,
        })
    }
}

/// Hierarchical CA name & namespace constraints enforced across all subordinate certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameConstraints {
    /// If non-empty, subordinate DNS SANs must match one of these domain suffixes (e.g., `".mesh.0x307"` or `"mesh.0x307"`).
    pub permitted_dns_domains: Vec<String>,
    /// If non-empty, subordinate URI SANs must begin with one of these prefixes (e.g., `"pqc://0x307/mainnet/"`).
    pub permitted_uri_prefixes: Vec<String>,
    /// If non-empty, subordinate `WitanGossipScope::network_id` must be in this set.
    pub permitted_network_ids: Vec<String>,
}

impl NameConstraints {
    /// Returns `true` if no constraints are configured.
    pub fn is_empty(&self) -> bool {
        self.permitted_dns_domains.is_empty()
            && self.permitted_uri_prefixes.is_empty()
            && self.permitted_network_ids.is_empty()
    }

    /// Checks a subordinate certificate's SANs and optional gossip scope against these constraints.
    pub fn validate_subordinate(
        &self,
        sans: &[EndpointSan],
        gossip: Option<&WitanGossipScope>,
    ) -> CertResult<()> {
        if !self.permitted_dns_domains.is_empty() {
            for san in sans {
                if let EndpointSan::Dns(host) = san {
                    let h = host.trim_start_matches("*.").trim_end_matches('.');
                    let ok = self.permitted_dns_domains.iter().any(|dom| {
                        let d = dom.trim_start_matches('.').trim_end_matches('.');
                        h.eq_ignore_ascii_case(d)
                            || (h.len() > d.len()
                                && h.as_bytes()[h.len() - d.len() - 1] == b'.'
                                && h[h.len() - d.len()..].eq_ignore_ascii_case(d))
                    });
                    if !ok {
                        return Err(CertError::ScopeViolation(alloc::format!(
                            "DNS SAN '{host}' violates CA permitted_dns_domains"
                        )));
                    }
                }
            }
        }

        if !self.permitted_uri_prefixes.is_empty() {
            for san in sans {
                if let EndpointSan::Uri(uri) = san {
                    let ok = self
                        .permitted_uri_prefixes
                        .iter()
                        .any(|prefix| uri.starts_with(prefix.as_str()));
                    if !ok {
                        return Err(CertError::ScopeViolation(alloc::format!(
                            "URI SAN '{uri}' violates CA permitted_uri_prefixes"
                        )));
                    }
                }
            }
        }

        if !self.permitted_network_ids.is_empty() {
            if let Some(g) = gossip {
                if !self
                    .permitted_network_ids
                    .iter()
                    .any(|net| net == &g.network_id)
                {
                    return Err(CertError::ScopeViolation(alloc::format!(
                        "Witan network_id '{}' violates CA permitted_network_ids",
                        g.network_id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_vec(&self.permitted_dns_domains, |w, s| w.write_str(s))?;
        w.write_vec(&self.permitted_uri_prefixes, |w, s| w.write_str(s))?;
        w.write_vec(&self.permitted_network_ids, |w, s| w.write_str(s))
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        let permitted_dns_domains =
            r.read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?;
        let permitted_uri_prefixes =
            r.read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?;
        let permitted_network_ids =
            r.read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?;
        Ok(Self {
            permitted_dns_domains,
            permitted_uri_prefixes,
            permitted_network_ids,
        })
    }
}

/// First-class `erand-nats` + Sentinel tunnel boundary scope embedded inside a `PqcCert` or `RosterMember`.
///
/// Models the architecture where remote PQC authentication terminates at a pinned Sentinel
/// tunnel while the colocated NATS broker remains isolated on a local loopback/UDS socket
/// with scoped publish/subscribe permissions derived from the verified peer certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelScope {
    /// Sentinel boundary identifier (e.g., `"sentinel-us-east-01"`).
    pub sentinel_id: String,
    /// Allowed peer validator IDs (`"*"` permits any roster-verified validator).
    pub allowed_validator_ids: Vec<String>,
    /// Permitted NATS publish subjects (supports NATS `*` single-token and `>` tail wildcards).
    pub nats_publish_allow: Vec<String>,
    /// Permitted NATS subscribe subjects (supports NATS `*` single-token and `>` tail wildcards).
    pub nats_subscribe_allow: Vec<String>,
    /// Require the downstream broker hop to remain isolated on loopback / Unix domain socket.
    pub require_isolated_local_broker: bool,
}

impl SentinelScope {
    /// Checks whether publishing to `subject` is permitted by `nats_publish_allow`.
    pub fn can_publish(&self, subject: &str) -> bool {
        self.nats_publish_allow
            .iter()
            .any(|pat| nats_subject_matches(pat, subject))
    }

    /// Checks whether subscribing to `subject` is permitted by `nats_subscribe_allow`.
    pub fn can_subscribe(&self, subject: &str) -> bool {
        self.nats_subscribe_allow
            .iter()
            .any(|pat| nats_subject_matches(pat, subject))
    }

    /// Checks whether `validator_id` is authorized to traverse this Sentinel tunnel.
    pub fn allows_validator(&self, validator_id: &str) -> bool {
        self.allowed_validator_ids
            .iter()
            .any(|v| v == "*" || v == validator_id)
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_str(&self.sentinel_id)?;
        w.write_vec(&self.allowed_validator_ids, |w, s| w.write_str(s))?;
        w.write_vec(&self.nats_publish_allow, |w, s| w.write_str(s))?;
        w.write_vec(&self.nats_subscribe_allow, |w, s| w.write_str(s))?;
        w.write_bool(self.require_isolated_local_broker);
        Ok(())
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        Ok(Self {
            sentinel_id: r.read_str(MAX_CLAIM_STR_LEN)?,
            allowed_validator_ids: r
                .read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?,
            nats_publish_allow: r
                .read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?,
            nats_subscribe_allow: r
                .read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?,
            require_isolated_local_broker: r.read_bool()?,
        })
    }
}

/// NATS subject wildcard matcher (`*` matches one non-empty token; `>` matches one or more trailing tokens).
pub fn nats_subject_matches(pattern: &str, subject: &str) -> bool {
    if pattern.is_empty() || subject.is_empty() {
        return false;
    }
    let pat_tokens: Vec<&str> = pattern.split('.').collect();
    let sub_tokens: Vec<&str> = subject.split('.').collect();
    if pat_tokens.iter().any(|t| t.is_empty()) || sub_tokens.iter().any(|t| t.is_empty()) {
        return false;
    }

    for (i, &p) in pat_tokens.iter().enumerate() {
        if p == ">" {
            // `>` must be the final token in the pattern and match >= 1 remaining subject tokens
            return i + 1 == pat_tokens.len() && i < sub_tokens.len();
        }
        let Some(&s) = sub_tokens.get(i) else {
            return false;
        };
        if p != "*" && p != s {
            return false;
        }
    }
    pat_tokens.len() == sub_tokens.len()
}

/// Role of a node inside a `witan` post-quantum blockchain gossip mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GossipRole {
    /// Consensus block producer & quorum voter.
    Validator,
    /// Authenticated Sentinel boundary / ingress relay.
    Sentinel,
    /// Gossip relay / archive observer (non-voting).
    Relay,
}

impl GossipRole {
    fn to_u8(self) -> u8 {
        match self {
            Self::Validator => 1,
            Self::Sentinel => 2,
            Self::Relay => 3,
        }
    }

    fn from_u8(v: u8) -> CertResult<Self> {
        match v {
            1 => Ok(Self::Validator),
            2 => Ok(Self::Sentinel),
            3 => Ok(Self::Relay),
            _ => Err(CertError::Codec(alloc::format!(
                "unknown GossipRole tag: {v}"
            ))),
        }
    }
}

/// First-class `witan` PQC gossip protocol capability scope bound inside a `PqcCert` or `RosterMember`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitanGossipScope {
    /// Chain / gossip network identifier (e.g., `"0x307-mainnet-1"`).
    pub network_id: String,
    /// Active consensus / validator set epoch.
    pub epoch: u64,
    /// Node role in the gossip mesh.
    pub role: GossipRole,
    /// Consensus / quorum voting weight (`0` for non-voting relays).
    pub quorum_weight: u32,
    /// Allowed gossip topic channels (e.g., `["blocks", "consensus.votes", "mempool.tx"]`).
    pub allowed_topics: Vec<String>,
}

impl WitanGossipScope {
    /// Checks whether the peer is authorized on `network_id` and `topic`.
    pub fn allows_topic(&self, network_id: &str, topic: &str) -> bool {
        self.network_id == network_id
            && (self.allowed_topics.iter().any(|t| t == "*" || t == topic))
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_str(&self.network_id)?;
        w.write_u64(self.epoch);
        w.write_u8(self.role.to_u8());
        w.write_u32(self.quorum_weight);
        w.write_vec(&self.allowed_topics, |w, s| w.write_str(s))
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        Ok(Self {
            network_id: r.read_str(MAX_CLAIM_STR_LEN)?,
            epoch: r.read_u64()?,
            role: GossipRole::from_u8(r.read_u8()?)?,
            quorum_weight: r.read_u32()?,
            allowed_topics: r.read_vec(MAX_COLLECTION_ITEMS, |r| r.read_str(MAX_CLAIM_STR_LEN))?,
        })
    }
}

/// Custom authenticated key-value extension inside a `TbsPqcCert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomExtension {
    /// Namespaced extension identifier (e.g., `"0x307.aethel.vault_policy"`).
    pub id: String,
    /// If `true`, verifiers that do not explicitly recognize `id` must reject the certificate.
    pub critical: bool,
    /// Opaque extension payload bytes.
    pub value: Vec<u8>,
}

impl CustomExtension {
    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        w.write_str(&self.id)?;
        w.write_bool(self.critical);
        w.write_bytes(&self.value)
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        Ok(Self {
            id: r.read_str(MAX_CLAIM_STR_LEN)?,
            critical: r.read_bool()?,
            value: r.read_bytes(65_536)?,
        })
    }
}

/// First-class compliance & regulatory audit capability scope bound into a `DualPqcCert`
/// (authorizing an app audit logger or independent legal/financial regulator escrow key on `aethel-chain`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceAuditScope {
    /// Application identifier (e.g., `"newztr"`, `"quebz"`, `"3gu5"`, `"aethel-signin"`).
    pub app_id: String,
    /// Target blockchain / network identifier (e.g., `"AETHEL_foundation1-v3_BLOCKS"` or genesis hex).
    pub chain_network: String,
    /// Whether this certificate is authorized to act as an independent regulator escrow recipient.
    pub regulator_escrow: bool,
    /// Allowed compliance audit route (e.g., `"private_record"` or `"audit"`).
    pub allowed_route: String,
}

impl ComplianceAuditScope {
    /// Creates a new `ComplianceAuditScope` for an application audit logger.
    pub fn new_app_logger(
        app_id: impl Into<String>,
        chain_network: impl Into<String>,
        allowed_route: impl Into<String>,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            chain_network: chain_network.into(),
            regulator_escrow: false,
            allowed_route: allowed_route.into(),
        }
    }

    /// Creates a new `ComplianceAuditScope` for an independent legal/financial regulator escrow key.
    pub fn new_regulator_escrow(
        auditor_id: impl Into<String>,
        chain_network: impl Into<String>,
        allowed_route: impl Into<String>,
    ) -> Self {
        Self {
            app_id: auditor_id.into(),
            chain_network: chain_network.into(),
            regulator_escrow: true,
            allowed_route: allowed_route.into(),
        }
    }

    /// Canonical binary encoding.
    pub fn encode(&self, w: &mut CanonicalWriter) -> CertResult<()> {
        if self.app_id.is_empty() || self.allowed_route.is_empty() {
            return Err(CertError::InvalidCertificate(String::from(
                "ComplianceAuditScope app_id and allowed_route must be non-empty",
            )));
        }
        w.write_str(&self.app_id)?;
        w.write_str(&self.chain_network)?;
        w.write_bool(self.regulator_escrow);
        w.write_str(&self.allowed_route)
    }

    /// Canonical binary decoding.
    pub fn decode(r: &mut CanonicalReader<'_>) -> CertResult<Self> {
        Ok(Self {
            app_id: r.read_str(MAX_CLAIM_STR_LEN)?,
            chain_network: r.read_str(MAX_CLAIM_STR_LEN)?,
            regulator_escrow: r.read_bool()?,
            allowed_route: r.read_str(MAX_CLAIM_STR_LEN)?,
        })
    }
}
