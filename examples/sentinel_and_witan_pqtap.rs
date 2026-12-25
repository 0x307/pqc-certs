//! Runnable walkthrough demonstrating `pqc-certs` pure Post-Quantum certificates,
//! Pinned Sentinel trust, `witan` Dual-Signed Validator Roster authentication,
//! `StandalonePopProof` challenge signing, and RFC 9881 X.509v3 / PKCS#8 PEM bridging.

use pqc_certs::x509::X509PqcCert;
use pqc_certs::{
    EndpointSan, GossipRole, KeyUsage, PqcCertBuilder, PqcKemKeypair, PqcSigner, PurePqcPolicy,
    RevocationRegistry, RosterMember, SentinelScope, SerialNumber, StandalonePopProof,
    SubjectIdentity, TrustVerifier, ValidatorRoster, ValidityWindow, WitanGossipScope,
};
use rand::rngs::OsRng;

fn main() {
    let policy = PurePqcPolicy::strict_module_lattice_level3();
    let now_unix: u64 = 1_796_800_000;
    let epoch: u64 = 101;
    let validity = ValidityWindow::new(now_unix - 60, now_unix + 86_400)
        .unwrap()
        .with_epoch(epoch);

    // 1. Two independent post-quantum authorities co-sign a Dual-Signed (2-of-2) Validator Roster
    let gov_authority = PqcSigner::generate_ml_dsa_65(&mut OsRng).unwrap();
    let sentinel_authority = PqcSigner::generate_ml_dsa_65(&mut OsRng).unwrap();

    // 2. Generate Validator ("erand-val-01") & Pinned Sentinel ("sentinel-edge-01") identities
    let validator_sig = PqcSigner::generate_ml_dsa_65(&mut OsRng).unwrap();
    let validator_kem = PqcKemKeypair::generate_ml_kem_768(&mut OsRng).unwrap();

    let sentinel_sig = PqcSigner::generate_ml_dsa_65(&mut OsRng).unwrap();
    let sentinel_kem = PqcKemKeypair::generate_ml_kem_768(&mut OsRng).unwrap();
    let sentinel_pin = sentinel_sig.fingerprint();

    let sentinel_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut OsRng),
        SubjectIdentity::new("sentinel-edge-01.mesh.0x307").with_node_id("sentinel-edge-01"),
        sentinel_sig.public_key(),
        validity,
    )
    .with_kem_public_key(sentinel_kem.public_key())
    .with_key_usage(KeyUsage::sentinel_leaf())
    .add_san(EndpointSan::Dns("sentinel-edge-01.mesh.0x307".into()))
    .with_sentinel_scope(SentinelScope {
        sentinel_id: "sentinel-edge-01".into(),
        allowed_validator_ids: vec!["erand-val-01".into()],
        nats_publish_allow: vec!["erand.validator.*".into(), "witan.gossip.>".into()],
        nats_subscribe_allow: vec!["erand.inbox.erand-val-01.>".into(), "witan.gossip.>".into()],
        require_isolated_local_broker: true,
    })
    .build_self_signed(&sentinel_sig, &policy)
    .unwrap();

    let validator_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut OsRng),
        SubjectIdentity::new("erand-val-01").with_node_id("erand-val-01"),
        validator_sig.public_key(),
        validity,
    )
    .with_kem_public_key(validator_kem.public_key())
    .with_key_usage(KeyUsage::validator_leaf())
    .build_self_signed(&validator_sig, &policy)
    .unwrap();

    let roster = ValidatorRoster::new_dual_signed(
        "0x307-mainnet",
        epoch,
        validity,
        &gov_authority,
        &sentinel_authority,
        vec![
            RosterMember::new("erand-val-01", validator_sig.public_key())
                .with_kem_public_key(validator_kem.public_key())
                .with_witan_gossip_scope(WitanGossipScope {
                    network_id: "0x307-mainnet".into(),
                    epoch,
                    role: GossipRole::Validator,
                    quorum_weight: 100,
                    allowed_topics: vec!["blocks".into(), "consensus.votes".into()],
                }),
        ],
    )
    .unwrap();

    // 3. Configure fail-closed trust boundaries
    let rev = RevocationRegistry::new_initialized(
        [
            gov_authority.fingerprint(),
            sentinel_authority.fingerprint(),
        ],
        now_unix + 3600,
    );

    let mut validator_trust =
        TrustVerifier::new(policy.clone()).with_fail_closed_revocation(rev.clone());
    validator_trust.add_pinned_key(sentinel_pin);

    let mut sentinel_trust = TrustVerifier::new(policy.clone()).with_fail_closed_revocation(rev);
    sentinel_trust
        .set_verified_roster(
            roster,
            now_unix,
            Some(epoch),
            Some(&[
                gov_authority.fingerprint(),
                sentinel_authority.fingerprint(),
            ]),
        )
        .unwrap();

    // 4. Verify peer trust provenance and Standalone Proof-of-Possession
    let verified_sentinel = validator_trust
        .verify_peer(&sentinel_cert, &[], now_unix, Some(epoch))
        .unwrap();
    let verified_validator = sentinel_trust
        .verify_peer(&validator_cert, &[], now_unix, Some(epoch))
        .unwrap();

    let challenge = [0x42u8; 32];
    let pop = StandalonePopProof::prove(
        &mut OsRng,
        &validator_cert,
        &validator_sig,
        "erand.sentinel.vst2",
        challenge.to_vec(),
    )
    .unwrap();
    pop.verify(&validator_cert, "erand.sentinel.vst2", &challenge, &policy)
        .unwrap();

    // 5. Bridge to RFC 9881 X.509v3 PEM & PKCS#8 PEM
    let x509_pem = X509PqcCert::issue(&sentinel_cert.tbs, &sentinel_sig, &policy)
        .unwrap()
        .to_pem()
        .unwrap();
    let pkcs8_pem = sentinel_sig.to_pkcs8_pem().unwrap();
    assert!(x509_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(pkcs8_pem.starts_with("-----BEGIN PRIVATE KEY-----"));

    println!(
        "pqc-certs trust & X.509/PKCS#8 bridge verified!\n  Sentinel provenance: {:?}\n  Validator provenance: {:?}",
        verified_sentinel.provenance, verified_validator.provenance
    );
}
