//! Comprehensive integration & adversarial test suite for `pqc-certs`.

use pqc_certs::x509::X509PqcCert;
use pqc_certs::{
    CertError, CustomExtension, EndpointSan, GossipRole, KeyUsage, NameConstraints, PqcCert,
    PqcCertBuilder, PqcKemKeypair, PqcSigner, PurePqcPolicy, RevocationReason, RevocationRegistry,
    RosterMember, SerialNumber, SignedRevocationRecord, StandalonePopProof, SubjectIdentity,
    TbsRoster, TrustProvenance, TrustVerifier, ValidatorRoster, ValidityWindow, WitanGossipScope,
};
use pqc_kem::types::{KemAlgorithm, KemPublicKey};
use pqc_sig::types::SigAlgorithm;
use rand::rngs::StdRng;
use rand::SeedableRng;

const NOW: u64 = 1_796_800_000;

fn test_rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

#[test]
fn pure_pqc_policy_rejects_classical_hybrids_and_weak_levels() {
    let mut rng = test_rng(1);
    let policy = PurePqcPolicy::level3_default();

    // Reject HybridX25519MlKem768 and XWing at generation and policy boundaries
    assert!(matches!(
        PqcKemKeypair::generate(KemAlgorithm::HybridX25519MlKem768, &mut rng),
        Err(CertError::ClassicalOrHybridRejected(_))
    ));
    assert!(matches!(
        PqcKemKeypair::generate(KemAlgorithm::XWing, &mut rng),
        Err(CertError::ClassicalOrHybridRejected(_))
    ));

    let fake_hybrid_pk = KemPublicKey::new(KemAlgorithm::XWing, vec![0u8; 1216]);
    assert!(matches!(
        policy.check_kem_public_key(&fake_hybrid_pk),
        Err(CertError::ClassicalOrHybridRejected(_))
    ));

    // Reject Level 2 ML-DSA-44 and Level 1 ML-KEM-512 when Level 3 floor is active
    let dsa44 = PqcSigner::generate(SigAlgorithm::MlDsa44, &mut rng).unwrap();
    assert!(matches!(
        policy.check_sig_public_key(&dsa44.public_key()),
        Err(CertError::SecurityLevelTooLow { .. })
    ));

    let kem512 = PqcKemKeypair::generate(KemAlgorithm::MlKem512, &mut rng).unwrap();
    assert!(matches!(
        policy.check_kem_public_key(&kem512.public_key()),
        Err(CertError::SecurityLevelTooLow { .. })
    ));

    // Level 3 ML-DSA-65 + ML-KEM-768 pass
    let dsa65 = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let kem768 = PqcKemKeypair::generate_ml_kem_768(&mut rng).unwrap();
    policy.check_sig_public_key(&dsa65.public_key()).unwrap();
    policy.check_kem_public_key(&kem768.public_key()).unwrap();
}

#[test]
fn canonical_wire_pem_json_roundtrip_and_tamper_rejection() {
    let mut rng = test_rng(2);
    let policy = PurePqcPolicy::level3_default();
    let signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let kem = PqcKemKeypair::generate_ml_kem_768(&mut rng).unwrap();
    let validity = ValidityWindow::new(NOW - 60, NOW + 3600)
        .unwrap()
        .with_epoch(42);

    let cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("val-01.mesh.0x307")
            .with_node_id("val-01")
            .with_organization("0x307"),
        signer.public_key(),
        validity,
    )
    .with_kem_public_key(kem.public_key())
    .add_san(EndpointSan::Dns("val-01.mesh.0x307".into()))
    .build_self_signed(&signer, &policy)
    .unwrap();

    // Canonical binary roundtrip
    let wire = cert.to_canonical_bytes().unwrap();
    let decoded = PqcCert::from_canonical_bytes(&wire).unwrap();
    assert_eq!(cert, decoded);
    decoded.verify_signature_only(&policy).unwrap();

    // Trailing byte injection must fail canonical decoder
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert!(matches!(
        PqcCert::from_canonical_bytes(&trailing),
        Err(CertError::Codec(_))
    ));

    // PEM roundtrip
    let pem = cert.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PQC CERTIFICATE-----"));
    let from_pem = PqcCert::from_pem(&pem).unwrap();
    assert_eq!(cert, from_pem);

    // JSON roundtrip
    let json = cert.to_json().unwrap();
    let from_json = PqcCert::from_json(&json).unwrap();
    assert_eq!(cert, from_json);

    // Tampering with TBS common_name invalidates ML-DSA-65 signature
    let mut tampered = cert.clone();
    tampered.tbs.subject.common_name = "attacker.mesh.0x307".into();
    assert!(tampered.verify_signature_only(&policy).is_err());

    // Unrecognized critical extension is rejected by TrustVerifier
    let crit_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("crit.mesh.0x307"),
        signer.public_key(),
        validity,
    )
    .add_custom_extension(CustomExtension {
        id: "0x307.unknown.critical".into(),
        critical: true,
        value: vec![1, 2, 3],
    })
    .build_self_signed(&signer, &policy)
    .unwrap();

    let mut verifier = TrustVerifier::new(policy.clone());
    verifier.add_pinned_key(signer.fingerprint());
    assert!(verifier
        .verify_peer(&crit_cert, &[], NOW, Some(42))
        .is_err());

    let verifier_allowed = verifier.allow_critical_extension("0x307.unknown.critical");
    verifier_allowed
        .verify_peer(&crit_cert, &[], NOW, Some(42))
        .unwrap();
}

#[test]
fn hierarchical_mixed_pqc_ca_chain_pathlen_and_name_constraints() {
    let mut rng = test_rng(3);
    let policy = PurePqcPolicy::level3_default();
    let validity = ValidityWindow::new(NOW - 300, NOW + 86_400).unwrap();

    // Root CA uses stateless hash-based SLH-DSA-SHA2-192f (FIPS 205 Level 3) with max_path_len = 1
    // and NameConstraints restricting subordinates to `.mesh.0x307` and network `0x307-mainnet`.
    let root_signer = PqcSigner::generate(SigAlgorithm::SlhDsaSha2_192f, &mut rng).unwrap();
    let root_id =
        SubjectIdentity::new("0x307 Sovereign SLH-DSA Root CA").with_organization("0x307");
    let root_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        root_id.clone(),
        root_signer.public_key(),
        validity,
    )
    .as_ca(Some(1))
    .with_name_constraints(NameConstraints {
        permitted_dns_domains: vec![".mesh.0x307".into()],
        permitted_uri_prefixes: vec!["pqc://0x307/mainnet/".into()],
        permitted_network_ids: vec!["0x307-mainnet".into()],
    })
    .build_self_signed(&root_signer, &policy)
    .unwrap();

    // Intermediate CA uses lattice ML-DSA-87 (FIPS 204 Level 5) with max_path_len = 0
    let int_signer = PqcSigner::generate(SigAlgorithm::MlDsa87, &mut rng).unwrap();
    let int_id = SubjectIdentity::new("0x307 Validator Issuing CA").with_organization("0x307");
    let int_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        int_id.clone(),
        int_signer.public_key(),
        validity,
    )
    .as_ca(Some(0))
    .build_signed_by(&root_id, Some(&root_cert), &root_signer, &policy)
    .unwrap();

    // Intermediate with max_path_len=0 MUST NOT be able to issue another sub-CA
    let rogue_subca_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let rogue_res = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("Rogue SubCA"),
        rogue_subca_signer.public_key(),
        validity,
    )
    .as_ca(Some(0))
    .build_signed_by(&int_id, Some(&int_cert), &int_signer, &policy);
    assert!(matches!(
        rogue_res,
        Err(CertError::BasicConstraintsViolation(_))
    ));

    // Valid Validator Leaf using ML-DSA-65 + ML-KEM-768 within NameConstraints
    let leaf_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let leaf_kem = PqcKemKeypair::generate_ml_kem_768(&mut rng).unwrap();
    let leaf_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("validator-07.mesh.0x307").with_node_id("val-07"),
        leaf_signer.public_key(),
        validity,
    )
    .with_kem_public_key(leaf_kem.public_key())
    .with_key_usage(KeyUsage::validator_leaf())
    .add_san(EndpointSan::Dns("validator-07.mesh.0x307".into()))
    .add_san(EndpointSan::Uri(
        "pqc://0x307/mainnet/validator/val-07".into(),
    ))
    .with_witan_gossip_scope(WitanGossipScope {
        network_id: "0x307-mainnet".into(),
        epoch: 12,
        role: GossipRole::Validator,
        quorum_weight: 100,
        allowed_topics: vec!["blocks".into(), "consensus.votes".into()],
    })
    .build_signed_by(&int_id, Some(&int_cert), &int_signer, &policy)
    .unwrap();

    let mut verifier = TrustVerifier::new(policy.clone());
    let root_fp = verifier.add_root_ca(root_cert.clone()).unwrap();

    let verified = verifier
        .verify_peer(&leaf_cert, std::slice::from_ref(&int_cert), NOW, None)
        .unwrap();
    assert_eq!(
        verified.provenance,
        TrustProvenance::CaChain {
            root_key_fingerprint: root_fp,
            intermediate_count: 1,
        }
    );
    verified
        .require_dns_name("validator-07.mesh.0x307")
        .unwrap();
    verified
        .require_witan_topic("0x307-mainnet", "blocks")
        .unwrap();

    // Forged leaf outside root CA NameConstraints (even if intermediate had empty NameConstraints)
    // is rejected during chain verification!
    let out_of_scope_leaf = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("rogue.external.org"),
        leaf_signer.public_key(),
        validity,
    )
    .add_san(EndpointSan::Dns("rogue.external.org".into()))
    .build_signed_by(&int_id, None, &int_signer, &policy)
    .unwrap();

    assert!(matches!(
        verifier.verify_peer(&out_of_scope_leaf, &[int_cert], NOW, None),
        Err(CertError::ScopeViolation(_))
    ));
}

#[test]
fn dual_signed_and_bft_quorum_validator_rosters_with_standalone_pop() {
    let mut rng = test_rng(4);
    let policy = PurePqcPolicy::level3_default();
    let validity = ValidityWindow::new(NOW - 60, NOW + 7200)
        .unwrap()
        .with_epoch(99);

    // Authority A (Validator Committee) + Authority B (Sentinel Governance)
    let auth_a = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let auth_b = PqcSigner::generate(SigAlgorithm::MlDsa87, &mut rng).unwrap();

    let val_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let val_kem = PqcKemKeypair::generate_ml_kem_768(&mut rng).unwrap();

    let member = RosterMember::new("erand-val-01", val_signer.public_key())
        .with_kem_public_key(val_kem.public_key())
        .add_endpoint(EndpointSan::ValidatorId("erand-val-01".into()))
        .with_witan_gossip_scope(WitanGossipScope {
            network_id: "0x307-mainnet".into(),
            epoch: 99,
            role: GossipRole::Validator,
            quorum_weight: 50,
            allowed_topics: vec!["*".into()],
        });

    let dual_roster = ValidatorRoster::new_dual_signed(
        "0x307-mainnet",
        99,
        validity,
        &auth_a,
        &auth_b,
        vec![member],
    )
    .unwrap();

    // PEM roundtrip on Dual-Signed Roster
    let roster_pem = dual_roster.to_pem().unwrap();
    let parsed_roster = ValidatorRoster::from_pem(&roster_pem).unwrap();
    parsed_roster
        .verify_dual_signed(
            NOW,
            Some(99),
            auth_a.fingerprint(),
            auth_b.fingerprint(),
            &policy,
        )
        .unwrap();

    // 3-of-4 BFT Quorum Roster test
    let auth_c = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let auth_d = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let tbs_quorum = TbsRoster::new(
        "0x307-mainnet",
        99,
        validity,
        3,
        vec![
            auth_a.public_key(),
            auth_b.public_key(),
            auth_c.public_key(),
            auth_d.public_key(),
        ],
        parsed_roster.tbs.members.clone(),
    )
    .unwrap();
    let mut quorum_roster = ValidatorRoster::new_unsigned(tbs_quorum);
    quorum_roster.add_signature(&auth_a).unwrap();
    quorum_roster.add_signature(&auth_c).unwrap();
    // Only 2 of 3 required -> must fail!
    assert!(matches!(
        quorum_roster.verify_quorum(NOW, Some(99), None, &policy),
        Err(CertError::RosterQuorumFailed(_))
    ));
    // Duplicate signature from auth_a -> must fail!
    assert!(quorum_roster.add_signature(&auth_a).is_err());
    // 3rd distinct signature from auth_d -> passes!
    quorum_roster.add_signature(&auth_d).unwrap();
    quorum_roster
        .verify_quorum(NOW, Some(99), None, &policy)
        .unwrap();

    // Standalone Proof-of-Possession over handshake challenge
    let val_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("erand-val-01").with_node_id("erand-val-01"),
        val_signer.public_key(),
        validity,
    )
    .with_kem_public_key(val_kem.public_key())
    .build_self_signed(&val_signer, &policy)
    .unwrap();

    let challenge = [0x5Au8; 32];
    let pop = StandalonePopProof::prove(
        &mut rng,
        &val_cert,
        &val_signer,
        "erand.sentinel.link.v1",
        challenge.to_vec(),
    )
    .unwrap();
    pop.verify(&val_cert, "erand.sentinel.link.v1", &challenge, &policy)
        .unwrap();
    // Cross-protocol replay rejected
    assert!(pop
        .verify(&val_cert, "witan.gossip.link.v1", &challenge, &policy)
        .is_err());
}

#[test]
fn fail_closed_revocation_blocks_uninitialized_stale_and_revoked_certs() {
    let mut rng = test_rng(6);
    let policy = PurePqcPolicy::level3_default();
    let validity = ValidityWindow::new(NOW - 60, NOW + 3600).unwrap();

    let ca_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let ca_id = SubjectIdentity::new("0x307 Root CA");
    let ca_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        ca_id.clone(),
        ca_signer.public_key(),
        validity,
    )
    .as_ca(Some(0))
    .build_self_signed(&ca_signer, &policy)
    .unwrap();

    let leaf_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let leaf_cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("svc-a.0x307"),
        leaf_signer.public_key(),
        validity,
    )
    .build_signed_by(&ca_id, Some(&ca_cert), &ca_signer, &policy)
    .unwrap();

    // 1. Uninitialized registry MUST fail closed
    let uninit_reg = RevocationRegistry::new_uninitialized();
    let mut verifier_uninit =
        TrustVerifier::new(policy.clone()).with_fail_closed_revocation(uninit_reg);
    verifier_uninit.add_root_ca(ca_cert.clone()).unwrap();
    assert!(matches!(
        verifier_uninit.verify_peer(&leaf_cert, &[], NOW, None),
        Err(CertError::RevocationFailClosed(_))
    ));

    // 2. Stale registry MUST fail closed
    let mut reg = RevocationRegistry::new_initialized([ca_signer.fingerprint()], NOW - 1);
    let mut verifier_stale =
        TrustVerifier::new(policy.clone()).with_fail_closed_revocation(reg.clone());
    verifier_stale.add_root_ca(ca_cert.clone()).unwrap();
    assert!(matches!(
        verifier_stale.verify_peer(&leaf_cert, &[], NOW, None),
        Err(CertError::RevocationFailClosed(_))
    ));

    // 3. Refresh watermark -> passes; ingest revocation -> rejects with CertError::Revoked
    reg.refresh_watermark(NOW + 300);
    let rev_record = SignedRevocationRecord::issue_for_cert(
        &leaf_cert,
        RevocationReason::KeyCompromise,
        NOW,
        1,
        &ca_signer,
    )
    .unwrap();
    let rev_pem = rev_record.to_pem().unwrap();
    let parsed_rev = SignedRevocationRecord::from_pem(&rev_pem).unwrap();
    reg.ingest(&parsed_rev, &policy).unwrap();

    let mut verifier_active = TrustVerifier::new(policy).with_fail_closed_revocation(reg);
    verifier_active.add_root_ca(ca_cert).unwrap();
    assert!(matches!(
        verifier_active.verify_peer(&leaf_cert, &[], NOW, None),
        Err(CertError::Revoked(_))
    ));
}

#[test]
fn rfc9881_pure_pqc_x509_v3_der_pem_chain_and_0x307_capability_roundtrip() {
    let mut rng = test_rng(7);
    let policy = PurePqcPolicy::level3_default();
    let validity = ValidityWindow::new(NOW - 60, NOW + 86_400)
        .unwrap()
        .with_epoch(15);

    let root_signer = PqcSigner::generate(SigAlgorithm::MlDsa87, &mut rng).unwrap();
    let root_id = SubjectIdentity::new("0x307 X509 ML-DSA-87 Root").with_organization("0x307");
    let root_pqc = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        root_id.clone(),
        root_signer.public_key(),
        validity,
    )
    .as_ca(Some(1))
    .with_name_constraints(NameConstraints {
        permitted_dns_domains: vec![".0x307.network".into()],
        permitted_uri_prefixes: vec![],
        permitted_network_ids: vec!["witan-1".into()],
    })
    .build_self_signed(&root_signer, &policy)
    .unwrap();
    let root_x509 = X509PqcCert::issue(&root_pqc.tbs, &root_signer, &policy).unwrap();

    let int_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let int_id = SubjectIdentity::new("0x307 X509 Intermediate CA");
    let int_pqc = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        int_id.clone(),
        int_signer.public_key(),
        validity,
    )
    .as_ca(Some(0))
    .build_signed_by(&root_id, Some(&root_pqc), &root_signer, &policy)
    .unwrap();
    let int_x509 = X509PqcCert::issue(&int_pqc.tbs, &root_signer, &policy).unwrap();

    let leaf_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let leaf_kem = PqcKemKeypair::generate_ml_kem_768(&mut rng).unwrap();
    let leaf_pqc = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("gossip-01.0x307.network").with_node_id("gossip-01"),
        leaf_signer.public_key(),
        validity,
    )
    .with_kem_public_key(leaf_kem.public_key())
    .add_san(EndpointSan::Dns("gossip-01.0x307.network".into()))
    .with_witan_gossip_scope(WitanGossipScope {
        network_id: "witan-1".into(),
        epoch: 15,
        role: GossipRole::Validator,
        quorum_weight: 250,
        allowed_topics: vec!["consensus".into()],
    })
    .build_signed_by(&int_id, Some(&int_pqc), &int_signer, &policy)
    .unwrap();
    let leaf_x509 = X509PqcCert::issue(&leaf_pqc.tbs, &int_signer, &policy).unwrap();

    // Roundtrip standard `-----BEGIN CERTIFICATE-----` PEM
    let pem = leaf_x509.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    let parsed_leaf = X509PqcCert::from_pem(&pem).unwrap();
    let parsed_int = X509PqcCert::from_der(&int_x509.to_der().unwrap()).unwrap();
    let parsed_root = X509PqcCert::from_der(&root_x509.to_der().unwrap()).unwrap();

    // Verify full 3-tier RFC 9881 pure-PQC X.509 chain!
    X509PqcCert::verify_chain(&parsed_leaf, &[parsed_int], &parsed_root, NOW, &policy).unwrap();

    // Confirm 0x307 static ML-KEM-768 key and WitanGossipScope round-tripped losslessly!
    assert_eq!(
        parsed_leaf.claims.subject_kem_key.as_ref(),
        Some(&leaf_kem.public_key())
    );
    assert_eq!(
        parsed_leaf.claims.witan_gossip_scope,
        leaf_pqc.tbs.witan_gossip_scope
    );
    assert_eq!(parsed_leaf.claims.validity.epoch, Some(15));
}

#[cfg(feature = "fndsa")]
#[test]
fn fn_dsa_1024_falcon_cert_and_x509_roundtrip() {
    let mut rng = test_rng(9);
    let policy = PurePqcPolicy::level5();
    let validity = ValidityWindow::new(NOW - 60, NOW + 3600).unwrap();

    let falcon_signer = PqcSigner::generate(SigAlgorithm::FnDsa1024, &mut rng).unwrap();
    let kem_1024 = PqcKemKeypair::generate(KemAlgorithm::MlKem1024, &mut rng).unwrap();

    let cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("falcon-1024.mesh.0x307"),
        falcon_signer.public_key(),
        validity,
    )
    .with_kem_public_key(kem_1024.public_key())
    .build_self_signed(&falcon_signer, &policy)
    .unwrap();

    cert.verify_signature_only(&policy).unwrap();

    let x509 = X509PqcCert::issue(&cert.tbs, &falcon_signer, &policy).unwrap();
    let parsed_x509 = X509PqcCert::from_der(&x509.to_der().unwrap()).unwrap();
    parsed_x509
        .verify_signed_by(&falcon_signer.public_key(), NOW, &policy)
        .unwrap();
}

#[test]
fn rfc9881_and_rfc9909_pkcs8_pem_der_seed_and_slh_roundtrip() {
    let mut rng = test_rng(10);
    let policy = PurePqcPolicy::level3_default();

    for alg in [
        SigAlgorithm::MlDsa65,
        SigAlgorithm::MlDsa87,
        SigAlgorithm::SlhDsaSha2_192s,
    ] {
        let signer = PqcSigner::generate(alg, &mut rng).unwrap();
        let der = signer.to_pkcs8_der().unwrap();
        let pem = signer.to_pkcs8_pem().unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));

        // For RFC 9881 ML-DSA, verify PrivateKeyInfo wraps OCTET STRING (0x04, len 0x22 = 34)
        // containing Seed ::= [0] IMPLICIT OCTET STRING (0x80, len 0x20 = 32)
        if matches!(alg, SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87) {
            assert!(
                der.windows(4).any(|w| w == [0x04, 0x22, 0x80, 0x20]),
                "ML-DSA PKCS#8 DER must encode RFC 9881 [0] IMPLICIT 32-byte seed"
            );
            // Corrupting the [0] IMPLICIT tag must be rejected
            let mut bad_der = (*der).clone();
            let pos = bad_der
                .windows(4)
                .position(|w| w == [0x04, 0x22, 0x80, 0x20])
                .unwrap();
            bad_der[pos + 2] = 0x04;
            assert!(PqcSigner::from_pkcs8_der(&bad_der).is_err());
        }

        let from_der = PqcSigner::from_pkcs8_der(&der).unwrap();
        let from_pem = PqcSigner::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(from_der.public_key(), signer.public_key());
        assert_eq!(from_pem.public_key(), signer.public_key());

        let sig = from_pem
            .sign_ctx(&mut rng, b"pkcs8-interop", b"0x307")
            .unwrap();
        pqc_certs::verify_signature_ctx(
            &signer.public_key(),
            b"pkcs8-interop",
            b"0x307",
            &sig,
            &policy,
        )
        .unwrap();
    }
}

#[test]
fn rfc5280_utctime_generalizedtime_eku_and_binary_ip_sans_roundtrip() {
    let mut rng = test_rng(11);
    let policy = PurePqcPolicy::level3_default();

    let ca_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let leaf_signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();

    // Window spanning pre-2050 (UTCTime = tag 0x17) to post-2050 (GeneralizedTime = tag 0x18: year 2052 = 2_590_000_000)
    let post_2050: u64 = 2_590_000_000;
    let span_validity = ValidityWindow::new(NOW, post_2050).unwrap();

    let ca_id = SubjectIdentity::new("aethel-route-ca");
    let ca_pqc = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        ca_id.clone(),
        ca_signer.public_key(),
        span_validity,
    )
    .as_ca(Some(0))
    .build_self_signed(&ca_signer, &policy)
    .unwrap();
    let ca_x509 = X509PqcCert::issue(&ca_pqc.tbs, &ca_signer, &policy).unwrap();

    let leaf_pqc = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("nats-broker-a"),
        leaf_signer.public_key(),
        span_validity,
    )
    .with_key_usage(KeyUsage::mutual_transport_leaf())
    .add_san(EndpointSan::Dns("broker-a.internal".into()))
    .add_san(EndpointSan::IpAddress("127.0.0.1".into()))
    .add_san(EndpointSan::IpAddress("::1".into()))
    .build_signed_by(&ca_id, Some(&ca_pqc), &ca_signer, &policy)
    .unwrap();
    let leaf_x509 = X509PqcCert::issue(&leaf_pqc.tbs, &ca_signer, &policy).unwrap();
    let leaf_der = leaf_x509.to_der().unwrap();

    // Verify RFC 5280 UTCTime (0x17, len 0x0d) for notBefore (2026) and GeneralizedTime (0x18, len 0x0f) for notAfter (2052)
    assert!(
        leaf_der.windows(2).any(|w| w == [0x17, 0x0d]),
        "pre-2050 timestamp must encode as ASN.1 UTCTime"
    );
    assert!(
        leaf_der.windows(2).any(|w| w == [0x18, 0x0f]),
        "2050+ timestamp must encode as ASN.1 GeneralizedTime"
    );

    // Verify binary IPv4 [7] IMPLICIT (0x87, 0x04, 127, 0, 0, 1) and IPv6 [7] IMPLICIT (0x87, 0x10, 0..0, 1)
    assert!(
        leaf_der.windows(6).any(|w| w == [0x87, 0x04, 127, 0, 0, 1]),
        "IPv4 SAN must encode as 4-byte [7] IMPLICIT OCTET STRING"
    );
    let mut expected_ipv6 = [0u8; 18];
    expected_ipv6[0] = 0x87;
    expected_ipv6[1] = 0x10;
    expected_ipv6[17] = 1;
    assert!(
        leaf_der.windows(18).any(|w| w == expected_ipv6),
        "IPv6 SAN must encode as 16-byte [7] IMPLICIT OCTET STRING"
    );

    // Verify ExtendedKeyUsage OID (2.5.29.37 = 0x55, 0x1d, 0x25) is present in DER
    assert!(
        leaf_der
            .windows(5)
            .any(|w| w == [0x06, 0x03, 0x55, 0x1d, 0x25]),
        "ExtendedKeyUsage (2.5.29.37) must be emitted for SERVER_AUTH / CLIENT_AUTH leaves"
    );

    let parsed_ca = X509PqcCert::from_der(&ca_x509.to_der().unwrap()).unwrap();
    let parsed_leaf = X509PqcCert::from_der(&leaf_der).unwrap();
    assert_eq!(parsed_leaf.claims.validity.not_before_unix, NOW);
    assert_eq!(parsed_leaf.claims.validity.not_after_unix, post_2050);
    assert!(parsed_leaf.claims.key_usage.contains(KeyUsage::SERVER_AUTH));
    assert!(parsed_leaf.claims.key_usage.contains(KeyUsage::CLIENT_AUTH));
    assert!(parsed_leaf
        .claims
        .subject_alt_names
        .contains(&EndpointSan::IpAddress("127.0.0.1".into())));
    assert!(parsed_leaf
        .claims
        .subject_alt_names
        .contains(&EndpointSan::IpAddress("::1".into())));

    X509PqcCert::verify_chain(&parsed_leaf, &[], &parsed_ca, NOW + 60, &policy).unwrap();
}

fn roster_member_for(signer: &PqcSigner) -> RosterMember {
    RosterMember::new("val-01", signer.public_key())
}

#[test]
fn roster_must_name_exactly_the_pinned_authorities() {
    let mut rng = test_rng(40);
    let policy = PurePqcPolicy::level3_default();
    let validity = ValidityWindow::new(NOW - 60, NOW + 7200)
        .unwrap()
        .with_epoch(7);
    let auth_a = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let auth_b = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let auth_c = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let member = roster_member_for(&PqcSigner::generate_ml_dsa_65(&mut rng).unwrap());
    let pins = [auth_a.fingerprint(), auth_b.fingerprint()];

    // Positive control: a 2-of-2 roster over exactly the pinned pair verifies.
    let both = ValidatorRoster::new_dual_signed(
        "net",
        7,
        validity,
        &auth_a,
        &auth_b,
        vec![member.clone()],
    )
    .unwrap();
    both.verify_quorum(NOW, Some(7), Some(&pins), &policy)
        .unwrap();

    // A 1-of-1 roster signed only by pinned authority A must be refused: the pins say two authorities.
    let tbs = TbsRoster::new(
        "net",
        7,
        validity,
        1,
        vec![auth_a.public_key()],
        vec![member.clone()],
    )
    .unwrap();
    let mut single = ValidatorRoster::new_unsigned(tbs);
    single.add_signature(&auth_a).unwrap();
    assert!(matches!(
        single.verify_quorum(NOW, Some(7), Some(&pins), &policy),
        Err(CertError::RosterQuorumFailed(_))
    ));
    let mut verifier = TrustVerifier::new(policy.clone());
    assert!(verifier
        .set_verified_roster(single, NOW, Some(7), Some(&pins))
        .is_err());

    // A roster that adds an unpinned authority is still refused.
    let tbs = TbsRoster::new(
        "net",
        7,
        validity,
        1,
        vec![
            auth_a.public_key(),
            auth_b.public_key(),
            auth_c.public_key(),
        ],
        vec![member],
    )
    .unwrap();
    let mut wider = ValidatorRoster::new_unsigned(tbs);
    wider.add_signature(&auth_a).unwrap();
    assert!(matches!(
        wider.verify_quorum(NOW, Some(7), Some(&pins), &policy),
        Err(CertError::RosterQuorumFailed(_))
    ));
}

#[test]
fn roster_member_cert_must_be_signed_by_the_member_key() {
    let mut rng = test_rng(41);
    let policy = PurePqcPolicy::level3_default();
    let validity = ValidityWindow::new(NOW - 60, NOW + 7200)
        .unwrap()
        .with_epoch(8);
    let auth_a = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let auth_b = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let member_key = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let stranger = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();

    let roster = ValidatorRoster::new_dual_signed(
        "net",
        8,
        validity,
        &auth_a,
        &auth_b,
        vec![RosterMember::new("val-01", member_key.public_key())],
    )
    .unwrap();
    let mut verifier = TrustVerifier::new(policy.clone());
    verifier
        .set_verified_roster(
            roster,
            NOW,
            Some(8),
            Some(&[auth_a.fingerprint(), auth_b.fingerprint()]),
        )
        .unwrap();

    let identity = SubjectIdentity::new("val-01").with_node_id("val-01");

    // Positive control: the member's own self-signed certificate is accepted through the roster.
    let own = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        identity.clone(),
        member_key.public_key(),
        validity,
    )
    .build_self_signed(&member_key, &policy)
    .unwrap();
    let peer = verifier.verify_peer(&own, &[], NOW, Some(8)).unwrap();
    assert!(matches!(peer.provenance, TrustProvenance::Roster { .. }));

    // A stranger mints a valid-looking certificate for the member's public key: it must be refused.
    let forged = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        identity,
        member_key.public_key(),
        validity,
    )
    .build_signed_by(&SubjectIdentity::new("stranger"), None, &stranger, &policy)
    .unwrap();
    assert!(verifier.verify_peer(&forged, &[], NOW, Some(8)).is_err());
}
