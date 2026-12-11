use pqc_certs::{
    ComplianceAuditScope, DualPqcCert, Fingerprint, PqcSigner, PurePqcPolicy, RevocationReason,
    RevocationRegistry, SignedRevocationRecord, SubjectIdentity, ValidityWindow,
};
use pqc_kem::MlKem1024Keypair;
use pqc_sig::DualSigner;
use rand::rngs::OsRng;

#[test]
fn dual_pqc_audit_cert_issue_verify_expiry_and_revocation() {
    let signer = DualSigner::generate_ml_dsa_65_shake_192f(
        &mut OsRng,
        "newztr-cert-lat",
        "newztr-cert-hash",
    )
    .expect("dual signer");
    let kem = MlKem1024Keypair::generate(&mut OsRng).expect("ml-kem-1024");
    let now = 1_760_000_000u64;

    let cert = DualPqcCert::issue_self_signed(
        &mut OsRng,
        SubjectIdentity::new("newztr.audit.node-1").with_organization("0x307"),
        &signer,
        Some(kem.public_key()),
        ValidityWindow::new(now - 60, now + 86_400).unwrap(),
        ComplianceAuditScope::new_app_logger("newztr", "AETHEL_foundation1-v3_BLOCKS", "private_record"),
    )
    .expect("issue DualPqcCert");

    // Valid right now
    cert.verify_self(now).expect("verify_self");
    // Expired -> fail closed!
    assert!(cert.verify_self(now + 100_000).is_err());

    // Tampered scope -> fail closed!
    let mut tampered = cert.clone();
    tampered.tbs.audit_scope.regulator_escrow = true;
    assert!(tampered.verify_self(now).is_err());

    // Fail-closed RevocationRegistry integration!
    let crl_authority = PqcSigner::generate_ml_dsa_65(&mut OsRng).expect("crl auth");
    let auth_fp = Fingerprint::of_sig_public_key(&crl_authority.public_key());
    let mut registry = RevocationRegistry::new_initialized([auth_fp], now + 3600);
    cert.verify_not_revoked(&registry, now)
        .expect("unrevoked cert passes");

    let rev = SignedRevocationRecord::issue(
        Some(cert.tbs.serial),
        cert.lattice_key_fingerprint(),
        RevocationReason::KeyCompromise,
        now,
        1,
        &crl_authority,
    )
    .expect("issue revocation");
    registry
        .ingest(&rev, &PurePqcPolicy::level3_default())
        .expect("ingest revocation");
    assert!(
        cert.verify_not_revoked(&registry, now).is_err(),
        "revoked DualPqcCert MUST fail closed"
    );
}
