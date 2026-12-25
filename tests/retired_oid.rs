//! Certificates issued by 0.2.0 carry the capabilities extension under the placeholder number.

use pqc_certs::x509::{X509PqcCert, OID_0X307_PQC_CAPABILITIES};
use pqc_certs::{
    PqcCertBuilder, PqcSigner, PurePqcPolicy, SerialNumber, SubjectIdentity, ValidityWindow,
};
use rand::rngs::StdRng;
use rand::SeedableRng;

const NOW: u64 = 1_796_800_000;
/// DER sub-identifier for 68082, 0x307's IANA enterprise number.
const PEN: [u8; 3] = [0x84, 0x93, 0x72];
/// DER sub-identifier for 32473, the documentation number 0.2.0 used.
const PLACEHOLDER: [u8; 3] = [0x81, 0xfd, 0x59];

#[test]
fn placeholder_extension_is_rejected_not_ignored() {
    assert_eq!(
        OID_0X307_PQC_CAPABILITIES.to_string(),
        "1.3.6.1.4.1.68082.1.1"
    );

    let mut rng = StdRng::seed_from_u64(68082);
    let policy = PurePqcPolicy::default();
    let signer = PqcSigner::generate_ml_dsa_65(&mut rng).unwrap();
    let cert = PqcCertBuilder::new(
        SerialNumber::random(&mut rng),
        SubjectIdentity::new("retired-oid"),
        signer.public_key(),
        ValidityWindow::new(NOW - 100, NOW + 100).unwrap(),
    )
    .build_self_signed(&signer, &policy)
    .unwrap();
    let mut der = X509PqcCert::issue(&cert.tbs, &signer, &policy)
        .unwrap()
        .to_der()
        .unwrap();

    // Positive control: the certificate parses as issued.
    X509PqcCert::from_der(&der).unwrap();

    // Rewrite the extension OID to the one 0.2.0 wrote. Both encode to the same length.
    let arc = [0x2b, 0x06, 0x01, 0x04, 0x01];
    let current = [&arc[..], &PEN, &[0x01, 0x01]].concat();
    let at = der
        .windows(current.len())
        .position(|w| w == current)
        .expect("capabilities OID in the issued certificate");
    der[at + arc.len()..at + arc.len() + 3].copy_from_slice(&PLACEHOLDER);

    let err = X509PqcCert::from_der(&der).unwrap_err().to_string();
    assert!(err.contains("placeholder"), "unexpected error: {err}");
}
