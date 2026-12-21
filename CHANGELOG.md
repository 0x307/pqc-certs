# Changelog

All notable changes to `pqc-certs` are documented in this file in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [0.3.1] - 2026-12-21

- Added `DualPqcCert`, a dual-signed (ML-DSA-65 and SLH-DSA) audit certificate, with `TbsDualPqcCert` and the `DUAL_AUDIT_CERT_CONTEXT` domain label, and `ComplianceAuditScope` in the claims.
- Requires `pqc-sig` 0.6.2 for the `AuditLogger` role.
- Known gap: the certificate transcript covers only the common names of subject and issuer and omits `dual_policy`. Not changed here, since changing it alters the signed bytes.

## [0.3.0] - Unreleased

- **Breaking:** the capabilities extension moved to `1.3.6.1.4.1.68082.1.1`, under 0x307's IANA Private Enterprise Number.
- **Breaking:** X.509 certificates issued by 0.2.0 are rejected on decode and must be reissued. Skipping the old extension as unknown would have accepted them without their name constraints, scopes and `ML-KEM` key.
- The native `PQC1CERT` format does not use the OID and is unaffected.

## [0.2.0] - 2026-12-11

- Added SP 800-185 KMAC256, an SP 800-227 KEM KDF and a tagged `CryptoDigest`.
- Added an RFC 9162 style SHA3-512 key transparency log.
- The capabilities OID uses the documentation enterprise number 32473 as a placeholder until 0x307's number is assigned. The next release will change it, which breaks certificates issued under the placeholder.
- **Fixed:** `ValidatorRoster::verify_quorum` accepted a roster that named only some of the pinned authorities. A 1-of-1 roster signed by one of two pinned authorities passed. With pins supplied, the roster must now name exactly the pinned authorities.
- **Fixed:** `ValidatorRoster::verify_member_cert` (and so `TrustVerifier::verify_peer` through a roster) accepted a certificate that carried a member's public key but was signed by someone else. The certificate must now be signed by the member's own key.
- First release on crates.io.

## [0.1.0] - 2026-12-09

### Added
- **Pure-PQC Native Certificates (`PqcCert`, `PqcCertBuilder`)**: Canonical binary (`PQC1CERT`), PEM armor (`PQC CERTIFICATE`), and JSON codecs binding subject identity, `pqc-sig` public key (`ML-DSA`, `SLH-DSA`, `FN-DSA`), static Module-LWE `ML-KEM` public key, SANs, `NameConstraints`, `SentinelScope` (with NATS `*` / `>` wildcard matching), and `WitanGossipScope`.
- **Dual-Signed & $k$-of-$n$ Threshold Validator Rosters (`ValidatorRoster`)**: Canonical multi-authority quorum trust bundles (`PQC1ROST`) with first-class 2-of-2 dual-signed constructors and verifiers.
- **Fail-Closed Revocation (`RevocationRegistry`, `SignedRevocationRecord`)**: Domain-separated signed revocation records (`PQC1REVK`) and fail-closed watermark enforcement.
- **Unified Trust Engine (`TrustVerifier`)**: Evaluates Pinned Sentinel anchors, verified `ValidatorRoster`s, and hierarchical PQC CA chains (`max_path_len` & `NameConstraints`).
- **PQ-TAP v1 Transport Protocol (`transport`)**: Mutual 100% post-quantum TLS replacement combining ephemeral `ML-KEM` (PFS) + static certificate `ML-KEM` (KEMTLS LWE binding) + mutual `pqc-sig` transcript PoP + FIPS 202 `SHAKE256` key schedule + `ChaCha20-Poly1305` record framing, forward-secret key ratcheting, and channel-bound local NATS credential exporters.
- **RFC 9881 & RFC 9909 Pure-PQC X.509 v3 & PKCS#8 Bridge (`x509`)**: Pure-Rust `#![no_std]` DER/PEM X.509 v3 issuance, parsing, and chain verification (`UTCTime` `< 2050` / `GeneralizedTime` `>= 2050`, `ExtendedKeyUsage` `serverAuth`/`clientAuth`, binary IPv4/IPv6 `[7] IMPLICIT` SANs, `PrintableString`/`UTF8String`/`IA5String` external PKI interop with `aethel-tap` & OpenSSL 4, lossless `0x307` capability extension `1.3.6.1.4.1.32473.1.1`) plus zero-copy `Zeroizing` PKCS#8 private-key DER/PEM encoding & decoding (`[0] IMPLICIT` 32-byte ML-DSA seed & raw SLH-DSA secret keys).
- **WIT Interface (`wit/pqc-certs.wit`)**: WebAssembly Component Model interface definition for `wasm32-wasip2`.
