# `pqc-certs`

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

> **Pre-release. Please read before using.**
>
> - **Not independently audited.** Two gaps in roster and peer verification were fixed in 0.2.0
>   (see the changelog). Treat anything that depends on this crate for trust as pre-release.
> - **0.3.0 is a breaking change.** The capabilities extension now uses 0x307's own enterprise number,
>   `1.3.6.1.4.1.68082.1.1`. X.509 certificates issued by 0.2.0 are rejected and must be reissued.

**100% Post-Quantum Native Certificates, Dual-Signed Validator Rosters, Fail-Closed Revocation, and RFC 9881 / RFC 9909 X.509 & PKCS#8 Bridge.**

Part of the **[0x307](https://0x307.com/crates)** post-quantum cryptography crate family (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, WASM-native).

---

## Why `pqc-certs` Exists

Even when an application's data plane uses post-quantum signatures (`pqc-sig`) and post-quantum key encapsulation (`pqc-kem`), **classical TLS X.509 certificates** remain a recurring single point of quantum vulnerability: stock TLS stacks (`crypto/tls` in Go brokers like NATS, legacy X.509 chains) still rely on RSA, ECDSA, or Ed25519 certificates for handshake authentication.

`pqc-certs` is designed to replace classical certificate and roster trust between components you control:

1. **100% Pure Post-Quantum Policy (`PurePqcPolicy`)**:
   Enforces pure NIST post-quantum algorithms (**Module-LWE `ML-KEM` FIPS 203**, **Module-LWE/SIS `ML-DSA` FIPS 204**, **Stateless Hash-Based `SLH-DSA` FIPS 205**, and optional **Falcon `FN-DSA` FIPS 206**). Classical and classical-hybrid algorithms (`X25519`, `ECDSA`, `Ed25519`) are explicitly rejected at policy and dispatch boundaries.
2. **Unified Quantum-Resistant Trust Anchoring (`TrustVerifier`)**:
   - **Pinned Sentinel / Peer Anchors**: SHA3-256 key and certificate pinning for `erand-nats` → [`erand-sentinel`](https://github.com/0x307/erand-sentinel) edge boundaries fronting isolated local NATS brokers.
   - **Dual-Signed (2-of-2) & $k$-of-$n$ Threshold Validator Rosters (`ValidatorRoster`)**: Multi-authority quorum trust bindings for `witan` blockchain gossip meshes and validator sets—eliminating centralized CA single points of failure.
   - **Hierarchical Post-Quantum CA Chains**: `Root CA -> Intermediates -> Leaf` enforcing `BasicConstraints` (`is_ca`, `max_path_len`), `KeyUsage`, and `NameConstraints` (DNS suffixes, URI prefixes, and `witan` network IDs).
   - **Fail-Closed Revocation (`RevocationRegistry`, `SignedRevocationRecord`)**: Refuses stale or uninitialized revocation watermarks and cascades CA key compromises.
3. **RFC 9881 / RFC 9909 / IETF LAMPS Pure-PQC X.509 v3 & PKCS#8 Bridge (`pqc_certs::x509`)**:
   100% `#![no_std]` + `alloc` DER & PEM (`-----BEGIN CERTIFICATE-----` / `-----BEGIN PRIVATE KEY-----`) issuance, parsing, and chain verification (shared as the canonical PKCS#8 & signature verification foundation beneath [`pqc-pki`](https://github.com/0x307/pqc-pki)):
   - **RFC 9881 (`ML-DSA-44/65/87`) & RFC 9909 (`SLH-DSA`, all 12 variants) PKCS#8**: Encodes/decodes `[0] IMPLICIT` 32-byte seeds (`0x80 0x20 || seed`) for ML-DSA and raw secret keys for SLH-DSA (`PqcSigner::to_pkcs8_pem` / `from_pkcs8_pem`, wrapped in `zeroize::Zeroizing`).
   - **RFC 5280 Strict Profile**: Automatic `UTCTime` (`< 2050`) / `GeneralizedTime` (`>= 2050`), `ExtendedKeyUsage` (`serverAuth` + `clientAuth`), and binary IPv4/IPv6 `[7] IMPLICIT OCTET STRING` SANs via `core::net::IpAddr`.
   - **Lossless `0x307` Capabilities + External PKI Interop**: Embeds `1.3.6.1.4.1.68082.1.1` for static `ML-KEM` keys, `SentinelScope`, and `WitanGossipScope`, and is intended to parse standard pure-PQC X.509 chains such as those from [`aethel-tap`](https://github.com/0x307/aethel-tap).

---

## What runs today vs. what is designed

**Runs today**, covered by tests in this repository: native certificate encoding, signing and
verification, certificate chains, validator rosters, revocation records, and the X.509 / PKCS#8 round
trip.

**Not ready to rely on:** roster and peer verification are still being revised. Do not use them for
trust decisions yet. There is no CI.

**Designed, not yet connected:** `pqc-pki` builds on this crate's X.509 and PKCS#8 code. Neither
`erand-nats` nor `erand-sentinel` depends on `pqc-certs` today. Interoperability with OpenSSL 4 is
not demonstrated by any test here.

None of this has been independently audited, and there is no CMVP / FIPS 140-3 validation.

---

## Feature Flags

| Feature | Default | Description |
|---|---|---|
| `std` | **Yes** | Enables `std` integration across dependencies (`no_std` + `alloc` when disabled) |
| `ml-dsa` | **Yes** | NIST FIPS 204 Module-Lattice signatures (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) |
| `slh-dsa` | **Yes** | NIST FIPS 205 Stateless Hash-Based signatures (all 12 SHA2/SHAKE variants) |
| `fndsa` | No | NIST FIPS 206 Falcon lattice signatures (`FN-DSA-512`, `FN-DSA-1024`) |
| `ml-kem` | **Yes** | NIST FIPS 203 Module-LWE key encapsulation (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) |
| `x509` | **Yes** | Pure-Rust `#![no_std]` RFC 9881 / RFC 9909 X.509 v3 & PKCS#8 DER/PEM issuance, parsing, and chain verification |

Compile with `--no-default-features` for a lightweight **`no_std` + `alloc` encoding-only surface** (`PqcCert`, `ValidatorRoster`, `SignedRevocationRecord`, canonical wire codec, PEM armor, JSON, and SHA3-256 `Fingerprint`s).

---

## The 0x307 Post-Quantum Trust & Transport Ecosystem

| Crate | Environment & Crypto Posture | Primary Role |
|---|---|---|
| **`pqc-certs`** (this crate) | `#![no_std]` + `alloc`, WASM-native (`wasm32-wasip2` & `wasm32-unknown-unknown`), **100% Zero-Classical** | **Pure-PQC Native Certificates, Dual-Signed `ValidatorRoster`s, Fail-Closed Revocation, and `no_std` RFC 9881/9909 X.509 + PKCS#8 Bridge**. |
| [`aethel-tap`](https://github.com/0x307/aethel-tap) | `std`, Pure-Rust (`pqc-certs` + `x509-cert`) | **Ergonomic `x509_cert::Certificate` / `SystemTime` Trust Anchor Provisioning** (delegating PKCS#8 & signature verification to `pqc-certs::x509`) intended for stock **OpenSSL 4**, **Go 1.27 `nats-server` / JetStream routes**, and `aethel-tls`. |
| [`pqc-tls`](https://github.com/0x307/pqc-tls) | `std`, `#![forbid(unsafe_code)]`, `tokio` + `rustls` + `aws-lc-rs` | **Hybrid TLS 1.3 Runtime & Hot-Reloading mTLS Engine** (`X25519MLKEM768` key exchange + `ML-DSA-65` mutual TLS, built-in key-file permission checks, atomic reload, fail-closed policy). |
| [`erand-nats`](https://github.com/0x307/erand-nats) & [`erand-sentinel`](https://github.com/0x307/erand-sentinel) | `wasm32-wasip2` + Native `tokio` (`pqc-kem` + `pqc-sig`) | **Unified Pure-PQC `VST3` / `VFS3` NATS Edge Tunnel (`ML-KEM-768` + `ChaCha20-Poly1305`), ACL Registry, HSM Credential Signer, Bidirectional `aethel-auth` Revocation, and Auth Callout**. |

## Maintainer and Support

Ed Johnson is the named maintainer. This is a best-effort, single-maintainer project. See
[`STABILITY.md`](./STABILITY.md) for the support posture and [`SECURITY.md`](./SECURITY.md) to report a
vulnerability.

## License

MIT OR Apache-2.0, at your option. See [`LICENSE-MIT`](./LICENSE-MIT), [`LICENSE-APACHE`](./LICENSE-APACHE)
and [`NOTICE`](./NOTICE).
