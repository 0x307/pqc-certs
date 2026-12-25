# Security Policy

## Scope & Guarantees

- **Zero Unsafe Code:** `pqc-certs` enforces `#![forbid(unsafe_code)]` across all targets and feature combinations.
- **Pure Post-Quantum Boundary:** `PurePqcPolicy` rejects classical and classical-hybrid algorithms (`X25519`, `ECDSA`, `Ed25519`, `RSA`) at key validation, certificate decoding, X.509 OID mapping, and PQ-TAP handshake boundaries.
- **Constant-Time Secret Handling:** Ephemeral and static KEM keys, traffic secrets, and KDF intermediates implement `Zeroize` / `ZeroizeOnDrop`; fingerprint and MAC verifications use `subtle::ConstantTimeEq`.
- **Domain Separation:** Every signature path uses a distinct FIPS 204/205/206 context string (`0x307:pqc-certs:cert:v1`, `roster:v1`, `revoke:v1`, `pqtap-server-pop:v1`, `pqtap-client-pop:v1`, `pop:v1`) so signatures cannot be replayed across certificate, roster, revocation, and handshake contexts.
- **Fail-Closed Revocation:** When a `RevocationRegistry` is attached to `TrustVerifier`, uninitialized or stale watermarks (`now > valid_until_unix`) fail closed (`CertError::RevocationFailClosed`).

## Audit Status

`pqc-certs` has not yet undergone an independent third-party cryptographic audit and holds no NIST CMVP / FIPS 140-3 validation.

## Reporting a vulnerability

Email **security@0x307.com**. Please do not open a public GitHub issue for a suspected
vulnerability. Include the affected version, reproduction steps and impact if known.

Reports are acknowledged within **5 business days**. Security fixes land on the latest
published `0.x` minor; older minors are not backported to.
