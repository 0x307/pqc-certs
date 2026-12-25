# Stability & Support Policy

`pqc-certs` currently ships in the `0.x` series following Rust SemVer conventions for the `0x307` crate family:

- **Minor releases (`0.N.0`)** may introduce breaking API or wire adjustments prior to `1.0.0`, documented in [`CHANGELOG.md`](./CHANGELOG.md).
- **Patch releases (`0.1.x`)** are strictly backwards-compatible bug fixes, documentation improvements, and security hardening.
- **Canonical Wire Magic Versioning:** Wire envelopes carry explicit 8-byte versioned magic headers (`PQC1CERT`, `PQC1ROST`, `PQC1REVK`, `PQTAP1FR`) so future protocol revisions fail fast and deterministically rather than misparsing.

## Support Table for `pqc-certs`

| Series | Status | MSRV |
|---|---|---|
| `0.1.x` | Current | Rust 1.87 |

## Support

Best-effort, no SLA, one named maintainer (see `README.md`). The one committed number is the
5-business-day acknowledgement for security reports in [`SECURITY.md`](./SECURITY.md).
