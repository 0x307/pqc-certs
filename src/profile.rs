//! Canonical post-quantum symmetric & transcript profile for the `0x307` stack:
//! - **NIST SP 800-185 §4.3 `KMAC256` & `KMACXOF256`** (`#![no_std]` + `alloc`, zero classical SHA-2 / HMAC / HKDF)
//! - **NIST SP 800-227 `kmac256_kem_kdf`** binding `(kem_alg, encaps_key, ciphertext, role, context)`
//! - **Canonical length-prefixed `Transcript`**
//! - **1-byte algorithm-tagged `CryptoDigest`** (`0x01 = Sha3_512`, `0x02 = Kmac256_512`, `0x81 = LegacySha256`)

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{core_api::CoreWrapper, ExtendableOutput, Update, XofReader},
    CShake256, CShake256Core, Digest, Sha3_512,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{decode_hex, encode_hex};
use crate::error::{CertError, CertResult};

/// cSHAKE256 / KMAC256 sponge rate in bytes (`1088 / 8 = 136`).
pub const KMAC256_RATE_BYTES: usize = 136;

/// 1-byte wire algorithm tag for 64-byte FIPS 202 `SHA3-512`.
pub const DIGEST_TAG_SHA3_512: u8 = 0x01;

/// 1-byte wire algorithm tag for 64-byte NIST SP 800-185 `KMAC256` (512-bit tag).
pub const DIGEST_TAG_KMAC256_512: u8 = 0x02;

/// 1-byte wire algorithm tag for legacy 32-byte `SHA-256` (hybrid bridge only).
pub const DIGEST_TAG_LEGACY_SHA256: u8 = 0x81;

/// NIST SP 800-185 §2.3.1 `left_encode(x)` into a 9-byte stack buffer, returning the active slice.
#[inline]
pub fn left_encode(mut val: u64, buf: &mut [u8; 9]) -> &[u8] {
    let mut i = 8usize;
    loop {
        buf[i] = (val & 0xFF) as u8;
        val >>= 8;
        if val == 0 {
            break;
        }
        i -= 1;
    }
    let n = (9 - i) as u8;
    buf[i - 1] = n;
    &buf[i - 1..9]
}

/// NIST SP 800-185 §2.3.1 `right_encode(x)` into a 9-byte stack buffer, returning the active slice.
#[inline]
pub fn right_encode(mut val: u64, buf: &mut [u8; 9]) -> &[u8] {
    let mut i = 7usize;
    loop {
        buf[i] = (val & 0xFF) as u8;
        val >>= 8;
        if val == 0 {
            break;
        }
        i -= 1;
    }
    let n = (8 - i) as u8;
    buf[8] = n;
    &buf[i..9]
}

fn init_kmac256_sponge(key: &[u8], customization: &[u8]) -> CShake256 {
    let mut cshake: CShake256 = CoreWrapper::from_core(CShake256Core::new_with_function_name(
        b"KMAC",
        customization,
    ));

    // Absorb bytepad(encode_string(K), 136):
    // left_encode(136) || left_encode(len(K)*8) || K || 0x00*pad_len
    let mut rate_buf = [0u8; 9];
    let mut key_len_buf = [0u8; 9];
    let rate_enc = left_encode(KMAC256_RATE_BYTES as u64, &mut rate_buf);
    let key_bits = (key.len() as u64)
        .checked_mul(8)
        .expect("KMAC256 key bit-length overflow");
    let key_len_enc = left_encode(key_bits, &mut key_len_buf);

    Update::update(&mut cshake, rate_enc);
    Update::update(&mut cshake, key_len_enc);
    Update::update(&mut cshake, key);

    let absorbed = rate_enc.len() + key_len_enc.len() + key.len();
    let pad_len = (KMAC256_RATE_BYTES - (absorbed % KMAC256_RATE_BYTES)) % KMAC256_RATE_BYTES;
    if pad_len > 0 {
        let zeros = [0u8; KMAC256_RATE_BYTES];
        Update::update(&mut cshake, &zeros[..pad_len]);
    }
    cshake
}

/// NIST SP 800-185 §4.3.1 **`KMAC256(K, X, L, S)`** producing `out.len()` bytes (`L = out.len() * 8` bits).
///
/// Computes:
/// `cSHAKE256(bytepad(encode_string(K), 136) ‖ X ‖ right_encode(L), L, "KMAC", S)`.
pub fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    kmac256_parts(key, &[data], customization, out);
}

/// Streaming multi-slice variant of [`kmac256`] absorbing `parts` consecutively as `X`.
///
/// Note: callers that require tuple injectivity over variable-length parts MUST
/// frame parts via [`Transcript`] before passing to `kmac256`, or pass a single
/// [`Transcript::as_bytes`] slice.
pub fn kmac256_parts(key: &[u8], parts: &[&[u8]], customization: &[u8], out: &mut [u8]) {
    let out_bits = (out.len() as u64)
        .checked_mul(8)
        .expect("KMAC256 output bit-length overflow");
    let mut cshake = init_kmac256_sponge(key, customization);
    for part in parts {
        Update::update(&mut cshake, part);
    }
    let mut len_buf = [0u8; 9];
    Update::update(&mut cshake, right_encode(out_bits, &mut len_buf));
    cshake.finalize_xof().read(out);
}

/// NIST SP 800-185 §4.3.2 **`KMACXOF256(K, X, L, S)`** (variable-length XOF mode, `right_encode(0)`).
pub fn kmac256_xof(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    let mut cshake = init_kmac256_sponge(key, customization);
    Update::update(&mut cshake, data);
    let mut zero_buf = [0u8; 9];
    Update::update(&mut cshake, right_encode(0, &mut zero_buf));
    cshake.finalize_xof().read(out);
}

/// Convenience 32-byte (256-bit) NIST SP 800-185 `KMAC256` output.
pub fn kmac256_32(key: &[u8], data: &[u8], customization: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    kmac256(key, data, customization, &mut out);
    out
}

/// Convenience 64-byte (512-bit) NIST SP 800-185 `KMAC256` output.
pub fn kmac256_64(key: &[u8], data: &[u8], customization: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    kmac256(key, data, customization, &mut out);
    out
}

/// Constant-time verification of a 32-byte `KMAC256` authentication tag.
pub fn verify_kmac256_32(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    expected_tag: &[u8; 32],
) -> CertResult<()> {
    let mut computed = kmac256_32(key, data, customization);
    let ok = bool::from(computed.ct_eq(expected_tag));
    computed.zeroize();
    if !ok {
        return Err(CertError::Signature(String::from(
            "KMAC256-256 authentication tag mismatch",
        )));
    }
    Ok(())
}

/// Constant-time verification of a 64-byte `KMAC256` authentication tag.
pub fn verify_kmac256_64(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    expected_tag: &[u8; 64],
) -> CertResult<()> {
    let mut computed = kmac256_64(key, data, customization);
    let ok = bool::from(computed.ct_eq(expected_tag));
    computed.zeroize();
    if !ok {
        return Err(CertError::Signature(String::from(
            "KMAC256-512 authentication tag mismatch",
        )));
    }
    Ok(())
}

/// Computes an unkeyed 64-byte FIPS 202 `SHA3-512` digest.
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, data);
    let digest = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Direction / key-schedule role for NIST SP 800-227 KEM key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum KemKdfRole {
    /// Initiator -> Responder traffic key or initiator confirmation tag.
    Initiator = 0x01,
    /// Responder -> Initiator traffic key or responder confirmation tag.
    Responder = 0x02,
    /// Bidirectional channel / transcript binding token (`tunnel_transcript_binding`).
    TranscriptBinding = 0x03,
    /// Group / committee epoch ratchet contribution.
    CommitteeEpoch = 0x04,
}

impl KemKdfRole {
    /// Canonical ASCII label for transcript absorption.
    pub const fn as_label(self) -> &'static [u8] {
        match self {
            Self::Initiator => b"initiator",
            Self::Responder => b"responder",
            Self::TranscriptBinding => b"transcript-binding",
            Self::CommitteeEpoch => b"committee-epoch",
        }
    }
}

/// NIST SP 800-227 compliant KEM key derivation over [`kmac256`].
///
/// Binds the KEM shared secret (`shared_secret`) as the `KMAC256` key over an
/// injective canonical [`Transcript`] containing `(kem_alg, encaps_key, ciphertext,
/// role, transcript_context)` under customization string `domain`.
pub fn kmac256_kem_kdf<const N: usize>(
    shared_secret: &[u8],
    kem_alg: &str,
    encaps_key: &[u8],
    ciphertext: &[u8],
    role: KemKdfRole,
    transcript_context: &[u8],
    domain: &[u8],
) -> Zeroizing<[u8; N]> {
    let mut t = Transcript::new(b"0x307:sp800-227:kem-kdf:v3");
    t.append_bytes(b"kem_alg", kem_alg.as_bytes());
    t.append_bytes(b"encaps_key", encaps_key);
    t.append_bytes(b"ciphertext", ciphertext);
    t.append_bytes(b"role", role.as_label());
    t.append_bytes(b"context", transcript_context);

    let mut okm = Zeroizing::new([0u8; N]);
    kmac256(shared_secret, t.as_bytes(), domain, &mut okm[..]);
    okm
}

/// Canonical, injective, length-prefixed protocol transcript shared across
/// `pqc-certs`, `witan-gossip`, `erand-nats`, and `aethel-sentinel`.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Transcript {
    buf: Vec<u8>,
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Transcript(len={})", self.buf.len())
    }
}

impl Transcript {
    /// Starts a new canonical v3 transcript bound to `protocol_domain`.
    pub fn new(protocol_domain: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(64 + protocol_domain.len());
        buf.extend_from_slice(b"0x307:transcript:v3");
        buf.extend_from_slice(&(protocol_domain.len() as u32).to_be_bytes());
        buf.extend_from_slice(protocol_domain);
        Self { buf }
    }

    /// Appends a labeled variable-length byte slice (`u32_be(label.len) ‖ label ‖ u64_be(val.len) ‖ val`).
    pub fn append_bytes(&mut self, label: &[u8], value: &[u8]) {
        self.buf
            .extend_from_slice(&(label.len() as u32).to_be_bytes());
        self.buf.extend_from_slice(label);
        self.buf
            .extend_from_slice(&(value.len() as u64).to_be_bytes());
        self.buf.extend_from_slice(value);
    }

    /// Appends a labeled big-endian `u64` value.
    pub fn append_u64(&mut self, label: &[u8], value: u64) {
        self.append_bytes(label, &value.to_be_bytes());
    }

    /// Appends a labeled algorithm-tagged [`CryptoDigest`].
    pub fn append_digest(&mut self, label: &[u8], digest: &CryptoDigest) {
        let wire = digest.to_wire_bytes();
        self.append_bytes(label, &wire);
    }

    /// View the accumulated canonical transcript bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Finalizes an unkeyed `SHA3-512` [`CryptoDigest::Sha3_512`] over the transcript.
    pub fn sha3_512_digest(&self) -> CryptoDigest {
        CryptoDigest::Sha3_512(sha3_512(&self.buf))
    }

    /// Finalizes a 64-byte keyed `KMAC256` [`CryptoDigest::Kmac256_512`] over the transcript.
    pub fn kmac256_digest(&self, key: &[u8], customization: &[u8]) -> CryptoDigest {
        CryptoDigest::Kmac256_512(kmac256_64(key, &self.buf, customization))
    }
}

/// Policy controlling whether legacy 32-byte SHA-256 digests are accepted during
/// hybrid migration or rejected in pure-PQC profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestPolicy {
    /// Strict pure-PQC v3 policy: accepts only 512-bit `Sha3_512` (`0x01`) and `Kmac256_512` (`0x02`).
    PurePqcOnly,
    /// Transitional migration bridge: also accepts `LegacySha256` (`0x81`) when compiled with `hybrid`.
    AllowLegacyHybrid,
}

/// 1-byte algorithm-tagged cryptographic digest unifying credential hashes,
/// revocation identifiers, validator IDs, and transcript bindings across the
/// `0x307` suite.
#[derive(Clone, Copy)]
pub enum CryptoDigest {
    /// `0x01`: 64-byte (512-bit) FIPS 202 `SHA3-512` digest (256-bit Grover preimage resistance).
    Sha3_512([u8; 64]),
    /// `0x02`: 64-byte (512-bit) NIST SP 800-185 `KMAC256` tag.
    Kmac256_512([u8; 64]),
    /// `0x81`: Legacy 32-byte `SHA-256` digest (opt-in `hybrid` bridge only).
    #[cfg(feature = "hybrid")]
    LegacySha256([u8; 32]),
}

impl Serialize for CryptoDigest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_prefixed_hex().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CryptoDigest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_prefixed_hex(&s, DigestPolicy::AllowLegacyHybrid)
            .map_err(serde::de::Error::custom)
    }
}

impl PartialEq for CryptoDigest {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Sha3_512(a), Self::Sha3_512(b)) => bool::from(a.ct_eq(b)),
            (Self::Kmac256_512(a), Self::Kmac256_512(b)) => bool::from(a.ct_eq(b)),
            #[cfg(feature = "hybrid")]
            (Self::LegacySha256(a), Self::LegacySha256(b)) => bool::from(a.ct_eq(b)),
            _ => false,
        }
    }
}

impl Eq for CryptoDigest {}

impl fmt::Debug for CryptoDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CryptoDigest({})", self.to_prefixed_hex())
    }
}

impl fmt::Display for CryptoDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_prefixed_hex())
    }
}

impl CryptoDigest {
    /// Computes a domain-separated `SHA3-512` [`CryptoDigest::Sha3_512`] over `(domain, payload)`.
    pub fn sha3_512_domain(domain: &[u8], payload: &[u8]) -> Self {
        let mut t = Transcript::new(domain);
        t.append_bytes(b"payload", payload);
        t.sha3_512_digest()
    }

    /// Computes a keyed `KMAC256` [`CryptoDigest::Kmac256_512`] over `payload` with `customization`.
    pub fn kmac256_domain(key: &[u8], customization: &[u8], payload: &[u8]) -> Self {
        Self::Kmac256_512(kmac256_64(key, payload, customization))
    }

    /// Returns the 1-byte canonical wire algorithm tag (`0x01`, `0x02`, or `0x81`).
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Sha3_512(_) => DIGEST_TAG_SHA3_512,
            Self::Kmac256_512(_) => DIGEST_TAG_KMAC256_512,
            #[cfg(feature = "hybrid")]
            Self::LegacySha256(_) => DIGEST_TAG_LEGACY_SHA256,
        }
    }

    /// Raw digest bytes without the 1-byte algorithm tag.
    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            Self::Sha3_512(b) | Self::Kmac256_512(b) => b.as_slice(),
            #[cfg(feature = "hybrid")]
            Self::LegacySha256(b) => b.as_slice(),
        }
    }

    /// Validates this digest against `policy`, rejecting `0x81` under [`DigestPolicy::PurePqcOnly`].
    pub fn enforce_policy(&self, policy: DigestPolicy) -> CertResult<()> {
        #[cfg(feature = "hybrid")]
        if matches!(self, Self::LegacySha256(_)) && policy == DigestPolicy::PurePqcOnly {
            return Err(CertError::ClassicalOrHybridRejected(String::from(
                "legacy SHA-256 digest (0x81) rejected under PurePqcOnly policy",
            )));
        }
        let _ = policy;
        Ok(())
    }

    /// Encodes as `[1-byte tag ‖ raw_bytes]` (65 bytes for pure-PQC 512-bit variants).
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let raw = self.raw_bytes();
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(self.tag());
        out.extend_from_slice(raw);
        out
    }

    /// Decodes from `[1-byte tag ‖ raw_bytes]` and enforces `policy`.
    pub fn from_wire_bytes(bytes: &[u8], policy: DigestPolicy) -> CertResult<Self> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CertError::Codec(String::from("empty CryptoDigest wire bytes")))?;
        let digest = match tag {
            DIGEST_TAG_SHA3_512 => {
                let arr: [u8; 64] = rest.try_into().map_err(|_| {
                    CertError::Codec(alloc::format!(
                        "SHA3-512 digest requires 64 bytes after tag, got {}",
                        rest.len()
                    ))
                })?;
                Self::Sha3_512(arr)
            }
            DIGEST_TAG_KMAC256_512 => {
                let arr: [u8; 64] = rest.try_into().map_err(|_| {
                    CertError::Codec(alloc::format!(
                        "KMAC256-512 digest requires 64 bytes after tag, got {}",
                        rest.len()
                    ))
                })?;
                Self::Kmac256_512(arr)
            }
            DIGEST_TAG_LEGACY_SHA256 => {
                #[cfg(feature = "hybrid")]
                {
                    let arr: [u8; 32] = rest.try_into().map_err(|_| {
                        CertError::Codec(alloc::format!(
                            "LegacySha256 digest requires 32 bytes after tag, got {}",
                            rest.len()
                        ))
                    })?;
                    Self::LegacySha256(arr)
                }
                #[cfg(not(feature = "hybrid"))]
                {
                    return Err(CertError::ClassicalOrHybridRejected(String::from(
                        "legacy SHA-256 digest tag 0x81 rejected (hybrid feature disabled)",
                    )));
                }
            }
            other => {
                return Err(CertError::Codec(alloc::format!(
                    "unknown CryptoDigest algorithm tag 0x{other:02x}"
                )));
            }
        };
        digest.enforce_policy(policy)?;
        Ok(digest)
    }

    /// Encodes as self-describing prefixed lowercase hex (`sha3-512:<128 hex>`, `kmac256-512:<128 hex>`).
    pub fn to_prefixed_hex(&self) -> String {
        let prefix = match self {
            Self::Sha3_512(_) => "sha3-512:",
            Self::Kmac256_512(_) => "kmac256-512:",
            #[cfg(feature = "hybrid")]
            Self::LegacySha256(_) => "sha256:",
        };
        let mut s = String::with_capacity(prefix.len() + self.raw_bytes().len() * 2);
        s.push_str(prefix);
        s.push_str(&encode_hex(self.raw_bytes()));
        s
    }

    /// Parses a prefixed hex string (`sha3-512:...`, `kmac256-512:...`, or `sha256:...` under `hybrid`).
    pub fn from_prefixed_hex(s: &str, policy: DigestPolicy) -> CertResult<Self> {
        if let Some(hex_part) = s.strip_prefix("sha3-512:") {
            let raw = decode_hex(hex_part)?;
            let arr: [u8; 64] = raw.try_into().map_err(|_| {
                CertError::Armor(String::from("sha3-512 hex must decode to 64 bytes"))
            })?;
            let d = Self::Sha3_512(arr);
            d.enforce_policy(policy)?;
            return Ok(d);
        }
        if let Some(hex_part) = s.strip_prefix("kmac256-512:") {
            let raw = decode_hex(hex_part)?;
            let arr: [u8; 64] = raw.try_into().map_err(|_| {
                CertError::Armor(String::from("kmac256-512 hex must decode to 64 bytes"))
            })?;
            let d = Self::Kmac256_512(arr);
            d.enforce_policy(policy)?;
            return Ok(d);
        }
        if let Some(hex_part) = s.strip_prefix("sha256:") {
            #[cfg(feature = "hybrid")]
            {
                let raw = decode_hex(hex_part)?;
                let arr: [u8; 32] = raw.try_into().map_err(|_| {
                    CertError::Armor(String::from("sha256 hex must decode to 32 bytes"))
                })?;
                let d = Self::LegacySha256(arr);
                d.enforce_policy(policy)?;
                return Ok(d);
            }
            #[cfg(not(feature = "hybrid"))]
            {
                let _ = hex_part;
                return Err(CertError::ClassicalOrHybridRejected(String::from(
                    "sha256: digest rejected in pure-PQC build",
                )));
            }
        }
        Err(CertError::Armor(alloc::format!(
            "unrecognized CryptoDigest prefix in {s:?}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official NIST CSRC SP 800-185 KMAC256 Sample #4 test vector:
    /// K = 40 41 42 ... 5F (32 bytes), X = 00 01 02 03 (4 bytes),
    /// S = "My Tagged Application", L = 512 bits (64 bytes).
    #[test]
    fn kmac256_matches_official_nist_csrc_sp800_185_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = 0x40 + (i as u8);
        }
        let data = [0x00u8, 0x01, 0x02, 0x03];
        let custom = b"My Tagged Application";
        let tag = kmac256_64(&key, &data, custom);
        let expected_hex = "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
                            f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd";
        assert_eq!(encode_hex(&tag), expected_hex);
        assert!(verify_kmac256_64(&key, &data, custom, &tag).is_ok());

        let mut wrong = tag;
        wrong[63] ^= 0x01;
        assert!(verify_kmac256_64(&key, &data, custom, &wrong).is_err());
    }

    #[test]
    fn kmac256_output_length_and_customization_domain_separation() {
        let key = [0x5Au8; 32];
        let msg = b"canonical-handshake-transcript";

        // Fixed-length KMAC256 includes right_encode(L), so 32-byte tag != prefix of 64-byte tag!
        let tag32 = kmac256_32(&key, msg, b"ctx-a");
        let tag64 = kmac256_64(&key, msg, b"ctx-a");
        assert_ne!(
            &tag32[..],
            &tag64[..32],
            "NIST SP 800-185 KMAC256 binds output length L via right_encode(L)"
        );

        // Customization string domain separation
        let tag32_b = kmac256_32(&key, msg, b"ctx-b");
        assert_ne!(tag32, tag32_b);

        // XOF mode differs from fixed-length mode
        let mut xof32 = [0u8; 32];
        kmac256_xof(&key, msg, b"ctx-a", &mut xof32);
        assert_ne!(tag32, xof32);
    }

    #[test]
    fn sp800_227_kem_kdf_binds_every_transcript_component() {
        let ss = [0x77u8; 32];
        let ek = [0x11u8; 64];
        let ct = [0x22u8; 64];

        let k_init = kmac256_kem_kdf::<32>(
            &ss,
            "ML-KEM-768",
            &ek,
            &ct,
            KemKdfRole::Initiator,
            b"offer-digest-1",
            b"0x307:vst3:key-schedule",
        );
        let k_resp = kmac256_kem_kdf::<32>(
            &ss,
            "ML-KEM-768",
            &ek,
            &ct,
            KemKdfRole::Responder,
            b"offer-digest-1",
            b"0x307:vst3:key-schedule",
        );
        let k_tampered_ct = kmac256_kem_kdf::<32>(
            &ss,
            "ML-KEM-768",
            &ek,
            &[0x23u8; 64],
            KemKdfRole::Initiator,
            b"offer-digest-1",
            b"0x307:vst3:key-schedule",
        );
        assert_ne!(&*k_init, &*k_resp);
        assert_ne!(&*k_init, &*k_tampered_ct);
    }

    #[test]
    fn crypto_digest_wire_and_hex_roundtrip_and_legacy_rejection() {
        let d = CryptoDigest::sha3_512_domain(b"0x307:cred:v3", b"credential-body");
        let wire = d.to_wire_bytes();
        assert_eq!(wire.len(), 65);
        assert_eq!(wire[0], DIGEST_TAG_SHA3_512);
        let parsed = CryptoDigest::from_wire_bytes(&wire, DigestPolicy::PurePqcOnly).unwrap();
        assert_eq!(d, parsed);

        let hex_str = d.to_prefixed_hex();
        assert!(hex_str.starts_with("sha3-512:"));
        let parsed_hex =
            CryptoDigest::from_prefixed_hex(&hex_str, DigestPolicy::PurePqcOnly).unwrap();
        assert_eq!(d, parsed_hex);

        // Legacy 0x81 tag must be rejected under PurePqcOnly
        let mut fake_legacy = Vec::with_capacity(33);
        fake_legacy.push(DIGEST_TAG_LEGACY_SHA256);
        fake_legacy.extend_from_slice(&[0xAAu8; 32]);
        assert!(CryptoDigest::from_wire_bytes(&fake_legacy, DigestPolicy::PurePqcOnly).is_err());
    }
}
