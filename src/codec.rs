//! Deterministic, injective, length-prefixed canonical binary wire codec and PEM/Hex armor.
//!
//! Unlike ASN.1 BER or loosely-typed JSON, every To-Be-Signed (`TBS`) structure and
//! transport frame in `pqc-certs` uses an unambiguous, big-endian length-prefixed canonical
//! representation with explicit 8-byte protocol magic tags and strict upper bounds to prevent
//! parser ambiguity and out-of-memory allocation attacks.

use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};

use crate::error::{CertError, CertResult};

/// 8-byte magic header for canonical `PqcCert` wire bytes.
pub const MAGIC_PQC_CERT: [u8; 8] = *b"PQC1CERT";
/// 8-byte magic header for canonical `TbsPqcCert` wire bytes.
pub const MAGIC_TBS_CERT: [u8; 8] = *b"PQC1TBSC";
/// 8-byte magic header for canonical `ValidatorRoster` wire bytes.
pub const MAGIC_PQC_ROSTER: [u8; 8] = *b"PQC1ROST";
/// 8-byte magic header for canonical `TbsRoster` wire bytes.
pub const MAGIC_TBS_ROSTER: [u8; 8] = *b"PQC1TBSR";
/// 8-byte magic header for canonical `SignedRevocationRecord` wire bytes.
pub const MAGIC_PQC_REVOKE: [u8; 8] = *b"PQC1REVK";
/// 8-byte magic header for canonical `TbsRevocation` wire bytes.
pub const MAGIC_TBS_REVOKE: [u8; 8] = *b"PQC1TBSV";
/// 8-byte magic header for PQ-TAP transport handshake & record frames.
pub const MAGIC_PQTAP_FRAME: [u8; 8] = *b"PQTAP1FR";

/// Maximum permitted single byte-field length in canonical structures (256 KiB,
/// comfortably fitting SLH-DSA-256f ~50 KB signatures and multi-cert chains while
/// blocking gigabyte OOM DoS frames).
pub const MAX_FIELD_BYTES: usize = 262_144;

/// Maximum permitted collection item count in a single certificate or frame.
pub const MAX_COLLECTION_ITEMS: usize = 4_096;

/// Canonical big-endian binary writer.
#[derive(Debug, Default, Clone)]
pub struct CanonicalWriter {
    buf: Vec<u8>,
}

impl CanonicalWriter {
    /// Creates a new empty writer.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates a writer with pre-allocated capacity.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Appends a fixed 8-byte protocol magic tag.
    pub fn write_magic(&mut self, magic: &[u8; 8]) {
        self.buf.extend_from_slice(magic);
    }

    /// Appends a single `u8`.
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Appends a canonical boolean (`0x00` = false, `0x01` = true).
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// Appends a big-endian `u16`.
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends a big-endian `u32`.
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends a big-endian `u64`.
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends raw fixed-size bytes with no length prefix.
    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a `u32`-length-prefixed byte slice.
    pub fn write_bytes(&mut self, data: &[u8]) -> CertResult<()> {
        let len = u32::try_from(data.len()).map_err(|_| {
            CertError::Codec(alloc::format!("byte slice exceeds u32: {}", data.len()))
        })?;
        self.write_u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Appends a `u32`-length-prefixed UTF-8 string.
    pub fn write_str(&mut self, s: &str) -> CertResult<()> {
        self.write_bytes(s.as_bytes())
    }

    /// Appends an optional value (`0x00` for `None`, `0x01 || encoded` for `Some`).
    pub fn write_opt<T, F>(&mut self, opt: Option<&T>, mut f: F) -> CertResult<()>
    where
        F: FnMut(&mut Self, &T) -> CertResult<()>,
    {
        match opt {
            None => {
                self.write_u8(0x00);
                Ok(())
            }
            Some(val) => {
                self.write_u8(0x01);
                f(self, val)
            }
        }
    }

    /// Appends a `u32`-count-prefixed sequence of items.
    pub fn write_vec<T, F>(&mut self, items: &[T], mut f: F) -> CertResult<()>
    where
        F: FnMut(&mut Self, &T) -> CertResult<()>,
    {
        let count = u32::try_from(items.len()).map_err(|_| {
            CertError::Codec(alloc::format!(
                "collection length exceeds u32: {}",
                items.len()
            ))
        })?;
        self.write_u32(count);
        for item in items {
            f(self, item)?;
        }
        Ok(())
    }

    /// Consumes the writer and returns the canonical byte vector.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Borrows the current buffer.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

/// Canonical big-endian binary reader enforcing strict canonicality and bounds.
#[derive(Debug, Clone)]
pub struct CanonicalReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> CanonicalReader<'a> {
    /// Wraps a byte slice for canonical decoding.
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// Remaining unread byte count.
    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> CertResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| CertError::Codec(String::from("reader offset overflow")))?;
        if end > self.input.len() {
            return Err(CertError::Codec(alloc::format!(
                "unexpected EOF: needed {n} bytes at offset {}, remaining {}",
                self.pos,
                self.remaining()
            )));
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Verifies the next 8 bytes match `expected`.
    pub fn expect_magic(&mut self, expected: &[u8; 8]) -> CertResult<()> {
        let got = self.take(8)?;
        if got != expected {
            return Err(CertError::Codec(String::from("magic header mismatch")));
        }
        Ok(())
    }

    /// Reads a single `u8`.
    pub fn read_u8(&mut self) -> CertResult<u8> {
        Ok(self.take(1)?[0])
    }

    /// Reads a canonical boolean (`0x00` or `0x01`), rejecting any other byte value.
    pub fn read_bool(&mut self) -> CertResult<bool> {
        match self.read_u8()? {
            0x00 => Ok(false),
            0x01 => Ok(true),
            other => Err(CertError::Codec(alloc::format!(
                "non-canonical boolean byte: 0x{other:02x}"
            ))),
        }
    }

    /// Reads a big-endian `u16`.
    pub fn read_u16(&mut self) -> CertResult<u16> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| CertError::Codec(String::from("u16 slice error")))?;
        Ok(u16::from_be_bytes(b))
    }

    /// Reads a big-endian `u32`.
    pub fn read_u32(&mut self) -> CertResult<u32> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| CertError::Codec(String::from("u32 slice error")))?;
        Ok(u32::from_be_bytes(b))
    }

    /// Reads a big-endian `u64`.
    pub fn read_u64(&mut self) -> CertResult<u64> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| CertError::Codec(String::from("u64 slice error")))?;
        Ok(u64::from_be_bytes(b))
    }

    /// Reads a fixed-size byte array.
    pub fn read_fixed<const N: usize>(&mut self) -> CertResult<[u8; N]> {
        let s = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    /// Reads a `u32`-length-prefixed byte vector up to `max_len`.
    pub fn read_bytes(&mut self, max_len: usize) -> CertResult<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(CertError::Codec(alloc::format!(
                "field length {len} exceeds maximum allowed {max_len}"
            )));
        }
        Ok(self.take(len)?.to_vec())
    }

    /// Reads a `u32`-length-prefixed UTF-8 string up to `max_len` bytes.
    pub fn read_str(&mut self, max_len: usize) -> CertResult<String> {
        let bytes = self.read_bytes(max_len)?;
        String::from_utf8(bytes)
            .map_err(|_| CertError::Codec(String::from("invalid UTF-8 string in canonical stream")))
    }

    /// Reads a canonical optional value (`0x00` or `0x01`).
    pub fn read_opt<T, F>(&mut self, mut f: F) -> CertResult<Option<T>>
    where
        F: FnMut(&mut Self) -> CertResult<T>,
    {
        match self.read_u8()? {
            0x00 => Ok(None),
            0x01 => Ok(Some(f(self)?)),
            tag => Err(CertError::Codec(alloc::format!(
                "non-canonical Option tag: 0x{tag:02x}"
            ))),
        }
    }

    /// Reads a `u32`-count-prefixed vector up to `max_items`.
    pub fn read_vec<T, F>(&mut self, max_items: usize, mut f: F) -> CertResult<Vec<T>>
    where
        F: FnMut(&mut Self) -> CertResult<T>,
    {
        let count = self.read_u32()? as usize;
        if count > max_items {
            return Err(CertError::Codec(alloc::format!(
                "collection count {count} exceeds maximum allowed {max_items}"
            )));
        }
        let mut items = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            items.push(f(self)?);
        }
        Ok(items)
    }

    /// Verifies that the entire input slice was consumed with zero trailing bytes.
    pub fn finish(self) -> CertResult<()> {
        if self.pos != self.input.len() {
            return Err(CertError::Codec(alloc::format!(
                "non-canonical trailing bytes: {} extra byte(s)",
                self.input.len() - self.pos
            )));
        }
        Ok(())
    }
}

/// Encodes binary bytes into RFC 7468 PEM armor with 64-character base64 lines.
pub fn encode_pem(label: &str, data: &[u8]) -> String {
    let b64 = Base64::encode_string(data);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decodes RFC 7468 PEM armor verifying `expected_label`.
pub fn decode_pem(pem: &str, expected_label: &str) -> CertResult<Vec<u8>> {
    let begin_marker = alloc::format!("-----BEGIN {expected_label}-----");
    let end_marker = alloc::format!("-----END {expected_label}-----");

    let mut inside = false;
    let mut saw_end = false;
    let mut b64_compact = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if !inside {
            if line == begin_marker {
                inside = true;
            }
            continue;
        }
        if line == end_marker {
            saw_end = true;
            break;
        }
        b64_compact.push_str(line);
    }

    if !inside || !saw_end {
        return Err(CertError::Armor(alloc::format!(
            "missing PEM boundaries for label '{expected_label}'"
        )));
    }

    Base64::decode_vec(&b64_compact)
        .map_err(|e| CertError::Armor(alloc::format!("invalid PEM base64 payload: {e}")))
}

/// Encodes bytes as unpadded Base64URL.
pub fn encode_base64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Decodes bytes from unpadded Base64URL.
pub fn decode_base64url(s: &str) -> CertResult<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(s)
        .map_err(|e| CertError::Armor(alloc::format!("invalid base64url: {e}")))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Decodes lowercase or uppercase hexadecimal into bytes.
pub fn decode_hex(hex: &str) -> CertResult<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return Err(CertError::Armor(String::from("odd-length hex string")));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> CertResult<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(CertError::Armor(alloc::format!(
            "invalid hex character: 0x{c:02x}"
        ))),
    }
}
