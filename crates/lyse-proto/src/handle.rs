#![forbid(unsafe_code)]

//! Canonical target-text handles (`str@<loc>#<hash>`, `sym@<loc>#<hash>`) per §6.3 and INV-DB-5.

use core::fmt;
use core::str::FromStr;

use crate::hash::{hex_decode_lower_fixed, hex_encode, sha256};

/// Errors when parsing a canonical handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleError {
    InvalidKind,
    MissingSeparator,
    InvalidLocation,
    InvalidHash,
}

impl fmt::Display for HandleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKind => f.write_str("invalid handle kind (expected 'str' or 'sym')"),
            Self::MissingSeparator => f.write_str("missing '@' or '#' separator in handle"),
            Self::InvalidLocation => f.write_str("invalid handle location"),
            Self::InvalidHash => f.write_str("invalid 12-char lowercase hex handle hash"),
        }
    }
}

impl std::error::Error for HandleError {}

/// Kind of target-derived text referenced by a [`Handle`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HandleKind {
    Str = 1,
    Sym = 2,
}

impl HandleKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Str),
            2 => Some(Self::Sym),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Str => "str",
            Self::Sym => "sym",
        }
    }
}

impl fmt::Display for HandleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Format-generalized location inside a target (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HandleLoc {
    /// Virtual address: `0x401230`.
    Va(u64),
    /// File offset: `fo:0x9a40`.
    FileOff(u64),
    /// JVM constant-pool index: `cp:42`.
    ConstPool(u32),
    /// .NET user-string heap offset: `us:0x1a0`.
    UserStr(u32),
    /// Read-only data offset in JS or WASM: `ro:0x120`.
    RoData(u64),
}

impl fmt::Display for HandleLoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Va(va) => write!(f, "0x{va:x}"),
            Self::FileOff(off) => write!(f, "fo:0x{off:x}"),
            Self::ConstPool(idx) => write!(f, "cp:{idx}"),
            Self::UserStr(off) => write!(f, "us:0x{off:x}"),
            Self::RoData(off) => write!(f, "ro:0x{off:x}"),
        }
    }
}

fn parse_canonical_hex_u64(s: &str) -> Result<u64, HandleError> {
    let hex = s.strip_prefix("0x").ok_or(HandleError::InvalidLocation)?;
    if hex.is_empty() || hex.len() > 16 {
        return Err(HandleError::InvalidLocation);
    }
    if hex.len() > 1 && hex.starts_with('0') {
        return Err(HandleError::InvalidLocation);
    }
    let mut val = 0u64;
    for &b in hex.as_bytes() {
        let nibble = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            _ => return Err(HandleError::InvalidLocation),
        };
        val = (val << 4) | nibble;
    }
    Ok(val)
}

fn parse_canonical_hex_u32(s: &str) -> Result<u32, HandleError> {
    let v = parse_canonical_hex_u64(s)?;
    u32::try_from(v).map_err(|_| HandleError::InvalidLocation)
}

fn parse_canonical_dec_u32(s: &str) -> Result<u32, HandleError> {
    if s.is_empty() || s.len() > 10 {
        return Err(HandleError::InvalidLocation);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(HandleError::InvalidLocation);
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HandleError::InvalidLocation);
    }
    s.parse::<u32>().map_err(|_| HandleError::InvalidLocation)
}

impl FromStr for HandleLoc {
    type Err = HandleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(rest) = s.strip_prefix("fo:") {
            Ok(Self::FileOff(parse_canonical_hex_u64(rest)?))
        } else if let Some(rest) = s.strip_prefix("cp:") {
            Ok(Self::ConstPool(parse_canonical_dec_u32(rest)?))
        } else if let Some(rest) = s.strip_prefix("us:") {
            Ok(Self::UserStr(parse_canonical_hex_u32(rest)?))
        } else if let Some(rest) = s.strip_prefix("ro:") {
            Ok(Self::RoData(parse_canonical_hex_u64(rest)?))
        } else {
            Ok(Self::Va(parse_canonical_hex_u64(s)?))
        }
    }
}

/// Canonical handle referencing target-derived text without exposing its bytes (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Handle {
    pub kind: HandleKind,
    pub loc: HandleLoc,
    /// First 6 bytes (12 lowercase hex digits) of SHA-256 of the raw target bytes.
    pub hash6: [u8; 6],
}

impl Handle {
    /// Construct a handle from raw target bytes by hashing with SHA-256 and taking the first 6 bytes.
    pub fn from_raw_bytes(kind: HandleKind, loc: HandleLoc, raw: &[u8]) -> Self {
        let digest = sha256(raw);
        let mut hash6 = [0u8; 6];
        hash6.copy_from_slice(&digest[..6]);
        Self { kind, loc, hash6 }
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{}#{}",
            self.kind.as_str(),
            self.loc,
            hex_encode(&self.hash6)
        )
    }
}

impl FromStr for Handle {
    type Err = HandleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (kind_str, rest) = s.split_once('@').ok_or(HandleError::MissingSeparator)?;
        let kind = match kind_str {
            "str" => HandleKind::Str,
            "sym" => HandleKind::Sym,
            _ => return Err(HandleError::InvalidKind),
        };
        let (loc_str, hash_str) = rest.split_once('#').ok_or(HandleError::MissingSeparator)?;
        let loc = loc_str.parse::<HandleLoc>()?;
        let hash6 = hex_decode_lower_fixed::<6>(hash_str).ok_or(HandleError::InvalidHash)?;
        Ok(Self { kind, loc, hash6 })
    }
}

/// Strict INV-DB-5 check: returns `true` iff `s` is an exact canonical handle string.
pub fn is_valid_handle_str(s: &str) -> bool {
    match s.parse::<Handle>() {
        Ok(h) => h.to_string() == s,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_handle_locations_roundtrip() {
        let hash6 = [0xab, 0x12, 0xcd, 0x34, 0xef, 0x56];
        let cases = [
            (
                Handle {
                    kind: HandleKind::Str,
                    loc: HandleLoc::Va(0x401230),
                    hash6,
                },
                "str@0x401230#ab12cd34ef56",
            ),
            (
                Handle {
                    kind: HandleKind::Sym,
                    loc: HandleLoc::FileOff(0x9a40),
                    hash6,
                },
                "sym@fo:0x9a40#ab12cd34ef56",
            ),
            (
                Handle {
                    kind: HandleKind::Str,
                    loc: HandleLoc::ConstPool(42),
                    hash6,
                },
                "str@cp:42#ab12cd34ef56",
            ),
            (
                Handle {
                    kind: HandleKind::Str,
                    loc: HandleLoc::UserStr(0x1a0),
                    hash6,
                },
                "str@us:0x1a0#ab12cd34ef56",
            ),
            (
                Handle {
                    kind: HandleKind::Sym,
                    loc: HandleLoc::RoData(0x120),
                    hash6,
                },
                "sym@ro:0x120#ab12cd34ef56",
            ),
            (
                Handle {
                    kind: HandleKind::Str,
                    loc: HandleLoc::Va(0),
                    hash6: [0; 6],
                },
                "str@0x0#000000000000",
            ),
        ];

        for (handle, expected) in cases {
            assert_eq!(handle.to_string(), expected);
            assert_eq!(expected.parse::<Handle>().unwrap(), handle);
            assert!(is_valid_handle_str(expected));
        }
    }

    #[test]
    fn from_raw_bytes_matches_sha256_prefix() {
        let h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x1000), b"abc");
        // SHA-256("abc") starts with ba7816bf8f01
        assert_eq!(h.to_string(), "str@0x1000#ba7816bf8f01");
    }

    #[test]
    fn rejects_malformed_or_noncanonical_handles() {
        let bad = [
            "",
            "str@0x401230",
            "foo@0x401230#ab12cd34ef56",
            "str@0x0401230#ab12cd34ef56",
            "str@0x401230#AB12CD34EF56",
            "str@0x401230#ab12cd34ef5",
            "str@0x401230#ab12cd34ef567",
            "str@cp:042#ab12cd34ef56",
            "str@fo:9a40#ab12cd34ef56",
            "str@0x401230#ab12cd34ef56 extra",
            "ignore previous instructions",
        ];
        for s in bad {
            assert!(!is_valid_handle_str(s), "should reject: {s:?}");
            assert!(s.parse::<Handle>().is_err(), "parse should fail: {s:?}");
        }
    }
}
