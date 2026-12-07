#![forbid(unsafe_code)]

//! Canonical identifiers, function content hashes, and job identities (§3.4, §4.3).

use core::fmt;
use core::str::FromStr;

use crate::hash::{Sha256Hasher, hex_decode_lower_fixed, hex_encode, sha256};

/// Errors when parsing or constructing canonical identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdError {
    InvalidHexHash,
    InvalidSliceId,
    InvalidFnHashAlg,
    InvalidJobId,
    InvalidJobKind,
    InvalidJobState,
    UlidTimestampOverflow,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHexHash => f.write_str("invalid 64-char lowercase hex sha256"),
            Self::InvalidSliceId => f.write_str("invalid canonical slice_id"),
            Self::InvalidFnHashAlg => f.write_str("unknown fn_content_hash algorithm"),
            Self::InvalidJobId => {
                f.write_str("invalid job id (expected j-<26-char Crockford ULID>)")
            }
            Self::InvalidJobKind => f.write_str("unknown job kind"),
            Self::InvalidJobState => f.write_str("unknown job state"),
            Self::UlidTimestampOverflow => f.write_str("ULID timestamp exceeds 48 bits"),
        }
    }
}

impl std::error::Error for IdError {}

/// A 32-byte SHA-256 digest with canonical 64-character lowercase hex representation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256(pub [u8; 32]);

impl Sha256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn digest(data: &[u8]) -> Self {
        Self(sha256(data))
    }

    /// First 6 bytes (12 lowercase hex digits), used by canonical handles and framing.
    pub const fn prefix6(&self) -> [u8; 6] {
        [
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5],
        ]
    }

    /// First 16 bytes, used as `key_id` in attestations (§7.1).
    pub const fn key_id(&self) -> [u8; 16] {
        [
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
            self.0[8], self.0[9], self.0[10], self.0[11], self.0[12], self.0[13], self.0[14],
            self.0[15],
        ]
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({})", self.to_hex())
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Sha256 {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex_decode_lower_fixed::<32>(s)
            .map(Self)
            .ok_or(IdError::InvalidHexHash)
    }
}

/// SHA-256 of the file as submitted to `lyse open` (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BinarySha256(pub Sha256);

impl BinarySha256 {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Sha256(bytes))
    }

    pub fn digest(data: &[u8]) -> Self {
        Self(Sha256::digest(data))
    }

    pub const fn as_sha256(&self) -> &Sha256 {
        &self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0.0
    }
}

impl fmt::Display for BinarySha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for BinarySha256 {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<Sha256>().map(Self)
    }
}

/// SHA-256 of the slice bytes; names the workspace directory `ws/<slice_sha256>/` (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SliceSha256(pub Sha256);

impl SliceSha256 {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Sha256(bytes))
    }

    pub fn digest(data: &[u8]) -> Self {
        Self(Sha256::digest(data))
    }

    pub const fn as_sha256(&self) -> &Sha256 {
        &self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0.0
    }
}

impl fmt::Display for SliceSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for SliceSha256 {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<Sha256>().map(Self)
    }
}

/// Deterministic selector of a slice inside a binary (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SliceId {
    /// Whole file for a thin binary: `"-"`.
    Thin,
    /// Architecture slice of a universal Mach-O: `"macho:<cputype>:<cpusubtype>"` in lowercase hex.
    MachO { cputype: u32, cpusubtype: u32 },
}

impl fmt::Display for SliceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Thin => f.write_str("-"),
            Self::MachO {
                cputype,
                cpusubtype,
            } => write!(f, "macho:{cputype:x}:{cpusubtype:x}"),
        }
    }
}

fn parse_canonical_hex_u32(s: &str) -> Result<u32, IdError> {
    if s.is_empty() || s.len() > 8 {
        return Err(IdError::InvalidSliceId);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(IdError::InvalidSliceId);
    }
    let mut val = 0u32;
    for &b in s.as_bytes() {
        let nibble = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            _ => return Err(IdError::InvalidSliceId),
        };
        val = (val << 4) | nibble;
    }
    Ok(val)
}

impl FromStr for SliceId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "-" {
            return Ok(Self::Thin);
        }
        let rest = s.strip_prefix("macho:").ok_or(IdError::InvalidSliceId)?;
        let (cpu_s, sub_s) = rest.split_once(':').ok_or(IdError::InvalidSliceId)?;
        if sub_s.contains(':') {
            return Err(IdError::InvalidSliceId);
        }
        let cputype = parse_canonical_hex_u32(cpu_s)?;
        let cpusubtype = parse_canonical_hex_u32(sub_s)?;
        Ok(Self::MachO {
            cputype,
            cpusubtype,
        })
    }
}

/// Canonical function identity `(binary_sha256, slice_id, entry_va)` (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnId {
    pub binary_sha256: BinarySha256,
    pub slice_id: SliceId,
    pub entry_va: u64,
}

/// Algorithm identifier for [`FnContentHash`] (§4.3, §7.4).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FnHashAlg {
    /// Basic-block normalized function hash (`"lyse-fnhash-v1"`).
    LyseFnHashV1 = 1,
    /// Direct byte-range hash used by `check --mode bytes` on `const` claims (`"range-v1"`).
    RangeV1 = 2,
}

impl FnHashAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LyseFnHashV1 => "lyse-fnhash-v1",
            Self::RangeV1 => "range-v1",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::LyseFnHashV1),
            2 => Some(Self::RangeV1),
            _ => None,
        }
    }
}

impl fmt::Display for FnHashAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FnHashAlg {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "lyse-fnhash-v1" => Ok(Self::LyseFnHashV1),
            "range-v1" => Ok(Self::RangeV1),
            _ => Err(IdError::InvalidFnHashAlg),
        }
    }
}

/// Function content hash paired with its algorithm version (INV-ID-2, INV-ID-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnContentHash {
    pub alg: FnHashAlg,
    pub hash: Sha256,
}

/// Normalized basic block input for `lyse-fnhash-v1` (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedBlock {
    /// Offset of the block start from `entry_va`.
    pub offset_from_entry: u64,
    /// Normalized bytes of each instruction in the block, in execution order.
    pub instructions: Vec<Vec<u8>>,
}

impl FnContentHash {
    /// Compute `lyse-fnhash-v1` over normalized basic blocks (§4.3).
    ///
    /// Blocks are sorted by `offset_from_entry` so the result is invariant to
    /// discovery order and base address (INV-ID-2).
    pub fn compute_fn_hash_v1(isa_id: &str, blocks: &[NormalizedBlock]) -> Self {
        let mut order: Vec<usize> = (0..blocks.len()).collect();
        order.sort_by_key(|&i| blocks[i].offset_from_entry);

        let mut h = Sha256Hasher::new();
        h.update(b"lyse-fnhash-v1");
        h.update_len_prefixed(isa_id.as_bytes());
        let block_count = u32::try_from(order.len()).unwrap_or(u32::MAX);
        h.update(&block_count.to_le_bytes());

        for idx in order {
            let blk = &blocks[idx];
            h.update(&blk.offset_from_entry.to_le_bytes());
            let insn_count = u32::try_from(blk.instructions.len()).unwrap_or(u32::MAX);
            h.update(&insn_count.to_le_bytes());
            for insn in &blk.instructions {
                let len = u16::try_from(insn.len()).unwrap_or(u16::MAX);
                h.update(&len.to_le_bytes());
                h.update(insn);
            }
        }

        Self {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256(h.finalize()),
        }
    }

    /// Compute `range-v1` hash for `const` byte-range checks (§7.4).
    pub fn compute_range_v1(range_bytes: &[u8]) -> Self {
        Self {
            alg: FnHashAlg::RangeV1,
            hash: Sha256::digest(range_bytes),
        }
    }
}

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn decode_crockford(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'J'..=b'K' => Some(b - b'J' + 18),
        b'M'..=b'N' => Some(b - b'M' + 20),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        _ => None,
    }
}

/// Canonical job identifier of the form `j-<26-char Crockford Base32 ULID>` (§3.4).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId([u8; 16]);

impl JobId {
    /// Construct a `JobId` from a 48-bit Unix millisecond timestamp and 80 bits of randomness.
    pub fn from_parts(timestamp_ms: u64, random_80: [u8; 10]) -> Result<Self, IdError> {
        if timestamp_ms >= (1u64 << 48) {
            return Err(IdError::UlidTimestampOverflow);
        }
        let mut raw = [0u8; 16];
        let ts = timestamp_ms.to_be_bytes();
        raw[..6].copy_from_slice(&ts[2..8]);
        raw[6..16].copy_from_slice(&random_80);
        Ok(Self(raw))
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    pub fn timestamp_ms(&self) -> u64 {
        let mut buf = [0u8; 8];
        buf[2..8].copy_from_slice(&self.0[..6]);
        u64::from_be_bytes(buf)
    }

    /// Format as canonical `j-<ULID>`.
    pub fn to_canonical_string(&self) -> String {
        let v = u128::from_be_bytes(self.0);
        let mut out = String::with_capacity(28);
        out.push_str("j-");
        for i in (0..26).rev() {
            let idx = ((v >> (i * 5)) & 0x1f) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
        }
        out
    }
}

impl fmt::Debug for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JobId({})", self.to_canonical_string())
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl FromStr for JobId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ulid = s.strip_prefix("j-").ok_or(IdError::InvalidJobId)?;
        let bytes = ulid.as_bytes();
        if bytes.len() != 26 {
            return Err(IdError::InvalidJobId);
        }
        // First character must be 0..=7 so 128-bit value does not overflow.
        let first = decode_crockford(bytes[0]).ok_or(IdError::InvalidJobId)?;
        if first > 7 {
            return Err(IdError::InvalidJobId);
        }
        let mut acc: u128 = first as u128;
        for &b in &bytes[1..] {
            let d = decode_crockford(b).ok_or(IdError::InvalidJobId)?;
            acc = (acc << 5) | (d as u128);
        }
        Ok(Self(acc.to_be_bytes()))
    }
}

/// Kind of daemon job (§3.4, §8.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JobKind {
    Open = 1,
    IndexT0T1 = 2,
    RenderAsm = 3,
    DecompT2 = 4,
    DecompT3 = 5,
    ClaimWrite = 6,
    MechCheck = 7,
    VerifyCheck = 8,
    RunTrace = 9,
}

impl JobKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Open),
            2 => Some(Self::IndexT0T1),
            3 => Some(Self::RenderAsm),
            4 => Some(Self::DecompT2),
            5 => Some(Self::DecompT3),
            6 => Some(Self::ClaimWrite),
            7 => Some(Self::MechCheck),
            8 => Some(Self::VerifyCheck),
            9 => Some(Self::RunTrace),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::IndexT0T1 => "index_t0_t1",
            Self::RenderAsm => "render_asm",
            Self::DecompT2 => "decomp_t2",
            Self::DecompT3 => "decomp_t3",
            Self::ClaimWrite => "claim_write",
            Self::MechCheck => "mech_check",
            Self::VerifyCheck => "verify_check",
            Self::RunTrace => "run_trace",
        }
    }
}

impl fmt::Display for JobKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JobKind {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "index_t0_t1" => Ok(Self::IndexT0T1),
            "render_asm" => Ok(Self::RenderAsm),
            "decomp_t2" => Ok(Self::DecompT2),
            "decomp_t3" => Ok(Self::DecompT3),
            "claim_write" => Ok(Self::ClaimWrite),
            "mech_check" => Ok(Self::MechCheck),
            "verify_check" => Ok(Self::VerifyCheck),
            "run_trace" => Ok(Self::RunTrace),
            _ => Err(IdError::InvalidJobKind),
        }
    }
}

/// Lifecycle state of a daemon job (§3.4).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JobState {
    Queued = 1,
    Running = 2,
    Done = 3,
    Failed = 4,
    Canceled = 5,
}

impl JobState {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Queued),
            2 => Some(Self::Running),
            3 => Some(Self::Done),
            4 => Some(Self::Failed),
            5 => Some(Self::Canceled),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Canceled)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
        }
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JobState {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "done" => Ok(Self::Done),
            "failed" => Ok(Self::Failed),
            "canceled" => Ok(Self::Canceled),
            _ => Err(IdError::InvalidJobState),
        }
    }
}

/// Canonical job coalescing key (INV-JOB-2):
/// `SHA-256("lyse-jobkey-v1" || kind || workspace_tag || workspace || len(args) || canonical_args)`.
pub fn job_key(kind: JobKind, workspace: Option<&SliceSha256>, canonical_args: &[u8]) -> Sha256 {
    let mut h = Sha256Hasher::new();
    h.update(b"lyse-jobkey-v1");
    h.update(&[kind.as_u8()]);
    match workspace {
        Some(ws) => {
            h.update(&[1]);
            h.update(ws.as_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
    h.update_len_prefixed(canonical_args);
    Sha256(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_display_parse_roundtrip() {
        let digest = Sha256::digest(b"lyse");
        let text = digest.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(text.parse::<Sha256>().unwrap(), digest);
        // Uppercase rejected for canonical strictness
        assert!(text.to_uppercase().parse::<Sha256>().is_err());
        assert!("abcd".parse::<Sha256>().is_err());
    }

    #[test]
    fn slice_id_canonical_roundtrip() {
        assert_eq!(SliceId::Thin.to_string(), "-");
        assert_eq!("-".parse::<SliceId>().unwrap(), SliceId::Thin);

        let arm64 = SliceId::MachO {
            cputype: 0x0100_000c,
            cpusubtype: 0,
        };
        assert_eq!(arm64.to_string(), "macho:100000c:0");
        assert_eq!("macho:100000c:0".parse::<SliceId>().unwrap(), arm64);

        // Reject non-canonical forms
        assert!("macho:0100000c:0".parse::<SliceId>().is_err());
        assert!("macho:0x100000c:0".parse::<SliceId>().is_err());
        assert!("macho:100000C:0".parse::<SliceId>().is_err());
        assert!("macho:100000c:0:1".parse::<SliceId>().is_err());
        assert!("elf:0".parse::<SliceId>().is_err());
    }

    #[test]
    fn job_id_ulid_roundtrip_and_validation() {
        let ts = 1_765_000_000_000u64;
        let rand = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22];
        let jid = JobId::from_parts(ts, rand).unwrap();
        assert_eq!(jid.timestamp_ms(), ts);
        let text = jid.to_string();
        assert!(text.starts_with("j-"));
        assert_eq!(text.len(), 28);
        assert_eq!(text.parse::<JobId>().unwrap(), jid);

        // Reject invalid ULIDs (overflow first char, lowercase, I/L/O/U, wrong len)
        assert!("j-80000000000000000000000000".parse::<JobId>().is_err());
        assert!("j-0123456789ABCDEFGHJKMNPQRS".len() == 28);
        assert!("j-0123456789abcdefghjkmnpqrs".parse::<JobId>().is_err());
        assert!("j-0123456789IBCDEFGHJKMNPQRS".parse::<JobId>().is_err());
        assert!("x-0123456789ABCDEFGHJKMNPQRS".parse::<JobId>().is_err());
        assert!("j-0123".parse::<JobId>().is_err());
        assert!(JobId::from_parts(1u64 << 48, rand).is_err());
    }

    #[test]
    fn fn_content_hash_order_invariant() {
        let b1 = NormalizedBlock {
            offset_from_entry: 0,
            instructions: vec![vec![0x55], vec![0x48, 0x89, 0xe5]],
        };
        let b2 = NormalizedBlock {
            offset_from_entry: 0x10,
            instructions: vec![vec![0xc3]],
        };
        let h_a = FnContentHash::compute_fn_hash_v1("x86_64", &[b1.clone(), b2.clone()]);
        let h_b = FnContentHash::compute_fn_hash_v1("x86_64", &[b2, b1]);
        assert_eq!(h_a, h_b);
        assert_eq!(h_a.alg, FnHashAlg::LyseFnHashV1);

        let h_arm = FnContentHash::compute_fn_hash_v1("aarch64", &[]);
        let h_x86 = FnContentHash::compute_fn_hash_v1("x86_64", &[]);
        assert_ne!(h_arm, h_x86);
    }

    #[test]
    fn job_key_distinguishes_kind_workspace_and_args() {
        let ws = SliceSha256::digest(b"slice-a");
        let k1 = job_key(JobKind::DecompT2, Some(&ws), &0x401000u64.to_le_bytes());
        let k2 = job_key(JobKind::DecompT2, Some(&ws), &0x401000u64.to_le_bytes());
        let k3 = job_key(JobKind::DecompT3, Some(&ws), &0x401000u64.to_le_bytes());
        let k4 = job_key(JobKind::DecompT2, None, &0x401000u64.to_le_bytes());
        let k5 = job_key(JobKind::DecompT2, Some(&ws), &0x402000u64.to_le_bytes());
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
        assert_ne!(k1, k5);
    }
}
