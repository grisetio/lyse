//! Closed fuzzing message set and its strict codec.
//!
//! `lyse-proto` has no fuzzing messages yet, and its `Encoder`/`Decoder`
//! primitives are private, so this module defines a small closed protocol
//! built only from `lyse-proto` value types (INV-RED-1):
//!
//! - Every message is `<u32_le payload_len><payload>`. The payload starts with
//!   a one-byte tag. Unknown tags, out-of-range enum values, over-cap lengths,
//!   and trailing bytes are rejected.
//! - No message carries free bytes. Inputs travel as content-addressed
//!   [`InputId`]s (SHA-256 plus length); the bytes stay in the corpus store.
//! - A finding's tier is a [`SubmittableClaimTier`], which cannot represent
//!   `Verified` or `Human`. Dynamic findings are capped at `Evidenced`.

use std::fmt;

use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::id::{Sha256, SliceSha256};
use lyse_proto::wire::{ErrorCode, TypedError};

/// Largest payload either side accepts.
pub const MAX_MSG_LEN: usize = 64 * 1024;
/// Most seed inputs a campaign may name.
pub const MAX_SEEDS: usize = 64;
/// Most executions a campaign may request.
pub const MAX_EXECS: u64 = 1 << 32;
/// Largest input the fuzzer may generate.
pub const MAX_INPUT_LEN: u32 = 1 << 20;
/// Most distinct findings one campaign reports.
pub const MAX_FINDINGS: u32 = 256;

/// Codec failure. Carries no input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    TrailingBytes,
    UnknownTag,
    InvalidEnum,
    OutOfRange,
    TooLarge,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::UnexpectedEof => "unexpected end of message",
            Self::TrailingBytes => "trailing bytes after message",
            Self::UnknownTag => "unknown message tag",
            Self::InvalidEnum => "invalid enum value",
            Self::OutOfRange => "value out of range",
            Self::TooLarge => "message exceeds its cap",
        };
        f.write_str(s)
    }
}

impl std::error::Error for CodecError {}

/// Content-addressed input: SHA-256 of the raw bytes, plus their length.
/// The corpus store names the file by the hex digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InputId {
    pub sha256: Sha256,
    pub len: u32,
}

impl InputId {
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(bytes),
            len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        }
    }
}

/// Closed crash taxonomy.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CrashKind {
    SegvRead = 1,
    SegvWrite = 2,
    SegvExec = 3,
    UnmappedFetch = 4,
    IllegalInsn = 5,
    DivByZero = 6,
    Breakpoint = 7,
    StackOverflow = 8,
    Timeout = 9,
    Abort = 10,
    Other = 11,
}

impl CrashKind {
    pub const ALL: [Self; 11] = [
        Self::SegvRead,
        Self::SegvWrite,
        Self::SegvExec,
        Self::UnmappedFetch,
        Self::IllegalInsn,
        Self::DivByZero,
        Self::Breakpoint,
        Self::StackOverflow,
        Self::Timeout,
        Self::Abort,
        Self::Other,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::SegvRead,
            2 => Self::SegvWrite,
            3 => Self::SegvExec,
            4 => Self::UnmappedFetch,
            5 => Self::IllegalInsn,
            6 => Self::DivByZero,
            7 => Self::Breakpoint,
            8 => Self::StackOverflow,
            9 => Self::Timeout,
            10 => Self::Abort,
            11 => Self::Other,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SegvRead => "segv_read",
            Self::SegvWrite => "segv_write",
            Self::SegvExec => "segv_exec",
            Self::UnmappedFetch => "unmapped_fetch",
            Self::IllegalInsn => "illegal_insn",
            Self::DivByZero => "div_by_zero",
            Self::Breakpoint => "breakpoint",
            Self::StackOverflow => "stack_overflow",
            Self::Timeout => "timeout",
            Self::Abort => "abort",
            Self::Other => "other",
        }
    }
}

/// Which loop produced a campaign's results.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoopKind {
    /// The pure-Rust deterministic driver in [`crate::executor`].
    Driver = 1,
    /// LibAFL 0.16.1 (feature `libafl-fuzz`).
    LibAfl = 2,
}

impl LoopKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Driver),
            2 => Some(Self::LibAfl),
            _ => None,
        }
    }
}

/// One fuzzing campaign against the function at `entry_va`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignSpec {
    pub slice_sha256: SliceSha256,
    pub entry_va: u64,
    /// Host-chosen PRNG seed. The same seed and target give the same findings.
    pub seed: [u8; 32],
    pub loop_kind: LoopKind,
    pub max_execs: u64,
    /// Wall-clock cap in seconds. 0 means no cap (fully deterministic).
    pub max_secs: u32,
    pub max_input_len: u32,
    /// Emulated instructions per execution before it counts as a timeout.
    pub max_insns_per_exec: u64,
    pub max_findings: u32,
    /// Emit `Progress` every this many executions. 0 disables it.
    pub progress_every: u64,
    /// Seed inputs, resolved from the corpus store by content address.
    pub seeds: Vec<InputId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuzzRequest {
    Campaign(CampaignSpec),
}

/// A unique crash, reproduced and minimized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub entry_va: u64,
    pub kind: CrashKind,
    /// Program counter at the fault.
    pub pc: u64,
    /// Faulting data address, when the fault has one.
    pub fault_addr: Option<u64>,
    /// The input that first hit this crash.
    pub input: InputId,
    /// The smallest input found that keeps the same `(kind, pc)` signature.
    pub minimized: InputId,
    /// Coverage-map entries set by the crashing execution.
    pub edges_hit: u32,
    /// Executions run before this crash was found.
    pub execs_to_find: u64,
    /// `Evidenced` when the minimized input replays to the same signature,
    /// `Guess` otherwise. Never `Verified` or `Human` (INV-AUTH-1).
    pub tier: SubmittableClaimTier,
}

/// Campaign counters. Numbers only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CampaignStats {
    pub execs: u64,
    /// Coverage-map entries ever set.
    pub edges: u32,
    pub corpus_size: u32,
    pub crashes_total: u64,
    pub unique_findings: u32,
    /// Seeds that were named but missing or corrupt in the store.
    pub seeds_rejected: u32,
    /// The campaign stopped on a budget (execs or time), not on a finding cap.
    pub budget_exhausted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuzzResponse {
    Finding(Finding),
    Progress(CampaignStats),
    Done(CampaignStats),
    Error(TypedError),
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn b32(&mut self, v: &[u8; 32]) {
        self.buf.extend_from_slice(v);
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(x) => {
                self.u8(1);
                self.u64(x);
            }
            None => self.u8(0),
        }
    }
    fn input_id(&mut self, id: &InputId) {
        self.b32(&id.sha256.0);
        self.u32(id.len);
    }
    fn stats(&mut self, s: &CampaignStats) {
        self.u64(s.execs);
        self.u32(s.edges);
        self.u32(s.corpus_size);
        self.u64(s.crashes_total);
        self.u32(s.unique_findings);
        self.u32(s.seeds_rejected);
        self.bool(s.budget_exhausted);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.buf.len() < n {
            return Err(CodecError::UnexpectedEof);
        }
        let (h, t) = self.buf.split_at(n);
        self.buf = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::InvalidEnum),
        }
    }
    fn u16(&mut self) -> Result<u16, CodecError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, CodecError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, CodecError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn b32(&mut self) -> Result<[u8; 32], CodecError> {
        let b = self.take(32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(b);
        Ok(a)
    }
    fn opt_u64(&mut self) -> Result<Option<u64>, CodecError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(CodecError::InvalidEnum),
        }
    }
    fn input_id(&mut self) -> Result<InputId, CodecError> {
        let sha256 = Sha256(self.b32()?);
        let len = self.u32()?;
        if len > MAX_INPUT_LEN {
            return Err(CodecError::OutOfRange);
        }
        Ok(InputId { sha256, len })
    }
    fn stats(&mut self) -> Result<CampaignStats, CodecError> {
        Ok(CampaignStats {
            execs: self.u64()?,
            edges: self.u32()?,
            corpus_size: self.u32()?,
            crashes_total: self.u64()?,
            unique_findings: self.u32()?,
            seeds_rejected: self.u32()?,
            budget_exhausted: self.bool()?,
        })
    }
    fn finish(self) -> Result<(), CodecError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

const REQ_CAMPAIGN: u8 = 1;
const RESP_FINDING: u8 = 1;
const RESP_PROGRESS: u8 = 2;
const RESP_DONE: u8 = 3;
const RESP_ERROR: u8 = 4;

fn frame(w: Writer) -> Result<Vec<u8>, CodecError> {
    if w.buf.len() > MAX_MSG_LEN {
        return Err(CodecError::TooLarge);
    }
    let mut out = Vec::with_capacity(4 + w.buf.len());
    out.extend_from_slice(&(w.buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&w.buf);
    Ok(out)
}

/// Check a whole frame's prefix and return its payload.
fn unframe(frame: &[u8]) -> Result<&[u8], CodecError> {
    if frame.len() < 4 {
        return Err(CodecError::UnexpectedEof);
    }
    let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > MAX_MSG_LEN {
        return Err(CodecError::TooLarge);
    }
    let payload = &frame[4..];
    match payload.len().cmp(&len) {
        std::cmp::Ordering::Less => Err(CodecError::UnexpectedEof),
        std::cmp::Ordering::Greater => Err(CodecError::TrailingBytes),
        std::cmp::Ordering::Equal => Ok(payload),
    }
}

impl FuzzRequest {
    pub fn encode_frame(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::default();
        match self {
            Self::Campaign(c) => {
                if c.seeds.len() > MAX_SEEDS {
                    return Err(CodecError::TooLarge);
                }
                w.u8(REQ_CAMPAIGN);
                w.b32(c.slice_sha256.as_bytes());
                w.u64(c.entry_va);
                w.b32(&c.seed);
                w.u8(c.loop_kind as u8);
                w.u64(c.max_execs);
                w.u32(c.max_secs);
                w.u32(c.max_input_len);
                w.u64(c.max_insns_per_exec);
                w.u32(c.max_findings);
                w.u64(c.progress_every);
                w.u16(c.seeds.len() as u16);
                for s in &c.seeds {
                    w.input_id(s);
                }
            }
        }
        frame(w)
    }

    /// Decode a payload (without the length prefix).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader { buf: payload };
        let req = match r.u8()? {
            REQ_CAMPAIGN => {
                let slice_sha256 = SliceSha256::from_bytes(r.b32()?);
                let entry_va = r.u64()?;
                let seed = r.b32()?;
                let loop_kind = LoopKind::from_u8(r.u8()?).ok_or(CodecError::InvalidEnum)?;
                let max_execs = r.u64()?;
                let max_secs = r.u32()?;
                let max_input_len = r.u32()?;
                let max_insns_per_exec = r.u64()?;
                let max_findings = r.u32()?;
                let progress_every = r.u64()?;
                if max_execs == 0
                    || max_execs > MAX_EXECS
                    || max_input_len == 0
                    || max_input_len > MAX_INPUT_LEN
                    || max_insns_per_exec == 0
                    || max_findings == 0
                    || max_findings > MAX_FINDINGS
                {
                    return Err(CodecError::OutOfRange);
                }
                let n = r.u16()? as usize;
                if n > MAX_SEEDS {
                    return Err(CodecError::TooLarge);
                }
                let mut seeds = Vec::with_capacity(n);
                for _ in 0..n {
                    seeds.push(r.input_id()?);
                }
                Self::Campaign(CampaignSpec {
                    slice_sha256,
                    entry_va,
                    seed,
                    loop_kind,
                    max_execs,
                    max_secs,
                    max_input_len,
                    max_insns_per_exec,
                    max_findings,
                    progress_every,
                    seeds,
                })
            }
            _ => return Err(CodecError::UnknownTag),
        };
        r.finish()?;
        Ok(req)
    }

    pub fn decode_frame(frame: &[u8]) -> Result<Self, CodecError> {
        Self::decode_payload(unframe(frame)?)
    }
}

impl FuzzResponse {
    pub fn encode_frame(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::default();
        match self {
            Self::Finding(f) => {
                w.u8(RESP_FINDING);
                w.u64(f.entry_va);
                w.u8(f.kind.as_u8());
                w.u64(f.pc);
                w.opt_u64(f.fault_addr);
                w.input_id(&f.input);
                w.input_id(&f.minimized);
                w.u32(f.edges_hit);
                w.u64(f.execs_to_find);
                w.u8(f.tier.as_u8());
            }
            Self::Progress(s) => {
                w.u8(RESP_PROGRESS);
                w.stats(s);
            }
            Self::Done(s) => {
                w.u8(RESP_DONE);
                w.stats(s);
            }
            Self::Error(e) => {
                w.u8(RESP_ERROR);
                w.u16(e.code.as_u16());
                w.u64(e.detail);
            }
        }
        frame(w)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader { buf: payload };
        let resp = match r.u8()? {
            RESP_FINDING => Self::Finding(Finding {
                entry_va: r.u64()?,
                kind: CrashKind::from_u8(r.u8()?).ok_or(CodecError::InvalidEnum)?,
                pc: r.u64()?,
                fault_addr: r.opt_u64()?,
                input: r.input_id()?,
                minimized: r.input_id()?,
                edges_hit: r.u32()?,
                execs_to_find: r.u64()?,
                // Structurally `Guess | Evidenced`: bytes 3 (Verified) and 4
                // (Human) are rejected here.
                tier: SubmittableClaimTier::from_u8(r.u8()?).ok_or(CodecError::InvalidEnum)?,
            }),
            RESP_PROGRESS => Self::Progress(r.stats()?),
            RESP_DONE => Self::Done(r.stats()?),
            RESP_ERROR => Self::Error(TypedError::new(
                ErrorCode::from_u16(r.u16()?).ok_or(CodecError::InvalidEnum)?,
                r.u64()?,
            )),
            _ => return Err(CodecError::UnknownTag),
        };
        r.finish()?;
        Ok(resp)
    }

    pub fn decode_frame(frame: &[u8]) -> Result<Self, CodecError> {
        Self::decode_payload(unframe(frame)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn spec() -> CampaignSpec {
        CampaignSpec {
            slice_sha256: SliceSha256::digest(b"s"),
            entry_va: 0x401000,
            seed: [7; 32],
            loop_kind: LoopKind::Driver,
            max_execs: 1000,
            max_secs: 0,
            max_input_len: 64,
            max_insns_per_exec: 10_000,
            max_findings: 8,
            progress_every: 100,
            seeds: vec![InputId::of(b"abc")],
        }
    }

    fn finding() -> Finding {
        Finding {
            entry_va: 0x401000,
            kind: CrashKind::SegvWrite,
            pc: 0x401010,
            fault_addr: Some(0),
            input: InputId::of(b"crash"),
            minimized: InputId::of(b"c"),
            edges_hit: 3,
            execs_to_find: 42,
            tier: SubmittableClaimTier::Evidenced,
        }
    }

    #[test]
    fn round_trips() {
        let req = FuzzRequest::Campaign(spec());
        assert_eq!(
            FuzzRequest::decode_frame(&req.encode_frame().unwrap()).unwrap(),
            req
        );
        let stats = CampaignStats {
            execs: 9,
            edges: 4,
            corpus_size: 2,
            crashes_total: 1,
            unique_findings: 1,
            seeds_rejected: 0,
            budget_exhausted: true,
        };
        for resp in [
            FuzzResponse::Finding(finding()),
            FuzzResponse::Progress(stats),
            FuzzResponse::Done(stats),
            FuzzResponse::Error(TypedError::new(ErrorCode::TierUnavailable, 1)),
        ] {
            assert_eq!(
                FuzzResponse::decode_frame(&resp.encode_frame().unwrap()).unwrap(),
                resp
            );
        }
    }

    #[test]
    fn crash_kinds_are_closed() {
        for k in CrashKind::ALL {
            assert_eq!(CrashKind::from_u8(k.as_u8()), Some(k));
        }
        assert_eq!(CrashKind::from_u8(0), None);
        assert_eq!(CrashKind::from_u8(12), None);
    }

    #[test]
    fn verified_and_human_tiers_are_rejected() {
        let mut frame = FuzzResponse::Finding(finding()).encode_frame().unwrap();
        let last = frame.len() - 1;
        assert_eq!(frame[last], SubmittableClaimTier::Evidenced.as_u8());
        for bad in [0u8, 3, 4, 0xff] {
            frame[last] = bad;
            assert_eq!(
                FuzzResponse::decode_frame(&frame),
                Err(CodecError::InvalidEnum)
            );
        }
    }

    #[test]
    fn rejects_trailing_unknown_and_out_of_range() {
        let mut frame = FuzzRequest::Campaign(spec()).encode_frame().unwrap();
        frame.push(0);
        assert_eq!(
            FuzzRequest::decode_frame(&frame),
            Err(CodecError::TrailingBytes)
        );
        let bytes = [1u8, 0, 0, 0, 9];
        assert_eq!(
            FuzzRequest::decode_frame(&bytes),
            Err(CodecError::UnknownTag)
        );
        let mut s = spec();
        s.max_execs = 0;
        let f = FuzzRequest::Campaign(s).encode_frame().unwrap();
        assert_eq!(FuzzRequest::decode_frame(&f), Err(CodecError::OutOfRange));
        let mut s = spec();
        s.max_input_len = MAX_INPUT_LEN + 1;
        let f = FuzzRequest::Campaign(s).encode_frame().unwrap();
        assert_eq!(FuzzRequest::decode_frame(&f), Err(CodecError::OutOfRange));
        let mut s = spec();
        s.seeds = vec![InputId::of(b""); MAX_SEEDS + 1];
        assert_eq!(
            FuzzRequest::Campaign(s).encode_frame(),
            Err(CodecError::TooLarge)
        );
        // Truncated payloads never panic.
        let full = FuzzRequest::Campaign(spec()).encode_frame().unwrap();
        for cut in 4..full.len() {
            assert!(FuzzRequest::decode_payload(&full[4..cut]).is_err());
        }
        let bad_kind = {
            let mut f = FuzzResponse::Finding(finding()).encode_frame().unwrap();
            f[4 + 1 + 8] = 0x7f;
            f
        };
        assert_eq!(
            FuzzResponse::decode_frame(&bad_kind),
            Err(CodecError::InvalidEnum)
        );
    }
}
